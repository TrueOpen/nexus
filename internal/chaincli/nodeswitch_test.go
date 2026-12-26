package chaincli

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	cmtv1beta1 "cosmossdk.io/api/cosmos/base/tendermint/v1beta1"
	cmttypes "cosmossdk.io/api/tendermint/types"

	"github.com/TrueOpen/nexus/internal/config"
)

// chainNode serves CometBFT RPC and the latest-block gRPC query on one TLS port.
func chainNode(t *testing.T, height int64) (*httptest.Server, string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/abci_info", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"result":{"response":{"last_block_height":"%d"}}}`, height)
	})
	mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"result":{"node_info":{"network":"chain-1","other":{"tx_index":"on"}}}}`)
	})
	const path = "/cosmos.base.tendermint.v1beta1.Service/GetLatestBlock"
	mux.Handle(path, connect.NewUnaryHandler(path, func(context.Context, *connect.Request[cmtv1beta1.GetLatestBlockRequest]) (*connect.Response[cmtv1beta1.GetLatestBlockResponse], error) {
		return connect.NewResponse(&cmtv1beta1.GetLatestBlockResponse{Block: &cmttypes.Block{Header: &cmttypes.Header{Height: height}}}), nil
	}))
	s := httptest.NewUnstartedServer(mux)
	s.EnableHTTP2 = true
	s.StartTLS()
	t.Cleanup(s.Close)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	return s, ca
}

// A gRPC query and its trailers go through the switch to the backup, whose own
// certificate is checked; without its ca_file the backup is never used.
func TestNodeSwitchCarriesGRPCToTheBackup(t *testing.T) {
	backup, ca := chainNode(t, 200)
	for _, file := range []string{ca, ""} {
		cfg := config.ChainConfig{GRPCAddr: "http://127.0.0.1:1", CometRPC: "http://127.0.0.1:1", ChainID: "chain-1",
			Backups: []config.ChainBackupConfig{{GRPCAddr: backup.URL, CometRPC: backup.URL, CAFile: file}}}
		s, err := NewNodeSwitch(slog.New(slog.DiscardHandler), cfg, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		s.Start(context.Background())
		cfg.Transport = s
		h, err := NewConfiguredNodeSync(cfg, 5*time.Second).Height(context.Background())
		if file != "" && (err != nil || h != 200) {
			t.Fatalf("height through the backup = %d, %v, want 200", h, err)
		}
		if file == "" && err == nil {
			t.Fatal("a backup whose certificate is not trusted was used")
		}
	}
}

func TestNodeSwitchConfig(t *testing.T) {
	if s, err := NewNodeSwitch(nil, config.ChainConfig{}, nil, nil); s != nil || err != nil {
		t.Fatalf("no backups: %v, %v", s, err)
	}
	b := config.ChainBackupConfig{GRPCAddr: "b:1", CometRPC: "http://b:2"}
	for name, cfg := range map[string]config.ChainConfig{
		"no comet_rpc":        {GRPCAddr: "a:1", Backups: []config.ChainBackupConfig{b}},
		"backup without rpc":  {GRPCAddr: "a:1", CometRPC: "http://a:2", Backups: []config.ChainBackupConfig{{GRPCAddr: "b:1"}}},
		"backup listed twice": {GRPCAddr: "a:1", CometRPC: "http://a:2", Backups: []config.ChainBackupConfig{b, b}},
	} {
		if err := cfg.ValidateBackups(); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}
