package chaincli

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/nodeswitch"
)

// nodeTransport is the transport of a gRPC client of cfg's node: the shared one chain.backups
// sets, or its own.
func nodeTransport(cfg config.ChainConfig, base string) http.RoundTripper {
	if cfg.Transport != nil {
		return cfg.Transport
	}
	return newGRPCTransport(base)
}

// NewNodeSwitch returns the switch between cfg's node and its chain.backups, for cfg.Transport;
// nil when there are none.
func NewNodeSwitch(log *slog.Logger, cfg config.ChainConfig, onChange, onFailed func(from, to int)) (*nodeswitch.Switch, error) {
	if len(cfg.Backups) == 0 {
		return nil, nil
	}
	if err := cfg.ValidateBackups(); err != nil {
		return nil, err
	}
	var nodes []nodeswitch.Node
	for i, b := range append([]config.ChainBackupConfig{{GRPCAddr: cfg.GRPCAddr, CometRPC: cfg.CometRPC}}, cfg.Backups...) {
		base := grpcBaseURL(b.GRPCAddr)
		grpc, rpc := newGRPCTransport(base), http.DefaultTransport.(*http.Transport).Clone()
		rpc.MaxIdleConnsPerHost = 16 // the V1 event bus reads several blocks at once
		if b.CAFile != "" {
			pem, err := os.ReadFile(b.CAFile)
			if err != nil {
				return nil, fmt.Errorf("chain.backups[%d].ca_file: %w", i-1, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("chain.backups[%d].ca_file has no certificate", i-1)
			}
			grpc.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
			rpc.TLSClientConfig = grpc.TLSClientConfig.Clone()
		}
		nodes = append(nodes, nodeswitch.Node{GRPC: base, RPC: strings.TrimSpace(b.CometRPC), GRPCTransport: grpc, RPCTransport: rpc})
	}
	lag := cfg.SwitchLagBlocks
	if lag == 0 {
		lag = config.DefaultSwitchLagBlocks
	}
	return nodeswitch.New(nodeswitch.Config{ChainID: cfg.ChainID, Nodes: nodes, MaxLag: lag, ReturnAfter: cfg.ReturnAfter, Logger: log, OnChange: onChange, OnFailed: onFailed})
}
