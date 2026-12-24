package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/wire/auditmaterial"

	cortexv1 "github.com/TrueOpen/nexus/gen/trueopen/cortex/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/cortex/v1/cortexv1connect"
	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/nexus/v1/nexusv1connect"
	"github.com/TrueOpen/nexus/internal/auditmat"
	"github.com/TrueOpen/nexus/internal/c4heartbeat"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/ingresstls"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
)

// With both C4 switches at their defaults nothing of C4 is built: no module,
// no ingress route, so no goroutine, chain read or transaction.
func TestC4ModulesAreOffByDefault(t *testing.T) {
	var cfg config.Config
	if cfg.AuditMaterial.Enabled || cfg.AuditMaterial.HeartbeatEnabled {
		t.Fatal("C4 switches must default to off")
	}
	w, err := newC4Modules(c4Deps{cfg: &cfg})
	if err != nil || w.modules != nil || w.ingressOpts != nil {
		t.Fatalf("C4 wiring built with the switches off: %+v %v", w, err)
	}
}

// Turning a switch on without the signed submitter and service key fails the
// start instead of running half a plane.
func TestC4ModulesRefuseMissingIdentity(t *testing.T) {
	cfg := config.Config{AuditMaterial: config.AuditMaterialConfig{HeartbeatEnabled: true}}
	if _, err := newC4Modules(c4Deps{cfg: &cfg}); err == nil {
		t.Fatal("heartbeat started without a Builder identity")
	}
}

type fakeMsgSubmitter struct{}

func (fakeMsgSubmitter) SubmitMsg(context.Context, string, string, proto.Message) (chaincli.TxResult, error) {
	return chaincli.TxResult{}, nil
}
func (fakeMsgSubmitter) SignerAddress() string { return "trueopen1builder" }

// testSubmitter is a coordinator.Submitter (never called here) that is also
// the coordinator.MsgSubmitter the C4 wiring asserts.
type testSubmitter struct {
	coordinator.Submitter
	fakeMsgSubmitter
}

func newTestSubmitter() coordinator.Submitter { return testSubmitter{} }

func writeTestMounts(t *testing.T, lines string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mounts")
	if err := os.WriteFile(path, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func testRing(t *testing.T) *servicekey.Ring {
	t.Helper()
	s, err := signer.NewFromHex(strings.Repeat("09", 32), "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	ring, err := servicekey.NewRing(nil, "trueopen", "trueopen1builder", nil, s)
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

// S3: the material service carries the per-object keys, so it is refused
// unless the ingress listener terminates TLS; it has no listener of its own.
func TestC4MaterialServiceNeedsIngressTLS(t *testing.T) {
	cfg := config.Config{AuditMaterial: config.AuditMaterialConfig{Enabled: true, KeyDir: t.TempDir(), KeyDirAllowNonRAMFS: true,
		StoreDir: t.TempDir(), DataCenters: []config.AuditDataCenterConfig{{ID: "dc1", Endpoint: "http://127.0.0.1:1",
			AdminEnv: "C4T_A", UploaderEnv: "C4T_U", DownloaderEnv: "C4T_D"}}}}
	for _, p := range []string{"C4T_A", "C4T_U", "C4T_D"} {
		t.Setenv(p+"_ACCESS_KEY", "a")
		t.Setenv(p+"_SECRET_KEY", "s")
	}
	deps := c4Deps{cfg: &cfg, submitter: newTestSubmitter(), ring: testRing(t), operator: "trueopen1builder",
		taskHeight: func(context.Context) (uint64, error) { return 1, nil }}
	if _, err := newC4Modules(deps); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("material service without ingress TLS: %v", err)
	}
	deps.ingressTLS = true
	w, err := newC4Modules(deps)
	if err != nil {
		t.Fatal(err)
	}
	if len(w.ingressOpts) != 1 || len(w.modules) != 1 {
		t.Fatalf("wiring %d routes %d modules", len(w.ingressOpts), len(w.modules))
	}
	// The key directory must be on ramfs unless the test override is set.
	cfg.AuditMaterial.KeyDirAllowNonRAMFS = false
	cfg.AuditMaterial.StoreDir = t.TempDir()
	deps.mountsFile = writeTestMounts(t, "/dev/sda1 / ext4 rw 0 0\n")
	if _, err := newC4Modules(deps); err == nil || !strings.Contains(err.Error(), "ramfs") {
		t.Fatalf("non-ramfs key directory accepted: %v", err)
	}
}

// S3: the AuditMaterialService route is served by the ingress listener over
// TLS; a plaintext request to the same port does not reach it.
func TestC4RouteIsServedOverTheIngressTLSListener(t *testing.T) {
	material, err := ingresstls.LoadOrCreate(config.IngressTLSConfig{Enabled: true}, t.TempDir(), []string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	path, handler := nexusv1connect.NewAuditMaterialServiceHandler(nexusv1connect.UnimplementedAuditMaterialServiceHandler{})
	srv, err := ingress.New(slog.Default(), config.IngressConfig{ListenAddr: "127.0.0.1:0", APIKeys: []string{"sdk-key"}}, ingress.AuthParams{}, nil,
		ingress.WithTLS(material.Certificate), ingress.WithRoute(path, handler))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop(context.Background())
	httpsClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	client := nexusv1connect.NewAuditMaterialServiceClient(httpsClient, "https://"+srv.Addr())
	_, err = client.ConfirmAuditMaterialUpload(context.Background(), connect.NewRequest(&nexusv1.AuditUploadConfirmRequestV1{}))
	// Unimplemented proves the request reached the material handler (not the
	// SDK API-key interceptor of the ingress API, which would answer
	// Unauthenticated).
	if connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("over TLS: %v", err)
	}
	plain := nexusv1connect.NewAuditMaterialServiceClient(&http.Client{Timeout: 5 * time.Second}, "http://"+srv.Addr())
	if _, err := plain.ConfirmAuditMaterialUpload(context.Background(), connect.NewRequest(&nexusv1.AuditUploadConfirmRequestV1{})); connect.CodeOf(err) == connect.CodeUnimplemented {
		t.Fatal("a plaintext request reached the material handler")
	}
}

type fakeSync struct {
	height  uint64
	syncing bool
	err     error
}

func (f *fakeSync) Height(context.Context) (uint64, error) { return f.height, f.err }
func (f *fakeSync) Syncing(context.Context) (bool, error)  { return f.syncing, f.err }

// H3: the lag is the local node against the network, not a stalled head.
func TestC4ChainLagComparesTheLocalNodeWithTheNetwork(t *testing.T) {
	local := &fakeSync{height: 100}
	ref1, ref2 := &fakeSync{height: 100}, &fakeSync{err: errors.New("unreachable")}
	c := &c4Chain{height: func(context.Context) (uint64, error) { return local.height, nil }, local: local, refs: []c4SyncSource{ref1, ref2}}
	// Slow blocks: the head does not move for a long time, the network is
	// not ahead: no lag, however long it takes.
	for i := 0; i < 5; i++ {
		if _, lag, err := c.Head(context.Background()); err != nil || lag != 0 {
			t.Fatalf("slow block: lag %d %v", lag, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	ref1.height = 100 + c4heartbeat.MaxChainLagBlocks
	if _, lag, _ := c.Head(context.Background()); lag > c4heartbeat.MaxChainLagBlocks {
		t.Fatalf("five blocks behind is within the gate: %d", lag)
	}
	ref1.height = 100 + c4heartbeat.MaxChainLagBlocks + 1
	if _, lag, _ := c.Head(context.Background()); lag <= c4heartbeat.MaxChainLagBlocks {
		t.Fatalf("six blocks behind must trip: %d", lag)
	}
	ref1.height = 100
	local.syncing = true
	if _, lag, _ := c.Head(context.Background()); lag <= c4heartbeat.MaxChainLagBlocks {
		t.Fatal("a catching-up node must trip the gate")
	}
	// No reference configured: only the catching-up flag counts.
	local.syncing = false
	c.refs = nil
	if _, lag, _ := c.Head(context.Background()); lag != 0 {
		t.Fatalf("lag %d without references", lag)
	}
}

type keyService struct{ key auditmaterial.Key }

func (k keyService) FetchAuditKey(context.Context, *connect.Request[cortexv1.FetchAuditKeyRequestV1]) (*connect.Response[cortexv1.FetchAuditKeyResponseV1], error) {
	return connect.NewResponse(&cortexv1.FetchAuditKeyResponseV1{AuditKey: k.key.Bytes()}), nil
}

// H5: the key is fetched over TLS pinned to the certificate hash the Worker
// signed; another certificate, or plain http, is refused.
func TestC4KeyFetchPinsTheWorkerCertificate(t *testing.T) {
	key, _ := auditmaterial.NewKey()
	mux := http.NewServeMux()
	mux.Handle(cortexv1connect.NewAuditKeyServiceHandler(keyService{key: key}))
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	pin := sha256.Sum256(srv.Certificate().Raw)
	s, _ := signer.NewFromHex(strings.Repeat("09", 32), "trueopen")
	f := &c4KeyFetcher{
		ring:     servicekey.Static(s, 3),
		chainID:  "c4-chain",
		operator: "trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz",
		allowed:  loopbackKeyNets(t),
	}
	task := bytes.Repeat([]byte{1}, 32)
	got, err := f.FetchAuditKey(context.Background(), auditmat.KeyTarget{Worker: "w", Endpoint: srv.URL, CertSHA256: pin[:]}, task)
	if err != nil || got != key {
		t.Fatalf("pinned fetch: %v", err)
	}
	wrong := pin
	wrong[0] ^= 1
	if _, err := f.FetchAuditKey(context.Background(), auditmat.KeyTarget{Worker: "w", Endpoint: srv.URL, CertSHA256: wrong[:]}, task); err == nil {
		t.Fatal("a certificate with another hash was accepted")
	}
	plain := httptest.NewServer(mux)
	defer plain.Close()
	if _, err := f.FetchAuditKey(context.Background(), auditmat.KeyTarget{Worker: "w", Endpoint: plain.URL, CertSHA256: pin[:]}, task); err == nil {
		t.Fatal("a plaintext endpoint was accepted")
	}
}

// loopbackKeyNets is the network the testnet opens for Worker key services behind a tunnel, through
// the configuration path.
func loopbackKeyNets(t *testing.T) []netip.Prefix {
	t.Helper()
	nets, err := config.AuditMaterialConfig{KeyServiceAllowedPrivateCIDRs: []string{"127.0.0.1/32"}}.KeyServicePrefixes()
	if err != nil {
		t.Fatal(err)
	}
	return nets
}

// An allowed network opens itself and nothing else.
func TestC4KeyServiceAllowedNetworks(t *testing.T) {
	allowed := loopbackKeyNets(t)
	for raw, want := range map[string]bool{
		"127.0.0.1": true, "::ffff:127.0.0.1": true, "93.184.216.34": true,
		"127.0.0.2": false, "::1": false, "10.0.0.5": false, "169.254.169.254": false,
	} {
		if got := isAllowedKeyServiceAddr(netip.MustParseAddr(raw), allowed); got != want {
			t.Errorf("%s allowed = %v, want %v", raw, got, want)
		}
	}
	if isAllowedKeyServiceAddr(netip.MustParseAddr("127.0.0.1"), nil) {
		t.Error("loopback is allowed without configuration")
	}
}

func TestC4KeyFetchBlocksRedirectsAndDefaultLoopback(t *testing.T) {
	var firstHopHits atomic.Int32
	var secondHopHits atomic.Int32
	secondHop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secondHopHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer secondHop.Close()

	redirectSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		firstHopHits.Add(1)
		http.Redirect(w, r, secondHop.URL+"/redirected", http.StatusFound)
	}))
	redirectSrv.StartTLS()
	defer redirectSrv.Close()

	pin := sha256.Sum256(redirectSrv.Certificate().Raw)
	s, _ := signer.NewFromHex(strings.Repeat("09", 32), "trueopen")
	task := bytes.Repeat([]byte{1}, 32)

	t.Run("default policy blocks loopback before dialing", func(t *testing.T) {
		defaultFetcher := &c4KeyFetcher{
			ring:     servicekey.Static(s, 3),
			chainID:  "c4-chain",
			operator: "trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz",
		}
		_, err := defaultFetcher.FetchAuditKey(
			context.Background(),
			auditmat.KeyTarget{Worker: "w", Endpoint: redirectSrv.URL, CertSHA256: pin[:]},
			task,
		)
		if err == nil {
			t.Fatal("default fetcher accepted loopback endpoint")
		}
		if firstHopHits.Load() != 0 || secondHopHits.Load() != 0 {
			t.Fatalf("unexpected requests sent: first=%d second=%d", firstHopHits.Load(), secondHopHits.Load())
		}
	})

	t.Run("client refuses 302 redirect without following second hop", func(t *testing.T) {
		loopbackTestFetcher := &c4KeyFetcher{
			ring:     servicekey.Static(s, 3),
			chainID:  "c4-chain",
			operator: "trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz",
			allowed:  loopbackKeyNets(t),
		}
		_, err := loopbackTestFetcher.FetchAuditKey(
			context.Background(),
			auditmat.KeyTarget{Worker: "w", Endpoint: redirectSrv.URL, CertSHA256: pin[:]},
			task,
		)
		if err == nil {
			t.Fatal("302 redirect response was accepted as a valid audit key response")
		}
		if firstHopHits.Load() != 1 {
			t.Fatalf("first hop hits = %d, want 1", firstHopHits.Load())
		}
		if secondHopHits.Load() != 0 {
			t.Fatalf("redirect target received %d request(s), want 0", secondHopHits.Load())
		}
	})

	t.Run("default policy blocks private link-local CGNAT ULA and mixed DNS answers", func(t *testing.T) {
		rejectedSets := [][]string{
			{"127.0.0.1"},
			{"::1"},
			{"::ffff:127.0.0.1"},
			{"10.0.0.5"},
			{"172.16.12.1"},
			{"192.168.1.10"},
			{"169.254.169.254"},
			{"fe80::1"},
			{"100.64.0.10"},
			{"fd00::1"},
			{"fc00::1"},
			{"0.0.0.0"},
			{"::"},
			{"224.0.0.1"},
			{"ff02::1"},
			{"64:ff9b::a00:1"},
			{"2002:7f00:1::1"},
			{"93.184.216.34", "127.0.0.1"},
		}
		for _, rawSet := range rejectedSets {
			addrs := make([]netip.Addr, 0, len(rawSet))
			for _, item := range rawSet {
				addrs = append(addrs, netip.MustParseAddr(item))
			}
			fetcher := &c4KeyFetcher{
				ring:     servicekey.Static(s, 3),
				chainID:  "c4-chain",
				operator: "trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz",
				lookupIP: func(context.Context, string) ([]netip.Addr, error) {
					return addrs, nil
				},
			}
			_, err := fetcher.FetchAuditKey(
				context.Background(),
				auditmat.KeyTarget{Worker: "w", Endpoint: "https://worker-key.example:8443", CertSHA256: pin[:]},
				task,
			)
			if err == nil || !strings.Contains(err.Error(), "not a permitted public unicast IP") {
				t.Fatalf("resolved set %v: got err=%v, want public unicast rejection", rawSet, err)
			}
		}

		for _, pub := range []string{"93.184.216.34", "1.1.1.1", "2606:2800:220:1:248:1893:25c8:1946"} {
			if !isPublicUnicastAddr(netip.MustParseAddr(pub)) {
				t.Fatalf("expected %s to be accepted as public unicast", pub)
			}
		}
	})
}
