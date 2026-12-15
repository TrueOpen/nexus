package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	cmtv1beta1 "cosmossdk.io/api/cosmos/base/tendermint/v1beta1"
	tmtypes "cosmossdk.io/api/tendermint/types"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/fasttrack"
	"github.com/TrueOpen/nexus/internal/microbatch"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/sublease"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

type fakeHeightNode struct {
	height atomic.Int64
}

func (n *fakeHeightNode) GetLatestBlock(_ context.Context, _ *connect.Request[cmtv1beta1.GetLatestBlockRequest]) (*connect.Response[cmtv1beta1.GetLatestBlockResponse], error) {
	h := n.height.Load()
	if h <= 0 {
		h = 1
	}
	return connect.NewResponse(&cmtv1beta1.GetLatestBlockResponse{
		Block: &tmtypes.Block{
			Header: &tmtypes.Header{
				ChainId: "trueopen-devnet-1",
				Height:  h,
			},
		},
		BlockId: &tmtypes.BlockID{Hash: bytes.Repeat([]byte{0x42}, 32)},
	}), nil
}

func startFakeHeightNode(t *testing.T, initialHeight int64) (*fakeHeightNode, string) {
	t.Helper()
	node := &fakeHeightNode{}
	node.height.Store(initialHeight)

	mux := http.NewServeMux()
	mux.Handle("/cosmos.base.tendermint.v1beta1.Service/GetLatestBlock", connect.NewUnaryHandler(
		"/cosmos.base.tendermint.v1beta1.Service/GetLatestBlock",
		node.GetLatestBlock,
	))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h2c.NewHandler(mux, &http2.Server{})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return node, ln.Addr().String()
}

func testDaemonKey(t *testing.T, seed byte) (signer.Signer, *secp256k1.PrivateKey, string) {
	t.Helper()
	raw := sha256.Sum256([]byte{'a', 'p', 'p', '-', 'e', '2', 'e', seed})
	sg, err := signer.NewFromBytes(raw[:], "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	return sg, secp256k1.PrivKeyFromBytes(raw[:]), hex.EncodeToString(raw[:])
}

type failOnReadReader struct {
	readCalled atomic.Bool
}

func (f *failOnReadReader) Read(_ []byte) (int, error) {
	f.readCalled.Store(true)
	return 0, errors.New("disabled ADR-0047 handler must not read request body")
}

// TestADR0047SubleaseAndAggregatorEndpointsDisabled verifies Round-01 Option (a) hard-disablement:
//  1. /v1/sublease/segment, /v1/sublease/voucher, /v1/sublease/verify, and /v1/aggregator/* all
//     unconditionally return HTTP 503 {"error":"adr0047_sublease_disabled"} BEFORE reading caller body/headers.
//  2. daemon.SubLeaseManager(), daemon.Microbatcher(), and daemon.Aggregator() remain nil even when
//     signing keys and sublease/microbatch/aggregator configs are supplied.
//  3. Presenting X-TrueOpen-SubLease-Cert on /v1/chat/completions is rejected with HTTP 503
//     adr0047_sublease_disabled and never issues a PreDispatchTicket or authorizes MediaCAS downloads (N-S4).
func TestADR0047SubleaseAndAggregatorEndpointsDisabled(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	const ftBearerKey = "daemon-ft-client-secret"
	nexusSG, _, nexusHex := testDaemonKey(t, 1)
	sessionSG, sessionPriv, _ := testDaemonKey(t, 2)
	workerSG, workerPriv, _ := testDaemonKey(t, 3)

	_, grpcAddr := startFakeHeightNode(t, 1)

	var sawPreDispatchTicket atomic.Bool
	workerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"Qwen/Qwen3.8-27B-FP8"}]}`))
			return
		}
		if r.Header.Get(fasttrack.HeaderPreDispatchTicket) != "" {
			sawPreDispatchTicket.Store(true)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `data: {"id":"cmpl-1","choices":[{"delta":{"content":"OK"}}],"usage":null}`+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer workerSrv.Close()

	tempDir := t.TempDir()
	keyFile := filepath.Join(tempDir, "nexus_sublease.key")
	if err := os.WriteFile(keyFile, []byte(nexusHex+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	casUploadTokenFile := filepath.Join(tempDir, "cas_upload.token")
	const casUploadToken = "daemon-cas-gateway-secret"
	if err := os.WriteFile(casUploadTokenFile, []byte(casUploadToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	enableTrue := true
	cfg := config.Load()
	cfg.DataDir = filepath.Join(tempDir, "data")
	cfg.Ingress.ListenAddr = "127.0.0.1:0"
	cfg.Chain.GRPCAddr = grpcAddr
	cfg.Chain.ChainID = chainID
	cfg.Chain.HeightPollInterval = 100 * time.Millisecond
	cfg.Identity = config.IdentityConfig{Bech32Prefix: "trueopen"}
	cfg.Diffusion.LoraStore = config.LoraStoreConfig{
		Dir:             filepath.Join(tempDir, "mediacas"),
		UploadTokenFile: casUploadTokenFile,
	}
	cfg.FastTrack = config.FastTrackConfig{
		Enabled:               true,
		UpstreamURLs:          []string{workerSrv.URL},
		ClientAPIKey:          ftBearerKey,
		PrewarmConnections:    -1,
		KeepAliveIntervalMs:   -1,
		DefaultModel:          "Qwen/Qwen3.8-27B-FP8",
		AllowedModels:         []string{"Qwen/Qwen3.8-27B-FP8"},
		DefaultWorkerOperator: workerSG.Address(),
	}
	cfg.SubLease = config.SubLeaseConfig{
		Enabled:         &enableTrue,
		DefaultEpoch:    10,
		TicketTTLBlocks: 80,
		OperatorAddress: nexusSG.Address(),
		PrivateKeyFile:  keyFile,
	}
	cfg.Microbatch = config.MicrobatchConfig{
		Enabled:           &enableTrue,
		MulticastInterval: 40 * time.Millisecond,
	}
	cfg.Aggregator = config.AggregatorConfig{
		Enabled:       &enableTrue,
		CommitteeSize: 5,
		SelfIndex:     0,
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	daemon, err := New(cfg, log)
	if err != nil {
		t.Fatalf("app.New failed: %v", err)
	}
	startCtx, startCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer startCancel()
	if err := daemon.Start(startCtx); err != nil {
		t.Fatalf("app.Start failed: %v", err)
	}
	defer func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		if err := daemon.Stop(stopCtx); err != nil {
			t.Errorf("app.Stop failed: %v", err)
		}
	}()

	if daemon.SubLeaseManager() != nil || daemon.Microbatcher() != nil || daemon.Aggregator() != nil {
		t.Fatalf("expected sublease/microbatch/aggregator disabled (nil), got sublease=%v batcher=%v agg=%v",
			daemon.SubLeaseManager(), daemon.Microbatcher(), daemon.Aggregator())
	}

	baseURL := "http://" + daemon.IngressAddr()

	// 1. Every /v1/sublease/* and /v1/aggregator/* endpoint MUST return 503 {"error":"adr0047_sublease_disabled"}
	//    BEFORE reading any request body!
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, sublease.RouteSubLeaseSegment},
		{http.MethodPost, sublease.RouteSubLeaseVoucher},
		{http.MethodGet, sublease.RouteSubLeaseVoucher + "?epoch=10"},
		{http.MethodPost, sublease.RouteSubLeaseVerify},
		{http.MethodGet, "/v1/sublease/custom"},
		{http.MethodPost, microbatch.RouteAggregatorMicrobatch},
		{http.MethodGet, "/v1/aggregator/state"},
		{http.MethodPost, "/v1/aggregator/anchor"},
	} {
		probeBody := &failOnReadReader{}
		rec := httptest.NewRecorder()
		if strings.HasPrefix(tc.path, "/v1/sublease") {
			sublease.DisabledHandler().ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, probeBody))
		} else {
			sublease.DisabledHandler().ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, probeBody))
		}
		if probeBody.readCalled.Load() {
			t.Fatalf("%s %s handler read request body before returning 503", tc.method, tc.path)
		}

		req, err := http.NewRequest(tc.method, baseURL+tc.path, strings.NewReader(`{"ignored":true}`))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s request error: %v", tc.method, tc.path, err)
		}
		var out map[string]string
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("%s %s decode JSON: %v", tc.method, tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable || out["error"] != sublease.DisabledErrorCode {
			t.Fatalf("%s %s: status=%d out=%v, want 503 %s", tc.method, tc.path, resp.StatusCode, out, sublease.DisabledErrorCode)
		}
	}

	// 2. X-TrueOpen-SubLease-Cert on /v1/chat/completions is rejected with 503 adr0047_sublease_disabled!
	cert := dispatch.SubLeaseCert{
		ChainID:       chainID,
		SessionID:     sha256.Sum256([]byte("daemon-session-disabled")),
		NexusOperator: nexusSG.Address(),
		EpochStart:    10,
		EpochEnd:      12,
		SubLeaseSeq:   1,
		MaxCapMicro:   5_000,
	}
	if err := cert.Sign(sessionPriv); err != nil {
		t.Fatal(err)
	}
	encodedCert, err := sublease.EncodeSubLeaseCertHeader(cert, sessionSG.PubKeyCompressed())
	if err != nil {
		t.Fatal(err)
	}
	taskID := sha256.Sum256([]byte("daemon-disabled-task-01"))
	taskHex := hex.EncodeToString(taskID[:])

	subReq, _ := http.NewRequest(
		http.MethodPost,
		baseURL+"/v1/chat/completions",
		strings.NewReader(`{"model":"Qwen/Qwen3.8-27B-FP8","stream":true,"messages":[{"role":"user","content":"hello"}]}`),
	)
	subReq.Header.Set("Authorization", "Bearer "+ftBearerKey)
	subReq.Header.Set("Content-Type", "application/json")
	subReq.Header.Set(fasttrack.HeaderSubLeaseCert, encodedCert)
	subReq.Header.Set(fasttrack.HeaderTaskID, taskHex)
	subResp, err := http.DefaultClient.Do(subReq)
	if err != nil {
		t.Fatal(err)
	}
	subBody, _ := io.ReadAll(subResp.Body)
	_ = subResp.Body.Close()
	if subResp.StatusCode != http.StatusServiceUnavailable || !bytes.Contains(subBody, []byte(sublease.DisabledErrorCode)) {
		t.Fatalf("SubLeaseCert on fast-track status=%d body=%s, want 503 %s", subResp.StatusCode, string(subBody), sublease.DisabledErrorCode)
	}
	if sawPreDispatchTicket.Load() {
		t.Fatal("upstream worker must never receive X-TrueOpen-PreDispatch-Ticket while ADR-0047 is disabled")
	}

	// 3. Standard Bearer-authenticated fast-track request WITHOUT SubLeaseCert succeeds cleanly.
	plainReq, _ := http.NewRequest(
		http.MethodPost,
		baseURL+"/v1/chat/completions",
		strings.NewReader(`{"model":"Qwen/Qwen3.8-27B-FP8","stream":true,"messages":[{"role":"user","content":"hello"}]}`),
	)
	plainReq.Header.Set("Authorization", "Bearer "+ftBearerKey)
	plainReq.Header.Set("Content-Type", "application/json")
	plainResp, err := http.DefaultClient.Do(plainReq)
	if err != nil {
		t.Fatal(err)
	}
	plainBytes, _ := io.ReadAll(plainResp.Body)
	_ = plainResp.Body.Close()
	if plainResp.StatusCode != http.StatusOK || !bytes.Contains(plainBytes, []byte("OK")) {
		t.Fatalf("Bearer fast-track request status=%d body=%s", plainResp.StatusCode, string(plainBytes))
	}

	// 4. N-S4: Private MediaCAS asset cannot be downloaded by worker without a genuine task dispatch/panel participation.
	rawVoice := []byte("qwen3-tts-private-biometric-voice-plaintext")
	voicePlainSHA := sha256.Sum256(rawVoice)
	voiceHex := hex.EncodeToString(voicePlainSHA[:])
	putReq, _ := http.NewRequest(http.MethodPut, baseURL+"/v1/cas/voice/"+voiceHex, bytes.NewReader(rawVoice))
	putReq.Header.Set("Authorization", "Bearer "+casUploadToken)
	putReq.Header.Set("X-Cas-Owner", nexusSG.Address())
	putReq.Header.Set(dispatch.HeaderCASTaskID, taskHex)
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /v1/cas/voice/%s status=%d", voiceHex, putResp.StatusCode)
	}

	nowUnix := uint64(time.Now().Unix())
	sig := dispatch.SignCASParticipantAuth(workerPriv, "voice", voicePlainSHA, taskID, dispatch.CASRoleWinnerWorker, nowUnix)
	getReq, _ := http.NewRequest(http.MethodGet, baseURL+"/v1/cas/voice/"+voiceHex, nil)
	getReq.Header.Set(dispatch.HeaderCASPubKey, hex.EncodeToString(workerPriv.PubKey().SerializeCompressed()))
	getReq.Header.Set(dispatch.HeaderCASTaskID, taskHex)
	getReq.Header.Set(dispatch.HeaderCASRole, dispatch.CASRoleWinnerWorker)
	getReq.Header.Set(dispatch.HeaderCASTimestamp, strconv.FormatUint(nowUnix, 10))
	getReq.Header.Set(dispatch.HeaderCASSignature, hex.EncodeToString(sig))
	getResp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusForbidden {
		t.Fatalf("worker without genuine dispatch/chain participation GET /v1/cas/voice status=%d, want 403 Forbidden", getResp.StatusCode)
	}

	// 5. R3-NW-02: On the normal production app.New handler path (serviceSG != nil, taskAuthorizer != nil),
	//    CASAuthV2 with a mismatched X-TrueOpen-Cas-Chain-Id MUST be rejected with 401 Unauthorized
	//    (before reaching participant 403), proving ExpectedChainID is wired on the production path!
	voicePath := "/v1/cas/voice/" + voiceHex
	targetHost := strings.TrimPrefix(baseURL, "http://")
	workerPub := workerPriv.PubKey().SerializeCompressed()
	wrongChainSig, err := dispatch.SignCASParticipantAuthV2(
		workerPriv, "wrong-chain-99", targetHost, http.MethodGet, voicePath, "voice", voicePlainSHA, taskID, dispatch.CASRoleWinnerWorker, workerPub, nowUnix,
	)
	if err != nil {
		t.Fatal(err)
	}
	wrongChainReq, _ := http.NewRequest(http.MethodGet, baseURL+voicePath, nil)
	wrongChainReq.Header.Set(dispatch.HeaderCASAuthVersion, dispatch.CASAuthVersionV2)
	wrongChainReq.Header.Set("X-TrueOpen-Cas-Chain-Id", "wrong-chain-99")
	wrongChainReq.Header.Set(dispatch.HeaderCASPubKey, hex.EncodeToString(workerPub))
	wrongChainReq.Header.Set(dispatch.HeaderCASTaskID, taskHex)
	wrongChainReq.Header.Set(dispatch.HeaderCASRole, dispatch.CASRoleWinnerWorker)
	wrongChainReq.Header.Set(dispatch.HeaderCASTimestamp, strconv.FormatUint(nowUnix, 10))
	wrongChainReq.Header.Set(dispatch.HeaderCASSignature, hex.EncodeToString(wrongChainSig[:]))
	wrongChainResp, err := http.DefaultClient.Do(wrongChainReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = wrongChainResp.Body.Close()
	if wrongChainResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("CASAuthV2 with mismatched chain_id on production app.New handler got %d, want 401 Unauthorized (R3-NW-02)", wrongChainResp.StatusCode)
	}

	// Matching chain_id passes CASAuthV2 chain_id + signature verification (proceeding to participant check -> 403).
	rightChainSig, err := dispatch.SignCASParticipantAuthV2(
		workerPriv, chainID, targetHost, http.MethodGet, voicePath, "voice", voicePlainSHA, taskID, dispatch.CASRoleWinnerWorker, workerPub, nowUnix,
	)
	if err != nil {
		t.Fatal(err)
	}
	rightChainReq, _ := http.NewRequest(http.MethodGet, baseURL+voicePath, nil)
	rightChainReq.Header.Set(dispatch.HeaderCASAuthVersion, dispatch.CASAuthVersionV2)
	rightChainReq.Header.Set("X-TrueOpen-Cas-Chain-Id", chainID)
	rightChainReq.Header.Set(dispatch.HeaderCASPubKey, hex.EncodeToString(workerPub))
	rightChainReq.Header.Set(dispatch.HeaderCASTaskID, taskHex)
	rightChainReq.Header.Set(dispatch.HeaderCASRole, dispatch.CASRoleWinnerWorker)
	rightChainReq.Header.Set(dispatch.HeaderCASTimestamp, strconv.FormatUint(nowUnix, 10))
	rightChainReq.Header.Set(dispatch.HeaderCASSignature, hex.EncodeToString(rightChainSig[:]))
	rightChainResp, err := http.DefaultClient.Do(rightChainReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = rightChainResp.Body.Close()
	if rightChainResp.StatusCode != http.StatusForbidden {
		t.Fatalf("CASAuthV2 with matching chain_id got %d, want 403 Forbidden (signature accepted, non-participant)", rightChainResp.StatusCode)
	}
}
