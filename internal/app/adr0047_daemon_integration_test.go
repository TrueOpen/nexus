package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	cmtv1beta1 "cosmossdk.io/api/cosmos/base/tendermint/v1beta1"
	tmtypes "cosmossdk.io/api/tendermint/types"
	"github.com/TrueOpen/nexus/internal/aggregator"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/fasttrack"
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

func TestDaemonEndToEndSubLeaseMicrobatchAggregatorCanaryAndMediaCAS(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	nexusSG, _, nexusHex := testDaemonKey(t, 1)
	sessionSG, sessionPriv, _ := testDaemonKey(t, 2)
	honestWorkerSG, honestWorkerPriv, _ := testDaemonKey(t, 3)
	cheaterWorkerSG, _, _ := testDaemonKey(t, 4)
	outsiderMinerSG, outsiderMinerPriv, _ := testDaemonKey(t, 5)
	_ = outsiderMinerSG

	// Start fake Tendermint height server at height 1 (slot=0 -> leader=0, while this node is SelfIndex=1,
	// so staged 220B microbatches accumulate until height advances to slot 1 at height=4 < 1+6 escape-hatch blocks).
	heightNode, grpcAddr := startFakeHeightNode(t, 1)

	var (
		ticketMu        sync.Mutex
		observedTickets []dispatch.PreDispatchTicket
	)

	honestWorkerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"Qwen/Qwen3.8-27B-FP8"}]}`))
			return
		}
		reqBody, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()

		// BlindShadowCanary golden anchor response from honest FP8 Worker.
		if bytes.Contains(reqBody, []byte("DAEMON_CANARY_ANCHOR_77")) {
			w.Header().Set(fasttrack.HeaderStreamAccepted, "1")
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			for _, tok := range []string{"DAEMON_", "FP8_", "ANCHOR_77_", "VERIFIED"} {
				_, _ = io.WriteString(w, `data: {"id":"c1","choices":[{"delta":{"content":"`+tok+`"}}]}`+"\n\n")
			}
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}

		if encTicket := r.Header.Get(fasttrack.HeaderPreDispatchTicket); encTicket != "" {
			tk, err := sublease.DecodePreDispatchTicketHeader(encTicket)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			ticketMu.Lock()
			observedTickets = append(observedTickets, tk)
			ticketMu.Unlock()
		}

		w.Header().Set(fasttrack.HeaderStreamAccepted, "1")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		for _, tok := range []string{"Edge ", "Nexus ", "Streaming ", "OK"} {
			_, _ = io.WriteString(w, `data: {"id":"cmpl-e2e","choices":[{"delta":{"content":"`+tok+`"}}],"usage":null}`+"\n\n")
			if fl != nil {
				fl.Flush()
			}
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		if fl != nil {
			fl.Flush()
		}
	}))
	defer honestWorkerSrv.Close()

	cheaterWorkerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(fasttrack.HeaderStreamAccepted, "1")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		// Cheater fails canary anchor check (NVFP4 drift)!
		_, _ = io.WriteString(w, `data: {"id":"c2","choices":[{"delta":{"content":"DAEMON_NVFP4_DRIFT"}}]}`+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer cheaterWorkerSrv.Close()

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
		Enabled:                 true,
		UpstreamURLs:            []string{honestWorkerSrv.URL, cheaterWorkerSrv.URL},
		PrewarmConnections:      -1,
		KeepAliveIntervalMs:     -1,
		DefaultModel:            "Qwen/Qwen3.8-27B-FP8",
		AllowedModels:           []string{"Qwen/Qwen3.8-27B-FP8"},
		DefaultWorkerOperator:   honestWorkerSG.Address(),
		DefaultOrderMaxFeeMicro: 600,
		WorkerOperators: map[string]string{
			"worker-000": honestWorkerSG.Address(),
			"worker-001": cheaterWorkerSG.Address(),
		},
	}
	cfg.SubLease = config.SubLeaseConfig{
		DefaultEpoch:    10,
		TicketTTLBlocks: 80,
		OperatorAddress: nexusSG.Address(),
		PrivateKeyFile:  keyFile,
	}
	cfg.Microbatch = config.MicrobatchConfig{
		MulticastInterval: 40 * time.Millisecond,
		PeerTimeout:       500 * time.Millisecond,
	}
	cfg.Aggregator = config.AggregatorConfig{
		CommitteeSize: 5,
		SelfIndex:     1, // Primary leader at height 4..7 (slot 1: (4/4)%5 == 1)
		PollInterval:  30 * time.Millisecond,
	}
	cfg.Canary = config.CanaryConfig{
		ProbeRatePPM: 1_000_000, // 100% in test to verify live probe & blacklisting deterministically
		GoldenProbes: []config.CanaryGoldenProbeConfig{{
			ProbeID:              "daemon-fp8-probe",
			Model:                "Qwen/Qwen3.8-27B-FP8",
			Messages:             []config.CanaryProbeMessageConfig{{Role: "user", Content: "DAEMON_CANARY_ANCHOR_77"}},
			MaxTokens:            16,
			MinExpectedTokens:    4,
			ExpectedExactPrefix:  "DAEMON_FP8_ANCHOR_77_",
			ExpectedAnchorTokens: []string{"VERIFIED"},
		}},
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

	if daemon.SubLeaseManager() == nil || daemon.Microbatcher() == nil || daemon.Aggregator() == nil || daemon.Canary() == nil {
		t.Fatalf("expected all 4 ADR-0047 modules active on daemon: sublease=%v batcher=%v agg=%v canary=%v",
			daemon.SubLeaseManager(), daemon.Microbatcher(), daemon.Aggregator(), daemon.Canary())
	}

	baseURL := "http://" + daemon.IngressAddr()

	// 1. Trigger canary probe on cheater worker-001 and verify live affinity.Router blacklisting!
	for attemptIdx := 0; attemptIdx < 20; attemptIdx++ {
		if banned, _ := daemon.FastTrack().AffinityRouter().IsBlacklisted("worker-001"); banned {
			break
		}
		r, pErr := http.Post(
			baseURL+"/v1/chat/completions",
			"application/json",
			strings.NewReader(`{"model":"Qwen/Qwen3.8-27B-FP8","stream":true,"messages":[{"role":"user","content":"warmup"}]}`),
		)
		if pErr == nil {
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
		}
		time.Sleep(25 * time.Millisecond)
	}
	if banned, _ := daemon.FastTrack().AffinityRouter().IsBlacklisted("worker-001"); !banned {
		t.Fatal("expected cheating worker-001 blacklisted by BlindShadowCanary on live daemon")
	}

	// 2. Streaming request WITH X-TrueOpen-SubLease-Cert -> issues signed X-TrueOpen-PreDispatch-Ticket!
	cert := dispatch.SubLeaseCert{
		ChainID:       chainID,
		SessionID:     sha256.Sum256([]byte("daemon-session-1")),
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

	taskID := sha256.Sum256([]byte("daemon-e2e-task-01"))
	taskHex := hex.EncodeToString(taskID[:])

	chatReq, _ := http.NewRequest(
		http.MethodPost,
		baseURL+"/v1/chat/completions",
		strings.NewReader(`{"model":"Qwen/Qwen3.8-27B-FP8","stream":true,"messages":[{"role":"user","content":"hello sublease"}]}`),
	)
	chatReq.Header.Set("Content-Type", "application/json")
	chatReq.Header.Set(fasttrack.HeaderSubLeaseCert, encodedCert)
	chatReq.Header.Set(fasttrack.HeaderTaskID, taskHex)

	chatResp, err := http.DefaultClient.Do(chatReq)
	if err != nil {
		t.Fatal(err)
	}
	sseBytes, _ := io.ReadAll(chatResp.Body)
	_ = chatResp.Body.Close()
	if chatResp.StatusCode != http.StatusOK || !bytes.Contains(sseBytes, []byte("Edge ")) {
		t.Fatalf("streaming chat with SubLeaseCert failed: status=%d body=%s", chatResp.StatusCode, string(sseBytes))
	}

	ticketMu.Lock()
	if len(observedTickets) == 0 {
		ticketMu.Unlock()
		t.Fatal("upstream worker did not receive signed X-TrueOpen-PreDispatch-Ticket")
	}
	issuedTicket := observedTickets[len(observedTickets)-1]
	ticketMu.Unlock()
	if err := issuedTicket.Verify(nexusSG.PubKeyCompressed()); err != nil {
		t.Fatalf("X-TrueOpen-PreDispatch-Ticket signature verification failed: %v", err)
	}
	if issuedTicket.WorkerOperator != honestWorkerSG.Address() {
		t.Fatalf("PreDispatchTicket worker = %s, want %s", issuedTicket.WorkerOperator, honestWorkerSG.Address())
	}

	// 3. MediaCAS /cas/voice/{sha256} TVP1 envelope upload + standard TRUEOPEN_CAS_AUTH_V1 participant auth!
	cek := sha256.Sum256([]byte("daemon-voice-tvp1-cek"))
	rawVoice := []byte("qwen3-tts-private-biometric-voice-embedding-2048d")
	tvp1Envelope, voicePlainSHA, err := dispatch.SealTVP1Envelope(dispatch.TVP1AlgChaCha20Poly1305, cek, "voice", rawVoice)
	if err != nil {
		t.Fatal(err)
	}
	voiceHex := hex.EncodeToString(voicePlainSHA[:])

	putVoiceReq, _ := http.NewRequest(http.MethodPut, baseURL+"/cas/voice/"+voiceHex, bytes.NewReader(tvp1Envelope))
	putVoiceReq.Header.Set("Authorization", "Bearer "+casUploadToken)
	putVoiceReq.Header.Set(dispatch.HeaderCASTaskID, taskHex)
	putVoiceResp, err := http.DefaultClient.Do(putVoiceReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = putVoiceResp.Body.Close()
	if putVoiceResp.StatusCode != http.StatusOK {
		t.Fatalf("PUT /cas/voice/%s failed: status=%d", voiceHex, putVoiceResp.StatusCode)
	}

	makeCASGet := func(priv *secp256k1.PrivateKey, role string) *http.Request {
		nowUnix := uint64(time.Now().Unix())
		sig := dispatch.SignCASParticipantAuth(priv, "voice", voicePlainSHA, taskID, role, nowUnix)
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/cas/voice/"+voiceHex, nil)
		req.Header.Set(dispatch.HeaderCASPubKey, hex.EncodeToString(priv.PubKey().SerializeCompressed()))
		req.Header.Set(dispatch.HeaderCASTaskID, taskHex)
		req.Header.Set(dispatch.HeaderCASRole, role)
		req.Header.Set(dispatch.HeaderCASTimestamp, strconv.FormatUint(nowUnix, 10))
		req.Header.Set(dispatch.HeaderCASSignature, hex.EncodeToString(sig))
		return req
	}

	// WinnerWorker holding PreDispatchTicket reads verbatim TVP1 envelope via /cas/voice/{sha256} -> 200 OK!
	winCASResp, err := http.DefaultClient.Do(makeCASGet(honestWorkerPriv, dispatch.CASRoleWinnerWorker))
	if err != nil {
		t.Fatal(err)
	}
	gotTVP1, _ := io.ReadAll(winCASResp.Body)
	_ = winCASResp.Body.Close()
	if winCASResp.StatusCode != http.StatusOK || !bytes.Equal(gotTVP1, tvp1Envelope) {
		t.Fatalf("WinnerWorker GET /cas/voice status=%d len=%d wantLen=%d", winCASResp.StatusCode, len(gotTVP1), len(tvp1Envelope))
	}
	decryptedVoice, err := dispatch.OpenTVP1Envelope(cek, "voice", voicePlainSHA, gotTVP1)
	if err != nil || !bytes.Equal(decryptedVoice, rawVoice) {
		t.Fatalf("OpenTVP1Envelope failed: %v", err)
	}

	// Non-participant miner MUST receive 403 Forbidden!
	outsiderCASResp, err := http.DefaultClient.Do(makeCASGet(outsiderMinerPriv, dispatch.CASRoleWinnerWorker))
	if err != nil {
		t.Fatal(err)
	}
	_ = outsiderCASResp.Body.Close()
	if outsiderCASResp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-participant GET /cas/voice status=%d, want 403 Forbidden", outsiderCASResp.StatusCode)
	}

	// 4. Worker reports two 256-tok segments to /v1/sublease/segment & co-signs voucher on /v1/sublease/voucher,
	//    flowing automatically into microbatch.Batcher -> HTTP POST /v1/aggregator/microbatch -> Global MST2D root!
	gdn1 := sha256.Sum256([]byte("daemon-gdn-seg0"))
	conv1 := sha256.Sum256([]byte("daemon-conv-seg0"))
	seg0 := dispatch.SubStreamSegmentHeader{
		TaskID:            taskID,
		SegmentIndex:      0,
		IsPrefill:         true,
		StartTokenPos:     0,
		EndTokenPos:       256,
		FeeMicro:          200,
		AuditWorkTokens:   256,
		StartGDNCkptHash:  dispatch.ZeroGDNStateHash,
		EndGDNCkptHash:    gdn1,
		StartConvTailHash: dispatch.ZeroConvTailHash,
		EndConvTailHash:   conv1,
	}
	seg1 := dispatch.SubStreamSegmentHeader{
		TaskID:            taskID,
		SegmentIndex:      1,
		IsPrefill:         false,
		StartTokenPos:     256,
		EndTokenPos:       512,
		FeeMicro:          250,
		AuditWorkTokens:   256,
		PrevSegHash:       seg0.Digest(),
		StartGDNCkptHash:  gdn1,
		EndGDNCkptHash:    sha256.Sum256([]byte("daemon-gdn-seg1")),
		StartConvTailHash: conv1,
		EndConvTailHash:   sha256.Sum256([]byte("daemon-conv-seg1")),
		HasEOS:            true,
	}

	for _, seg := range []dispatch.SubStreamSegmentHeader{seg0, seg1} {
		segBody, _ := json.Marshal(sublease.SegmentHTTPRequest{
			Epoch:        10,
			Segment:      seg,
			WorkerPubKey: honestWorkerSG.PubKeyCompressed(),
			SegmentSig:   dispatch.SignDigest(honestWorkerPriv, seg.Digest()),
		})
		sResp, sErr := http.Post(baseURL+sublease.RouteSubLeaseSegment, "application/json", bytes.NewReader(segBody))
		if sErr != nil {
			t.Fatal(sErr)
		}
		var out sublease.SegmentHTTPResponse
		if err := json.NewDecoder(sResp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		_ = sResp.Body.Close()
		if sResp.StatusCode != http.StatusOK {
			t.Fatalf("POST /v1/sublease/segment failed: status=%d", sResp.StatusCode)
		}

		// Co-sign resulting per-Epoch voucher via POST /v1/sublease/voucher.
		vd, _ := out.Voucher.Digest()
		vBody, _ := json.Marshal(sublease.VoucherFinalizeHTTPRequest{
			Epoch:        10,
			VoucherSeq:   out.Voucher.VoucherSeq,
			TaskIDHex:    taskHex,
			WorkerPubKey: honestWorkerSG.PubKeyCompressed(),
			WorkerSig:    dispatch.SignDigest(honestWorkerPriv, vd),
		})
		vResp, vErr := http.Post(baseURL+sublease.RouteSubLeaseVoucher, "application/json", bytes.NewReader(vBody))
		if vErr != nil {
			t.Fatal(vErr)
		}
		var vOut sublease.SegmentHTTPResponse
		if err := json.NewDecoder(vResp.Body).Decode(&vOut); err != nil {
			t.Fatal(err)
		}
		_ = vResp.Body.Close()
		if vResp.StatusCode != http.StatusOK || !vOut.DualSigned {
			t.Fatalf("POST /v1/sublease/voucher failed: status=%d out=%+v", vResp.StatusCode, vOut)
		}
		if err := vOut.Voucher.VerifyDual(nexusSG.PubKeyCompressed(), honestWorkerSG.PubKeyCompressed()); err != nil {
			t.Fatalf("voucher VerifyDual failed: %v", err)
		}
		if vOut.Voucher.CumulativeFeeMicro != vOut.Voucher.EpochMSTRoot.FeeMicro {
			t.Fatalf("voucher conservation failed: cum=%d mst=%d", vOut.Voucher.CumulativeFeeMicro, vOut.Voucher.EpochMSTRoot.FeeMicro)
		}
	}

	// Wait for microbatch.Batcher's background ticker to seal & HTTP-multicast both segments (at height=1,
	// before advancing to height=4 where SelfIndex=1 is Primary Leader for slot 1, strictly < 1+6 escape-hatch blocks).
	sealDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(sealDeadline) {
		lastSeq, unanchored, _ := daemon.Microbatcher().Stats()
		// Wait briefly after both segments were enqueued so all pending leaves are sealed into 220B headers.
		if lastSeq >= 1 && unanchored >= 1 {
			// Give one extra multicast interval in case seg0 and seg1 straddled two ticks.
			time.Sleep(90 * time.Millisecond)
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Advance chain height to 4 (slot 1: primary leader = (4/4)%5 = 1 == SelfIndex, and 4 < 1+6 so escape hatch does not race).
	heightNode.height.Store(4)

	var anchored []aggregator.GlobalMicrobatchAnchor
	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) {
		anchored = daemon.Aggregator().SubmittedAnchors()
		if len(anchored) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	if len(anchored) == 0 {
		t.Fatal("daemon Aggregator did not anchor any GlobalMicrobatchAnchor from live 2s microbatcher")
	}

	var sumFee, sumWork uint64
	for idx, anchor := range anchored {
		sumFee += anchor.GlobalMSTRoot.FeeMicro
		sumWork += anchor.GlobalMSTRoot.AuditWorkTokens
		wantGlobalRoot, _, gErr := dispatch.BuildGlobalMicrobatchMST2D(anchor.ShardHeaders)
		if gErr != nil {
			t.Fatalf("BuildGlobalMicrobatchMST2D anchor %d: %v", idx, gErr)
		}
		if anchor.GlobalMSTRoot != wantGlobalRoot {
			t.Fatalf("anchor %d GlobalMSTRoot = %+v, want %+v (100%% BuildGlobalMicrobatchMST2D parity required)",
				idx, anchor.GlobalMSTRoot, wantGlobalRoot)
		}
	}
	if sumFee != 450 || sumWork != 512 {
		t.Fatalf("anchored global 2D MST totals = (fee=%d, work=%d), want (450, 512)", sumFee, sumWork)
	}
}
