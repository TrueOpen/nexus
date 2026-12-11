package fasttrack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/canary"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/sublease"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func testSecpAccount(t *testing.T, seed byte) (signer.Signer, *secp256k1.PrivateKey) {
	t.Helper()
	raw := sha256.Sum256([]byte{'f', 't', '-', 's', 'u', 'b', seed})
	sg, err := signer.NewFromBytes(raw[:], "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	return sg, secp256k1.PrivKeyFromBytes(raw[:])
}

type dynamicQuarantine struct {
	h *Handler
}

func (q dynamicQuarantine) BlacklistWorker(workerID, reason string) {
	if r := q.h.AffinityRouter(); r != nil {
		r.BlacklistWorker(workerID, reason)
	}
}

func TestFastTrackSubLeaseDisabledAndBlindCanaryIntegration(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	const apiKey = "ft-test-bearer-key"
	nexusSG, nexusPriv := testSecpAccount(t, 1)
	sessionSG, sessionPriv := testSecpAccount(t, 2)
	honestWorkerSG, _ := testSecpAccount(t, 3)
	cheaterWorkerSG, _ := testSecpAccount(t, 4)

	var (
		mu          sync.Mutex
		sawTickets  int
		plainHits   int
	)

	honestUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"Qwen/Qwen3.8-27B-FP8"}]}`))
			return
		}
		rawBody, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()

		if bytes.Contains(rawBody, []byte("CANARY_ANCHOR_991")) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			for _, tok := range []string{"ANCHOR_991_", "FP8_", "EXACT_", "OK"} {
				_, _ = io.WriteString(w, `data: {"id":"1","choices":[{"delta":{"content":"`+tok+`"}}]}`+"\n\n")
			}
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}

		encTicket := r.Header.Get(HeaderPreDispatchTicket)
		mu.Lock()
		if encTicket != "" {
			sawTickets++
		} else {
			plainHits++
		}
		mu.Unlock()

		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, `data: {"id":"cmpl-1","choices":[{"delta":{"content":"Hello"}}],"usage":null}`+"\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		if flusher != nil {
			flusher.Flush()
		}
	}))
	defer honestUpstream.Close()

	cheaterUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		for _, tok := range []string{"ANCHOR_991_", "NVFP4_DRIFT"} {
			_, _ = io.WriteString(w, `data: {"id":"1","choices":[{"delta":{"content":"`+tok+`"}}]}`+"\n\n")
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer cheaterUpstream.Close()

	// RequireSubLease: true MUST be rejected at configuration validation while ADR-0047 is disabled.
	if _, err := New(nil, config.FastTrackConfig{
		Enabled:         true,
		UpstreamURL:     honestUpstream.URL,
		ClientAPIKey:    apiKey,
		RequireSubLease: true,
	}, nexusSG.Address()); err == nil {
		t.Fatal("expected RequireSubLease: true to fail config validation while ADR-0047 is disabled")
	}

	h, err := New(nil, config.FastTrackConfig{
		Enabled:               true,
		UpstreamURLs:          []string{honestUpstream.URL, cheaterUpstream.URL},
		ClientAPIKey:          apiKey,
		PrewarmConnections:    -1,
		KeepAliveIntervalMs:   -1,
		DefaultModel:          "Qwen/Qwen3.8-27B-FP8",
		AllowedModels:         []string{"Qwen/Qwen3.8-27B-FP8"},
		DefaultWorkerOperator: honestWorkerSG.Address(),
		WorkerOperators: map[string]string{
			"worker-000": honestWorkerSG.Address(),
			"worker-001": cheaterWorkerSG.Address(),
		},
	}, nexusSG.Address())
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	subMgr, err := sublease.NewManager(sublease.Config{
		ChainID:       chainID,
		NexusOperator: nexusSG.Address(),
		NexusPrivKey:  nexusPriv,
	})
	if err != nil {
		t.Fatal(err)
	}
	// SetSubLeaseManager must remain a hard-disabled no-op.
	h.SetSubLeaseManager(subMgr)
	if h.SubLeaseManager() != nil {
		t.Fatal("expected SubLeaseManager() == nil while ADR-0047 is disabled")
	}

	canarySched, err := canary.NewBlindShadowCanary(canary.Config{
		ChainID:           chainID,
		NexusOperator:     nexusSG.Address(),
		NexusPrivKey:      nexusPriv,
		ProbeRatePPM:      1_000_000,
		Quarantine:        dynamicQuarantine{h: h},
		SharedReqIDPrefix: h.ReqIDPrefix(),
		SharedReqSeq:      h.ReqSeqPtr(),
		SharedTicketSeq:   h.ReqSeqPtr(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := canarySched.RegisterGoldenProbe(canary.GoldenProbeSpec{
		ProbeID:              "probe-fp8",
		Model:                "Qwen/Qwen3.8-27B-FP8",
		Messages:             []canary.ProbeMessage{{Role: "user", Content: "CANARY_ANCHOR_991"}},
		MaxTokens:            16,
		MinExpectedTokens:    4,
		ExpectedExactPrefix:  "ANCHOR_991_FP8_EXACT_",
		ExpectedAnchorTokens: []string{"OK"},
	}); err != nil {
		t.Fatal(err)
	}
	h.SetCanary(canarySched)

	proxy := httptest.NewServer(h.Mux())
	defer proxy.Close()

	deadline := time.Now().Add(3 * time.Second)
	for {
		banned, _ := h.AffinityRouter().IsBlacklisted("worker-001")
		if banned {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("canary failed to blacklist cheating worker-001")
		}
		_, _ = canarySched.ProbeWorkerNow(context.Background(), canary.WorkerTarget{
			ID:             "worker-001",
			OperatorAddr:   cheaterWorkerSG.Address(),
			Endpoint:       cheaterUpstream.URL,
			SupportedModel: "Qwen/Qwen3.8-27B-FP8",
		})
	}
	if banned, _ := h.AffinityRouter().IsBlacklisted("worker-000"); banned {
		t.Fatal("honest worker-000 must not be blacklisted")
	}

	// 1. Standard Bearer-authenticated request WITHOUT X-TrueOpen-SubLease-Cert succeeds cleanly.
	plainReq, _ := http.NewRequest(
		http.MethodPost,
		proxy.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"Qwen/Qwen3.8-27B-FP8","stream":true,"messages":[{"role":"user","content":"ping"}]}`),
	)
	plainReq.Header.Set("Authorization", "Bearer "+apiKey)
	plainReq.Header.Set("Content-Type", "application/json")
	plainResp, err := http.DefaultClient.Do(plainReq)
	if err != nil {
		t.Fatal(err)
	}
	plainSSE, _ := io.ReadAll(plainResp.Body)
	_ = plainResp.Body.Close()
	if plainResp.StatusCode != http.StatusOK || !bytes.Contains(plainSSE, []byte("Hello")) {
		t.Fatalf("plain fast-track request failed: status=%d body=%s", plainResp.StatusCode, string(plainSSE))
	}

	// 2. Request carrying self-certified X-TrueOpen-SubLease-Cert MUST be rejected with 503 adr0047_sublease_disabled!
	cert := dispatch.SubLeaseCert{
		ChainID:       chainID,
		SessionID:     sha256.Sum256([]byte("ft-session-1")),
		NexusOperator: nexusSG.Address(),
		EpochStart:    10,
		EpochEnd:      12,
		SubLeaseSeq:   1,
		MaxCapMicro:   800,
	}
	if err := cert.Sign(sessionPriv); err != nil {
		t.Fatal(err)
	}
	certHdr, err := sublease.EncodeSubLeaseCertHeader(cert, sessionSG.PubKeyCompressed())
	if err != nil {
		t.Fatal(err)
	}
	taskID := sha256.Sum256([]byte("ft-explicit-task-1"))
	req, _ := http.NewRequest(
		http.MethodPost,
		proxy.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"Qwen/Qwen3.8-27B-FP8","stream":true,"messages":[{"role":"user","content":"sublease stream"}]}`),
	)
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderSubLeaseCert, certHdr)
	req.Header.Set(HeaderTaskID, hex.EncodeToString(taskID[:]))

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	errBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || !bytes.Contains(errBody, []byte(sublease.DisabledErrorCode)) {
		t.Fatalf("expected 503 %s for X-TrueOpen-SubLease-Cert, got status=%d body=%s",
			sublease.DisabledErrorCode, resp.StatusCode, string(errBody))
	}

	mu.Lock()
	gotTickets := sawTickets
	gotPlain := plainHits
	mu.Unlock()
	if gotPlain < 1 {
		t.Fatalf("expected >=1 plain hit without ticket, got %d", gotPlain)
	}
	if gotTickets != 0 {
		t.Fatalf("expected 0 PreDispatchTickets forwarded upstream while ADR-0047 is disabled, got %d", gotTickets)
	}
}
