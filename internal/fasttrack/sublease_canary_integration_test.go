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

func TestFastTrackSubLeasePreDispatchTicketAndBlindCanaryIntegration(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	nexusSG, nexusPriv := testSecpAccount(t, 1)
	sessionSG, sessionPriv := testSecpAccount(t, 2)
	honestWorkerSG, _ := testSecpAccount(t, 3)
	cheaterWorkerSG, _ := testSecpAccount(t, 4)

	var (
		mu              sync.Mutex
		receivedTickets []dispatch.PreDispatchTicket
		plainHits       int
	)

	honestUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"Qwen/Qwen3.8-27B-FP8"}]}`))
			return
		}
		rawBody, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()

		// Respond to canary anchor prompt with honest FP8 anchor tokens.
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
			tk, err := sublease.DecodePreDispatchTicketHeader(encTicket)
			if err != nil {
				mu.Unlock()
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			receivedTickets = append(receivedTickets, tk)
		} else {
			plainHits++
		}
		mu.Unlock()

		w.Header().Set(HeaderStreamAccepted, "1")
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
		w.Header().Set(HeaderStreamAccepted, "1")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		// Cheater outputs drifted NVFP4 tokens on canary probe!
		for _, tok := range []string{"ANCHOR_991_", "NVFP4_DRIFT"} {
			_, _ = io.WriteString(w, `data: {"id":"1","choices":[{"delta":{"content":"`+tok+`"}}]}`+"\n\n")
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer cheaterUpstream.Close()

	h, err := New(nil, config.FastTrackConfig{
		Enabled:               true,
		UpstreamURLs:          []string{honestUpstream.URL, cheaterUpstream.URL},
		PrewarmConnections:    -1,
		KeepAliveIntervalMs:   -1,
		DefaultModel:          "Qwen/Qwen3.8-27B-FP8",
		AllowedModels:         []string{"Qwen/Qwen3.8-27B-FP8"},
		DefaultWorkerOperator: honestWorkerSG.Address(),
		WorkerOperators: map[string]string{
			"worker-000": honestWorkerSG.Address(),
			"worker-001": cheaterWorkerSG.Address(),
		},
		DefaultOrderMaxFeeMicro: 500,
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
	h.SetSubLeaseManager(subMgr)
	h.SetEpochHeightProvider(func() (uint64, uint64) { return 10, 200 })

	// Configure BlindShadowCanary at 100% rate (1_000_000 ppm) to deterministically verify live blacklisting.
	canarySched, err := canary.NewBlindShadowCanary(canary.Config{
		ChainID:           chainID,
		NexusOperator:     nexusSG.Address(),
		NexusPrivKey:      nexusPriv,
		ProbeRatePPM:      1_000_000,
		Quarantine:        dynamicQuarantine{h: h},
		SharedReqIDPrefix: h.ReqIDPrefix(),
		SharedReqSeq:      h.ReqSeqPtr(),
		SharedTicketSeq:   subMgr.TicketSeqPtr(),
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

	// Drive canary probes until cheater worker-001 is caught and blacklisted in affinity.Router!
	deadline := time.Now().Add(3 * time.Second)
	for {
		banned, _ := h.AffinityRouter().IsBlacklisted("worker-001")
		if banned {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("canary failed to blacklist cheating worker-001 via live fasttrack sampling")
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

	// 1. Backwards-compatible request WITHOUT X-TrueOpen-SubLease-Cert succeeds cleanly.
	plainResp, err := http.Post(
		proxy.URL+"/v1/chat/completions",
		"application/json",
		strings.NewReader(`{"model":"Qwen/Qwen3.8-27B-FP8","stream":true,"messages":[{"role":"user","content":"ping"}]}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	plainSSE, _ := io.ReadAll(plainResp.Body)
	_ = plainResp.Body.Close()
	if plainResp.StatusCode != http.StatusOK || !bytes.Contains(plainSSE, []byte("Hello")) {
		t.Fatalf("plain fast-track request failed: status=%d body=%s", plainResp.StatusCode, string(plainSSE))
	}

	// 2. Request WITH X-TrueOpen-SubLease-Cert verifies cert, reserves cap, and injects signed X-TrueOpen-PreDispatch-Ticket!
	cert := dispatch.SubLeaseCert{
		ChainID:       chainID,
		SessionID:     sha256.Sum256([]byte("ft-session-1")),
		NexusOperator: nexusSG.Address(),
		EpochStart:    10,
		EpochEnd:      12,
		SubLeaseSeq:   1,
		MaxCapMicro:   800, // allows 1 order of 500 micro, rejects 2nd order of 500 micro!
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
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderSubLeaseCert, certHdr)
	req.Header.Set(HeaderTaskID, hex.EncodeToString(taskID[:]))

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	sseOut, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(sseOut, []byte("Hello")) {
		t.Fatalf("sublease fast-track request failed: status=%d body=%s", resp.StatusCode, string(sseOut))
	}
	if resp.Header.Get(HeaderTaskID) != hex.EncodeToString(taskID[:]) || resp.Header.Get(HeaderTicketDigest) == "" {
		t.Fatalf("missing task/ticket response headers: %v", resp.Header)
	}

	mu.Lock()
	gotTickets := append([]dispatch.PreDispatchTicket(nil), receivedTickets...)
	gotPlain := plainHits
	mu.Unlock()
	if gotPlain < 1 {
		t.Fatalf("expected >=1 plain hit without ticket, got %d", gotPlain)
	}
	if len(gotTickets) == 0 {
		t.Fatal("upstream worker did not receive X-TrueOpen-PreDispatch-Ticket")
	}
	tk := gotTickets[len(gotTickets)-1]
	if err := tk.Verify(nexusSG.PubKeyCompressed()); err != nil {
		t.Fatalf("upstream received invalid PreDispatchTicket signature: %v", err)
	}
	if tk.WorkerOperator != honestWorkerSG.Address() || tk.MaxFeeMicro != 500 {
		t.Fatalf("unexpected PreDispatchTicket fields: %+v", tk)
	}

	// 3. Second order of 500 micro exceeds remaining 300 micro cap -> 403 Forbidden!
	req2, _ := http.NewRequest(
		http.MethodPost,
		proxy.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"Qwen/Qwen3.8-27B-FP8","stream":true,"messages":[{"role":"user","content":"over cap"}]}`),
	)
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set(HeaderSubLeaseCert, certHdr)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when SubLease remaining cap exhausted, got %d", resp2.StatusCode)
	}
}
