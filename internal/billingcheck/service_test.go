package billingcheck

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
)

type staticAttempts map[string]attempt.Attempt

func (m staticAttempts) Current(taskID string) (attempt.Attempt, bool) {
	a, ok := m[taskID]
	return a, ok
}

type staticKeys map[string]chaincli.ServiceKeyState

func (m staticKeys) QueryCurrentServiceKey(_ context.Context, participantType, operator string) (chaincli.ServiceKeyState, error) {
	st, ok := m[participantType+"|"+operator]
	if !ok {
		return chaincli.ServiceKeyState{}, chaincli.ErrNotFound
	}
	return st, nil
}

func testWorkerSigner(t *testing.T, seed byte) signer.Signer {
	t.Helper()
	raw := bytes.Repeat([]byte{seed}, 32)
	sg, err := signer.NewFromBytes(raw, "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	return sg
}

func buildTestMP4WithTailMoov(timescale uint32, durationMS uint64, mdatSize int) []byte {
	var out bytes.Buffer
	ftyp := make([]byte, 16)
	binary.BigEndian.PutUint32(ftyp[0:4], 16)
	copy(ftyp[4:8], "ftyp")
	copy(ftyp[8:12], "M4A ")
	out.Write(ftyp)

	mdat := make([]byte, 8+mdatSize)
	binary.BigEndian.PutUint32(mdat[0:4], uint32(8+mdatSize))
	copy(mdat[4:8], "mdat")
	out.Write(mdat)

	mvhd := make([]byte, 8+24)
	binary.BigEndian.PutUint32(mvhd[0:4], 32)
	copy(mvhd[4:8], "mvhd")
	binary.BigEndian.PutUint32(mvhd[20:24], timescale)
	binary.BigEndian.PutUint32(mvhd[24:28], uint32((uint64(timescale)*durationMS)/1000))

	moov := make([]byte, 8+len(mvhd))
	binary.BigEndian.PutUint32(moov[0:4], uint32(8+len(mvhd)))
	copy(moov[4:8], "moov")
	copy(moov[8:], mvhd)
	out.Write(moov)
	return out.Bytes()
}

func TestBillingCheckSwitchOffReturns404(t *testing.T) {
	svc := New(config.BillingCheckConfig{Enabled: false}, Deps{ChainID: "trueopen-1"})
	mux := http.NewServeMux()
	mux.Handle("POST /v1/billing/worker-meta/{session_id}/{task_id}", svc.WorkerMetaHandler())
	mux.Handle("GET /v1/billing/usage/{session_id}/{task_id}", svc.UsageHandler())
	srv := httptest.NewServer(mux)
	defer srv.Close()

	sessionHex := "0x" + strings.Repeat("aa", 32)
	taskHex := "0x" + strings.Repeat("bb", 32)
	resp, err := http.Get(srv.URL + "/v1/billing/usage/" + sessionHex + "/" + taskHex)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 when billing_check.enabled=false, got %d", resp.StatusCode)
	}
}

func TestBillingCheckZeroChainWaitVerifiedUsageAndHoldForReviewRules(t *testing.T) {
	workerOp := testWorkerSigner(t, 0x11).Address()
	workerService := testWorkerSigner(t, 0x22)
	sessionNorm := strings.Repeat("11", 32)
	taskNorm := strings.Repeat("22", 32)
	taskHashNorm := strings.Repeat("33", 32)
	var ticketHash [32]byte
	for i := range ticketHash {
		ticketHash[i] = 0x44
	}
	modelID := strings.Repeat("99", 32)

	attempts := staticAttempts{
		taskNorm: {
			SessionID:  sessionNorm,
			TaskID:     taskNorm,
			TaskHash:   taskHashNorm,
			Worker:     workerOp,
			TicketHash: ticketHash,
			Status:     attempt.Pending, // Pre-record: chain block has NOT landed yet!
		},
	}
	keys := staticKeys{
		servicekey.ParticipantCortex + "|" + workerOp: {
			ParticipantType:    servicekey.ParticipantCortex,
			OperatorAddress:    workerOp,
			ServiceAddress:     workerService.Address(),
			ServicePubKey:      hex.EncodeToString(workerService.PubKeyCompressed()),
			AuthorizationNonce: 5,
			Status:             servicekey.StatusActive,
		},
	}
	metrics := opsmetrics.New()
	svc := New(config.BillingCheckConfig{
		Enabled:                      true,
		Workers:                      2,
		AudioDurationToleranceBps:    200,
		PromptTemplateOverheadTokens: 64,
	}, Deps{
		ChainID:       "trueopen-1",
		AddressPrefix: "trueopen",
		Attempts:      attempts,
		ServiceKeys:   keys,
		TaskMeta: func(sID, tID string) (TaskMetaInfo, bool) {
			return TaskMetaInfo{
				ModelID:         modelID,
				ProfileVersion:  1,
				InputSizeBytes:  100,
				MaxOutputTokens: 128,
			}, true
		},
		Metrics: metrics,
	})
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Stop(context.Background()) }()

	svc.RegisterTemplateSpec(modelID, 1, dispatch.BillingTemplateSpecV1{
		VocabRawBytes: [][]byte{
			nil,
			[]byte("Zero "),
			[]byte("chain "),
			[]byte("wait!"),
		},
		StopTokenIDs: map[uint32]bool{0: true},
	})

	mux := http.NewServeMux()
	mux.Handle("POST /v1/billing/worker-meta/{session_id}/{task_id}", svc.WorkerMetaHandler())
	mux.Handle("GET /v1/billing/usage/{session_id}/{task_id}", svc.UsageHandler())
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// Stream output via SSE-framed deltas with arbitrary timestamps/chunk splits (C6 §2.1 N-11).
	svc.ObserveOrderInput(sessionNorm, taskNorm, 100)
	svc.ObserveOutputChunk(sessionNorm, taskNorm, []byte("data: {\"id\":\"c1\",\"created\":1700000001,\"choices\":[{\"delta\":{\"content\":\"Zero \"}}]}\n\n"))
	svc.ObserveOutputChunk(sessionNorm, taskNorm, []byte("data: {\"id\":\"c2\",\"created\":1700000009,\"choices\":[{\"delta\":{\"content\":\"chain wait!\"}}]}\n\ndata: [DONE]\n\n"))
	svc.ObserveOutputFin(sessionNorm, taskNorm)

	// Worker posts pre-chain signed token metadata (4 tokens: "Zero ", "chain ", "wait!", <eos>).
	ids := []uint32{1, 2, 3, 0}
	genHash, _ := dispatch.GeneratedTokenIDsHash(ids)
	proof := dispatch.WorkerBillingMetadataProofV1{
		ChainID:                   "trueopen-1",
		SessionID:                 "0x" + sessionNorm,
		TaskID:                    "0x" + taskNorm,
		TaskHash:                  "0x" + taskHashNorm,
		DispatchTicketHash:        "0x" + hex.EncodeToString(ticketHash[:]),
		WorkerOperatorAddress:     workerOp,
		ServiceAuthorizationNonce: 5,
		PromptTokens:              24,
		GeneratedTokenCount:       4,
		GeneratedTokenIDsHash:     "0x" + hex.EncodeToString(genHash[:]),
	}
	digest, err := proof.SigningDigest()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := workerService.SignDigest(digest)
	if err != nil {
		t.Fatal(err)
	}
	proof.ServiceSignature = hex.EncodeToString(sig)
	hdr, _ := dispatch.EncodeWorkerBillingMetaHeader(proof)
	rawIDs, _ := dispatch.EncodeTokenIDs(ids)

	postReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/billing/worker-meta/0x"+sessionNorm+"/0x"+taskNorm, bytes.NewReader(rawIDs))
	postReq.Header.Set(dispatch.BillingWorkerMetaProofHeader, hdr)
	postResp, err := http.DefaultClient.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from worker-meta, got %d", postResp.StatusCode)
	}

	// API immediately queries GET /v1/billing/usage with zero chain wait (attempt is still Pending!).
	usageResp, err := http.Get(srv.URL + "/v1/billing/usage/0x" + sessionNorm + "/0x" + taskNorm + "?wait_ms=200")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = usageResp.Body.Close() }()
	if usageResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from usage endpoint, got %d", usageResp.StatusCode)
	}
	var gotUsage VerifiedUsageResponse
	if err := json.NewDecoder(usageResp.Body).Decode(&gotUsage); err != nil {
		t.Fatal(err)
	}
	if !gotUsage.Verified || gotUsage.PromptTokens == nil || *gotUsage.PromptTokens != 24 ||
		gotUsage.CompletionTokens == nil || *gotUsage.CompletionTokens != 4 ||
		gotUsage.TotalTokens == nil || *gotUsage.TotalTokens != 28 || gotUsage.HoldForReview {
		t.Fatalf("unexpected verified usage response: %+v", gotUsage)
	}

	// Now test Hold-for-Review on SUSPECTED_MISMATCH (dishonest Worker inflates post-chain receipt count to 50).
	svc.ObserveInferReceiptSubmission(sessionNorm, taskNorm, 50, nil, nil)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		att, ok := svc.Attestation(sessionNorm, taskNorm)
		if ok && att.BillingStatus == dispatch.BillingCheckStatusPending {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	att, ok := svc.Attestation(sessionNorm, taskNorm)
	if !ok || att.BillingStatus != dispatch.BillingCheckStatusPending ||
		att.BillingAnomalyClass != dispatch.BillingAnomalySuspectedMismatch ||
		!att.HoldForReview || att.SettlementDisposition != SettlementDispositionHoldReferenceReview ||
		att.AttestedBillingDigest == ([32]byte{}) {
		t.Fatalf("expected HOLD_FOR_REFERENCE_REVIEW with non-zero TRUEOPEN_BILLING_ATTEST_V2 digest, got %+v", att)
	}

	// Usage endpoint MUST now omit token counts rather than returning unverified/disputed numbers!
	usageResp2, err := http.Get(srv.URL + "/v1/billing/usage/0x" + sessionNorm + "/0x" + taskNorm)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = usageResp2.Body.Close() }()
	var gotDisputed VerifiedUsageResponse
	_ = json.NewDecoder(usageResp2.Body).Decode(&gotDisputed)
	if gotDisputed.Verified || gotDisputed.PromptTokens != nil || gotDisputed.CompletionTokens != nil {
		t.Fatalf("disputed task must omit token counts from usage response: %+v", gotDisputed)
	}
	snap := metrics.Snapshot()
	if snap.Counters[opsmetrics.CounterBillingAlerts]["suspected_token_mismatch"] == 0 {
		t.Fatalf("expected suspected_token_mismatch ops alert metric, got %+v", snap.Counters)
	}
}

func TestAudioRangeScannerZeroDecode64KiBHeadTail(t *testing.T) {
	// Serve a >250 KiB MP4 with tail moov over an HTTP server tracking Range requests.
	mp4 := buildTestMP4WithTailMoov(48000, 18_000, 250<<10)
	var rangeHeaders []string
	mediaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rng := r.Header.Get("Range")
		rangeHeaders = append(rangeHeaders, rng)
		http.ServeContent(w, r, "audio.m4a", time.Now(), bytes.NewReader(mp4))
	}))
	defer mediaSrv.Close()

	metrics := opsmetrics.New()
	svc := New(config.BillingCheckConfig{
		Enabled:                   true,
		Workers:                   1,
		AudioDurationToleranceBps: 200,
	}, Deps{
		ChainID: "trueopen-1",
		Metrics: metrics,
	})
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Stop(context.Background()) }()

	sessionNorm := strings.Repeat("55", 32)
	taskOK := strings.Repeat("66", 32)
	var knownHash [32]byte
	knownHash[0] = 0xAB
	svc.ObserveAudioBilling(AudioVerifyJob{
		SessionID:          sessionNorm,
		TaskID:             taskOK,
		MinerReportedMS:    18_200, // Within 2% of 18,000 ms
		RemoteURI:          mediaSrv.URL + "/audio.m4a",
		ExpectedTotalBytes: int64(len(mp4)),
		KnownContentSHA256: &knownHash,
	})

	var att AttestationRecord
	var ok bool
	for i := 0; i < 100; i++ {
		if att, ok = svc.Attestation(sessionNorm, taskOK); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ok || att.BillingStatus != dispatch.BillingCheckStatusVerified || att.HoldForReview {
		t.Fatalf("expected Range-scanned tail-moov MP4 to VERIFY, got %+v", att)
	}
	// Confirmed only 2 Range requests (head + tail 64 KiB) were issued, NOT a full download!
	if len(rangeHeaders) != 2 || !strings.HasPrefix(rangeHeaders[0], "bytes=0-"+strconv.Itoa(dispatch.AudioHeadTailRangeBytes-1)) {
		t.Fatalf("expected exactly 2 64KiB Range requests, got %v", rangeHeaders)
	}

	// Inflated miner audio duration claim (45s on 18s audio) -> PENDING + SUSPECTED_MISMATCH + ops alert.
	taskBad := strings.Repeat("77", 32)
	svc.ObserveAudioBilling(AudioVerifyJob{
		SessionID:          sessionNorm,
		TaskID:             taskBad,
		MinerReportedMS:    45_000,
		RemoteURI:          mediaSrv.URL + "/audio.m4a",
		ExpectedTotalBytes: int64(len(mp4)),
		KnownContentSHA256: &knownHash,
	})
	for i := 0; i < 100; i++ {
		if att, ok = svc.Attestation(sessionNorm, taskBad); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ok || att.BillingStatus != dispatch.BillingCheckStatusPending ||
		att.BillingAnomalyClass != dispatch.BillingAnomalySuspectedMismatch ||
		att.AttestedBillingUnits != 18_000 {
		t.Fatalf("expected inflated audio duration to trigger SUSPECTED_MISMATCH (18000ms), got %+v", att)
	}
	_ = fmt.Sprintf
}
