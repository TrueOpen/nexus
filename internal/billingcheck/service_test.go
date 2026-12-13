package billingcheck

import (
	"bytes"
	"context"
	"encoding/binary"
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
}
