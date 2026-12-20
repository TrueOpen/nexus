package inlinemedia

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

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/sdkauth"
	"github.com/TrueOpen/nexus/internal/sdkauth/sdkauthtest"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
)

type mapAttempts map[string]attempt.Attempt

func (m mapAttempts) Current(taskID string) (attempt.Attempt, bool) {
	a, ok := m[taskID]
	return a, ok
}

type mapKeys map[string]chaincli.ServiceKeyState

func (m mapKeys) QueryCurrentServiceKey(_ context.Context, participantType, operator string) (chaincli.ServiceKeyState, error) {
	st, ok := m[participantType+"|"+operator]
	if !ok {
		return chaincli.ServiceKeyState{}, chaincli.ErrNotFound
	}
	return st, nil
}

func makeSigner(t *testing.T, seed byte) signer.Signer {
	t.Helper()
	sg, err := signer.NewFromBytes(bytes.Repeat([]byte{seed}, 32), "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	return sg
}

func TestInlineMediaRelayCutThroughStreamingAndTamperAbort(t *testing.T) {
	workerOp := makeSigner(t, 0x31).Address()
	workerService := makeSigner(t, 0x32)
	sessionNorm := strings.Repeat("a1", 32)
	taskOK := strings.Repeat("b2", 32)
	taskCorrupt := strings.Repeat("b3", 32)
	taskLarge := strings.Repeat("b4", 32)
	taskHashNorm := strings.Repeat("c5", 32)
	anchorNorm := strings.Repeat("d6", 32)
	pathSib := "0x" + strings.Repeat("e7", 32)
	var ticketHash [32]byte
	for i := range ticketHash {
		ticketHash[i] = 0x5A
	}

	attempts := mapAttempts{
		taskOK:      {SessionID: sessionNorm, TaskID: taskOK, TaskHash: taskHashNorm, Worker: workerOp, TicketHash: ticketHash, Status: attempt.Pending},
		taskCorrupt: {SessionID: sessionNorm, TaskID: taskCorrupt, TaskHash: taskHashNorm, Worker: workerOp, TicketHash: ticketHash, Status: attempt.Pending},
		taskLarge:   {SessionID: sessionNorm, TaskID: taskLarge, TaskHash: taskHashNorm, Worker: workerOp, TicketHash: ticketHash, Status: attempt.Pending},
	}
	keys := mapKeys{
		servicekey.ParticipantCortex + "|" + workerOp: {
			ParticipantType:    servicekey.ParticipantCortex,
			OperatorAddress:    workerOp,
			ServiceAddress:     workerService.Address(),
			ServicePubKey:      hex.EncodeToString(workerService.PubKeyCompressed()),
			AuthorizationNonce: 3,
			Status:             servicekey.StatusActive,
		},
	}
	metrics := opsmetrics.New()
	observedAudio := make(chan int, 4)
	user := sdkauthtest.NewUser(0x31, "trueopen")
	// signedGet downloads with a fresh per-request signature of the task's owner (Issue 7).
	signedGet := func(url, sNorm, tNorm string) (*http.Response, error) {
		sid, _ := dispatch.ParseHexHash32(sNorm)
		tid, _ := dispatch.ParseHexHash32(tNorm)
		hdr, err := user.SignHTTPRequestAuth("trueopen-1", dispatch.MethodFetchInlineMedia, "0x"+sNorm, "0x"+tNorm,
			dispatch.FetchInlineMediaBodyDigest(sid, tid), time.Now().Add(time.Minute).UnixMilli())
		if err != nil {
			return nil, err
		}
		req, _ := http.NewRequest(http.MethodGet, url, nil)
		req.Header.Set(dispatch.RequestAuthHeader, hdr)
		return http.DefaultClient.Do(req)
	}
	relay := New(config.InlineMediaConfig{
		MaxOutputBytes: dispatch.RecommendedInlineOutputMaxBytes, // 2 MiB
		RetentionTTL:   time.Minute,
	}, Deps{
		ChainID:       "trueopen-1",
		AddressPrefix: "trueopen",
		Attempts:      attempts,
		ServiceKeys:   keys,
		OnVerifiedAudio: func(_ string, _ string, _ dispatch.InlineMediaDeliveryProofV1, audio []byte) {
			observedAudio <- len(audio)
		},
		RequestAuth: RequestAuthConfig{
			Chain:       sdkauthtest.Chain{Height: 100, Keys: map[string][]byte{user.Address: user.PubKey}},
			ReplayCache: sdkauth.NewMemoryReplayCache(),
			TaskOwner: func(context.Context, string, string) (string, error) {
				return user.Address, nil
			},
		},
		Metrics: metrics,
	})

	mux := http.NewServeMux()
	mux.Handle("POST /v1/media/inline/{session_id}/{task_id}", relay.UploadHandler())
	mux.Handle("GET /v1/media/inline/{session_id}/{task_id}", relay.DownloadHandler())
	srv := httptest.NewServer(mux)
	defer srv.Close()

	signProof := func(taskNorm, mediaType string, expectedPayload []byte, sizeOverride uint64, audioMS uint64) string {
		sum := sha256.Sum256(expectedPayload)
		sz := uint64(len(expectedPayload))
		if sizeOverride > 0 {
			sz = sizeOverride
		}
		proof := dispatch.InlineMediaDeliveryProofV1{
			ChainID:                   "trueopen-1",
			SessionID:                 "0x" + sessionNorm,
			TaskID:                    "0x" + taskNorm,
			TaskHash:                  "0x" + taskHashNorm,
			DispatchTicketHash:        "0x" + hex.EncodeToString(ticketHash[:]),
			WorkerOperatorAddress:     workerOp,
			ServiceAuthorizationNonce: 3,
			MediaType:                 mediaType,
			OutputHash:                "0x" + hex.EncodeToString(sum[:]),
			OutputSizeBytes:           sz,
			WorkUnits:                 240,
			AnchorRoot:                "0x" + anchorNorm,
			OpeningSizeBytes:          2048,
			OutputFilePath:            []string{pathSib},
			MeasuredAudioDurationMS:   audioMS,
		}
		d, err := proof.SigningDigest()
		if err != nil {
			t.Fatal(err)
		}
		sig, err := workerService.SignDigest(d)
		if err != nil {
			t.Fatal(err)
		}
		proof.ServiceSignature = hex.EncodeToString(sig)
		hdr, err := dispatch.EncodeInlineMediaProofHeader(proof)
		if err != nil {
			t.Fatal(err)
		}
		return hdr
	}

	t.Run("ConcurrentGetAndSlowChunkedPost_VerifiesOnTheFlyZeroChainWait", func(t *testing.T) {
		ttsPayload := bytes.Repeat([]byte("RIFF-WAV-AUDIO-CHUNK-"), 6000) // ~126 KiB
		hdr := signProof(taskOK, "audio/wav", ttsPayload, 0, 2500)

		// Start API GET subscriber BEFORE Cortex POST starts!
		var getBody []byte
		var getStatus int
		var getVerifyTrailer string
		var getErr error
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := signedGet(srv.URL+"/v1/media/inline/0x"+sessionNorm+"/0x"+taskOK+"?wait_ms=5000", sessionNorm, taskOK)
			if err != nil {
				getErr = err
				return
			}
			defer func() { _ = resp.Body.Close() }()
			getStatus = resp.StatusCode
			getBody, getErr = io.ReadAll(resp.Body)
			getVerifyTrailer = resp.Trailer.Get(dispatch.InlineMediaVerifyTrailer)
		}()

		time.Sleep(15 * time.Millisecond)

		// Stream chunks gradually from Cortex -> Nexus via io.Pipe.
		pr, pw := io.Pipe()
		go func() {
			for off := 0; off < len(ttsPayload); off += 32 * 1024 {
				end := off + 32*1024
				if end > len(ttsPayload) {
					end = len(ttsPayload)
				}
				_, _ = pw.Write(ttsPayload[off:end])
				time.Sleep(5 * time.Millisecond)
			}
			_ = pw.Close()
		}()

		postReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/media/inline/0x"+sessionNorm+"/0x"+taskOK, pr)
		postReq.Header.Set(dispatch.InlineMediaProofHeader, hdr)
		postResp, err := http.DefaultClient.Do(postReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = postResp.Body.Close()
		if postResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 OK on valid inline POST, got %d", postResp.StatusCode)
		}

		wg.Wait()
		if getErr != nil || getStatus != http.StatusOK || !bytes.Equal(getBody, ttsPayload) {
			t.Fatalf("GET failed: status=%d len=%d want=%d err=%v", getStatus, len(getBody), len(ttsPayload), getErr)
		}
		if getVerifyTrailer != dispatch.InlineMediaVerifyStatusOK {
			t.Fatalf("expected trailer %s=ok, got %q", dispatch.InlineMediaVerifyTrailer, getVerifyTrailer)
		}
		// The observer runs after the Worker has its answer, so wait for it.
		select {
		case observedAudioBytes := <-observedAudio:
			if observedAudioBytes != len(ttsPayload) {
				t.Fatalf("expected OnVerifiedAudio callback with %d bytes, got %d", len(ttsPayload), observedAudioBytes)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("OnVerifiedAudio was not called")
		}
	})

	t.Run("CorruptedFinalByteAbortsBeforeCompletion", func(t *testing.T) {
		honestPNG := bytes.Repeat([]byte("PNG-IMAGE-DATA-"), 8000) // 120 KiB
		hdr := signProof(taskCorrupt, "image/png", honestPNG, 0, 0)
		tamperedPNG := append([]byte(nil), honestPNG...)
		tamperedPNG[len(tamperedPNG)-1] ^= 0xFF // Corrupt the very last byte!

		var getBody []byte
		var getStatus int
		var getErr error
		var getTrailer string
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := signedGet(srv.URL+"/v1/media/inline/0x"+sessionNorm+"/0x"+taskCorrupt+"?wait_ms=5000", sessionNorm, taskCorrupt)
			if err != nil {
				getErr = err
				return
			}
			defer func() { _ = resp.Body.Close() }()
			getStatus = resp.StatusCode
			getBody, getErr = io.ReadAll(resp.Body)
			getTrailer = resp.Trailer.Get(dispatch.InlineMediaVerifyTrailer)
		}()

		time.Sleep(15 * time.Millisecond)
		pr, pw := io.Pipe()
		go func() {
			_, _ = pw.Write(tamperedPNG[:64*1024])
			time.Sleep(10 * time.Millisecond)
			_, _ = pw.Write(tamperedPNG[64*1024:])
			_ = pw.Close()
		}()

		postReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/media/inline/0x"+sessionNorm+"/0x"+taskCorrupt, pr)
		postReq.Header.Set(dispatch.InlineMediaProofHeader, hdr)
		postResp, err := http.DefaultClient.Do(postReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = postResp.Body.Close()
		if postResp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 UnprocessableEntity on corrupted inline upload, got %d", postResp.StatusCode)
		}

		wg.Wait()
		// Because Relay holds back the final byte until SHA-256 verifies and aborts on mismatch,
		// GET must NEVER return 200 OK with full len(tamperedPNG) bytes or "ok" trailer!
		if getErr == nil && getStatus == http.StatusOK && (len(getBody) == len(tamperedPNG) || getTrailer == dispatch.InlineMediaVerifyStatusOK) {
			t.Fatalf("corrupted stream must abort before completion! got status=%d len=%d trailer=%q", getStatus, len(getBody), getTrailer)
		}
		// Any follow-up GET after a mid-stream digest abort immediately receives 502 DATA_OUTPUT_HASH_MISMATCH.
		followResp, fErr := signedGet(srv.URL+"/v1/media/inline/0x"+sessionNorm+"/0x"+taskCorrupt+"?wait_ms=50", sessionNorm, taskCorrupt)
		if fErr != nil {
			t.Fatal(fErr)
		}
		followBody, _ := io.ReadAll(followResp.Body)
		_ = followResp.Body.Close()
		if followResp.StatusCode != http.StatusBadGateway || !bytes.Contains(followBody, []byte("DATA_OUTPUT_HASH_MISMATCH")) {
			t.Fatalf("expected follow-up GET to return 502 DATA_OUTPUT_HASH_MISMATCH, got %d %s", followResp.StatusCode, string(followBody))
		}
	})

	t.Run("OversizeFallsBackWith413", func(t *testing.T) {
		smallDummy := []byte("header-only")
		hdr := signProof(taskLarge, "video/mp4", smallDummy, dispatch.RecommendedInlineOutputMaxBytes+100, 0)
		postReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/media/inline/0x"+sessionNorm+"/0x"+taskLarge, bytes.NewReader(smallDummy))
		postReq.Header.Set(dispatch.InlineMediaProofHeader, hdr)
		postResp, err := http.DefaultClient.Do(postReq)
		if err != nil {
			t.Fatal(err)
		}
		_ = postResp.Body.Close()
		if postResp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("expected 413 for >2MiB output, got %d", postResp.StatusCode)
		}
		snap := metrics.Snapshot()
		if snap.Counters[opsmetrics.CounterInlineMedia]["fallback_oversize"] != 1 ||
			snap.Counters[opsmetrics.CounterInlineMedia]["hash_mismatch_aborted"] != 1 ||
			snap.Counters[opsmetrics.CounterInlineMedia]["streamed_verified"] != 1 {
			t.Fatalf("unexpected inline_media metrics: %+v", snap.Counters[opsmetrics.CounterInlineMedia])
		}
	})
}
