package billingcheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/TrueOpen/wire/dispatch"
)

// AudioVerifyJob describes one asynchronous zero-decode audio duration billing check
// (TTS audio output or ASR audio-in input; dev/C6/DESIGN.md §3.2, N-12).
type AudioVerifyJob struct {
	SessionID            string
	TaskID               string
	MinerReportedMS      uint64
	InlineBytes          []byte
	RemoteURI            string
	ExpectedTotalBytes   int64
	KnownContentSHA256   *[32]byte
}

// RangeFetcher abstracts HTTP Range / MediaCAS head+tail probing and linear frame-header
// streaming for large audio artifacts (> 8 MiB ASR input / > 2 MiB TTS output, N-12).
type RangeFetcher interface {
	FetchHeadTail(ctx context.Context, uri string, windowBytes int) (head, tail []byte, totalSize int64, err error)
	OpenStream(ctx context.Context, uri string) (io.ReadCloser, int64, error)
}

// HTTPRangeFetcher performs 64 KiB head/tail HTTP Range requests and streaming GETs.
type HTTPRangeFetcher struct {
	client *http.Client
}

// NewHTTPRangeFetcher returns an HTTPRangeFetcher using client (or a bounded 15s default client).
func NewHTTPRangeFetcher(client *http.Client) *HTTPRangeFetcher {
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	return &HTTPRangeFetcher{client: client}
}

// FetchHeadTail issues bytes=0-(windowBytes-1) and bytes=-windowBytes Range requests.
func (f *HTTPRangeFetcher) FetchHeadTail(ctx context.Context, uri string, windowBytes int) ([]byte, []byte, int64, error) {
	if windowBytes <= 0 {
		windowBytes = dispatch.AudioHeadTailRangeBytes
	}
	headReq, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, nil, 0, err
	}
	headReq.Header.Set("Range", fmt.Sprintf("bytes=0-%d", windowBytes-1))
	headResp, err := f.client.Do(headReq)
	if err != nil {
		return nil, nil, 0, err
	}
	defer func() { _ = headResp.Body.Close() }()
	if headResp.StatusCode != http.StatusPartialContent && headResp.StatusCode != http.StatusOK {
		return nil, nil, 0, fmt.Errorf("audio range head HTTP %d", headResp.StatusCode)
	}
	head, err := io.ReadAll(io.LimitReader(headResp.Body, int64(windowBytes)+1))
	if err != nil {
		return nil, nil, 0, err
	}
	if len(head) > windowBytes {
		head = head[:windowBytes]
	}
	totalSize := parseContentRangeTotal(headResp.Header.Get("Content-Range"), headResp.ContentLength, headResp.StatusCode, len(head))
	if totalSize > 0 && totalSize <= int64(len(head)) {
		return head[:totalSize], head[:totalSize], totalSize, nil
	}

	tailReq, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return head, nil, totalSize, nil
	}
	if totalSize > int64(windowBytes) {
		tailReq.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", totalSize-int64(windowBytes), totalSize-1))
	} else {
		tailReq.Header.Set("Range", fmt.Sprintf("bytes=-%d", windowBytes))
	}
	tailResp, err := f.client.Do(tailReq)
	if err != nil {
		return head, nil, totalSize, nil
	}
	defer func() { _ = tailResp.Body.Close() }()
	if tailResp.StatusCode != http.StatusPartialContent {
		return head, nil, totalSize, nil
	}
	tail, err := io.ReadAll(io.LimitReader(tailResp.Body, int64(windowBytes)))
	if err != nil {
		return head, nil, totalSize, nil
	}
	return head, tail, totalSize, nil
}

// OpenStream opens a full streaming GET reader without buffering the whole file in memory.
func (f *HTTPRangeFetcher) OpenStream(ctx context.Context, uri string) (io.ReadCloser, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := f.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, 0, fmt.Errorf("audio stream HTTP %d", resp.StatusCode)
	}
	return resp.Body, resp.ContentLength, nil
}

func parseContentRangeTotal(contentRange string, contentLen int64, status int, readLen int) int64 {
	// Format: "bytes 0-65535/12345678"
	if idx := strings.LastIndex(contentRange, "/"); idx >= 0 {
		totalStr := strings.TrimSpace(contentRange[idx+1:])
		if totalStr != "*" {
			if n, err := strconv.ParseInt(totalStr, 10, 64); err == nil && n > 0 {
				return n
			}
		}
	}
	if status == http.StatusOK {
		if contentLen > 0 {
			return contentLen
		}
		return int64(readLen)
	}
	return 0
}

// ObserveAudioBilling schedules an asynchronous zero-DSP audio container/frame duration check.
func (s *Service) ObserveAudioBilling(job AudioVerifyJob) {
	if !s.Enabled() {
		return
	}
	jobCopy := job
	if len(job.InlineBytes) > 0 {
		jobCopy.InlineBytes = append([]byte(nil), job.InlineBytes...)
	}
	select {
	case s.queue <- verifyJob{
		sessionID: normalizeID(job.SessionID),
		taskID:    normalizeID(job.TaskID),
		audioJob:  &jobCopy,
	}:
	default:
		s.recordUncoveredOnOverflow(job.SessionID, job.TaskID)
	}
}

func (s *Service) processAudioJob(job AudioVerifyJob) {
	sNorm, tNorm := normalizeID(job.SessionID), normalizeID(job.TaskID)
	taskID32, err := dispatch.ParseHexHash32(tNorm)
	if err != nil {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	scan, contentSHA, err := s.scanAudioArtifact(ctx, job)
	if err != nil {
		// Remote store unreachable -> degrade safely to PENDING + RULE_UNCOVERED without accusing miner.
		rec := &AttestationRecord{
			SessionID:              sNorm,
			TaskID:                 tNorm,
			UnitKind:               dispatch.BillingUnitAudioDurationUnits,
			BillingStatus:          dispatch.BillingCheckStatusPending,
			BillingAnomalyClass:    dispatch.BillingAnomalyRuleUncovered,
			HoldForReview:          true,
			SettlementDisposition:  SettlementDispositionHoldRuleUncoveredNoPenalty,
			AttestedBillingUnits:   job.MinerReportedMS,
			CanonicalContentSHA256: contentSHA,
			CanonicalContentHex:    "0x" + hex.EncodeToString(contentSHA[:]),
			RuleVersion:            dispatch.DefaultBillingRuleVersion,
			Reason:                 "audio_artifact_fetch_error",
			UpdatedAt:              time.Now().UTC(),
		}
		s.finalizeRecord(sNorm, tNorm, rec, "")
		return
	}

	chk, err := dispatch.CheckAudioDurationBilling(dispatch.AudioBillingVerifyInput{
		ChainID:            s.deps.ChainID,
		TaskID:             taskID32,
		MinerReportedMS:    job.MinerReportedMS,
		Scan:               scan,
		AudioContentSHA256: contentSHA,
		ToleranceBps:       s.cfg.AudioDurationToleranceBps,
	})
	if err != nil {
		return
	}

	rec := &AttestationRecord{
		SessionID:              sNorm,
		TaskID:                 tNorm,
		UnitKind:               dispatch.BillingUnitAudioDurationUnits,
		BillingStatus:          chk.Status,
		BillingAnomalyClass:    chk.AnomalyClass,
		AttestedBillingUnits:   chk.AttestedBillingUnits,
		CanonicalContentSHA256: contentSHA,
		CanonicalContentHex:    "0x" + hex.EncodeToString(contentSHA[:]),
		RuleVersion:            chk.RuleVersion,
		Reason:                 chk.Reason,
		UpdatedAt:              time.Now().UTC(),
	}
	var alertKind string
	switch chk.Status {
	case dispatch.BillingCheckStatusVerified:
		rec.HoldForReview = false
		rec.SettlementDisposition = SettlementDispositionNormal
	default:
		rec.HoldForReview = true
		if chk.AnomalyClass == dispatch.BillingAnomalySuspectedMismatch {
			rec.SettlementDisposition = SettlementDispositionHoldReferenceReview
			rec.AttestedBillingDigest = chk.AttestedBillingDigest
			rec.AttestedBillingDigestHex = "0x" + hex.EncodeToString(chk.AttestedBillingDigest[:])
			alertKind = "suspected_audio_mismatch"
		} else {
			rec.SettlementDisposition = SettlementDispositionHoldRuleUncoveredNoPenalty
		}
	}
	s.finalizeRecord(sNorm, tNorm, rec, alertKind)
}

func (s *Service) scanAudioArtifact(ctx context.Context, job AudioVerifyJob) (dispatch.AudioScanResult, [32]byte, error) {
	var contentSHA [32]byte
	if job.KnownContentSHA256 != nil {
		contentSHA = *job.KnownContentSHA256
	}
	if len(job.InlineBytes) > 0 {
		if job.KnownContentSHA256 == nil {
			contentSHA = sha256.Sum256(job.InlineBytes)
		}
		return dispatch.ScanAudioDurationBytes(job.InlineBytes), contentSHA, nil
	}
	if strings.TrimSpace(job.RemoteURI) == "" || s.deps.AudioFetcher == nil {
		return dispatch.AudioScanResult{}, contentSHA, errors.New("no inline bytes or remote audio URI")
	}

	head, tail, totalSize, err := s.deps.AudioFetcher.FetchHeadTail(ctx, job.RemoteURI, dispatch.AudioHeadTailRangeBytes)
	if err != nil {
		return dispatch.AudioScanResult{}, contentSHA, err
	}
	if totalSize <= 0 && job.ExpectedTotalBytes > 0 {
		totalSize = job.ExpectedTotalBytes
	}
	scan, _ := dispatch.ScanAudioHeadTail(head, tail, totalSize, 0)
	if scan.Reason == "requires_stream_frame_walk" || job.KnownContentSHA256 == nil {
		rc, streamSize, sErr := s.deps.AudioFetcher.OpenStream(ctx, job.RemoteURI)
		if sErr != nil {
			if scan.Recognized && scan.Reason != "requires_stream_frame_walk" && job.KnownContentSHA256 != nil {
				return scan, contentSHA, nil
			}
			return dispatch.AudioScanResult{}, contentSHA, sErr
		}
		defer func() { _ = rc.Close() }()
		if streamSize <= 0 {
			streamSize = totalSize
		}
		hasher := sha256.New()
		tee := io.TeeReader(rc, hasher)
		if scan.Reason == "requires_stream_frame_walk" {
			streamScan, _ := dispatch.ScanAudioStreamWithCap(tee, streamSize, 0)
			_, _ = io.Copy(io.Discard, tee)
			scan = streamScan
		} else {
			_, _ = io.Copy(io.Discard, tee)
		}
		if job.KnownContentSHA256 == nil {
			copy(contentSHA[:], hasher.Sum(nil))
		}
	}
	_ = bytes.Equal
	return scan, contentSHA, nil
}
