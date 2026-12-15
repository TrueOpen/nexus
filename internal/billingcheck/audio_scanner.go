package billingcheck

import (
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

// TaskDataOutputURIPrefix routes non-inline output audio Range probes directly against
// Nexus's local taskdata.Store (64 KiB head/tail OpenRange + streaming OpenStored) without
// buffering multi-megabyte audio artifacts in memory during upload.
const TaskDataOutputURIPrefix = "taskdata://output/"

// FormatTaskDataOutputURI encodes a local taskdata OUTPUT object reference as a RemoteURI
// consumable by CompositeRangeFetcher.
func FormatTaskDataOutputURI(taskHash, sessionID, taskID, contentHash string) string {
	return TaskDataOutputURIPrefix +
		strings.TrimSpace(taskHash) + "/" +
		strings.TrimSpace(sessionID) + "/" +
		strings.TrimSpace(taskID) + "/" +
		strings.TrimSpace(contentHash)
}

func parseTaskDataOutputURI(uri string) (taskHash, sessionID, taskID, contentHash string, ok bool) {
	if !strings.HasPrefix(uri, TaskDataOutputURIPrefix) {
		return "", "", "", "", false
	}
	parts := strings.Split(strings.TrimPrefix(uri, TaskDataOutputURIPrefix), "/")
	if len(parts) != 4 || parts[0] == "" || parts[1] == "" || parts[2] == "" || parts[3] == "" {
		return "", "", "", "", false
	}
	return parts[0], parts[1], parts[2], parts[3], true
}

// AudioVerifyJob describes one asynchronous zero-decode audio duration billing check
// (TTS audio output or ASR audio-in input; dev/C6/DESIGN.md §3.2, N-12).
type AudioVerifyJob struct {
	SessionID          string
	TaskID             string
	MinerReportedMS    uint64
	InlineBytes        []byte
	RemoteURI          string
	ExpectedTotalBytes int64
	KnownContentSHA256 *[32]byte
}

// RangeFetcher abstracts HTTP Range / MediaCAS / TaskData head+tail probing and linear
// frame-header streaming for large audio artifacts (> 8 MiB ASR input / > 2 MiB TTS output, N-12).
type RangeFetcher interface {
	FetchHeadTail(ctx context.Context, uri string, windowBytes int) (head, tail []byte, totalSize int64, err error)
	OpenStream(ctx context.Context, uri string) (io.ReadCloser, int64, error)
}

// TaskDataObjectCallbacks adapts taskdata.Store's 64 KiB range and streaming readers without
// introducing a package dependency cycle.
type TaskDataObjectCallbacks struct {
	ObjectSize func(ctx context.Context, taskHash, sessionID, taskID, contentHash string) (uint64, error)
	OpenRange  func(ctx context.Context, taskHash, sessionID, taskID, contentHash string, offset, length uint64) (io.ReadCloser, error)
	OpenStream func(ctx context.Context, taskHash, sessionID, taskID, contentHash string) (io.ReadCloser, uint64, error)
}

// CompositeRangeFetcher dispatches taskdata://output/... URIs to local 64 KiB Store range reads
// and http(s):// URIs (SeaweedFS / MediaCAS / object storage) to HTTPRangeFetcher.
type CompositeRangeFetcher struct {
	httpFetcher *HTTPRangeFetcher
	taskData    TaskDataObjectCallbacks
}

// NewCompositeRangeFetcher constructs a RangeFetcher supporting both taskdata:// and http(s):// URIs.
func NewCompositeRangeFetcher(httpClient *http.Client, td TaskDataObjectCallbacks) *CompositeRangeFetcher {
	return &CompositeRangeFetcher{
		httpFetcher: NewHTTPRangeFetcher(httpClient),
		taskData:    td,
	}
}

// FetchHeadTail reads at most windowBytes (default 64 KiB) from the start and end of uri.
func (c *CompositeRangeFetcher) FetchHeadTail(ctx context.Context, uri string, windowBytes int) ([]byte, []byte, int64, error) {
	if windowBytes <= 0 {
		windowBytes = dispatch.AudioHeadTailRangeBytes
	}
	if th, sid, tid, ch, ok := parseTaskDataOutputURI(uri); ok {
		if c.taskData.ObjectSize == nil || c.taskData.OpenRange == nil {
			return nil, nil, 0, errors.New("taskdata audio range reader not configured")
		}
		sizeU64, err := c.taskData.ObjectSize(ctx, th, sid, tid, ch)
		if err != nil {
			return nil, nil, 0, err
		}
		if sizeU64 == 0 {
			return nil, nil, 0, errors.New("empty taskdata audio object")
		}
		win := uint64(windowBytes)
		headLen := win
		if sizeU64 < headLen {
			headLen = sizeU64
		}
		headRC, err := c.taskData.OpenRange(ctx, th, sid, tid, ch, 0, headLen)
		if err != nil {
			return nil, nil, 0, err
		}
		head, hErr := io.ReadAll(io.LimitReader(headRC, int64(headLen)+1))
		_ = headRC.Close()
		if hErr != nil {
			return nil, nil, 0, hErr
		}
		if sizeU64 <= headLen {
			return head, head, int64(sizeU64), nil
		}
		tailOffset := sizeU64 - win
		tailRC, err := c.taskData.OpenRange(ctx, th, sid, tid, ch, tailOffset, win)
		if err != nil {
			return head, nil, int64(sizeU64), nil
		}
		tail, tErr := io.ReadAll(io.LimitReader(tailRC, int64(win)+1))
		_ = tailRC.Close()
		if tErr != nil {
			return head, nil, int64(sizeU64), nil
		}
		return head, tail, int64(sizeU64), nil
	}
	return c.httpFetcher.FetchHeadTail(ctx, uri, windowBytes)
}

// OpenStream opens a sequential ReadCloser over uri without loading the full artifact in RAM.
func (c *CompositeRangeFetcher) OpenStream(ctx context.Context, uri string) (io.ReadCloser, int64, error) {
	if th, sid, tid, ch, ok := parseTaskDataOutputURI(uri); ok {
		if c.taskData.OpenStream == nil {
			return nil, 0, errors.New("taskdata audio stream reader not configured")
		}
		rc, sizeU64, err := c.taskData.OpenStream(ctx, th, sid, tid, ch)
		if err != nil {
			return nil, 0, err
		}
		return rc, int64(sizeU64), nil
	}
	return c.httpFetcher.OpenStream(ctx, uri)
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
	sNorm, tNorm := normalizeID(job.SessionID), normalizeID(job.TaskID)
	sh := s.shardFor(tNorm)
	sh.mu.Lock()
	st := sh.getOrCreateLocked(sNorm, tNorm)
	if strings.TrimSpace(job.RemoteURI) != "" {
		st.audioRemoteURI = job.RemoteURI
		st.audioExpectedBytes = job.ExpectedTotalBytes
		if job.KnownContentSHA256 != nil {
			cp := *job.KnownContentSHA256
			st.audioKnownSHA = &cp
		}
	}
	if job.MinerReportedMS == 0 && st.workerMetaAudioDurationMS > 0 {
		job.MinerReportedMS = st.workerMetaAudioDurationMS
	}
	sh.mu.Unlock()
	if job.MinerReportedMS == 0 {
		// No Worker-reported duration (yet): record RULE_UNCOVERED so the task is never left
		// looking unchecked and never accused; Worker metadata carrying the duration re-runs the
		// check and replaces this record.
		rec := &AttestationRecord{
			Final: true,
			SessionID:             sNorm,
			TaskID:                tNorm,
			UnitKind:              dispatch.BillingUnitAudioDurationUnits,
			BillingStatus:         dispatch.BillingCheckStatusPending,
			BillingAnomalyClass:   dispatch.BillingAnomalyRuleUncovered,
			HoldForReview:         true,
			SettlementDisposition: SettlementDispositionHoldRuleUncoveredNoPenalty,
			RuleVersion:           dispatch.DefaultBillingRuleVersion,
			Reason:                "miner_audio_duration_not_reported",
			UpdatedAt:             time.Now().UTC(),
		}
		s.finalizeRecord(sNorm, tNorm, rec, "")
		return
	}

	jobCopy := job
	if len(job.InlineBytes) > 0 {
		jobCopy.InlineBytes = append([]byte(nil), job.InlineBytes...)
	}
	select {
	case s.queue <- verifyJob{
		sessionID: sNorm,
		taskID:    tNorm,
		audioJob:  &jobCopy,
	}:
	default:
		s.recordUncoveredOnOverflow(sNorm, tNorm)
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
			Final: true,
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
		ToleranceBps:       s.AudioDurationToleranceBps(),
	})
	if err != nil {
		return
	}

	rec := &AttestationRecord{
			Final: true,
		SessionID:               sNorm,
		TaskID:                  tNorm,
		UnitKind:                dispatch.BillingUnitAudioDurationUnits,
		BillingStatus:           chk.Status,
		BillingAnomalyClass:     chk.AnomalyClass,
		AttestedBillingUnits:    chk.AttestedBillingUnits,
		MeasuredAudioDurationMS: scan.DurationMS,
		CanonicalContentSHA256:  contentSHA,
		CanonicalContentHex:     "0x" + hex.EncodeToString(contentSHA[:]),
		RuleVersion:             chk.RuleVersion,
		Reason:                  chk.Reason,
		UpdatedAt:               time.Now().UTC(),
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
	return scan, contentSHA, nil
}
