// Package billingcheck implements Nexus's asynchronous off-chain token and audio billing
// verification, hold-for-review attestation classification, and zero-chain-wait verified
// usage reporting (dev/D5/TASK.md:10-13, dev/C6/DESIGN.md §2.1-2.3, §3.2).
package billingcheck

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/hash32text"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/sdkauth"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
)

// Hold-for-review settlement dispositions (dev/D5/TASK.md:12, dev/C6/DESIGN.md §2.1 N-11).
const (
	// SettlementDispositionNormal applies when BillingStatus == VERIFIED (1):
	// verified (prompt_tokens, completion_tokens) are served immediately to API and
	// normal settlement proceeds without mandatory anomaly escalation.
	SettlementDispositionNormal = "NORMAL_SETTLEMENT"

	// SettlementDispositionHoldReferenceReview applies when BillingStatus == PENDING (2)
	// and BillingAnomalyClass == SUSPECTED_MISMATCH (1).
	SettlementDispositionHoldReferenceReview = "HOLD_FOR_REFERENCE_REVIEW"

	// SettlementDispositionHoldRuleUncoveredNoPenalty applies when BillingStatus == PENDING (2)
	// and BillingAnomalyClass == RULE_UNCOVERED (2).
	SettlementDispositionHoldRuleUncoveredNoPenalty = "HOLD_RULE_UNCOVERED_NO_PENALTY"
)

const (
	defaultWorkers            = 4
	defaultQueueSize          = 2048
	numBillingShards          = 64
	numFrameStripes           = 8
	frameStripeQueueSize      = 4096
	maxTasksPerShard          = 512 // 64 * 512 = 32,768 tasks across shards
	maxAccumulatedStreamBytes = 4 << 20
	maxWorkerMetaBytes        = 64 + 4*dispatch.MaxTokenIDCountV1 + maxAccumulatedStreamBytes
)

// AttemptLookup resolves the current dispatch attempt of a task on this Builder.
type AttemptLookup interface {
	Current(taskID string) (attempt.Attempt, bool)
}

// ServiceKeyLookup resolves a participant's active service key on chain.
type ServiceKeyLookup interface {
	QueryCurrentServiceKey(ctx context.Context, participantType, operator string) (chaincli.ServiceKeyState, error)
}

// TaskOwnerLookup resolves the canonical Bech32 owner address of (sessionID, taskID).
type TaskOwnerLookup func(ctx context.Context, sessionID, taskID string) (string, error)

// RequestAuthConfig configures per-request cryptographic RequestAuth (EIP-712 SDKRequest)
// verification on GET /v1/billing/usage/{session_id}/{task_id} queries (Issue 7).
type RequestAuthConfig struct {
	Chain                 sdkauth.Chain
	SessionKeys           sdkauth.SessionKeys
	MaxSessionGrantBlocks uint64
	ReplayCache           sdkauth.ReplayCache
	TaskOwner             TaskOwnerLookup
	Now                   func() time.Time
}

// TaskMetaInfo supplies local order metadata needed for async verification.
type TaskMetaInfo struct {
	ModelID           string
	ProfileVersion    uint32
	HasInputSizeBytes bool
	InputSizeBytes    uint64
	ImageCount        uint64
	MaxOutputTokens   uint64
	Owner             string
}

// TaskMetaLookup resolves order metadata for (sessionID, taskID).
type TaskMetaLookup func(sessionID, taskID string) (TaskMetaInfo, bool)

// AttestationRecord holds the Nexus off-chain billing verification outcome for one task.
type AttestationRecord struct {
	SessionID                string    `json:"session_id"`
	TaskID                   string    `json:"task_id"`
	UnitKind                 uint32    `json:"unit_kind"`
	BillingStatus            uint32    `json:"billing_status"`
	BillingAnomalyClass      uint32    `json:"billing_anomaly_class"`
	HoldForReview            bool      `json:"hold_for_review"`
	SettlementDisposition    string    `json:"settlement_disposition"`
	VerifiedPromptTokens     *uint64   `json:"prompt_tokens,omitempty"`
	VerifiedCompletionTokens *uint64   `json:"completion_tokens,omitempty"`
	AttestedBillingUnits     uint64    `json:"attested_billing_units"`
	MeasuredAudioDurationMS  uint64    `json:"measured_audio_duration_ms,omitempty"`
	CanonicalContentSHA256   [32]byte  `json:"-"`
	AttestedBillingDigest    [32]byte  `json:"-"`
	CanonicalContentHex      string    `json:"canonical_content_sha256"`
	AttestedBillingDigestHex string    `json:"attested_billing_digest,omitempty"`
	RuleVersion              uint32    `json:"billing_rule_version"`
	Reason                   string    `json:"reason,omitempty"`
	UpdatedAt                time.Time `json:"updated_at"`
}

// TaskBillingOutcome is the exported task-level verification outcome consumed by C6's
// BatchReceiptEntryV1 / SlowReceiptAttestationV1 filler and AnomalyTracker (Issue 3).
type TaskBillingOutcome struct {
	SessionID                string
	TaskID                   string
	UnitKind                 uint32
	BillingStatus            uint32
	BillingAnomalyClass      uint32
	HoldForReview            bool
	SettlementDisposition    string
	VerifiedPromptTokens     *uint64
	VerifiedCompletionTokens *uint64
	AttestedBillingUnits     uint64
	MeasuredAudioDurationMS  uint64
	CanonicalContentSHA256   [32]byte
	AttestedBillingDigest    [32]byte
	RuleVersion              uint32
	Reason                   string
	UpdatedAt                time.Time
}

func outcomeFromRecord(rec *AttestationRecord) TaskBillingOutcome {
	var vp, vc *uint64
	if rec.VerifiedPromptTokens != nil {
		v := *rec.VerifiedPromptTokens
		vp = &v
	}
	if rec.VerifiedCompletionTokens != nil {
		v := *rec.VerifiedCompletionTokens
		vc = &v
	}
	return TaskBillingOutcome{
		SessionID:                hash32text.FromInternal(rec.SessionID),
		TaskID:                   hash32text.FromInternal(rec.TaskID),
		UnitKind:                 rec.UnitKind,
		BillingStatus:            rec.BillingStatus,
		BillingAnomalyClass:      rec.BillingAnomalyClass,
		HoldForReview:            rec.HoldForReview,
		SettlementDisposition:    rec.SettlementDisposition,
		VerifiedPromptTokens:     vp,
		VerifiedCompletionTokens: vc,
		AttestedBillingUnits:     rec.AttestedBillingUnits,
		MeasuredAudioDurationMS:  rec.MeasuredAudioDurationMS,
		CanonicalContentSHA256:   rec.CanonicalContentSHA256,
		AttestedBillingDigest:    rec.AttestedBillingDigest,
		RuleVersion:              rec.RuleVersion,
		Reason:                   rec.Reason,
		UpdatedAt:                rec.UpdatedAt,
	}
}

// VerifiedUsageResponse is the JSON payload returned by GET /v1/billing/usage/{session_id}/{task_id}.
// Token fields are populated ONLY when BOTH prompt_tokens and completion_tokens are verified.
type VerifiedUsageResponse struct {
	SessionID             string  `json:"session_id"`
	TaskID                string  `json:"task_id"`
	Verified              bool    `json:"verified"`
	BillingStatus         uint32  `json:"billing_status"`
	BillingAnomalyClass   uint32  `json:"billing_anomaly_class"`
	HoldForReview         bool    `json:"hold_for_review"`
	SettlementDisposition string  `json:"settlement_disposition"`
	PromptTokens          *uint64 `json:"prompt_tokens,omitempty"`
	CompletionTokens      *uint64 `json:"completion_tokens,omitempty"`
	TotalTokens           *uint64 `json:"total_tokens,omitempty"`
	Reason                string  `json:"reason,omitempty"`
}

type taskBillingState struct {
	sessionID string
	taskID    string
	createdAt time.Time

	// Incremental stream state (updated asynchronously on the task's ordered frame stripe).
	sseAcc            *dispatch.CanonicalTextAccumulator
	sawSSEFrames      bool
	rawStream         []byte
	streamOverflowed  bool
	streamSegmentSpec *dispatch.SegmentParserSpecV1
	finObserved       bool

	hasObservedInputBytes bool
	inputBytes            uint64
	imageCount            uint64

	hasWorkerMeta             bool
	workerMetaPromptTokens    uint64
	workerMetaClaimedGenCount uint64
	workerMetaTokenIDs        []uint32
	workerMetaTokenIDsHash    [32]byte
	workerMetaTicketHash      string
	workerMetaSegments        *dispatch.CanonicalTextSegmentsV1
	workerMetaAudioDurationMS uint64

	audioRemoteURI     string
	audioExpectedBytes int64
	audioKnownSHA      *[32]byte

	hasReceipt           bool
	receiptClaimedTokens uint64

	hasTokenCommitment    bool
	committedInputTokens  uint64
	committedGenTokens    uint64
	committedTokensHash   [32]byte
	committedTokenIDs     []uint32

	record  *AttestationRecord
	readyCh chan struct{}
}

type billingShard struct {
	mu       sync.Mutex
	tasks    map[string]*taskBillingState
	byTaskID map[string]*taskBillingState
	order    []string
}

func (sh *billingShard) getOrCreateLocked(sNorm, tNorm string) *taskBillingState {
	k := sNorm + "|" + tNorm
	st, ok := sh.tasks[k]
	if !ok {
		if len(sh.order) >= maxTasksPerShard {
			oldest := sh.order[0]
			sh.order = sh.order[1:]
			if evicted, exists := sh.tasks[oldest]; exists {
				if sh.byTaskID[evicted.taskID] == evicted {
					delete(sh.byTaskID, evicted.taskID)
				}
				delete(sh.tasks, oldest)
			}
		}
		st = &taskBillingState{
			sessionID: sNorm,
			taskID:    tNorm,
			createdAt: time.Now(),
			sseAcc:    dispatch.NewCanonicalTextAccumulator(),
			readyCh:   make(chan struct{}),
		}
		sh.tasks[k] = st
		sh.byTaskID[tNorm] = st
		sh.order = append(sh.order, k)
	}
	return st
}

type frameEventKind uint8

const (
	frameEventChunk frameEventKind = iota + 1
	frameEventFin
	frameEventBarrier
)

type frameEvent struct {
	kind      frameEventKind
	sessionID string
	taskID    string
	chunk     []byte
	barrierCh chan struct{}
}

type verifyJob struct {
	sessionID string
	taskID    string
	audioJob  *AudioVerifyJob
}

// Deps bundles external dependencies for Service.
type Deps struct {
	ChainID       string
	AddressPrefix string
	Attempts      AttemptLookup
	ServiceKeys   ServiceKeyLookup
	TaskMeta      TaskMetaLookup
	RequestAuth   RequestAuthConfig
	APIKeys       []string
	Metrics       *opsmetrics.Registry
	AudioFetcher  RangeFetcher
	Log           *slog.Logger
}

// Service runs asynchronous off-chain billing verification and serves fast verified usage.
type Service struct {
	cfg           config.BillingCheckConfig
	deps          Deps
	log           *slog.Logger
	audioTolBps   atomic.Uint64
	startedFrames atomic.Bool

	specMu      sync.RWMutex
	specs       map[string]dispatch.BillingTemplateSpecV1
	defaultSpec *dispatch.BillingTemplateSpecV1

	shards       [numBillingShards]billingShard
	frameStripes [numFrameStripes]chan frameEvent

	subMu       sync.RWMutex
	nextSubID   uint64
	subscribers map[uint64]func(TaskBillingOutcome)

	queue   chan verifyJob
	stopCh  chan struct{}
	stopOne sync.Once
	wg      sync.WaitGroup
}

// New constructs a billing verification Service.
func New(cfg config.BillingCheckConfig, deps Deps) *Service {
	log := deps.Log
	if log == nil {
		log = slog.Default()
	}
	qSize := cfg.QueueSize
	if qSize <= 0 {
		qSize = defaultQueueSize
	}
	if deps.AudioFetcher == nil {
		deps.AudioFetcher = NewHTTPRangeFetcher(nil)
	}
	if deps.AddressPrefix == "" {
		deps.AddressPrefix = "trueopen"
	}
	if deps.RequestAuth.ReplayCache == nil {
		deps.RequestAuth.ReplayCache = sdkauth.NewMemoryReplayCache()
	}
	if deps.RequestAuth.Now == nil {
		deps.RequestAuth.Now = time.Now
	}
	s := &Service{
		cfg:         cfg,
		deps:        deps,
		log:         log,
		specs:       make(map[string]dispatch.BillingTemplateSpecV1),
		subscribers: make(map[uint64]func(TaskBillingOutcome)),
		queue:       make(chan verifyJob, qSize),
		stopCh:      make(chan struct{}),
	}
	s.audioTolBps.Store(dispatch.ClampAudioDurationToleranceBps(cfg.AudioDurationToleranceBps))
	for i := range s.shards {
		s.shards[i].tasks = make(map[string]*taskBillingState)
		s.shards[i].byTaskID = make(map[string]*taskBillingState)
	}
	for i := range s.frameStripes {
		s.frameStripes[i] = make(chan frameEvent, frameStripeQueueSize)
	}
	return s
}

// Enabled reports whether D5 billing verification is active.
func (s *Service) Enabled() bool {
	return s != nil && s.cfg.Enabled
}

// AudioStoreBaseURL returns the configured remote audio-in store base URL (if any) for ASR Range scans.
func (s *Service) AudioStoreBaseURL() string {
	if s == nil {
		return ""
	}
	return strings.TrimRight(strings.TrimSpace(s.cfg.AudioStoreBaseURL), "/")
}

// SetAudioDurationToleranceBps updates the active audio header duration tolerance (clamped to 10..2000 bps).
func (s *Service) SetAudioDurationToleranceBps(bps uint64) {
	if s == nil {
		return
	}
	s.audioTolBps.Store(dispatch.ClampAudioDurationToleranceBps(bps))
}

// AudioDurationToleranceBps returns the active clamped audio header duration tolerance (10..2000 bps).
func (s *Service) AudioDurationToleranceBps() uint64 {
	if s == nil {
		return dispatch.DefaultAudioDurationToleranceBps
	}
	return dispatch.ClampAudioDurationToleranceBps(s.audioTolBps.Load())
}

// LoadTemplateSpecsFromDir loads all *.json BillingTemplateSpecV1 (and referenced HuggingFace
// tokenizer.json vocabularies) from dir and registers them on Service.
func (s *Service) LoadTemplateSpecsFromDir(dir string) (int, error) {
	if s == nil || strings.TrimSpace(dir) == "" {
		return 0, nil
	}
	loaded, err := dispatch.LoadBillingTemplateSpecsFromDir(dir)
	if err != nil {
		return 0, err
	}
	for _, item := range loaded {
		if item.ModelID == "*" || strings.EqualFold(item.ModelID, "default") {
			cp := item.Spec
			s.SetDefaultTemplateSpec(&cp)
			continue
		}
		s.RegisterTemplateSpec(item.ModelID, item.ProfileVersion, item.Spec)
	}
	return len(loaded), nil
}

// Start launches the async frame-accumulator stripes and verification worker goroutines.
func (s *Service) Start(_ context.Context) error {
	if !s.Enabled() {
		return nil
	}
	if s.startedFrames.CompareAndSwap(false, true) {
		for i := 0; i < numFrameStripes; i++ {
			ch := s.frameStripes[i]
			s.wg.Add(1)
			go func(stripeCh <-chan frameEvent) {
				defer s.wg.Done()
				for {
					select {
					case <-s.stopCh:
						return
					case ev := <-stripeCh:
						s.handleFrameEvent(ev)
					}
				}
			}(ch)
		}
	}
	workers := s.cfg.Workers
	if workers <= 0 {
		workers = defaultWorkers
	}
	for i := 0; i < workers; i++ {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			for {
				select {
				case <-s.stopCh:
					return
				case job := <-s.queue:
					if job.audioJob != nil {
						s.processAudioJob(*job.audioJob)
					} else {
						s.processTextJob(job.sessionID, job.taskID)
					}
				}
			}
		}()
	}
	return nil
}

// Stop terminates the background worker pool cleanly.
func (s *Service) Stop(_ context.Context) error {
	if s == nil {
		return nil
	}
	s.stopOne.Do(func() {
		close(s.stopCh)
	})
	s.wg.Wait()
	return nil
}

func shardIndexForTask(tNorm string) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(tNorm))
	return h.Sum32() % numBillingShards
}

func (s *Service) shardFor(tNorm string) *billingShard {
	return &s.shards[shardIndexForTask(tNorm)]
}

func (s *Service) frameStripeFor(tNorm string) chan frameEvent {
	return s.frameStripes[shardIndexForTask(tNorm)%numFrameStripes]
}

func profileKey(modelID string, profileVersion uint32) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(modelID), "0x")) + "@" + strconv.FormatUint(uint64(profileVersion), 10)
}

// RegisterTemplateSpec registers a deterministic BPE vocabulary and template spec for a model profile.
func (s *Service) RegisterTemplateSpec(modelID string, profileVersion uint32, spec dispatch.BillingTemplateSpecV1) {
	if s == nil {
		return
	}
	s.specMu.Lock()
	s.specs[profileKey(modelID, profileVersion)] = spec
	s.specMu.Unlock()
}

// SetDefaultTemplateSpec sets a fallback template spec when no per-profile spec is registered.
func (s *Service) SetDefaultTemplateSpec(spec *dispatch.BillingTemplateSpecV1) {
	if s == nil {
		return
	}
	s.specMu.Lock()
	s.defaultSpec = spec
	s.specMu.Unlock()
}

func (s *Service) lookupSpec(modelID string, profileVersion uint32) *dispatch.BillingTemplateSpecV1 {
	s.specMu.RLock()
	defer s.specMu.RUnlock()
	if spec, ok := s.specs[profileKey(modelID, profileVersion)]; ok {
		cp := spec
		return &cp
	}
	if s.defaultSpec != nil {
		cp := *s.defaultSpec
		return &cp
	}
	return nil
}

func normalizeID(raw string) string {
	if norm, ok := hash32text.ToInternal(raw); ok {
		return norm
	}
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(raw), "0x"))
}

// ObserveOrderInput records the canonical order input byte size at OpenTask intake.
func (s *Service) ObserveOrderInput(sessionID, taskID string, inputSizeBytes uint64) {
	s.ObserveOrderInputWithImages(sessionID, taskID, inputSizeBytes, 0)
}

// ObserveOrderInputWithImages records the canonical order input byte size and VLM multimodal
// image count at OpenTask intake (Issue 5).
func (s *Service) ObserveOrderInputWithImages(sessionID, taskID string, inputSizeBytes, imageCount uint64) {
	if !s.Enabled() {
		return
	}
	sNorm, tNorm := normalizeID(sessionID), normalizeID(taskID)
	sh := s.shardFor(tNorm)
	sh.mu.Lock()
	st := sh.getOrCreateLocked(sNorm, tNorm)
	st.hasObservedInputBytes = true
	st.inputBytes = inputSizeBytes
	if imageCount > st.imageCount {
		st.imageCount = imageCount
	}
	sh.mu.Unlock()
}

// CountMultimodalImagesJSON counts multimodal image entries in a canonical OpenAI-compatible
// chat/responses request JSON payload (e.g., {"type":"image_url"}, {"type":"input_image"},
// or top-level "images":[...]).
func CountMultimodalImagesJSON(raw []byte) uint64 {
	if len(raw) == 0 || (!bytes.Contains(raw, []byte("image")) && !bytes.Contains(raw, []byte("data:image/"))) {
		return 0
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return 0
	}
	return countImagesValue(doc)
}

func countImagesValue(v any) uint64 {
	switch val := v.(type) {
	case map[string]any:
		var count uint64
		if typ, ok := val["type"].(string); ok {
			switch strings.ToLower(strings.TrimSpace(typ)) {
			case "image_url", "input_image", "image":
				return 1
			}
		}
		if imgs, ok := val["images"].([]any); ok {
			count += uint64(len(imgs))
		}
		for k, child := range val {
			if k == "images" {
				continue
			}
			count += countImagesValue(child)
		}
		return count
	case []any:
		var count uint64
		for _, item := range val {
			count += countImagesValue(item)
		}
		return count
	default:
		return 0
	}
}

// ObserveOutputStreamSpec records the optional reasoning/tool-call segment parser specification
// declared on UploadTaskOutputStream headers.
func (s *Service) ObserveOutputStreamSpec(sessionID, taskID string, spec dispatch.SegmentParserSpecV1) {
	if !s.Enabled() || spec == (dispatch.SegmentParserSpecV1{}) {
		return
	}
	sNorm, tNorm := normalizeID(sessionID), normalizeID(taskID)
	sh := s.shardFor(tNorm)
	sh.mu.Lock()
	st := sh.getOrCreateLocked(sNorm, tNorm)
	cp := spec
	st.streamSegmentSpec = &cp
	sh.mu.Unlock()
}

// ObserveOutputChunk dispatches a frame copy to the task's ordered async stripe channel with
// zero mutex acquisition on the stream-forwarding hot path (Issue 9).
func (s *Service) ObserveOutputChunk(sessionID, taskID string, rawChunk []byte) {
	if !s.Enabled() || len(rawChunk) == 0 {
		return
	}
	sNorm, tNorm := normalizeID(sessionID), normalizeID(taskID)
	cp := make([]byte, len(rawChunk))
	copy(cp, rawChunk)
	ev := frameEvent{
		kind:      frameEventChunk,
		sessionID: sNorm,
		taskID:    tNorm,
		chunk:     cp,
	}
	if !s.startedFrames.Load() {
		// Synchronous fallback when unit tests invoke ObserveOutputChunk without calling Start.
		s.handleFrameEvent(ev)
		return
	}
	select {
	case s.frameStripeFor(tNorm) <- ev:
	default:
		sh := s.shardFor(tNorm)
		sh.mu.Lock()
		st := sh.getOrCreateLocked(sNorm, tNorm)
		st.streamOverflowed = true
		sh.mu.Unlock()
	}
}

// ObserveOutputFin records stream completion on the same ordered stripe as ObserveOutputChunk
// so all prior chunks are accumulated before verification runs.
func (s *Service) ObserveOutputFin(sessionID, taskID string) {
	if !s.Enabled() {
		return
	}
	sNorm, tNorm := normalizeID(sessionID), normalizeID(taskID)
	ev := frameEvent{
		kind:      frameEventFin,
		sessionID: sNorm,
		taskID:    tNorm,
	}
	if !s.startedFrames.Load() {
		s.handleFrameEvent(ev)
		return
	}
	select {
	case s.frameStripeFor(tNorm) <- ev:
	default:
		s.handleFrameEvent(ev)
	}
}

func (s *Service) flushStripeForTask(tNorm string) {
	if !s.startedFrames.Load() {
		return
	}
	done := make(chan struct{})
	select {
	case s.frameStripeFor(tNorm) <- frameEvent{kind: frameEventBarrier, taskID: tNorm, barrierCh: done}:
		select {
		case <-done:
		case <-s.stopCh:
		}
	default:
	}
}

func (s *Service) handleFrameEvent(ev frameEvent) {
	switch ev.kind {
	case frameEventBarrier:
		if ev.barrierCh != nil {
			close(ev.barrierCh)
		}
	case frameEventChunk:
		sh := s.shardFor(ev.taskID)
		sh.mu.Lock()
		st := sh.getOrCreateLocked(ev.sessionID, ev.taskID)
		if !st.streamOverflowed {
			if appendSSEChunk(st.sseAcc, ev.chunk) {
				st.sawSSEFrames = true
			} else if len(st.rawStream)+len(ev.chunk) <= maxAccumulatedStreamBytes {
				st.rawStream = append(st.rawStream, ev.chunk...)
			} else {
				st.streamOverflowed = true
				st.rawStream = nil
			}
		}
		sh.mu.Unlock()
	case frameEventFin:
		sh := s.shardFor(ev.taskID)
		sh.mu.Lock()
		st := sh.getOrCreateLocked(ev.sessionID, ev.taskID)
		st.finObserved = true
		readyToVerify := st.hasWorkerMeta || st.hasReceipt || st.hasTokenCommitment
		sh.mu.Unlock()
		if readyToVerify {
			s.enqueueTextVerify(ev.sessionID, ev.taskID)
		}
	}
}

// appendSSEChunk parses OpenAI SSE `data: {...}` deltas into acc and returns true when raw
// was SSE-framed, or false when raw is unframed model token text.
func appendSSEChunk(acc *dispatch.CanonicalTextAccumulator, raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	if !bytes.HasPrefix(trimmed, []byte("data:")) {
		return false
	}
	parsedAny := false
	for _, line := range bytes.Split(raw, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if !bytes.HasPrefix(line, []byte("data:")) {
			return false
		}
		payload := bytes.TrimSpace(bytes.TrimPrefix(line, []byte("data:")))
		if bytes.Equal(payload, []byte("[DONE]")) {
			parsedAny = true
			continue
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
					ToolCalls        []struct {
						Index    uint32 `json:"index"`
						ID       string `json:"id"`
						Type     string `json:"type"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(payload, &chunk); err != nil || len(chunk.Choices) == 0 {
			return false
		}
		parsedAny = true
		for _, ch := range chunk.Choices {
			if ch.Delta.Content != "" {
				acc.AppendVisible([]byte(ch.Delta.Content))
			}
			if ch.Delta.ReasoningContent != "" {
				acc.AppendReasoning([]byte(ch.Delta.ReasoningContent))
			}
			for _, tc := range ch.Delta.ToolCalls {
				acc.AppendToolCallDelta(tc.Index, tc.ID, tc.Type, tc.Function.Name, []byte(tc.Function.Arguments))
			}
		}
	}
	return parsedAny
}

// ObserveInferReceiptSubmission captures off-chain headers attached to SubmitInferReceipt
// and cross-checks against any earlier pre-chain WorkerBillingMetadataProofV1.
func (s *Service) ObserveInferReceiptSubmission(
	sessionID, taskID string,
	claimedGeneratedTokens uint64,
	promptTokens *uint64,
	inlineTokenIDs []uint32,
	segments ...*dispatch.CanonicalTextSegmentsV1,
) {
	if !s.Enabled() {
		return
	}
	sNorm, tNorm := normalizeID(sessionID), normalizeID(taskID)
	var optSeg *dispatch.CanonicalTextSegmentsV1
	if len(segments) > 0 && segments[0] != nil {
		cp := *segments[0]
		optSeg = &cp
	}
	sh := s.shardFor(tNorm)
	sh.mu.Lock()
	st := sh.getOrCreateLocked(sNorm, tNorm)
	st.hasReceipt = true
	st.receiptClaimedTokens = claimedGeneratedTokens
	if optSeg != nil && st.workerMetaSegments == nil {
		st.workerMetaSegments = optSeg
	}
	if !st.hasWorkerMeta && (promptTokens != nil || len(inlineTokenIDs) > 0) {
		st.hasWorkerMeta = true
		if promptTokens != nil {
			st.workerMetaPromptTokens = *promptTokens
		}
		st.workerMetaClaimedGenCount = claimedGeneratedTokens
		if len(inlineTokenIDs) > 0 {
			st.workerMetaTokenIDs = append([]uint32(nil), inlineTokenIDs...)
			if h, err := dispatch.GeneratedTokenIDsHash(inlineTokenIDs); err == nil {
				st.workerMetaTokenIDsHash = h
			}
		}
	}
	sh.mu.Unlock()
	s.enqueueTextVerify(sNorm, tNorm)
}

// ObserveTokenCommitment cross-checks finalized WorkerTokenCommitmentV1.generated_token_ids_hash
// against the Worker's off-chain token sequence.
func (s *Service) ObserveTokenCommitment(sessionID, taskID string, generatedTokenIDsHash [32]byte) {
	s.ObserveVerifiedWorkerTokenBundle(sessionID, taskID, 0, 0, generatedTokenIDsHash, nil)
}

// ObserveVerifiedWorkerTokenBundle is invoked from taskdata.Service.FinalizeTaskResult when a
// WORKER_TOKEN_OPENING bundle verifies against InferReceiptV3 (Issue 3 production call site).
func (s *Service) ObserveVerifiedWorkerTokenBundle(
	sessionID, taskID string,
	inputTokenCount, generatedTokenCount uint64,
	generatedTokenIDsHash [32]byte,
	generatedTokenIDs []uint32,
) {
	if !s.Enabled() {
		return
	}
	sNorm, tNorm := normalizeID(sessionID), normalizeID(taskID)
	sh := s.shardFor(tNorm)
	sh.mu.Lock()
	st := sh.getOrCreateLocked(sNorm, tNorm)
	st.hasTokenCommitment = true
	st.committedTokensHash = generatedTokenIDsHash
	if inputTokenCount > 0 {
		st.committedInputTokens = inputTokenCount
	}
	if generatedTokenCount > 0 {
		st.committedGenTokens = generatedTokenCount
	}
	if len(generatedTokenIDs) > 0 {
		st.committedTokenIDs = append([]uint32(nil), generatedTokenIDs...)
		if !st.hasWorkerMeta {
			st.hasWorkerMeta = true
			st.workerMetaPromptTokens = inputTokenCount
			st.workerMetaClaimedGenCount = generatedTokenCount
			st.workerMetaTokenIDs = append([]uint32(nil), generatedTokenIDs...)
			st.workerMetaTokenIDsHash = generatedTokenIDsHash
		}
	}
	shouldVerify := st.hasWorkerMeta || st.hasReceipt
	sh.mu.Unlock()
	if shouldVerify {
		s.enqueueTextVerify(sNorm, tNorm)
	}
}

func (s *Service) enqueueTextVerify(sNorm, tNorm string) {
	select {
	case s.queue <- verifyJob{sessionID: sNorm, taskID: tNorm}:
	default:
		s.recordUncoveredOnOverflow(sNorm, tNorm)
	}
}

func (s *Service) recordUncoveredOnOverflow(sessionID, taskID string) {
	sNorm, tNorm := normalizeID(sessionID), normalizeID(taskID)
	sh := s.shardFor(tNorm)
	sh.mu.Lock()
	st := sh.getOrCreateLocked(sNorm, tNorm)
	if st.record != nil {
		sh.mu.Unlock()
		return
	}
	contentDigest := st.sseAcc.Digest()
	if !st.sawSSEFrames && len(st.rawStream) > 0 {
		contentDigest = dispatch.CanonicalTextContentSHA256(st.rawStream, nil, nil)
	}
	rec := &AttestationRecord{
		SessionID:              st.sessionID,
		TaskID:                 st.taskID,
		UnitKind:               dispatch.BillingUnitTextOutputTokens,
		BillingStatus:          dispatch.BillingCheckStatusPending,
		BillingAnomalyClass:    dispatch.BillingAnomalyRuleUncovered,
		HoldForReview:          true,
		SettlementDisposition:  SettlementDispositionHoldRuleUncoveredNoPenalty,
		AttestedBillingUnits:   st.workerMetaClaimedGenCount,
		CanonicalContentSHA256: contentDigest,
		CanonicalContentHex:    "0x" + hex.EncodeToString(contentDigest[:]),
		RuleVersion:            dispatch.DefaultBillingRuleVersion,
		Reason:                 "billing_check_queue_overflow",
		UpdatedAt:              time.Now().UTC(),
	}
	storeRecordLocked(st, rec)
	outcome := outcomeFromRecord(rec)
	sh.mu.Unlock()

	s.deps.Metrics.Inc(opsmetrics.CounterBillingChecks, "pending_rule_uncovered")
	s.notifySubscribers(outcome)
}

func storeRecordLocked(st *taskBillingState, rec *AttestationRecord) {
	wasNil := st.record == nil
	st.record = rec
	if wasNil {
		close(st.readyCh)
	}
}

func (s *Service) processTextJob(sNorm, tNorm string) {
	s.flushStripeForTask(tNorm)

	sh := s.shardFor(tNorm)
	sh.mu.Lock()
	st, ok := sh.tasks[sNorm+"|"+tNorm]
	if !ok {
		sh.mu.Unlock()
		return
	}
	sawSSE := st.sawSSEFrames
	var sseVisible, sseReasoning []byte
	var sseTools []dispatch.CanonicalToolCall
	if sawSSE {
		sseVisible = append([]byte(nil), st.sseAcc.VisibleBytes()...)
		sseReasoning = append([]byte(nil), st.sseAcc.ReasoningBytes()...)
		sseTools = st.sseAcc.ToolCalls()
	}
	rawStream := append([]byte(nil), st.rawStream...)
	streamOverflowed := st.streamOverflowed
	var streamSpec *dispatch.SegmentParserSpecV1
	if st.streamSegmentSpec != nil {
		cp := *st.streamSegmentSpec
		streamSpec = &cp
	}
	var workerSegments *dispatch.CanonicalTextSegmentsV1
	if st.workerMetaSegments != nil {
		cp := *st.workerMetaSegments
		workerSegments = &cp
	}

	hasInputBytes := st.hasObservedInputBytes
	inputBytes := st.inputBytes
	imageCount := st.imageCount
	hasMeta := st.hasWorkerMeta
	promptTokens := st.workerMetaPromptTokens
	claimedGen := st.workerMetaClaimedGenCount
	if st.hasReceipt {
		claimedGen = st.receiptClaimedTokens
	} else if !hasMeta && st.committedGenTokens > 0 {
		claimedGen = st.committedGenTokens
	}
	equivocatedCount := st.hasWorkerMeta && st.hasReceipt && st.workerMetaClaimedGenCount != st.receiptClaimedTokens
	ids := append([]uint32(nil), st.workerMetaTokenIDs...)
	if len(ids) == 0 && len(st.committedTokenIDs) > 0 {
		ids = append([]uint32(nil), st.committedTokenIDs...)
	}
	var expectedHash *[32]byte
	if st.hasTokenCommitment {
		cp := st.committedTokensHash
		expectedHash = &cp
	} else if st.workerMetaTokenIDsHash != ([32]byte{}) {
		cp := st.workerMetaTokenIDsHash
		expectedHash = &cp
	}
	sh.mu.Unlock()

	var meta TaskMetaInfo
	if s.deps.TaskMeta != nil {
		if m, found := s.deps.TaskMeta(sNorm, tNorm); found {
			meta = m
			if !hasInputBytes && m.HasInputSizeBytes {
				hasInputBytes = true
				inputBytes = m.InputSizeBytes
			}
			if imageCount == 0 && m.ImageCount > 0 {
				imageCount = m.ImageCount
			}
		}
	}

	taskID32, err := dispatch.ParseHexHash32(tNorm)
	if err != nil {
		return
	}
	spec := s.lookupSpec(meta.ModelID, meta.ProfileVersion)
	if spec != nil && spec.MaxOutputTokens == 0 && meta.MaxOutputTokens > 0 {
		spec.MaxOutputTokens = meta.MaxOutputTokens
	}

	var rec AttestationRecord
	rec.SessionID = sNorm
	rec.TaskID = tNorm
	rec.UnitKind = dispatch.BillingUnitTextOutputTokens
	rec.UpdatedAt = time.Now().UTC()

	if streamOverflowed {
		contentHash := dispatch.CanonicalTextContentSHA256(nil, nil, nil)
		rec.BillingStatus = dispatch.BillingCheckStatusPending
		rec.BillingAnomalyClass = dispatch.BillingAnomalyRuleUncovered
		rec.HoldForReview = true
		rec.SettlementDisposition = SettlementDispositionHoldRuleUncoveredNoPenalty
		rec.AttestedBillingUnits = claimedGen
		rec.CanonicalContentSHA256 = contentHash
		rec.CanonicalContentHex = "0x" + hex.EncodeToString(contentHash[:])
		rec.RuleVersion = dispatch.DefaultBillingRuleVersion
		rec.Reason = "stream_accumulator_cap_exceeded"
		s.finalizeRecord(sNorm, tNorm, &rec, "")
		return
	}

	// Resolve 3-segment canonical output (visible, reasoning, tool_calls) from streamed bytes
	// and cross-check against any Worker-supplied 3-segment metadata so Workers cannot equivocate.
	var (
		visible            []byte
		reasoning          []byte
		tools              []dispatch.CanonicalToolCall
		segmentUncovered   string
		segmentEquivocated bool
	)
	switch {
	case sawSSE:
		visible, reasoning, tools = sseVisible, sseReasoning, sseTools
	case len(rawStream) > 0:
		splitSpec := buildSplitSpec(spec, streamSpec)
		seg, uncovered := dispatch.SplitCanonicalTextSegments(rawStream, &splitSpec)
		if uncovered != "" {
			segmentUncovered = uncovered
		}
		visible, reasoning, tools = seg.VisibleUTF8, seg.ReasoningUTF8, seg.ToolCalls
		if workerSegments != nil && segmentUncovered == "" {
			streamDigest := dispatch.CanonicalTextContentSHA256(visible, reasoning, tools)
			workerDigest := dispatch.CanonicalTextContentSHA256(workerSegments.VisibleUTF8, workerSegments.ReasoningUTF8, workerSegments.ToolCalls)
			if streamDigest != workerDigest {
				// If Nexus lacked parser metadata on the raw stream while the Worker provided an explicit
				// 3-segment split whose concatenation still matches the profile's tokens, check if Nexus had
				// no parser configured; otherwise flag equivocation.
				if splitSpec.ReasoningParser == "" && !splitSpec.StartsInReasoningBlock && len(splitSpec.ReasoningOpenTag) == 0 && splitSpec.ToolCallParser == "" {
					visible, reasoning, tools = workerSegments.VisibleUTF8, workerSegments.ReasoningUTF8, workerSegments.ToolCalls
				} else {
					segmentEquivocated = true
				}
			}
		}
	case workerSegments != nil:
		visible, reasoning, tools = workerSegments.VisibleUTF8, workerSegments.ReasoningUTF8, workerSegments.ToolCalls
	}

	if equivocatedCount || segmentEquivocated {
		reason := "worker_prechain_receipt_token_count_equivocation"
		if segmentEquivocated {
			reason = "worker_stream_vs_metadata_segment_equivocation"
		}
		contentHash := dispatch.CanonicalTextContentSHA256(visible, reasoning, tools)
		attDigest, _ := dispatch.AttestedBillingDigest(
			dispatch.BillingCheckStatusPending,
			dispatch.BillingAnomalySuspectedMismatch,
			s.deps.ChainID,
			taskID32,
			dispatch.BillingUnitTextOutputTokens,
			uint64(len(ids)),
			contentHash,
			dispatch.DefaultBillingRuleVersion,
		)
		rec.BillingStatus = dispatch.BillingCheckStatusPending
		rec.BillingAnomalyClass = dispatch.BillingAnomalySuspectedMismatch
		rec.HoldForReview = true
		rec.SettlementDisposition = SettlementDispositionHoldReferenceReview
		rec.AttestedBillingUnits = uint64(len(ids))
		rec.CanonicalContentSHA256 = contentHash
		rec.AttestedBillingDigest = attDigest
		rec.CanonicalContentHex = "0x" + hex.EncodeToString(contentHash[:])
		rec.AttestedBillingDigestHex = "0x" + hex.EncodeToString(attDigest[:])
		rec.RuleVersion = dispatch.DefaultBillingRuleVersion
		rec.Reason = reason
		s.finalizeRecord(sNorm, tNorm, &rec, "suspected_token_mismatch")
		return
	}

	if segmentUncovered != "" {
		contentHash := dispatch.CanonicalTextContentSHA256(visible, reasoning, tools)
		rec.BillingStatus = dispatch.BillingCheckStatusPending
		rec.BillingAnomalyClass = dispatch.BillingAnomalyRuleUncovered
		rec.HoldForReview = true
		rec.SettlementDisposition = SettlementDispositionHoldRuleUncoveredNoPenalty
		rec.AttestedBillingUnits = claimedGen
		rec.CanonicalContentSHA256 = contentHash
		rec.CanonicalContentHex = "0x" + hex.EncodeToString(contentHash[:])
		rec.RuleVersion = dispatch.DefaultBillingRuleVersion
		rec.Reason = segmentUncovered
		s.finalizeRecord(sNorm, tNorm, &rec, "")
		return
	}

	textRes, err := dispatch.VerifyTextTokenBilling(dispatch.TextBillingVerifyInput{
		ChainID:                 s.deps.ChainID,
		TaskID:                  taskID32,
		ClaimedCompletionTokens: claimedGen,
		GeneratedTokenIDs:       ids,
		ExpectedTokenIDsHash:    expectedHash,
		VisibleUTF8:             visible,
		ReasoningUTF8:           reasoning,
		ToolCalls:               tools,
		Spec:                    spec,
	})
	if err != nil {
		s.log.Warn("billingcheck: text verification internal error", "task_id", tNorm, "err", err)
		return
	}

	rec.CanonicalContentSHA256 = textRes.CanonicalContentSHA256
	rec.CanonicalContentHex = "0x" + hex.EncodeToString(textRes.CanonicalContentSHA256[:])
	rec.RuleVersion = textRes.RuleVersion
	rec.AttestedBillingUnits = textRes.AttestedBillingUnits

	var maxTokensPerImage uint64
	if spec != nil && spec.MaxTokensPerImage > 0 {
		maxTokensPerImage = spec.MaxTokensPerImage
	}
	promptRes := dispatch.PromptTokensCheckResult{
		Verified:     false,
		Status:       dispatch.BillingCheckStatusPending,
		AnomalyClass: dispatch.BillingAnomalyRuleUncovered,
		Reason:       "missing_worker_prompt_tokens",
	}
	if hasMeta {
		promptRes = dispatch.CheckPromptTokensUpperBoundWithOptions(dispatch.PromptTokensUpperBoundInput{
			ReportedPromptTokens:    promptTokens,
			HasCanonicalPromptBytes: hasInputBytes,
			CanonicalPromptBytes:    inputBytes,
			TemplateOverheadTokens:  s.cfg.PromptTemplateOverheadTokens,
			ImageCount:              imageCount,
			MaxTokensPerImage:       maxTokensPerImage,
		})
	}

	switch {
	case textRes.Status == dispatch.BillingCheckStatusVerified && hasMeta && promptRes.Verified:
		pCopy := promptRes.VerifiedPromptTokens
		cCopy := textRes.VerifiedCompletionTokens
		rec.BillingStatus = dispatch.BillingCheckStatusVerified
		rec.BillingAnomalyClass = dispatch.BillingAnomalyUnspecified
		rec.HoldForReview = false
		rec.SettlementDisposition = SettlementDispositionNormal
		rec.VerifiedPromptTokens = &pCopy
		rec.VerifiedCompletionTokens = &cCopy
		s.finalizeRecord(sNorm, tNorm, &rec, "")

	case textRes.AnomalyClass == dispatch.BillingAnomalySuspectedMismatch:
		rec.BillingStatus = dispatch.BillingCheckStatusPending
		rec.BillingAnomalyClass = dispatch.BillingAnomalySuspectedMismatch
		rec.HoldForReview = true
		rec.SettlementDisposition = SettlementDispositionHoldReferenceReview
		rec.AttestedBillingDigest = textRes.AttestedBillingDigest
		rec.AttestedBillingDigestHex = "0x" + hex.EncodeToString(textRes.AttestedBillingDigest[:])
		rec.Reason = textRes.Reason
		s.finalizeRecord(sNorm, tNorm, &rec, "suspected_token_mismatch")

	case hasMeta && !promptRes.Verified && promptRes.AnomalyClass == dispatch.BillingAnomalySuspectedMismatch:
		// Output tokens decoded cleanly (or uncovered), and observed prompt_tokens exceeded deterministic byte + VLM upper bound.
		attDigest, _ := dispatch.AttestedBillingDigest(
			dispatch.BillingCheckStatusPending,
			dispatch.BillingAnomalySuspectedMismatch,
			s.deps.ChainID,
			taskID32,
			dispatch.BillingUnitTextOutputTokens,
			textRes.AttestedBillingUnits,
			textRes.CanonicalContentSHA256,
			textRes.RuleVersion,
		)
		rec.BillingStatus = dispatch.BillingCheckStatusPending
		rec.BillingAnomalyClass = dispatch.BillingAnomalySuspectedMismatch
		rec.HoldForReview = true
		rec.SettlementDisposition = SettlementDispositionHoldReferenceReview
		rec.AttestedBillingDigest = attDigest
		rec.AttestedBillingDigestHex = "0x" + hex.EncodeToString(attDigest[:])
		rec.Reason = promptRes.Reason
		s.finalizeRecord(sNorm, tNorm, &rec, "suspected_prompt_mismatch")

	default:
		// RULE_UNCOVERED (e.g., missing template spec, uncovered tool-call/reasoning template,
		// missing observed input bytes after restart, or missing off-chain metadata):
		// hold for review without penalty or accusation digest.
		reason := textRes.Reason
		if reason == "" && hasMeta && !promptRes.Verified {
			reason = promptRes.Reason
		}
		rec.BillingStatus = dispatch.BillingCheckStatusPending
		rec.BillingAnomalyClass = dispatch.BillingAnomalyRuleUncovered
		rec.HoldForReview = true
		rec.SettlementDisposition = SettlementDispositionHoldRuleUncoveredNoPenalty
		rec.Reason = reason
		s.finalizeRecord(sNorm, tNorm, &rec, "")
	}
}

func buildSplitSpec(spec *dispatch.BillingTemplateSpecV1, streamSpec *dispatch.SegmentParserSpecV1) dispatch.BillingTemplateSpecV1 {
	var out dispatch.BillingTemplateSpecV1
	if spec != nil {
		out = *spec
	}
	if streamSpec != nil {
		if out.ReasoningParser == "" && streamSpec.ReasoningParser != "" {
			out.ReasoningParser = streamSpec.ReasoningParser
		}
		if !out.StartsInReasoningBlock && streamSpec.StartsInReasoningBlock {
			out.StartsInReasoningBlock = true
		}
		if len(out.ReasoningOpenTag) == 0 && streamSpec.ReasoningOpenTag != "" {
			out.ReasoningOpenTag = []byte(streamSpec.ReasoningOpenTag)
		}
		if len(out.ReasoningCloseTag) == 0 && streamSpec.ReasoningCloseTag != "" {
			out.ReasoningCloseTag = []byte(streamSpec.ReasoningCloseTag)
		}
		if out.ToolCallParser == "" && streamSpec.ToolCallParser != "" {
			out.ToolCallParser = streamSpec.ToolCallParser
		}
	}
	return out
}

func (s *Service) finalizeRecord(sNorm, tNorm string, rec *AttestationRecord, alertKind string) {
	sh := s.shardFor(tNorm)
	sh.mu.Lock()
	st := sh.getOrCreateLocked(sNorm, tNorm)
	storeRecordLocked(st, rec)
	outcome := outcomeFromRecord(rec)
	sh.mu.Unlock()

	switch rec.BillingStatus {
	case dispatch.BillingCheckStatusVerified:
		s.deps.Metrics.Inc(opsmetrics.CounterBillingChecks, "verified")
	case dispatch.BillingCheckStatusPending:
		if rec.BillingAnomalyClass == dispatch.BillingAnomalySuspectedMismatch {
			s.deps.Metrics.Inc(opsmetrics.CounterBillingChecks, "pending_suspected_mismatch")
			if alertKind != "" {
				s.deps.Metrics.Inc(opsmetrics.CounterBillingAlerts, alertKind)
			}
			s.log.Warn("billing_anomaly_suspected_mismatch: task held for mandatory C6 reference review",
				"session_id", sNorm,
				"task_id", tNorm,
				"unit_kind", rec.UnitKind,
				"attested_billing_units", rec.AttestedBillingUnits,
				"attested_billing_digest", rec.AttestedBillingDigestHex,
				"settlement_disposition", rec.SettlementDisposition,
				"reason", rec.Reason)
		} else {
			s.deps.Metrics.Inc(opsmetrics.CounterBillingChecks, "pending_rule_uncovered")
			s.log.Info("billing_rule_uncovered: task marked rule-uncovered with zero miner penalty",
				"session_id", sNorm,
				"task_id", tNorm,
				"unit_kind", rec.UnitKind,
				"settlement_disposition", rec.SettlementDisposition,
				"reason", rec.Reason)
		}
	}
	s.notifySubscribers(outcome)
}

func (s *Service) notifySubscribers(outcome TaskBillingOutcome) {
	s.subMu.RLock()
	if len(s.subscribers) == 0 {
		s.subMu.RUnlock()
		return
	}
	fns := make([]func(TaskBillingOutcome), 0, len(s.subscribers))
	for _, fn := range s.subscribers {
		fns = append(fns, fn)
	}
	s.subMu.RUnlock()
	for _, fn := range fns {
		fn(outcome)
	}
}

// SubscribeOutcomes registers a callback notified synchronously whenever a task's billing
// verification outcome is finalized (for C6 AnomalyTracker / SlowReceiptAttestationV1).
// Calling the returned unsubscribe function removes the listener.
func (s *Service) SubscribeOutcomes(fn func(TaskBillingOutcome)) func() {
	if s == nil || fn == nil {
		return func() {}
	}
	s.subMu.Lock()
	s.nextSubID++
	id := s.nextSubID
	s.subscribers[id] = fn
	s.subMu.Unlock()
	return func() {
		s.subMu.Lock()
		delete(s.subscribers, id)
		s.subMu.Unlock()
	}
}

// LookupTaskOutcome returns the completed billing verification outcome by taskID (with or without
// 0x prefix) so C6's BatchSubmitInferReceipts / AttestSlowReceipts can read D5's result directly.
func (s *Service) LookupTaskOutcome(taskID string) (TaskBillingOutcome, bool) {
	if !s.Enabled() {
		return TaskBillingOutcome{}, false
	}
	tNorm := normalizeID(taskID)
	sh := s.shardFor(tNorm)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	st, ok := sh.byTaskID[tNorm]
	if !ok || st.record == nil {
		return TaskBillingOutcome{}, false
	}
	return outcomeFromRecord(st.record), true
}

// LookupSessionTaskOutcome returns the completed billing verification outcome for (sessionID, taskID).
func (s *Service) LookupSessionTaskOutcome(sessionID, taskID string) (TaskBillingOutcome, bool) {
	if !s.Enabled() {
		return TaskBillingOutcome{}, false
	}
	sNorm, tNorm := normalizeID(sessionID), normalizeID(taskID)
	sh := s.shardFor(tNorm)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	st, ok := sh.tasks[sNorm+"|"+tNorm]
	if !ok || st.record == nil {
		return TaskBillingOutcome{}, false
	}
	return outcomeFromRecord(st.record), true
}

// Attestation returns the latest AttestationRecord for (sessionID, taskID), if present.
func (s *Service) Attestation(sessionID, taskID string) (AttestationRecord, bool) {
	if !s.Enabled() {
		return AttestationRecord{}, false
	}
	sNorm, tNorm := normalizeID(sessionID), normalizeID(taskID)
	sh := s.shardFor(tNorm)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	st, ok := sh.tasks[sNorm+"|"+tNorm]
	if !ok || st.record == nil {
		return AttestationRecord{}, false
	}
	return *st.record, true
}

// AwaitVerifiedUsage waits up to maxWait for off-chain async verification to finish
// (never waiting for chain blocks) and builds the strict VerifiedUsageResponse.
func (s *Service) AwaitVerifiedUsage(ctx context.Context, sessionID, taskID string, maxWait time.Duration) (VerifiedUsageResponse, bool) {
	if !s.Enabled() {
		return VerifiedUsageResponse{}, false
	}
	sNorm, tNorm := normalizeID(sessionID), normalizeID(taskID)
	sh := s.shardFor(tNorm)
	sh.mu.Lock()
	st, ok := sh.tasks[sNorm+"|"+tNorm]
	var readyCh <-chan struct{}
	var rec *AttestationRecord
	if ok {
		rec = st.record
		readyCh = st.readyCh
	}
	sh.mu.Unlock()

	if rec == nil && readyCh != nil && maxWait > 0 {
		timer := time.NewTimer(maxWait)
		select {
		case <-readyCh:
		case <-timer.C:
		case <-ctx.Done():
		}
		timer.Stop()
		sh.mu.Lock()
		if st2, ok2 := sh.tasks[sNorm+"|"+tNorm]; ok2 {
			rec = st2.record
		}
		sh.mu.Unlock()
	}

	if rec == nil {
		return VerifiedUsageResponse{}, false
	}

	out := VerifiedUsageResponse{
		SessionID:             hash32text.FromInternal(sNorm),
		TaskID:                hash32text.FromInternal(tNorm),
		BillingStatus:         rec.BillingStatus,
		BillingAnomalyClass:   rec.BillingAnomalyClass,
		HoldForReview:         rec.HoldForReview,
		SettlementDisposition: rec.SettlementDisposition,
		Reason:                rec.Reason,
	}
	if rec.BillingStatus == dispatch.BillingCheckStatusVerified &&
		rec.VerifiedPromptTokens != nil && rec.VerifiedCompletionTokens != nil {
		p := *rec.VerifiedPromptTokens
		c := *rec.VerifiedCompletionTokens
		tot := p + c
		out.Verified = true
		out.PromptTokens = &p
		out.CompletionTokens = &c
		out.TotalTokens = &tot
	}
	return out, true
}

// SubmitWorkerBillingMeta validates a Worker-signed WorkerBillingMetadataProofV1 and
// V1/V2 body (token IDs + optional 3-segment canonical text + optional MeasuredAudioDurationMS)
// and schedules async verification immediately (zero chain wait).
func (s *Service) SubmitWorkerBillingMeta(
	ctx context.Context,
	sessionID, taskID string,
	proof dispatch.WorkerBillingMetadataProofV1,
	rawBody []byte,
) error {
	if !s.Enabled() {
		return errors.New("billing check disabled")
	}
	sNorm, okS := hash32text.ToInternal(sessionID)
	tNorm, okT := hash32text.ToInternal(taskID)
	if !okS || !okT {
		return fmt.Errorf("invalid session_id or task_id")
	}
	pSession, okPS := hash32text.ToInternal(proof.SessionID)
	pTask, okPT := hash32text.ToInternal(proof.TaskID)
	if !okPS || !okPT || pSession != sNorm || pTask != tNorm {
		return fmt.Errorf("proof session_id or task_id mismatch")
	}
	if proof.ChainID != s.deps.ChainID {
		return fmt.Errorf("proof chain_id mismatch")
	}
	digest, err := proof.SigningDigest()
	if err != nil {
		return err
	}
	if s.deps.Attempts != nil {
		won, ok := s.deps.Attempts.Current(tNorm)
		if !ok || !won.Live() {
			return fmt.Errorf("no live dispatch attempt for task")
		}
		pTicket, okTick := hash32text.ToInternal(proof.DispatchTicketHash)
		pTaskHash, okTH := hash32text.ToInternal(proof.TaskHash)
		if !okTick || !okTH || pTicket != hex.EncodeToString(won.TicketHash[:]) ||
			proof.WorkerOperatorAddress != won.Worker || pTaskHash != won.TaskHash {
			return fmt.Errorf("proof worker, ticket, or task_hash does not match live attempt")
		}
	}
	if s.deps.ServiceKeys != nil {
		pubKey, keyState, kErr := servicekey.Current(
			ctx, s.deps.ServiceKeys, s.deps.AddressPrefix, servicekey.ParticipantCortex, proof.WorkerOperatorAddress,
		)
		if kErr != nil {
			return fmt.Errorf("resolve worker service key: %w", kErr)
		}
		if proof.ServiceAuthorizationNonce != keyState.AuthorizationNonce {
			return fmt.Errorf("service_authorization_nonce mismatch")
		}
		sigBytes, sErr := hex.DecodeString(strings.TrimPrefix(proof.ServiceSignature, "0x"))
		if sErr != nil || !signer.VerifyDigestSig(pubKey, digest[:], sigBytes) {
			return fmt.Errorf("invalid worker billing metadata signature")
		}
	}

	ids, segments, err := dispatch.DecodeWorkerBillingMetaBody(rawBody)
	if err != nil {
		return err
	}
	if uint64(len(ids)) != proof.GeneratedTokenCount {
		return fmt.Errorf("token vector length %d != proof count %d", len(ids), proof.GeneratedTokenCount)
	}
	gotHash, err := dispatch.GeneratedTokenIDsHash(ids)
	if err != nil {
		return err
	}
	wantHash, err := dispatch.ParseHexHash32(proof.GeneratedTokenIDsHash)
	if err != nil || gotHash != wantHash {
		return fmt.Errorf("generated_token_ids_hash mismatch")
	}

	sh := s.shardFor(tNorm)
	sh.mu.Lock()
	st := sh.getOrCreateLocked(sNorm, tNorm)
	if proof.MeasuredAudioDurationMS > 0 {
		st.workerMetaAudioDurationMS = proof.MeasuredAudioDurationMS
	}
	audioURI := st.audioRemoteURI
	audioBytes := st.audioExpectedBytes
	audioSHA := st.audioKnownSHA

	isAudioOnlyMeta := proof.MeasuredAudioDurationMS > 0 && proof.GeneratedTokenCount == 0 && proof.PromptTokens == 0 && segments == nil
	var readyText bool
	if !isAudioOnlyMeta {
		st.hasWorkerMeta = true
		st.workerMetaPromptTokens = proof.PromptTokens
		st.workerMetaClaimedGenCount = proof.GeneratedTokenCount
		st.workerMetaTokenIDs = ids
		st.workerMetaTokenIDsHash = gotHash
		st.workerMetaTicketHash = strings.ToLower(strings.TrimPrefix(proof.DispatchTicketHash, "0x"))
		if segments != nil {
			cp := *segments
			st.workerMetaSegments = &cp
		}
		readyText = st.finObserved || st.hasReceipt
	}
	sh.mu.Unlock()

	if proof.MeasuredAudioDurationMS > 0 && audioURI != "" {
		s.ObserveAudioBilling(AudioVerifyJob{
			SessionID:          sNorm,
			TaskID:             tNorm,
			MinerReportedMS:    proof.MeasuredAudioDurationMS,
			RemoteURI:          audioURI,
			ExpectedTotalBytes: audioBytes,
			KnownContentSHA256: audioSHA,
		})
	}
	if readyText {
		s.enqueueTextVerify(sNorm, tNorm)
	}
	return nil
}

// WorkerMetaHandler serves POST /v1/billing/worker-meta/{session_id}/{task_id}.
// Authenticates strictly via the Worker's cryptographic service-key signature (never gateway
// api_keys) and returns 503 Service Unavailable on transient chain authority errors (Issue 2).
func (s *Service) WorkerMetaHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.Enabled() {
			http.NotFound(w, r)
			return
		}
		sessionID := r.PathValue("session_id")
		taskID := r.PathValue("task_id")
		proof, err := dispatch.DecodeWorkerBillingMetaHeader(r.Header.Get(dispatch.BillingWorkerMetaProofHeader))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxWorkerMetaBytes+1))
		if err != nil || len(body) > maxWorkerMetaBytes {
			http.Error(w, "invalid worker billing metadata body", http.StatusBadRequest)
			return
		}
		if err := s.SubmitWorkerBillingMeta(r.Context(), sessionID, taskID, proof, body); err != nil {
			if errors.Is(err, servicekey.ErrAuthority) {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accepted":true}`))
	})
}

func (s *Service) verifyUsageRequestAuth(ctx context.Context, r *http.Request, sNorm, tNorm string, waitMS uint64) (int, error) {
	rawHdr := strings.TrimSpace(r.Header.Get(dispatch.RequestAuthHeader))
	if rawHdr == "" {
		return http.StatusUnauthorized, errors.New("missing Trueopen-Request-Auth header")
	}
	wireAuth, err := dispatch.DecodeRequestAuthHeader(rawHdr)
	if err != nil {
		return http.StatusUnauthorized, err
	}
	sHex := hash32text.FromInternal(sNorm)
	tHex := hash32text.FromInternal(tNorm)
	if wireAuth.SessionID != sHex || wireAuth.TaskID != tHex {
		return http.StatusUnauthorized, errors.New("request_auth session_id or task_id mismatch")
	}
	bodyDigest, err := dispatch.GetBillingUsageBodyDigest(sHex, tHex, waitMS)
	if err != nil {
		return http.StatusBadRequest, err
	}
	var grant *sdkauth.SessionGrant
	if wireAuth.SessionGrant != nil {
		grant = &sdkauth.SessionGrant{
			ChainID:          wireAuth.SessionGrant.ChainID,
			User:             wireAuth.SessionGrant.User,
			SessionKey:       wireAuth.SessionGrant.SessionKey,
			ExpiryHeight:     wireAuth.SessionGrant.ExpiryHeight,
			GrantNonce:       wireAuth.SessionGrant.GrantNonce,
			UserSignature:    wireAuth.SessionGrant.UserSignature,
			SignatureChainID: wireAuth.SessionGrant.SignatureChainID,
		}
	}
	env := &sdkauth.Envelope{
		RequestDomain:      wireAuth.RequestDomain,
		ChainID:            wireAuth.ChainID,
		Method:             wireAuth.Method,
		Endpoint:           wireAuth.Endpoint,
		SessionID:          wireAuth.SessionID,
		TaskID:             wireAuth.TaskID,
		RequestNonce:       wireAuth.RequestNonce,
		ExpiryHeightOrTime: wireAuth.ExpiryHeightOrTime,
		BodyDigest:         wireAuth.BodyDigest,
		SignerAddress:      wireAuth.SignerAddress,
		Signature:          wireAuth.Signature,
		SessionGrant:       grant,
		SignatureChainID:   wireAuth.SignatureChainID,
	}
	vErr := sdkauth.Verify(ctx, env, sdkauth.VerifyOpts{
		ChainID:               s.deps.ChainID,
		Method:                dispatch.MethodGetBillingUsage,
		NowMS:                 s.deps.RequestAuth.Now().UnixMilli(),
		Body:                  bodyDigest,
		Bech32Prefix:          s.deps.AddressPrefix,
		ReplayCache:           s.deps.RequestAuth.ReplayCache,
		SessionAllowed:        true,
		Chain:                 s.deps.RequestAuth.Chain,
		MaxSessionGrantBlocks: s.deps.RequestAuth.MaxSessionGrantBlocks,
		SessionKeys:           s.deps.RequestAuth.SessionKeys,
	})
	if vErr != nil {
		if errors.Is(vErr, sdkauth.ErrUnavailable) {
			return http.StatusServiceUnavailable, vErr
		}
		return http.StatusUnauthorized, vErr
	}
	if s.deps.RequestAuth.TaskOwner != nil {
		owner, oErr := s.deps.RequestAuth.TaskOwner(ctx, sNorm, tNorm)
		if oErr != nil {
			return http.StatusForbidden, errors.New("task owner unavailable or unknown task")
		}
		if strings.TrimSpace(owner) != "" && owner != env.SignerAddress {
			return http.StatusForbidden, errors.New("signer is not the task owner")
		}
	}
	return http.StatusOK, nil
}

// DecodeSegmentsHeader decodes an optional base64url Trueopen-Billing-Segments header.
func DecodeSegmentsHeader(rawHdr string) (*dispatch.CanonicalTextSegmentsV1, error) {
	trimmed := strings.TrimSpace(rawHdr)
	if trimmed == "" {
		return nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, err
	}
	seg, err := dispatch.DecodeCanonicalSegmentsV1(raw)
	if err != nil {
		return nil, err
	}
	return &seg, nil
}

// UsageHandler serves GET /v1/billing/usage/{session_id}/{task_id}?wait_ms=<0..500>.
// Requires a per-request cryptographic RequestAuth signature (Issue 7).
func (s *Service) UsageHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.Enabled() {
			http.NotFound(w, r)
			return
		}
		sessionID := r.PathValue("session_id")
		taskID := r.PathValue("task_id")
		sNorm, okS := hash32text.ToInternal(sessionID)
		if !okS {
			http.Error(w, "invalid session_id", http.StatusBadRequest)
			return
		}
		tNorm, okT := hash32text.ToInternal(taskID)
		if !okT {
			http.Error(w, "invalid task_id", http.StatusBadRequest)
			return
		}
		waitMS := 150
		if q := strings.TrimSpace(r.URL.Query().Get("wait_ms")); q != "" {
			if parsed, err := strconv.Atoi(q); err == nil {
				if parsed < 0 {
					parsed = 0
				} else if parsed > 500 {
					parsed = 500
				}
				waitMS = parsed
			}
		}
		if code, authErr := s.verifyUsageRequestAuth(r.Context(), r, sNorm, tNorm, uint64(waitMS)); authErr != nil {
			http.Error(w, authErr.Error(), code)
			return
		}
		resp, found := s.AwaitVerifiedUsage(r.Context(), sNorm, tNorm, time.Duration(waitMS)*time.Millisecond)
		if !found {
			http.Error(w, `{"verified":false,"reason":"not_ready"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
}
