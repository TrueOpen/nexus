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

// RULE_UNCOVERED reasons for output streams this Builder could not hold in full.
const (
	// ReasonOutputStreamFramesDropped: a frame was dropped because the task's frame stripe was full.
	ReasonOutputStreamFramesDropped = "output_stream_frames_dropped"
	// ReasonStreamAccumulatorCapExceeded: the stream exceeded maxAccumulatedStreamBytes (4 MiB).
	ReasonStreamAccumulatorCapExceeded = "stream_accumulator_cap_exceeded"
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
	MaxRequestTTLMS       int64 // sdkauth.VerifyOpts.MaxTTLMS; 0 takes the default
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
	MaxOutputTokens   uint64
	Owner             string
	// StopSequences and StopTokenIDs are the order's generation_params.decoding_params stops.
	StopSequences []string
	StopTokenIDs  []uint32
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
	// Final (package A, audit round 1 #9): the outcome can no longer be re-derived. A text outcome
	// is final once it was derived against the finalized token commitment; before that it rests on
	// the Worker's own metadata and a later commitment can overturn it. Audio and overflow
	// outcomes are final when made.
	Final     bool      `json:"final,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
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
	// Final: see AttestationRecord.Final.
	Final     bool
	UpdatedAt time.Time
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
		Final:                    rec.Final,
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

	// Incremental stream state (updated asynchronously on the task's ordered frame stripe). The
	// frames are the Worker's committed output bytes (OutputChunkV1.text), in seq order from 0.
	rawStream         []byte
	sawChunk          bool
	nextSeq           uint64
	streamIncomplete  bool // a seq gap, or the stream was joined mid-way (e.g. after a restart)
	streamOverflowed  bool // the accumulated stream exceeded maxAccumulatedStreamBytes
	streamSegmentSpec *dispatch.SegmentParserSpecV1
	finObserved       bool
	// framesDropped is set when a frame of this task was dropped because its stripe channel was
	// full. Unlike the per-attempt marks it is never cleared: a seq-0 frame still queued behind the
	// drop (or a later replay) cannot prove the dropped bytes were re-delivered.
	framesDropped bool

	hasObservedInputBytes bool
	inputBytes            uint64
	media                 MultimodalInputSummary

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

	hasTokenCommitment   bool
	committedInputTokens uint64
	committedGenTokens   uint64
	committedTokensHash  [32]byte
	committedTokenIDs    []uint32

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
	seq       uint64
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
		return dispatch.RecommendedAudioDurationToleranceBps
	}
	return dispatch.ClampAudioDurationToleranceBps(s.audioTolBps.Load())
}

// LoadTemplateSpecsFromDir loads the *.spec.json BillingTemplateSpecV1 files (and the HuggingFace
// tokenizer.json vocabularies they reference) directly in dir and registers them on Service. A spec
// file that fails to load is skipped with a warning (its profiles have no spec: RULE_UNCOVERED);
// only an unreadable dir is an error.
func (s *Service) LoadTemplateSpecsFromDir(dir string) (int, error) {
	n, _, err := s.LoadTemplateSpecsFromDirReport(dir)
	return n, err
}

// LoadTemplateSpecsFromDirReport is LoadTemplateSpecsFromDir that also returns what was skipped.
func (s *Service) LoadTemplateSpecsFromDirReport(dir string) (int, []dispatch.SkippedBillingTemplateSpec, error) {
	if s == nil || strings.TrimSpace(dir) == "" {
		return 0, nil, nil
	}
	var opts dispatch.BillingSpecLoadOptions
	if hub := strings.TrimSpace(s.cfg.HFHubCache); hub != "" {
		opts.HFHubCacheDirs = []string{hub}
	}
	// D5 round 5 (new 5): a profile that pins tokenizer_sha256 is loaded only from a file (in dir
	// or in the hub cache snapshot) that hashes to it; a mismatched or missing file is skipped
	// and warned below.
	loaded, err := dispatch.LoadBillingTemplateSpecsFromDirWithOptions(dir, opts)
	if err != nil {
		return 0, nil, err
	}
	for _, sk := range loaded.Skipped {
		s.log.Warn("billingcheck: skipped billing template spec", "path", sk.Path, "model_id", sk.ModelID, "reason", sk.Reason)
	}
	count := 0
	if loaded.Default != nil {
		cp := *loaded.Default
		s.SetDefaultTemplateSpec(&cp)
		count++
	}
	for _, item := range loaded.Profiles {
		s.RegisterTemplateSpec(item.ModelID, item.ProfileVersion, item.Spec)
		count++
	}
	return count, loaded.Skipped, nil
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

// ObserveOrderInput records the canonical order input byte size at OpenTask intake (text only).
func (s *Service) ObserveOrderInput(sessionID, taskID string, inputSizeBytes uint64) {
	s.ObserveOrderInputMedia(sessionID, taskID, inputSizeBytes, MultimodalInputSummary{})
}

// MultimodalInputSummary is what the input upper bound needs to know about an order's input:
// one entry per image with the patch_tokens the request states for it (0 when it states none),
// each allowed dispatch.ImageTokenAllowance under the model's spec, whether video or audio parts
// are present (their token count cannot be bounded, so the input check is rule uncovered), and
// whether the request carries tool definitions or tool-call history (checked against the tool
// hard bound instead: verified within it, suspected above it). More than maxSummarizedImages images
// make the input uncounted.
type MultimodalInputSummary struct {
	Images         []uint64
	UncountedMedia bool
	ToolsPresent   bool
	// ToolJSONBytes is the raw byte length of the tool-related JSON when ToolsPresent (D5 round 5,
	// new 4): tools / functions definitions, tool_calls / function_call values, whole tool-,
	// function- and ipython-role messages and whole Responses function_call(_output) /
	// custom_tool_call(_output) items, each counted once (nothing inside a counted value is counted
	// again). An input summarized only by MultimodalMarkerScanner (too large to hold, or not JSON)
	// has no exact count: ToolJSONBytes is then the whole input's byte length, the most it can be.
	// The prompt bound accuses a tool request only above upper bound + ToolJSONBytes +
	// dispatch.ToolHardBoundPreambleTokens.
	ToolJSONBytes uint64
}

// maxSummarizedImages bounds the per-image list kept for one order.
const maxSummarizedImages = 4096

func (m *MultimodalInputSummary) addImage(stated uint64) {
	if len(m.Images) >= maxSummarizedImages {
		m.UncountedMedia = true
		return
	}
	m.Images = append(m.Images, stated)
}

// ObserveOrderInputMedia records the canonical order input byte size and its media summary at
// OpenTask intake (Issue 5; round 2 audit 2).
func (s *Service) ObserveOrderInputMedia(sessionID, taskID string, inputSizeBytes uint64, media MultimodalInputSummary) {
	if !s.Enabled() {
		return
	}
	sNorm, tNorm := normalizeID(sessionID), normalizeID(taskID)
	sh := s.shardFor(tNorm)
	sh.mu.Lock()
	st := sh.getOrCreateLocked(sNorm, tNorm)
	st.hasObservedInputBytes = true
	st.inputBytes = inputSizeBytes
	st.media = media
	sh.mu.Unlock()
}

var (
	imagePartTypes = map[string]bool{"image_url": true, "input_image": true, "image": true}
	mediaPartTypes = map[string]bool{"video_url": true, "input_video": true, "video": true, "input_audio": true, "audio_url": true, "audio": true}
)

// SummarizeOrderInput summarizes an order input the ingress held in full: parsed as JSON, or, when
// it does not parse, by MultimodalMarkerScanner over its bytes.
func SummarizeOrderInput(raw []byte) MultimodalInputSummary {
	if parsed, ok := SummarizeMultimodalInputJSON(raw); ok {
		return parsed
	}
	var scan MultimodalMarkerScanner
	scan.Feed(raw)
	return scan.Summary()
}

// SummarizeMultimodalInputJSON reads an OpenAI-compatible chat/responses request JSON. ok is
// false when it does not parse (the caller then falls back to MultimodalMarkerScanner).
func SummarizeMultimodalInputJSON(raw []byte) (MultimodalInputSummary, bool) {
	var out MultimodalInputSummary
	if len(raw) == 0 {
		return out, true
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return out, false
	}
	summarizeMedia(doc, &out)
	if out.ToolsPresent {
		out.ToolJSONBytes = toolJSONBytes(raw, 0)
	}
	return out, true
}

// maxToolJSONDepth bounds the nesting toolJSONBytes descends into. Tool JSON in a chat or
// Responses request sits within a few levels of the top; a deeper value that holds a tool marker is
// counted whole (only ever a looser bound), which keeps the walk linear in the input size times
// this depth.
const maxToolJSONDepth = 16

func jsonStringField(obj map[string]json.RawMessage, key string) string {
	raw, ok := obj[key]
	if !ok {
		return ""
	}
	var v string
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(v))
}

func containsToolMarker(raw []byte) bool {
	for _, mk := range toolMarkers {
		if bytes.Contains(raw, mk) {
			return true
		}
	}
	return false
}

// toolJSONBytes sums the raw byte lengths of the tool-related JSON values in raw (see
// MultimodalInputSummary.ToolJSONBytes): the value of a tools/functions/tool_calls/function_call
// key, or a whole object whose role is a tool role or whose type is a tool item type. A counted
// value is not descended into.
func toolJSONBytes(raw []byte, depth int) uint64 {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || (raw[0] != '{' && raw[0] != '[') {
		return 0
	}
	if depth >= maxToolJSONDepth {
		if containsToolMarker(raw) {
			return uint64(len(raw))
		}
		return 0
	}
	var n uint64
	if raw[0] == '[' {
		var arr []json.RawMessage
		if json.Unmarshal(raw, &arr) != nil {
			return 0
		}
		for _, item := range arr {
			n += toolJSONBytes(item, depth+1)
		}
		return n
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return 0
	}
	if toolRoles[jsonStringField(obj, "role")] || toolItemTypes[jsonStringField(obj, "type")] {
		return uint64(len(raw))
	}
	for k, child := range obj {
		if toolKeys[k] {
			n += uint64(len(bytes.TrimSpace(child)))
			continue
		}
		n += toolJSONBytes(child, depth+1)
	}
	return n
}

func patchTokensOf(v any) (uint64, bool) {
	m, ok := v.(map[string]any)
	if !ok {
		return 0, false
	}
	if n, ok := m["patch_tokens"].(float64); ok && n > 0 && n < 1<<40 {
		return uint64(n), true
	}
	return 0, false
}

func summarizeImage(part map[string]any, out *MultimodalInputSummary) {
	for _, holder := range []any{part["image_url"], part} {
		if n, ok := patchTokensOf(holder); ok {
			out.addImage(n)
			return
		}
	}
	out.addImage(0)
}

// toolRoles are message roles that carry tool results; toolItemTypes are Responses API input
// items that carry tool calls or their outputs.
var (
	toolRoles     = map[string]bool{"tool": true, "function": true, "ipython": true}
	toolItemTypes = map[string]bool{"function_call": true, "function_call_output": true, "custom_tool_call": true, "custom_tool_call_output": true}
	// toolKeys hold tool definitions (tools, functions) or tool-call history (tool_calls,
	// function_call) when their value is non-empty.
	toolKeys = map[string]bool{"tools": true, "functions": true, "tool_calls": true, "function_call": true}
)

func nonEmptyJSONValue(v any) bool {
	switch val := v.(type) {
	case nil:
		return false
	case []any:
		return len(val) > 0
	case map[string]any:
		return len(val) > 0
	case string:
		return val != "" && val != "none"
	case bool:
		return val
	}
	return true
}

func summarizeMedia(v any, out *MultimodalInputSummary) {
	switch val := v.(type) {
	case map[string]any:
		if role, ok := val["role"].(string); ok && toolRoles[strings.ToLower(strings.TrimSpace(role))] {
			out.ToolsPresent = true
		}
		if typ, ok := val["type"].(string); ok {
			t := strings.ToLower(strings.TrimSpace(typ))
			switch {
			case imagePartTypes[t]:
				summarizeImage(val, out)
				return
			case mediaPartTypes[t]:
				out.UncountedMedia = true
				return
			case toolItemTypes[t]:
				out.ToolsPresent = true
			}
		}
		for k, child := range val {
			if toolKeys[k] && nonEmptyJSONValue(child) {
				out.ToolsPresent = true
			}
			switch {
			case k == "images":
				if arr, ok := child.([]any); ok {
					for _, img := range arr {
						n, _ := patchTokensOf(img)
						out.addImage(n)
					}
				}
			case k == "videos" || k == "audios" || k == "audio":
				out.UncountedMedia = true
			default:
				summarizeMedia(child, out)
			}
		}
	case []any:
		for _, item := range val {
			summarizeMedia(item, out)
		}
	}
}

// MultimodalMarkerScanner summarizes an input too large to hold, from its bytes as they stream:
// every image part counts at the per-image ceiling (its patch_tokens are not parsed), any video or
// audio marker makes the media uncounted, and any tool marker (a tools/functions/tool_calls/
// function_call key or a "tool" value such as a tool role) marks tools present, with the whole
// input's byte length as ToolJSONBytes. Tool markers may over-detect (an empty "tools" list); that
// only ever turns an over-bound accusation into rule uncovered. Markers split across chunks are
// counted once.
type MultimodalMarkerScanner struct {
	tail  []byte
	media MultimodalInputSummary
	fed   uint64
}

var (
	imageMarkers = [][]byte{[]byte(`"image_url"`), []byte(`"input_image"`)}
	mediaMarkers = [][]byte{[]byte(`"video_url"`), []byte(`"input_video"`), []byte(`"input_audio"`), []byte(`"audio_url"`)}
	toolMarkers  = [][]byte{[]byte(`"tools"`), []byte(`"functions"`), []byte(`"tool_calls"`), []byte(`"function_call"`), []byte(`"tool"`), []byte(`"function_call_output"`)}
)

const markerTailBytes = 21 // longest marker (`"function_call_output"`) minus one

// Feed scans the next chunk.
func (m *MultimodalMarkerScanner) Feed(chunk []byte) {
	m.fed += uint64(len(chunk))
	combined := append(append([]byte(nil), m.tail...), chunk...)
	for _, mk := range imageMarkers {
		// Matches wholly inside the carried tail were counted with the previous chunk.
		n := bytes.Count(combined, mk) - bytes.Count(m.tail, mk)
		for ; n > 0; n-- {
			m.media.addImage(0)
		}
	}
	for _, mk := range mediaMarkers {
		if bytes.Contains(combined, mk) {
			m.media.UncountedMedia = true
		}
	}
	for _, mk := range toolMarkers {
		if bytes.Contains(combined, mk) {
			m.media.ToolsPresent = true
		}
	}
	if len(combined) > markerTailBytes {
		combined = combined[len(combined)-markerTailBytes:]
	}
	m.tail = append(m.tail[:0], combined...)
}

// Summary is the summary of everything fed so far. With tools present, ToolJSONBytes is every byte
// fed: the scanner cannot delimit the tool JSON, so it takes the whole input as its upper bound.
func (m *MultimodalMarkerScanner) Summary() MultimodalInputSummary {
	out := m.media
	if out.ToolsPresent {
		out.ToolJSONBytes = m.fed
	}
	return out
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
// zero mutex acquisition on the stream-forwarding hot path (Issue 9). seq is the chunk's
// OutputChunkV1.seq; a stream that restarts at seq 0 (a new attempt or a reconnect that replays
// from the start) resets the accumulated bytes, and a gap marks the stream incomplete.
func (s *Service) ObserveOutputChunk(sessionID, taskID string, seq uint64, rawChunk []byte) {
	if !s.Enabled() {
		return
	}
	sNorm, tNorm := normalizeID(sessionID), normalizeID(taskID)
	cp := make([]byte, len(rawChunk))
	copy(cp, rawChunk)
	ev := frameEvent{
		kind:      frameEventChunk,
		sessionID: sNorm,
		taskID:    tNorm,
		seq:       seq,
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
		st.framesDropped = true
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
	ch := s.frameStripeFor(tNorm)
	select {
	case ch <- ev:
	default:
		// The stripe is full. Handling the Fin here would put it ahead of this task's frames still
		// queued, and a queued seq-0 frame would then clear it: the task would never be verified.
		// Deliver it behind them instead, off the forwarding path.
		go func() {
			select {
			case ch <- ev:
			case <-s.stopCh:
			}
		}()
	}
}

func (s *Service) flushStripeForTask(tNorm string) {
	if !s.startedFrames.Load() {
		return
	}
	// Blocking: verification runs on a worker goroutine, never on the forwarding path, and must
	// see every frame queued before it.
	done := make(chan struct{})
	select {
	case s.frameStripeFor(tNorm) <- frameEvent{kind: frameEventBarrier, taskID: tNorm, barrierCh: done}:
		select {
		case <-done:
		case <-s.stopCh:
		}
	case <-s.stopCh:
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
		switch {
		case ev.seq == 0:
			st.rawStream = st.rawStream[:0]
			st.streamIncomplete, st.streamOverflowed, st.finObserved = false, false, false
		case !st.sawChunk || ev.seq != st.nextSeq:
			st.streamIncomplete = true
		}
		st.sawChunk = true
		st.nextSeq = ev.seq + 1
		if !st.streamOverflowed {
			if len(st.rawStream)+len(ev.chunk) <= maxAccumulatedStreamBytes {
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
	contentDigest := dispatch.CanonicalTextContentSHA256(st.rawStream, nil, nil)
	rec := &AttestationRecord{
		Final: true,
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
	// Verify only a finished stream. Before Fin the bytes are a prefix of the output and any
	// comparison would wrongly fail; the Fin (or the finalized token commitment, which comes after
	// it) re-enqueues the task.
	if !st.finObserved && !st.hasTokenCommitment {
		sh.mu.Unlock()
		return
	}
	finObserved := st.finObserved
	sawChunk := st.sawChunk
	rawStream := append([]byte(nil), st.rawStream...)
	streamOverflowed := st.streamOverflowed
	framesDropped := st.framesDropped
	streamIncomplete := st.streamIncomplete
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
	media := st.media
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
	committed := st.hasTokenCommitment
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
		}
	}

	taskID32, err := dispatch.ParseHexHash32(tNorm)
	if err != nil {
		return
	}

	var rec AttestationRecord
	rec.Final = committed
	rec.SessionID = sNorm
	rec.TaskID = tNorm
	rec.UnitKind = dispatch.BillingUnitTextOutputTokens
	rec.UpdatedAt = time.Now().UTC()
	ruleUncovered := func(reason string, content [32]byte) {
		rec.BillingStatus = dispatch.BillingCheckStatusPending
		rec.BillingAnomalyClass = dispatch.BillingAnomalyRuleUncovered
		rec.HoldForReview = true
		rec.SettlementDisposition = SettlementDispositionHoldRuleUncoveredNoPenalty
		rec.AttestedBillingUnits = claimedGen
		rec.CanonicalContentSHA256 = content
		rec.CanonicalContentHex = "0x" + hex.EncodeToString(content[:])
		rec.RuleVersion = dispatch.DefaultBillingRuleVersion
		rec.Reason = reason
		s.finalizeRecord(sNorm, tNorm, &rec, "")
	}

	// The Builder can only vouch for content it saw in full. A stream it joined mid-way (restart,
	// reconnect after a gap), one whose frames it dropped under load, one too large to hold, or one
	// it never saw before the commitment arrived is a Nexus-side limitation: rule uncovered, never
	// an accusation.
	switch {
	case framesDropped:
		ruleUncovered(ReasonOutputStreamFramesDropped, dispatch.CanonicalTextContentSHA256(nil, nil, nil))
		return
	case streamOverflowed:
		ruleUncovered(ReasonStreamAccumulatorCapExceeded, dispatch.CanonicalTextContentSHA256(nil, nil, nil))
		return
	case !finObserved || !sawChunk:
		ruleUncovered("output_stream_not_observed_on_this_builder", dispatch.CanonicalTextContentSHA256(rawStream, nil, nil))
		return
	case streamIncomplete:
		ruleUncovered("output_stream_partially_observed", dispatch.CanonicalTextContentSHA256(rawStream, nil, nil))
		return
	}

	// The verification spec: the Builder's profile spec (vocabulary, stop and special tokens), the
	// order's own stop sequences and stop token ids, then the stream-declared parsers for whatever
	// the profile leaves unset, then the shared marker auto-detection (same function as Cortex).
	var base dispatch.BillingTemplateSpecV1
	profile := s.lookupSpec(meta.ModelID, meta.ProfileVersion)
	if profile != nil {
		base = *profile
		if base.MaxOutputTokens == 0 && meta.MaxOutputTokens > 0 {
			base.MaxOutputTokens = meta.MaxOutputTokens
		}
		base = withOrderStops(base, meta.StopSequences, meta.StopTokenIDs)
	}
	if streamSpec != nil {
		base = dispatch.ApplySegmentParserSpec(base, *streamSpec)
	}
	seg, effSpec, segmentUncovered := dispatch.ExtractCanonicalTextSegments(rawStream, base)
	visible, reasoning, tools := seg.VisibleUTF8, seg.ReasoningUTF8, seg.ToolCalls
	streamDigest := dispatch.CanonicalTextContentSHA256(visible, reasoning, tools)
	if segmentUncovered != "" {
		ruleUncovered(segmentUncovered, streamDigest)
		return
	}
	// The Worker's own three segments come from the same function over its committed output; a
	// difference means the bytes this Builder holds are not that output, which this Builder cannot
	// attribute: no usage, no accusation.
	if workerSegments != nil &&
		dispatch.CanonicalTextContentSHA256(workerSegments.VisibleUTF8, workerSegments.ReasoningUTF8, workerSegments.ToolCalls) != streamDigest {
		ruleUncovered("worker_segments_differ_from_streamed_output", streamDigest)
		return
	}

	if equivocatedCount {
		// The Worker signed two different generated_token_count values for one task.
		attDigest, _ := dispatch.AttestedBillingDigest(
			dispatch.BillingCheckStatusPending,
			dispatch.BillingAnomalySuspectedMismatch,
			s.deps.ChainID,
			taskID32,
			dispatch.BillingUnitTextOutputTokens,
			uint64(len(ids)),
			streamDigest,
			dispatch.DefaultBillingRuleVersion,
		)
		rec.BillingStatus = dispatch.BillingCheckStatusPending
		rec.BillingAnomalyClass = dispatch.BillingAnomalySuspectedMismatch
		rec.HoldForReview = true
		rec.SettlementDisposition = SettlementDispositionHoldReferenceReview
		rec.AttestedBillingUnits = uint64(len(ids))
		rec.CanonicalContentSHA256 = streamDigest
		rec.AttestedBillingDigest = attDigest
		rec.CanonicalContentHex = "0x" + hex.EncodeToString(streamDigest[:])
		rec.AttestedBillingDigestHex = "0x" + hex.EncodeToString(attDigest[:])
		rec.RuleVersion = dispatch.DefaultBillingRuleVersion
		rec.Reason = "worker_prechain_receipt_token_count_equivocation"
		s.finalizeRecord(sNorm, tNorm, &rec, "suspected_token_mismatch")
		return
	}

	var verifySpec *dispatch.BillingTemplateSpecV1
	if profile != nil {
		verifySpec = &effSpec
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
		Spec:                    verifySpec,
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
	if profile != nil && profile.MaxTokensPerImage > 0 {
		maxTokensPerImage = profile.MaxTokensPerImage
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
			MaxTokensPerImage:       maxTokensPerImage,
			// Round 2 (audit 2): no spec, no accusation. Round 3 (new 3): each image is allowed
			// dispatch.ImageTokenAllowance under the profile spec's image token algorithm.
			HasTemplateSpec: profile != nil,
			Images:          media.Images,
			Spec:            profile,
			UncountedMedia:  media.UncountedMedia,
			// Round 4 (TOKSPEC 1): the profile spec's prompt_template_overhead_tokens raises the
			// allowance (inside the check). A request with tool definitions or tool-call history
			// is checked against the tool hard bound instead of the byte bound.
			ToolsPresent: media.ToolsPresent,
			// Round 5 (new 4, second revision): the tool hard bound is upper bound + the tool
			// JSON's bytes + dispatch.ToolHardBoundPreambleTokens; within it the input side
			// verifies, above it the report is suspected.
			ToolJSONBytes: media.ToolJSONBytes,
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
		if reason == "" && !hasMeta {
			reason = "missing_worker_billing_metadata"
		}
		rec.BillingStatus = dispatch.BillingCheckStatusPending
		rec.BillingAnomalyClass = dispatch.BillingAnomalyRuleUncovered
		rec.HoldForReview = true
		rec.SettlementDisposition = SettlementDispositionHoldRuleUncoveredNoPenalty
		rec.Reason = reason
		s.finalizeRecord(sNorm, tNorm, &rec, "")
	}
}

// withOrderStops adds the order's own stop sequences and stop token ids (generation_params
// .decoding_params) to a copy of the profile spec, so an engine that honestly stopped on them is
// not read as having produced trailing tokens.
func withOrderStops(spec dispatch.BillingTemplateSpecV1, stopSeqs []string, stopIDs []uint32) dispatch.BillingTemplateSpecV1 {
	if len(stopSeqs) == 0 && len(stopIDs) == 0 {
		return spec
	}
	if len(stopIDs) > 0 {
		merged := make(map[uint32]bool, len(spec.StopTokenIDs)+len(stopIDs))
		for id, v := range spec.StopTokenIDs {
			merged[id] = v
		}
		for _, id := range stopIDs {
			merged[id] = true
		}
		spec.StopTokenIDs = merged
	}
	if len(stopSeqs) > 0 {
		seqs := make([][]byte, 0, len(spec.StopSequences)+len(stopSeqs))
		seqs = append(seqs, spec.StopSequences...)
		for _, q := range stopSeqs {
			if q != "" {
				seqs = append(seqs, []byte(q))
			}
		}
		spec.StopSequences = seqs
	}
	return spec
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
	metadataArrived := false
	if ok {
		rec = st.record
		readyCh = st.readyCh
		// Wait only for a check that is under way: without the Worker's metadata (or a receipt)
		// there is nothing to wait for, and the gateway's [DONE] must not be held (Issue 9).
		metadataArrived = st.hasWorkerMeta || st.hasReceipt || st.hasTokenCommitment
	}
	sh.mu.Unlock()

	if rec == nil && readyCh != nil && metadataArrived && maxWait > 0 {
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

func (s *Service) verifyUsageRequestAuth(ctx context.Context, r *http.Request, sNorm, tNorm string) (int, error) {
	sid, _ := dispatch.ParseHexHash32(sNorm)
	tid, _ := dispatch.ParseHexHash32(tNorm)
	var owner sdkauth.TaskOwnerFunc
	if s.deps.RequestAuth.TaskOwner != nil {
		owner = sdkauth.TaskOwnerFunc(s.deps.RequestAuth.TaskOwner)
	}
	// The usage read is signed by the ordering user's wallet (GetBillingUsage is not in the
	// session-key method set), once per request, over the (session_id, task_id) body digest.
	return sdkauth.VerifyHTTPRequest(ctx, r, sNorm, tNorm, sdkauth.VerifyOpts{
		ChainID:               s.deps.ChainID,
		Method:                dispatch.MethodGetBillingUsage,
		NowMS:                 s.deps.RequestAuth.Now().UnixMilli(),
		Body:                  dispatch.GetBillingUsageBodyDigest(sid, tid),
		Bech32Prefix:          s.deps.AddressPrefix,
		ReplayCache:           s.deps.RequestAuth.ReplayCache,
		Chain:                 s.deps.RequestAuth.Chain,
		MaxSessionGrantBlocks: s.deps.RequestAuth.MaxSessionGrantBlocks,
		MaxTTLMS:              s.deps.RequestAuth.MaxRequestTTLMS,
		SessionKeys:           s.deps.RequestAuth.SessionKeys,
	}, owner)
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
		if code, authErr := s.verifyUsageRequestAuth(r.Context(), r, sNorm, tNorm); authErr != nil {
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
