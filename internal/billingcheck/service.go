// Package billingcheck implements Nexus's asynchronous off-chain token and audio billing
// verification, hold-for-review attestation classification, and zero-chain-wait verified
// usage reporting (dev/D5/TASK.md:10-13, dev/C6/DESIGN.md §2.1-2.3, §3.2).
package billingcheck

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/hash32text"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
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
	// and BillingAnomalyClass == SUSPECTED_MISMATCH (1):
	//   - User response streaming is NEVER blocked; unverified usage is omitted from API.
	//   - AttestedBillingDigest (TRUEOPEN_BILLING_ATTEST_V2) is recorded for C1/C6 100%
	//     mandatory reference-panel arbitration (挂起复核).
	//   - Nexus NEVER unilaterally slashes or docks miner payout on its own; only on-chain
	//     reference arbitration adjudicates payout vs slash.
	//   - Emits structured ops alert log + CounterBillingAlerts metric.
	SettlementDispositionHoldReferenceReview = "HOLD_FOR_REFERENCE_REVIEW"

	// SettlementDispositionHoldRuleUncoveredNoPenalty applies when BillingStatus == PENDING (2)
	// and BillingAnomalyClass == RULE_UNCOVERED (2):
	//   - Triggered when Nexus lacks a registered vocabulary/template spec, encounters an
	//     uncovered tool-call grammar, or sees an unrecognized proprietary audio container.
	//   - AttestedBillingDigest is strictly empty (zero32): honest miners are NEVER accused
	//     or docked due to Nexus's own tokenizer/rule gap.
	//   - Emits rule-gap ops metric (pending_rule_uncovered) so operators add rule coverage.
	SettlementDispositionHoldRuleUncoveredNoPenalty = "HOLD_RULE_UNCOVERED_NO_PENALTY"
)

const (
	defaultWorkers     = 4
	defaultQueueSize   = 2048
	maxRetainedTasks   = 16384
	maxWorkerMetaBytes = 4 + 4*dispatch.MaxTokenIDCountV1
)

// AttemptLookup resolves the current dispatch attempt of a task on this Builder.
type AttemptLookup interface {
	Current(taskID string) (attempt.Attempt, bool)
}

// ServiceKeyLookup resolves a participant's active service key on chain.
type ServiceKeyLookup interface {
	QueryCurrentServiceKey(ctx context.Context, participantType, operator string) (chaincli.ServiceKeyState, error)
}

// TaskMetaInfo supplies local order metadata needed for async verification.
type TaskMetaInfo struct {
	ModelID         string
	ProfileVersion  uint32
	InputSizeBytes  uint64
	MaxOutputTokens uint64
	Owner           string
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
	CanonicalContentSHA256   [32]byte  `json:"-"`
	AttestedBillingDigest    [32]byte  `json:"-"`
	CanonicalContentHex      string    `json:"canonical_content_sha256"`
	AttestedBillingDigestHex string    `json:"attested_billing_digest,omitempty"`
	RuleVersion              uint32    `json:"billing_rule_version"`
	Reason                   string    `json:"reason,omitempty"`
	UpdatedAt                time.Time `json:"updated_at"`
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

	acc         *dispatch.CanonicalTextAccumulator
	finObserved bool
	inputBytes  uint64

	hasWorkerMeta             bool
	workerMetaPromptTokens    uint64
	workerMetaClaimedGenCount uint64
	workerMetaTokenIDs        []uint32
	workerMetaTokenIDsHash    [32]byte
	workerMetaTicketHash      string

	hasReceipt           bool
	receiptClaimedTokens uint64

	hasTokenCommitment  bool
	committedTokensHash [32]byte

	record  *AttestationRecord
	readyCh chan struct{}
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
	APIKeys       []string
	Metrics       *opsmetrics.Registry
	AudioFetcher  RangeFetcher
	Log           *slog.Logger
}

// Service runs asynchronous off-chain billing verification and serves fast verified usage.
type Service struct {
	cfg     config.BillingCheckConfig
	deps    Deps
	log     *slog.Logger
	apiKeys map[string]struct{}

	specMu      sync.RWMutex
	specs       map[string]dispatch.BillingTemplateSpecV1
	defaultSpec *dispatch.BillingTemplateSpecV1

	mu    sync.Mutex
	tasks map[string]*taskBillingState
	order []string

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
	keys := make(map[string]struct{}, len(deps.APIKeys))
	for _, k := range deps.APIKeys {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			keys[trimmed] = struct{}{}
		}
	}
	if deps.AudioFetcher == nil {
		deps.AudioFetcher = NewHTTPRangeFetcher(nil)
	}
	if deps.AddressPrefix == "" {
		deps.AddressPrefix = "trueopen"
	}
	return &Service{
		cfg:     cfg,
		deps:    deps,
		log:     log,
		apiKeys: keys,
		specs:   make(map[string]dispatch.BillingTemplateSpecV1),
		tasks:   make(map[string]*taskBillingState),
		queue:   make(chan verifyJob, qSize),
		stopCh:  make(chan struct{}),
	}
}

// Enabled reports whether D5 billing verification is active.
func (s *Service) Enabled() bool {
	return s != nil && s.cfg.Enabled
}

// Start launches the async verification worker goroutines.
func (s *Service) Start(_ context.Context) error {
	if !s.Enabled() {
		return nil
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

func taskKey(sessionID, taskID string) string {
	return normalizeID(sessionID) + "|" + normalizeID(taskID)
}

func (s *Service) getOrCreateLocked(sessionID, taskID string) *taskBillingState {
	sNorm, tNorm := normalizeID(sessionID), normalizeID(taskID)
	k := sNorm + "|" + tNorm
	st, ok := s.tasks[k]
	if !ok {
		if len(s.order) >= maxRetainedTasks {
			oldest := s.order[0]
			s.order = s.order[1:]
			delete(s.tasks, oldest)
		}
		st = &taskBillingState{
			sessionID: sNorm,
			taskID:    tNorm,
			createdAt: time.Now(),
			acc:       dispatch.NewCanonicalTextAccumulator(),
			readyCh:   make(chan struct{}),
		}
		s.tasks[k] = st
		s.order = append(s.order, k)
	}
	return st
}

// ObserveOrderInput records the canonical order input byte size at OpenTask intake.
func (s *Service) ObserveOrderInput(sessionID, taskID string, inputSizeBytes uint64) {
	if !s.Enabled() {
		return
	}
	s.mu.Lock()
	st := s.getOrCreateLocked(sessionID, taskID)
	if inputSizeBytes > 0 {
		st.inputBytes = inputSizeBytes
	}
	s.mu.Unlock()
}

// ObserveOutputChunk extracts pure normalized content bytes from a forwarded OutputChunkV1
// (stripping any SSE framing/chunking/timestamps per C6 §2.1 N-11).
func (s *Service) ObserveOutputChunk(sessionID, taskID string, rawChunk []byte) {
	if !s.Enabled() || len(rawChunk) == 0 {
		return
	}
	s.mu.Lock()
	st := s.getOrCreateLocked(sessionID, taskID)
	appendCanonicalChunk(st.acc, rawChunk)
	s.mu.Unlock()
}

// appendCanonicalChunk extracts pure normalized delta content when rawChunk uses OpenAI SSE
// `data: {...}` framing, or appends raw UTF-8 content bytes directly when unframed.
func appendCanonicalChunk(acc *dispatch.CanonicalTextAccumulator, raw []byte) {
	trimmed := bytes.TrimSpace(raw)
	if bytes.HasPrefix(trimmed, []byte("data:")) {
		parsedAny := false
		for _, line := range bytes.Split(raw, []byte("\n")) {
			line = bytes.TrimSpace(line)
			if len(line) == 0 || bytes.HasPrefix(line, []byte(":")) {
				continue
			}
			if !bytes.HasPrefix(line, []byte("data:")) {
				parsedAny = false
				break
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
				parsedAny = false
				break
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
		if parsedAny {
			return
		}
	}
	acc.AppendVisible(raw)
}

// ObserveOutputFin records stream completion and triggers async verification if worker
// token metadata has already arrived.
func (s *Service) ObserveOutputFin(sessionID, taskID string) {
	if !s.Enabled() {
		return
	}
	s.mu.Lock()
	st := s.getOrCreateLocked(sessionID, taskID)
	st.finObserved = true
	readyToVerify := st.hasWorkerMeta || st.hasReceipt
	s.mu.Unlock()
	if readyToVerify {
		s.enqueueTextVerify(sessionID, taskID)
	}
}

// ObserveInferReceiptSubmission captures off-chain headers attached to SubmitInferReceipt
// and cross-checks against any earlier pre-chain WorkerBillingMetadataProofV1.
func (s *Service) ObserveInferReceiptSubmission(
	sessionID, taskID string,
	claimedGeneratedTokens uint64,
	promptTokens *uint64,
	inlineTokenIDs []uint32,
) {
	if !s.Enabled() {
		return
	}
	s.mu.Lock()
	st := s.getOrCreateLocked(sessionID, taskID)
	st.hasReceipt = true
	st.receiptClaimedTokens = claimedGeneratedTokens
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
	s.mu.Unlock()
	s.enqueueTextVerify(sessionID, taskID)
}

// ObserveTokenCommitment cross-checks finalized WorkerTokenCommitmentV1.generated_token_ids_hash
// against the Worker's off-chain token sequence.
func (s *Service) ObserveTokenCommitment(sessionID, taskID string, generatedTokenIDsHash [32]byte) {
	if !s.Enabled() {
		return
	}
	s.mu.Lock()
	st := s.getOrCreateLocked(sessionID, taskID)
	st.hasTokenCommitment = true
	st.committedTokensHash = generatedTokenIDsHash
	shouldVerify := st.hasWorkerMeta || st.hasReceipt
	s.mu.Unlock()
	if shouldVerify {
		s.enqueueTextVerify(sessionID, taskID)
	}
}

func (s *Service) enqueueTextVerify(sessionID, taskID string) {
	select {
	case s.queue <- verifyJob{sessionID: normalizeID(sessionID), taskID: normalizeID(taskID)}:
	default:
		// Queue saturated: degrade safely to PENDING + RULE_UNCOVERED without blocking user stream
		// or falsely accusing an honest miner.
		s.recordUncoveredOnOverflow(sessionID, taskID)
	}
}

func (s *Service) recordUncoveredOnOverflow(sessionID, taskID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getOrCreateLocked(sessionID, taskID)
	if st.record != nil {
		return
	}
	contentDigest := st.acc.Digest()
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
	s.storeRecordLocked(st, rec)
	s.deps.Metrics.Inc(opsmetrics.CounterBillingChecks, "pending_rule_uncovered")
}

func (s *Service) storeRecordLocked(st *taskBillingState, rec *AttestationRecord) {
	wasNil := st.record == nil
	st.record = rec
	if wasNil {
		close(st.readyCh)
	}
}

func (s *Service) processTextJob(sessionID, taskID string) {
	s.mu.Lock()
	st, ok := s.tasks[sessionID+"|"+taskID]
	if !ok {
		s.mu.Unlock()
		return
	}
	visible := append([]byte(nil), st.acc.VisibleBytes()...)
	reasoning := append([]byte(nil), st.acc.ReasoningBytes()...)
	tools := st.acc.ToolCalls()
	inputBytes := st.inputBytes
	hasMeta := st.hasWorkerMeta
	promptTokens := st.workerMetaPromptTokens
	claimedGen := st.workerMetaClaimedGenCount
	if st.hasReceipt {
		claimedGen = st.receiptClaimedTokens
	}
	equivocatedCount := st.hasWorkerMeta && st.hasReceipt && st.workerMetaClaimedGenCount != st.receiptClaimedTokens
	ids := append([]uint32(nil), st.workerMetaTokenIDs...)
	var expectedHash *[32]byte
	if st.hasTokenCommitment {
		cp := st.committedTokensHash
		expectedHash = &cp
	} else if st.workerMetaTokenIDsHash != ([32]byte{}) {
		cp := st.workerMetaTokenIDsHash
		expectedHash = &cp
	}
	s.mu.Unlock()

	var meta TaskMetaInfo
	if s.deps.TaskMeta != nil {
		if m, found := s.deps.TaskMeta(sessionID, taskID); found {
			meta = m
			if inputBytes == 0 && m.InputSizeBytes > 0 {
				inputBytes = m.InputSizeBytes
			}
		}
	}

	taskID32, err := dispatch.ParseHexHash32(taskID)
	if err != nil {
		return
	}
	spec := s.lookupSpec(meta.ModelID, meta.ProfileVersion)
	if spec != nil && spec.MaxOutputTokens == 0 && meta.MaxOutputTokens > 0 {
		spec.MaxOutputTokens = meta.MaxOutputTokens
	}

	var rec AttestationRecord
	rec.SessionID = sessionID
	rec.TaskID = taskID
	rec.UnitKind = dispatch.BillingUnitTextOutputTokens
	rec.UpdatedAt = time.Now().UTC()

	if equivocatedCount {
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
		rec.Reason = "worker_prechain_receipt_token_count_equivocation"
		s.finalizeRecord(sessionID, taskID, &rec, "suspected_token_mismatch")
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
		s.log.Warn("billingcheck: text verification internal error", "task_id", taskID, "err", err)
		return
	}

	rec.CanonicalContentSHA256 = textRes.CanonicalContentSHA256
	rec.CanonicalContentHex = "0x" + hex.EncodeToString(textRes.CanonicalContentSHA256[:])
	rec.RuleVersion = textRes.RuleVersion
	rec.AttestedBillingUnits = textRes.AttestedBillingUnits

	promptRes := dispatch.PromptTokensCheckResult{Verified: false}
	if hasMeta {
		promptRes = dispatch.CheckPromptTokensUpperBound(
			promptTokens,
			inputBytes,
			s.cfg.PromptTemplateOverheadTokens,
			0,
		)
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
		s.finalizeRecord(sessionID, taskID, &rec, "")

	case textRes.AnomalyClass == dispatch.BillingAnomalySuspectedMismatch:
		rec.BillingStatus = dispatch.BillingCheckStatusPending
		rec.BillingAnomalyClass = dispatch.BillingAnomalySuspectedMismatch
		rec.HoldForReview = true
		rec.SettlementDisposition = SettlementDispositionHoldReferenceReview
		rec.AttestedBillingDigest = textRes.AttestedBillingDigest
		rec.AttestedBillingDigestHex = "0x" + hex.EncodeToString(textRes.AttestedBillingDigest[:])
		rec.Reason = textRes.Reason
		s.finalizeRecord(sessionID, taskID, &rec, "suspected_token_mismatch")

	case hasMeta && !promptRes.Verified:
		// Output tokens decoded cleanly, but reported prompt_tokens exceeded deterministic byte upper bound.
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
		s.finalizeRecord(sessionID, taskID, &rec, "suspected_prompt_mismatch")

	default:
		// RULE_UNCOVERED (e.g., missing template spec or missing off-chain metadata):
		// hold for review without penalty or accusation digest.
		rec.BillingStatus = dispatch.BillingCheckStatusPending
		rec.BillingAnomalyClass = dispatch.BillingAnomalyRuleUncovered
		rec.HoldForReview = true
		rec.SettlementDisposition = SettlementDispositionHoldRuleUncoveredNoPenalty
		rec.Reason = textRes.Reason
		s.finalizeRecord(sessionID, taskID, &rec, "")
	}
}

func (s *Service) finalizeRecord(sessionID, taskID string, rec *AttestationRecord, alertKind string) {
	s.mu.Lock()
	st := s.getOrCreateLocked(sessionID, taskID)
	s.storeRecordLocked(st, rec)
	s.mu.Unlock()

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
				"session_id", sessionID,
				"task_id", taskID,
				"unit_kind", rec.UnitKind,
				"attested_billing_units", rec.AttestedBillingUnits,
				"attested_billing_digest", rec.AttestedBillingDigestHex,
				"settlement_disposition", rec.SettlementDisposition,
				"reason", rec.Reason)
		} else {
			s.deps.Metrics.Inc(opsmetrics.CounterBillingChecks, "pending_rule_uncovered")
			s.log.Info("billing_rule_uncovered: task marked rule-uncovered with zero miner penalty",
				"session_id", sessionID,
				"task_id", taskID,
				"unit_kind", rec.UnitKind,
				"settlement_disposition", rec.SettlementDisposition,
				"reason", rec.Reason)
		}
	}
}

// Attestation returns the latest AttestationRecord for (sessionID, taskID), if present.
func (s *Service) Attestation(sessionID, taskID string) (AttestationRecord, bool) {
	if !s.Enabled() {
		return AttestationRecord{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.tasks[taskKey(sessionID, taskID)]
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
	s.mu.Lock()
	st, ok := s.tasks[sNorm+"|"+tNorm]
	var readyCh <-chan struct{}
	var rec *AttestationRecord
	if ok {
		rec = st.record
		readyCh = st.readyCh
	}
	s.mu.Unlock()

	if rec == nil && readyCh != nil && maxWait > 0 {
		timer := time.NewTimer(maxWait)
		select {
		case <-readyCh:
		case <-timer.C:
		case <-ctx.Done():
		}
		timer.Stop()
		s.mu.Lock()
		if st2, ok2 := s.tasks[sNorm+"|"+tNorm]; ok2 {
			rec = st2.record
		}
		s.mu.Unlock()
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
// raw EncodeTokenIDs payload and schedules async verification immediately (zero chain wait).
func (s *Service) SubmitWorkerBillingMeta(
	ctx context.Context,
	sessionID, taskID string,
	proof dispatch.WorkerBillingMetadataProofV1,
	rawTokenIDs []byte,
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

	ids, err := dispatch.DecodeTokenIDs(rawTokenIDs)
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

	s.mu.Lock()
	st := s.getOrCreateLocked(sNorm, tNorm)
	st.hasWorkerMeta = true
	st.workerMetaPromptTokens = proof.PromptTokens
	st.workerMetaClaimedGenCount = proof.GeneratedTokenCount
	st.workerMetaTokenIDs = ids
	st.workerMetaTokenIDsHash = gotHash
	st.workerMetaTicketHash = strings.ToLower(strings.TrimPrefix(proof.DispatchTicketHash, "0x"))
	ready := st.finObserved || st.hasReceipt
	s.mu.Unlock()

	if ready {
		s.enqueueTextVerify(sNorm, tNorm)
	}
	return nil
}

// WorkerMetaHandler serves POST /v1/billing/worker-meta/{session_id}/{task_id}.
func (s *Service) WorkerMetaHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.Enabled() {
			http.NotFound(w, r)
			return
		}
		if !s.checkAPIKey(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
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
			http.Error(w, "invalid token IDs body", http.StatusBadRequest)
			return
		}
		if err := s.SubmitWorkerBillingMeta(r.Context(), sessionID, taskID, proof, body); err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accepted":true}`))
	})
}

// UsageHandler serves GET /v1/billing/usage/{session_id}/{task_id}?wait_ms=<0..500>.
func (s *Service) UsageHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.Enabled() {
			http.NotFound(w, r)
			return
		}
		if !s.checkAPIKey(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		sessionID := r.PathValue("session_id")
		taskID := r.PathValue("task_id")
		if _, okS := hash32text.ToInternal(sessionID); !okS {
			http.Error(w, "invalid session_id", http.StatusBadRequest)
			return
		}
		if _, okT := hash32text.ToInternal(taskID); !okT {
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
		resp, found := s.AwaitVerifiedUsage(r.Context(), sessionID, taskID, time.Duration(waitMS)*time.Millisecond)
		if !found {
			http.Error(w, `{"verified":false,"reason":"not_ready"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
}

func (s *Service) checkAPIKey(r *http.Request) bool {
	if len(s.apiKeys) == 0 {
		return true
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	token := strings.TrimSpace(strings.TrimPrefix(auth, "Bearer "))
	if token == "" {
		token = strings.TrimSpace(r.Header.Get("X-Api-Key"))
	}
	_, ok := s.apiKeys[token]
	return ok
}
