package ingress

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/diffusion"
	"github.com/TrueOpen/nexus/internal/lorastore"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/taskdata"
	"github.com/TrueOpen/nexus/internal/types"
	"github.com/TrueOpen/wire/dispatch"
)

// DiffusionProfileQuerier reads ModelProfile state for diffusion pre-dispatch validation.
type DiffusionProfileQuerier interface {
	QueryProfile(ctx context.Context, modelID string, profileVersion uint32) (chaincli.ProfileState, error)
}

// DiffusionTimeoutQuerier reads the TimeoutBucket table to check work-unit W coverage.
type DiffusionTimeoutQuerier interface {
	QueryTimeoutBucket(ctx context.Context, bucketKey string, version, height uint64) (chaincli.TimeoutBucketState, error)
}

// DiffusionReceiptRelayer submits (or stages until dispatch acceptance) a verified version-3
// diffusion InferReceipt. Coordinator implements this interface.
type DiffusionReceiptRelayer interface {
	OnDiffusionInferReceipt(ctx context.Context, receipt types.InferReceiptSubmission) error
}

// DiffusionChecker performs the dispatching Builder's pre-dispatch checks on diffusion orders:
// profile lookup, fixed generation params, work-unit W spec lookup in the verified step-checker
// registry, Verifier panel parameters, timeout bucket coverage, and strict order input parsing.
type DiffusionChecker struct {
	profiles    DiffusionProfileQuerier
	panelParams chaincli.AnchorPanelParamsQuerier
	timeouts    DiffusionTimeoutQuerier
	loader      *diffusion.Loader
	loras       LoraMetaReader

	profileMu    sync.Mutex
	profileCache map[profileCacheKey]chaincli.ProfileState

	timing DiffusionTiming
}

// DiffusionTiming is what the Builder needs to tell whether the timeout the chain finds for an
// order's W is long enough for an honest Worker (wire ANCHOR_DIFFUSION_STEP_SAMPLING_V1 section
// 4.1: the timeout covers generation, upload, check and inclusion). With BlockInterval zero only
// the existence of a covering entry is checked.
type DiffusionTiming struct {
	// BlockInterval converts timeout_blocks to time.
	BlockInterval time.Duration
	// Allowance covers upload, the Builder's file check and the receipt's inclusion.
	Allowance time.Duration
	// QueueWait is the GPU wait an honest Worker may meet before it generates.
	QueueWait time.Duration
	// WorkFactor scales the registered generation time W x 10 ms to what the Workers really take
	// (a slower or shared GPU takes longer in proportion to W). Below 1 counts as 1.
	WorkFactor float64
	// LoraRate is the download rate (bytes per second) a Worker is assumed to fetch an order's LoRA
	// files at: the slowest download the LoRA store serves (lorastore Limits.MinDownloadRate). 0
	// leaves LoRA downloads out of the check.
	LoraRate int64
	// LoraFileSlack is added per LoRA file for the request, its authorization and the connection.
	LoraFileSlack time.Duration
}

// DefaultLoraFileSlack is DiffusionTiming.LoraFileSlack when the store is configured without one.
const DefaultLoraFileSlack = 15 * time.Second

// LoraDownload is the time the Worker is allowed to fetch files LoRA files of bytes bytes in all,
// one after the other: bytes / LoraRate, rounded up to the second, + files x LoraFileSlack. Zero
// without files or without LoraRate.
func (t DiffusionTiming) LoraDownload(bytes int64, files int) time.Duration {
	if files == 0 || t.LoraRate <= 0 {
		return 0
	}
	seconds := (max(bytes, 0) + t.LoraRate - 1) / t.LoraRate
	d := time.Duration(math.MaxInt64)
	if seconds < int64(math.MaxInt64/int64(time.Second)) {
		d = time.Duration(seconds) * time.Second
	}
	for i := 0; i < files; i++ {
		d = satAdd(d, t.LoraFileSlack)
	}
	return d
}

// WorkUnitTime is the registered batch-1 generation time of W: W is counted in units of 10 ms.
const WorkUnitTime = 10 * time.Millisecond

// Need is the time an order of W work units needs before its inference deadline:
// W x 10 ms x WorkFactor + QueueWait + Allowance, saturating at the largest duration.
func (t DiffusionTiming) Need(w uint64) time.Duration {
	return satAdd(satAdd(t.Generation(w), t.QueueWait), t.Allowance)
}

// Generation is the generation time the Builder allows an order of W work units:
// W x 10 ms x WorkFactor (a factor below 1, or NaN, counts as 1), saturating at the largest duration.
func (t DiffusionTiming) Generation(w uint64) time.Duration {
	f := t.WorkFactor
	if !(f >= 1) {
		f = 1
	}
	gen := float64(w) * float64(WorkUnitTime) * f
	if gen >= math.MaxInt64 {
		return math.MaxInt64
	}
	return time.Duration(math.Ceil(gen))
}

func satAdd(a, b time.Duration) time.Duration {
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// WithTiming sets the timing the timeout check uses and returns the checker.
func (c *DiffusionChecker) WithTiming(timing DiffusionTiming) *DiffusionChecker {
	if c != nil {
		c.timing = timing
	}
	return c
}

// LoraMetaReader reads the meta of a file in the Builder's LoRA store (wire
// docs/ANCHOR_DIFFUSION_LORA_V1.md section 5.1); lorastore.ErrNotFound when it holds no such file.
type LoraMetaReader interface {
	Meta(sha256 string) (lorastore.Meta, error)
}

// SetLoraStore sets the LoRA store orders naming LoRA files are checked against before dispatch.
// Without one, every order naming a LoRA is refused lora_unavailable.
func (c *DiffusionChecker) SetLoraStore(store LoraMetaReader) {
	if c != nil && store != nil {
		c.loras = store
	}
}

type profileCacheKey struct {
	modelID        string
	profileVersion uint32
}

// NewDiffusionChecker constructs a DiffusionChecker. profiles and loader are required;
// panelParams and timeouts are checked whenever non-nil.
func NewDiffusionChecker(
	profiles DiffusionProfileQuerier,
	panelParams chaincli.AnchorPanelParamsQuerier,
	timeouts DiffusionTimeoutQuerier,
	loader *diffusion.Loader,
) *DiffusionChecker {
	if profiles == nil {
		return nil
	}
	if loader == nil {
		loader = diffusion.NewLoader(nil)
	}
	return &DiffusionChecker{
		profiles:     profiles,
		panelParams:  panelParams,
		timeouts:     timeouts,
		loader:       loader,
		profileCache: make(map[profileCacheKey]chaincli.ProfileState),
	}
}

func (c *DiffusionChecker) loadProfile(ctx context.Context, modelID string, version uint32) (chaincli.ProfileState, error) {
	key := profileCacheKey{modelID: modelID, profileVersion: version}
	c.profileMu.Lock()
	if cached, ok := c.profileCache[key]; ok {
		c.profileMu.Unlock()
		return cached, nil
	}
	c.profileMu.Unlock()

	profile, err := c.profiles.QueryProfile(ctx, modelID, version)
	if err != nil {
		if errors.Is(err, chaincli.ErrNotFound) {
			return chaincli.ProfileState{}, fmt.Errorf("%w: model profile not found", diffusion.ErrInvalidOrder)
		}
		return chaincli.ProfileState{}, fmt.Errorf("%w: query profile: %v", diffusion.ErrUnavailable, err)
	}
	// Profile runtime_class, task_types, manifest_hash, and registration_hash are immutable per version.
	c.profileMu.Lock()
	if len(c.profileCache) >= 1024 {
		clear(c.profileCache)
	}
	c.profileCache[key] = profile
	c.profileMu.Unlock()
	return profile, nil
}

// CheckHeader checks whether order targets a diffusion profile; if so, it validates the fixed
// diffusion TaskOrderV3 fields, work-unit W spec match in the verified step-checker registry,
// Verifier panel parameters, and timeout bucket coverage. Text orders return (false, nil).
func (c *DiffusionChecker) CheckHeader(ctx context.Context, order *taskv1.TaskOrderV3) (bool, error) {
	if c == nil || order == nil {
		return false, nil
	}
	modelID := hex.EncodeToString(order.GetModelId())
	profile, err := c.loadProfile(ctx, modelID, order.GetProfileVersion())
	if err != nil {
		// If profile query fails on a non-diffusion task type, let the normal chain precheck
		// report it; for explicit IMAGE_GENERATION / VIDEO_GENERATION / SPEECH_GENERATION orders,
		// fail closed here.
		if diffusion.IsDiffusionTaskType(order.GetTaskType()) {
			return false, err
		}
		return false, nil
	}
	if !profile.IsDiffusion() {
		if diffusion.IsDiffusionTaskType(order.GetTaskType()) {
			return false, fmt.Errorf("%w: task_type %s requires a diffusion profile", diffusion.ErrInvalidOrder, order.GetTaskType())
		}
		return false, nil
	}

	w, err := diffusion.ValidateOrderGenerationParams(order, profile.TaskTypes)
	if err != nil {
		return true, err
	}

	entry, err := c.loader.LoadEntry(ctx, diffusion.ProfileRef{
		ModelID:          modelID,
		ProfileVersion:   order.GetProfileVersion(),
		ManifestURI:      profile.ManifestURI,
		ManifestHash:     profile.ManifestHash,
		RegistrationHash: profile.AnchorRegistrationHash,
	})
	if err != nil {
		return true, err
	}
	if _, err := entry.SpecByWorkUnits(w, order.GetTaskType()); err != nil {
		return true, err
	}

	if c.panelParams != nil {
		params, err := c.panelParams.QueryAnchorPanelParams(ctx)
		if err != nil {
			return true, fmt.Errorf("%w: query anchor panel params: %v", diffusion.ErrUnavailable, err)
		}
		if err := diffusion.ValidatePanelParams(params.PanelSize, params.PanelThreshold, params.VoteWindowBlocks); err != nil {
			return true, err
		}
		if err := diffusion.ValidatePanelRetention(diffusion.PanelRetentionParams{
			VoteWindowBlocks:                   params.VoteWindowBlocks,
			OpenWindowBlocks:                   params.OpenWindowBlocks,
			ProofWindowBlocks:                  params.ProofWindowBlocks,
			VerdictWindowBlocks:                params.VerdictWindowBlocks,
			PublicationWindowBlocks:            params.PublicationWindowBlocks,
			LateWindowBlocks:                   params.LateWindowBlocks,
			ListWindowBlocks:                   params.ListWindowBlocks,
			PositionBeaconBlocks:               params.PositionBeaconBlocks,
			CandidateWindowDelayBlocks:         params.CandidateWindowDelayBlocks,
			HandraiseWindowBlocks:              params.HandraiseWindowBlocks,
			AssignmentDelayBlocks:              params.AssignmentDelayBlocks,
			TaskTerminalSummaryRetentionBlocks: params.TaskTerminalSummaryRetentionBlocks,
		}); err != nil {
			return true, err
		}
		if params.GenerationMaxOutputTokens > 0 && w > params.GenerationMaxOutputTokens {
			return true, fmt.Errorf("%w: work units W=%d exceeds chain max_output_tokens %d",
				diffusion.ErrInvalidOrder, w, params.GenerationMaxOutputTokens)
		}
	}

	if err := c.checkTimeoutCovers(ctx, order, w, 0, 0); err != nil {
		return true, err
	}

	return true, nil
}

// checkTimeoutCovers checks that the timeout the chain finds for W in the order's timeout bucket
// is an entry at all and, with a block interval, long enough for an honest Worker: Need(W), plus
// the download of the order's loraFiles LoRA files of loraBytes bytes (LoraDownload).
func (c *DiffusionChecker) checkTimeoutCovers(ctx context.Context, order *taskv1.TaskOrderV3, w uint64, loraBytes int64, loraFiles int) error {
	if c.timeouts == nil || order.GetTimeoutBucketVersion() == 0 {
		return nil
	}
	bucket, err := c.timeouts.QueryTimeoutBucket(ctx, defaultTimeoutBucketKey, order.GetTimeoutBucketVersion(), 0)
	if err != nil {
		if errors.Is(err, chaincli.ErrNotFound) {
			return fmt.Errorf("%w: timeout bucket %q version %d not found",
				diffusion.ErrInvalidOrder, defaultTimeoutBucketKey, order.GetTimeoutBucketVersion())
		}
		return fmt.Errorf("%w: query timeout bucket: %v", diffusion.ErrUnavailable, err)
	}
	blocks, ok := timeoutForWorkUnits(bucket.Entries, w)
	if !ok {
		return fmt.Errorf("%w: timeout bucket %q version %d has no entry covering W=%d",
			diffusion.ErrInvalidOrder, defaultTimeoutBucketKey, order.GetTimeoutBucketVersion(), w)
	}
	interval := c.timing.BlockInterval
	if interval <= 0 {
		return nil
	}
	// An honest Worker must be able to finish inside the timeout, or it is slashed for the
	// network's sizing. Neither the user nor a retry can change that: the order is not
	// dispatched (FailedPrecondition), and the operator raises the bucket or the profile's W.
	have := time.Duration(math.MaxInt64)
	if blocks < uint64(math.MaxInt64/int64(interval)) {
		have = time.Duration(blocks) * interval
	}
	lora := c.timing.LoraDownload(loraBytes, loraFiles)
	if need := satAdd(c.timing.Need(w), lora); have < need {
		loraPart := ""
		if lora > 0 {
			loraPart = fmt.Sprintf(" + %s to download %d LoRA files of %d bytes", lora, loraFiles, loraBytes)
		}
		return fmt.Errorf("timeout bucket %q version %d gives W=%d %d blocks (%s at %s per block), "+
			"less than the %s an honest Worker needs (%s generation, W x 10 ms x work factor %g, + %s GPU queue + %s upload, check and inclusion%s)",
			defaultTimeoutBucketKey, order.GetTimeoutBucketVersion(), w, blocks, have, interval, need,
			c.timing.Generation(w), max(c.timing.WorkFactor, 1), c.timing.QueueWait, c.timing.Allowance, loraPart)
	}
	return nil
}

// CheckInput strictly validates image or video order input bytes before dispatch.
func (c *DiffusionChecker) CheckInput(raw []byte) error {
	_, err := diffusion.ParseOrderInput(raw)
	return err
}

// CheckOrderInput strictly validates the input bytes of an order CheckHeader reported as a
// diffusion order. An image or video order takes the four-member input; a speech order takes the
// input of its entry's form (phonemes, or a Qwen3-TTS text form whose voice profile is checked on
// the CPU here) and must also have a checker request: a registered voice and language, phonemes
// inside the registered alphabet, and W naming the smallest open spec that fits the input
// (wire docs/ANCHOR_SPEECH_GENERATION_V1.md sections 3 and 4).
//
// An image order for an entry with an order_input block (wire docs/ANCHOR_DIFFUSION_REFERENCE_IMAGES_V1.md)
// takes the five-member input with reference images, and the spec W names must take as many references.
// With an order_input.lora block (wire docs/ANCHOR_DIFFUSION_LORA_V1.md) the input also names LoRA
// files, the spec must take as many, and the Builder's LoRA store must hold each file checked
// against the profile's registration (section 5.2).
func (c *DiffusionChecker) CheckOrderInput(ctx context.Context, order *taskv1.TaskOrderV3, raw []byte) error {
	_, err := c.checkOrderInput(ctx, order, raw)
	return err
}

// LoraRefRecorder records that a dispatched task names a stored LoRA or MediaCAS file, so the
// store authorizes task participants and keeps the file until the task is final (lorastore.Store implements it).
type LoraRefRecorder interface {
	AddRef(sha, sessionID, taskID string) error
}

// MediaCASRefBinder records a kind-pinned task reference in the MediaCAS store for an already-stored asset.
type MediaCASRefBinder interface {
	BindTaskRefKind(sha, kind, sessionID, taskID string) error
}

// MediaCASPlaintextReader reads verified plaintext bytes of a stored MediaCAS asset for pre-dispatch CPU checks.
type MediaCASPlaintextReader interface {
	ReadPlaintext(sha string) ([]byte, error)
}

type casOwnerContextKey struct{}

type casOwnerContext struct {
	owner                string
	uploader             string
	gatewayAuthenticated bool
}

// WithCASOwnerContext attaches authenticated gateway owner/uploader headers to ctx for NX-S3 owner binding checks.
func WithCASOwnerContext(ctx context.Context, owner, uploader string, gatewayAuthenticated bool) context.Context {
	return context.WithValue(ctx, casOwnerContextKey{}, casOwnerContext{
		owner:                strings.TrimSpace(owner),
		uploader:             strings.TrimSpace(uploader),
		gatewayAuthenticated: gatewayAuthenticated,
	})
}

type orderCASRef struct {
	kind   string
	sha256 string
}

// CheckOrderInputFor is CheckOrderInput for the order of (sessionID, taskID), which also records in
// the LoRA / MediaCAS store that the task names each of its private assets (LoRA weights,
// voice_prompt_sha256 for speech cloning, or audio_sha256 for speech transcription).
func (c *DiffusionChecker) CheckOrderInputFor(ctx context.Context, order *taskv1.TaskOrderV3, raw []byte, sessionID, taskID string) error {
	refs, err := c.checkOrderInput(ctx, order, raw)
	if err != nil || len(refs) == 0 || c.loras == nil {
		return err
	}
	binder, hasBinder := c.loras.(MediaCASRefBinder)
	recorder, hasRecorder := c.loras.(LoraRefRecorder)
	if !hasBinder && !hasRecorder {
		return nil
	}
	for _, ref := range refs {
		if ref.kind == lorastore.AssetKindLoRA {
			if !hasRecorder {
				continue
			}
			if err := recorder.AddRef(ref.sha256, sessionID, taskID); err != nil {
				return fmt.Errorf("%w: record that task %s names LoRA %s: %v", diffusion.ErrUnavailable, taskID, ref.sha256, err)
			}
			continue
		}
		sess := sessionID
		if sess == "" && taskID != "" {
			sess = "*"
		}
		if hasBinder {
			err := binder.BindTaskRefKind(ref.sha256, ref.kind, sess, taskID)
			if errors.Is(err, lorastore.ErrKindConflict) {
				return &diffusion.RequestError{
					Code:   "cas_kind_conflict",
					Detail: fmt.Sprintf("MediaCAS asset %s kind conflicts with required kind %q", ref.sha256, ref.kind),
				}
			}
			if err != nil {
				return fmt.Errorf("%w: record that task %s names MediaCAS %s %s: %v", diffusion.ErrUnavailable, taskID, ref.kind, ref.sha256, err)
			}
			continue
		}
		if err := recorder.AddRef(ref.sha256, sess, taskID); err != nil {
			return fmt.Errorf("%w: record that task %s names MediaCAS %s %s: %v", diffusion.ErrUnavailable, taskID, ref.kind, ref.sha256, err)
		}
	}
	return nil
}

func (c *DiffusionChecker) checkOrderInput(ctx context.Context, order *taskv1.TaskOrderV3, raw []byte) ([]orderCASRef, error) {
	switch order.GetTaskType() {
	case sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION:
		entry, _, err := c.orderEntry(ctx, order)
		if err != nil {
			return nil, err
		}
		input, err := diffusion.ParseTranscribeOrderInput(raw)
		if err != nil {
			return nil, err
		}
		w := order.GetGenerationParams().GetMaxOutputTokens()
		spec, err := entry.CheckTranscribeRequest(w, order.GetTaskType(), input)
		if err != nil {
			return nil, err
		}
		if input.AudioSHA256 == "" {
			return nil, nil
		}
		meta, err := c.checkMediaCASAsset(ctx, order, input.AudioSHA256, lorastore.AssetKindAudioIn)
		if err != nil {
			return nil, err
		}
		audioChunks := meta.AudioChunks
		if meta.AudioDurationMs > 0 && entry.Transcribe != nil && entry.Transcribe.ChunkSeconds > 0 {
			chunkMs := entry.Transcribe.ChunkSeconds * 1000
			durChunks := (meta.AudioDurationMs + chunkMs - 1) / chunkMs
			if durChunks == 0 {
				durChunks = 1
			}
			if durChunks > audioChunks {
				audioChunks = durChunks
			}
		}
		if err := entry.CheckTranscribeAudioChunks(spec, audioChunks, w); err != nil {
			return nil, err
		}
		return []orderCASRef{{kind: lorastore.AssetKindAudioIn, sha256: input.AudioSHA256}}, nil

	case sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION:
		entry, _, err := c.orderEntry(ctx, order)
		if err != nil {
			return nil, err
		}
		// The input is read by the input form and voice_prompt_policy of the entry the profile
		// registers: phonemes, or one of the text forms (qwen-custom, qwen-design, qwen-clone,
		// qwen-clone-cas). A non-speech entry reads it as phonemes and is refused for its kind below.
		form := diffusion.SpeechInputPhonemes
		policy := ""
		if entry.IsSpeech() && !entry.IsTranscribe() && entry.Speech != nil {
			form = entry.Speech.Input
			policy = entry.Speech.VoicePromptPolicy
		}
		input, err := diffusion.ParseSpeechOrderInputFormWithPolicy(raw, form, policy)
		if err != nil {
			return nil, err
		}
		if _, _, err = entry.CheckSpeechRequest(order.GetGenerationParams().GetMaxOutputTokens(), order.GetTaskType(), input); err != nil {
			return nil, err
		}
		if input.VoicePromptSHA256 == "" {
			return nil, nil
		}
		meta, err := c.checkMediaCASAsset(ctx, order, input.VoicePromptSHA256, lorastore.AssetKindVoice)
		if err != nil {
			return nil, err
		}
		if err := c.checkStoredVoicePrompt(entry, input.VoicePromptSHA256, meta); err != nil {
			return nil, err
		}
		return []orderCASRef{{kind: lorastore.AssetKindVoice, sha256: input.VoicePromptSHA256}}, nil

	default:
		entry, registration, err := c.orderEntry(ctx, order)
		if err != nil {
			return nil, err
		}
		if entry.OrderInput == nil {
			_, err := diffusion.ParseOrderInputForEntry(raw, entry)
			return nil, err
		}
		input, err := diffusion.ParseRefOrderInput(raw, entry.OrderInput)
		if err != nil {
			return nil, err
		}
		w := order.GetGenerationParams().GetMaxOutputTokens()
		if _, err = entry.CheckRefRequest(w, order.GetTaskType(), input); err != nil {
			return nil, err
		}
		loraBytes, err := c.checkLoraFiles(ctx, order, input.Loras, registration)
		if err != nil || len(input.Loras) == 0 {
			return loraCASRefs(input.Loras), err
		}
		// The Worker downloads the files before it generates: the timeout must cover that too.
		return loraCASRefs(input.Loras), c.checkTimeoutCovers(ctx, order, w, loraBytes, len(input.Loras))
	}
}

func loraCASRefs(loras []diffusion.LoRA) []orderCASRef {
	if len(loras) == 0 {
		return nil
	}
	out := make([]orderCASRef, len(loras))
	for i, l := range loras {
		out[i] = orderCASRef{kind: lorastore.AssetKindLoRA, sha256: l.SHA256}
	}
	return out
}

func unavailableCodeForKind(kind string) string {
	switch kind {
	case lorastore.AssetKindVoice:
		return diffusion.RequestVoiceUnavailable
	case lorastore.AssetKindAudioIn:
		return diffusion.RequestAudioUnavailable
	default:
		return diffusion.RequestLoraUnavailable
	}
}

func isBech32ChainAddress(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return false
	}
	raw, err := dispatch.AddressBytes(trimmed)
	return err == nil && len(raw) == 20
}

// checkCASAssetOwner enforces NX-S3 ownership binding when meta.HasOwner() is true:
//   - If meta.Owner (or every owner in meta.Owners) is an on-chain bech32 address, the signed order's
//     UserAddress (or authenticated gateway owner header) MUST match;
//   - If meta.Owner is an opaque gateway account ID (e.g. "acct-..."), either the signed order's
//     UserAddress, an authenticated gateway X-Cas-Owner / X-Lora-Uploader header, OR an authenticated
//     gateway connection without conflicting X-Cas-Owner header is required (blocking all unauthenticated
//     direct-SDK users and cross-account gateway spoofing).
func (c *DiffusionChecker) checkCASAssetOwner(ctx context.Context, order *taskv1.TaskOrderV3, meta lorastore.Meta) error {
	if !meta.HasOwner() {
		return nil
	}
	orderUser := strings.TrimSpace(order.GetUserAddress())
	var gwCtx casOwnerContext
	if v, ok := ctx.Value(casOwnerContextKey{}).(casOwnerContext); ok {
		gwCtx = v
	}
	var candidates []string
	if orderUser != "" {
		candidates = append(candidates, orderUser)
	}
	if gwCtx.gatewayAuthenticated {
		if gwCtx.owner != "" {
			candidates = append(candidates, gwCtx.owner)
		}
		if gwCtx.uploader != "" {
			candidates = append(candidates, gwCtx.uploader)
		}
	}
	if meta.MatchesOwner(candidates...) {
		return nil
	}
	// If the gateway authenticated the RPC via ingress API key and omitted per-RPC X-Cas-Owner header
	// (e.g. trueopen-sdk client.openTask) while meta.Owner is a non-bech32 gateway account ID, allow
	// only when no conflicting X-Cas-Owner header was supplied.
	if gwCtx.gatewayAuthenticated && gwCtx.owner == "" && !isBech32ChainAddress(meta.Owner) {
		allOpaque := true
		for _, o := range meta.Owners {
			if isBech32ChainAddress(o) {
				allOpaque = false
				break
			}
		}
		if allOpaque {
			return nil
		}
	}
	return &diffusion.RequestError{
		Code:   diffusion.RequestCASOwnerMismatch,
		Detail: fmt.Sprintf("MediaCAS asset %s owner does not match order submitter", meta.SHA256),
	}
}

// checkMediaCASAsset verifies that the Builder's MediaCAS store ALREADY holds sha with matching
// expectedKind and matching owner binding BEFORE admitting/dispatching the order (NX-S1, NX-S3, NX-F1).
func (c *DiffusionChecker) checkMediaCASAsset(ctx context.Context, order *taskv1.TaskOrderV3, sha, expectedKind string) (lorastore.Meta, error) {
	unavailCode := unavailableCodeForKind(expectedKind)
	if c.loras == nil {
		return lorastore.Meta{}, &diffusion.RequestError{
			Code:   unavailCode,
			Detail: fmt.Sprintf("this Builder has no MediaCAS store for %s %s", expectedKind, sha),
		}
	}
	meta, err := c.loras.Meta(sha)
	if errors.Is(err, lorastore.ErrNotFound) {
		return lorastore.Meta{}, &diffusion.RequestError{
			Code:   unavailCode,
			Detail: fmt.Sprintf("MediaCAS %s %s is not in the store", expectedKind, sha),
		}
	}
	if err != nil {
		return lorastore.Meta{}, fmt.Errorf("%w: read MediaCAS store meta %s: %v", diffusion.ErrUnavailable, sha, err)
	}
	if got := lorastore.EffectiveKind(meta); got != expectedKind {
		return lorastore.Meta{}, &diffusion.RequestError{
			Code:   "cas_kind_conflict",
			Detail: fmt.Sprintf("MediaCAS asset %s has kind %q, order requires %q", sha, got, expectedKind),
		}
	}
	if err := c.checkCASAssetOwner(ctx, order, meta); err != nil {
		return lorastore.Meta{}, err
	}
	return meta, nil
}

// checkStoredVoicePrompt validates the stored voice_prompt structure against entry.Speech on CPU
// before admitting a qwen-clone / qwen-clone-cas order (NX-S2).
func (c *DiffusionChecker) checkStoredVoicePrompt(entry diffusion.Entry, sha string, meta lorastore.Meta) error {
	if entry.Speech == nil {
		return nil
	}
	if reader, ok := c.loras.(MediaCASPlaintextReader); ok {
		plain, err := reader.ReadPlaintext(sha)
		if err != nil {
			if errors.Is(err, lorastore.ErrNotFound) {
				return &diffusion.RequestError{
					Code:   diffusion.RequestVoiceUnavailable,
					Detail: fmt.Sprintf("MediaCAS voice %s is not in the store", sha),
				}
			}
			return fmt.Errorf("%w: read MediaCAS voice %s: %v", diffusion.ErrUnavailable, sha, err)
		}
		trimmed := bytes.TrimSpace(plain)
		if len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[') {
			vp, pErr := diffusion.ParseVoicePromptJSON(plain)
			if pErr != nil {
				return pErr
			}
			return diffusion.CheckVoicePrompt(*entry.Speech, vp)
		}
	}
	if !meta.VoiceChecked {
		return &diffusion.RequestError{
			Code:   diffusion.RequestVoicePromptMalformed,
			Detail: fmt.Sprintf("MediaCAS voice %s has not passed structural voice prompt verification", sha),
		}
	}
	return nil
}

// checkLoraFiles is section 5.2: every LoRA the order names must be in the store (else
// lora_unavailable), match owner binding when set (NX-S3), and be checked against the profile's
// registration hash (else lora_file). It returns the files' total size.
func (c *DiffusionChecker) checkLoraFiles(ctx context.Context, order *taskv1.TaskOrderV3, loras []diffusion.LoRA, registration string) (int64, error) {
	if len(loras) == 0 {
		return 0, nil
	}
	var total int64
	registration, regErr := lorastore.NormalizeRegistration(registration)
	for _, l := range loras {
		if c.loras == nil {
			return 0, &diffusion.RequestError{Code: diffusion.RequestLoraUnavailable, Detail: "this Builder has no LoRA store"}
		}
		meta, err := c.loras.Meta(l.SHA256)
		if errors.Is(err, lorastore.ErrNotFound) {
			return 0, &diffusion.RequestError{Code: diffusion.RequestLoraUnavailable, Detail: fmt.Sprintf("LoRA %s is not in the store", l.SHA256)}
		}
		if err != nil {
			return 0, fmt.Errorf("%w: read LoRA store meta %s: %v", diffusion.ErrUnavailable, l.SHA256, err)
		}
		if gotKind := lorastore.EffectiveKind(meta); gotKind != lorastore.AssetKindLoRA {
			return 0, &diffusion.RequestError{Code: diffusion.RequestLoraFile,
				Detail: fmt.Sprintf("MediaCAS asset %s has kind %q, order requires lora", l.SHA256, gotKind)}
		}
		if err := c.checkCASAssetOwner(ctx, order, meta); err != nil {
			return 0, err
		}
		if regErr != nil || !slices.Contains(meta.Checked, registration) {
			return 0, &diffusion.RequestError{Code: diffusion.RequestLoraFile,
				Detail: fmt.Sprintf("LoRA %s was not checked against registration %s", l.SHA256, registration)}
		}
		total = satAdd64(total, meta.Size)
	}
	return total, nil
}

func satAdd64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + max(b, 0)
}

// orderEntry is the verified registry entry of the order's profile (cached by the loader), with
// the profile's registration hash.
func (c *DiffusionChecker) orderEntry(ctx context.Context, order *taskv1.TaskOrderV3) (diffusion.Entry, string, error) {
	modelID := hex.EncodeToString(order.GetModelId())
	profile, err := c.loadProfile(ctx, modelID, order.GetProfileVersion())
	if err != nil {
		return diffusion.Entry{}, "", err
	}
	entry, err := c.loader.LoadEntry(ctx, diffusion.ProfileRef{
		ModelID:          modelID,
		ProfileVersion:   order.GetProfileVersion(),
		ManifestURI:      profile.ManifestURI,
		ManifestHash:     profile.ManifestHash,
		RegistrationHash: profile.AnchorRegistrationHash,
	})
	return entry, profile.AnchorRegistrationHash, err
}

const defaultTimeoutBucketKey = "default"

// timeoutForWorkUnits is the chain's lookup (node x/task timeoutForWorkUnits): the first entry, in
// table order, whose upper bound covers W gives the timeout. An entry with zero blocks covers
// nothing a Worker could finish.
func timeoutForWorkUnits(entries []chaincli.TimeoutBucketEntry, w uint64) (uint64, bool) {
	for _, e := range entries {
		if w <= e.MaxWorkUnits {
			return e.TimeoutBlocks, e.TimeoutBlocks > 0
		}
	}
	return 0, false
}

func mapDiffusionErr(err error) error {
	switch {
	case errors.Is(err, diffusion.ErrUnavailable):
		return connect.NewError(connect.CodeUnavailable, err)
	case errors.Is(err, diffusion.ErrInvalidOrder):
		return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("%w: %v", taskdata.ErrRequestMalformed, err))
	default:
		return connect.NewError(connect.CodeFailedPrecondition, err)
	}
}

// WithDiffusionChecker enables pre-dispatch validation for diffusion orders on OpenTask.
func WithDiffusionChecker(checker *DiffusionChecker) Option {
	return func(s *Server) {
		s.diffusion = checker
	}
}

func withDiffusionChecker(checker *DiffusionChecker) serviceOption {
	return func(s *service) {
		s.diffusion = checker
	}
}

// diffusionReceiptSubmission validates a version-3 diffusion InferReceiptV3 from
// UploadTaskResultObjectHeaderV1 and converts it into a Coordinator InferReceiptSubmission.
func diffusionReceiptSubmission(sessionID string, pb *taskv1.InferReceiptV3, chainID string) (types.InferReceiptSubmission, error) {
	if pb == nil {
		return types.InferReceiptSubmission{}, fmt.Errorf("%w: infer_receipt is required", taskdata.ErrMalformed)
	}
	if pb.GetChainId() != chainID {
		return types.InferReceiptSubmission{}, fmt.Errorf("%w: receipt chain_id mismatch", taskdata.ErrMalformed)
	}
	if err := nodecontract.ValidateDiffusionInferReceiptV3(pb); err != nil {
		return types.InferReceiptSubmission{}, fmt.Errorf("%w: %v", taskdata.ErrMalformed, err)
	}
	digest, err := nodecontract.InferReceiptSigningDigest(pb)
	if err != nil {
		return types.InferReceiptSubmission{}, fmt.Errorf("%w: %v", taskdata.ErrMalformed, err)
	}
	if len(pb.GetServiceSignature()) != 64 {
		return types.InferReceiptSubmission{}, fmt.Errorf("%w: receipt service_signature must be 64 bytes", taskdata.ErrMalformed)
	}
	commitments := make([]types.EvidenceCommitment, 0, len(pb.GetRequiredEvidenceCommitments()))
	for _, c := range pb.GetRequiredEvidenceCommitments() {
		commitments = append(commitments, types.EvidenceCommitment{
			Kind:             uint32(c.GetEvidenceKind()),
			HashOrRoot:       append([]byte(nil), c.GetEvidenceHashOrRoot()...),
			EncodedSizeBytes: c.GetEncodedSizeBytes(),
		})
	}
	return types.InferReceiptSubmission{
		SchemaVersion:             pb.GetSchemaVersion(),
		ChainID:                   pb.GetChainId(),
		SessionID:                 sessionID,
		TaskID:                    hex.EncodeToString(pb.GetTaskId()),
		TaskHash:                  hex.EncodeToString(pb.GetTaskHash()),
		WorkerAddress:             pb.GetWorkerOperatorAddress(),
		ServiceAuthorizationNonce: pb.GetServiceAuthorizationNonce(),
		GenerationParamsDigest:    append([]byte(nil), pb.GetGenerationParamsDigest()...),
		OutputHash:                append([]byte(nil), pb.GetOutputHash()...),
		OutputSizeBytes:           pb.GetOutputSizeBytes(),
		EvidenceCommitments:       commitments,
		ExpiryHeight:              pb.GetExpiryHeight(),
		GeneratedTokenCount:       pb.GetGeneratedTokenCount(),
		OutputLeafCount:           pb.GetOutputLeafCount(),
		OutputKeyCommitment:       append([]byte(nil), pb.GetOutputKeyCommitment()...),
		WorkerTokenKeyCommitment:  append([]byte(nil), pb.GetWorkerTokenKeyCommitment()...),
		WorkerValueKeyCommitment:  append([]byte(nil), pb.GetWorkerValueKeyCommitment()...),
		CiphertextOutputRoot:      append([]byte(nil), pb.GetCiphertextOutputRoot()...),
		DispatchTicketHash:        append([]byte(nil), pb.GetDispatchTicketHash()...),
		InferReceiptHash:          append([]byte(nil), digest[:]...),
		WorkerServiceSignature:    append([]byte(nil), pb.GetServiceSignature()...),
	}, nil
}
