// Package diffusion implements the Builder-side rules for diffusion model profiles
// (anchor commitment schema version 3): manifest and step-checker registry verification,
// strict order input and work-unit validation, and RFC 6962 delivered-file Merkle checks.
package diffusion

import (
	"errors"
	"fmt"
	"math"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

const (
	// RuntimeClassV1 is the runtime_class of diffusion profiles.
	RuntimeClassV1 = "DIFFUSION_STEP_SAMPLE_V1"
	// RuntimeClassIVC4 is the runtime_class / profile tag of ivc4 distilled chunked-3D-VAE video profiles.
	RuntimeClassIVC4 = "ivc4"
	// RuntimeClassSpeechTranscribe is the runtime_class of SPEECH_TRANSCRIBE_V1 deterministic ASR profiles.
	RuntimeClassSpeechTranscribe = "SPEECH_TRANSCRIBE_V1"
	// CommitmentSchemaVersionV3 is the WORKER_ANCHOR_OPENING schema version for diffusion step sampling.
	CommitmentSchemaVersionV3 uint32 = 3
	// ManifestDomainV1 is the H_V1 domain for DiffusionModelProfileManifestV1.
	ManifestDomainV1 = "TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1"
	// RegistryFormatV1 is the required format string of the step checker registry file.
	RegistryFormatV1 = "ivc-registry-1"

	// MediaTypeImagePNG is the required OUTPUT media type for IMAGE_GENERATION orders.
	MediaTypeImagePNG = "image/png"
	// MediaTypeVideoMP4 is the required OUTPUT media type for VIDEO_GENERATION orders.
	MediaTypeVideoMP4 = "video/mp4"
	// MediaTypeApplicationJSON is the required OUTPUT media type for SPEECH_TRANSCRIPTION orders.
	MediaTypeApplicationJSON = "application/json"

	// MaxManifestBytes bounds fetched DiffusionModelProfileManifestV1 payloads (4 MiB).
	MaxManifestBytes = 4 << 20
	// MaxRegistryBytes bounds fetched step-checker registry payloads (4 MiB).
	MaxRegistryBytes = 4 << 20
	// MaxAuditPathLen bounds the number of 32-byte sibling hashes in output_file_path.
	MaxAuditPathLen = 64

	// MaxDiffusionInputBytes bounds buffered order input JSON validated before dispatch (4 MiB).
	MaxDiffusionInputBytes = 4 << 20

	// Fixed neutral decoding parameters required on diffusion orders.
	neutralTopPPpm             uint32 = 1_000_000
	neutralRepetitionPenalty   uint32 = 1_000_000
	workUnitDurationMillisStep uint64 = 10

	// On-chain Verifier panel parameter bounds required for diffusion order admission.
	minAnchorPanelSize                    uint32 = 1
	maxAnchorPanelSize                    uint32 = 15
	minAnchorPanelVoteWindow              uint64 = 2
	recommendedAnchorListWindowBlocks     uint64 = 1800
	recommendedAnchorPositionBeaconBlocks uint64 = 8
	minAnchorPositionBeaconBlocks         uint32 = 2
	anchorPositionDrawGraceBlocks         uint64 = 256
)

var (
	// ErrInvalidOrder reports an order that violates diffusion pre-dispatch constraints.
	ErrInvalidOrder = errors.New("NEXUS_INGRESS_DIFFUSION_ORDER_INVALID")
	// ErrUnavailable reports a transient failure fetching manifest, registry, or chain parameters.
	ErrUnavailable = errors.New("NEXUS_INGRESS_DIFFUSION_UNAVAILABLE")
	// ErrInvalidProof reports a delivered file Merkle proof mismatch or malformed proof.
	ErrInvalidProof = errors.New("NEXUS_DATA_DIFFUSION_PROOF_INVALID")
)

// ExpectedMediaType returns the required OUTPUT media type for a diffusion task type.
func ExpectedMediaType(taskType sharedv1.TaskType) (string, error) {
	switch taskType {
	case sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION:
		return MediaTypeImagePNG, nil
	case sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION:
		return MediaTypeVideoMP4, nil
	case sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION:
		return MediaTypeAudioWAV, nil
	case sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION:
		return MediaTypeApplicationJSON, nil
	default:
		return "", fmt.Errorf("%w: unsupported diffusion task_type %s", ErrInvalidOrder, taskType)
	}
}

// IsDiffusionTaskType reports whether taskType is one a whole-file panel profile serves:
// IMAGE_GENERATION, VIDEO_GENERATION, SPEECH_GENERATION or SPEECH_TRANSCRIPTION.
func IsDiffusionTaskType(taskType sharedv1.TaskType) bool {
	return taskType == sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION ||
		taskType == sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION ||
		taskType == sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION ||
		taskType == sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION
}

// ValidateOrderGenerationParams checks the fixed diffusion TaskOrderV3 fields:
// plaintext payload mode, declared diffusion task type, max_output_tokens = W > 0,
// max_output_duration = W * 10, and neutral decoding parameters.
func ValidateOrderGenerationParams(order *taskv1.TaskOrderV3, allowedTaskTypes []sharedv1.TaskType) (uint64, error) {
	if order == nil {
		return 0, fmt.Errorf("%w: order is required", ErrInvalidOrder)
	}
	if order.GetPayloadMode() != taskv1.PayloadModeV1_PAYLOAD_MODE_V1_PLAINTEXT {
		return 0, fmt.Errorf("%w: diffusion orders must use PLAINTEXT payload_mode", ErrInvalidOrder)
	}
	taskType := order.GetTaskType()
	if !IsDiffusionTaskType(taskType) {
		return 0, fmt.Errorf("%w: diffusion order task_type must be IMAGE_GENERATION, VIDEO_GENERATION, SPEECH_GENERATION or SPEECH_TRANSCRIPTION, got %s", ErrInvalidOrder, taskType)
	}
	if len(allowedTaskTypes) > 0 {
		declared := false
		for _, allowed := range allowedTaskTypes {
			if allowed == taskType {
				declared = true
				break
			}
		}
		if !declared {
			return 0, fmt.Errorf("%w: task_type %s is not declared by profile", ErrInvalidOrder, taskType)
		}
	}
	gen := order.GetGenerationParams()
	if gen == nil {
		return 0, fmt.Errorf("%w: generation_params is required", ErrInvalidOrder)
	}
	w := gen.GetMaxOutputTokens()
	if w == 0 {
		return 0, fmt.Errorf("%w: max_output_tokens (work units W) must be positive", ErrInvalidOrder)
	}
	if w > math.MaxUint64/workUnitDurationMillisStep || gen.GetMaxOutputDuration() != w*workUnitDurationMillisStep {
		return 0, fmt.Errorf("%w: max_output_duration must equal max_output_tokens * 10", ErrInvalidOrder)
	}
	dec := gen.GetDecodingParams()
	if dec == nil {
		return 0, fmt.Errorf("%w: decoding_params is required", ErrInvalidOrder)
	}
	if dec.GetSamplingEnabled() ||
		dec.GetTemperatureMilli() != 0 ||
		dec.GetTopPPpm() != neutralTopPPpm ||
		dec.GetTopK() != 0 ||
		dec.GetSeed() != 0 ||
		dec.GetPresencePenaltyMilli() != 0 ||
		dec.GetFrequencyPenaltyMilli() != 0 ||
		dec.GetRepetitionPenaltyPpm() != neutralRepetitionPenalty ||
		len(dec.GetStopSequences()) != 0 ||
		len(dec.GetStopTokenIds()) != 0 {
		return 0, fmt.Errorf("%w: diffusion order decoding_params must carry fixed neutral values", ErrInvalidOrder)
	}
	return w, nil
}

// ValidatePanelParams checks the Verifier panel parameters required to admit a diffusion order,
// regardless of the network's current anchor_audit_mode.
func ValidatePanelParams(panelSize, panelThreshold uint32, voteWindowBlocks uint64) error {
	if panelSize < minAnchorPanelSize || panelSize > maxAnchorPanelSize {
		return fmt.Errorf("%w: anchor_panel_size %d must be in [%d, %d]", ErrInvalidOrder, panelSize, minAnchorPanelSize, maxAnchorPanelSize)
	}
	wantThreshold := (2*panelSize + 2) / 3 // ceil(2 * panelSize / 3)
	if panelThreshold != wantThreshold {
		return fmt.Errorf("%w: anchor_panel_threshold %d must equal ceil(2*%d/3) = %d", ErrInvalidOrder, panelThreshold, panelSize, wantThreshold)
	}
	if voteWindowBlocks < minAnchorPanelVoteWindow {
		return fmt.Errorf("%w: anchor_panel_vote_window_blocks %d must be at least %d", ErrInvalidOrder, voteWindowBlocks, minAnchorPanelVoteWindow)
	}
	return nil
}

// PanelRetentionParams holds the on-chain task parameters needed to compute the longest life
// of a Verifier-panel anchor audit and verify that task_terminal_summary_retention_blocks outlives it.
type PanelRetentionParams struct {
	VoteWindowBlocks                   uint64
	OpenWindowBlocks                   uint64
	ProofWindowBlocks                  uint64
	VerdictWindowBlocks                uint64
	PublicationWindowBlocks            uint64
	LateWindowBlocks                   uint64
	ListWindowBlocks                   uint64
	PositionBeaconBlocks               uint32
	CandidateWindowDelayBlocks         uint64
	HandraiseWindowBlocks              uint64
	AssignmentDelayBlocks              uint64
	TaskTerminalSummaryRetentionBlocks uint64
}

// PanelAuditLifeBlocks returns the longest life of an anchor audit evaluated in Verifier-panel mode
// (including initial round, publication window, re-audit, and optional late round).
func PanelAuditLifeBlocks(p PanelRetentionParams) uint64 {
	listWindow := recommendedAnchorListWindowBlocks
	beaconBlocks := recommendedAnchorPositionBeaconBlocks
	if p.ListWindowBlocks != 0 && p.PositionBeaconBlocks >= minAnchorPositionBeaconBlocks {
		listWindow = p.ListWindowBlocks
		beaconBlocks = uint64(p.PositionBeaconBlocks)
	}
	effectiveVerdict := p.VerdictWindowBlocks
	if p.CandidateWindowDelayBlocks > 0 && p.HandraiseWindowBlocks > 0 && p.AssignmentDelayBlocks > 0 {
		if span, ok := checkedSumUint64(
			p.CandidateWindowDelayBlocks,
			p.HandraiseWindowBlocks,
			p.AssignmentDelayBlocks,
			p.AssignmentDelayBlocks,
			p.VoteWindowBlocks,
			1,
		); ok {
			parts := []uint64{p.VerdictWindowBlocks, span, span, p.PublicationWindowBlocks}
			if p.LateWindowBlocks != 0 {
				parts = append(parts, p.LateWindowBlocks, span)
			}
			if total, ok := checkedSumUint64(parts...); ok {
				effectiveVerdict = total
			}
		}
	}
	life, ok := checkedSumUint64(
		p.OpenWindowBlocks,
		p.ProofWindowBlocks,
		listWindow,
		beaconBlocks,
		anchorPositionDrawGraceBlocks,
		effectiveVerdict,
	)
	if !ok {
		return math.MaxUint64
	}
	return life
}

// ValidatePanelRetention ensures cleanup.task_terminal_summary_retention_blocks strictly exceeds
// the longest life of a Verifier-panel anchor audit, matching on-chain admission.
func ValidatePanelRetention(p PanelRetentionParams) error {
	life := PanelAuditLifeBlocks(p)
	if p.TaskTerminalSummaryRetentionBlocks <= life {
		return fmt.Errorf("%w: task_terminal_summary_retention_blocks %d must exceed panel anchor audit life %d",
			ErrInvalidOrder, p.TaskTerminalSummaryRetentionBlocks, life)
	}
	return nil
}

func checkedSumUint64(values ...uint64) (uint64, bool) {
	var total uint64
	for _, v := range values {
		next := total + v
		if next < total {
			return 0, false
		}
		total = next
	}
	return total, true
}
