package nodecontract

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

const domainTaskGenerationParamsV1 = "TRUEOPEN_TASK_GENERATION_PARAMS_V1"

// GenerationParamsDigestHex computes the Task-level generation_params_digest
// (H_V1("TRUEOPEN_TASK_GENERATION_PARAMS_V1", CanonicalJSONV1(...))) from an order,
// matching the on-chain TaskAssignmentState.generation_params_digest derivation.
func GenerationParamsDigestHex(order *taskv1.TaskOrderV3) (string, error) {
	if order == nil {
		return "", errors.New("order is nil")
	}
	modelID := order.GetModelId()
	if len(modelID) != sha256.Size {
		return "", fmt.Errorf("model_id must be %d bytes", sha256.Size)
	}
	if order.GetProfileVersion() == 0 {
		return "", errors.New("profile_version must be positive")
	}
	taskTypeName, err := generationTaskTypeName(order.GetTaskType())
	if err != nil {
		return "", err
	}
	params := order.GetGenerationParams()
	if params == nil || params.GetGenerationParamsSchemaVersion() != GenerationParamsSchemaVersionV1 {
		return "", fmt.Errorf("generation_params_schema_version must be %d", GenerationParamsSchemaVersionV1)
	}
	if params.GetMaxOutputTokens() == 0 || params.GetMaxOutputDuration() == 0 {
		return "", errors.New("max_output_tokens and max_output_duration must be positive")
	}
	dec := params.GetDecodingParams()
	if dec == nil {
		return "", errors.New("decoding_params is required")
	}

	stopSequences := dec.GetStopSequences()
	if stopSequences == nil {
		stopSequences = []string{}
	}
	stopTokenIDs := dec.GetStopTokenIds()
	if stopTokenIDs == nil {
		stopTokenIDs = []uint32{}
	}

	// Keys are emitted in strict UTF-8 byte ascending order matching CanonicalJSONV1.
	var b strings.Builder
	b.Grow(256)
	b.WriteString(`{"decoding_params":{"frequency_penalty_milli":`)
	fmt.Fprintf(&b, "%d", dec.GetFrequencyPenaltyMilli())
	b.WriteString(`,"presence_penalty_milli":`)
	fmt.Fprintf(&b, "%d", dec.GetPresencePenaltyMilli())
	b.WriteString(`,"repetition_penalty_ppm":`)
	fmt.Fprintf(&b, "%d", dec.GetRepetitionPenaltyPpm())
	b.WriteString(`,"sampling_enabled":`)
	if dec.GetSamplingEnabled() {
		b.WriteString("true")
	} else {
		b.WriteString("false")
	}
	b.WriteString(`,"seed":`)
	fmt.Fprintf(&b, "%d", dec.GetSeed())
	b.WriteString(`,"stop_sequences":[`)
	for i, s := range stopSequences {
		if i > 0 {
			b.WriteByte(',')
		}
		enc, err := encodeCanonicalJSONString(s)
		if err != nil {
			return "", fmt.Errorf("marshal stop_sequences[%d]: %w", i, err)
		}
		b.Write(enc)
	}
	b.WriteString(`],"stop_token_ids":[`)
	for i, id := range stopTokenIDs {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%d", id)
	}
	b.WriteString(`],"temperature_milli":`)
	fmt.Fprintf(&b, "%d", dec.GetTemperatureMilli())
	b.WriteString(`,"top_k":`)
	fmt.Fprintf(&b, "%d", dec.GetTopK())
	b.WriteString(`,"top_p_ppm":`)
	fmt.Fprintf(&b, "%d", dec.GetTopPPpm())
	b.WriteString(`},"generation_params_schema_version":`)
	fmt.Fprintf(&b, "%d", params.GetGenerationParamsSchemaVersion())
	b.WriteString(`,"max_output_duration":`)
	fmt.Fprintf(&b, "%d", params.GetMaxOutputDuration())
	b.WriteString(`,"max_output_tokens":`)
	fmt.Fprintf(&b, "%d", params.GetMaxOutputTokens())
	b.WriteString(`,"model_id":"0x`)
	b.WriteString(hex.EncodeToString(modelID))
	b.WriteString(`","output_budget_bucket":`)
	fmt.Fprintf(&b, "%d", order.GetOutputBudgetBucket())
	b.WriteString(`,"profile_version":`)
	fmt.Fprintf(&b, "%d", order.GetProfileVersion())
	b.WriteString(`,"task_type":"`)
	b.WriteString(taskTypeName)
	b.WriteString(`"}`)

	payload := []byte(b.String())
	digest := hashV1Payload(domainTaskGenerationParamsV1, payload)
	return hex.EncodeToString(digest[:]), nil
}

func generationTaskTypeName(taskType sharedv1.TaskType) (string, error) {
	switch taskType {
	case sharedv1.TaskType_TASK_TYPE_TEXT_GENERATION:
		return "TEXT_GENERATION", nil
	case sharedv1.TaskType_TASK_TYPE_CHAT:
		return "CHAT", nil
	case sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION:
		return "IMAGE_GENERATION", nil
	case sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION:
		return "VIDEO_GENERATION", nil
	case sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION:
		return "SPEECH_GENERATION", nil
	case sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION:
		return "SPEECH_TRANSCRIPTION", nil
	default:
		return "", fmt.Errorf("unsupported task_type %s", taskType)
	}
}

func encodeCanonicalJSONString(s string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

func hashV1Payload(domain string, payload []byte) [32]byte {
	var len4 [4]byte
	var len8 [8]byte
	binary.BigEndian.PutUint32(len4[:], uint32(len(domain)))
	binary.BigEndian.PutUint64(len8[:], uint64(len(payload)))
	h := sha256.New()
	h.Write([]byte("TRUEOPEN_FRAME_V1"))
	h.Write(len4[:])
	h.Write([]byte(domain))
	h.Write(len8[:])
	h.Write(payload)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
