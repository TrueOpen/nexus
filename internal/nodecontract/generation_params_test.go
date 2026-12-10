package nodecontract

import (
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/wirefixture"
)

func TestGenerationParamsDigestHexMatchesWireVector(t *testing.T) {
	file := wirefixture.Load(t, "task/canonical_json_v1.json")
	vec := file.Vector(t, "task_generation_params_v1", 0)
	var envelope struct {
		PayloadUTF8 string `json:"payload_utf8"`
	}
	if err := json.Unmarshal(vec.Raw, &envelope); err != nil {
		t.Fatalf("unmarshal vector envelope: %v", err)
	}
	var payload struct {
		ModelID            string `json:"model_id"`
		ProfileVersion     uint32 `json:"profile_version"`
		TaskType           string `json:"task_type"`
		OutputBudgetBucket uint32 `json:"output_budget_bucket"`
		SchemaVersion      uint32 `json:"generation_params_schema_version"`
		MaxOutputTokens    uint64 `json:"max_output_tokens"`
		MaxOutputDuration  uint64 `json:"max_output_duration"`
		DecodingParams     struct {
			SamplingEnabled       bool     `json:"sampling_enabled"`
			TemperatureMilli      uint32   `json:"temperature_milli"`
			TopPPpm               uint32   `json:"top_p_ppm"`
			TopK                  uint32   `json:"top_k"`
			Seed                  uint64   `json:"seed"`
			PresencePenaltyMilli  int32    `json:"presence_penalty_milli"`
			FrequencyPenaltyMilli int32    `json:"frequency_penalty_milli"`
			RepetitionPenaltyPpm  uint32   `json:"repetition_penalty_ppm"`
			StopSequences         []string `json:"stop_sequences"`
			StopTokenIDs          []uint32 `json:"stop_token_ids"`
		} `json:"decoding_params"`
	}
	if err := json.Unmarshal([]byte(envelope.PayloadUTF8), &payload); err != nil {
		t.Fatalf("unmarshal generation params payload: %v", err)
	}
	modelID, err := hex.DecodeString(strings.TrimPrefix(payload.ModelID, "0x"))
	if err != nil {
		t.Fatalf("decode model_id: %v", err)
	}
	taskType := sharedv1.TaskType(sharedv1.TaskType_value["TASK_TYPE_"+payload.TaskType])
	order := &taskv1.TaskOrderV3{
		ModelId:            modelID,
		ProfileVersion:     payload.ProfileVersion,
		TaskType:           taskType,
		OutputBudgetBucket: payload.OutputBudgetBucket,
		GenerationParams: &taskv1.GenerationParamsV1{
			GenerationParamsSchemaVersion: payload.SchemaVersion,
			MaxOutputTokens:               payload.MaxOutputTokens,
			MaxOutputDuration:             payload.MaxOutputDuration,
			DecodingParams: &taskv1.DecodingParamsV1{
				SamplingEnabled:       payload.DecodingParams.SamplingEnabled,
				TemperatureMilli:      payload.DecodingParams.TemperatureMilli,
				TopPPpm:               payload.DecodingParams.TopPPpm,
				TopK:                  payload.DecodingParams.TopK,
				Seed:                  payload.DecodingParams.Seed,
				PresencePenaltyMilli:  payload.DecodingParams.PresencePenaltyMilli,
				FrequencyPenaltyMilli: payload.DecodingParams.FrequencyPenaltyMilli,
				RepetitionPenaltyPpm:  payload.DecodingParams.RepetitionPenaltyPpm,
				StopSequences:         payload.DecodingParams.StopSequences,
				StopTokenIds:          payload.DecodingParams.StopTokenIDs,
			},
		},
	}
	got, err := GenerationParamsDigestHex(order)
	if err != nil {
		t.Fatalf("GenerationParamsDigestHex: %v", err)
	}
	if got != vec.DigestHex {
		t.Fatalf("GenerationParamsDigestHex = %s, want %s", got, vec.DigestHex)
	}

	// Diffusion IMAGE_GENERATION, VIDEO_GENERATION, SPEECH_GENERATION, and SPEECH_TRANSCRIPTION task types also derive canonical digests.
	for _, tt := range []sharedv1.TaskType{
		sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
		sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION,
		sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION,
		sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION,
	} {
		order.TaskType = tt
		d, err := GenerationParamsDigestHex(order)
		if err != nil || len(d) != 64 {
			t.Fatalf("GenerationParamsDigestHex(%s) = (%q, %v)", tt, d, err)
		}
	}
}
