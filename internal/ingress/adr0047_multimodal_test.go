package ingress

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/diffusion"
)

func newTestDiffusionCheckerWithRuntimeClass(
	t *testing.T,
	runtimeClass string,
	entryName string,
	entryDoc map[string]any,
	taskTypes []sharedv1.TaskType,
) (*DiffusionChecker, []byte) {
	t.Helper()
	panel := chaincli.AnchorPanelParams{
		PanelSize: 3, PanelThreshold: 2, VoteWindowBlocks: 30, OpenWindowBlocks: 1800, ProofWindowBlocks: 1800,
		VerdictWindowBlocks: 7200, PublicationWindowBlocks: 100, LateWindowBlocks: 600, CandidateWindowDelayBlocks: 10,
		HandraiseWindowBlocks: 20, AssignmentDelayBlocks: 15, TaskTerminalSummaryRetentionBlocks: 60480,
		GenerationMaxOutputTokens: 10000,
	}
	buckets := []chaincli.TimeoutBucketEntry{{MaxWorkUnits: 10000, TimeoutBlocks: 300}}
	modelID, err := hex.DecodeString("7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b")
	if err != nil {
		t.Fatal(err)
	}
	const manifestURI = "https://registry.example/adr0047/manifest.json"
	const registryURI = "https://registry.example/adr0047/registry.json"

	envClass := map[string]any{"cuda": "12.8", "gpu": "l40s"}
	envClassIDBytes, err := diffusion.EnvClassID(envClass)
	if err != nil {
		t.Fatal(err)
	}
	envClassID := hex.EncodeToString(envClassIDBytes[:])
	regModelIDBytes, err := diffusion.ModelID(envClassID, entryDoc)
	if err != nil {
		t.Fatal(err)
	}
	regHash := hex.EncodeToString(regModelIDBytes[:])

	registryBytes, err := json.Marshal(map[string]any{
		"format":       diffusion.RegistryFormatV1,
		"env_class_id": envClassID,
		"env_class":    envClass,
		"models":       map[string]any{entryName: entryDoc},
	})
	if err != nil {
		t.Fatal(err)
	}
	regSHA := sha256.Sum256(registryBytes)

	manifestBytes, err := json.Marshal(map[string]any{
		"manifest_version": 1,
		"ivc_registry": map[string]any{
			"registry_uri":    registryURI,
			"registry_sha256": "0x" + hex.EncodeToString(regSHA[:]),
			"entry":           entryName,
			"model_id":        "0x" + regHash,
			"env_class_id":    envClassID,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	manDigest := diffusion.ManifestDigest(manifestBytes)

	profile := chaincli.ProfileState{
		ModelID:                       hex.EncodeToString(modelID),
		ProfileVersion:                1,
		Status:                        "ACTIVE",
		RuntimeClass:                  runtimeClass,
		ManifestURI:                   manifestURI,
		ManifestHash:                  hex.EncodeToString(manDigest[:]),
		TaskTypes:                     taskTypes,
		AnchorCommitmentSchemaVersion: diffusion.CommitmentSchemaVersionV3,
		AnchorRegistrationHash:        regHash,
	}
	loader := diffusion.NewLoader(staticDiffusionFetcher{
		files: map[string][]byte{
			manifestURI: manifestBytes,
			registryURI: registryBytes,
		},
	})
	return NewDiffusionChecker(
		fakeDiffusionProfiles{profile: profile},
		fakeDiffusionPanelParams{params: panel},
		fakeDiffusionTimeouts{bucket: chaincli.TimeoutBucketState{Entries: buckets}},
		loader,
	), modelID
}

func TestIngressQwenCloneADR0047VoicePromptSHA256(t *testing.T) {
	ctx := context.Background()
	validSHA := strings.Repeat("c0ffee11", 8)
	var spkBuf [8]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint16(spkBuf[i*2:], 0x3f80)
	}
	spkB64 := base64.StdEncoding.EncodeToString(spkBuf[:])

	entryDoc := map[string]any{
		"kind":              diffusion.KindSpeech,
		"samples_per_frame": 1920,
		"speech": map[string]any{
			"input":               diffusion.SpeechInputQwenClone,
			"voice_prompt_policy": diffusion.VoicePromptPolicyADR0047,
			"sample_rate":         24000,
			"channels":            1,
			"chunk_samples":       48000,
			"units":               diffusion.SpeechUnitsWeighted,
			"languages":           []any{"Auto", "Chinese", "English"},
			"spk_emb_dim":         4,
			"spk_emb_abs_max":     64,
			"codebook_size":       2048,
			"ref_text_max_units":  600,
			"ref_frames":          []any{25, 150},
		},
		"specs": []any{
			map[string]any{"max_units": 32, "batch_cap": 1, "max_frames": 136, "work_units": 150},
		},
	}
	tt := sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION
	checker, modelID := newTestDiffusionCheckerWithRuntimeClass(
		t, diffusion.RuntimeClassV1, "qwen3tts-clone", entryDoc, []sharedv1.TaskType{tt},
	)

	order := makeDiffusionOrder(modelID, tt, 150)
	isDiff, err := checker.CheckHeader(ctx, order)
	if err != nil || !isDiff {
		t.Fatalf("CheckHeader(qwen3tts-clone) = %v, %v", isDiff, err)
	}

	validInput := `{"language":"English","seed":"99","text":"Clone voice over CAS","voice_prompt_sha256":"` + validSHA + `"}`
	if err := checker.CheckOrderInput(ctx, order, []byte(validInput)); err != nil {
		t.Fatalf("CheckOrderInput(valid voice_prompt_sha256): %v", err)
	}

	inlineInput := `{"language":"English","seed":"99","text":"Inline leak","voice_prompt":{"mode":"xvec","spk_emb":"` + spkB64 + `"}}`
	err = checker.CheckOrderInput(ctx, order, []byte(inlineInput))
	if !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), diffusion.InputInlineVoicePromptForbidden) {
		t.Fatalf("CheckOrderInput(inline voice_prompt) = %v, want %q", err, diffusion.InputInlineVoicePromptForbidden)
	}

	badHashInput := `{"language":"English","seed":"99","text":"Bad hash","voice_prompt_sha256":"not-hex"}`
	err = checker.CheckOrderInput(ctx, order, []byte(badHashInput))
	if !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), diffusion.InputVoicePromptSHA256Invalid) {
		t.Fatalf("CheckOrderInput(bad sha) = %v, want %q", err, diffusion.InputVoicePromptSHA256Invalid)
	}
}

func TestIngressSpeechTranscriptionTaskType10(t *testing.T) {
	ctx := context.Background()
	audioSHA := strings.Repeat("deadbeef", 8)

	entryDoc := map[string]any{
		"kind": diffusion.KindSpeech,
		"speech": map[string]any{
			"input":         diffusion.SpeechInputTranscribe,
			"sample_rate":   16000,
			"channels":      1,
			"chunk_samples": 480000,
		},
		"transcribe": map[string]any{
			"languages":         []any{"en", "zh", "ja"},
			"tasks":             []any{"transcribe", "translate"},
			"n_mels":            128,
			"chunk_seconds":     30,
			"temperature_milli": 0,
		},
		"specs": []any{
			map[string]any{"max_chunks": 1, "batch_cap": 1, "work_units": 90},
			map[string]any{"max_chunks": 4, "batch_cap": 1, "work_units": 300},
		},
	}
	asrTT := sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION
	ttsTT := sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION
	checker, modelID := newTestDiffusionCheckerWithRuntimeClass(
		t, diffusion.RuntimeClassSpeechTranscribe, "whisper-large-v3-turbo", entryDoc,
		[]sharedv1.TaskType{ttsTT, asrTT},
	)

	order := makeDiffusionOrder(modelID, asrTT, 300)
	isDiff, err := checker.CheckHeader(ctx, order)
	if err != nil || !isDiff {
		t.Fatalf("CheckHeader(SPEECH_TRANSCRIPTION) = %v, %v", isDiff, err)
	}
	// SPEECH_GENERATION against a SPEECH_TRANSCRIBE_V1 entry must fail spec task_type mismatch.
	if _, err := checker.CheckHeader(ctx, makeDiffusionOrder(modelID, ttsTT, 300)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestSpecTaskTypeMismatch) {
		t.Fatalf("CheckHeader(SPEECH_GENERATION on ASR entry) = %v", err)
	}

	valid := `{"audio_sha256":"` + audioSHA + `","language":"zh","task":"transcribe","temperature_milli":0}`
	if err := checker.CheckOrderInput(ctx, order, []byte(valid)); err != nil {
		t.Fatalf("CheckOrderInput(valid ASR): %v", err)
	}

	for _, bad := range []struct {
		name, raw, code string
	}{
		{"unregistered language auto", `{"audio_sha256":"` + audioSHA + `","language":"auto","task":"transcribe","temperature_milli":0}`, diffusion.RequestLanguageNotRegistered},
		{"non-zero temperature_milli", `{"audio_sha256":"` + audioSHA + `","language":"en","task":"transcribe","temperature_milli":100}`, diffusion.InputTemperatureMustBeZero},
		{"extra audio_cas key", `{"audio_sha256":"` + audioSHA + `","audio_cas":"cas/audio-in/` + audioSHA + `","language":"en","task":"transcribe","temperature_milli":0}`, "unknown_key"},
	} {
		err := checker.CheckOrderInput(ctx, order, []byte(bad.raw))
		if !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), bad.code) {
			t.Fatalf("CheckOrderInput(%s) = %v, want %q", bad.name, err, bad.code)
		}
	}
}

func TestIngressIVC4DistilledVideoGuidance1000(t *testing.T) {
	ctx := context.Background()
	entryDoc := map[string]any{
		"kind":               "video",
		"profile":            diffusion.RuntimeClassIVC4,
		"cfg_rule":           "none",
		"calls_per_step":     1,
		"b_lat":              2,
		"w_warmup":           2,
		"guidance_milli_min": 1000,
		"guidance_milli_max": 20000,
		"specs": []any{
			map[string]any{"width": 832, "height": 480, "frames": 121, "steps": 4, "batch_cap": 1, "work_units": 2200},
		},
	}
	vidTT := sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION
	checker, modelID := newTestDiffusionCheckerWithRuntimeClass(
		t, diffusion.RuntimeClassIVC4, "wan2.2-fastwan", entryDoc, []sharedv1.TaskType{vidTT},
	)

	order := makeDiffusionOrder(modelID, vidTT, 2200)
	isDiff, err := checker.CheckHeader(ctx, order)
	if err != nil || !isDiff {
		t.Fatalf("CheckHeader(ivc4) = %v, %v", isDiff, err)
	}

	g1000 := `{"prompt":"fastwan distilled video","negative_prompt":"","seed":"1","guidance_milli":1000}`
	if err := checker.CheckOrderInput(ctx, order, []byte(g1000)); err != nil {
		t.Fatalf("CheckOrderInput(ivc4 guidance_milli=1000): %v", err)
	}
	g999 := `{"prompt":"fastwan distilled video","negative_prompt":"","seed":"1","guidance_milli":999}`
	if err := checker.CheckOrderInput(ctx, order, []byte(g999)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), "guidance_range") {
		t.Fatalf("CheckOrderInput(ivc4 guidance_milli=999) = %v, want guidance_range", err)
	}
}
