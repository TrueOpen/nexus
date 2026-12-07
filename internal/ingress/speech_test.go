package ingress

import (
	"context"
	"errors"
	"strings"
	"testing"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/diffusion"
)

// TestSpeechCheckerPreDispatchValidation covers the dispatch Builder's checks of a speech order
// (wire docs/ANCHOR_SPEECH_GENERATION_V1.md sections 3 and 4): the header selects the tier by W
// and requires a speech entry for SPEECH_GENERATION, and the input must be the three-member
// phoneme object with a registered voice, phonemes of the registered alphabet and a length that
// falls in the tier W names.
func TestSpeechCheckerPreDispatchValidation(t *testing.T) {
	panel := chaincli.AnchorPanelParams{
		PanelSize: 3, PanelThreshold: 2, VoteWindowBlocks: 30, OpenWindowBlocks: 1800, ProofWindowBlocks: 1800,
		VerdictWindowBlocks: 7200, PublicationWindowBlocks: 100, LateWindowBlocks: 600, CandidateWindowDelayBlocks: 10,
		HandraiseWindowBlocks: 20, AssignmentDelayBlocks: 15, TaskTerminalSummaryRetentionBlocks: 60480,
		GenerationMaxOutputTokens: 1000,
	}
	buckets := []chaincli.TimeoutBucketEntry{{MaxWorkUnits: 500, TimeoutBlocks: 60}}
	speechSpecs := []any{
		map[string]any{"max_units": 8, "batch_cap": 1, "work_units": 50},
		map[string]any{"max_units": 16, "batch_cap": 1, "work_units": 80},
		map[string]any{"max_units": 32, "batch_cap": 1},
	}
	speech := sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION
	checker, modelID := newTestDiffusionChecker(t, diffusion.KindSpeech, speechSpecs, []sharedv1.TaskType{speech}, panel, buckets)
	ctx := context.Background()

	isDiffusion, err := checker.CheckHeader(ctx, makeDiffusionOrder(modelID, speech, 50))
	if err != nil || !isDiffusion {
		t.Fatalf("CheckHeader(speech W=50) = %v, %v", isDiffusion, err)
	}
	for name, w := range map[string]uint64{"no spec": 60, "unopened spec has no W": 0} {
		if _, err := checker.CheckHeader(ctx, makeDiffusionOrder(modelID, speech, w)); !errors.Is(err, diffusion.ErrInvalidOrder) {
			t.Fatalf("CheckHeader(%s) = %v, want ErrInvalidOrder", name, err)
		}
	}

	valid := `{"phonemes":"həlˈɔ","voice":"af_heart","seed":"42"}`
	if err := checker.CheckOrderInput(ctx, makeDiffusionOrder(modelID, speech, 50), []byte(valid)); err != nil {
		t.Fatalf("CheckOrderInput(valid): %v", err)
	}
	refusals := []struct {
		name, input, code string
		w                 uint64
	}{
		{"image input on a speech order", `{"prompt":"sunset","seed":"42","negative_prompt":"","guidance_milli":7500}`, "unknown_key", 50},
		{"empty phonemes", `{"phonemes":"","voice":"af_heart","seed":"42"}`, "phonemes_empty", 50},
		{"seed as a number", `{"phonemes":"h","voice":"af_heart","seed":42}`, "wrong_type", 50},
		{"unknown voice", `{"phonemes":"həlˈɔ","voice":"zz_nobody","seed":"42"}`, diffusion.RequestVoiceNotRegistered, 50},
		{"phoneme outside the alphabet", `{"phonemes":"həlˈɔx","voice":"af_heart","seed":"42"}`, diffusion.RequestPhonemeNotInAlphabet, 50},
		{"longer than the tier", `{"phonemes":"həlˈɔ, wɛ","voice":"af_heart","seed":"42"}`, diffusion.RequestLengthNotInSpec, 50},
		{"a smaller tier fits", valid, diffusion.RequestLengthNotInSpec, 80},
	}
	for _, tc := range refusals {
		err := checker.CheckOrderInput(ctx, makeDiffusionOrder(modelID, speech, tc.w), []byte(tc.input))
		if !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), tc.code) {
			t.Fatalf("CheckOrderInput(%s) = %v, want ErrInvalidOrder with %q", tc.name, err, tc.code)
		}
	}
	// Nine units take the second tier.
	if err := checker.CheckOrderInput(ctx, makeDiffusionOrder(modelID, speech, 80),
		[]byte(`{"phonemes":"həlˈɔ, wɛ","voice":"bm_george","seed":"0"}`)); err != nil {
		t.Fatalf("CheckOrderInput(second tier): %v", err)
	}

	// An image order on a speech profile, and a speech order on an image profile, are refused at the header.
	both, bothModel := newTestDiffusionChecker(t, diffusion.KindSpeech, speechSpecs,
		[]sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, speech}, panel, buckets)
	if _, err := both.CheckHeader(ctx, makeDiffusionOrder(bothModel, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 50)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestSpecTaskTypeMismatch) {
		t.Fatalf("CheckHeader(image order on a speech entry) = %v", err)
	}
	imageSpecs := []any{map[string]any{"width": 512, "height": 512, "steps": 20, "batch_cap": 1, "work_units": 20}}
	image, imageModel := newTestDiffusionChecker(t, "image", imageSpecs,
		[]sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, speech}, panel, buckets)
	if _, err := image.CheckHeader(ctx, makeDiffusionOrder(imageModel, speech, 20)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestSpecTaskTypeMismatch) {
		t.Fatalf("CheckHeader(speech order on an image entry) = %v", err)
	}
	// The image path is untouched: CheckOrderInput on an image order still takes the four-member input.
	if err := image.CheckOrderInput(ctx, makeDiffusionOrder(imageModel, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 20),
		[]byte(`{"prompt":"sunset","seed":"42","negative_prompt":"","guidance_milli":7500}`)); err != nil {
		t.Fatalf("CheckOrderInput(image): %v", err)
	}
	if err := image.CheckOrderInput(ctx, makeDiffusionOrder(imageModel, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 20), []byte(valid)); err == nil {
		t.Fatal("CheckOrderInput(image order with a speech input) must be refused")
	}
}
