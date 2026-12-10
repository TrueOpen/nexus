package chaincli

import "testing"

func TestProfileStateIsDiffusionRuntimeClasses(t *testing.T) {
	for _, rc := range []string{"DIFFUSION_STEP_SAMPLE_V1", "ivc4", "SPEECH_TRANSCRIBE_V1"} {
		p := ProfileState{
			ProfileVersion:                1,
			RuntimeClass:                  rc,
			AnchorCommitmentSchemaVersion: 3,
		}
		if !p.IsDiffusion() {
			t.Fatalf("ProfileState{RuntimeClass: %q, AnchorCommitmentSchemaVersion: 3}.IsDiffusion() = false, want true", rc)
		}
		pWrongSchema := p
		pWrongSchema.AnchorCommitmentSchemaVersion = 1
		if pWrongSchema.IsDiffusion() {
			t.Fatalf("ProfileState{RuntimeClass: %q, AnchorCommitmentSchemaVersion: 1}.IsDiffusion() = true, want false", rc)
		}
	}

	for _, textRC := range []string{"CAUSAL_LM_PREFILL_LOGPROBS_V1", "slp9", "slp9-vl", "slp9-enc", ""} {
		p := ProfileState{
			ProfileVersion:                3,
			RuntimeClass:                  textRC,
			AnchorCommitmentSchemaVersion: 3,
		}
		if p.IsDiffusion() {
			t.Fatalf("ProfileState{RuntimeClass: %q}.IsDiffusion() = true, want false", textRC)
		}
	}
}
