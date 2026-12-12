package affinity

import (
	"strings"
	"testing"
)

func TestExtractPrefixFromInput(t *testing.T) {
	// 1. OpenAI chat messages with system prompt and multi-turn history derive stable prefix + conversation ID.
	chat1 := []byte(`{"messages":[{"role":"system","content":"You are a coding assistant."},{"role":"user","content":"Explain VRF."},{"role":"assistant","content":"VRF is..."},{"role":"user","content":"Give Go code."}]}`)
	chat2 := []byte(`{"messages":[{"role":"system","content":"You are a coding assistant."},{"role":"user","content":"Explain VRF."},{"role":"assistant","content":"VRF is..."},{"role":"user","content":"Now benchmark it."}]}`)

	req1, ok1 := ExtractPrefixFromInput(chat1, "trueopen1user", "model-a:v1")
	req2, ok2 := ExtractPrefixFromInput(chat2, "trueopen1user", "model-a:v1")
	if !ok1 || !ok2 || req1.IsDiffusion || req2.IsDiffusion {
		t.Fatalf("chat extraction failed: ok1=%v ok2=%v", ok1, ok2)
	}
	if string(req1.Text.SystemPrompt) != "You are a coding assistant." {
		t.Fatalf("system prompt = %q", string(req1.Text.SystemPrompt))
	}
	if req1.Text.ConversationID == "" || req1.Text.ConversationID != req2.Text.ConversationID {
		t.Fatalf("derived conversation IDs mismatch across turns: %q vs %q", req1.Text.ConversationID, req2.Text.ConversationID)
	}

	// 2. Multi-part OpenAI content array + explicit conversation_id / previous_response_id.
	multi := []byte(`{"conversation_id":"conv-42","previous_response_id":"resp-7","messages":[{"role":"developer","content":[{"type":"text","text":"Rule A. "},{"type":"text","text":"Rule B."}]},{"role":"user","content":"Hi"}]}`)
	reqMulti, ok := ExtractPrefixFromInput(multi, "", "model-a:v1")
	if !ok || reqMulti.Text.TenantID != "public" || reqMulti.Text.ConversationID != "conv-42" || reqMulti.Text.RootResponseID != "resp-7" || string(reqMulti.Text.SystemPrompt) != "Rule A. Rule B." {
		t.Fatalf("multipart extraction = %+v, ok=%v", reqMulti, ok)
	}

	// 3. Diffusion LoRA payload routes to DiffusionRouteRequest.
	loraJSON := []byte(`{"prompt":"cyberpunk city","env_class_id":"h100-sxm","loras":[{"sha256":"` + strings.Repeat("a", 64) + `","scale":0.75}]}`)
	reqLoRA, ok := ExtractPrefixFromInput(loraJSON, "trueopen1user", "flux:v1")
	if !ok || !reqLoRA.IsDiffusion || len(reqLoRA.Diffusion.LoRAs) != 1 || reqLoRA.Diffusion.LoRAs[0].ScaleMilli != 750 || reqLoRA.Diffusion.RequiredEnvClassID != "h100-sxm" {
		t.Fatalf("lora extraction = %+v, ok=%v", reqLoRA, ok)
	}

	// 4. Non-JSON or empty structured input returns false so pure VRF order stands.
	for _, raw := range [][]byte{nil, []byte("plain binary payload"), []byte(`{}`), []byte(`[1,2,3]`)} {
		if _, ok := ExtractPrefixFromInput(raw, "u", "m"); ok {
			t.Fatalf("expected non-affinity fallback for %q", string(raw))
		}
	}
}
