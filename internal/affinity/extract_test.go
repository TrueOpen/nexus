package affinity

import (
	"bytes"
	"fmt"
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
	for _, raw := range [][]byte{nil, []byte("plain binary payload"), []byte(`{}`), []byte(`[1,2,3]`), []byte(`{"broken": @}`)} {
		if _, ok := ExtractPrefixFromInput(raw, "u", "m"); ok {
			t.Fatalf("expected non-affinity fallback for %q", string(raw))
		}
	}
}

func TestExtractPrefixFromInputOver64KiB(t *testing.T) {
	// 1. Long multi-turn conversation (> 120 KiB) matches the exact same system prompt and derived
	// conversation ID as Turn 1 (< 64 KiB) even when truncated at MaxInspectBytes (64 KiB).
	sys := "You are an expert distributed systems engineer reviewing a consensus protocol."
	firstUser := "Review the VRF weighted draw specification."
	shortTurn := []byte(fmt.Sprintf(`{"messages":[{"role":"system","content":%q},{"role":"user","content":%q}]}`, sys, firstUser))
	var history strings.Builder
	fmt.Fprintf(&history, `{"messages":[{"role":"system","content":%q},{"role":"user","content":%q}`, sys, firstUser)
	chunk := strings.Repeat("Long code block and analysis context مع UTF-8 中文 🚀. ", 128)
	for turn := 0; turn < 24; turn++ {
		fmt.Fprintf(&history, `,{"role":"assistant","content":%q},{"role":"user","content":%q}`, chunk, fmt.Sprintf("Follow-up %d: %s", turn, chunk))
	}
	history.WriteString(`]}`)
	longTurn := []byte(history.String())
	if len(longTurn) <= 2*MaxInspectBytes {
		t.Fatalf("expected >128 KiB payload, got %d bytes", len(longTurn))
	}

	reqShort, okShort := ExtractPrefixFromInput(shortTurn, "tenant-1", "model-a:v1")
	// Test both passing the full >128 KiB buffer AND passing an io.LimitReader 64 KiB slice!
	reqLongFull, okFull := ExtractPrefixFromInput(longTurn, "tenant-1", "model-a:v1")
	reqLong64K, ok64K := ExtractPrefixFromInput(longTurn[:MaxInspectBytes], "tenant-1", "model-a:v1")
	if !okShort || !okFull || !ok64K {
		t.Fatalf("okShort=%v okFull=%v ok64K=%v", okShort, okFull, ok64K)
	}
	if string(reqLongFull.Text.SystemPrompt) != sys || string(reqLong64K.Text.SystemPrompt) != sys {
		t.Fatalf("truncated >64KiB system prompt mismatch")
	}
	if reqLongFull.Text.ConversationID != reqShort.Text.ConversationID || reqLong64K.Text.ConversationID != reqShort.Text.ConversationID {
		t.Fatalf("derived conversation ID drifted across >64KiB history: short=%q full=%q 64k=%q",
			reqShort.Text.ConversationID, reqLongFull.Text.ConversationID, reqLong64K.Text.ConversationID)
	}

	// 2. Huge >80 KiB system prompt truncated mid-string (including multi-byte UTF-8 and escapes
	// right around the 64 KiB boundary) produces identical prefix hashes across turns.
	hugeSys := strings.Repeat("System specification line with escapes \\n and UTF-8 缓存亲和测试. ", 1500)
	if len(hugeSys) <= MaxInspectBytes {
		t.Fatalf("expected >64KiB system prompt, got %d", len(hugeSys))
	}
	hugeTurn1 := []byte(fmt.Sprintf(`{"conversation_id":"conv-huge","messages":[{"role":"system","content":%q},{"role":"user","content":"Question A"}]}`, hugeSys))
	hugeTurn2 := []byte(fmt.Sprintf(`{"conversation_id":"conv-huge","messages":[{"role":"system","content":%q},{"role":"user","content":"Question B"}]}`, hugeSys))
	hReq1, okH1 := ExtractPrefixFromInput(hugeTurn1[:MaxInspectBytes], "tenant-1", "model-a:v1")
	hReq2, okH2 := ExtractPrefixFromInput(hugeTurn2[:MaxInspectBytes], "tenant-1", "model-a:v1")
	if !okH1 || !okH2 || len(hReq1.Text.SystemPrompt) < 40_000 {
		t.Fatalf("huge system prompt extraction failed: ok1=%v ok2=%v len=%d", okH1, okH2, len(hReq1.Text.SystemPrompt))
	}
	if hReq1.Text.ConversationID != "conv-huge" || HashSystemPrompt(hReq1.Text.SystemPrompt) != HashSystemPrompt(hReq2.Text.SystemPrompt) {
		t.Fatalf("huge system prompt prefix hash mismatch across turns")
	}

	// 3. >70 KiB leading tools schema before messages falls back to deterministic prefix window hash,
	// while >70 KiB invalid non-JSON garbage starting with '{' is rejected.
	hugeToolsPrefix := `{"model":"qwen","tools":[`
	for i := 0; i < 400; i++ {
		if i > 0 {
			hugeToolsPrefix += ","
		}
		hugeToolsPrefix += fmt.Sprintf(`{"type":"function","function":{"name":"tool_%d","description":%q}}`, i, strings.Repeat("schema ", 30))
	}
	toolsTurn1 := []byte(hugeToolsPrefix + `],"messages":[{"role":"user","content":"turn 1"}]}`)
	toolsTurn2 := []byte(hugeToolsPrefix + `],"messages":[{"role":"user","content":"turn 2"}]}`)
	if len(toolsTurn1) <= MaxInspectBytes {
		t.Fatalf("expected >64KiB tools payload, got %d", len(toolsTurn1))
	}
	tReq1, okT1 := ExtractPrefixFromInput(toolsTurn1[:MaxInspectBytes], "tenant-1", "model-a:v1")
	tReq2, okT2 := ExtractPrefixFromInput(toolsTurn2[:MaxInspectBytes], "tenant-1", "model-a:v1")
	if !okT1 || !okT2 || HashSystemPrompt(tReq1.Text.SystemPrompt) != HashSystemPrompt(tReq2.Text.SystemPrompt) {
		t.Fatalf("huge tools prefix fallback failed: ok1=%v ok2=%v", okT1, okT2)
	}

	badLarge := []byte("{" + strings.Repeat("not-valid-json-tokens ", 4000))
	if _, okBad := ExtractPrefixFromInput(badLarge, "tenant-1", "model-a:v1"); okBad {
		t.Fatal("expected >64KiB invalid JSON to return false")
	}
}

func TestTextSessionAnchorTenantIsolationAndRingContainment(t *testing.T) {
	var salt [32]byte
	salt[0] = 0x42

	// 1. Distinct tenants with identical conversation_id / root_response_id derive distinct k2 keys.
	kA, okA := TextSessionKey(salt, "user-A|sess-1", "shared-conv", "resp-1")
	kB, okB := TextSessionKey(salt, "user-B|sess-2", "shared-conv", "resp-1")
	if !okA || !okB || kA == kB {
		t.Fatalf("cross-tenant session keys collided: %x vs %x", kA, kB)
	}

	// 2. Router isolates BindTextSessionAnchor by tenantID and enforces ring candidate containment.
	r, err := NewRouter(RouterConfig{Salt: salt})
	if err != nil {
		t.Fatal(err)
	}
	specs := make([]WorkerSpec, 8)
	for i := range specs {
		id := fmt.Sprintf("worker-%d", i)
		specs[i] = WorkerSpec{ID: id, OperatorAddr: id, Models: []string{"m1"}, Healthy: true}
	}
	r.UpsertWorkers(specs...)

	// Warm CMS denominator across distinct prefixes so a single request has small f -> ReplicaFanout == 1.
	for i := 0; i < 64; i++ {
		_, err := r.RouteText(TextRouteRequest{
			TenantID:     fmt.Sprintf("warmup-%d", i),
			Model:        "m1",
			SystemPrompt: []byte(fmt.Sprintf("warmup-prompt-%d", i)),
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	decA1, err := r.RouteText(TextRouteRequest{
		TenantID:       "tenant-A",
		Model:          "m1",
		SystemPrompt:   []byte("Prompt A"),
		ConversationID: "shared-conv-id",
	})
	if err != nil {
		t.Fatal(err)
	}
	if decA1.ReplicaFanout != 1 {
		t.Fatalf("expected ReplicaFanout=1 after warmup, got %d", decA1.ReplicaFanout)
	}

	// Pick a worker NOT in tenant-A's 1-node ring candidate set and verify:
	// (a) tenant-B attempting to bind "shared-conv-id" cannot affect tenant-A's anchor;
	// (b) binding an out-of-ring worker on tenant-A is ignored by RouteText's inCandidates check.
	outOfRing := "worker-0"
	if outOfRing == decA1.Candidates[0].ID {
		outOfRing = "worker-1"
	}
	r.BindTextSessionAnchor("tenant-B", "shared-conv-id", "", outOfRing)
	decA2, err := r.RouteText(TextRouteRequest{
		TenantID:       "tenant-A",
		Model:          "m1",
		SystemPrompt:   []byte("Prompt A"),
		ConversationID: "shared-conv-id",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !decA2.AnchoredHit || decA2.Primary.ID != decA1.Primary.ID {
		t.Fatalf("tenant-B anchor overwrote tenant-A: got primary=%s anchored=%v, want %s",
			decA2.Primary.ID, decA2.AnchoredHit, decA1.Primary.ID)
	}

	// Now bind outOfRing directly under tenant-A: because ReplicaFanout==1 and outOfRing is not in
	// candidates, RouteText must NOT anchor-hit outOfRing (restored fast-track ring containment).
	r.BindTextSessionAnchor("tenant-A", "shared-conv-id", "", outOfRing)
	decA3, err := r.RouteText(TextRouteRequest{
		TenantID:       "tenant-A",
		Model:          "m1",
		SystemPrompt:   []byte("Prompt A"),
		ConversationID: "shared-conv-id",
	})
	if err != nil {
		t.Fatal(err)
	}
	if decA3.AnchoredHit || decA3.Primary.ID == outOfRing {
		t.Fatalf("out-of-ring anchor %s should not hit when ReplicaFanout=1 (got primary=%s anchored=%v)",
			outOfRing, decA3.Primary.ID, decA3.AnchoredHit)
	}
}

// Round-02 N3 Fuzz Test: Exercises both the hand-written truncated-JSON prefix scanner
// (parseTruncatedInputJSON directly, without recover masking any scanner panic) and
// ExtractPrefixFromInput end-to-end across arbitrary malformed, nested, escaped, surrogate, and
// >MaxInspectBytes payloads.
func FuzzExtractPrefixFromInput(f *testing.F) {
	padding := strings.Repeat("p", MaxInspectBytes+128)
	seeds := [][]byte{
		[]byte(`{}`),
		[]byte(`{"messages":[{"role":"system","content":"sys"},{"role":"user","content":"hi"}]}`),
		[]byte(`{"conversation_id":"c1","previous_response_id":"r0","instructions":"be brief","messages":[{"role":"developer","content":[{"type":"text","text":"part1"},{"type":"image_url","image_url":{"url":"https://x"}}]}]}`),
		[]byte(`{"prompt":["line1","line2"],"env_class_id":"gpu-a"}`),
		[]byte(`{"loras":[{"sha256":"abcd","scale":0.75},{"hash":"ef01","scale_milli":1250},{"sha256":"nan","scale":1e309}]}`),
		[]byte(`{"messages":[{"role":"system","content":"unterminated escape \`),
		[]byte(`{"messages":[{"role":"system","content":"half unicode \u12`),
		[]byte(`{"messages":[{"role":"system","content":"surrogate \uD83D\uDE00 and lone \uD800`),
		[]byte(`{"tools":[` + strings.Repeat(`{"name":"fn","schema":{"a":[1,true,null,"x"]}},`, 32) + `],"messages":[{"role":"user","content":"hi`),
		[]byte("{\x00\xff\xfe\"messages\":[{\"role\":\"user\",\"content\":\"bad\x01ctrl\"}]}"),
		[]byte(`{` + strings.Repeat(`"a":{"b":[`, 128)),
		[]byte(`{"messages":[{"role":"system","content":"` + padding),
	}
	for _, s := range seeds {
		f.Add(s, "tenant-fuzz", "model-fuzz:v1")
	}
	padTail := bytes.Repeat([]byte("x"), MaxInspectBytes)
	f.Fuzz(func(t *testing.T, raw []byte, tenantID, modelKey string) {
		// 1. Direct scanner invocation (no recover wrapper) so any index/slice bug fails fuzzing.
		window := raw
		if len(window) > MaxInspectBytes {
			window = window[:MaxInspectBytes]
		}
		trimmed := bytes.TrimSpace(window)
		if len(trimmed) >= 2 && trimmed[0] == '{' {
			_, _, _, _ = parseTruncatedInputJSON(trimmed)
		}

		// 2. End-to-end ExtractPrefixFromInput on raw as-is AND padded past MaxInspectBytes (64 KiB)
		// so short fuzz mutations always exercise the truncated-window path as well.
		_, _ = ExtractPrefixFromInput(raw, tenantID, modelKey)
		if len(raw) > 0 && len(raw) < MaxInspectBytes {
			padded := make([]byte, 0, MaxInspectBytes+64)
			padded = append(padded, raw...)
			need := MaxInspectBytes + 16 - len(padded)
			if need > 0 {
				if need <= len(padTail) {
					padded = append(padded, padTail[:need]...)
				}
			}
			_, _ = ExtractPrefixFromInput(padded, tenantID, modelKey)
		}
	})
}
