package billingcheck

import (
	"net/http"
	"testing"

	"github.com/TrueOpen/wire/dispatch"
)

// Round 4 (TOKSPEC 1): tool definitions and tool-call history are detected in the order input,
// parsed or (too large to parse) by streamed markers.
func TestToolsDetectedInOrderInput(t *testing.T) {
	for _, c := range []struct {
		name  string
		input string
		tools bool
	}{
		{"plain_chat", `{"messages":[{"role":"system","content":"be brief"},{"role":"user","content":"what are tools?"}]}`, false},
		{"tools_defined", `{"messages":[{"role":"user","content":"weather?"}],"tools":[{"type":"function","function":{"name":"get_weather"}}]}`, true},
		{"empty_tools", `{"messages":[{"role":"user","content":"hi"}],"tools":[]}`, false},
		{"legacy_functions", `{"messages":[{"role":"user","content":"hi"}],"functions":[{"name":"f"}]}`, true},
		{"assistant_tool_calls", `{"messages":[{"role":"user","content":"x"},{"role":"assistant","content":"","tool_calls":[{"id":"c0","type":"function","function":{"name":"f","arguments":"{}"}}]},{"role":"user","content":"thanks"}]}`, true},
		{"tool_role_message", `{"messages":[{"role":"tool","tool_call_id":"c0","content":"{\"ok\":true}"}]}`, true},
		{"responses_function_call_item", `{"input":[{"type":"function_call","call_id":"c0","name":"f","arguments":"{}"},{"type":"function_call_output","call_id":"c0","output":"1"}]}`, true},
		{"text_mentions_tools", `{"messages":[{"role":"user","content":"\"tools\": [1] and role tool"}]}`, false},
	} {
		got := SummarizeOrderInput([]byte(c.input))
		if got.ToolsPresent != c.tools {
			t.Fatalf("%s: ToolsPresent=%v, want %v", c.name, got.ToolsPresent, c.tools)
		}
	}

	// Not JSON (or too large to hold): the streamed markers, split across chunks.
	for _, c := range []struct {
		name   string
		chunks []string
		tools  bool
	}{
		{"split_tools_key", []string{`{"messages":[],"to`, `ols":[{"type":"function"}]`}, true},
		{"split_tool_role", []string{`[{"role":"to`, `ol","content":"r"}`}, true},
		{"split_function_call_output", []string{`{"type":"function_call_`, `output","output":"1"`}, true},
		{"no_marker", []string{`{"messages":[{"role":"user","content":"a`, `bc"}]`}, false},
	} {
		var sc MultimodalMarkerScanner
		for _, ch := range c.chunks {
			sc.Feed([]byte(ch))
		}
		if sc.Summary().ToolsPresent != c.tools {
			t.Fatalf("scanner %s: ToolsPresent=%v, want %v", c.name, sc.Summary().ToolsPresent, c.tools)
		}
	}
	for _, mk := range append(append(append([][]byte{}, imageMarkers...), mediaMarkers...), toolMarkers...) {
		if len(mk)-1 > markerTailBytes {
			t.Fatalf("marker %s longer than the carried tail %d", mk, markerTailBytes)
		}
	}
	if got := SummarizeOrderInput([]byte(`{"tools":[{"type":"function"}],"messages":[`)); !got.ToolsPresent {
		t.Fatalf("unparsable input must fall back to the marker scan: %+v", got)
	}
}

// Round 4 (TOKSPEC 1) through the Builder path, as revised in round 5: over the byte bound, a
// request with tools verifies within the tool hard bound and one without is still suspected; a
// profile's prompt_template_overhead_tokens verifies the honest Qwen3.8 one-tool count (payload + 136).
func TestPromptBoundToolsAndProfileOverheadThroughBuilderPath(t *testing.T) {
	f := newTextFixture(t, nil)

	s1, tk1 := f.task(0x80)
	f.svc.ObserveOrderInputMedia(s1, tk1, 300, MultimodalInputSummary{ToolsPresent: true, ToolJSONBytes: 200})
	f.stream(s1, tk1, 0, "ok")
	if code := f.postMeta(s1, tk1, 300+64+126, byteIDs("ok"), nil); code != http.StatusOK {
		t.Fatalf("worker-meta answered %d", code)
	}
	rec := f.await(s1, tk1, nil)
	if rec.BillingStatus != dispatch.BillingCheckStatusVerified || rec.BillingAnomalyClass != dispatch.BillingAnomalyUnspecified ||
		rec.VerifiedPromptTokens == nil || *rec.VerifiedPromptTokens != 300+64+126 || rec.AttestedBillingDigest != ([32]byte{}) {
		t.Fatalf("over bound with tools, within the tool hard bound: %+v", rec)
	}

	s2, tk2 := f.task(0x82)
	f.svc.ObserveOrderInputMedia(s2, tk2, 300, MultimodalInputSummary{})
	f.stream(s2, tk2, 0, "ok")
	if code := f.postMeta(s2, tk2, 300+64+126, byteIDs("ok"), nil); code != http.StatusOK {
		t.Fatalf("worker-meta answered %d", code)
	}
	if rec := f.await(s2, tk2, nil); rec.BillingAnomalyClass != dispatch.BillingAnomalySuspectedMismatch || rec.Reason != "prompt_tokens_exceeds_byte_upper_bound" {
		t.Fatalf("over bound without tools: %+v", rec)
	}

	spec := byteSpec()
	spec.PromptOverheadTokens = 160
	f.svc.RegisterTemplateSpec("qwen38", 1, spec)
	s3, tk3 := f.task(0x84)
	f.mu.Lock()
	f.models[tk3] = "qwen38"
	f.mu.Unlock()
	f.svc.ObserveOrderInputMedia(s3, tk3, 300, MultimodalInputSummary{})
	f.stream(s3, tk3, 0, "ok")
	if code := f.postMeta(s3, tk3, 300+136, byteIDs("ok"), nil); code != http.StatusOK {
		t.Fatalf("worker-meta answered %d", code)
	}
	if rec := f.await(s3, tk3, nil); rec.BillingStatus != dispatch.BillingCheckStatusVerified || rec.VerifiedPromptTokens == nil || *rec.VerifiedPromptTokens != 436 {
		t.Fatalf("profile overhead 160: %+v", rec)
	}
}
