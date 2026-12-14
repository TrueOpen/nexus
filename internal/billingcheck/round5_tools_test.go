package billingcheck

import (
	"net/http"
	"strings"
	"testing"

	"github.com/TrueOpen/wire/dispatch"
)

// D5 round 5 (new 4): the Builder measures the raw bytes of the tool-related JSON in the order
// input. Expected counts are the lengths of the literal fragments the inputs are assembled from.
func TestToolJSONBytesFromOrderInput(t *testing.T) {
	const (
		tools     = `[ {"type": "function", "function": {"name": "get_weather", "parameters": {"type": "object"}}} ]`
		functions = `[{"name":"f"}]`
		toolCalls = `[{"id":"c0","type":"function","function":{"name":"f","arguments":"{\"a\":1}"}}]`
		toolMsg   = `{"role":"tool","tool_call_id":"c0","content":"{\"ok\":true}"}`
		ipyMsg    = `{"role": "IPython", "content": "42", "tool_calls": [{"id": "nested"}]}`
		fnCall    = `{"type":"function_call","call_id":"c0","name":"f","arguments":"{}"}`
		fnOut     = `{"type":"function_call_output","call_id":"c0","output":"1"}`
	)
	for _, c := range []struct {
		name  string
		input string
		want  uint64
	}{
		{"no_tools", `{"messages":[{"role":"user","content":"what are \"tools\"?"}]}`, 0},
		{"tools_raw_whitespace_kept", `{"messages":[{"role":"user","content":"weather?"}],"tools":` + tools + `}`, uint64(len(tools))},
		{"legacy_functions_and_mode", `{"messages":[{"role":"user","content":"hi"}],"functions":` + functions + `,"function_call":"auto"}`, uint64(len(functions) + len(`"auto"`))},
		{"history", `{"messages":[{"role":"user","content":"x"},{"role":"assistant","content":"","tool_calls":` + toolCalls + `},` + toolMsg + `,{"role":"user","content":"thanks"}],"tools":` + tools + `}`,
			uint64(len(toolCalls) + len(toolMsg) + len(tools))},
		// A tool-role message is counted whole; the tool_calls inside it are not counted again.
		{"tool_role_counted_once", `{"messages":[` + ipyMsg + `]}`, uint64(len(ipyMsg))},
		{"responses_items", `{"input":[{"role":"user","content":"x"},` + fnCall + `,` + fnOut + `],"tools":` + functions + `}`,
			uint64(len(fnCall) + len(fnOut) + len(functions))},
	} {
		got := SummarizeOrderInput([]byte(c.input))
		if got.ToolsPresent != (c.want > 0) || got.ToolJSONBytes != c.want {
			t.Fatalf("%s: ToolsPresent=%v ToolJSONBytes=%d, want %d", c.name, got.ToolsPresent, got.ToolJSONBytes, c.want)
		}
	}

	// Not JSON: the marker scan cannot delimit the tool JSON and takes the whole input.
	broken := `{"tools":[{"type":"function"}],"messages":[`
	if got := SummarizeOrderInput([]byte(broken)); !got.ToolsPresent || got.ToolJSONBytes != uint64(len(broken)) {
		t.Fatalf("unparsable: %+v", got)
	}
	// Streamed in chunks (the > 2 MiB ingress path): every byte fed.
	var sc MultimodalMarkerScanner
	chunks := []string{`{"messages":[{"role":"user","content":"` + strings.Repeat("a", 1000), `"}],"to`, `ols":[{"type":"function"}]}`}
	total := 0
	for _, ch := range chunks {
		sc.Feed([]byte(ch))
		total += len(ch)
	}
	if got := sc.Summary(); !got.ToolsPresent || got.ToolJSONBytes != uint64(total) {
		t.Fatalf("scanner: %+v, want %d bytes", got, total)
	}
	var none MultimodalMarkerScanner
	none.Feed([]byte(`{"messages":[]}`))
	if got := none.Summary(); got.ToolsPresent || got.ToolJSONBytes != 0 {
		t.Fatalf("scanner without tools: %+v", got)
	}

	// Very deep nesting is cut off: a deep value holding a tool marker is counted whole.
	deep := strings.Repeat(`{"x":`, 40) + `{"tools":[1]}` + strings.Repeat(`}`, 40)
	inner := strings.Repeat(`{"x":`, 40-maxToolJSONDepth) + `{"tools":[1]}` + strings.Repeat(`}`, 40-maxToolJSONDepth)
	if got := SummarizeOrderInput([]byte(deep)); !got.ToolsPresent || got.ToolJSONBytes != uint64(len(inner)) {
		t.Fatalf("deep: %+v, want %d", got, len(inner))
	}
}

// D5 round 5 (new 4) through the Builder path (order input bytes -> SummarizeOrderInput or the
// streamed marker scan, as ingress taskdata.go does -> billing check): a tool request whose
// prompt_tokens exceed the upper bound verifies up to upper + tool JSON bytes + the 256-token tool
// preamble (round 5, second revision), and above that is suspected with an accusation digest. The
// fixture's allowance is 64 tokens.
func TestPromptToolHardBoundThroughBuilderPath(t *testing.T) {
	f := newTextFixture(t, nil)
	const tools = `[{"type":"function","function":{"name":"get_weather","description":"Weather for a city","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}}]`
	input := `{"model":"m","messages":[{"role":"user","content":"weather in Paris?"}],"tools":` + tools + `}`
	upper := uint64(len(input)) + 64
	hard := upper + uint64(len(tools)) + 256

	run := func(n byte, inputBytes uint64, media MultimodalInputSummary, prompt uint64) AttestationRecord {
		t.Helper()
		s, tk := f.task(n)
		f.svc.ObserveOrderInputMedia(s, tk, inputBytes, media)
		f.stream(s, tk, 0, "ok")
		if code := f.postMeta(s, tk, prompt, byteIDs("ok"), nil); code != http.StatusOK {
			t.Fatalf("worker-meta answered %d", code)
		}
		return f.await(s, tk, nil)
	}
	verified := func(name string, prompt uint64, rec AttestationRecord) {
		t.Helper()
		if rec.BillingStatus != dispatch.BillingCheckStatusVerified || rec.BillingAnomalyClass != dispatch.BillingAnomalyUnspecified ||
			rec.VerifiedPromptTokens == nil || *rec.VerifiedPromptTokens != prompt || rec.AttestedBillingDigest != ([32]byte{}) || rec.HoldForReview {
			t.Fatalf("%s: want verified with prompt %d: %+v", name, prompt, rec)
		}
	}
	suspected := func(name string, rec AttestationRecord) {
		t.Helper()
		if rec.BillingAnomalyClass != dispatch.BillingAnomalySuspectedMismatch || rec.Reason != dispatch.PromptOverToolHardBoundReason ||
			rec.AttestedBillingDigest == ([32]byte{}) || rec.SettlementDisposition != SettlementDispositionHoldReferenceReview || !rec.HoldForReview {
			t.Fatalf("%s: want suspected mismatch: %+v", name, rec)
		}
	}

	media := SummarizeOrderInput([]byte(input))
	if !media.ToolsPresent || media.ToolJSONBytes != uint64(len(tools)) {
		t.Fatalf("summary %+v", media)
	}
	if rec := run(0x90, uint64(len(input)), media, upper); rec.BillingStatus != dispatch.BillingCheckStatusVerified {
		t.Fatalf("at the upper bound: %+v", rec)
	}
	verified("just over the upper bound", upper+1, run(0x92, uint64(len(input)), media, upper+1))
	verified("at the hard bound", hard, run(0x94, uint64(len(input)), media, hard))
	suspected("just over the hard bound", run(0x96, uint64(len(input)), media, hard+1))
	suspected("far over", run(0x98, uint64(len(input)), media, 1_000_000))

	// An input above the 2 MiB capture limit is only scanned: the whole input stands in for the
	// tool JSON, so the hard bound is input + 64 + input + 256.
	big := `{"messages":[{"role":"user","content":"` + strings.Repeat("z", 3<<20) + `"}],"tools":` + tools + `}`
	var sc MultimodalMarkerScanner
	for i := 0; i < len(big); i += 64 << 10 {
		sc.Feed([]byte(big[i:min(len(big), i+64<<10)]))
	}
	bigMedia := sc.Summary()
	bigUpper := uint64(len(big)) + 64
	bigHard := bigUpper + uint64(len(big)) + 256
	if !bigMedia.ToolsPresent || bigMedia.ToolJSONBytes != uint64(len(big)) {
		t.Fatalf("big summary: ToolsPresent=%v ToolJSONBytes=%d", bigMedia.ToolsPresent, bigMedia.ToolJSONBytes)
	}
	verified("big, at the hard bound", bigHard, run(0x9a, uint64(len(big)), bigMedia, bigHard))
	suspected("big, over the hard bound", run(0x9c, uint64(len(big)), bigMedia, bigHard+1))
}
