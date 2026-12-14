package billingcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/TrueOpen/wire/dispatch"
)

// Round 4 (TOKSPEC 5): the Builder loads only *.spec.json, skips (and reports) a spec file that
// does not load, and never turns a spec without model_id into the Builder-wide default.
func TestLoadTemplateSpecsFromDirSkipsBadFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("m.tokenizer.json", `{"model":{"type":"BPE","vocab":{"a":0,"b":1}},"decoder":{"type":"ByteLevel"},"added_tokens":[{"id":2,"content":"<|end|>","special":true}]}`)
	write("good.spec.json", `{"model_id":"0xab","tokenizer_json_path":"m.tokenizer.json","stop_token_ids":[2]}`)
	write("broken.spec.json", `{`)
	write("orphan.spec.json", `{"tokenizer_json_path":"m.tokenizer.json"}`)
	write("other.json", `not json`)
	f := newTextFixture(t, nil)
	n, skipped, err := f.svc.LoadTemplateSpecsFromDirReport(dir)
	if err != nil || n != 1 || len(skipped) != 2 {
		t.Fatalf("loaded=%d skipped=%+v err=%v", n, skipped, err)
	}
	if f.svc.lookupSpec("0xab", 1) == nil || f.svc.lookupSpec("some-other-model", 1) != nil {
		t.Fatal("only the model-bound profile may be registered; no Builder-wide default")
	}
}

// The spec files shipped in deploy/billing-specs load with the real loader: every launch profile,
// its template overhead, nothing skipped; the unregistered Qwen3.5-9B spec picks up the seven audio
// tokens listed only in its tokenizer_config.json.
func TestDeployedBillingSpecsLoad(t *testing.T) {
	if testing.Short() {
		t.Skip("loads the shipped tokenizer.json files")
	}
	dir := filepath.Join("..", "..", "deploy", "billing-specs")
	loaded, err := dispatch.LoadBillingTemplateSpecsFromDir(dir)
	if err != nil || len(loaded.Skipped) != 0 || loaded.Default != nil {
		t.Fatalf("deployed specs: err=%v skipped=%+v default=%v", err, loaded.Skipped, loaded.Default != nil)
	}
	want := map[string]uint64{
		"0xa641d6e4adabb09b61cdff4ff7f15e86780be9a159be302638a5f612ca4e5c63@1": 64,  // Qwen3-8B
		"0x758471e7e23e405a73560fa9e859d5b9f96bb0c3fe8877d904e4abff24e12e12@1": 160, // Qwen3.8-27B-FP8
		"0xf5977e825943568850ccc6ae6ef62ae52da04531eb05b7ba86feea4977cc99e1@2": 160, // Qwen3.8-27B-FP8
		"0xc5bc2c539fcee13d6050a807b8b15cc75a8109e6cde99dd1dba7ab0bf178c8ea@2": 160, // Huihui-Qwen3.8-27B
		"0x7fbc9b67c8e9e22966296820257c1256dd03695be0fcf3c8623ba5d31590bc45@1": 120, // Qwen3.5-4B-FP8
	}
	if len(loaded.Profiles) != len(want) {
		t.Fatalf("profiles %d, want %d", len(loaded.Profiles), len(want))
	}
	for _, p := range loaded.Profiles {
		key := fmt.Sprintf("%s@%d", p.ModelID, p.ProfileVersion)
		if w, ok := want[key]; !ok || p.Spec.PromptOverheadTokens != w || len(p.Spec.VocabRawBytes) < 150_000 || len(p.Spec.StopTokenIDs) == 0 {
			t.Fatalf("profile %s: overhead %d (want %d, known %v), vocab %d", key, p.Spec.PromptOverheadTokens, w, ok, len(p.Spec.VocabRawBytes))
		}
	}

	unreg, err := dispatch.LoadBillingTemplateSpecsFromDir(filepath.Join(dir, "unregistered"))
	if err != nil || len(unreg.Profiles) != 1 || len(unreg.Skipped) != 0 {
		t.Fatalf("unregistered: %+v %v", unreg.Skipped, err)
	}
	sp := unreg.Profiles[0].Spec
	if sp.PromptOverheadTokens != 120 || len(sp.VocabRawBytes) != 248077 {
		t.Fatalf("Qwen3.5-9B: overhead %d vocab %d", sp.PromptOverheadTokens, len(sp.VocabRawBytes))
	}
	for id := uint32(248070); id <= 248076; id++ {
		if len(sp.VocabRawBytes[id]) == 0 || !sp.SpecialAddedTokens[id] {
			t.Fatalf("Qwen3.5-9B audio token %d missing: %q special=%v", id, sp.VocabRawBytes[id], sp.SpecialAddedTokens[id])
		}
	}
}
