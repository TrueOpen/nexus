package billingcheck

import (
	"os"
	"path/filepath"
	"testing"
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
