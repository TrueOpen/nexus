package billingcheck

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/wire/dispatch"
)

const deployedSpecDir = "../../deploy/billing-specs"

// DeployedTokenizerDirEnv names a directory holding the tokenizer files of deploy/billing-specs at
// their SOURCES.tsv local_file paths (as fetch-tokenizers.sh writes them). When it is set,
// TestDeployedBillingSpecsLoad also loads the shipped specs against those files.
const DeployedTokenizerDirEnv = "NEXUS_BILLING_TOKENIZER_DIR"

type sourceRow struct {
	localFile, repo, commit, upstreamFile, sha256, manifestSHA256, specFile, profiles string
}

func readSourcesTSV(t *testing.T, path string) map[string]sourceRow {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows := map[string]sourceRow{}
	sc := bufio.NewScanner(f)
	header := true
	for sc.Scan() {
		if header {
			header = false
			if got := sc.Text(); got != "local_file\thf_repo\thf_commit\tupstream_file\tsha256\tmanifest_pinned_sha256\tspec_file\tprofiles" {
				t.Fatalf("SOURCES.tsv header %q", got)
			}
			continue
		}
		c := strings.Split(sc.Text(), "\t")
		if len(c) != 8 {
			t.Fatalf("SOURCES.tsv row %q has %d columns", sc.Text(), len(c))
		}
		rows[c[0]] = sourceRow{c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return rows
}

type deployedProfile struct {
	ModelID               string `json:"model_id"`
	ProfileVersion        uint32 `json:"profile_version"`
	TokenizerJSONPath     string `json:"tokenizer_json_path"`
	TokenizerSHA256       string `json:"tokenizer_sha256"`
	TokenizerConfigPath   string `json:"tokenizer_config_path"`
	TokenizerConfigSHA256 string `json:"tokenizer_config_sha256"`
	HFRepo                string `json:"hf_repo"`
	HFRevision            string `json:"hf_revision"`
	Overhead              uint64 `json:"prompt_template_overhead_tokens"`
}

// D5 round 5 (new 5): the tokenizer files are not in the repository. Every shipped profile pins its
// tokenizer by sha256 with the Hugging Face source it is fetched from, and those pins agree with
// SOURCES.tsv (which fetch-tokenizers.sh downloads and verifies by) and, for registered models, with
// the manifest's pin. With NEXUS_BILLING_TOKENIZER_DIR set the specs are also loaded against the
// downloaded files with the real loader.
func TestDeployedBillingSpecsLoad(t *testing.T) {
	rows := readSourcesTSV(t, filepath.Join(deployedSpecDir, "SOURCES.tsv"))
	used := map[string]bool{}
	profiles := map[string]uint64{}
	for _, specRel := range []string{"qwen3-8b.spec.json", "qwen3.8-27b-fp8.spec.json", "qwen3.5-4b-fp8-dynamic.spec.json", "unregistered/qwen3.5-9b-fp8-dynamic.spec.json"} {
		raw, err := os.ReadFile(filepath.Join(deployedSpecDir, specRel))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Profiles []deployedProfile `json:"profiles"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Profiles) == 0 {
			t.Fatalf("%s: %v (%d profiles)", specRel, err, len(doc.Profiles))
		}
		sub := filepath.Dir(specRel)
		for _, p := range doc.Profiles {
			profiles[fmt.Sprintf("%s@%d", p.ModelID, p.ProfileVersion)] = p.Overhead
			check := func(kind, path, pin, upstream string) {
				local := filepath.ToSlash(filepath.Join(sub, path))
				row, ok := rows[local]
				if !ok {
					t.Fatalf("%s %s: %s %q has no SOURCES.tsv row", specRel, p.ModelID, kind, local)
				}
				used[local] = true
				if len(pin) != 64 || row.sha256 != pin || row.repo != p.HFRepo || row.commit != p.HFRevision ||
					row.upstreamFile != upstream || row.specFile != specRel || !strings.Contains(row.profiles, fmt.Sprintf("%s@%d", p.ModelID, p.ProfileVersion)) {
					t.Fatalf("%s %s: %s pin %s %s@%s, SOURCES.tsv %+v", specRel, p.ModelID, kind, pin, p.HFRepo, p.HFRevision, row)
				}
				if row.manifestSHA256 != "-" && row.manifestSHA256 != pin {
					t.Fatalf("%s: manifest pins %s, spec pins %s", local, row.manifestSHA256, pin)
				}
			}
			check("tokenizer", p.TokenizerJSONPath, p.TokenizerSHA256, "tokenizer.json")
			if p.TokenizerConfigPath != "" || p.TokenizerConfigSHA256 != "" {
				check("tokenizer_config", p.TokenizerConfigPath, p.TokenizerConfigSHA256, "tokenizer_config.json")
			}
		}
	}
	if len(used) != len(rows) {
		t.Fatalf("SOURCES.tsv rows %d, used by specs %d", len(rows), len(used))
	}
	want := map[string]uint64{
		"0xa641d6e4adabb09b61cdff4ff7f15e86780be9a159be302638a5f612ca4e5c63@1": 64,  // Qwen3-8B
		"0x758471e7e23e405a73560fa9e859d5b9f96bb0c3fe8877d904e4abff24e12e12@1": 160, // Qwen3.8-27B-FP8
		"0xf5977e825943568850ccc6ae6ef62ae52da04531eb05b7ba86feea4977cc99e1@2": 160, // Qwen3.8-27B-FP8
		"0xc5bc2c539fcee13d6050a807b8b15cc75a8109e6cde99dd1dba7ab0bf178c8ea@2": 160, // Huihui-Qwen3.8-27B
		"0x7fbc9b67c8e9e22966296820257c1256dd03695be0fcf3c8623ba5d31590bc45@1": 120, // Qwen3.5-4B-FP8
		"UNREGISTERED-RedHatAI/Qwen3.5-9B-FP8-dynamic@1":                       120,
	}
	if fmt.Sprint(profiles) != fmt.Sprint(want) {
		t.Fatalf("profiles %v, want %v", profiles, want)
	}

	tokDir := strings.TrimSpace(os.Getenv(DeployedTokenizerDirEnv))
	if tokDir == "" {
		t.Logf("%s not set: the shipped specs were checked against SOURCES.tsv but not loaded against tokenizer files", DeployedTokenizerDirEnv)
		return
	}
	// The shipped specs next to the downloaded files, as a deployment lays them out.
	work := t.TempDir()
	for _, rel := range []string{"qwen3-8b.spec.json", "qwen3.8-27b-fp8.spec.json", "qwen3.5-4b-fp8-dynamic.spec.json", "unregistered/qwen3.5-9b-fp8-dynamic.spec.json"} {
		copyTestFile(t, filepath.Join(deployedSpecDir, rel), filepath.Join(work, rel))
	}
	for local := range rows {
		copyTestFile(t, filepath.Join(tokDir, local), filepath.Join(work, local))
	}
	loaded, err := dispatch.LoadBillingTemplateSpecsFromDir(work)
	if err != nil || len(loaded.Skipped) != 0 || loaded.Default != nil {
		t.Fatalf("deployed specs: err=%v skipped=%+v default=%v", err, loaded.Skipped, loaded.Default != nil)
	}
	if len(loaded.Profiles) != 5 {
		t.Fatalf("profiles %d, want 5", len(loaded.Profiles))
	}
	for _, p := range loaded.Profiles {
		key := fmt.Sprintf("%s@%d", p.ModelID, p.ProfileVersion)
		if w, ok := want[key]; !ok || p.Spec.PromptOverheadTokens != w || len(p.Spec.VocabRawBytes) < 150_000 || len(p.Spec.StopTokenIDs) == 0 {
			t.Fatalf("profile %s: overhead %d (want %d, known %v), vocab %d", key, p.Spec.PromptOverheadTokens, w, ok, len(p.Spec.VocabRawBytes))
		}
	}
	unreg, err := dispatch.LoadBillingTemplateSpecsFromDir(filepath.Join(work, "unregistered"))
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

func copyTestFile(t *testing.T, from, to string) {
	t.Helper()
	raw, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func hexSHA256(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// D5 round 5 (new 5): the Builder looks a pinned tokenizer up in billing_check.hf_hub_cache when it
// is not in spec_dir, and skips (with a warning) a profile whose file is missing or hashes
// differently.
func TestServiceLoadsPinnedTokenizerFromHubCache(t *testing.T) {
	const repo, rev = "Org/Tiny", "89abcdef0123456789abcdef0123456789abcdef"
	tok := []byte(`{"model":{"type":"BPE","vocab":{"a":0,"b":1}},"decoder":{"type":"ByteLevel"},"added_tokens":[{"id":2,"content":"<|end|>","special":true}]}`)
	hub := t.TempDir()
	snap := filepath.Join(hub, "models--Org--Tiny", "snapshots", rev)
	copyBytes := func(path string, b []byte) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	copyBytes(filepath.Join(snap, "tokenizer.json"), tok)
	dir := t.TempDir()
	pin := `"tokenizer_sha256":"` + hexSHA256(tok) + `","hf_repo":"` + repo + `","hf_revision":"` + rev + `"`
	copyBytes(filepath.Join(dir, "hub.spec.json"), []byte(`{"model_id":"0xab","tokenizer_json_path":"tiny.tokenizer.json",`+pin+`,"stop_token_ids":[2]}`))
	copyBytes(filepath.Join(dir, "wrong.tokenizer.json"), append(append([]byte(nil), tok...), ' '))
	copyBytes(filepath.Join(dir, "wrong.spec.json"), []byte(`{"model_id":"0xcd","tokenizer_json_path":"wrong.tokenizer.json","tokenizer_sha256":"`+hexSHA256(tok)+`"}`))

	var logs strings.Builder
	load := func(hubDir string) (*Service, int, []dispatch.SkippedBillingTemplateSpec) {
		svc := New(config.BillingCheckConfig{Enabled: true, HFHubCache: hubDir}, Deps{ChainID: testChainID, Log: slog.New(slog.NewTextHandler(&logs, nil))})
		n, skipped, err := svc.LoadTemplateSpecsFromDirReport(dir)
		if err != nil {
			t.Fatal(err)
		}
		return svc, n, skipped
	}
	svc, n, skipped := load("")
	if n != 0 || len(skipped) != 2 || svc.lookupSpec("0xab", 1) != nil {
		t.Fatalf("without hf_hub_cache: loaded %d skipped %+v", n, skipped)
	}
	svc, n, skipped = load(hub)
	if n != 1 || len(skipped) != 1 || skipped[0].ModelID != "0xcd" || !strings.Contains(skipped[0].Reason, "sha256 mismatch") {
		t.Fatalf("with hf_hub_cache: loaded %d skipped %+v", n, skipped)
	}
	if sp := svc.lookupSpec("0xab", 1); sp == nil || len(sp.VocabRawBytes) != 3 || svc.lookupSpec("0xcd", 1) != nil {
		t.Fatal("the hub snapshot profile must load and the mismatched one must not")
	}
	if !strings.Contains(logs.String(), "skipped billing template spec") || !strings.Contains(logs.String(), "sha256 mismatch") {
		t.Fatalf("no warning logged: %s", logs.String())
	}
}

// D5 round 5 (new 5): fetch-tokenizers.sh downloads each SOURCES.tsv row from HF_ENDPOINT at
// <repo>/resolve/<commit>/<file> and puts it in place only when its sha256 matches.
func TestFetchTokenizersScript(t *testing.T) {
	for _, tool := range []string{"bash", "curl"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available", tool)
		}
	}
	script, err := filepath.Abs(filepath.Join(deployedSpecDir, "fetch-tokenizers.sh"))
	if err != nil {
		t.Fatal(err)
	}
	const commit = "0123456789abcdef0123456789abcdef01234567"
	tokA := []byte(`{"model":{"vocab":{"a":0}},"name":"A"}`)
	cfgB := []byte(`{"added_tokens_decoder":{}}`)
	served := map[string][]byte{
		"/Org/A/resolve/" + commit + "/tokenizer.json":        tokA,
		"/Org/B/resolve/" + commit + "/tokenizer_config.json": cfgB,
	}
	var hits strings.Builder
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.WriteString(r.URL.Path + "\n")
		b, ok := served[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()

	header := "local_file\thf_repo\thf_commit\tupstream_file\tsha256\tmanifest_pinned_sha256\tspec_file\tprofiles\n"
	row := func(local, repo, file string, sha string) string {
		return strings.Join([]string{local, repo, commit, file, sha, "-", "x.spec.json", "m@1"}, "\t") + "\n"
	}
	run := func(sources string) (string, error) {
		dir := t.TempDir()
		src := filepath.Join(dir, "SOURCES.tsv")
		if err := os.WriteFile(src, []byte(sources), 0o644); err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(dir, "out")
		cmd := exec.Command("bash", script, "-s", src, dest)
		cmd.Env = append(os.Environ(), "HF_ENDPOINT="+srv.URL+"/")
		out, err := cmd.CombinedOutput()
		return dest + "\n" + string(out), err
	}
	destOf := func(out string) string { return strings.SplitN(out, "\n", 2)[0] }

	// Both rows verify: the files are in place, byte for byte.
	out, err := run(header + row("a.tokenizer.json", "Org/A", "tokenizer.json", hexSHA256(tokA)) +
		row("sub/b.tokenizer_config.json", "Org/B", "tokenizer_config.json", strings.ToUpper(hexSHA256(cfgB))))
	if err != nil {
		t.Fatalf("fetch: %v\n%s", err, out)
	}
	for local, want := range map[string][]byte{"a.tokenizer.json": tokA, "sub/b.tokenizer_config.json": cfgB} {
		got, err := os.ReadFile(filepath.Join(destOf(out), local))
		if err != nil || string(got) != string(want) {
			t.Fatalf("%s: %q %v", local, got, err)
		}
	}

	// The mirror serves other bytes than SOURCES.tsv pins, or nothing: exit 1, nothing in place.
	out, err = run(header + row("a.tokenizer.json", "Org/A", "tokenizer.json", hexSHA256([]byte("other"))) +
		row("c.tokenizer.json", "Org/C", "tokenizer.json", hexSHA256(tokA)))
	var exitErr *exec.ExitError
	if err == nil || !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("mismatch/missing must exit 1: %v\n%s", err, out)
	}
	if !strings.Contains(out, "FAIL a.tokenizer.json") || !strings.Contains(out, "FAIL c.tokenizer.json") {
		t.Fatalf("output %s", out)
	}
	entries, _ := os.ReadDir(destOf(out))
	if len(entries) != 0 {
		names := []string{}
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("a failed fetch left files behind: %v", names)
	}
	if !strings.Contains(hits.String(), "/Org/A/resolve/"+commit+"/tokenizer.json") {
		t.Fatalf("requests %s", hits.String())
	}
}
