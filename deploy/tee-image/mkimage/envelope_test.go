package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMainnetImageNeedsTheSDKEnvelope(t *testing.T) {
	config := func(chainID, envelope string) string {
		return "ingress:\n  listen_addr: \":8080\"\n" + envelope + "  tls:\n    enabled: true\n\nchain:\n  chain_id: " + chainID + "\n\ntee:\n  chain_id: \"\"\n"
	}
	const on, off = "  require_sdk_envelope: true\n", "  require_sdk_envelope: false\n"
	for name, tc := range map[string]struct {
		tmpl string
		ok   bool
	}{
		"mainnet on":               {config("trueopen-1", on), true},
		"mainnet on, with a note":  {config("trueopen-1", "  require_sdk_envelope: true # required\n"), true},
		"mainnet off":              {config("trueopen-1", off), false},
		"mainnet not set":          {config("trueopen-1", ""), false},
		"mainnet only commented":   {config("trueopen-1", "  # require_sdk_envelope: true\n"), false},
		"mainnet set twice":        {config("trueopen-1", on+off), false},
		"mainnet, wrong section":   {config("trueopen-1", "") + "other:\n" + on, false},
		"no chain id":              {config("\"\"", off), false},
		"name like a test chain":   {config("trueopen-testnet", off), false},
		"test name in the comment": {config("trueopen-1 # was trueopen-testnet-1", off), false},
		"testnet off":              {config("trueopen-testnet-1", off), true},
		"localnet off":             {config("trueopen-localnet-1", off), true},
	} {
		if err := checkSDKEnvelope([]byte(tc.tmpl)); (err == nil) != tc.ok {
			t.Errorf("%s: %v, want accepted=%v", name, err, tc.ok)
		}
	}
}

// The check must stop the build, and it must be able to read the templates in this repository.
func TestTheBuildStopsWithoutTheSDKEnvelope(t *testing.T) {
	templates, err := filepath.Glob("../networks/*/nexus.yaml.tmpl")
	if err != nil || len(templates) == 0 {
		t.Fatalf("%v, %v", templates, err)
	}
	for _, path := range templates {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		id := setting(raw, "chain", "chain_id")
		if id == "" || setting(raw, "ingress", "require_sdk_envelope") == "" {
			t.Fatalf("%s: settings not found", path)
		}
		mainnet := strings.Replace(string(raw), "chain_id: "+id, "chain_id: trueopen-1", 1)
		for _, value := range []string{"true", "false"} {
			dir := t.TempDir()
			tmpl := strings.NewReplacer("require_sdk_envelope: true", "require_sdk_envelope: "+value, "require_sdk_envelope: false", "require_sdk_envelope: "+value).Replace(mainnet)
			in := inputs{name: "t", network: dir, out: filepath.Join(dir, "out")}
			for name, content := range map[string]string{"nexus.yaml.tmpl": tmpl, "network.json": "{}", "x": "x"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			x := filepath.Join(dir, "x")
			in.kernel, in.nic, in.stub, in.init, in.nexus, in.ca, in.cmdline = x, x, x, x, x, x, x
			// The inputs are no real files, so the build fails either way; what matters is where.
			err := build(in)
			if refused := err != nil && strings.Contains(err.Error(), "require_sdk_envelope"); refused != (value == "false") {
				t.Errorf("%s with %s on mainnet: %v", path, value, err)
			}
		}
	}
}
