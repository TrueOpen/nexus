package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProbeIsOffByDefault(t *testing.T) {
	cfg, err := LoadFile("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Probe.Enabled || cfg.Probe.RootCadenceBlocks != 0 {
		t.Fatalf("probe defaults: %+v", cfg.Probe)
	}
	if err := cfg.Probe.Validate(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "nexus.yaml")
	if err := os.WriteFile(path, []byte("probe:\n  enabled: true\n  root_cadence_blocks: 5\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Probe.Enabled || cfg.Probe.RootCadenceBlocks != 5 {
		t.Fatalf("probe from yaml: %+v", cfg.Probe)
	}
	cfg.Probe.RootCadenceBlocks = 6
	if err := cfg.Probe.Validate(); err == nil {
		t.Fatal("a cadence above 5 blocks is refused")
	}
}
