package config

import (
	"strings"
	"testing"
	"time"
)

func TestV1ConfigDefaultsOffAndValid(t *testing.T) {
	cfg := defaults()
	if cfg.V1.Events.Enabled || cfg.Chain.CometRPC != "" {
		t.Fatal("V1 event bus must default to off")
	}
	if err := cfg.V1.Validate(cfg.Chain); err != nil {
		t.Fatalf("default V1 config: %v", err)
	}
}

func TestV1EventsValidate(t *testing.T) {
	chain := ChainConfig{CometRPC: "http://127.0.0.1:26657"}
	for _, tc := range []struct {
		name  string
		ev    V1EventsConfig
		chain ChainConfig
		want  string
	}{
		{"enabled without rpc", V1EventsConfig{Enabled: true}, ChainConfig{}, "needs chain.comet_rpc"},
		{"bad rpc", V1EventsConfig{}, ChainConfig{CometRPC: "tcp://x:1"}, "http(s) URL"},
		{"poll too short", V1EventsConfig{Enabled: true, PollInterval: time.Millisecond}, chain, "poll_interval"},
		{"page too big", V1EventsConfig{MaxBlocksPerPage: 5000}, chain, "max_blocks_per_page"},
		{"concurrency", V1EventsConfig{FetchConcurrency: 100}, chain, "fetch_concurrency"},
		{"ok", V1EventsConfig{Enabled: true, PollInterval: time.Second, MaxBlocksPerPage: 100, FetchConcurrency: 4}, chain, ""},
	} {
		err := tc.ev.Validate(tc.chain)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Fatalf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestV1SectionDecodesStrictly(t *testing.T) {
	cfg, err := parseYAMLForTest("chain:\n  comet_rpc: http://127.0.0.1:26657\nv1:\n  events:\n    enabled: true\n    poll_interval: 1s\n  receipts: {}\n  ops_force: {}\n")
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.V1.Events.Enabled || cfg.V1.Events.PollInterval != time.Second || cfg.Chain.CometRPC == "" {
		t.Fatalf("decoded %+v %+v", cfg.V1, cfg.Chain)
	}
	if _, err := parseYAMLForTest("v1:\n  events:\n    nope: 1\n"); err == nil {
		t.Fatal("unknown v1 field accepted")
	}
}

func parseYAMLForTest(doc string) (Config, error) {
	cfg := defaults()
	err := decodeYAML("test.yaml", []byte(doc), &cfg)
	return cfg, err
}
