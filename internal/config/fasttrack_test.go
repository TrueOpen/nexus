package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFastTrackConfigDefaultsAndValidation(t *testing.T) {
	cfg := defaults().FastTrack
	if cfg.Enabled {
		t.Fatalf("expected fast_track disabled by default")
	}
	if !cfg.DefaultDisableThinking || !cfg.StripLogprobs {
		t.Fatalf("expected default_disable_thinking=true and strip_logprobs=true, got %+v", cfg)
	}
	if cfg.MaxConcurrent != 256 || cfg.EffectiveMaxConcurrent() != 256 {
		t.Fatalf("expected max_concurrent=256, got %d", cfg.MaxConcurrent)
	}
	if cfg.RequestTimeoutMs != 300_000 || cfg.EffectiveRequestTimeout() != 300*time.Second {
		t.Fatalf("expected request_timeout_ms=300000, got %d", cfg.RequestTimeoutMs)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("disabled default must validate: %v", err)
	}

	// Zero-value struct with Enabled=true uses defaults cleanly via Effective* methods.
	zeroEnabled := FastTrackConfig{
		Enabled:     true,
		UpstreamURL: "https://13.140.135.253:18443/v1",
	}
	if err := zeroEnabled.Validate(); err != nil {
		t.Fatalf("minimal enabled config should validate: %v", err)
	}
	if zeroEnabled.EffectiveMaxConcurrent() != 256 || zeroEnabled.EffectiveRequestTimeout() != 300*time.Second {
		t.Fatalf("effective defaults mismatch on zero-value fields")
	}

	validHash := "aabb112233445566778899aabbccddeeff00112233445566778899aabbccddee"
	cfg.Enabled = true
	cfg.UpstreamURL = "https://13.140.135.253:18443/v1"
	cfg.TLSPubKeyHash = strings.ToUpper(validHash)
	cfg.APIKeys = []string{"devnet-key-1", "devnet-key-2"}
	cfg.DefaultModel = "qwen-fast"
	cfg.ModelAliases = map[string]string{
		"chain/Qwen3.8-27B-FP8": "Qwen/Qwen3.8-27B-FP8",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid enabled fast_track config rejected: %v", err)
	}
	normHash, err := cfg.NormalizedTLSPubKeyHash()
	if err != nil || normHash != validHash {
		t.Fatalf("NormalizedTLSPubKeyHash = %q, %v; want %q", normHash, err, validHash)
	}

	cases := []struct {
		name   string
		mutate func(*FastTrackConfig)
	}{
		{"empty upstream_url", func(c *FastTrackConfig) { c.UpstreamURL = "" }},
		{"bad upstream scheme", func(c *FastTrackConfig) { c.UpstreamURL = "grpc://13.140.135.253:18443" }},
		{"upstream without host", func(c *FastTrackConfig) { c.UpstreamURL = "https://" }},
		{"upstream with query", func(c *FastTrackConfig) { c.UpstreamURL = "https://13.140.135.253:18443/v1?x=1" }},
		{"upstream with userinfo", func(c *FastTrackConfig) { c.UpstreamURL = "https://user:pw@13.140.135.253:18443/v1" }},
		{"both inline and file api key", func(c *FastTrackConfig) {
			c.UpstreamAPIKey = "secret"
			c.UpstreamAPIKeyFile = "/etc/nexus/upstream.key"
		}},
		{"short tls_pubkey_hash", func(c *FastTrackConfig) { c.TLSPubKeyHash = "abcd" }},
		{"non-hex tls_pubkey_hash", func(c *FastTrackConfig) { c.TLSPubKeyHash = strings.Repeat("z", 64) }},
		{"all-zero tls_pubkey_hash", func(c *FastTrackConfig) { c.TLSPubKeyHash = strings.Repeat("0", 64) }},
		{"tls_pubkey_hash on plaintext http", func(c *FastTrackConfig) {
			c.UpstreamURL = "http://127.0.0.1:8000/v1"
			c.TLSPubKeyHash = validHash
		}},
		{"empty api_keys entry", func(c *FastTrackConfig) { c.APIKeys = []string{"good", "  "} }},
		{"negative max_concurrent", func(c *FastTrackConfig) { c.MaxConcurrent = -1 }},
		{"excessive max_concurrent", func(c *FastTrackConfig) { c.MaxConcurrent = MaxFastTrackConcurrent + 1 }},
		{"negative request_timeout_ms", func(c *FastTrackConfig) { c.RequestTimeoutMs = -1 }},
		{"excessive request_timeout_ms", func(c *FastTrackConfig) { c.RequestTimeoutMs = MaxFastTrackRequestTimeoutMs + 1 }},
		{"empty model_aliases target", func(c *FastTrackConfig) {
			c.ModelAliases = map[string]string{"chain/Qwen": ""}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := cfg
			tc.mutate(&c)
			if err := c.Validate(); err == nil {
				t.Fatalf("case %q: expected validation error", tc.name)
			}
		})
	}
}

func TestFastTrackConfigLoadsFromYAMLAndResolvesKeyFile(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "secrets", "upstream.key")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("  vllm-mesh-secret-token \n"), 0o600); err != nil {
		t.Fatal(err)
	}

	yamlPath := filepath.Join(dir, "nexus.yaml")
	body := `fast_track:
  enabled: true
  upstream_url: "https://13.140.135.253:18443/v1"
  upstream_api_key_file: "secrets/upstream.key"
  tls_insecure_skip_verify: true
  api_keys: ["client-key-1", "client-key-2"]
  default_disable_thinking: true
  strip_logprobs: true
  max_concurrent: 128
  request_timeout_ms: 180000
  default_model: "qwen-fast"
  model_aliases:
    "chain/Qwen3.8-27B-FP8": "Qwen/Qwen3.8-27B-FP8"
`
	if err := os.WriteFile(yamlPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadFile(yamlPath)
	if err != nil {
		t.Fatalf("LoadFile fast_track YAML: %v", err)
	}
	ft := loaded.FastTrack
	if err := ft.Validate(); err != nil {
		t.Fatalf("Validate loaded fast_track YAML: %v", err)
	}
	if !ft.Enabled ||
		ft.UpstreamURL != "https://13.140.135.253:18443/v1" ||
		ft.UpstreamAPIKeyFile != keyPath ||
		!ft.TLSInsecureSkipVerify ||
		!slices.Equal(ft.APIKeys, []string{"client-key-1", "client-key-2"}) ||
		!ft.DefaultDisableThinking ||
		!ft.StripLogprobs ||
		ft.MaxConcurrent != 128 ||
		ft.RequestTimeoutMs != 180_000 ||
		ft.DefaultModel != "qwen-fast" ||
		ft.ModelAliases["chain/Qwen3.8-27B-FP8"] != "Qwen/Qwen3.8-27B-FP8" {
		t.Fatalf("unexpected loaded fast_track config: %+v", ft)
	}

	resolvedKey, err := ft.ResolveUpstreamAPIKey()
	if err != nil || resolvedKey != "vllm-mesh-secret-token" {
		t.Fatalf("ResolveUpstreamAPIKey = %q, %v; want vllm-mesh-secret-token", resolvedKey, err)
	}

	// Unknown field inside fast_track must be rejected by strict KnownFields(true) decoder.
	badYAMLPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badYAMLPath, []byte("fast_track:\n  enabled: true\n  unknown_knob: 123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(badYAMLPath); err == nil {
		t.Fatalf("expected unknown field inside fast_track to fail strict YAML decoding")
	}
}

func TestFastTrackEnvironmentOverrides(t *testing.T) {
	t.Setenv("NEXUS_FAST_TRACK_ENABLED", "true")
	t.Setenv("NEXUS_FAST_TRACK_UPSTREAM_URL", "https://13.140.135.253:18443/v1")
	t.Setenv("NEXUS_FAST_TRACK_UPSTREAM_API_KEY", "inline-token")
	t.Setenv("NEXUS_FAST_TRACK_TLS_INSECURE_SKIP_VERIFY", "true")
	t.Setenv("NEXUS_FAST_TRACK_API_KEYS", "k1, k2")
	t.Setenv("NEXUS_FAST_TRACK_DEFAULT_DISABLE_THINKING", "false")
	t.Setenv("NEXUS_FAST_TRACK_STRIP_LOGPROBS", "false")
	t.Setenv("NEXUS_FAST_TRACK_MAX_CONCURRENT", "64")
	t.Setenv("NEXUS_FAST_TRACK_REQUEST_TIMEOUT_MS", "90000")
	t.Setenv("NEXUS_FAST_TRACK_DEFAULT_MODEL", "Qwen/Qwen3.8-27B-FP8")

	cfg := Load().FastTrack
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate env fast_track: %v", err)
	}
	if !cfg.Enabled || cfg.UpstreamAPIKey != "inline-token" || !cfg.TLSInsecureSkipVerify ||
		!slices.Equal(cfg.APIKeys, []string{"k1", "k2"}) ||
		cfg.DefaultDisableThinking || cfg.StripLogprobs ||
		cfg.MaxConcurrent != 64 || cfg.RequestTimeoutMs != 90_000 ||
		cfg.DefaultModel != "Qwen/Qwen3.8-27B-FP8" {
		t.Fatalf("unexpected env fast_track config: %+v", cfg)
	}

	t.Setenv("NEXUS_FAST_TRACK_MAX_CONCURRENT", "not-an-int")
	if err := Load().FastTrack.Validate(); err == nil {
		t.Fatalf("expected invalid NEXUS_FAST_TRACK_MAX_CONCURRENT to fail Validate()")
	}
}
