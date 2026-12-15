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
	if cfg.WarmConnections != 4 || cfg.EffectiveWarmConnections() != 4 {
		t.Fatalf("expected warm_connections=4, got %d", cfg.WarmConnections)
	}
	if cfg.KeepAliveIntervalMs != 25_000 || cfg.EffectiveKeepAliveInterval() != 25*time.Second {
		t.Fatalf("expected keepalive_interval_ms=25000, got %d", cfg.KeepAliveIntervalMs)
	}
	if cfg.ModelsCacheTTLMs != 30_000 || cfg.EffectiveModelsCacheTTL() != 30*time.Second {
		t.Fatalf("expected models_cache_ttl_ms=30000, got %d", cfg.ModelsCacheTTLMs)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("disabled default must validate: %v", err)
	}

	// Zero-value struct with Enabled=true without client API key MUST fail closed unless allow_anonymous_dev_only=true (N-S6).
	unauthEnabled := FastTrackConfig{
		Enabled:     true,
		UpstreamURL: "https://13.140.135.253:18443/v1",
	}
	if err := unauthEnabled.Validate(); err == nil {
		t.Fatalf("expected enabled fast_track without client_api_key or allow_anonymous_dev_only to fail Validate (N-S6)")
	}

	// Zero-value struct with Enabled=true and AllowAnonymousDevOnly=true uses defaults cleanly via Effective* methods.
	zeroEnabled := FastTrackConfig{
		Enabled:               true,
		UpstreamURL:           "https://13.140.135.253:18443/v1",
		AllowAnonymousDevOnly: true,
	}
	if err := zeroEnabled.Validate(); err != nil {
		t.Fatalf("minimal enabled dev-only config should validate: %v", err)
	}
	if zeroEnabled.EffectiveMaxConcurrent() != 256 ||
		zeroEnabled.EffectiveRequestTimeout() != 300*time.Second ||
		zeroEnabled.EffectiveWarmConnections() != 4 ||
		zeroEnabled.EffectiveKeepAliveInterval() != 25*time.Second ||
		zeroEnabled.EffectiveModelsCacheTTL() != 30*time.Second {
		t.Fatalf("effective defaults mismatch on zero-value fields")
	}

	// Explicit -1 disables prewarm_connections, warm_connections, keepalive_interval_ms, and models_cache_ttl_ms cleanly.
	disabledExtras := FastTrackConfig{
		Enabled:             true,
		UpstreamURL:         "https://13.140.135.253:18443/v1",
		ClientAPIKey:        "dev-client-key",
		PrewarmConnections:  -1,
		WarmConnections:     4,
		KeepAliveIntervalMs: -1,
		ModelsCacheTTLMs:    -1,
	}
	if err := disabledExtras.Validate(); err != nil {
		t.Fatalf("-1 disabled knobs should validate: %v", err)
	}
	if disabledExtras.EffectiveWarmConnections() != 0 ||
		disabledExtras.EffectiveKeepAliveInterval() != 0 ||
		disabledExtras.EffectiveModelsCacheTTL() != 0 {
		t.Fatalf("expected 0 effective values when set to -1, got %+v", disabledExtras)
	}

	// prewarm_connections overrides default warm_connections when non-zero.
	prewarmOverride := FastTrackConfig{
		Enabled:            true,
		UpstreamURL:        "https://13.140.135.253:18443/v1",
		ClientAPIKey:       "dev-client-key",
		PrewarmConnections: 2,
		WarmConnections:    4,
	}
	if err := prewarmOverride.Validate(); err != nil || prewarmOverride.EffectiveWarmConnections() != 2 {
		t.Fatalf("expected prewarm_connections=2 to take precedence, got %d (err=%v)", prewarmOverride.EffectiveWarmConnections(), err)
	}

	validHash := "aabb112233445566778899aabbccddeeff00112233445566778899aabbccddee"
	cfg.Enabled = true
	cfg.UpstreamURL = "https://13.140.135.253:18443/v1"
	cfg.TLSPubKeyHash = strings.ToUpper(validHash)
	cfg.ClientAPIKey = "devnet-client-bearer-key"
	cfg.APIKeys = []string{"devnet-key-1", "devnet-key-2"}
	cfg.DefaultModel = "Qwen3.5-9B-FP8"
	cfg.AllowedModels = []string{"Qwen3.5-9B-FP8", "RedHatAI/Qwen3.5-9B-FP8-dynamic", "qwen-fast-fp8", "qwen-fast"}
	cfg.ModelAliases = map[string]string{
		"RedHatAI/Qwen3.5-9B-FP8-dynamic": "Qwen3.5-9B-FP8",
		"qwen-fast-fp8":                   "Qwen3.5-9B-FP8",
		"qwen-fast":                       "Qwen3.5-9B-FP8",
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
		{"both inline and file client_api_key", func(c *FastTrackConfig) {
			c.ClientAPIKey = "client-secret"
			c.ClientAPIKeyFile = "/etc/nexus/client.key"
		}},
		{"whitespace-only client_api_key", func(c *FastTrackConfig) {
			c.ClientAPIKey = "   "
		}},
		{"whitespace-only client_api_key_file", func(c *FastTrackConfig) {
			c.ClientAPIKey = ""
			c.ClientAPIKeyFile = "   "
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
		{"negative prewarm_connections below -1", func(c *FastTrackConfig) { c.PrewarmConnections = -2 }},
		{"excessive prewarm_connections", func(c *FastTrackConfig) { c.PrewarmConnections = MaxFastTrackWarmConnections + 1 }},
		{"negative warm_connections below -1", func(c *FastTrackConfig) { c.WarmConnections = -2 }},
		{"excessive warm_connections", func(c *FastTrackConfig) { c.WarmConnections = MaxFastTrackWarmConnections + 1 }},
		{"negative keepalive_interval_ms below -1", func(c *FastTrackConfig) { c.KeepAliveIntervalMs = -2 }},
		{"excessive keepalive_interval_ms", func(c *FastTrackConfig) { c.KeepAliveIntervalMs = MaxFastTrackKeepAliveIntervalMs + 1 }},
		{"negative models_cache_ttl_ms below -1", func(c *FastTrackConfig) { c.ModelsCacheTTLMs = -2 }},
		{"excessive models_cache_ttl_ms", func(c *FastTrackConfig) { c.ModelsCacheTTLMs = MaxFastTrackModelsCacheTTLMs + 1 }},
		{"empty allowed_models entry", func(c *FastTrackConfig) { c.AllowedModels = []string{"Qwen3.5-9B-FP8", "  "} }},
		{"default_model not in allowed_models", func(c *FastTrackConfig) { c.DefaultModel = "Unlisted-Model" }},
		{"empty model_aliases target", func(c *FastTrackConfig) {
			c.ModelAliases = map[string]string{"qwen-fast": ""}
		}},
		{"missing client auth without allow_anonymous_dev_only", func(c *FastTrackConfig) {
			c.ClientAPIKey = ""
			c.ClientAPIKeyFile = ""
			c.APIKeys = nil
			c.AllowAnonymousDevOnly = false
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
	clientKeyPath := filepath.Join(dir, "secrets", "client.key")
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte("  vllm-mesh-secret-token \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clientKeyPath, []byte("  fasttrack-client-bearer-64hex \n"), 0o600); err != nil {
		t.Fatal(err)
	}

	yamlPath := filepath.Join(dir, "nexus.yaml")
	body := `fast_track:
  enabled: true
  upstream_url: "https://13.140.135.253:18443/v1"
  upstream_api_key_file: "secrets/upstream.key"
  client_api_key_file: "secrets/client.key"
  tls_insecure_skip_verify: true
  api_keys: ["client-key-1", "client-key-2"]
  default_disable_thinking: true
  strip_logprobs: true
  max_concurrent: 128
  request_timeout_ms: 180000
  prewarm_connections: 2
  keepalive_interval_ms: 20000
  models_cache_ttl_ms: 15000
  default_model: "Qwen3.5-9B-FP8"
  allowed_models:
    - "Qwen3.5-9B-FP8"
    - "RedHatAI/Qwen3.5-9B-FP8-dynamic"
    - "qwen-fast-fp8"
    - "qwen-fast"
  model_aliases:
    "qwen-fast": "Qwen3.5-9B-FP8"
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
		ft.ClientAPIKeyFile != clientKeyPath ||
		!ft.TLSInsecureSkipVerify ||
		!slices.Equal(ft.APIKeys, []string{"client-key-1", "client-key-2"}) ||
		!ft.DefaultDisableThinking ||
		!ft.StripLogprobs ||
		ft.MaxConcurrent != 128 ||
		ft.RequestTimeoutMs != 180_000 ||
		ft.PrewarmConnections != 2 ||
		ft.EffectiveWarmConnections() != 2 ||
		ft.KeepAliveIntervalMs != 20_000 ||
		ft.ModelsCacheTTLMs != 15_000 ||
		ft.DefaultModel != "Qwen3.5-9B-FP8" ||
		!slices.Equal(ft.AllowedModels, []string{"Qwen3.5-9B-FP8", "RedHatAI/Qwen3.5-9B-FP8-dynamic", "qwen-fast-fp8", "qwen-fast"}) ||
		ft.ModelAliases["qwen-fast"] != "Qwen3.5-9B-FP8" {
		t.Fatalf("unexpected loaded fast_track config: %+v", ft)
	}

	resolvedKey, err := ft.ResolveUpstreamAPIKey()
	if err != nil || resolvedKey != "vllm-mesh-secret-token" {
		t.Fatalf("ResolveUpstreamAPIKey = %q, %v; want vllm-mesh-secret-token", resolvedKey, err)
	}
	resolvedClientKey, err := ft.ResolveClientAPIKey()
	if err != nil || resolvedClientKey != "fasttrack-client-bearer-64hex" {
		t.Fatalf("ResolveClientAPIKey = %q, %v; want fasttrack-client-bearer-64hex", resolvedClientKey, err)
	}
	allClientKeys, err := ft.ResolveClientAPIKeys()
	if err != nil || !slices.Equal(allClientKeys, []string{"fasttrack-client-bearer-64hex", "client-key-1", "client-key-2"}) {
		t.Fatalf("ResolveClientAPIKeys = %v, %v", allClientKeys, err)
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
	t.Setenv("NEXUS_FAST_TRACK_CLIENT_API_KEY", "env-client-bearer")
	t.Setenv("NEXUS_FAST_TRACK_API_KEYS", "k1, k2")
	t.Setenv("NEXUS_FAST_TRACK_DEFAULT_DISABLE_THINKING", "false")
	t.Setenv("NEXUS_FAST_TRACK_STRIP_LOGPROBS", "false")
	t.Setenv("NEXUS_FAST_TRACK_MAX_CONCURRENT", "64")
	t.Setenv("NEXUS_FAST_TRACK_REQUEST_TIMEOUT_MS", "90000")
	t.Setenv("NEXUS_FAST_TRACK_PREWARM_CONNECTIONS", "3")
	t.Setenv("NEXUS_FAST_TRACK_WARM_CONNECTIONS", "6")
	t.Setenv("NEXUS_FAST_TRACK_KEEPALIVE_INTERVAL_MS", "15000")
	t.Setenv("NEXUS_FAST_TRACK_MODELS_CACHE_TTL_MS", "60000")
	t.Setenv("NEXUS_FAST_TRACK_DEFAULT_MODEL", "Qwen3.5-9B-FP8")
	t.Setenv("NEXUS_FAST_TRACK_ALLOWED_MODELS", "Qwen3.5-9B-FP8, qwen-fast")

	cfg := Load().FastTrack
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate env fast_track: %v", err)
	}
	if !cfg.Enabled || cfg.UpstreamAPIKey != "inline-token" || !cfg.TLSInsecureSkipVerify ||
		cfg.ClientAPIKey != "env-client-bearer" ||
		!slices.Equal(cfg.APIKeys, []string{"k1", "k2"}) ||
		cfg.DefaultDisableThinking || cfg.StripLogprobs ||
		cfg.MaxConcurrent != 64 || cfg.RequestTimeoutMs != 90_000 ||
		cfg.PrewarmConnections != 3 || cfg.EffectiveWarmConnections() != 3 ||
		cfg.WarmConnections != 6 || cfg.KeepAliveIntervalMs != 15_000 ||
		cfg.ModelsCacheTTLMs != 60_000 ||
		cfg.DefaultModel != "Qwen3.5-9B-FP8" ||
		!slices.Equal(cfg.AllowedModels, []string{"Qwen3.5-9B-FP8", "qwen-fast"}) {
		t.Fatalf("unexpected env fast_track config: %+v", cfg)
	}

	t.Setenv("NEXUS_FAST_TRACK_MAX_CONCURRENT", "not-an-int")
	if err := Load().FastTrack.Validate(); err == nil {
		t.Fatalf("expected invalid NEXUS_FAST_TRACK_MAX_CONCURRENT to fail Validate()")
	}
}

func TestFastTrackValidateRejectsDishonestQuantizationAndParameterDowngrades(t *testing.T) {
	base := FastTrackConfig{
		Enabled:      true,
		UpstreamURL:  "https://127.0.0.1:18443/v1",
		ClientAPIKey: "sanity-check-client-key",
	}

	dishonestCases := []struct {
		name         string
		defaultModel string
		allowed      []string
		aliases      map[string]string
		wantSubstr   string
	}{
		{
			name:       "FP8 public alias mapped to nvfp4 backend",
			aliases:    map[string]string{"Qwen/Qwen3.8-27B-FP8": "qwen3.8-27b-nvfp4-mtp"},
			wantSubstr: "dishonest precision downgrade",
		},
		{
			name:       "9B-FP8 public alias mapped to 9b-nvfp4 backend",
			aliases:    map[string]string{"Qwen3.5-9B-FP8": "qwen3.5-9b-nvfp4"},
			wantSubstr: "precision downgrade",
		},
		{
			name:       "9B-FP8 public alias mapped to 4bit backend (N-S5 wire upgrade)",
			aliases:    map[string]string{"Qwen3.5-9B-FP8": "Qwen3.5-9B-4bit"},
			wantSubstr: "precision downgrade",
		},
		{
			name:       "9B-FP8 public alias mapped to w4a16 backend (N-S5 wire upgrade)",
			aliases:    map[string]string{"Qwen3.5-9B-FP8": "Qwen3.5-9B-w4a16"},
			wantSubstr: "precision downgrade",
		},
		{
			name:       "9B-FP8 public alias mapped to q4 backend (N-S5 wire upgrade)",
			aliases:    map[string]string{"Qwen3.5-9B-FP8": "Qwen3.5-9B-q4"},
			wantSubstr: "precision downgrade",
		},
		{
			name:       "BF16 public alias mapped to int4/awq backend",
			aliases:    map[string]string{"Qwen/Qwen3.8-27B-BF16": "Qwen/Qwen3.8-27B-AWQ-INT4"},
			wantSubstr: "dishonest precision downgrade",
		},
		{
			name:       "27B public alias mapped to 9B backend",
			aliases:    map[string]string{"Qwen/Qwen3.8-27B-FP8": "Qwen3.5-9B-FP8"},
			wantSubstr: "dishonest parameter downgrade",
		},
		{
			name:       "27B-FP8 mapped to 9b-nvfp4 double downgrade",
			aliases:    map[string]string{"Qwen3.5-27B-FP8": "qwen3.5-9b-nvfp4"},
			wantSubstr: "dishonest",
		},
		{
			name:         "DefaultModel FP8 mapped via wildcard to nvfp4",
			defaultModel: "Qwen3.5-9B-FP8",
			allowed:      []string{"Qwen3.5-9B-FP8"},
			aliases:      map[string]string{"*": "qwen3.5-9b-nvfp4"},
			wantSubstr:   "dishonest precision downgrade",
		},
		{
			name:         "AllowedModels 27B mapped via wildcard to 9B",
			defaultModel: "Qwen3.5-9B-FP8",
			allowed:      []string{"Qwen3.5-9B-FP8", "Qwen/Qwen3.8-27B-FP8"},
			aliases:      map[string]string{"*": "Qwen3.5-9B-FP8"},
			wantSubstr:   "dishonest parameter downgrade",
		},
	}

	for _, tc := range dishonestCases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			cfg.DefaultModel = tc.defaultModel
			cfg.AllowedModels = tc.allowed
			cfg.ModelAliases = tc.aliases
			err := cfg.Validate()
			if err == nil {
				t.Fatalf("case %q: expected Validate() to reject dishonest mapping %+v", tc.name, tc.aliases)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("case %q: got error %q, expected substring %q", tc.name, err.Error(), tc.wantSubstr)
			}
		})
	}
}

func TestCanaryConfigDisabledByDefaultAndRequiresGoldenProbesWhenEnabled(t *testing.T) {
	var def CanaryConfig
	if def.IsEnabled(true, true) {
		t.Fatal("expected CanaryConfig to be disabled by default when Enabled == nil (N-S3)")
	}
	if err := def.Validate(); err != nil {
		t.Fatalf("default disabled CanaryConfig must validate: %v", err)
	}
	enableTrue := true
	emptyEnabled := CanaryConfig{Enabled: &enableTrue}
	if emptyEnabled.IsEnabled(true, true) {
		t.Fatal("expected CanaryConfig without golden_probes to report IsEnabled == false (N-S3)")
	}
	if err := emptyEnabled.Validate(); err == nil {
		t.Fatal("expected CanaryConfig with enabled=true and empty golden_probes to fail Validate (N-S3)")
	}
}
