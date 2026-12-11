package config

import (
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/TrueOpen/wire/dispatch"
)

// FastTrackConfig configures the optional optimistic direct-streaming OpenAI-compatible HTTP endpoints
// (/v1/chat/completions, /v1/responses, /v1/models, /v1/fast-track/stats) on the ingress listener.
// Disabled by default so existing Nexus deployments keep identical behaviour unless explicitly enabled.
type FastTrackConfig struct {
	Enabled                 bool              `yaml:"enabled"`
	UpstreamURL             string            `yaml:"upstream_url"`
	UpstreamAPIKey          string            `yaml:"upstream_api_key"`
	UpstreamAPIKeyFile      string            `yaml:"upstream_api_key_file"`
	TLSInsecureSkipVerify   bool              `yaml:"tls_insecure_skip_verify"`
	TLSPubKeyHash           string            `yaml:"tls_pubkey_hash"`
	ClientAPIKey            string            `yaml:"client_api_key"`
	ClientAPIKeyFile        string            `yaml:"client_api_key_file"`
	APIKeys                 []string          `yaml:"api_keys"`
	AllowAnonymousDevOnly   bool              `yaml:"allow_anonymous_dev_only"`
	DefaultDisableThinking  bool              `yaml:"default_disable_thinking"`
	StripLogprobs           bool              `yaml:"strip_logprobs"`
	MaxConcurrent           int               `yaml:"max_concurrent"`
	RequestTimeoutMs        int               `yaml:"request_timeout_ms"`
	PrewarmConnections      int               `yaml:"prewarm_connections"`
	WarmConnections         int               `yaml:"warm_connections"`
	KeepAliveIntervalMs     int               `yaml:"keepalive_interval_ms"`
	HealthCheckIntervalMs   int               `yaml:"health_check_interval_ms"`
	ModelsCacheTTLMs        int               `yaml:"models_cache_ttl_ms"`
	DefaultModel            string            `yaml:"default_model"`
	AllowedModels           []string          `yaml:"allowed_models"`
	ModelAliases            map[string]string `yaml:"model_aliases"`
	UpstreamURLs            []string          `yaml:"upstream_urls"`
	StreamAcceptedTimeoutMs int               `yaml:"stream_accepted_timeout_ms"`
	RetryBudgetRatioBps     int               `yaml:"retry_budget_ratio_bps"`
	DownstreamRingBytes     int               `yaml:"downstream_ring_bytes"`
	SlowClientTimeoutMs     int               `yaml:"slow_client_timeout_ms"`
	RequireSubLease         bool              `yaml:"require_sublease"`
	DefaultWorkerOperator   string            `yaml:"default_worker_operator"`
	WorkerOperators         map[string]string `yaml:"worker_operators"`
	DefaultOrderMaxFeeMicro uint64            `yaml:"default_order_max_fee_micro"`

	badMaxConcurrent       bool
	badRequestTimeoutMs    bool
	badPrewarmConnections  bool
	badWarmConnections       bool
	badKeepAliveIntervalMs   bool
	badHealthCheckIntervalMs bool
	badModelsCacheTTLMs      bool
}

const (
	DefaultFastTrackMaxConcurrent         = 256
	DefaultFastTrackRequestTimeoutMs      = 300_000
	DefaultFastTrackWarmConnections       = 4
	DefaultFastTrackKeepAliveIntervalMs   = 25_000
	DefaultFastTrackHealthCheckIntervalMs = 10_000
	DefaultFastTrackModelsCacheTTLMs      = 30_000
	DefaultFastTrackStreamAcceptedMs      = 150
	DefaultFastTrackRetryBudgetBps        = 300       // 3.00%
	DefaultFastTrackDownstreamRingBytes   = 256 << 10 // 256 KiB
	DefaultFastTrackSlowClientTimeoutMs   = 15_000    // 15s
	DefaultFastTrackOrderMaxFeeMicro      = 1_000     // 0.001 USDC default per-order reserve cap

	MaxFastTrackConcurrent            = 4_096
	MaxFastTrackRequestTimeoutMs      = 3_600_000
	MaxFastTrackWarmConnections       = 64
	MaxFastTrackKeepAliveIntervalMs   = 600_000
	MaxFastTrackHealthCheckIntervalMs = 600_000
	MaxFastTrackModelsCacheTTLMs      = 3_600_000
)

func defaultFastTrack() FastTrackConfig {
	return FastTrackConfig{
		Enabled:                false,
		DefaultDisableThinking: true,
		StripLogprobs:          true,
		MaxConcurrent:          DefaultFastTrackMaxConcurrent,
		RequestTimeoutMs:       DefaultFastTrackRequestTimeoutMs,
		WarmConnections:        DefaultFastTrackWarmConnections,
		KeepAliveIntervalMs:    DefaultFastTrackKeepAliveIntervalMs,
		ModelsCacheTTLMs:       DefaultFastTrackModelsCacheTTLMs,
	}
}

// EffectiveMaxConcurrent returns MaxConcurrent, or DefaultFastTrackMaxConcurrent when zero.
func (c FastTrackConfig) EffectiveMaxConcurrent() int {
	if c.MaxConcurrent == 0 {
		return DefaultFastTrackMaxConcurrent
	}
	return c.MaxConcurrent
}

// EffectiveRequestTimeout returns the per-request upstream timeout duration, or the 300s default when zero.
func (c FastTrackConfig) EffectiveRequestTimeout() time.Duration {
	ms := c.RequestTimeoutMs
	if ms == 0 {
		ms = DefaultFastTrackRequestTimeoutMs
	}
	return time.Duration(ms) * time.Millisecond
}

// EffectiveWarmConnections returns the target number of upstream pre-warmed connections
// (PrewarmConnections takes precedence when non-zero; otherwise WarmConnections; 4 when both 0; 0 when < 0).
func (c FastTrackConfig) EffectiveWarmConnections() int {
	if c.PrewarmConnections < 0 {
		return 0
	}
	if c.PrewarmConnections > 0 {
		return c.PrewarmConnections
	}
	if c.WarmConnections < 0 {
		return 0
	}
	if c.WarmConnections == 0 {
		return DefaultFastTrackWarmConnections
	}
	return c.WarmConnections
}

// EffectiveKeepAliveInterval returns the background upstream keep-alive interval (25s when 0; 0 when < 0).
func (c FastTrackConfig) EffectiveKeepAliveInterval() time.Duration {
	if c.KeepAliveIntervalMs < 0 {
		return 0
	}
	ms := c.KeepAliveIntervalMs
	if ms == 0 {
		ms = DefaultFastTrackKeepAliveIntervalMs
	}
	return time.Duration(ms) * time.Millisecond
}

// EffectiveHealthCheckInterval returns the background upstream worker health probe interval (10s when 0; 0 when < 0).
func (c FastTrackConfig) EffectiveHealthCheckInterval() time.Duration {
	if c.HealthCheckIntervalMs < 0 {
		return 0
	}
	ms := c.HealthCheckIntervalMs
	if ms == 0 {
		ms = DefaultFastTrackHealthCheckIntervalMs
	}
	return time.Duration(ms) * time.Millisecond
}

// EffectiveModelsCacheTTL returns the GET /v1/models cache TTL (30s when 0; 0 when < 0).
func (c FastTrackConfig) EffectiveModelsCacheTTL() time.Duration {
	if c.ModelsCacheTTLMs < 0 {
		return 0
	}
	ms := c.ModelsCacheTTLMs
	if ms == 0 {
		ms = DefaultFastTrackModelsCacheTTLMs
	}
	return time.Duration(ms) * time.Millisecond
}

// EffectiveStreamAcceptedTimeout returns the Stream-Accepted failover SLA (150ms when 0; 0 when < 0).
func (c FastTrackConfig) EffectiveStreamAcceptedTimeout() time.Duration {
	if c.StreamAcceptedTimeoutMs < 0 {
		return 0
	}
	ms := c.StreamAcceptedTimeoutMs
	if ms == 0 {
		ms = DefaultFastTrackStreamAcceptedMs
	}
	return time.Duration(ms) * time.Millisecond
}

// EffectiveRetryBudgetRatioBps returns the global retry budget ratio in basis points (300 bps = 3.0% when 0).
func (c FastTrackConfig) EffectiveRetryBudgetRatioBps() int {
	if c.RetryBudgetRatioBps < 0 {
		return 0
	}
	if c.RetryBudgetRatioBps == 0 {
		return DefaultFastTrackRetryBudgetBps
	}
	return c.RetryBudgetRatioBps
}

// EffectiveDownstreamRingBytes returns the downstream SSE circular buffer size (256 KiB when <= 0).
func (c FastTrackConfig) EffectiveDownstreamRingBytes() int {
	if c.DownstreamRingBytes <= 0 {
		return DefaultFastTrackDownstreamRingBytes
	}
	return c.DownstreamRingBytes
}

// EffectiveSlowClientTimeout returns the zero-window slow-client circuit breaker timeout (15s when 0; 0 when < 0).
func (c FastTrackConfig) EffectiveSlowClientTimeout() time.Duration {
	if c.SlowClientTimeoutMs < 0 {
		return 0
	}
	ms := c.SlowClientTimeoutMs
	if ms == 0 {
		ms = DefaultFastTrackSlowClientTimeoutMs
	}
	return time.Duration(ms) * time.Millisecond
}

// EffectiveDefaultOrderMaxFeeMicro returns the default per-order SubLease fee reservation cap when unset.
func (c FastTrackConfig) EffectiveDefaultOrderMaxFeeMicro() uint64 {
	if c.DefaultOrderMaxFeeMicro == 0 {
		return DefaultFastTrackOrderMaxFeeMicro
	}
	return c.DefaultOrderMaxFeeMicro
}

// ResolveUpstreamAPIKey returns the configured upstream bearer token, reading upstream_api_key_file when set.
func (c FastTrackConfig) ResolveUpstreamAPIKey() (string, error) {
	keyFile := strings.TrimSpace(c.UpstreamAPIKeyFile)
	inlineKey := strings.TrimSpace(c.UpstreamAPIKey)
	if keyFile != "" && inlineKey != "" {
		return "", fmt.Errorf("fast_track: upstream_api_key and upstream_api_key_file must not be set together")
	}
	if keyFile != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return "", fmt.Errorf("read fast_track.upstream_api_key_file: %w", err)
		}
		token := strings.TrimSpace(string(b))
		if token == "" {
			return "", fmt.Errorf("fast_track.upstream_api_key_file %q is empty", keyFile)
		}
		return token, nil
	}
	return inlineKey, nil
}

// ResolveClientAPIKey returns the configured inbound client bearer token, reading client_api_key_file when set.
func (c FastTrackConfig) ResolveClientAPIKey() (string, error) {
	keyFile := strings.TrimSpace(c.ClientAPIKeyFile)
	inlineKey := strings.TrimSpace(c.ClientAPIKey)
	if keyFile != "" && inlineKey != "" {
		return "", fmt.Errorf("fast_track: client_api_key and client_api_key_file must not be set together")
	}
	if keyFile != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return "", fmt.Errorf("read fast_track.client_api_key_file: %w", err)
		}
		token := strings.TrimSpace(string(b))
		if token == "" {
			return "", fmt.Errorf("fast_track.client_api_key_file %q is empty", keyFile)
		}
		return token, nil
	}
	return inlineKey, nil
}

// ResolveClientAPIKeys returns all configured inbound client bearer tokens from client_api_key,
// client_api_key_file, and api_keys (deduplicated). Empty slice means inbound auth is not configured.
func (c FastTrackConfig) ResolveClientAPIKeys() ([]string, error) {
	singleKey, err := c.ResolveClientAPIKey()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(c.APIKeys)+1)
	seen := make(map[string]struct{}, len(c.APIKeys)+1)
	if singleKey != "" {
		out = append(out, singleKey)
		seen[singleKey] = struct{}{}
	}
	for _, k := range c.APIKeys {
		trimmed := strings.TrimSpace(k)
		if trimmed == "" {
			continue
		}
		if _, exists := seen[trimmed]; !exists {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	return out, nil
}

// NormalizedTLSPubKeyHash returns the validated lowercase 64-hex SPKI SHA-256 fingerprint, or "" if unset.
func (c FastTrackConfig) NormalizedTLSPubKeyHash() (string, error) {
	raw := strings.TrimSpace(c.TLSPubKeyHash)
	if raw == "" {
		return "", nil
	}
	if len(raw) != 64 {
		return "", fmt.Errorf("fast_track.tls_pubkey_hash must be 64 hex characters, got length %d", len(raw))
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != 32 {
		return "", fmt.Errorf("fast_track.tls_pubkey_hash %q is not valid hex", c.TLSPubKeyHash)
	}
	allZero := true
	for _, b := range decoded {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return "", fmt.Errorf("fast_track.tls_pubkey_hash must not be all zeros")
	}
	return strings.ToLower(raw), nil
}

// Validate checks an enabled fast_track configuration fail-closed, and runs the local operator
// model-alias self-configuration sanity check (formerly HonestModelGate / FP8Router: catches
// accidental local YAML alias misconfigurations such as *-FP8/BF16 -> NVFP4 or 27B -> 9B,
// NOT cryptographic or remote Worker-side model enforcement, N-S5).
func (c FastTrackConfig) Validate() error {
	if err := c.validateOperatorModelAliasSanityCheck(); err != nil {
		return err
	}
	if c.RequireSubLease {
		return fmt.Errorf("fast_track.require_sublease cannot be enabled while ADR-0047 sublease is disabled")
	}
	if !c.Enabled {
		return nil
	}
	switch {
	case c.badMaxConcurrent:
		return fmt.Errorf("fast_track.max_concurrent contains an invalid integer value")
	case c.badRequestTimeoutMs:
		return fmt.Errorf("fast_track.request_timeout_ms contains an invalid integer value")
	case c.badPrewarmConnections:
		return fmt.Errorf("fast_track.prewarm_connections contains an invalid integer value")
	case c.badWarmConnections:
		return fmt.Errorf("fast_track.warm_connections contains an invalid integer value")
	case c.badKeepAliveIntervalMs:
		return fmt.Errorf("fast_track.keepalive_interval_ms contains an invalid integer value")
	case c.badHealthCheckIntervalMs:
		return fmt.Errorf("fast_track.health_check_interval_ms contains an invalid integer value")
	case c.badModelsCacheTTLMs:
		return fmt.Errorf("fast_track.models_cache_ttl_ms contains an invalid integer value")
	}

	rawURL := strings.TrimSpace(c.UpstreamURL)
	if rawURL == "" && len(c.UpstreamURLs) == 0 {
		return fmt.Errorf("fast_track.upstream_url must not be empty when enabled")
	}
	var hasHTTPS bool
	validateEndpoint := func(field, raw string) error {
		parsed, err := url.Parse(raw)
		if err != nil {
			return fmt.Errorf("%s %q: %w", field, raw, err)
		}
		scheme := strings.ToLower(parsed.Scheme)
		if (scheme != "http" && scheme != "https") || parsed.Host == "" {
			return fmt.Errorf("%s %q must be an http:// or https:// URL with a host", field, raw)
		}
		if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
			return fmt.Errorf("%s %q must not contain userinfo, query string, or fragment", field, raw)
		}
		if scheme == "https" {
			hasHTTPS = true
		}
		return nil
	}
	if rawURL != "" {
		if err := validateEndpoint("fast_track.upstream_url", rawURL); err != nil {
			return err
		}
	}
	for _, u := range c.UpstreamURLs {
		cleanU := strings.TrimSpace(u)
		if cleanU == "" {
			return fmt.Errorf("fast_track.upstream_urls must not contain empty URLs")
		}
		if err := validateEndpoint("fast_track.upstream_urls", cleanU); err != nil {
			return err
		}
	}

	if strings.TrimSpace(c.UpstreamAPIKey) != "" && strings.TrimSpace(c.UpstreamAPIKeyFile) != "" {
		return fmt.Errorf("fast_track: upstream_api_key and upstream_api_key_file must not be set together")
	}
	if c.ClientAPIKey != "" && strings.TrimSpace(c.ClientAPIKey) == "" {
		return fmt.Errorf("fast_track.client_api_key must not be whitespace-only")
	}
	if c.ClientAPIKeyFile != "" && strings.TrimSpace(c.ClientAPIKeyFile) == "" {
		return fmt.Errorf("fast_track.client_api_key_file must not be whitespace-only")
	}
	if strings.TrimSpace(c.ClientAPIKey) != "" && strings.TrimSpace(c.ClientAPIKeyFile) != "" {
		return fmt.Errorf("fast_track: client_api_key and client_api_key_file must not be set together")
	}

	pubKeyHash, err := c.NormalizedTLSPubKeyHash()
	if err != nil {
		return err
	}
	if pubKeyHash != "" && !hasHTTPS {
		return fmt.Errorf("fast_track.tls_pubkey_hash requires an https:// upstream_url")
	}
	if c.RetryBudgetRatioBps < 0 || c.RetryBudgetRatioBps > 10_000 {
		return fmt.Errorf("fast_track.retry_budget_ratio_bps must be between 0 and 10000")
	}

	for _, k := range c.APIKeys {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("fast_track.api_keys must not contain an empty key")
		}
	}
	hasClientKey := strings.TrimSpace(c.ClientAPIKey) != "" ||
		strings.TrimSpace(c.ClientAPIKeyFile) != "" ||
		len(c.APIKeys) > 0
	if !hasClientKey && !c.AllowAnonymousDevOnly {
		return fmt.Errorf("fast_track: client_api_key, client_api_key_file, or api_keys is required when enabled unless allow_anonymous_dev_only is explicitly set to true")
	}
	if c.MaxConcurrent < 0 || c.MaxConcurrent > MaxFastTrackConcurrent {
		return fmt.Errorf("fast_track.max_concurrent must be between 1 and %d (0 uses default %d)", MaxFastTrackConcurrent, DefaultFastTrackMaxConcurrent)
	}
	if c.RequestTimeoutMs < 0 || c.RequestTimeoutMs > MaxFastTrackRequestTimeoutMs {
		return fmt.Errorf("fast_track.request_timeout_ms must be between 1 and %d (0 uses default %d)", MaxFastTrackRequestTimeoutMs, DefaultFastTrackRequestTimeoutMs)
	}
	if c.PrewarmConnections < -1 || c.PrewarmConnections > MaxFastTrackWarmConnections {
		return fmt.Errorf("fast_track.prewarm_connections must be -1 (disabled) or between 0 and %d (0 uses default %d)", MaxFastTrackWarmConnections, DefaultFastTrackWarmConnections)
	}
	if c.WarmConnections < -1 || c.WarmConnections > MaxFastTrackWarmConnections {
		return fmt.Errorf("fast_track.warm_connections must be -1 (disabled) or between 0 and %d (0 uses default %d)", MaxFastTrackWarmConnections, DefaultFastTrackWarmConnections)
	}
	if c.KeepAliveIntervalMs < -1 || c.KeepAliveIntervalMs > MaxFastTrackKeepAliveIntervalMs {
		return fmt.Errorf("fast_track.keepalive_interval_ms must be -1 (disabled) or between 0 and %d (0 uses default %d)", MaxFastTrackKeepAliveIntervalMs, DefaultFastTrackKeepAliveIntervalMs)
	}
	if c.HealthCheckIntervalMs < -1 || c.HealthCheckIntervalMs > MaxFastTrackHealthCheckIntervalMs {
		return fmt.Errorf("fast_track.health_check_interval_ms must be -1 (disabled) or between 0 and %d (0 uses default %d)", MaxFastTrackHealthCheckIntervalMs, DefaultFastTrackHealthCheckIntervalMs)
	}
	if c.ModelsCacheTTLMs < -1 || c.ModelsCacheTTLMs > MaxFastTrackModelsCacheTTLMs {
		return fmt.Errorf("fast_track.models_cache_ttl_ms must be -1 (disabled) or between 0 and %d (0 uses default %d)", MaxFastTrackModelsCacheTTLMs, DefaultFastTrackModelsCacheTTLMs)
	}
	allowedSet := make(map[string]struct{}, len(c.AllowedModels))
	for _, m := range c.AllowedModels {
		trimmed := strings.TrimSpace(m)
		if trimmed == "" {
			return fmt.Errorf("fast_track.allowed_models must not contain an empty model id")
		}
		allowedSet[trimmed] = struct{}{}
	}
	if len(allowedSet) > 0 {
		if def := strings.TrimSpace(c.DefaultModel); def != "" {
			if _, ok := allowedSet[def]; !ok {
				return fmt.Errorf("fast_track.default_model %q must be listed in fast_track.allowed_models when allowed_models is configured", def)
			}
		}
	}
	for src, dst := range c.ModelAliases {
		if strings.TrimSpace(src) == "" || strings.TrimSpace(dst) == "" {
			return fmt.Errorf("fast_track.model_aliases keys and values must not be empty")
		}
	}
	if op := strings.TrimSpace(c.DefaultWorkerOperator); op != "" {
		if _, err := dispatch.AddressBytes(op); err != nil {
			return fmt.Errorf("fast_track.default_worker_operator %q: %w", op, err)
		}
	}
	for k, op := range c.WorkerOperators {
		if strings.TrimSpace(k) == "" || strings.TrimSpace(op) == "" {
			return fmt.Errorf("fast_track.worker_operators keys and values must not be empty")
		}
		if _, err := dispatch.AddressBytes(strings.TrimSpace(op)); err != nil {
			return fmt.Errorf("fast_track.worker_operators[%q] %q: %w", k, op, err)
		}
	}
	return nil
}

// validateOperatorModelAliasSanityCheck (formerly HonestModelGate / FP8Router) is a local
// operator YAML self-configuration sanity check ensuring configured model_aliases and default_model
// do not inadvertently remap a higher-precision/parameter public alias (e.g. FP8/BF16 or 27B) onto
// a lower-precision/parameter backend string (e.g. NVFP4/INT4 or 9B). Note (N-S5): this is strictly
// a local configuration sanity check on Nexus, NOT cryptographic proof of remote Worker weights.
func (c FastTrackConfig) validateOperatorModelAliasSanityCheck() error {
	for src, dst := range c.ModelAliases {
		cleanSrc := strings.TrimSpace(src)
		cleanDst := strings.TrimSpace(dst)
		if cleanSrc == "" || cleanDst == "" {
			return fmt.Errorf("fast_track.model_aliases keys and values must not be empty")
		}
		if err := dispatch.ValidateOperatorModelAliasSanityCheck(cleanSrc, cleanDst); err != nil {
			return fmt.Errorf("fast_track.model_aliases[%q -> %q]: %w", cleanSrc, cleanDst, err)
		}
	}
	if wildcardDst, hasWildcard := c.ModelAliases["*"]; hasWildcard {
		cleanWildcard := strings.TrimSpace(wildcardDst)
		for _, allowed := range c.AllowedModels {
			cleanAllowed := strings.TrimSpace(allowed)
			if cleanAllowed == "" {
				continue
			}
			if _, explicit := c.ModelAliases[cleanAllowed]; !explicit {
				if err := dispatch.ValidateOperatorModelAliasSanityCheck(cleanAllowed, cleanWildcard); err != nil {
					return fmt.Errorf("fast_track.model_aliases[* -> %q] for allowed_model %q: %w", cleanWildcard, cleanAllowed, err)
				}
			}
		}
	}
	if def := strings.TrimSpace(c.DefaultModel); def != "" {
		target := def
		if mapped, ok := c.ModelAliases[def]; ok {
			target = strings.TrimSpace(mapped)
		} else if wildcardDst, ok := c.ModelAliases["*"]; ok {
			target = strings.TrimSpace(wildcardDst)
		}
		if err := dispatch.ValidateOperatorModelAliasSanityCheck(def, target); err != nil {
			return fmt.Errorf("fast_track.default_model[%q -> %q]: %w", def, target, err)
		}
	}
	return nil
}

func applyFastTrackEnv(c *FastTrackConfig) {
	c.Enabled = envBool("NEXUS_FAST_TRACK_ENABLED", c.Enabled)
	c.UpstreamURL = env("NEXUS_FAST_TRACK_UPSTREAM_URL", c.UpstreamURL)
	c.UpstreamAPIKey = env("NEXUS_FAST_TRACK_UPSTREAM_API_KEY", c.UpstreamAPIKey)
	c.UpstreamAPIKeyFile = env("NEXUS_FAST_TRACK_UPSTREAM_API_KEY_FILE", c.UpstreamAPIKeyFile)
	c.TLSInsecureSkipVerify = envBool("NEXUS_FAST_TRACK_TLS_INSECURE_SKIP_VERIFY", c.TLSInsecureSkipVerify)
	c.TLSPubKeyHash = env("NEXUS_FAST_TRACK_TLS_PUBKEY_HASH", c.TLSPubKeyHash)
	c.ClientAPIKey = env("NEXUS_FAST_TRACK_CLIENT_API_KEY", c.ClientAPIKey)
	c.ClientAPIKeyFile = env("NEXUS_FAST_TRACK_CLIENT_API_KEY_FILE", c.ClientAPIKeyFile)
	if v, ok := nonEmptyEnv("NEXUS_FAST_TRACK_API_KEYS"); ok {
		c.APIKeys = splitNonEmpty(v)
	}
	c.AllowAnonymousDevOnly = envBool("NEXUS_FAST_TRACK_ALLOW_ANONYMOUS_DEV_ONLY", c.AllowAnonymousDevOnly)
	c.DefaultDisableThinking = envBool("NEXUS_FAST_TRACK_DEFAULT_DISABLE_THINKING", c.DefaultDisableThinking)
	c.StripLogprobs = envBool("NEXUS_FAST_TRACK_STRIP_LOGPROBS", c.StripLogprobs)
	if v, ok := nonEmptyEnv("NEXUS_FAST_TRACK_MAX_CONCURRENT"); ok {
		if n, ok := parseStrictInt(v); ok {
			c.MaxConcurrent = n
		} else {
			c.badMaxConcurrent = true
		}
	}
	if v, ok := nonEmptyEnv("NEXUS_FAST_TRACK_REQUEST_TIMEOUT_MS"); ok {
		if n, ok := parseStrictInt(v); ok {
			c.RequestTimeoutMs = n
		} else {
			c.badRequestTimeoutMs = true
		}
	}
	if v, ok := nonEmptyEnv("NEXUS_FAST_TRACK_PREWARM_CONNECTIONS"); ok {
		if n, ok := parseStrictInt(v); ok {
			c.PrewarmConnections = n
		} else {
			c.badPrewarmConnections = true
		}
	}
	if v, ok := nonEmptyEnv("NEXUS_FAST_TRACK_WARM_CONNECTIONS"); ok {
		if n, ok := parseStrictInt(v); ok {
			c.WarmConnections = n
		} else {
			c.badWarmConnections = true
		}
	}
	if v, ok := nonEmptyEnv("NEXUS_FAST_TRACK_KEEPALIVE_INTERVAL_MS"); ok {
		if n, ok := parseStrictInt(v); ok {
			c.KeepAliveIntervalMs = n
		} else {
			c.badKeepAliveIntervalMs = true
		}
	}
	if v, ok := nonEmptyEnv("NEXUS_FAST_TRACK_HEALTH_CHECK_INTERVAL_MS"); ok {
		if n, ok := parseStrictInt(v); ok {
			c.HealthCheckIntervalMs = n
		} else {
			c.badHealthCheckIntervalMs = true
		}
	}
	if v, ok := nonEmptyEnv("NEXUS_FAST_TRACK_MODELS_CACHE_TTL_MS"); ok {
		if n, ok := parseStrictInt(v); ok {
			c.ModelsCacheTTLMs = n
		} else {
			c.badModelsCacheTTLMs = true
		}
	}
	c.DefaultModel = env("NEXUS_FAST_TRACK_DEFAULT_MODEL", c.DefaultModel)
	if v, ok := nonEmptyEnv("NEXUS_FAST_TRACK_ALLOWED_MODELS"); ok {
		c.AllowedModels = splitNonEmpty(v)
	}
	c.RequireSubLease = envBool("NEXUS_FAST_TRACK_REQUIRE_SUBLEASE", c.RequireSubLease)
	c.DefaultWorkerOperator = env("NEXUS_FAST_TRACK_DEFAULT_WORKER_OPERATOR", c.DefaultWorkerOperator)
}

func parseStrictInt(s string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, false
	}
	return n, true
}
