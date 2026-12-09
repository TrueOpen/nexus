package config

import (
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// FastTrackConfig configures the optional optimistic direct-streaming OpenAI-compatible HTTP endpoints
// (/v1/chat/completions, /v1/models, /v1/fast-track/stats) on the ingress listener.
// Disabled by default so existing Nexus deployments keep identical behaviour unless explicitly enabled.
type FastTrackConfig struct {
	Enabled                bool              `yaml:"enabled"`
	UpstreamURL            string            `yaml:"upstream_url"`
	UpstreamAPIKey         string            `yaml:"upstream_api_key"`
	UpstreamAPIKeyFile     string            `yaml:"upstream_api_key_file"`
	TLSInsecureSkipVerify  bool              `yaml:"tls_insecure_skip_verify"`
	TLSPubKeyHash          string            `yaml:"tls_pubkey_hash"`
	APIKeys                []string          `yaml:"api_keys"`
	DefaultDisableThinking bool              `yaml:"default_disable_thinking"`
	StripLogprobs          bool              `yaml:"strip_logprobs"`
	MaxConcurrent          int               `yaml:"max_concurrent"`
	RequestTimeoutMs       int               `yaml:"request_timeout_ms"`
	DefaultModel           string            `yaml:"default_model"`
	ModelAliases           map[string]string `yaml:"model_aliases"`

	badMaxConcurrent    bool
	badRequestTimeoutMs bool
}

const (
	DefaultFastTrackMaxConcurrent    = 256
	DefaultFastTrackRequestTimeoutMs = 300_000
	MaxFastTrackConcurrent           = 4_096
	MaxFastTrackRequestTimeoutMs     = 3_600_000
)

func defaultFastTrack() FastTrackConfig {
	return FastTrackConfig{
		Enabled:                false,
		DefaultDisableThinking: true,
		StripLogprobs:          true,
		MaxConcurrent:          DefaultFastTrackMaxConcurrent,
		RequestTimeoutMs:       DefaultFastTrackRequestTimeoutMs,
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

// Validate checks an enabled fast_track configuration fail-closed.
func (c FastTrackConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	switch {
	case c.badMaxConcurrent:
		return fmt.Errorf("fast_track.max_concurrent contains an invalid integer value")
	case c.badRequestTimeoutMs:
		return fmt.Errorf("fast_track.request_timeout_ms contains an invalid integer value")
	}

	rawURL := strings.TrimSpace(c.UpstreamURL)
	if rawURL == "" {
		return fmt.Errorf("fast_track.upstream_url must not be empty when enabled")
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("fast_track.upstream_url %q: %w", c.UpstreamURL, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https") || parsed.Host == "" {
		return fmt.Errorf("fast_track.upstream_url %q must be an http:// or https:// URL with a host", c.UpstreamURL)
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return fmt.Errorf("fast_track.upstream_url %q must not contain userinfo, query string, or fragment", c.UpstreamURL)
	}

	if strings.TrimSpace(c.UpstreamAPIKey) != "" && strings.TrimSpace(c.UpstreamAPIKeyFile) != "" {
		return fmt.Errorf("fast_track: upstream_api_key and upstream_api_key_file must not be set together")
	}

	pubKeyHash, err := c.NormalizedTLSPubKeyHash()
	if err != nil {
		return err
	}
	if pubKeyHash != "" && scheme != "https" {
		return fmt.Errorf("fast_track.tls_pubkey_hash requires an https:// upstream_url")
	}

	for _, k := range c.APIKeys {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("fast_track.api_keys must not contain an empty key")
		}
	}
	if c.MaxConcurrent < 0 || c.MaxConcurrent > MaxFastTrackConcurrent {
		return fmt.Errorf("fast_track.max_concurrent must be between 1 and %d (0 uses default %d)", MaxFastTrackConcurrent, DefaultFastTrackMaxConcurrent)
	}
	if c.RequestTimeoutMs < 0 || c.RequestTimeoutMs > MaxFastTrackRequestTimeoutMs {
		return fmt.Errorf("fast_track.request_timeout_ms must be between 1 and %d (0 uses default %d)", MaxFastTrackRequestTimeoutMs, DefaultFastTrackRequestTimeoutMs)
	}
	for src, dst := range c.ModelAliases {
		if strings.TrimSpace(src) == "" || strings.TrimSpace(dst) == "" {
			return fmt.Errorf("fast_track.model_aliases keys and values must not be empty")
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
	if v, ok := nonEmptyEnv("NEXUS_FAST_TRACK_API_KEYS"); ok {
		c.APIKeys = splitNonEmpty(v)
	}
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
	c.DefaultModel = env("NEXUS_FAST_TRACK_DEFAULT_MODEL", c.DefaultModel)
}

func parseStrictInt(s string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0, false
	}
	return n, true
}
