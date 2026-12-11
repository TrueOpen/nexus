package config

import (
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/TrueOpen/wire/dispatch"
)

const (
	DefaultSubLeaseEpochBlocks     uint64 = 120
	DefaultSubLeaseTicketTTLBlocks uint64 = 80
)

// SubLeaseConfig configures ADR-0047 v4.0 Regional Edge Nexus SubLeaseCert verification,
// PreDispatchTicket issuance, and /v1/sublease/{segment,voucher} endpoints.
// Enabled nil (default) auto-activates whenever a local Nexus signing identity is configured.
type SubLeaseConfig struct {
	Enabled         *bool  `yaml:"enabled"`
	EpochBlocks     uint64 `yaml:"epoch_blocks"`
	DefaultEpoch    uint64 `yaml:"default_epoch"`
	TicketTTLBlocks uint64 `yaml:"ticket_ttl_blocks"`
	OperatorAddress string `yaml:"operator_address"`
	PrivateKeyHex   string `yaml:"private_key_hex"`
	PrivateKeyFile  string `yaml:"private_key_file"`
}

func (c SubLeaseConfig) IsEnabled(hasSigner bool) bool {
	if c.Enabled != nil {
		return *c.Enabled
	}
	return hasSigner
}

func (c SubLeaseConfig) EffectiveEpochBlocks() uint64 {
	if c.EpochBlocks == 0 {
		return DefaultSubLeaseEpochBlocks
	}
	return c.EpochBlocks
}

func (c SubLeaseConfig) EffectiveTicketTTLBlocks() uint64 {
	if c.TicketTTLBlocks == 0 {
		return DefaultSubLeaseTicketTTLBlocks
	}
	return c.TicketTTLBlocks
}

func (c SubLeaseConfig) Validate() error {
	if op := strings.TrimSpace(c.OperatorAddress); op != "" {
		if _, err := dispatch.AddressBytes(op); err != nil {
			return fmt.Errorf("sublease.operator_address %q: %w", op, err)
		}
	}
	return nil
}

// MicrobatchConfig configures the 2s compact 220-byte ShardMicrobatchHeader batcher and
// 6-block (~3.0s) direct-shard anti-censorship escape hatch.
type MicrobatchConfig struct {
	Enabled           *bool         `yaml:"enabled"`
	MulticastInterval time.Duration `yaml:"multicast_interval"`
	PeerTimeout       time.Duration `yaml:"peer_timeout"`
	AggregatorURLs    []string      `yaml:"aggregator_urls"`
}

func (c MicrobatchConfig) IsEnabled(hasSigner bool) bool {
	if c.Enabled != nil {
		return *c.Enabled
	}
	return hasSigner
}

func (c MicrobatchConfig) Validate() error {
	if c.MulticastInterval < 0 || c.PeerTimeout < 0 {
		return fmt.Errorf("microbatch durations must not be negative")
	}
	for _, raw := range c.AggregatorURLs {
		clean := strings.TrimSpace(raw)
		if clean == "" {
			return fmt.Errorf("microbatch.aggregator_urls must not contain empty URLs")
		}
		parsed, err := url.Parse(clean)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			return fmt.Errorf("microbatch.aggregator_urls %q must be an http:// or https:// URL", raw)
		}
	}
	return nil
}

// AggregatorConfig configures the L4 M=5 Height-Rotated Global Microbatch Aggregator service
// (POST /v1/aggregator/microbatch + OnBlock primary/backup height rotation).
type AggregatorConfig struct {
	Enabled       *bool             `yaml:"enabled"`
	CommitteeSize int               `yaml:"committee_size"`
	SelfIndex     int               `yaml:"self_index"`
	PollInterval  time.Duration     `yaml:"poll_interval"`
	NexusPubKeys  map[string]string `yaml:"nexus_pubkeys"`
}

func (c AggregatorConfig) IsEnabled(hasSigner bool) bool {
	if c.Enabled != nil {
		return *c.Enabled
	}
	return hasSigner
}

func (c AggregatorConfig) EffectiveCommitteeSize() int {
	if c.CommitteeSize <= 0 {
		return dispatch.AggregatorCommitteeSize
	}
	return c.CommitteeSize
}

func (c AggregatorConfig) Validate() error {
	cSize := c.EffectiveCommitteeSize()
	if c.SelfIndex < 0 || c.SelfIndex >= cSize {
		return fmt.Errorf("aggregator.self_index %d must be in [0, %d)", c.SelfIndex, cSize)
	}
	if c.PollInterval < 0 {
		return fmt.Errorf("aggregator.poll_interval must not be negative")
	}
	for addr, pubHex := range c.NexusPubKeys {
		rawAddr, err := dispatch.AddressBytes(strings.TrimSpace(addr))
		if err != nil || len(rawAddr) != 20 {
			return fmt.Errorf("aggregator.nexus_pubkeys address %q: %w", addr, err)
		}
		cleanHex := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(pubHex), "0x"), "0X")
		pubBytes, err := hex.DecodeString(cleanHex)
		if err != nil || len(pubBytes) != 33 {
			return fmt.Errorf("aggregator.nexus_pubkeys[%q] must be 33-byte compressed secp256k1 hex", addr)
		}
	}
	return nil
}

// CanaryProbeMessageConfig configures one chat message in a golden canary probe.
type CanaryProbeMessageConfig struct {
	Role    string `yaml:"role"`
	Content string `yaml:"content"`
}

// CanaryGoldenProbeConfig configures one deterministic anchor / golden distribution probe for BlindShadowCanary.
type CanaryGoldenProbeConfig struct {
	ProbeID              string                     `yaml:"probe_id"`
	Model                string                     `yaml:"model"`
	Messages             []CanaryProbeMessageConfig `yaml:"messages"`
	MaxTokens            int                        `yaml:"max_tokens"`
	Seed                 int64                      `yaml:"seed"`
	MinExpectedTokens    int                        `yaml:"min_expected_tokens"`
	ExpectedExactPrefix  string                     `yaml:"expected_exact_prefix"`
	ExpectedAnchorTokens []string                   `yaml:"expected_anchor_tokens"`
	GoldenCharClassDist  map[string]float64         `yaml:"golden_char_class_dist"`
	MaxAllowedL1Drift    float64                    `yaml:"max_allowed_l1_drift"`
}

// CanaryConfig configures the BlindShadowCanary scheduler coupled to affinity.Router.BlacklistWorker.
// Disabled by default (N-S3): the unfinalized 0.05% recognizable canary probe MUST NOT run when
// unconfigured, and enabling canary requires explicit golden_probes plus a golden verifier callback.
type CanaryConfig struct {
	Enabled             *bool                     `yaml:"enabled"`
	ProbeRatePPM        uint64                    `yaml:"probe_rate_ppm"`
	RequestTimeout      time.Duration             `yaml:"request_timeout"`
	MaxConcurrentProbes int                       `yaml:"max_concurrent_probes"`
	GoldenProbes        []CanaryGoldenProbeConfig `yaml:"golden_probes"`
}

func (c CanaryConfig) IsEnabled(fastTrackEnabled, hasSigner bool) bool {
	if c.Enabled == nil || !*c.Enabled {
		return false
	}
	return fastTrackEnabled && hasSigner && len(c.GoldenProbes) > 0
}

func (c CanaryConfig) Validate() error {
	if c.ProbeRatePPM > 1_000_000 {
		return fmt.Errorf("canary.probe_rate_ppm %d must not exceed 1000000", c.ProbeRatePPM)
	}
	if c.RequestTimeout < 0 || c.MaxConcurrentProbes < 0 {
		return fmt.Errorf("canary limits must not be negative")
	}
	if c.Enabled != nil && *c.Enabled && len(c.GoldenProbes) == 0 {
		return fmt.Errorf("canary: golden_probes must be configured when canary.enabled is true")
	}
	for i, gp := range c.GoldenProbes {
		if strings.TrimSpace(gp.Model) == "" || len(gp.Messages) == 0 || gp.MinExpectedTokens <= 0 {
			return fmt.Errorf("canary.golden_probes[%d] requires model, messages, and positive min_expected_tokens", i)
		}
		hasGoldenCriterion := strings.TrimSpace(gp.ExpectedExactPrefix) != "" ||
			len(gp.ExpectedAnchorTokens) > 0 ||
			(len(gp.GoldenCharClassDist) > 0 && gp.MaxAllowedL1Drift > 0)
		if !hasGoldenCriterion {
			return fmt.Errorf("canary.golden_probes[%d] requires expected_exact_prefix, expected_anchor_tokens, or golden_char_class_dist", i)
		}
	}
	return nil
}

func (c Config) ValidateADR0047() error {
	if err := c.SubLease.Validate(); err != nil {
		return err
	}
	if err := c.Microbatch.Validate(); err != nil {
		return err
	}
	if err := c.Aggregator.Validate(); err != nil {
		return err
	}
	return c.Canary.Validate()
}

func applyADR0047Env(cfg *Config) {
	if v, ok := nonEmptyEnv("NEXUS_SUBLEASE_ENABLED"); ok {
		if b, err := strconvParseBoolStrict(v); err == nil {
			cfg.SubLease.Enabled = &b
		}
	}
	cfg.SubLease.EpochBlocks = envUint64("NEXUS_SUBLEASE_EPOCH_BLOCKS", cfg.SubLease.EpochBlocks)
	cfg.SubLease.DefaultEpoch = envUint64("NEXUS_SUBLEASE_DEFAULT_EPOCH", cfg.SubLease.DefaultEpoch)
	cfg.SubLease.TicketTTLBlocks = envUint64("NEXUS_SUBLEASE_TICKET_TTL_BLOCKS", cfg.SubLease.TicketTTLBlocks)
	cfg.SubLease.OperatorAddress = env("NEXUS_SUBLEASE_OPERATOR_ADDRESS", cfg.SubLease.OperatorAddress)
	cfg.SubLease.PrivateKeyHex = env("NEXUS_SUBLEASE_PRIVATE_KEY_HEX", cfg.SubLease.PrivateKeyHex)
	cfg.SubLease.PrivateKeyFile = env("NEXUS_SUBLEASE_PRIVATE_KEY_FILE", cfg.SubLease.PrivateKeyFile)

	if v, ok := nonEmptyEnv("NEXUS_MICROBATCH_ENABLED"); ok {
		if b, err := strconvParseBoolStrict(v); err == nil {
			cfg.Microbatch.Enabled = &b
		}
	}
	cfg.Microbatch.MulticastInterval = envDuration("NEXUS_MICROBATCH_MULTICAST_INTERVAL", cfg.Microbatch.MulticastInterval)
	cfg.Microbatch.PeerTimeout = envDuration("NEXUS_MICROBATCH_PEER_TIMEOUT", cfg.Microbatch.PeerTimeout)
	if v, ok := nonEmptyEnv("NEXUS_MICROBATCH_AGGREGATOR_URLS"); ok {
		cfg.Microbatch.AggregatorURLs = splitNonEmpty(v)
	}

	if v, ok := nonEmptyEnv("NEXUS_AGGREGATOR_ENABLED"); ok {
		if b, err := strconvParseBoolStrict(v); err == nil {
			cfg.Aggregator.Enabled = &b
		}
	}
	cfg.Aggregator.CommitteeSize = envInt("NEXUS_AGGREGATOR_COMMITTEE_SIZE", cfg.Aggregator.CommitteeSize)
	cfg.Aggregator.SelfIndex = envInt("NEXUS_AGGREGATOR_SELF_INDEX", cfg.Aggregator.SelfIndex)
	cfg.Aggregator.PollInterval = envDuration("NEXUS_AGGREGATOR_POLL_INTERVAL", cfg.Aggregator.PollInterval)

	if v, ok := nonEmptyEnv("NEXUS_CANARY_ENABLED"); ok {
		if b, err := strconvParseBoolStrict(v); err == nil {
			cfg.Canary.Enabled = &b
		}
	}
	cfg.Canary.ProbeRatePPM = envUint64("NEXUS_CANARY_PROBE_RATE_PPM", cfg.Canary.ProbeRatePPM)
	cfg.Canary.RequestTimeout = envDuration("NEXUS_CANARY_REQUEST_TIMEOUT", cfg.Canary.RequestTimeout)
	cfg.Canary.MaxConcurrentProbes = envInt("NEXUS_CANARY_MAX_CONCURRENT_PROBES", cfg.Canary.MaxConcurrentProbes)
}

func strconvParseBoolStrict(v string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "t", "true":
		return true, nil
	case "0", "f", "false":
		return false, nil
	default:
		return false, fmt.Errorf("invalid bool %q", v)
	}
}
