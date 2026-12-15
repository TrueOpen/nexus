package config

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// ShieldRelayConfig configures the native gRPC-only, unauthenticated
// nexus.v1.ShieldRelayService for Builder relaying of shielded pool spends.
// Disabled by default until an operator configures fee bounds and circuit versions.
type ShieldRelayConfig struct {
	// Enabled serves nexus.v1.ShieldRelayService when an account signer is configured.
	Enabled bool `yaml:"enabled"`
	// MinRelayFee is the minimum relay_fee (in base units) accepted by this Builder.
	MinRelayFee uint64 `yaml:"min_relay_fee"`
	// MaxRelayFee is the maximum relay_fee accepted by this Builder (0 means equal to MinRelayFee).
	MaxRelayFee uint64 `yaml:"max_relay_fee"`
	// SupportedCircuitVersions lists the circuit versions this Builder agrees to relay.
	SupportedCircuitVersions []uint32 `yaml:"supported_circuit_versions"`
	// GasLimit is the per-message Cosmos tx gas limit for relayed shielded transactions.
	GasLimit uint64 `yaml:"gas_limit"`
	// MaxConcurrent bounds in-flight relay requests to isolate shield relay DoS from normal orders.
	MaxConcurrent int `yaml:"max_concurrent"`
	// RequestsPerSecond is the per-service token bucket refill rate for shield relay submissions.
	RequestsPerSecond float64 `yaml:"requests_per_second"`
	// Burst is the token bucket burst capacity for shield relay submissions.
	Burst int `yaml:"burst"`
	// WaitConfirm waits for block inclusion before answering the relay RPC.
	WaitConfirm bool `yaml:"wait_confirm"`
	// BatchWindowMs is the micro-batch coalescing window in milliseconds (0 disables coalescing delay).
	BatchWindowMs int `yaml:"batch_window_ms"`
	// MaxBatchSize caps how many shielded relay messages are packed into a single Cosmos Tx (<= 1 disables batching).
	MaxBatchSize int `yaml:"max_batch_size"`

	badCircuitVersions bool
	badRPS             bool
}

const (
	maxShieldRelayGas         = 10_000_000
	maxShieldRelayConcurrent  = 64
	maxShieldRelayBatchWindow = 5_000
	maxShieldRelayBatchSize   = 128

	// DefaultShieldRelayFeeStep matches node x/shield RelayFeeQuantizationStep (100,000 / 200 = 500)
	// so Builder relay fee quotes align safely with on-chain relay_fee quantization (R2-node-02).
	DefaultShieldRelayFeeStep uint64 = 500
)

func defaultShieldRelay() ShieldRelayConfig {
	return ShieldRelayConfig{
		Enabled:                  false,
		SupportedCircuitVersions: []uint32{1, 2, 3, 4, 5},
		GasLimit:                 1_200_000,
		MaxConcurrent:            32,
		RequestsPerSecond:        50,
		Burst:                    64,
		WaitConfirm:              true,
		BatchWindowMs:            50,
		MaxBatchSize:             32,
	}
}

// EffectiveMaxRelayFee returns MaxRelayFee when set, or MinRelayFee when MaxRelayFee == 0.
func (c ShieldRelayConfig) EffectiveMaxRelayFee() uint64 {
	if c.MaxRelayFee > 0 {
		return c.MaxRelayFee
	}
	return c.MinRelayFee
}

// QuantizedMinRelayFee rounds MinRelayFee up to the nearest multiple of step (default 500 when 0)
// so policy fee quotes never instruct wallets to generate proofs at an unquantized floor (R2-node-02).
func (c ShieldRelayConfig) QuantizedMinRelayFee(step uint64) uint64 {
	if c.MinRelayFee == 0 {
		return 0
	}
	if step == 0 {
		step = DefaultShieldRelayFeeStep
	}
	if step <= 1 {
		return c.MinRelayFee
	}
	rem := c.MinRelayFee % step
	if rem == 0 {
		return c.MinRelayFee
	}
	add := step - rem
	if c.MinRelayFee > math.MaxUint64-add {
		return math.MaxUint64
	}
	return c.MinRelayFee + add
}

// Validate checks an enabled shield_relay configuration fail-closed.
func (c ShieldRelayConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	switch {
	case c.badCircuitVersions:
		return fmt.Errorf("shield_relay.supported_circuit_versions contains an invalid uint32 value")
	case c.badRPS:
		return fmt.Errorf("shield_relay.requests_per_second contains an invalid float value")
	case c.MinRelayFee == 0:
		return fmt.Errorf("shield_relay.min_relay_fee must be > 0 when enabled")
	case c.MaxRelayFee > 0 && c.MinRelayFee > c.MaxRelayFee:
		return fmt.Errorf("shield_relay.min_relay_fee (%d) must not exceed max_relay_fee (%d)", c.MinRelayFee, c.MaxRelayFee)
	case len(c.SupportedCircuitVersions) == 0:
		return fmt.Errorf("shield_relay.supported_circuit_versions must not be empty when enabled")
	case c.GasLimit == 0 || c.GasLimit > maxShieldRelayGas:
		return fmt.Errorf("shield_relay.gas_limit must be between 1 and %d", maxShieldRelayGas)
	case c.MaxConcurrent <= 0 || c.MaxConcurrent > maxShieldRelayConcurrent:
		return fmt.Errorf("shield_relay.max_concurrent must be between 1 and %d", maxShieldRelayConcurrent)
	case math.IsNaN(c.RequestsPerSecond) || math.IsInf(c.RequestsPerSecond, 0) || c.RequestsPerSecond <= 0:
		return fmt.Errorf("shield_relay.requests_per_second must be a finite positive number")
	case c.Burst <= 0:
		return fmt.Errorf("shield_relay.burst must be > 0 when enabled")
	case c.BatchWindowMs < 0 || c.BatchWindowMs > maxShieldRelayBatchWindow:
		return fmt.Errorf("shield_relay.batch_window_ms must be between 0 and %d", maxShieldRelayBatchWindow)
	case c.MaxBatchSize < 0 || c.MaxBatchSize > maxShieldRelayBatchSize:
		return fmt.Errorf("shield_relay.max_batch_size must be between 0 and %d", maxShieldRelayBatchSize)
	}
	seen := make(map[uint32]struct{}, len(c.SupportedCircuitVersions))
	for _, v := range c.SupportedCircuitVersions {
		if v == 0 {
			return fmt.Errorf("shield_relay.supported_circuit_versions must not contain 0")
		}
		if _, dup := seen[v]; dup {
			return fmt.Errorf("shield_relay.supported_circuit_versions contains duplicate version %d", v)
		}
		seen[v] = struct{}{}
	}
	return nil
}

func applyShieldRelayEnv(c *ShieldRelayConfig) {
	c.Enabled = envBool("NEXUS_SHIELD_RELAY_ENABLED", c.Enabled)
	c.MinRelayFee = envUint64("NEXUS_SHIELD_RELAY_MIN_FEE", c.MinRelayFee)
	c.MaxRelayFee = envUint64("NEXUS_SHIELD_RELAY_MAX_FEE", c.MaxRelayFee)
	if v, ok := nonEmptyEnv("NEXUS_SHIELD_RELAY_CIRCUIT_VERSIONS"); ok {
		parsed, ok := parseUint32sStrict(v)
		if !ok {
			c.badCircuitVersions = true
		} else {
			c.SupportedCircuitVersions = parsed
		}
	}
	c.GasLimit = envUint64("NEXUS_SHIELD_RELAY_GAS_LIMIT", c.GasLimit)
	c.MaxConcurrent = envInt("NEXUS_SHIELD_RELAY_MAX_CONCURRENT", c.MaxConcurrent)
	if v, ok := nonEmptyEnv("NEXUS_SHIELD_RELAY_RPS"); ok {
		f, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			c.badRPS = true
		} else {
			c.RequestsPerSecond = f
		}
	}
	c.Burst = envInt("NEXUS_SHIELD_RELAY_BURST", c.Burst)
	c.WaitConfirm = envBool("NEXUS_SHIELD_RELAY_WAIT_CONFIRM", c.WaitConfirm)
	c.BatchWindowMs = envInt("NEXUS_SHIELD_RELAY_BATCH_WINDOW_MS", c.BatchWindowMs)
	c.MaxBatchSize = envInt("NEXUS_SHIELD_RELAY_MAX_BATCH_SIZE", c.MaxBatchSize)
}

func parseUint32sStrict(s string) ([]uint32, bool) {
	parts := splitNonEmpty(s)
	out := make([]uint32, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.ParseUint(strings.TrimSpace(p), 10, 32)
		if err != nil {
			return nil, false
		}
		out = append(out, uint32(n))
	}
	return out, true
}
