package config

import (
	"fmt"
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
	// MaxRelayFee is the maximum relay_fee accepted by this Builder (0 means equal to MinRelayFee when MinRelayFee > 0, or unbounded if both are 0).
	MaxRelayFee uint64 `yaml:"max_relay_fee"`
	// SupportedCircuitVersions lists the circuit versions this Builder agrees to relay.
	SupportedCircuitVersions []uint32 `yaml:"supported_circuit_versions"`
	// GasLimit is the Cosmos tx gas limit for relayed shielded transactions.
	GasLimit uint64 `yaml:"gas_limit"`
	// MaxConcurrent bounds in-flight relay requests to isolate shield relay DoS from normal orders.
	MaxConcurrent int `yaml:"max_concurrent"`
	// RequestsPerSecond is the per-service token bucket refill rate for shield relay submissions.
	RequestsPerSecond float64 `yaml:"requests_per_second"`
	// Burst is the token bucket burst capacity for shield relay submissions.
	Burst int `yaml:"burst"`
	// WaitConfirm waits for block inclusion before answering the relay RPC.
	WaitConfirm bool `yaml:"wait_confirm"`
}

const (
	maxShieldRelayGas        = 10_000_000
	maxShieldRelayConcurrent = 1024
)

func defaultShieldRelay() ShieldRelayConfig {
	return ShieldRelayConfig{
		Enabled:           false,
		GasLimit:          600_000,
		MaxConcurrent:     16,
		RequestsPerSecond: 10,
		Burst:             20,
		WaitConfirm:       true,
	}
}

// Validate checks an enabled shield_relay configuration.
func (c ShieldRelayConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	switch {
	case c.MaxRelayFee > 0 && c.MinRelayFee > c.MaxRelayFee:
		return fmt.Errorf("shield_relay.min_relay_fee (%d) must not exceed max_relay_fee (%d)", c.MinRelayFee, c.MaxRelayFee)
	case c.GasLimit == 0 || c.GasLimit > maxShieldRelayGas:
		return fmt.Errorf("shield_relay.gas_limit must be between 1 and %d", maxShieldRelayGas)
	case c.MaxConcurrent <= 0 || c.MaxConcurrent > maxShieldRelayConcurrent:
		return fmt.Errorf("shield_relay.max_concurrent must be between 1 and %d", maxShieldRelayConcurrent)
	case c.RequestsPerSecond < 0:
		return fmt.Errorf("shield_relay.requests_per_second must not be negative")
	case c.Burst < 0:
		return fmt.Errorf("shield_relay.burst must not be negative")
	}
	for _, v := range c.SupportedCircuitVersions {
		if v == 0 {
			return fmt.Errorf("shield_relay.supported_circuit_versions must not contain 0")
		}
	}
	return nil
}

func applyShieldRelayEnv(c *ShieldRelayConfig) {
	c.Enabled = envBool("NEXUS_SHIELD_RELAY_ENABLED", c.Enabled)
	c.MinRelayFee = envUint64("NEXUS_SHIELD_RELAY_MIN_FEE", c.MinRelayFee)
	c.MaxRelayFee = envUint64("NEXUS_SHIELD_RELAY_MAX_FEE", c.MaxRelayFee)
	if v, ok := nonEmptyEnv("NEXUS_SHIELD_RELAY_CIRCUIT_VERSIONS"); ok {
		c.SupportedCircuitVersions = splitUint32s(v)
	}
	c.GasLimit = envUint64("NEXUS_SHIELD_RELAY_GAS_LIMIT", c.GasLimit)
	c.MaxConcurrent = envInt("NEXUS_SHIELD_RELAY_MAX_CONCURRENT", c.MaxConcurrent)
	c.Burst = envInt("NEXUS_SHIELD_RELAY_BURST", c.Burst)
	c.WaitConfirm = envBool("NEXUS_SHIELD_RELAY_WAIT_CONFIRM", c.WaitConfirm)
}

func splitUint32s(s string) []uint32 {
	parts := splitNonEmpty(s)
	out := make([]uint32, 0, len(parts))
	for _, p := range parts {
		if n, err := strconv.ParseUint(strings.TrimSpace(p), 10, 32); err == nil {
			out = append(out, uint32(n))
		}
	}
	return out
}
