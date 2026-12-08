package config

import (
	"math"
	"testing"
)

func TestShieldRelayConfigValidation(t *testing.T) {
	cfg := defaultShieldRelay()
	if cfg.Enabled {
		t.Fatalf("expected shield_relay disabled by default")
	}
	if cfg.GasLimit != 1_200_000 {
		t.Fatalf("expected default shield_relay gas_limit 1200000, got %d", cfg.GasLimit)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("disabled default should validate: %v", err)
	}

	cfg.Enabled = true
	cfg.MinRelayFee = 100
	cfg.MaxRelayFee = 500
	cfg.SupportedCircuitVersions = []uint32{1, 2}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid enabled config rejected: %v", err)
	}

	zeroMax := cfg
	zeroMax.MaxRelayFee = 0
	if err := zeroMax.Validate(); err != nil {
		t.Fatalf("max_relay_fee == 0 should default to min_relay_fee: %v", err)
	}
	if got := zeroMax.EffectiveMaxRelayFee(); got != 100 {
		t.Fatalf("EffectiveMaxRelayFee() = %d, want 100", got)
	}

	cases := []struct {
		name   string
		mutate func(*ShieldRelayConfig)
	}{
		{"zero min_relay_fee", func(c *ShieldRelayConfig) { c.MinRelayFee = 0 }},
		{"min > max fee", func(c *ShieldRelayConfig) { c.MinRelayFee = 600 }},
		{"empty circuits", func(c *ShieldRelayConfig) { c.SupportedCircuitVersions = nil }},
		{"circuit 0", func(c *ShieldRelayConfig) { c.SupportedCircuitVersions = []uint32{1, 0} }},
		{"duplicate circuit", func(c *ShieldRelayConfig) { c.SupportedCircuitVersions = []uint32{1, 1} }},
		{"zero gas", func(c *ShieldRelayConfig) { c.GasLimit = 0 }},
		{"zero concurrent", func(c *ShieldRelayConfig) { c.MaxConcurrent = 0 }},
		{"excessive concurrent", func(c *ShieldRelayConfig) { c.MaxConcurrent = 65 }},
		{"zero rps", func(c *ShieldRelayConfig) { c.RequestsPerSecond = 0 }},
		{"nan rps", func(c *ShieldRelayConfig) { c.RequestsPerSecond = math.NaN() }},
		{"inf rps", func(c *ShieldRelayConfig) { c.RequestsPerSecond = math.Inf(1) }},
		{"zero burst", func(c *ShieldRelayConfig) { c.Burst = 0 }},
		{"negative batch_window_ms", func(c *ShieldRelayConfig) { c.BatchWindowMs = -1 }},
		{"excessive batch_window_ms", func(c *ShieldRelayConfig) { c.BatchWindowMs = 5001 }},
		{"negative max_batch_size", func(c *ShieldRelayConfig) { c.MaxBatchSize = -1 }},
		{"excessive max_batch_size", func(c *ShieldRelayConfig) { c.MaxBatchSize = 129 }},
	}
	for _, tc := range cases {
		c := cfg
		tc.mutate(&c)
		if err := c.Validate(); err == nil {
			t.Fatalf("case %q: expected validation error", tc.name)
		}
	}

	t.Setenv("NEXUS_SHIELD_RELAY_ENABLED", "true")
	t.Setenv("NEXUS_SHIELD_RELAY_MIN_FEE", "250")
	t.Setenv("NEXUS_SHIELD_RELAY_RPS", "5.5")
	t.Setenv("NEXUS_SHIELD_RELAY_CIRCUIT_VERSIONS", "1,bad")
	envCfg := defaultShieldRelay()
	applyShieldRelayEnv(&envCfg)
	if envCfg.RequestsPerSecond != 5.5 {
		t.Fatalf("expected NEXUS_SHIELD_RELAY_RPS=5.5, got %v", envCfg.RequestsPerSecond)
	}
	if err := envCfg.Validate(); err == nil {
		t.Fatalf("expected invalid NEXUS_SHIELD_RELAY_CIRCUIT_VERSIONS to fail Validate()")
	}
}
