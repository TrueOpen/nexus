package config

import "testing"

func TestShieldRelayConfigValidation(t *testing.T) {
	cfg := defaultShieldRelay()
	if cfg.Enabled {
		t.Fatalf("expected shield_relay disabled by default")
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

	badFee := cfg
	badFee.MinRelayFee = 600
	if err := badFee.Validate(); err == nil {
		t.Fatalf("expected error when min_relay_fee > max_relay_fee")
	}

	badGas := cfg
	badGas.GasLimit = 0
	if err := badGas.Validate(); err == nil {
		t.Fatalf("expected error when gas_limit == 0")
	}

	badConcurrent := cfg
	badConcurrent.MaxConcurrent = 0
	if err := badConcurrent.Validate(); err == nil {
		t.Fatalf("expected error when max_concurrent == 0")
	}

	badCircuit := cfg
	badCircuit.SupportedCircuitVersions = []uint32{1, 0}
	if err := badCircuit.Validate(); err == nil {
		t.Fatalf("expected error when supported_circuit_versions contains 0")
	}
}
