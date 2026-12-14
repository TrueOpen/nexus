package config

// V1ReceiptsConfig is package A's section (v1.receipts: batch_interval_ms, outcome_wait_ms,
// secondary_builder_grace_blocks, dev/V1_OFFCHAIN_WIRING_PLAN.md package A). Reserved by the
// P0 base; package A adds its fields, defaults and checks here.
type V1ReceiptsConfig struct{}

// Validate checks v1.receipts.
func (c V1ReceiptsConfig) Validate() error { return nil }

// V1OpsForceConfig is package A's operator forced-audit section (v1.ops_force:
// budget_per_period). Reserved by the P0 base.
type V1OpsForceConfig struct{}

// Validate checks v1.ops_force.
func (c V1OpsForceConfig) Validate() error { return nil }
