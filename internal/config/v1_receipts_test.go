package config

import (
	"strings"
	"testing"
)

func TestV1ReceiptsConfigDefaultsAndBounds(t *testing.T) {
	eff := V1ReceiptsConfig{}.Effective()
	if eff.BatchIntervalMS != 200 || eff.OutcomeWaitMS != 1500 || eff.SecondaryBuilderGraceBlocks != 3 ||
		eff.DeadlineMarginBlocks != 3 || eff.UnknownEnvPausesModel == nil || !*eff.UnknownEnvPausesModel {
		t.Fatalf("defaults %+v", eff)
	}
	for _, tc := range []struct {
		c    V1ReceiptsConfig
		want string
	}{
		{V1ReceiptsConfig{BatchIntervalMS: 201}, "batch_interval_ms"},
		{V1ReceiptsConfig{DeadlineMarginBlocks: 2}, "deadline_margin_blocks"},
		{V1ReceiptsConfig{OutcomeWaitMS: 20_000}, "outcome_wait_ms"},
		{V1ReceiptsConfig{MaxBatchGas: 1000}, "max_batch_gas"},
		{V1ReceiptsConfig{WorkerEnvClasses: map[string]string{"a": ""}}, "worker_env_classes"},
		{V1ReceiptsConfig{Enabled: true, BatchIntervalMS: 200, DeadlineMarginBlocks: 3}, ""},
	} {
		err := tc.c.Validate()
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Fatalf("%+v: err = %v, want %q", tc.c, err, tc.want)
		}
	}
	if err := (V1OpsForceConfig{Enabled: true}).Validate(); err == nil {
		t.Fatal("an enabled operator force without a bound must be refused")
	}
	// I3 item 5: max_per_period alone is no budget; budget_per_period 0 would refuse every request.
	if err := (V1OpsForceConfig{Enabled: true, MaxPerPeriod: 1000}).Validate(); err == nil || !strings.Contains(err.Error(), "budget_per_period") {
		t.Fatalf("enabled without budget_per_period: %v", err)
	}
	if err := (V1OpsForceConfig{Enabled: true, MaxPerPeriod: 1000, BudgetPerPeriod: 1}).Validate(); err != nil {
		t.Fatalf("count-only bound with a budget: %v", err)
	}
	cfg, err := parseYAMLForTest("v1:\n  receipts:\n    enabled: true\n    batch_interval_ms: 150\n    worker_env_classes: {trueopen1w: integ-cpu}\n  ops_force:\n    enabled: true\n    budget_per_period: 200000000\n    cost_per_audit: 1000000\n")
	if err != nil || !cfg.V1.Receipts.Enabled || cfg.V1.Receipts.WorkerEnvClasses["trueopen1w"] != "integ-cpu" || cfg.V1.OpsForce.CostPerAudit != 1_000_000 {
		t.Fatalf("decode: %+v %v", cfg.V1, err)
	}
}
