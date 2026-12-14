package config

import (
	"fmt"
	"strings"
)

// V1ReceiptsConfig is package A's section (v1.receipts, dev/V1_OFFCHAIN_WIRING_PLAN.md package A):
// the V1 receipt outbox (MsgBatchSubmitInferReceipts), the slow-receipt attestation queue
// (MsgAttestSlowReceipts), the C6 write-back and the dispatch pauses.
//
// Off by default. While off nothing of package A runs and the receipt path is the pre-V1 one; a
// node that sees the V1 protocol switched on at startup refuses to start in that state
// (app/v1_receipts.go), because a V1 task's receipt sent as MsgSubmitInferReceipt takes the
// Worker's slow-channel quota and an image receipt is refused outright.
type V1ReceiptsConfig struct {
	// Enabled routes every V1 task's receipt through the batch outbox. Needs v1.events.enabled.
	Enabled bool `yaml:"enabled"`
	// BatchIntervalMS is the longest a ready receipt waits for others to share its batch while a
	// batch is already on its way (0: 200; at most 200). An idle outbox sends at once.
	BatchIntervalMS uint64 `yaml:"batch_interval_ms"`
	// OutcomeWaitMS bounds the wait for the D5 billing check outcome of a receipt (0: 1500). Past
	// it the receipt goes out PENDING + RULE_UNCOVERED with its own quantity.
	OutcomeWaitMS uint64 `yaml:"outcome_wait_ms"`
	// SecondaryBuilderGraceBlocks is how long a selected Task Builder that did not dispatch the
	// order waits before it submits a receipt or attestation itself (0: 3), so the Builder that
	// carried the output stream, which holds the billing check, goes first.
	SecondaryBuilderGraceBlocks uint64 `yaml:"secondary_builder_grace_blocks"`
	// DeadlineMarginBlocks: a receipt within this many blocks of min(infer deadline - the Worker's
	// self-rescue margin, receipt expiry) is sent at once, alone if need be (0: 3; at least 3).
	DeadlineMarginBlocks uint64 `yaml:"deadline_margin_blocks"`
	// MaxBatchItems caps the entries of one transaction below the chain's
	// batch.max_batch_receipt_items (0: the chain's value, or 128 when the chain has none).
	MaxBatchItems uint32 `yaml:"max_batch_items"`
	// MaxBatchBytes caps the encoded message below batch.max_batch_receipt_bytes (0: the chain's
	// value, or 1 MiB).
	MaxBatchBytes uint64 `yaml:"max_batch_bytes"`
	// MaxBatchGas caps the simulated gas of one transaction; a batch over it is split (0: 10,000,000).
	MaxBatchGas uint64 `yaml:"max_batch_gas"`
	// ResultWaitBlocks is how many blocks a sent batch is given to show up in a block before its
	// entries are sent again (0: 6). A resend of an included batch is a NOOP on chain.
	ResultWaitBlocks uint64 `yaml:"result_wait_blocks"`
	// AttestAlertFractionBps raises the attestation-overdue alert once an attestation debt has been
	// open for this share of billing_attest_max_hold_blocks (0: 1000 = 10%).
	AttestAlertFractionBps uint64 `yaml:"attest_alert_fraction_bps"`
	// UnknownEnvPausesModel: with no way to read a Worker's environment class, a paused
	// (model, environment class) pair keeps this Builder from dispatching the model to any Worker
	// whose class it does not know (default true). False dispatches to them and risks a record
	// the chain refuses after H_cut + grace.
	UnknownEnvPausesModel *bool `yaml:"unknown_env_pauses_model"`
	// WorkerEnvClasses names the environment class of known Workers (operator address -> class
	// id), for the dispatch pause. The chain has no query for it.
	WorkerEnvClasses map[string]string `yaml:"worker_env_classes"`
}

// Defaults of v1.receipts.
const (
	DefaultV1BatchIntervalMS         = 200
	DefaultV1OutcomeWaitMS           = 1500
	DefaultV1SecondaryGraceBlocks    = 3
	DefaultV1DeadlineMarginBlocks    = 3
	DefaultV1MaxBatchGas             = 10_000_000
	DefaultV1ResultWaitBlocks        = 6
	DefaultV1AttestAlertFractionBps  = 1000
	MaxV1BatchIntervalMS             = 200
	MinV1DeadlineMarginBlocks        = 3
	DefaultV1MaxBatchReceiptItems    = 128
	DefaultV1MaxBatchReceiptBytes    = 1 << 20
	maxV1OutcomeWaitMS               = 10_000
	maxV1SecondaryGraceBlocks        = 50
	maxV1ResultWaitBlocks            = 100
	defaultV1OpsForceRequestPollSecs = 5
)

// Effective fills the defaults.
func (c V1ReceiptsConfig) Effective() V1ReceiptsConfig {
	if c.BatchIntervalMS == 0 {
		c.BatchIntervalMS = DefaultV1BatchIntervalMS
	}
	if c.OutcomeWaitMS == 0 {
		c.OutcomeWaitMS = DefaultV1OutcomeWaitMS
	}
	if c.SecondaryBuilderGraceBlocks == 0 {
		c.SecondaryBuilderGraceBlocks = DefaultV1SecondaryGraceBlocks
	}
	if c.DeadlineMarginBlocks == 0 {
		c.DeadlineMarginBlocks = DefaultV1DeadlineMarginBlocks
	}
	if c.MaxBatchGas == 0 {
		c.MaxBatchGas = DefaultV1MaxBatchGas
	}
	if c.ResultWaitBlocks == 0 {
		c.ResultWaitBlocks = DefaultV1ResultWaitBlocks
	}
	if c.AttestAlertFractionBps == 0 {
		c.AttestAlertFractionBps = DefaultV1AttestAlertFractionBps
	}
	if c.UnknownEnvPausesModel == nil {
		t := true
		c.UnknownEnvPausesModel = &t
	}
	return c
}

// Validate checks v1.receipts.
func (c V1ReceiptsConfig) Validate() error {
	switch {
	case c.BatchIntervalMS > MaxV1BatchIntervalMS:
		return fmt.Errorf("v1.receipts.batch_interval_ms must not exceed %d", MaxV1BatchIntervalMS)
	case c.OutcomeWaitMS > maxV1OutcomeWaitMS:
		return fmt.Errorf("v1.receipts.outcome_wait_ms must not exceed %d", maxV1OutcomeWaitMS)
	case c.SecondaryBuilderGraceBlocks > maxV1SecondaryGraceBlocks:
		return fmt.Errorf("v1.receipts.secondary_builder_grace_blocks must not exceed %d", maxV1SecondaryGraceBlocks)
	case c.DeadlineMarginBlocks != 0 && c.DeadlineMarginBlocks < MinV1DeadlineMarginBlocks:
		return fmt.Errorf("v1.receipts.deadline_margin_blocks must be at least %d", MinV1DeadlineMarginBlocks)
	case c.ResultWaitBlocks > maxV1ResultWaitBlocks:
		return fmt.Errorf("v1.receipts.result_wait_blocks must not exceed %d", maxV1ResultWaitBlocks)
	case c.AttestAlertFractionBps > 10_000:
		return fmt.Errorf("v1.receipts.attest_alert_fraction_bps must not exceed 10000")
	case c.MaxBatchGas != 0 && c.MaxBatchGas < 200_000:
		return fmt.Errorf("v1.receipts.max_batch_gas must be at least 200000")
	}
	for addr, class := range c.WorkerEnvClasses {
		if strings.TrimSpace(addr) == "" || strings.TrimSpace(class) == "" {
			return fmt.Errorf("v1.receipts.worker_env_classes: empty operator address or class")
		}
	}
	return nil
}

// V1OpsForceConfig is package A's operator forced-audit section (v1.ops_force): the operator
// marks the next receipts of a Worker (or given tasks) ops_force_audit, within a budget per
// settlement period.
type V1OpsForceConfig struct {
	// Enabled reads the operator's requests (data_dir/ops/v1_force_audit/*.json, written by
	// `nexus force-audit`).
	Enabled bool `yaml:"enabled"`
	// BudgetPerPeriod is the most a settlement period's operator forced audits on this node may
	// cost, in atomic units of the fee denomination. It is per node: the C5 design's global 200
	// USDC a period across Builders is not enforced here (set each node's share). 0 refuses every
	// operator forced audit.
	BudgetPerPeriod uint64 `yaml:"budget_per_period"`
	// CostPerAudit is what one forced audit is charged against the budget, in the same units.
	// 0 counts audits only against MaxPerPeriod.
	CostPerAudit uint64 `yaml:"cost_per_audit"`
	// MaxPerPeriod caps the count of operator forced audits a period (0: no cap besides the
	// budget).
	MaxPerPeriod uint64 `yaml:"max_per_period"`
	// RequestPollSeconds is how often the request directory is read (0: 5).
	RequestPollSeconds uint64 `yaml:"request_poll_seconds"`
}

// RequestPoll returns the request poll interval in seconds.
func (c V1OpsForceConfig) RequestPoll() uint64 {
	if c.RequestPollSeconds == 0 {
		return defaultV1OpsForceRequestPollSecs
	}
	return c.RequestPollSeconds
}

// Validate checks v1.ops_force.
func (c V1OpsForceConfig) Validate() error {
	if c.Enabled && c.CostPerAudit == 0 && c.MaxPerPeriod == 0 {
		return fmt.Errorf("v1.ops_force.enabled needs cost_per_audit or max_per_period: the budget must bound something")
	}
	// A budget of 0 refuses every operator forced audit, whatever max_per_period says (INTEG2 set
	// only max_per_period and every request was refused as "budget spent"): enabled needs one.
	if c.Enabled && c.BudgetPerPeriod == 0 {
		return fmt.Errorf("v1.ops_force.enabled needs budget_per_period (atomic fee units a settlement period may spend on operator forced audits): 0 refuses every one")
	}
	if c.RequestPollSeconds > 3600 {
		return fmt.Errorf("v1.ops_force.request_poll_seconds must not exceed 3600")
	}
	return nil
}
