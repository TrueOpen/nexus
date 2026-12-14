package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/v1receipt"
)

// registerV1Receipts is the slot of package A: batched V1 receipts and slow-receipt attestations,
// billing fields, C6 write-back on EventTaskAuditConcluded, dispatch pauses, the pre-V1 flows
// bypassed for V1 tasks, ops_force_audit (dev/V1_OFFCHAIN_WIRING_PLAN.md package A).
//
// Startup checks (plan package A, "启动检查"; section 3 defences 1 and 11):
//   - the chain runs the V1 protocol and v1.receipts is off: refuse, since every V1 receipt would
//     go out as a single MsgSubmitInferReceipt (the Worker's slow channel) and every image receipt
//     would be refused;
//   - v1.receipts on without the event bus: refuse (no write-back, no pauses, one debt trigger
//     fewer);
//   - the chain runs the V1 protocol and the audit material plane or its heartbeat is off: refuse
//     (silence would stop the outage clock wrongly and honest Workers would be charged late).
func registerV1Receipts(w *v1Wiring) error {
	rc := w.cfg.V1.Receipts
	v1On, readErr := v1ChainCheck(w.cfg.Chain)
	if readErr != nil {
		w.log.Warn("could not read whether the chain runs the V1 protocol at startup", "err", readErr)
	}
	if !rc.Enabled {
		if v1On {
			return errors.New("the chain runs the V1 protocol: v1.receipts.enabled must be on (a V1 receipt must never go out as MsgSubmitInferReceipt)")
		}
		return nil
	}
	if w.events == nil {
		return errors.New("v1.receipts.enabled needs v1.events.enabled (chain.comet_rpc)")
	}
	if v1On && (!w.cfg.AuditMaterial.Enabled || !w.cfg.AuditMaterial.HeartbeatEnabled) {
		return errors.New("the chain runs the V1 protocol: audit_material.enabled and audit_material.heartbeat_enabled must be on")
	}
	sub, ok := w.submitter.(coordinator.V1ReceiptSubmitter)
	if !ok || sub.SignerAddress() == "" {
		return errors.New("v1.receipts needs the signed Builder submitter (service key)")
	}
	txq, ok := w.taskChain.(chaincli.TxQuerier)
	if !ok {
		return errors.New("v1.receipts needs the chain client's transaction reads")
	}
	eff := rc.Effective()
	envClasses := make(map[string]string, len(eff.WorkerEnvClasses))
	for addr, class := range eff.WorkerEnvClasses {
		envClasses[strings.TrimSpace(addr)] = strings.TrimSpace(class)
	}
	pauses := v1receipt.NewPauseSet(func(operator string) (string, bool) {
		c, ok := envClasses[operator]
		return c, ok
	}, *eff.UnknownEnvPausesModel)
	deps := v1receipt.Deps{
		Log:     w.log,
		Store:   w.store,
		Chain:   v1receipt.NewChain(chaincli.NewTaskQueryClient(w.cfg.Chain), w.taskChain, txq),
		Submit:  sub,
		Force:   w.coord.ForceAudit().ShouldForce,
		Ops:     v1receipt.NewOpsForce(w.cfg.V1.OpsForce, w.cfg.DataDir, w.log),
		Coord:   w.coord,
		Pauses:  pauses,
		Metrics: w.metrics,
	}
	if w.billing != nil {
		deps.Outcomes = w.billing
	}
	if w.orderPath != nil && w.orderPath.BillingTracker != nil {
		deps.Tracker = w.orderPath.BillingTracker
	}
	svc := v1receipt.New(v1ReceiptsServiceConfig(eff), deps)
	if err := svc.Register(w.events); err != nil {
		return err
	}
	w.coord.SetV1Receipts(svc)
	if g, ok := w.submitter.(coordinator.SingleReceiptGuardSetter); ok {
		g.SetSingleReceiptGuard(w.coord.V1SingleReceiptGuard(func(taskID string, v1 bool, err error) {
			if w.metrics != nil {
				w.metrics.Inc(v1receipt.CounterV1Receipts, "single_receipt_blocked")
			}
			w.log.Error("a single MsgSubmitInferReceipt was refused for a V1 task (or one whose mode is unreadable)",
				"alert", "v1_single_receipt_blocked", "task_id", taskID, "v1", v1, "err", err)
		}))
	} else {
		return errors.New("v1.receipts: the submitter cannot guard single receipts")
	}
	if w.orderPath != nil && w.orderPath.Dispatcher != nil {
		w.orderPath.Dispatcher.SetV1PauseGate(pauses)
	}
	w.modules = append(w.modules, module{"v1-receipts", svc.Start, svc.Stop})
	w.log.Info("V1 receipts enabled", "chain_v1", v1On, "batch_interval_ms", eff.BatchIntervalMS,
		"outcome_wait_ms", eff.OutcomeWaitMS, "billing_check", w.billing != nil && w.billing.Enabled(),
		"billing_demotion_writeback", deps.Tracker != nil, "ops_force", w.cfg.V1.OpsForce.Enabled)
	return nil
}

func v1ReceiptsServiceConfig(c config.V1ReceiptsConfig) v1receipt.Config {
	return v1receipt.Config{
		BatchInterval:    time.Duration(c.BatchIntervalMS) * time.Millisecond,
		OutcomeWait:      time.Duration(c.OutcomeWaitMS) * time.Millisecond,
		SecondaryGrace:   c.SecondaryBuilderGraceBlocks,
		DeadlineMargin:   c.DeadlineMarginBlocks,
		MaxItems:         c.MaxBatchItems,
		MaxBytes:         c.MaxBatchBytes,
		MaxGas:           c.MaxBatchGas,
		ResultWaitBlocks: c.ResultWaitBlocks,
		AlertFractionBps: c.AttestAlertFractionBps,
	}
}

// v1ChainCheck is chainRunsV1; tests replace it.
var v1ChainCheck = chainRunsV1

// chainRunsV1 reads whether the chain's current task parameters switch the V1 protocol on.
func chainRunsV1(chain config.ChainConfig) (bool, error) {
	if strings.TrimSpace(chain.GRPCAddr) == "" {
		return false, errors.New("chain.grpc_addr is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := chaincli.NewTaskQueryClient(chain).Params(ctx, connect.NewRequest(&taskv1.QueryTaskParamsRequest{}))
	if err != nil {
		return false, fmt.Errorf("task params: %w", err)
	}
	return coordinator.V1ModeOfParams(resp.Msg.GetParams()), nil
}
