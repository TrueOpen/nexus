package dispatcher

import (
	"encoding/hex"
	"fmt"
	"testing"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/billingcheck"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
)

// TestC6BillingCheckDefaultOffPreservesBaselineVRFOrder verifies that Dispatch.BillingCheck.Enabled
// defaults to false and that even when a BillingDemoter is wired with a paused VRF head (op7),
// the disabled switch leaves pure VRF draw order and offer delivery untouched.
func TestC6BillingCheckDefaultOffPreservesBaselineVRFOrder(t *testing.T) {
	def := config.Load().Dispatch
	if def.BillingCheck.Enabled {
		t.Fatalf("Dispatch.BillingCheck.Enabled must default to false: %+v", def.BillingCheck)
	}

	e := newEnv(t)
	tracker := billingcheck.NewAnomalyTracker(billingcheck.AnomalyTrackerConfig{
		Enabled:    true,
		MinSamples: 100,
	})
	modelHex := hex.EncodeToString(testModel[:])
	// Drive op7 into a 3x HARD_REJECT pause inside the tracker, while leaving dispatcher switch false.
	tracker.OnAuditConcluded(modelHex, op7, "t1", taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_HARD_REJECT, true, testESH)
	tracker.OnAuditConcluded(modelHex, op7, "t2", taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_HARD_REJECT, true, testESH)
	tracker.OnAuditConcluded(modelHex, op7, "t3", taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_HARD_REJECT, true, testESH)
	if _, paused := tracker.WorkerBillingPriority(modelHex, op7, testESH); !paused {
		t.Fatal("expected tracker to mark op7 paused")
	}
	e.d.cfg.BillingDemoter = tracker
	// e.d.cfg.Dispatch.BillingCheck.Enabled remains false (default).

	e.handraises.setRoot(0xc6, 4, op1, op3, op7)
	s := e.session(0xc1, 0)
	e.dispatch(e.order(s, 0, 1))
	if gotOp, _, _ := e.lastOffer(); gotOp != op7 {
		t.Fatalf("default-off BillingCheck offered order 0 to %s, want pure VRF head op7", gotOp)
	}
}

// TestC6BillingCheckDemotesAndPausesWorkersAndRestoresOnModelBreaker verifies C6 §3.3 integration
// in dispatcher when Dispatch.BillingCheck.Enabled is true:
//  1. Below 100 evaluated samples or with 0 anomalies, pure VRF order (op7 first) stands.
//  2. When op7 is demoted (0.5x / 5000 bps), healthy 1.0x workers are offered first, while op7
//     remains eligible as fallback if healthy workers reject, yielding a chain-recordable entry.
//  3. When op7 is paused (0.0x), it never receives a stream offer (SkipWorkerPaused).
//  4. When >= 3 workers on the model simultaneously exceed the excess threshold, the per-model
//     circuit breaker opens, immediately restoring all workers (including op7) to 1.0x.
func TestC6BillingCheckDemotesAndPausesWorkersAndRestoresOnModelBreaker(t *testing.T) {
	e := newMeteredEnv(t)
	tracker := billingcheck.NewAnomalyTracker(billingcheck.AnomalyTrackerConfig{
		Enabled:                true,
		MinSamples:             100,
		WindowOrders:           200,
		ModelBreakerMinWorkers: 3,
		ModelBreakerShareBps:   2500,
	})
	e.d.cfg.Dispatch.BillingCheck.Enabled = true
	e.d.cfg.BillingDemoter = tracker
	e.handraises.setRoot(0xc7, 16, op1, op3, op7)

	modelHex := hex.EncodeToString(testModel[:])
	feedSamples := func(worker string, total, anomalies int, height uint64) {
		for i := 0; i < total; i++ {
			cls := taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED
			if i < anomalies {
				cls = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH
			}
			tracker.RecordOrder(billingcheck.OrderBillingSample{
				TaskID:       fmt.Sprintf("%s-%d-%d", worker, height, i),
				Worker:       worker,
				ModelID:      modelHex,
				Height:       height,
				AnomalyClass: cls,
			})
		}
	}

	// 1. Healthy baseline: 100 clean samples each on op1 and op3; 99 clean + 3 anomalies on op7
	// Wait: 100 total samples on op7 with 0 anomalies -> all 1.0x -> pure VRF head op7 wins.
	feedSamples(op1, 100, 0, testESH)
	feedSamples(op3, 100, 0, testESH)
	feedSamples(op7, 100, 0, testESH)

	s0 := e.session(0xc2, 0)
	e.dispatch(e.order(s0, 0, 1))
	if gotOp, _, _ := e.lastOffer(); gotOp != op7 {
		t.Fatalf("healthy 1.0x pool offered to %s, want VRF head op7", gotOp)
	}
	e.accept()

	// 2. Mild demotion of op7 (6 anomalies out of last 200 -> 3.0% vs 0.5% floor -> +2.5% excess,
	// Pr[Binom(200, 0.005) >= 6] = 5.5e-4 < 1e-3 -> 5000 bps [0.5x]). Healthy 1.0x worker must be
	// offered ahead of op7, and if both 1.0x workers reject, op7 still serves as fallback and records cleanly.
	feedSamples(op7, 100, 6, testESH)
	if mult, paused := tracker.WorkerBillingPriority(modelHex, op7, testESH); paused || mult != billingcheck.PriorityMultiplierMildBps {
		t.Fatalf("expected op7 mild demotion 5000 bps, got mult=%d paused=%v", mult, paused)
	}

	s1 := e.session(0xc3, 0)
	e.dispatch(e.order(s1, 0, 1))
	firstOp, _, _ := e.lastOffer()
	if firstOp == op7 {
		t.Fatalf("demoted op7 must not be offered first ahead of healthy 1.0x workers")
	}
	e.reject() // first 1.0x worker rejects
	secondOp, _, _ := e.lastOffer()
	if secondOp == op7 {
		t.Fatalf("demoted op7 must not be offered second while another 1.0x worker remains")
	}
	e.reject() // second 1.0x worker rejects
	thirdOp, _, _ := e.lastOffer()
	if thirdOp != op7 {
		t.Fatalf("after both 1.0x workers rejected, fallback offer went to %s, want op7", thirdOp)
	}
	e.accept()
	bundles := e.recorder.recorded()
	checkRecordable(t, e, bundles[len(bundles)-1], testBound)

	// 3. Pause op7 (3 confirmed billing HARD_REJECTs within 15 min window -> 0.0x paused).
	tracker.OnAuditConcluded(modelHex, op7, "hr-1", taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_HARD_REJECT, true, testESH)
	tracker.OnAuditConcluded(modelHex, op7, "hr-2", taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_HARD_REJECT, true, testESH)
	tracker.OnAuditConcluded(modelHex, op7, "hr-3", taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_HARD_REJECT, true, testESH)
	if _, paused := tracker.WorkerBillingPriority(modelHex, op7, testESH); !paused {
		t.Fatal("expected op7 to be paused after 2 confirmed billing HARD_REJECTs")
	}

	beforeOffers := len(e.streams.offers())
	s2 := e.session(0xc4, 0)
	e.dispatch(e.order(s2, 0, 1))
	e.reject() // 1.0x worker 1 rejects
	e.reject() // 1.0x worker 2 rejects -> op7 is paused and skipped unsent!
	afterOffers := len(e.streams.offers())
	if sent := afterOffers - beforeOffers; sent != 2 {
		t.Fatalf("expected exactly 2 sent offers (op7 skipped unsent while paused), got %d", sent)
	}
	if skips := e.d.cfg.Metrics.Snapshot().Counters[opsmetrics.CounterSkips][opsmetrics.SkipWorkerPaused]; skips != 1 {
		t.Fatalf("expected SkipWorkerPaused=1 for paused op7, got %d", skips)
	}

	// 4. Model-level circuit breaker: when an engine/tokenizer rule bug causes op1 and op3 to also
	// report anomalies (>= 3 workers simultaneously on testModel), ModelBillingRuleBreaker opens
	// and immediately restores all workers (including op7) to 1.0x normal priority!
	feedSamples(op1, 100, 10, testESH)
	feedSamples(op3, 100, 10, testESH)
	if !tracker.IsModelBreakerOpen(modelHex) {
		t.Fatal("expected ModelBillingRuleBreaker to open when >= 3 workers trip simultaneously")
	}
	for _, op := range []string{op1, op3, op7} {
		mult, paused := tracker.WorkerBillingPriority(modelHex, op, testESH)
		if paused || mult != billingcheck.PriorityMultiplierNormalBps {
			t.Fatalf("with model breaker open, %s should be restored to 10000 bps unpaused, got mult=%d paused=%v", op, mult, paused)
		}
	}

	s3 := e.session(0xc5, 0)
	e.dispatch(e.order(s3, 0, 1))
	if gotOp, _, _ := e.lastOffer(); gotOp != op7 {
		t.Fatalf("with model breaker open, order 0 offered to %s, want restored VRF head op7", gotOp)
	}
}
