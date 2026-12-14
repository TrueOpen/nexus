package billingcheck

import (
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/TrueOpen/wire/dispatch"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

func TestTC604WorkerAnomalyTrackerPassWriteBackOutageExemptionAndModelBreaker(t *testing.T) {
	// 1. Default-off tracker always returns 10000 bps and unpaused.
	off := NewAnomalyTracker(AnomalyTrackerConfig{Enabled: false})
	stOff := off.RecordOrder(OrderBillingSample{
		TaskID:       "t0",
		Worker:       "w1",
		ModelID:      "m1",
		Height:       100,
		AnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
	})
	if stOff.MultiplierBps != PriorityMultiplierNormalBps || stOff.Paused || off.IsModelBreakerOpen("m1") {
		t.Fatalf("disabled tracker must be a pure no-op: %+v", stOff)
	}

	tr := NewAnomalyTracker(AnomalyTrackerConfig{
		Enabled:                true,
		MinSamples:             100,
		WindowOrders:           500,
		ModelBreakerMinWorkers: 3,
		ModelBreakerShareBps:   2500,
	})

	// 2. Minimum sample floor (< 100 orders): even 20 anomalies in 99 orders stays at 10000 bps.
	for i := 0; i < 99; i++ {
		cls := taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED
		if i < 20 {
			cls = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH
		}
		st := tr.RecordOrder(OrderBillingSample{
			TaskID:       fmt.Sprintf("warm-%d", i),
			Worker:       "w-under-100",
			ModelID:      "model-A",
			Height:       100,
			AnomalyClass: cls,
		})
		if st.MultiplierBps != PriorityMultiplierNormalBps || st.Paused {
			t.Fatalf("below MinSamples=100 must never demote (i=%d): %+v", i, st)
		}
	}

	// 3. Outage/disconnect slow-channel self-rescue receipts and RULE_UNCOVERED samples count 0 in numerator.
	for i := 0; i < 120; i++ {
		var sample OrderBillingSample
		sample.TaskID = fmt.Sprintf("exempt-%d", i)
		sample.Worker = "w-exempt"
		sample.ModelID = "model-A"
		sample.Height = 200
		if i%2 == 0 {
			sample.IsUnforwardedSlowReceipt = true
			sample.DuringOutageOrDisconnect = true
		} else {
			sample.AnomalyClass = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED
		}
		st := tr.RecordOrder(sample)
		if st.AnomalyCount != 0 || st.MultiplierBps != PriorityMultiplierNormalBps {
			t.Fatalf("outage self-rescue & RULE_UNCOVERED must count 0 anomalies: %+v", st)
		}
	}

	// 4. Exact binomial demotion tiers + EventTaskAuditConcluded(PASS) write-back recovery!
	// Seed 3 clean reference workers on model-A so model median baseline stays 0.5% (5000 ppm).
	for _, refW := range []string{"w-clean-1", "w-clean-2", "w-clean-3", "w-clean-4"} {
		for i := 0; i < 100; i++ {
			tr.RecordOrder(OrderBillingSample{
				TaskID:  fmt.Sprintf("%s-%d", refW, i),
				Worker:  refW,
				ModelID: "model-A",
				Height:  300,
			})
		}
	}

	// Worker w-target: 95 clean + 5 SUSPECTED_MISMATCH:
	//   - At 4/99..100: Pr[Binom(100, 0.005) >= 4] = 0.001666 > 1e-3 -> stays 10000 bps (proving exact binomial tail!)
	//   - At 5/100 (5.0% = 50,000 ppm): Pr[Binom(100, 0.005) >= 5] = 0.000172 < 1e-3 (and >= 1e-5) -> Mild demotion (5000 bps / 0.5x).
	for i := 0; i < 95; i++ {
		tr.RecordOrder(OrderBillingSample{
			TaskID:  fmt.Sprintf("wt-clean-%d", i),
			Worker:  "w-target",
			ModelID: "model-A",
			Height:  300,
		})
	}
	var st WorkerBillingStatus
	for i := 0; i < 5; i++ {
		st = tr.RecordOrder(OrderBillingSample{
			TaskID:       fmt.Sprintf("wt-sus-%d", i),
			Worker:       "w-target",
			ModelID:      "model-A",
			Height:       300,
			AnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
		})
	}
	if st.MultiplierBps != PriorityMultiplierMildBps || st.Paused {
		t.Fatalf("expected 5/100 anomalies (P_tail=1.72e-4 < 1e-3) -> 5000 bps mild demotion, got %+v", st)
	}

	// Chain concludes PASS on 4 of those 5 suspected orders -> write-back decrements AnomalyCount from 5 to 1 -> 10000 bps!
	for i := 0; i < 4; i++ {
		st = tr.OnAuditConcluded(
			"model-A", "w-target", fmt.Sprintf("wt-sus-%d", i),
			taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS, false, 310,
		)
	}
	if st.AnomalyCount != 1 || st.MultiplierBps != PriorityMultiplierNormalBps || st.Paused {
		t.Fatalf("expected PASS write-back to restore AnomalyCount=1 and 10000 bps, got %+v", st)
	}

	// Push w-target to Heavy demotion (1000 bps / 0.1x) at 7/106 (~6.6%, excess > 4.0%, P_tail=1.44e-6 < 1e-5) and then Pause (>10.5%, P_tail < 1e-7):
	for i := 0; i < 6; i++ {
		st = tr.RecordOrder(OrderBillingSample{
			TaskID:       fmt.Sprintf("wt-heavy-%d", i),
			Worker:       "w-target",
			ModelID:      "model-A",
			Height:       320,
			AnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
		})
	}
	if st.MultiplierBps != PriorityMultiplierHeavyBps || st.Paused {
		t.Fatalf("expected heavy demotion 1000 bps, got %+v", st)
	}

	// Push past +10.0% excess -> first pause trip (3,600 blocks = 30 min), then post-cooldown repeat trip (172,800 blocks = 24h + AlertP1).
	for i := 0; i < 8; i++ {
		st = tr.RecordOrder(OrderBillingSample{
			TaskID:       fmt.Sprintf("wt-pause-%d", i),
			Worker:       "w-target",
			ModelID:      "model-A",
			Height:       400,
			AnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
		})
	}
	if !st.Paused || st.MultiplierBps != PriorityMultiplierPausedBps || st.PausedUntilBlock != 400+DefaultPauseFirstBlocks {
		t.Fatalf("expected 30-min first pause until %d, got %+v", 400+DefaultPauseFirstBlocks, st)
	}
	// After first pause expires at height 4001, another confirmed anomaly trips 24h repeat pause + AlertP1!
	stRepeat := tr.RecordOrder(OrderBillingSample{
		TaskID:       "wt-repeat-trip",
		Worker:       "w-target",
		ModelID:      "model-A",
		Height:       400 + DefaultPauseFirstBlocks + 5,
		AnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
	})
	wantRepeatEnd := 400 + DefaultPauseFirstBlocks + 5 + DefaultPauseRepeatBlocks
	if !stRepeat.Paused || !stRepeat.AlertP1 || stRepeat.PausedUntilBlock != wantRepeatEnd {
		t.Fatalf("expected 24h repeat pause until %d with AlertP1=true, got %+v", wantRepeatEnd, stRepeat)
	}

	// 5. Model-level rule circuit breaker (C6 §3.3.2): when an engine/tokenizer rule bug causes
	// >= 3 workers (>= 25% of active workers on model-B) to simultaneously exceed threshold,
	// ModelBillingRuleBreaker("model-B") opens and protects ALL honest miners at 10000 bps!
	for _, wName := range []string{"mB-w1", "mB-w2", "mB-w3", "mB-w4"} {
		for i := 0; i < 100; i++ {
			cls := taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED
			if wName != "mB-w4" && i < 8 { // 3 of 4 workers (75% >= 25%, count 3 >= 3) report 8% mismatch
				cls = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH
			}
			tr.RecordOrder(OrderBillingSample{
				TaskID:       fmt.Sprintf("%s-%d", wName, i),
				Worker:       wName,
				ModelID:      "model-B",
				Height:       500,
				AnomalyClass: cls,
			})
		}
	}
	if !tr.IsModelBreakerOpen("model-B") {
		t.Fatal("expected ModelBillingRuleBreaker(model-B) to open when 3 of 4 workers trip simultaneously")
	}
	for _, wName := range []string{"mB-w1", "mB-w2", "mB-w3", "mB-w4"} {
		stB := tr.Status("model-B", wName, 500)
		if stB.Paused || stB.MultiplierBps != PriorityMultiplierNormalBps || !stB.ModelBreakerOpen {
			t.Fatalf("expected open model breaker to restore %s to 10000 bps unpaused, got %+v", wName, stB)
		}
	}
}

// The receipt billing fields come from the D5 outcome only, under the node's field rules.
func TestReceiptFieldsFromD5Outcome(t *testing.T) {
	digest, err := dispatch.ParseHexHash32(dispatch.GoldenVector1AttestedBillingDigestHex)
	if err != nil {
		t.Fatal(err)
	}
	verified, ok := ReceiptFieldsFromOutcome(TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusVerified, UnitKind: dispatch.BillingUnitTextOutputTokens, AttestedBillingUnits: 42}, 42)
	if over, _ := ReceiptFieldsFromOutcome(TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusVerified, UnitKind: dispatch.BillingUnitTextOutputTokens, AttestedBillingUnits: 42}, 50); over.AnomalyClass != taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED {
		t.Fatalf("text receipt differing from the verified count: %+v", over)
	}
	if !ok || verified.Status != taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_VERIFIED || verified.AttestedBillingUnits != 42 ||
		verified.AnomalyClass != taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED || len(verified.AttestedBillingDigest) != 0 {
		t.Fatalf("verified: %+v", verified)
	}
	// Speech: the Builder scanned 18,040 ms and found the Worker's 18,000 ms within tolerance
	// (outcome units 18,000). A receipt of 18,000 ms is VERIFIED with the receipt's number.
	speechOK := TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusVerified, UnitKind: dispatch.BillingUnitAudioDurationUnits, MeasuredAudioDurationMS: 18_040, AttestedBillingUnits: 18_000}
	audio, ok := ReceiptFieldsFromOutcome(speechOK, 18_000)
	if !ok || audio.Status != taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_VERIFIED || audio.AttestedBillingUnits != 18_000 {
		t.Fatalf("verified speech must attest the receipt's milliseconds: %+v", audio)
	}
	// Round 3 (new 2): a receipt whose number is not the checked one (W=420 instead of ms) is
	// never vouched for: RULE_UNCOVERED carrying the receipt's number.
	if wrong, ok := ReceiptFieldsFromOutcome(speechOK, 420); !ok ||
		wrong.Status != taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING ||
		wrong.AnomalyClass != taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED || wrong.AttestedBillingUnits != 420 {
		t.Fatalf("receipt differing from the checked ms: %+v", wrong)
	}
	// Round 3 (new 1): rule-uncovered records whose own count is 0 (no reported duration, queue
	// overflow) carry the receipt's number, so a reference-panel timeout's min(receipt, attested)
	// never pays an honest Worker 0.
	for _, rec := range []TaskBillingOutcome{
		{BillingStatus: dispatch.BillingCheckStatusPending, BillingAnomalyClass: dispatch.BillingAnomalyRuleUncovered, UnitKind: dispatch.BillingUnitAudioDurationUnits, Reason: "miner_audio_duration_not_reported"},
		{BillingStatus: dispatch.BillingCheckStatusPending, BillingAnomalyClass: dispatch.BillingAnomalyRuleUncovered, UnitKind: dispatch.BillingUnitTextOutputTokens, Reason: "billing_check_queue_overflow"},
	} {
		got, ok := ReceiptFieldsFromOutcome(rec, 30_000)
		if !ok || got.AttestedBillingUnits != 30_000 || len(got.AttestedBillingDigest) != 0 {
			t.Fatalf("%s: %+v", rec.Reason, got)
		}
		if settle := min(uint64(30_000), got.AttestedBillingUnits); settle == 0 {
			t.Fatalf("%s: reference-timeout settlement min(receipt, attested) = 0", rec.Reason)
		}
	}
	suspected, ok := ReceiptFieldsFromOutcome(TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusPending, BillingAnomalyClass: dispatch.BillingAnomalySuspectedMismatch, AttestedBillingUnits: 42, AttestedBillingDigest: digest}, 50)
	entry := suspected.ApplyToBatchEntry(&taskv1.InferReceiptV3{}, false)
	if !ok || entry.BillingStatus != taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING ||
		entry.BillingAnomalyClass != taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH ||
		hex.EncodeToString(entry.AttestedBillingDigest) != dispatch.GoldenVector1AttestedBillingDigestHex || entry.AttestedBillingUnits != 42 {
		t.Fatalf("suspected: %+v", entry)
	}
	uncovered, ok := ReceiptFieldsFromOutcome(TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusPending, BillingAnomalyClass: dispatch.BillingAnomalyRuleUncovered, AttestedBillingUnits: 7}, 7)
	slow := uncovered.ApplyToSlowAttestation([]byte{1}, false)
	if !ok || slow.BillingAnomalyClass != taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED || len(slow.AttestedBillingDigest) != 0 {
		t.Fatalf("uncovered: %+v", slow)
	}
	if _, ok := ReceiptFieldsFromOutcome(TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusPending, BillingAnomalyClass: dispatch.BillingAnomalySuspectedMismatch}, 1); ok {
		t.Fatal("a suspected outcome without a digest must not be attested")
	}
}

// D5 outcomes feed the C6 window once per task: re-derived outcomes do not double count, rule
// uncovered never counts, and a later suspicion is recorded.
func TestOutcomeFeederSamplesEachTaskOnce(t *testing.T) {
	tr := NewAnomalyTracker(AnomalyTrackerConfig{Enabled: true, MinSamples: 1, WindowOrders: 10})
	f := NewOutcomeFeeder(tr, func(_, _ string) (string, string, uint64, bool) { return "w1", "m1", 100, true })
	ok := TaskBillingOutcome{TaskID: "0xaa", BillingStatus: dispatch.BillingCheckStatusVerified}
	f.Observe(ok)
	f.Observe(ok)
	f.Observe(TaskBillingOutcome{TaskID: "0xbb", BillingStatus: dispatch.BillingCheckStatusPending, BillingAnomalyClass: dispatch.BillingAnomalyRuleUncovered})
	if st := tr.Status("m1", "w1", 100); st.EvaluatedOrders != 2 || st.AnomalyCount != 0 {
		t.Fatalf("after clean + uncovered: %+v", st)
	}
	sus := TaskBillingOutcome{TaskID: "0xaa", BillingStatus: dispatch.BillingCheckStatusPending, BillingAnomalyClass: dispatch.BillingAnomalySuspectedMismatch}
	f.Observe(sus)
	f.Observe(sus)
	if st := tr.Status("m1", "w1", 100); st.EvaluatedOrders != 3 || st.AnomalyCount != 1 {
		t.Fatalf("after a later suspicion: %+v", st)
	}
}

// Round 2 (audit 6): a model with a single Worker has no breaker to separate a rule error from a
// bad Worker, so a pause-level anomaly rate only raises the alert; the Worker keeps dispatching.
// (With one Worker the baseline is that Worker's own rate; statPauseAllowed makes the rule explicit
// for any model whose breaker cannot be evaluated.)
func TestSingleWorkerModelIsNeverStatPaused(t *testing.T) {
	tr := NewAnomalyTracker(AnomalyTrackerConfig{Enabled: true, MinSamples: 100, WindowOrders: 200})
	var st WorkerBillingStatus
	for i := 0; i < 200; i++ {
		class := taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED
		if i%2 == 0 {
			class = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH
		}
		st = tr.RecordOrder(OrderBillingSample{TaskID: fmt.Sprintf("t%d", i), Worker: "solo", ModelID: "m", Height: uint64(1000 + i), AnomalyClass: class})
	}
	if st.Paused {
		t.Fatalf("single Worker at a 50%% anomaly rate: %+v (want no pause)", st)
	}
	if _, paused := tr.WorkerBillingPriority("m", "solo", 1300); paused {
		t.Fatal("single Worker paused on the dispatch path")
	}
}

// Round 2 (audit 6): an outcome re-derived as VERIFIED takes its earlier suspicion back.
func TestOutcomeFeederRetractsWhenVerified(t *testing.T) {
	tr := NewAnomalyTracker(AnomalyTrackerConfig{Enabled: true, MinSamples: 1, WindowOrders: 10})
	f := NewOutcomeFeeder(tr, func(_, _ string) (string, string, uint64, bool) { return "w1", "m1", 100, true })
	f.Observe(TaskBillingOutcome{TaskID: "0xaa", BillingStatus: dispatch.BillingCheckStatusPending, BillingAnomalyClass: dispatch.BillingAnomalySuspectedMismatch})
	if st := tr.Status("m1", "w1", 100); st.AnomalyCount != 1 {
		t.Fatalf("after suspicion: %+v", st)
	}
	f.Observe(TaskBillingOutcome{TaskID: "0xaa", BillingStatus: dispatch.BillingCheckStatusVerified})
	if st := tr.Status("m1", "w1", 100); st.AnomalyCount != 0 {
		t.Fatalf("after re-derived VERIFIED: %+v", st)
	}
	// Round 3 (new 5): re-derived as RULE_UNCOVERED also takes the suspicion back.
	f.Observe(TaskBillingOutcome{TaskID: "0xbb", BillingStatus: dispatch.BillingCheckStatusPending, BillingAnomalyClass: dispatch.BillingAnomalySuspectedMismatch})
	f.Observe(TaskBillingOutcome{TaskID: "0xbb", BillingStatus: dispatch.BillingCheckStatusPending, BillingAnomalyClass: dispatch.BillingAnomalyRuleUncovered})
	if st := tr.Status("m1", "w1", 100); st.AnomalyCount != 0 {
		t.Fatalf("after re-derived RULE_UNCOVERED: %+v", st)
	}
}
