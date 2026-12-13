package dispatcher

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"testing"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/billingcheck"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
	"github.com/TrueOpen/nexus/internal/inflight"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/types"
)

// TestC6BillingCheckDefaultOffPreservesBaselineVRFOrder verifies that Dispatch.BillingDemotion.Enabled
// defaults to false and that even when a BillingDemoter is wired with a paused VRF head (op7),
// the disabled switch leaves pure VRF draw order and offer delivery untouched.
func TestC6BillingCheckDefaultOffPreservesBaselineVRFOrder(t *testing.T) {
	def := config.Load().Dispatch
	if def.BillingDemotion.Enabled {
		t.Fatalf("Dispatch.BillingDemotion.Enabled must default to false: %+v", def.BillingDemotion)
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
	// e.d.cfg.Dispatch.BillingDemotion.Enabled remains false (default).

	e.handraises.setRoot(0xc6, 4, op1, op3, op7)
	s := e.session(0xc1, 0)
	e.dispatch(e.order(s, 0, 1))
	if gotOp, _, _ := e.lastOffer(); gotOp != op7 {
		t.Fatalf("default-off BillingCheck offered order 0 to %s, want pure VRF head op7", gotOp)
	}
}

// TestC6BillingCheckDemotesAndPausesWorkersAndRestoresOnModelBreaker verifies C6 §3.3 integration
// in dispatcher when Dispatch.BillingDemotion.Enabled is true:
//  1. Below 100 evaluated samples or with 0 anomalies, pure VRF order (op7 first) stands.
//  2. When op7 is demoted (0.5x / 5000 bps), weighted draw reduces op7's effective weight while
//     keeping op7 eligible both proportionally and as fallback when other workers reject,
//     yielding a chain-recordable entry.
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
	e.d.cfg.Dispatch.BillingDemotion.Enabled = true
	e.d.cfg.BillingDemoter = tracker
	e.handraises.setRoot(0xc7, 32, op1, op3, op7)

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

	// 1. Healthy baseline: 100 clean samples each -> all 1.0x -> pure VRF head op7 wins untouched.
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
	// Pr[Binom(200, 0.005) >= 6] = 5.5e-4 < 1e-3 -> 5000 bps [0.5x]).
	// Verify that on an order where a 1.0x worker is drawn first, rejections walk through remaining
	// candidates to demoted op7, whose acceptance produces a valid chain-recordable DispatchEntryV1.
	feedSamples(op7, 100, 6, testESH)
	if mult, paused := tracker.WorkerBillingPriority(modelHex, op7, testESH); paused || mult != billingcheck.PriorityMultiplierMildBps {
		t.Fatalf("expected op7 mild demotion 5000 bps, got mult=%d paused=%v", mult, paused)
	}

	verifiedFallback := false
	for trial := byte(0); trial < 16; trial++ {
		sTrial := e.session(0xd0+trial, 0)
		e.dispatch(e.order(sTrial, 0, 1+trial))
		firstOp, _, _ := e.lastOffer()
		if firstOp == op7 {
			e.accept()
			bundles := e.recorder.recorded()
			checkRecordable(t, e, bundles[len(bundles)-1], testBound)
			continue
		}
		e.reject()
		nextOp, _, _ := e.lastOffer()
		if nextOp != op7 {
			e.reject()
			nextOp, _, _ = e.lastOffer()
		}
		if nextOp != op7 {
			t.Fatalf("expected op7 in weighted walk fallback, got %s", nextOp)
		}
		e.accept()
		bundles := e.recorder.recorded()
		checkRecordable(t, e, bundles[len(bundles)-1], testBound)
		verifiedFallback = true
		break
	}
	if !verifiedFallback {
		t.Fatal("expected at least one order drawn with a 1.0x head to exercise fallback to 0.5x op7")
	}

	// 3. Pause op7 (3 confirmed billing HARD_REJECTs within 15 min window -> 0.0x paused).
	tracker.OnAuditConcluded(modelHex, op7, "hr-1", taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_HARD_REJECT, true, testESH)
	tracker.OnAuditConcluded(modelHex, op7, "hr-2", taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_HARD_REJECT, true, testESH)
	tracker.OnAuditConcluded(modelHex, op7, "hr-3", taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_HARD_REJECT, true, testESH)
	if _, paused := tracker.WorkerBillingPriority(modelHex, op7, testESH); !paused {
		t.Fatal("expected op7 to be paused after 3 confirmed billing HARD_REJECTs")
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

type fixedPriorityDemoter map[string]struct {
	multBps uint32
	paused  bool
}

func (f fixedPriorityDemoter) WorkerBillingPriority(_, worker string, _ uint64) (uint32, bool) {
	if p, ok := f[worker]; ok {
		return p.multBps, p.paused
	}
	return billingcheck.PriorityMultiplierNormalBps, false
}

// TestC6BillingCheckProportionalWeightedDispatchShareUnderSpareCapacity verifies Issue 8:
// 1.0x (10000 bps), 0.5x (5000 bps), and 0.1x (1000 bps) act as true scheduling weights
// multiplying candidate weights rather than strict tiering that starves demoted workers
// when spare capacity exists.
func TestC6BillingCheckProportionalWeightedDispatchShareUnderSpareCapacity(t *testing.T) {
	e := newEnv(t)
	equalMembers := []dispatch.RosterMember{
		{Slot: 1, SlotVersion: 1, OperatorAddress: op1, CandidateWeight: 100},
		{Slot: 3, SlotVersion: 1, OperatorAddress: op3, CandidateWeight: 100},
		{Slot: 7, SlotVersion: 1, OperatorAddress: op7, CandidateWeight: 100},
	}
	e.drawer.pool = dispatchdraw.NewPool(testEpoch, testProfile, equalMembers)
	e.drawer.drawn = append([]dispatch.RosterMember(nil), equalMembers...)

	// Issue an abundant-capacity handraise root matching equalMembers' slots and weights.
	e.handraises.setRoot(0xe2, 4096, op1, op3, op7)
	p := e.params
	p.Sticky.MaxOrders = 0
	e.d.SetParams(p)

	e.d.cfg.Dispatch.BillingDemotion.Enabled = true
	e.d.cfg.BillingDemoter = fixedPriorityDemoter{
		op1: {multBps: billingcheck.PriorityMultiplierNormalBps}, // 1.0x -> effective weight 1,000,000 (10/16 = 62.50%)
		op3: {multBps: billingcheck.PriorityMultiplierMildBps},   // 0.5x -> effective weight   500,000 ( 5/16 = 31.25%)
		op7: {multBps: billingcheck.PriorityMultiplierHeavyBps},  // 0.1x -> effective weight   100,000 ( 1/16 =  6.25%)
	}

	const totalOrders = 800
	wins := map[string]int{}
	for i := 0; i < totalOrders; i++ {
		var sid [32]byte
		sid[0] = 0x99
		binary.BigEndian.PutUint64(sid[24:], uint64(i+1))
		sessionID := hex.EncodeToString(sid[:])
		e.chain.update(sessionID, func(s *chaincli.SessionState) {
			*s = chaincli.SessionState{
				SessionID: sessionID, Owner: testUser, NextExpectedSequence: 0, Balance: "1000000", FrozenTotal: "0",
				PendingWithdrawAmount: "0", BoundBuilder: e.builder, BoundChangeHeight: testBound, SpendCap: "0", Spent: "0",
				FrozenDispatch: &taskv1.DispatchParamsV1{RecordDeadlineBlocks: 20, MaxOrderLifetimeBlocks: dispatch.MaxOrderLifetimeBlocksV1},
			}
		})

		inputHash := fill32(byte(0x20 + (i % 200)))
		signed := &taskv1.SignedOrderV2{
			Order: &taskv1.TaskOrderV3{
				ChainId: testChainID, UserAddress: testUser, SessionId: sid[:], OrderSequence: 0,
				ModelId: testModel[:], ProfileVersion: 1, InputHash: inputHash[:], EarliestSubmitHeight: testESH,
				OrderExpireHeight: testESH + dispatch.MaxOrderLifetimeBlocksV1,
			},
			UserSignature: bytes.Repeat([]byte{0x33}, 65),
		}
		raw, err := proto.Marshal(signed)
		if err != nil {
			t.Fatal(err)
		}
		taskID := fmt.Sprintf("99%062x", i+1)
		taskHash := fmt.Sprintf("aa%062x", i+1)
		e.inputs.data[taskHash] = []byte("weighted share payload")
		res, err := e.precheck.Reserve(context.Background(), inflight.Order{
			SessionID: sessionID, Sequence: 0, TaskID: taskID, TaskHash: taskHash, User: testUser, MaxFee: 10,
			EarliestSubmitHeight: testESH, ExpireHeight: testESH + dispatch.MaxOrderLifetimeBlocksV1,
		})
		if err != nil || res.Reservation == nil {
			t.Fatalf("reserve order %d: err=%v res=%+v", i, err, res)
		}
		e.dispatch(types.Order{
			SessionID: sessionID, TaskID: taskID, OrderSequence: 0, TaskHash: taskHash, SignedOrder: raw,
		})
		// Every worker has spare capacity -> first offered worker accepts immediately!
		winner, _ := e.accept()
		wins[winner]++
	}

	if wins[op1]+wins[op3]+wins[op7] != totalOrders {
		t.Fatalf("unexpected total wins: %v", wins)
	}
	// Under strict tiering (old buggy behavior), wins[op3] == 0 and wins[op7] == 0 under spare capacity!
	// Under true 1.0x : 0.5x : 0.1x (10 : 5 : 1) weights over 800 orders, expectations are 500 : 250 : 50.
	ratioMild := float64(wins[op3]) / float64(wins[op1])
	ratioHeavy := float64(wins[op7]) / float64(wins[op1])
	if ratioMild < 0.40 || ratioMild > 0.60 {
		t.Fatalf("expected 0.5x worker win share ~0.50 of 1.0x worker under spare capacity, got wins=%v (mild/normal=%.3f)", wins, ratioMild)
	}
	if ratioHeavy < 0.05 || ratioHeavy > 0.16 {
		t.Fatalf("expected 0.1x worker win share ~0.10 of 1.0x worker under spare capacity, got wins=%v (heavy/normal=%.3f)", wins, ratioHeavy)
	}

	// Verify recorded entries remain valid and chain-recordable.
	bundles := e.recorder.recorded()
	if len(bundles) != totalOrders {
		t.Fatalf("recorded %d bundles, want %d", len(bundles), totalOrders)
	}
	for _, idx := range []int{0, totalOrders / 2, totalOrders - 1} {
		checkRecordable(t, e, bundles[idx], testBound)
	}
}
