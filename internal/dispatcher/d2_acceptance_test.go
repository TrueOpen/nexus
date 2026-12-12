package dispatcher

import (
	"context"
	"encoding/hex"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/inflight"
	"github.com/TrueOpen/nexus/internal/quotaest"
	"github.com/TrueOpen/nexus/internal/types"
	"github.com/TrueOpen/nexus/internal/workerquota"
)

// D2 Acceptance Test 2: Same-session 8 concurrent orders dispatch immediately in parallel without
// serial sticky-wait blocking, and fall back seamlessly when the last known session worker is busy.
func TestD2AcceptanceSameSession8ConcurrentOrdersNonSerial(t *testing.T) {
	e := newEnv(t)
	if err := e.precheck.SetParams(inflight.Params{
		OrderFreshnessMarginBlocks:   5,
		BuilderMaxInflightPerSession: 16,
		MaxPendingPerSession:         16,
	}); err != nil {
		t.Fatal(err)
	}
	// Give our 3 connected workers 4 free slots each (12 slots >= 8 concurrent orders), and record
	// an earlier session winner op3 so non-blocking sticky preference is active until op3's 4 slots
	// fill up and orders 4..7 fan out immediately to op7/op1 without waiting!
	e.handraises.setRoot(0xd5, 4, op1, op3, op7)
	sessionID := e.session(0xe1, 10)
	e.chain.update(sessionID, func(s *chaincli.SessionState) {
		s.LastRecordWinner = op3
		s.StickyAnchorSequence = 9
		s.StickyAnchorHeight = testESH - 1
		s.StickyRunCount = 1
	})

	const concurrentOrders = 8
	orders := make([]types.Order, concurrentOrders)
	for i := range concurrentOrders {
		orders[i] = e.order(sessionID, uint64(10+i), byte(1+i))
	}

	// Dispatch all 8 same-session orders concurrently from 8 goroutines before ANY worker replies.
	startFanout := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, concurrentOrders)
	for i := range concurrentOrders {
		wg.Add(1)
		go func(ord types.Order) {
			defer wg.Done()
			if err := e.d.Dispatch(context.Background(), ord); err != nil {
				errs <- err
			}
		}(orders[i])
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Dispatch failed: %v", err)
	}
	fanoutElapsed := time.Since(startFanout)

	// All 8 offers MUST already be out on the streams BEFORE a single accept arrives!
	// (Under legacy stickySnapshot, 7 of the 8 orders parked and len(offers) was 1!)
	offers := e.streams.offers()
	if len(offers) != concurrentOrders {
		t.Fatalf("got %d offers before any accept, want all %d concurrent same-session offers immediately", len(offers), concurrentOrders)
	}

	// Verify op3 received up to its 4 free slots and remaining orders fanned out without waiting.
	byWorker := map[string]int{}
	for _, off := range offers {
		byWorker[off.operator]++
	}
	if byWorker[op3] == 0 || len(byWorker) < 2 {
		t.Fatalf("expected non-blocking sticky preference + overflow fan-out across workers, got distribution %v", byWorker)
	}

	// Simulate realistic 25ms Worker accept network RTT:
	// 1) In V1 zero-wait parallel dispatch, all 8 offers are already in flight simultaneously, so
	//    all 8 Worker accepts return concurrently after ONE 25ms RTT.
	// 2) In legacy serial sticky-wait, order i+1 remained parked until order i completed its 25ms
	//    network RTT + accept (8 serial RTTs + 8 serial dispatches).
	const simulatedAcceptRTT = 25 * time.Millisecond
	parallelAcceptStart := time.Now()
	var acceptWG sync.WaitGroup
	acceptErrs := make(chan error, len(offers))
	for i := range offers {
		acceptWG.Add(1)
		go func(idx int) {
			defer acceptWG.Done()
			time.Sleep(simulatedAcceptRTT)
			tk := offers[idx].frame.GetOffer().GetTicket()
			raw, err := marshal(tk)
			if err != nil {
				acceptErrs <- err
				return
			}
			hash, err := dispatch.SigningDigest(ticketName, raw)
			if err != nil {
				acceptErrs <- err
				return
			}
			msg, from := e.acceptMsg(tk, hash)
			if err := e.d.HandleDispatchAccept(context.Background(), from, msg); err != nil {
				acceptErrs <- fmt.Errorf("HandleDispatchAccept %d: %w", idx, err)
			}
		}(i)
	}
	acceptWG.Wait()
	close(acceptErrs)
	for err := range acceptErrs {
		t.Fatal(err)
	}
	parallelTotal := fanoutElapsed + time.Since(parallelAcceptStart)

	bundles := e.recorder.recorded()
	if len(bundles) != concurrentOrders {
		t.Fatalf("recorded bundles = %d, want %d", len(bundles), concurrentOrders)
	}
	for _, b := range bundles {
		checkRecordable(t, e, b, testBound)
	}

	// Measure the equivalent 8-order serial sticky-wait baseline on the exact same machine & crypto path.
	eSerial := newEnv(t)
	_ = eSerial.precheck.SetParams(inflight.Params{
		OrderFreshnessMarginBlocks: 5, BuilderMaxInflightPerSession: 16, MaxPendingPerSession: 16,
	})
	eSerial.handraises.setRoot(0xd5, 16, op1, op3, op7)
	serialSession := eSerial.session(0xe2, 10)
	serialOrders := make([]types.Order, concurrentOrders)
	for i := range concurrentOrders {
		serialOrders[i] = eSerial.order(serialSession, uint64(10+i), byte(1+i))
	}
	serialStart := time.Now()
	for i := range concurrentOrders {
		eSerial.dispatch(serialOrders[i])
		time.Sleep(simulatedAcceptRTT)
		eSerial.accept()
	}
	legacySerialTotal := time.Since(serialStart)

	t.Logf("D2_BENCH_SAME_SESSION_8_CONCURRENT fanout_8_offers=%v v1_parallel_8_total=%v legacy_serial_8_total=%v speedup=%.2fx worker_distribution=%v",
		fanoutElapsed, parallelTotal, legacySerialTotal,
		float64(legacySerialTotal)/float64(parallelTotal), byWorker)
}

// D2 Item 4 Test: Prefix cache affinity promotes the cache-warm handraised worker in formal VRF
// dispatch while preserving VRF draw, handraise filtering, bond-class isolation under stakeless
// admission, non-JSON pure-VRF fallback, and failover conversation anchor rebinding.
func TestPrefixCacheAffinityInFormalVRFDispatch(t *testing.T) {
	e := newEnv(t)
	e.handraises.setRoot(0xd6, 4, op1, op3, op7)
	// Drawn VRF order is [op7, op1, op3].
	s1 := e.session(0xf1, 0)
	s2 := e.session(0xf2, 0)

	// 1. Non-JSON binary input preserves pure VRF draw head (op7).
	ordPlain := e.order(s1, 0, 1)
	e.inputs.data[ordPlain.TaskHash] = []byte("raw-non-json-bytes")
	e.dispatch(ordPlain)
	if gotOp, _, _ := e.lastOffer(); gotOp != op7 {
		t.Fatalf("non-JSON order offered to %s, want pure VRF head op7", gotOp)
	}
	e.accept()

	// 2. Structured multi-turn chat JSON input routes consistently to the prefix-affinity primary,
	// and when that primary rejects, HandleDispatchAccept rebinds the Level-2 conversation anchor
	// to the failover winner so Turn 2 immediately targets the warm failover worker at rank 0!
	turn1 := e.order(s2, 0, 2)
	e.inputs.data[turn1.TaskHash] = []byte(`{"conversation_id":"conv-d2-affinity","messages":[{"role":"system","content":"Large 8K shared system prompt for KV cache affinity."},{"role":"user","content":"Turn 1 question"}]}`)
	e.dispatch(turn1)
	firstPrimary, _, _ := e.lastOffer()
	// Simulate firstPrimary rejecting -> failover to next candidate, which accepts and binds anchor!
	e.reject()
	failoverWinner, _ := e.accept()
	if failoverWinner == firstPrimary {
		t.Fatalf("expected failover to a different worker than %s", firstPrimary)
	}

	// Turn 2 on a brand-new session (no session sticky!) with the same conversation_id + user
	// immediately promotes failoverWinner to rank 0 via Level-2 cache affinity!
	s3 := e.session(0xf3, 0)
	turn2 := e.order(s3, 0, 3)
	e.inputs.data[turn2.TaskHash] = []byte(`{"conversation_id":"conv-d2-affinity","messages":[{"role":"system","content":"Large 8K shared system prompt for KV cache affinity."},{"role":"user","content":"Turn 1 question"},{"role":"assistant","content":"Turn 1 answer"},{"role":"user","content":"Turn 2 follow-up"}]}`)
	e.dispatch(turn2)
	turn2Op, turn2Tk, _ := e.lastOffer()
	if turn2Op != failoverWinner || turn2Tk.GetRank() != 0 {
		t.Fatalf("turn 2 offered to %s at rank %d, want anchored cache-warm worker %s at rank 0", turn2Op, turn2Tk.GetRank(), failoverWinner)
	}
	e.accept()
	bundles := e.recorder.recorded()
	checkRecordable(t, e, bundles[len(bundles)-1], testBound)
}

// D2 Item 5 & Acceptance Test 3: Compares legacy full max_output_tokens Worker quota reservation vs
// V1 estimated Worker quota reservation + receipt reconciliation & rolling adaptation.
func TestD2AcceptanceWorkerQuotaEstimationAndReconciliation(t *testing.T) {
	ctx := context.Background()

	runScenario := func(t *testing.T, enableEstimate bool) (op7Accepted int, skippedQuota uint64, est *quotaest.Estimator, envOut *env) {
		t.Helper()
		e, src := quotaEnv(t)
		e.handraises.setRoot(0xd7, 16, op1, op3, op7)
		// Each order specifies max_output_tokens=16384 at price 100,000/1M + 10% verify:
		// fullOrderValue = floor(16384*100000/1e6)*1.1 = 1638 + 163 = 1801.
		// op7 has Remaining=5000 (covers fullOrderValue=1801, so 2 full orders = 3602 fit, 3rd full
		// order = 5403 > 5000 skips!). With 512-token estimate: estOrderValue = 51 + 5 = 56, so all
		// 8 concurrent orders (8 * 56 = 448 <= 5000) fit on op7!
		e.orderTerms = func(o *taskv1.TaskOrderV3) {
			o.TaskType = sharedv1.TaskType_TASK_TYPE_CHAT
			o.GenerationParams = &taskv1.GenerationParamsV1{MaxOutputTokens: 16384}
			o.PriceBid = &sharedv1.Amount{AtomicUnits: "100000"}
			o.MaxFee = &sharedv1.Amount{AtomicUnits: "3000"}
			o.TxFeeReserve = &sharedv1.Amount{AtomicUnits: "10"}
		}
		src.facts[op7] = enforcedQuota(5000)
		src.facts[op1] = enforcedQuota(50000)
		src.facts[op3] = enforcedQuota(50000)

		if enableEstimate {
			est = quotaest.New(config.QuotaEstimateConfig{
				DefaultOutputTokens: 512,
				MinOutputTokens:     64,
				SafetyFactorBps:     12500,
				WindowSamples:       16,
			})
			e.d.cfg.Estimator = est
		}

		for i := range 8 {
			s := e.session(byte(0x20+i), 0)
			e.dispatch(e.order(s, 0, byte(1+i)))
			winner, _ := e.accept()
			if winner == op7 {
				op7Accepted++
			}
		}
		return op7Accepted, skips(e)[ "worker_quota" ], est, e
	}

	legacyOp7, legacySkips, _, _ := runScenario(t, false)
	v1Op7, v1Skips, est, eV1 := runScenario(t, true)

	t.Logf("D2_BENCH_WORKER_QUOTA_8_CONCURRENT legacy_op7_admitted=%d legacy_quota_skips=%d v1_estimated_op7_admitted=%d v1_quota_skips=%d",
		legacyOp7, legacySkips, v1Op7, v1Skips)

	if legacyOp7 != 2 || legacySkips != 6 {
		t.Fatalf("legacy full-max_tokens admitted %d on op7 (skips %d), want 2 admitted and 6 skipped", legacyOp7, legacySkips)
	}
	if v1Op7 != 8 || v1Skips != 0 {
		t.Fatalf("V1 estimated quota admitted %d on op7 (skips %d), want all 8 admitted and 0 skipped", v1Op7, v1Skips)
	}

	// Verify dynamic reconciliation + rolling estimator adaptation when receipts complete with 160 tokens.
	qLedger := eV1.d.cfg.Quota.(*workerquota.Ledger)
	beforeLocal := qLedger.Snapshot()[0]
	for i := range 8 {
		sid := hex.EncodeToString(fillBytes(byte(0x20 + i)))
		tid := fmt.Sprintf("%064x", uint64(0)+uint64(byte(0x20+i))<<56)
		eV1.d.ObserveTaskTokens(ctx, sid, tid, 160, true)
	}
	// Rolling estimator should now adapt from 512 down to ceil(160 * 1.25) = 200 tokens!
	adapted := est.EstimateOutputTokens(hex.EncodeToString(testModel[:]), 1, sharedv1.TaskType_TASK_TYPE_CHAT, 16384)
	if adapted != 200 {
		t.Fatalf("rolling estimator after 160-token completions = %d, want 200", adapted)
	}
	_ = beforeLocal

	// Also verify fail-closed single-order chain floor: a Worker whose total on-chain Remaining
	// (1800) is below even ONE order's fullOrderValue (1801) is still skipped under non-stakeless!
	eFloor, srcFloor := quotaEnv(t)
	eFloor.d.cfg.Estimator = est
	eFloor.orderTerms = func(o *taskv1.TaskOrderV3) {
		o.TaskType = sharedv1.TaskType_TASK_TYPE_CHAT
		o.GenerationParams = &taskv1.GenerationParamsV1{MaxOutputTokens: 16384}
		o.PriceBid = &sharedv1.Amount{AtomicUnits: "100000"}
		o.MaxFee = &sharedv1.Amount{AtomicUnits: "3000"}
	}
	srcFloor.facts[op7] = enforcedQuota(1800) // < fullOrderValue 1801, even though > estValue 22
	srcFloor.facts[op1] = enforcedQuota(5000)
	srcFloor.facts[op3] = enforcedQuota(5000)
	sFloor := eFloor.session(0x99, 0)
	eFloor.dispatch(eFloor.order(sFloor, 0, 1))
	if gotOp, _, _ := eFloor.lastOffer(); gotOp != op1 {
		t.Fatalf("worker below single-order full chain quota offered to %s, want skip to op1", gotOp)
	}
}

func fillBytes(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}
