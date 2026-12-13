package dispatcher

import (
	"context"
	"encoding/hex"
	"fmt"
	"strings"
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

// S1/S2/S3 Regression Test: With default config (EnableNonblockingSticky=false,
// EnablePrefixAffinity=false, QuotaEstimate.Enabled=false), behavior matches baseline cd4cfd1:
//   1) same-session order 1 waits for order 0's winner before opening round 0;
//   2) structured chat JSON inputs preserve pure VRF draw order (no non-sticky affinity promotion);
//   3) Worker quota reserves 100% full OrderValue.
func TestDefaultSwitchesPreserveBaselineStickyVRFAndFullQuota(t *testing.T) {
	def := config.Load().Dispatch
	if def.EnableNonblockingSticky || def.EnablePrefixAffinity || def.QuotaEstimate.Enabled {
		t.Fatalf("experimental D2 switches must default to false until chain task C7 lands: %+v", def)
	}

	// 1 & 2: Default sticky wait + pure VRF draw order on structured JSON input.
	e := newEnv(t)
	e.handraises.setRoot(0xd0, 4, op1, op3, op7)
	s := e.session(0xa1, 0)
	o0 := e.order(s, 0, 1)
	o1 := e.order(s, 1, 2)
	e.inputs.data[o0.TaskHash] = []byte(`{"conversation_id":"conv-default","messages":[{"role":"system","content":"Shared prompt"},{"role":"user","content":"Hello"}]}`)
	e.inputs.data[o1.TaskHash] = []byte(`{"conversation_id":"conv-default","messages":[{"role":"system","content":"Shared prompt"},{"role":"user","content":"Follow up"}]}`)
	e.dispatch(o0)
	e.dispatch(o1)
	if n := len(e.streams.offers()); n != 1 {
		t.Fatalf("default mode sent %d offers, want 1 (order 1 must wait for order 0)", n)
	}
	if gotOp, _, _ := e.lastOffer(); gotOp != op7 {
		t.Fatalf("default mode offered order 0 to %s, want pure VRF head op7", gotOp)
	}
	e.accept()
	if n := len(e.streams.offers()); n != 2 {
		t.Fatalf("after order 0 accept: %d offers, want 2", n)
	}

	// 3: Default Worker quota reserves full OrderValue (1801 per order -> only 2 of 8 fit in 5000).
	eQ, src := quotaEnv(t)
	eQ.handraises.setRoot(0xd1, 16, op1, op3, op7)
	eQ.orderTerms = func(o *taskv1.TaskOrderV3) {
		o.TaskType = sharedv1.TaskType_TASK_TYPE_CHAT
		o.GenerationParams = &taskv1.GenerationParamsV1{MaxOutputTokens: 16384}
		o.PriceBid = &sharedv1.Amount{AtomicUnits: "100000"}
		o.MaxFee = &sharedv1.Amount{AtomicUnits: "3000"}
		o.TxFeeReserve = &sharedv1.Amount{AtomicUnits: "10"}
	}
	src.facts[op7] = enforcedQuota(5000)
	src.facts[op1] = enforcedQuota(50000)
	src.facts[op3] = enforcedQuota(50000)
	op7Wins := 0
	for i := range 4 {
		si := eQ.session(byte(0xb0+i), 0)
		eQ.dispatch(eQ.order(si, 0, byte(1+i)))
		w, _ := eQ.accept()
		if w == op7 {
			op7Wins++
		}
	}
	if op7Wins != 2 {
		t.Fatalf("default full-OrderValue quota admitted %d orders on op7 (remaining 5000, full 1801), want 2", op7Wins)
	}
}

// Switch-Enabled Test (EnableNonblockingSticky=true, gated on chain task C7): verifies non-blocking
// sticky prediction and zero-window new-run fallback without modifying baseline walk_test.go.
func TestNonblockingStickyWhenEnabledPredictionAndZeroWindow(t *testing.T) {
	e := newEnv(t)
	e.d.cfg.Dispatch.EnableNonblockingSticky = true
	params := e.params
	params.Sticky.WindowBlocks = 0
	e.d.SetParams(params)

	s := e.session(0xaa, 0)
	e.dispatch(e.order(s, 0, 1))
	e.reject() // op7 rejects
	e.reject() // op1 rejects
	e.accept() // order 0 won by op3 (unrecorded), op3 still has 1 free slot out of 2
	e.dispatch(e.order(s, 1, 1))
	offers := e.streams.offers()
	if len(offers) != 4 {
		t.Fatalf("%d offers: with EnableNonblockingSticky=true and zero window, order 1 dispatches without waiting for head", len(offers))
	}
	second := offers[3].frame.GetOffer().GetTicket()
	if offers[3].operator != op3 || second.GetRank() != 0 || second.GetStickyAnchorSequence() != 1 || second.GetStickyRunCount() != 1 {
		t.Fatalf("second order ticket to %s: %v", offers[3].operator, second)
	}
	e.accept()
	bundles := e.recorder.recorded()
	if rec := checkRecordable(t, e, bundles[len(bundles)-1], testBound); rec.GetStickyApplied() {
		t.Fatal("zero-window unrecorded fallback must commit new-run (StickyApplied=false)")
	}
}

// Switch-Enabled Simulated Benchmark (EnableNonblockingSticky=true, gated on chain task C7; uses a
// simulated 25ms Worker accept RTT): verifies same-session 8 concurrent orders fan out in parallel
// when EnableNonblockingSticky is enabled, vs baseline serial sticky waiting when disabled.
func TestD2SimulatedSameSession8ConcurrentOrdersWhenNonblockingStickyEnabled(t *testing.T) {
	e := newEnv(t)
	e.d.cfg.Dispatch.EnableNonblockingSticky = true
	if err := e.precheck.SetParams(inflight.Params{
		OrderFreshnessMarginBlocks:   5,
		BuilderMaxInflightPerSession: 16,
		MaxPendingPerSession:         16,
	}); err != nil {
		t.Fatal(err)
	}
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

	offers := e.streams.offers()
	if len(offers) != concurrentOrders {
		t.Fatalf("got %d offers before any accept, want all %d concurrent same-session offers", len(offers), concurrentOrders)
	}

	byWorker := map[string]int{}
	for _, off := range offers {
		byWorker[off.operator]++
	}
	if byWorker[op3] == 0 || len(byWorker) < 2 {
		t.Fatalf("expected non-blocking sticky preference + overflow fan-out across workers, got %v", byWorker)
	}

	// Simulated 25ms Worker accept RTT (explicitly labeled simulated).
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

	// Baseline default-off comparison under the same simulated 25ms RTT: dispatch all 8 concurrently
	// first (confirming only 1 offer goes out while 7 park!), then drive accepts as each parked
	// order unblocks serially.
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
	}
	if gotInitial := len(eSerial.streams.offers()); gotInitial != 1 {
		t.Fatalf("baseline default-off sent %d initial offers for 8 concurrent same-session orders, want 1", gotInitial)
	}
	for i := range concurrentOrders {
		deadline := time.Now().Add(time.Second)
		for len(eSerial.streams.offers()) <= i {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for serial offer %d", i)
			}
			time.Sleep(time.Millisecond)
		}
		time.Sleep(simulatedAcceptRTT)
		eSerial.accept()
	}
	baselineSerialTotal := time.Since(serialStart)

	t.Logf("D2_SIMULATED_SAME_SESSION_8_CONCURRENT sim_rtt=%v fanout_8_offers=%v switch_on_parallel_total=%v default_off_serial_total=%v worker_distribution=%v",
		simulatedAcceptRTT, fanoutElapsed, parallelTotal, baselineSerialTotal, byWorker)
}

// Switch-Enabled Test (EnablePrefixAffinity=true, gated on chain task C7): verifies >64 KiB JSON
// prefix extraction, same-session multi-turn failover anchor rebinding, and session/user isolation
// of conversation_id anchors.
func TestPrefixCacheAffinityWhenEnabledLongInputAndSessionIsolation(t *testing.T) {
	e := newEnv(t)
	e.d.cfg.Dispatch.EnablePrefixAffinity = true
	if err := e.d.initAffinity(); err != nil {
		t.Fatal(err)
	}
	// Set Sticky.MaxOrders = 1 so sequence 1 on the same session does not use deterministic sticky
	// continuation and exercises Level-2 conversation affinity directly within session s2.
	params := e.params
	params.Sticky.MaxOrders = 1
	e.d.SetParams(params)
	e.handraises.setRoot(0xd6, 4, op1, op3, op7)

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

	// 2. >80 KiB structured multi-turn chat JSON input extracts prefix hints via streaming scanner.
	// Warm the shared system prompt across 8 requests so Count-Min Sketch opens multi-replica fan-out
	// R(f) >= 2 (where P2C would otherwise scatter turns across replicas), then verify:
	//   (a) when s2 seq 0 fails over to failoverWinner within R(f), HandleDispatchAccept binds the
	//       Level-2 anchor (scoped to user|s2) to failoverWinner;
	//   (b) s2 seq 1 deterministically promotes anchored failoverWinner to rank 0;
	//   (c) another user or another session s3 with the same conversation_id cannot hit s2's anchor.
	longPadding := strings.Repeat("Long context paragraph for >64 KiB KV cache routing test. ", 1400)
	for i := 0; i < 8; i++ {
		sw := e.session(byte(0xc0+i), 0)
		ow := e.order(sw, 0, byte(10+i))
		e.inputs.data[ow.TaskHash] = []byte(`{"messages":[{"role":"system","content":"Large shared system prompt."},{"role":"user","content":"warmup"}]}`)
		e.dispatch(ow)
		e.accept()
		e.handraises.setRoot(byte(0x90+i), 4, op1, op3, op7)
	}

	turn1 := e.order(s2, 0, 2)
	e.inputs.data[turn1.TaskHash] = []byte(fmt.Sprintf(
		`{"conversation_id":"conv-d2-affinity","messages":[{"role":"system","content":"Large shared system prompt."},{"role":"user","content":%q}]}`,
		longPadding,
	))
	if len(e.inputs.data[turn1.TaskHash]) <= 64<<10 {
		t.Fatalf("expected >64 KiB payload, got %d", len(e.inputs.data[turn1.TaskHash]))
	}
	e.dispatch(turn1)
	firstPrimary, _, _ := e.lastOffer()
	e.reject()
	failoverWinner, _ := e.accept()
	if failoverWinner == firstPrimary {
		t.Fatalf("expected failover to a different worker than %s", firstPrimary)
	}

	// Another session s3 attempting to overwrite/spoof conversation_id="conv-d2-affinity" must be
	// isolated from s2's anchor! Force s3 onto firstPrimary by having only firstPrimary handraised.
	s3 := e.session(0xf3, 0)
	e.handraises.setRoot(0xd7, 4, firstPrimary)
	otherSessOrder := e.order(s3, 0, 3)
	e.inputs.data[otherSessOrder.TaskHash] = []byte(`{"conversation_id":"conv-d2-affinity","messages":[{"role":"system","content":"Large shared system prompt."},{"role":"user","content":"cross-session spoof attempt"}]}`)
	e.dispatch(otherSessOrder)
	spoofWinner, _ := e.accept()
	if spoofWinner != firstPrimary {
		t.Fatalf("s3 winner = %s, want %s", spoofWinner, firstPrimary)
	}

	// Restore all 3 workers and send Turn 2 on s2 (Sticky.MaxOrders=1, so session sticky is off):
	// s2's anchor was NOT overwritten by s3 and deterministically promotes failoverWinner to rank 0!
	e.handraises.setRoot(0xd8, 4, op1, op3, op7)
	turn2 := e.order(s2, 1, 4)
	e.inputs.data[turn2.TaskHash] = []byte(fmt.Sprintf(
		`{"conversation_id":"conv-d2-affinity","messages":[{"role":"system","content":"Large shared system prompt."},{"role":"user","content":%q},{"role":"assistant","content":"Ack"},{"role":"user","content":"Turn 2"}]}`,
		longPadding,
	))
	e.dispatch(turn2)
	turn2Op, turn2Tk, _ := e.lastOffer()
	if turn2Op != failoverWinner || turn2Tk.GetRank() != 0 {
		t.Fatalf("same-session turn 2 offered to %s at rank %d, want anchored worker %s at rank 0",
			turn2Op, turn2Tk.GetRank(), failoverWinner)
	}
	e.accept()
}

// Switch-Enabled Test (QuotaEstimate.Enabled=true, gated on chain task C7): verifies estimated
// Worker quota reservation, upward-only behavior before chain record (no downward shrink on
// unrecorded orders and no rolling-window pollution from unrecorded tasks), and post-record
// rolling adaptation.
func TestWorkerQuotaEstimationWhenEnabledAndUnrecordedSafety(t *testing.T) {
	ctx := context.Background()

	runScenario := func(t *testing.T, enableEstimate bool) (op7Accepted int, skippedQuota uint64, est *quotaest.Estimator, envOut *env) {
		t.Helper()
		e, src := quotaEnv(t)
		e.handraises.setRoot(0xd7, 16, op1, op3, op7)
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
				Enabled:             true,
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
		return op7Accepted, skips(e)["worker_quota"], est, e
	}

	defaultOp7, defaultSkips, _, eDefault := runScenario(t, false)
	estOp7, estSkips, est, eEst := runScenario(t, true)

	if defaultOp7 != 2 || defaultSkips != 6 {
		t.Fatalf("default full-OrderValue admitted %d on op7 (skips %d), want 2 admitted and 6 skipped", defaultOp7, defaultSkips)
	}
	eDefault.d.quotaTasksMu.Lock()
	defaultCachedTasks := len(eDefault.d.quotaTasks)
	eDefault.d.quotaTasksMu.Unlock()
	if defaultCachedTasks != 0 {
		t.Fatalf("default mode cached %d quotaTasks entries with quota_estimate.enabled=false, want 0", defaultCachedTasks)
	}
	if estOp7 != 8 || estSkips != 0 {
		t.Fatalf("experimental estimated mode admitted %d on op7 (skips %d), want 8 admitted and 0 skipped", estOp7, estSkips)
	}

	// Pre-record staged receipt (final=false, order not yet recorded on chain): must NOT feed
	// Estimator.ObserveCompletion and must NOT lower workerquota LocalReserved below initial estimate!
	qLedger := eEst.d.cfg.Quota.(*workerquota.Ledger)
	var beforeLocal uint64
	for _, v := range qLedger.Snapshot() {
		if v.Operator == op7 {
			beforeLocal = v.LocalReserved
		}
	}
	sid0 := hex.EncodeToString(fillBytes(0x20))
	tid0 := fmt.Sprintf("%064x", uint64(0)+uint64(byte(0x20))<<56)
	eEst.d.ObserveTaskTokens(ctx, sid0, tid0, 4, false) // staged tiny receipt before chain record
	if gotEst := est.EstimateOutputTokens(hex.EncodeToString(testModel[:]), 1, sharedv1.TaskType_TASK_TYPE_CHAT, 16384); gotEst != 512 {
		t.Fatalf("unrecorded staged receipt polluted rolling estimator: got %d, want untouched 512", gotEst)
	}
	for _, v := range qLedger.Snapshot() {
		if v.Operator == op7 && v.LocalReserved < beforeLocal {
			t.Fatalf("unrecorded receipt shrank LocalReserved from %d to %d before chain record", beforeLocal, v.LocalReserved)
		}
	}

	// Once orders ARE recorded on chain (Dispatcher.Recorded -> quotaSettle) and final=true fires,
	// rolling estimator adapts cleanly from 512 to ceil(160 * 1.25) = 200 tokens.
	for i := range 8 {
		sid := hex.EncodeToString(fillBytes(byte(0x20 + i)))
		tid := fmt.Sprintf("%064x", uint64(0)+uint64(byte(0x20+i))<<56)
		_ = eEst.d.Recorded(sid, 0, testESH+1)
		eEst.d.ObserveTaskTokens(ctx, sid, tid, 160, true)
	}
	if adapted := est.EstimateOutputTokens(hex.EncodeToString(testModel[:]), 1, sharedv1.TaskType_TASK_TYPE_CHAT, 16384); adapted != 200 {
		t.Fatalf("rolling estimator after recorded 160-token completions = %d, want 200", adapted)
	}
}

func fillBytes(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}
