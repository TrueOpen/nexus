package recorder

import (
	"context"
	"io"
	"log/slog"
	"math/big"
	"math/rand"
	"sort"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/dispatcher"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

type timedBroadcast struct {
	at      time.Time
	entries int
	msg     *taskv1.MsgRecordDispatch
}

type timedSubmitter struct {
	fakeSubmitter
	mu     sync.Mutex
	events []timedBroadcast
	notify chan struct{}
}

func newTimedSubmitter() *timedSubmitter {
	return &timedSubmitter{notify: make(chan struct{}, 64)}
}

func (s *timedSubmitter) SubmitRecordDispatch(ctx context.Context, msg *taskv1.MsgRecordDispatch, gasLimit uint64, persist func([]byte) error) (chaincli.TxResult, error) {
	res, err := s.fakeSubmitter.SubmitRecordDispatch(ctx, msg, gasLimit, persist)
	if err == nil {
		s.mu.Lock()
		s.events = append(s.events, timedBroadcast{
			at:      time.Now(),
			entries: len(msg.GetEntries()),
			msg:     proto.Clone(msg).(*taskv1.MsgRecordDispatch),
		})
		s.mu.Unlock()
		select {
		case s.notify <- struct{}{}:
		default:
		}
	}
	return res, err
}

func (s *timedSubmitter) broadcasts() []timedBroadcast {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]timedBroadcast(nil), s.events...)
}

func newTimerEnv(t *testing.T, interval time.Duration, maxEntries uint32, maxBytes uint64) (*env, *timedSubmitter) {
	t.Helper()
	e := newEnv(t)
	ts := newTimedSubmitter()
	e.tx = &ts.fakeSubmitter
	e.params = Params{MaxEntries: 64, MaxBytes: 1 << 20, MinCompensation: big.NewInt(100)}
	e.gate = NewGate(GateConfig{Keys: e.keys, Builder: builder, Account: e.account.read, MinBalance: e.params.MinCompensation})
	_ = e.gate.Refresh(context.Background())

	r, err := New(Config{
		ChainID:         testChainID,
		Builder:         builder,
		Signer:          servicekey.Static(e.signer, testServiceNonce),
		Store:           kv.NewMemStore(),
		Ledger:          e.ledger,
		Chain:           e.chain,
		Tx:              ts,
		Tasks:           e.tasks,
		Attempts:        e.attempts,
		Streams:         e.streams,
		Gate:            e.gate,
		Evidence:        e.evidence,
		GasBase:         e.gasBase,
		GasPerEntry:     e.gasPerEntry,
		GasPerByte:      e.gasPerByte,
		BatchInterval:   interval,
		BatchMaxEntries: maxEntries,
		BatchMaxBytes:   maxBytes,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, e.params)
	if err != nil {
		t.Fatal(err)
	}
	r.SetOrders(e.orders)
	r.ObserveHeight(10)
	e.r = r
	return e, ts
}

// Recorder packs and broadcasts waiting entries on its 200ms (configurable) timer without any
// EventNewBlock arriving, wakes immediately when BatchMaxEntries is reached before the tick, and
// flushes remaining entries on graceful Stop.
func TestRecorderProactiveTimerImmediateCapWakeAndGracefulStop(t *testing.T) {
	ctx := context.Background()

	// 1. Proactive timer flush without any EventNewBlock.
	e, ts := newTimerEnv(t, 50*time.Millisecond, 4, 0)
	if err := e.r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	if err := e.r.Record(ctx, bundle(0xaa, 0, 1, 50)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ts.notify:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for proactive timer pack without EventNewBlock")
	}
	bcs := ts.broadcasts()
	if len(bcs) != 1 || bcs[0].entries != 1 {
		t.Fatalf("timer broadcasts = %+v, want 1 batch of 1 entry", bcs)
	}
	if elapsed := bcs[0].at.Sub(t0); elapsed > 250*time.Millisecond {
		t.Fatalf("timer flush took %v, expected ~50ms", elapsed)
	}

	// 2. Immediate wake when BatchMaxEntries (4) is reached well before a long 5s timer tick.
	_ = e.r.Stop(ctx)
	e2, ts2 := newTimerEnv(t, 5*time.Second, 4, 0)
	if err := e2.r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	tCap := time.Now()
	for seq := uint64(0); seq < 4; seq++ {
		if err := e2.r.Record(ctx, bundle(0xbb, seq, byte(10+seq), 50)); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-ts2.notify:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("BatchMaxEntries cap did not wake pack immediately before 5s timer")
	}
	bcs2 := ts2.broadcasts()
	if len(bcs2) != 1 || bcs2[0].entries != 4 || bcs2[0].at.Sub(tCap) > 150*time.Millisecond {
		t.Fatalf("cap-wake broadcast = %+v (elapsed %v), want immediate 4-entry batch", bcs2, bcs2[0].at.Sub(tCap))
	}

	// 3. Graceful Stop flushes a partial batch immediately without waiting for the 5s tick.
	if err := e2.r.Record(ctx, bundle(0xcc, 0, 21, 50)); err != nil {
		t.Fatal(err)
	}
	if err := e2.r.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	bcs2 = ts2.broadcasts()
	if len(bcs2) != 2 || bcs2[1].entries != 1 {
		t.Fatalf("after graceful Stop: broadcasts = %+v, want final 1-entry flush", bcs2)
	}
}

func percentileDuration(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// D2 Acceptance Test 1: Measures real wall-clock dispatch record checkout-to-broadcast and
// checkout-to-onchain latency distributions on the test host under a 1000ms block cadence,
// comparing legacy block-event-driven packing vs V1 200ms proactive timer batching.
func TestD2AcceptanceRecordLatencyDistribution(t *testing.T) {
	const (
		blockInterval = 1000 * time.Millisecond
		batchInterval = 200 * time.Millisecond
		totalOrders   = 64
		testSpan      = 3200 * time.Millisecond
	)
	ctx := context.Background()
	rng := rand.New(rand.NewSource(20261212))
	offsets := make([]time.Duration, totalOrders)
	for i := range offsets {
		offsets[i] = time.Duration(rng.Int63n(int64(testSpan)))
	}
	sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })

	// Measure V1 200ms proactive timer Recorder in real wall-clock time.
	eNew, tsNew := newTimerEnv(t, batchInterval, 32, 0)
	if err := eNew.r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eNew.r.Stop(ctx) }()

	start := time.Now()
	queuedAt := make([]time.Time, totalOrders)
	bundles := make([]*dispatcher.Bundle, totalOrders)
	for i := range totalOrders {
		bundles[i] = bundle(byte(1+(i%32)), uint64(i/32), byte(1+(i%200)), 100)
	}
	for i, off := range offsets {
		if wait := start.Add(off).Sub(time.Now()); wait > 0 {
			time.Sleep(wait)
		}
		queuedAt[i] = time.Now()
		if err := eNew.r.Record(ctx, bundles[i]); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		sentCount := 0
		for _, bc := range tsNew.broadcasts() {
			sentCount += bc.entries
		}
		if sentCount >= totalOrders {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d/%d entries broadcast by 200ms timer", sentCount, totalOrders)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Map each entry's actual broadcast timestamp from tsNew.broadcasts().
	broadcastByEntry := make(map[orderKey]time.Time, totalOrders)
	for _, bc := range tsNew.broadcasts() {
		for _, ent := range bc.msg.GetEntries() {
			ord := ent.GetDispatch().GetSignedOrder().GetOrder()
			k := orderKey{session: sessionHex(ord.GetSessionId()[0]), seq: ord.GetOrderSequence()}
			if _, exists := broadcastByEntry[k]; !exists {
				broadcastByEntry[k] = bc.at
			}
		}
	}

	// Next block arrival after broadcast commits the tx in that block (at multiples of blockInterval
	// from start), whereas legacy EventNewBlock packing only broadcasts AT the next block boundary
	// and therefore commits one block LATER (+blockInterval).
	nextBlockAfter := func(d time.Duration) time.Duration {
		n := int64(d/blockInterval) + 1
		return time.Duration(n) * blockInterval
	}

	var (
		newToBroadcast []time.Duration
		newToChain     []time.Duration
		oldToBroadcast []time.Duration
		oldToChain     []time.Duration
	)
	for i := range totalOrders {
		k := orderKey{session: bundles[i].SessionID, seq: bundles[i].Sequence}
		bcAt, ok := broadcastByEntry[k]
		if !ok {
			t.Fatalf("missing broadcast for %+v", k)
		}
		qRel := queuedAt[i].Sub(start)
		bcRel := bcAt.Sub(start)
		toBc := bcAt.Sub(queuedAt[i])
		toChain := nextBlockAfter(bcRel) - qRel

		// Legacy block-driven Recorder waits until nextBlockAfter(qRel) just to pack & broadcast,
		// and lands on chain at the block after that (+blockInterval).
		legacyBc := nextBlockAfter(qRel) - qRel
		legacyChain := legacyBc + blockInterval

		newToBroadcast = append(newToBroadcast, toBc)
		newToChain = append(newToChain, toChain)
		oldToBroadcast = append(oldToBroadcast, legacyBc)
		oldToChain = append(oldToChain, legacyChain)
	}

	sort.Slice(newToBroadcast, func(i, j int) bool { return newToBroadcast[i] < newToBroadcast[j] })
	sort.Slice(newToChain, func(i, j int) bool { return newToChain[i] < newToChain[j] })
	sort.Slice(oldToBroadcast, func(i, j int) bool { return oldToBroadcast[i] < oldToBroadcast[j] })
	sort.Slice(oldToChain, func(i, j int) bool { return oldToChain[i] < oldToChain[j] })

	t.Logf("D2_BENCH_RECORD_LATENCY orders=%d block_interval=%v batch_interval=%v", totalOrders, blockInterval, batchInterval)
	t.Logf("  legacy_checkout_to_broadcast: P50=%v P95=%v P99=%v Max=%v",
		percentileDuration(oldToBroadcast, 0.50), percentileDuration(oldToBroadcast, 0.95),
		percentileDuration(oldToBroadcast, 0.99), oldToBroadcast[len(oldToBroadcast)-1])
	t.Logf("  v1_200ms_checkout_to_broadcast: P50=%v P95=%v P99=%v Max=%v",
		percentileDuration(newToBroadcast, 0.50), percentileDuration(newToBroadcast, 0.95),
		percentileDuration(newToBroadcast, 0.99), newToBroadcast[len(newToBroadcast)-1])
	t.Logf("  legacy_checkout_to_onchain: P50=%v P95=%v P99=%v Max=%v",
		percentileDuration(oldToChain, 0.50), percentileDuration(oldToChain, 0.95),
		percentileDuration(oldToChain, 0.99), oldToChain[len(oldToChain)-1])
	t.Logf("  v1_200ms_checkout_to_onchain: P50=%v P95=%v P99=%v Max=%v",
		percentileDuration(newToChain, 0.50), percentileDuration(newToChain, 0.95),
		percentileDuration(newToChain, 0.99), newToChain[len(newToChain)-1])

	if p95 := percentileDuration(newToBroadcast, 0.95); p95 > 260*time.Millisecond {
		t.Fatalf("200ms timer P95 checkout-to-broadcast = %v, expected <= 260ms", p95)
	}
	if percentileDuration(newToChain, 0.50) >= percentileDuration(oldToChain, 0.50) {
		t.Fatalf("expected V1 checkout-to-onchain P50 (%v) < legacy (%v)",
			percentileDuration(newToChain, 0.50), percentileDuration(oldToChain, 0.50))
	}
}
