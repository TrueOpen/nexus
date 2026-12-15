package inflight

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync/atomic"
	"testing"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/quotaest"
	"github.com/TrueOpen/nexus/internal/registeredkey"
)

type countingStore struct {
	kv.Store
	writes atomic.Uint64
}

func (s *countingStore) Set(ns kv.Namespace, key string, val []byte) error {
	s.writes.Add(1)
	return s.Store.Set(ns, key, val)
}

func (s *countingStore) WriteBatch(ops ...kv.WriteOp) error {
	s.writes.Add(1)
	return s.Store.WriteBatch(ops...)
}

func (s *countingStore) WriteBatchDeferred(ops ...kv.WriteOp) error {
	s.writes.Add(1)
	if d, ok := s.Store.(kv.DeferredWriter); ok {
		return d.WriteBatchDeferred(ops...)
	}
	return s.Store.WriteBatch(ops...)
}

func newEstimatedFixtureWithStore(t testing.TB, store kv.Store, balance, spendCap string, enabled bool) (*precheckFixture, *quotaest.Estimator) {
	t.Helper()
	state := baseSessionState()
	state.Balance = balance
	state.FrozenTotal = "0"
	state.Key, state.ExpiryHeight, state.SetHeight = testKey[:], 500, 1
	state.SpendCap, state.Spent = spendCap, "0"

	est := quotaest.New(config.QuotaEstimateConfig{
		Enabled:             enabled,
		DefaultOutputTokens: 512,
		MinOutputTokens:     64,
		SafetyFactorBps:     12500,
		WindowSamples:       32,
	})
	f := &precheckFixture{chain: &fakeChain{state: state, found: true, height: 100}, store: store}
	var err error
	if f.ledger, err = NewLedger(f.store); err != nil {
		t.Fatal(err)
	}
	f.cache, err = NewSessionCache(SessionCacheConfig{
		Read: f.chain.read, LatestHeight: f.chain.latest, Tracker: f.chain, Ledger: f.ledger,
		Background: func(fn func()) { fn() },
	})
	if err != nil {
		t.Fatal(err)
	}
	var feeEst FeeEstimator
	if est != nil {
		feeEst = est
	}
	params := Params{OrderFreshnessMarginBlocks: 5, BuilderMaxInflightPerSession: 16, MaxPendingPerSession: 16}
	if f.p, err = NewPrechecker(PrecheckConfig{
		Builder: "builder", Params: params, Sessions: f.cache, Ledger: f.ledger, Estimator: feeEst,
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, _, err := f.cache.Lookup(ctx, testSession); err != nil {
		t.Fatal(err)
	}
	f.cache.SessionStreamUp(testSession)
	if _, _, err := f.cache.Lookup(ctx, testSession); err != nil {
		t.Fatal(err)
	}
	return f, est
}

func newEstimatedFixture(t testing.TB, balance, spendCap string, enabled bool) (*precheckFixture, *quotaest.Estimator) {
	return newEstimatedFixtureWithStore(t, kv.NewMemStore(), balance, spendCap, enabled)
}

func highCeilingOrder(seq, maxFee, txReserve, maxTokens uint64, withSessionKey bool) Order {
	o := Order{
		SessionID:            testSession,
		Sequence:             seq,
		TaskID:               fmt.Sprintf("task-%d", seq),
		TaskHash:             fmt.Sprintf("hash-%d", seq),
		User:                 "owner",
		MaxFee:               maxFee,
		ModelID:              "7777777777777777777777777777777777777777777777777777777777777777",
		ProfileVersion:       1,
		TaskType:             sharedv1.TaskType_TASK_TYPE_CHAT,
		MaxOutputTokens:      maxTokens,
		TxFeeReserve:         txReserve,
		EarliestSubmitHeight: 100,
		ExpireHeight:         200,
		SessionAnchorHeight:  50,
	}
	if withSessionKey {
		k := testKey
		o.SessionKey = &k
	}
	return o
}

// Default config (QuotaEstimate.Enabled == false) reserves 100% full MaxFee matching on-chain
// admission; experimental estimated mode (Enabled == true, gated on chain task C7) reserves
// proportional estimated fees.
func TestEstimatedSessionReservationDefaultOffAndExperimentalEnabled(t *testing.T) {
	ctx := context.Background()

	// 1. Default full MaxFee mode (Enabled=false): Balance=5000, MaxFee=2000 admits exactly 2 orders
	// and rejects the 3rd, preventing unrecorded orders from failing on chain with SESSION_BALANCE_INSUFFICIENT.
	defCfg := config.Load().Dispatch
	if defCfg.QuotaEstimate.Enabled {
		t.Fatal("QuotaEstimate.Enabled must default to false until chain task C7 lands")
	}
	defFixture, defEst := newEstimatedFixture(t, "5000", "5000", defCfg.QuotaEstimate.Enabled)
	if defEst != nil {
		t.Fatal("default QuotaEstimateConfig must produce nil estimator")
	}
	admittedDefault := 0
	for seq := uint64(5); seq < 13; seq++ {
		if _, err := defFixture.p.Reserve(ctx, highCeilingOrder(seq, 2000, 10, 16384, true)); err != nil {
			if !errors.Is(err, ErrSessionBalanceInsufficient) && !errors.Is(err, registeredkey.ErrSpendCapExceeded) {
				t.Fatalf("unexpected default-mode error at seq %d: %v", seq, err)
			}
			break
		}
		admittedDefault++
	}
	if admittedDefault != 2 {
		t.Fatalf("default full-MaxFee admitted %d orders, want 2", admittedDefault)
	}
	if e5, ok := defFixture.ledger.Get(testSession, 5); !ok || e5.FeeEstimated || e5.effectiveReservedFee() != 2000 {
		t.Fatalf("default entry 5 = %+v, want full MaxFee 2000", e5)
	}

	// 2. Experimental estimated mode (Enabled=true): reserves estimated 512 tokens -> ReservedFee=73.
	f, _ := newEstimatedFixture(t, "5000", "5000", true)
	for seq := uint64(5); seq < 13; seq++ {
		if _, err := f.p.Reserve(ctx, highCeilingOrder(seq, 2000, 10, 16384, true)); err != nil {
			t.Fatalf("estimated mode rejected seq %d of 8 concurrent orders: %v", seq, err)
		}
	}
	e5, ok := f.ledger.Get(testSession, 5)
	if !ok || !e5.FeeEstimated || e5.ReservedFee >= e5.MaxFee || e5.ReservedTokens != 512 {
		t.Fatalf("entry 5 reservation = %+v", e5)
	}
}

// Even with estimation enabled, an order whose own MaxFee exceeds on-chain available balance or
// registered-key SpendCap is rejected immediately (fail-closed single-order chain floor), and
// cumulative estimated reservations exceeding Balance or SpendCap are also rejected.
func TestEstimatedSessionReservationEnforcesSingleOrderAndCumulativeCaps(t *testing.T) {
	ctx := context.Background()

	f, _ := newEstimatedFixture(t, "5000", "10000", true)
	if _, err := f.p.Reserve(ctx, highCeilingOrder(5, 5001, 10, 16384, false)); !errors.Is(err, ErrSessionBalanceInsufficient) {
		t.Fatalf("single order above session balance: got %v, want ErrSessionBalanceInsufficient", err)
	}

	fKey, _ := newEstimatedFixture(t, "10000", "2000", true)
	if _, err := fKey.p.Reserve(ctx, highCeilingOrder(5, 2001, 10, 16384, true)); !errors.Is(err, registeredkey.ErrSpendCapExceeded) {
		t.Fatalf("single order above key spend cap: got %v, want ErrSpendCapExceeded", err)
	}

	fTight, _ := newEstimatedFixture(t, "300", "300", true)
	if _, err := fTight.p.Reserve(ctx, highCeilingOrder(5, 250, 10, 1024, true)); err != nil {
		t.Fatalf("order 5: %v", err)
	}
	if _, err := fTight.p.Reserve(ctx, highCeilingOrder(6, 250, 10, 1024, true)); err != nil {
		t.Fatalf("order 6: %v", err)
	}
	if _, err := fTight.p.Reserve(ctx, highCeilingOrder(7, 250, 10, 1024, true)); !errors.Is(err, registeredkey.ErrSpendCapExceeded) {
		t.Fatalf("order 7 past cumulative estimated spend cap: got %v, want ErrSpendCapExceeded", err)
	}
}

// ObserveStreamTokens coalesces KV writes by StreamReconcileTokenStep (128 tokens) so 1-byte
// streaming frames do not serialize and write KV on every single token.
func TestEstimatedSessionStreamRatchetCoalescingAndReceiptReconciliation(t *testing.T) {
	ctx := context.Background()
	cs := &countingStore{Store: kv.NewMemStore()}
	f, _ := newEstimatedFixtureWithStore(t, cs, "1000", "10000", true)
	f.reserve(t, highCeilingOrder(5, 960, 0, 9600, false)) // initial ReservedTokens=512, ReservedFee=52

	// Lower stream token progress (100 < 512) never shrinks an active reservation mid-stream.
	writesBefore := cs.writes.Load()
	f.ledger.ObserveStreamTokens(testSession, "task-5", 100)
	if e, _ := f.ledger.Get(testSession, 5); e.ReservedFee != 52 || cs.writes.Load() != writesBefore {
		t.Fatalf("mid-stream below estimate changed ReservedFee to %d or wrote KV", e.ReservedFee)
	}

	// Simulate 256 single-token frames from 513..768: with StreamReconcileTokenStep=128, only 2 KV
	// writes occur (at 640 and 768) instead of 256 writes!
	writesBefore = cs.writes.Load()
	for tok := uint64(513); tok <= 768; tok++ {
		f.ledger.ObserveStreamTokens(testSession, "task-5", tok)
	}
	if gotWrites := cs.writes.Load() - writesBefore; gotWrites != 2 {
		t.Fatalf("256 1-token frames past estimate wrote KV %d times, want 2 (128-token step coalescing)", gotWrites)
	}

	// Reaching near max tokens ratchets ReservedFee to 955, blocking over-admission.
	f.ledger.ObserveStreamTokens(testSession, "task-5", 9550)
	if e, _ := f.ledger.Get(testSession, 5); e.ReservedFee != 955 {
		t.Fatalf("ratcheted ReservedFee = %d, want 955", e.ReservedFee)
	}
	if _, err := f.p.Reserve(ctx, highCeilingOrder(6, 960, 0, 9600, false)); !errors.Is(err, ErrSessionBalanceInsufficient) {
		t.Fatalf("expected ratcheted stream reservation to block over-admission, got %v", err)
	}

	// ReconcileOrderTokens adjusts ReservedFee to exact usage; once MarkRecorded runs, full MaxFee
	// (960) is counted until SessionCache refreshes past seq 5.
	f.ledger.ReconcileOrderTokens(testSession, "task-5", 100)
	if _, err := f.p.Reserve(ctx, highCeilingOrder(6, 960, 0, 9600, false)); err != nil {
		t.Fatalf("order 6 after receipt reconciliation failed: %v", err)
	}
	if err := f.ledger.MarkRecorded(testSession, 5); err != nil {
		t.Fatal(err)
	}
	if _, err := f.p.Reserve(ctx, highCeilingOrder(7, 960, 0, 9600, false)); !errors.Is(err, ErrSessionBalanceInsufficient) {
		t.Fatalf("after MarkRecorded full MaxFee alignment: got %v, want ErrSessionBalanceInsufficient", err)
	}
}

func TestLedgerUnrecordedBefore(t *testing.T) {
	f, _ := newEstimatedFixture(t, "50000", "50000", false)
	for seq := uint64(5); seq <= 8; seq++ {
		f.reserve(t, highCeilingOrder(seq, 100, 0, 256, false))
	}
	if err := f.ledger.MarkRecorded(testSession, 5); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.MarkAccepted(testSession, 7); err != nil {
		t.Fatal(err)
	}
	// Seq 5 is RECORDED, seq 6 is DISPATCHING, seq 7 is ACCEPTED: UnrecordedBefore(8) must return [6, 7].
	got := f.ledger.UnrecordedBefore(testSession, 8)
	if !reflect.DeepEqual(got, []uint64{6, 7}) {
		t.Fatalf("UnrecordedBefore(8) = %v, want [6 7]", got)
	}
}
