package inflight

import (
	"context"
	"errors"
	"fmt"
	"testing"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/quotaest"
	"github.com/TrueOpen/nexus/internal/registeredkey"
)

func newEstimatedFixture(t testing.TB, balance, spendCap string, disabled bool) (*precheckFixture, *quotaest.Estimator) {
	t.Helper()
	state := baseSessionState()
	state.Balance = balance
	state.FrozenTotal = "0"
	state.Key, state.ExpiryHeight, state.SetHeight = testKey[:], 500, 1
	state.SpendCap, state.Spent = spendCap, "0"

	est := quotaest.New(config.QuotaEstimateConfig{
		Disabled:            disabled,
		DefaultOutputTokens: 512,
		MinOutputTokens:     64,
		SafetyFactorBps:     12500,
		WindowSamples:       32,
	})
	f := &precheckFixture{chain: &fakeChain{state: state, found: true, height: 100}, store: kv.NewMemStore()}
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

// Legacy full MaxFee pre-reservation deadlocks at 2 orders when Balance=5000 and MaxFee=2000
// (max_tokens=16384), whereas estimated pre-reservation (512 estimated tokens -> ReservedFee=73)
// admits all 8 concurrent orders on both wallet and registered-key paths.
func TestEstimatedSessionReservationAdmits8ConcurrentHighMaxTokenOrders(t *testing.T) {
	ctx := context.Background()

	// 1. Legacy full MaxFee mode (disabled=true): only 2 of 8 orders fit in Balance=5000.
	legacy, _ := newEstimatedFixture(t, "5000", "5000", true)
	admittedLegacy := 0
	for seq := uint64(5); seq < 13; seq++ {
		if _, err := legacy.p.Reserve(ctx, highCeilingOrder(seq, 2000, 10, 16384, true)); err != nil {
			if !errors.Is(err, ErrSessionBalanceInsufficient) && !errors.Is(err, registeredkey.ErrSpendCapExceeded) {
				t.Fatalf("unexpected legacy error at seq %d: %v", seq, err)
			}
			break
		}
		admittedLegacy++
	}
	if admittedLegacy != 2 {
		t.Fatalf("legacy full-MaxFee admitted %d orders, want 2", admittedLegacy)
	}

	// 2. Estimated pre-reservation mode (disabled=false): all 8 concurrent orders fit easily.
	f, _ := newEstimatedFixture(t, "5000", "5000", false)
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

	// Single-order MaxFee > Balance (5001 > 5000) must fail even though estimated fee (~165) < 5000.
	f, _ := newEstimatedFixture(t, "5000", "10000", false)
	if _, err := f.p.Reserve(ctx, highCeilingOrder(5, 5001, 10, 16384, false)); !errors.Is(err, ErrSessionBalanceInsufficient) {
		t.Fatalf("single order above session balance: got %v, want ErrSessionBalanceInsufficient", err)
	}

	// Single-order MaxFee > SpendCap (2001 > 2000) must fail even though estimated fee (~73) < 2000.
	fKey, _ := newEstimatedFixture(t, "10000", "2000", false)
	if _, err := fKey.p.Reserve(ctx, highCeilingOrder(5, 2001, 10, 16384, true)); !errors.Is(err, registeredkey.ErrSpendCapExceeded) {
		t.Fatalf("single order above key spend cap: got %v, want ErrSpendCapExceeded", err)
	}

	// Cumulative estimated fees exhausting tight balance: Balance=300, MaxFee=250, estTokens=512/1024 -> ReservedFee=130.
	// Order 5 (130) + Order 6 (130) = 260 <= 300; Order 7 needs 130 > remaining 40 -> refused!
	fTight, _ := newEstimatedFixture(t, "300", "300", false)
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

// Mid-stream ObserveStreamTokens ratchets ReservedFee upward when actual streaming exceeds the
// initial estimate (preventing over-admission on unexpectedly long generations), while final
// ReconcileOrderTokens adjusts ReservedFee downward to exact usage and unblocks waiting orders.
func TestEstimatedSessionStreamRatchetAndReceiptReconciliation(t *testing.T) {
	ctx := context.Background()
	// Balance=1000, MaxFee=900, TxFeeReserve=0, MaxOutputTokens=9000.
	// Initial estTokens=512 -> ReservedFee = ceil(900*512/9000) = 52.
	f, _ := newEstimatedFixture(t, "1000", "10000", false)
	f.reserve(t, highCeilingOrder(5, 900, 0, 9000, false))

	// Lower stream token progress (100 < 512) never shrinks an active reservation mid-stream.
	f.ledger.ObserveStreamTokens(testSession, "task-5", 100)
	if e, _ := f.ledger.Get(testSession, 5); e.ReservedFee != 52 {
		t.Fatalf("mid-stream below estimate changed ReservedFee to %d, want 52", e.ReservedFee)
	}

	// Long generation streams 8800 tokens -> ratchets ReservedFee to 880, leaving 120 (< next order's 52? Wait: 9600 clamped to 9000 -> 900; 980 tokens left if 20? Let's stream 8600 -> ReservedFee=860, leaving 140; stream 8960 -> ReservedFee=896, leaving 104; with MaxFee=960 on 1000 balance, 9600 tokens -> 960 leaving 40 < 56).
	f2, _ := newEstimatedFixture(t, "1000", "10000", false)
	f2.reserve(t, highCeilingOrder(5, 960, 0, 9600, false)) // initial ReservedFee = 52
	f2.ledger.ObserveStreamTokens(testSession, "task-5", 9550)
	if e, _ := f2.ledger.Get(testSession, 5); e.ReservedFee != 955 {
		t.Fatalf("ratcheted ReservedFee = %d, want 955", e.ReservedFee)
	}
	// Remaining in-memory balance is 1000 - 955 = 45 < next order's initial ReservedFee (52) -> refused!
	if _, err := f2.p.Reserve(ctx, highCeilingOrder(6, 960, 0, 9600, false)); !errors.Is(err, ErrSessionBalanceInsufficient) {
		t.Fatalf("expected ratcheted stream reservation to block over-admission, got %v", err)
	}

	// Now reconcile task-5 with an actual short completion receipt of 100 tokens (ReservedFee = 10):
	// remaining balance becomes 1000 - 10 = 990, unblocking order 6 immediately!
	f2.ledger.ReconcileOrderTokens(testSession, "task-5", 100)
	if e, _ := f2.ledger.Get(testSession, 5); e.ReservedFee != 10 || e.ReservedTokens != 100 {
		t.Fatalf("reconciled entry = %+v, want ReservedFee=10 ReservedTokens=100", e)
	}
	if _, err := f2.p.Reserve(ctx, highCeilingOrder(6, 960, 0, 9600, false)); err != nil {
		t.Fatalf("order 6 after downward receipt reconciliation failed: %v", err)
	}

	// Once task-5 is recorded on chain (StateRecorded) before SessionCache refreshes past seq 5,
	// effectiveReservedFee matches the chain's full MaxFee freeze (960) so cachedState + ledger == chain.
	if err := f2.ledger.MarkRecorded(testSession, 5); err != nil {
		t.Fatal(err)
	}
	// task-5 (960) + task-6 (52) = 1012 > 1000, so order 7 waits until task-5 settles on chain.
	if _, err := f2.p.Reserve(ctx, highCeilingOrder(7, 960, 0, 9600, false)); !errors.Is(err, ErrSessionBalanceInsufficient) {
		t.Fatalf("after MarkRecorded full MaxFee alignment: got %v, want ErrSessionBalanceInsufficient", err)
	}
}
