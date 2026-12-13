package inflight

import (
	"context"
	"errors"
	"testing"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/kv"
)

// TestTC601PrecheckPendingWithdrawalAndCrossRestartResync verifies C6 §1 & §3.1:
//   - When EventSessionWithdrawRequested arrives at height 100 (AMOUNT = 800 on Balance = 1000),
//     any subsequent order C exceeding remaining available funds (200) is immediately rejected
//     by Nexus precheck, while pre-withdrawal in-flight order A stays accounted for;
//   - Across a Nexus restart where an AMOUNT or CLOSE withdrawal was requested while Nexus was
//     offline, ResyncLedgerSessions + VerifyWithdrawalSnapshot synchronously reconciles and
//     validates on-chain StreamState before precheck admits new pre-record orders;
//   - With VerifyWithdrawalSnapshot == false (baseline default), existing behavior is unchanged.
func TestTC601PrecheckPendingWithdrawalAndCrossRestartResync(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, func(s *chaincli.SessionState) {
		s.Balance = "1000"
		s.FrozenTotal = "0"
		s.PendingWithdrawKind = taskv1.SessionWithdrawKindV1_SESSION_WITHDRAW_KIND_V1_NONE
		s.PendingWithdrawAmount = "0"
		s.PendingWithdrawEffectiveHeight = 0
		s.SpendCap = "0"
		s.Spent = "0"
	})

	// 1. Order A (seq 5, MaxFee = 400) arrives at height 98 (head 100, freshness margin 5) and is admitted + reserved in flight.
	ordA := order(5)
	ordA.MaxFee = 400
	ordA.EarliestSubmitHeight = 98
	resA, err := f.p.Reserve(ctx, ordA)
	if err != nil {
		t.Fatalf("Order A precheck Reserve: %v", err)
	}
	if err := f.p.Commit(resA.Reservation); err != nil {
		t.Fatalf("Order A precheck Commit: %v", err)
	}

	// 2. At height 101 user requests withdrawal of 800 (effective height 201).
	f.chain.set(func(s *chaincli.SessionState) {
		s.PendingWithdrawKind = taskv1.SessionWithdrawKindV1_SESSION_WITHDRAW_KIND_V1_AMOUNT
		s.PendingWithdrawAmount = "800"
		s.PendingWithdrawEffectiveHeight = 201
	})
	f.chain.mu.Lock()
	f.chain.height = 101
	f.chain.mu.Unlock()
	if err := f.cache.HandleChainEvent(chaincli.ChainEvent{
		Height:    101,
		SessionID: testSession,
		Typed: chaincli.SessionWithdrawRequested{
			SessionID:       testSession,
			Kind:            taskv1.SessionWithdrawKindV1_SESSION_WITHDRAW_KIND_V1_AMOUNT,
			Amount:          "800",
			EffectiveHeight: 201,
		},
	}); err != nil {
		t.Fatalf("HandleChainEvent(SessionWithdrawRequested): %v", err)
	}

	// 3. Order C (seq 6, MaxFee = 300) arrives after Nexus processed the withdrawal event:
	// rawAvailable = 1000 - 0 - 800 = 200 < 300 -> immediately refused with ErrSessionBalanceInsufficient!
	ordC := order(6)
	ordC.MaxFee = 300
	ordC.EarliestSubmitHeight = 101
	if _, err := f.p.Check(ctx, ordC); !errors.Is(err, ErrSessionBalanceInsufficient) {
		t.Fatalf("expected ErrSessionBalanceInsufficient for Order C after pending withdrawal, got %v", err)
	}

	// 4. Simulate Nexus restart while another session withdrawal changed on chain to CLOSE.
	f.chain.set(func(s *chaincli.SessionState) {
		s.PendingWithdrawKind = taskv1.SessionWithdrawKindV1_SESSION_WITHDRAW_KIND_V1_CLOSE
		s.PendingWithdrawAmount = "0"
		s.PendingWithdrawEffectiveHeight = 205
	})
	restartedLedger, err := NewLedger(f.store)
	if err != nil {
		t.Fatalf("NewLedger on restart: %v", err)
	}
	restartedCache, err := NewSessionCache(SessionCacheConfig{
		Read:                     f.chain.read,
		LatestHeight:             f.chain.latest,
		Ledger:                   restartedLedger,
		VerifyWithdrawalSnapshot: true,
		Background:               func(fn func()) { fn() },
	})
	if err != nil {
		t.Fatalf("NewSessionCache on restart: %v", err)
	}
	if err := restartedCache.ResyncLedgerSessions(ctx); err != nil {
		t.Fatalf("ResyncLedgerSessions: %v", err)
	}
	restartedPrecheck, err := NewPrechecker(PrecheckConfig{
		Builder: "builder", Params: testParams, Sessions: restartedCache, Ledger: restartedLedger,
	})
	if err != nil {
		t.Fatalf("NewPrechecker on restart: %v", err)
	}
	ordD := order(6)
	ordD.MaxFee = 50
	ordD.EarliestSubmitHeight = 101
	if _, err := restartedPrecheck.Check(ctx, ordD); !errors.Is(err, ErrSessionClosing) {
		t.Fatalf("expected ErrSessionClosing after restart resync of CLOSE withdrawal, got %v", err)
	}
}

func TestValidateSessionWithdrawalSnapshotInvariants(t *testing.T) {
	good := baseSessionState()
	good.PendingWithdrawKind = taskv1.SessionWithdrawKindV1_SESSION_WITHDRAW_KIND_V1_NONE
	good.PendingWithdrawAmount = "0"
	good.PendingWithdrawEffectiveHeight = 0
	if err := ValidateSessionWithdrawalSnapshot(good); err != nil {
		t.Fatalf("expected valid NONE snapshot, got %v", err)
	}

	goodAmt := good
	goodAmt.PendingWithdrawKind = taskv1.SessionWithdrawKindV1_SESSION_WITHDRAW_KIND_V1_AMOUNT
	goodAmt.PendingWithdrawAmount = "500"
	goodAmt.PendingWithdrawEffectiveHeight = 220
	if err := ValidateSessionWithdrawalSnapshot(goodAmt); err != nil {
		t.Fatalf("expected valid AMOUNT snapshot, got %v", err)
	}

	// Negative 1: frozen_total > balance.
	badFrozen := good
	badFrozen.FrozenTotal = "1001"
	if err := ValidateSessionWithdrawalSnapshot(badFrozen); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable for frozen > balance, got %v", err)
	}

	// Negative 2: AMOUNT kind with zero amount or zero effective height.
	badAmt := goodAmt
	badAmt.PendingWithdrawAmount = "0"
	if err := ValidateSessionWithdrawalSnapshot(badAmt); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable for AMOUNT with zero amount, got %v", err)
	}

	// Negative 3: NONE kind carrying non-zero pending_withdraw_amount.
	badNone := good
	badNone.PendingWithdrawAmount = "250"
	if err := ValidateSessionWithdrawalSnapshot(badNone); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected ErrUnavailable for NONE carrying pending amount, got %v", err)
	}

	// Verify baseline parity: VerifyWithdrawalSnapshot == false (default) does not fail Lookup on legacy mock state.
	chain := &fakeChain{state: badNone, found: true, height: 100}
	ledger, _ := NewLedger(kv.NewMemStore())
	defaultCache, err := NewSessionCache(SessionCacheConfig{
		Read: chain.read, LatestHeight: chain.latest, Ledger: ledger,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := defaultCache.Lookup(context.Background(), "sess-baseline"); err != nil {
		t.Fatalf("default VerifyWithdrawalSnapshot=false must keep baseline behavior, got %v", err)
	}
}
