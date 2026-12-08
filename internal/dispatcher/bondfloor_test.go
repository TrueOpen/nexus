package dispatcher

import (
	"context"
	"reflect"
	"testing"

	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/workerquota"
)

// fixedBondFloor answers the bond floor question from a table of effective bonds.
type fixedBondFloor struct {
	floor   uint64
	bonds   map[string]uint64
	unknown map[string]bool
	asked   []string
}

func (f *fixedBondFloor) BelowFloor(_ context.Context, operator string, _ []byte, _ uint32) (bool, bool, uint64, uint64) {
	f.asked = append(f.asked, operator)
	if f.unknown[operator] {
		return false, false, 0, 0
	}
	return f.bonds[operator] < f.floor, true, f.bonds[operator], f.floor
}

// A member whose effective bond is below the Worker bond floor of the order's resource tier gets
// a ticket that times out unsent and the walk goes on: the chain would refuse its dispatch record.
// It holds no quota, and the skip is not a reject of the Worker.
func TestMemberBelowTheBondFloorIsSkippedUnsent(t *testing.T) {
	e, src := quotaEnv(t)
	floor := &fixedBondFloor{floor: 1000, bonds: map[string]uint64{op7: 999, op1: 1000, op3: 5000}}
	e.d.cfg.BondFloor = floor
	src.facts[op7] = enforcedQuota(5000)
	src.facts[op1] = enforcedQuota(5000)
	s := e.session(0xaa, 0)
	e.dispatch(e.order(s, 0, 1)) // drawn op7, op1, op3
	operator, _, _ := e.lastOffer()
	if operator != op1 {
		t.Fatalf("offered to %s, want op1 (op7 is below the floor, op1 is exactly at it)", operator)
	}
	if got := skips(e); !reflect.DeepEqual(got, map[string]uint64{opsmetrics.SkipWorkerBondFloor: 1}) {
		t.Fatalf("skips = %v, want one worker_bond_floor", got)
	}
	if w := e.metrics.Snapshot().Workers[op7]; w.Unsent != 1 || w.Received != 0 || w.Rejected != 0 || w.Timeouts != 0 {
		t.Fatalf("outcomes of the member below the floor = %+v, want one unsent ticket only", w)
	}
	for _, c := range e.handraises.outcomeCalls() {
		if c.operator == op7 {
			t.Fatalf("the skipped ticket fed the member's reject rate: %+v", c)
		}
	}
	// The member below the floor holds no quota: only op1's ticket does.
	for _, view := range e.d.cfg.Quota.(*workerquota.Ledger).Snapshot() {
		if view.Operator == op7 && view.LocalReserved != 0 {
			t.Fatalf("the member below the floor holds quota: %+v", view)
		}
	}
}

// When the chain's floor or a member's bond cannot be read the member gets no ticket (the rule
// fails closed: a record the chain refuses fails the user's order) and the walk goes on. The skip
// is named, holds no quota and is not a reject of the Worker.
func TestUnreadableBondFloorOffersNoTicket(t *testing.T) {
	e, _ := quotaEnv(t)
	floor := &fixedBondFloor{floor: 1000, bonds: map[string]uint64{op1: 5000, op3: 5000}, unknown: map[string]bool{op7: true}}
	e.d.cfg.BondFloor = floor
	s := e.session(0xaa, 0)
	e.dispatch(e.order(s, 0, 1)) // drawn op7 (bond unknown), op1, op3
	if operator, _, _ := e.lastOffer(); operator != op1 {
		t.Fatalf("offered to %s, want op1 (op7's bond is not known)", operator)
	}
	if got := skips(e); !reflect.DeepEqual(got, map[string]uint64{opsmetrics.SkipWorkerBondUnknown: 1}) {
		t.Fatalf("skips = %v, want one worker_bond_unknown", got)
	}
	if w := e.metrics.Snapshot().Workers[op7]; w.Unsent != 1 || w.Received != 0 || w.Rejected != 0 {
		t.Fatalf("outcomes of the unknown member = %+v, want one unsent ticket only", w)
	}
	for _, view := range e.d.cfg.Quota.(*workerquota.Ledger).Snapshot() {
		if view.Operator == op7 && view.LocalReserved != 0 {
			t.Fatalf("the unknown member holds quota: %+v", view)
		}
	}
}

// A ticket that was never offered because of a chain rule on the Worker is told apart from one
// whose member could not be reached: the attempt keeps the reason, and the failure summary a user
// gets names it instead of counting the member as unreachable.
func TestSkipSummaryNamesTheChainRuleThatSkippedAMember(t *testing.T) {
	e, src := quotaEnv(t)
	e.d.cfg.BondFloor = &fixedBondFloor{floor: 1000, bonds: map[string]uint64{op7: 999, op1: 5000, op3: 5000}}
	src.facts[op1] = workerquota.Facts{Paused: true, PauseReasons: workerquota.PauseLateSubmission}
	s := e.session(0xaa, 0)
	e.dispatch(e.order(s, 0, 1)) // drawn op7 (below the floor), op1 (paused), op3
	if operator, _, _ := e.lastOffer(); operator != op3 {
		t.Fatalf("offered to %s, want op3", operator)
	}
	_, st := e.phaseOf(s, 0)
	attempts := st.Rounds[0].Attempts
	if len(attempts) != 3 || attempts[0].Skip != opsmetrics.SkipWorkerBondFloor || attempts[1].Skip != opsmetrics.SkipWorkerPaused || attempts[2].Skip != "" {
		t.Fatalf("skip reasons of the attempts = %q, %q, %q", attempts[0].Skip, attempts[1].Skip, attempts[2].Skip)
	}
	if got, want := st.skipSummary(), "attempts: 0 timed out, 0 unreachable, 0 rejected, 1 paused on chain, 1 below the Worker bond floor"; got != want {
		t.Fatalf("summary = %q, want %q", got, want)
	}

	// The summary of an order no chain rule touched reads as before, and an unsent attempt stored
	// without a reason counts as unreachable.
	plain := &orderState{Rounds: []roundState{{Attempts: []attemptState{
		{Outcome: outcomeTimeout, Sent: true}, {Outcome: outcomeTimeout}, {Outcome: outcomeTimeout, Skip: opsmetrics.SkipUnreachable},
		{Outcome: outcomeTimeout, Skip: opsmetrics.SkipWorkerQuota}, {Outcome: outcomeRejected, Sent: true},
	}}}}
	if got, want := plain.skipSummary(), "attempts: 1 timed out, 2 unreachable, 1 rejected, 1 without order quota"; got != want {
		t.Fatalf("summary = %q, want %q", got, want)
	}
}
