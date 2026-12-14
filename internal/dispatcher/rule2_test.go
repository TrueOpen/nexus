package dispatcher

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
	"github.com/TrueOpen/nexus/internal/ops"
	"github.com/TrueOpen/nexus/internal/workerquota"
)

type rule2Pricing uint32

func (p rule2Pricing) VerifyRatioBps(context.Context, []byte, uint32) (uint32, error) {
	return uint32(p), nil
}

type fixedLiability struct {
	allow map[string]bool
}

func (f *fixedLiability) CanTakeOrder(_ context.Context, operator string, _ bool, _ uint64) bool {
	if f == nil || f.allow == nil {
		return true
	}
	v, ok := f.allow[operator]
	if !ok {
		return true
	}
	return v
}

// Reject reason from DispatchRejectV1 (including LIABILITY_EXHAUSTED) is copied onto
// DispatchAttemptV1.reject_reason, and an UNSPECIFIED reject reason is refused as ErrAnswerInvalid.
func TestRejectReasonCopiedIntoRecordAndValidated(t *testing.T) {
	e := newEnv(t)
	s := e.session(0xaa, 0)
	e.dispatch(e.order(s, 0, 1))

	// Invalid UNSPECIFIED reject reason must be rejected by HandleDispatchReject.
	_, ticket, hash := e.lastOffer()
	bad, from := e.rejectMsg(ticket, hash)
	bad.RejectReason = taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_UNSPECIFIED
	if err := e.d.HandleDispatchReject(context.Background(), from, bad); !errors.Is(err, ErrAnswerInvalid) {
		t.Fatalf("unspecified reject reason err = %v, want ErrAnswerInvalid", err)
	}

	// Valid LIABILITY_EXHAUSTED reject advances walk and records the exact reason.
	e.rejectReason = taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_LIABILITY_EXHAUSTED
	e.reject()
	e.rejectReason = 0
	e.accept()
	rec := checkRecordable(t, e, e.onlyBundle(), testBound)
	attempts := rec.GetRounds()[0].GetAttempts()
	if len(attempts) != 2 {
		t.Fatalf("attempts = %d, want 2", len(attempts))
	}
	if attempts[0].GetRejectReason() != taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_LIABILITY_EXHAUSTED {
		t.Fatalf("attempt 0 reject_reason = %v, want LIABILITY_EXHAUSTED", attempts[0].GetRejectReason())
	}
	if attempts[1].GetRejectReason() != taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_UNSPECIFIED {
		t.Fatalf("accepted attempt reject_reason = %v, want UNSPECIFIED", attempts[1].GetRejectReason())
	}
}

// Timeout wait uses RTT + accept_timeout_margin_ms and writes the actual wait in milliseconds into
// DispatchAttemptV1.timeout_tier_or_zero.
func TestAcceptTimeoutMarginAndActualWaitRecorded(t *testing.T) {
	e := newEnv(t)
	e.d.cfg.Dispatch.AcceptTimeoutMarginMs = 500
	e.d.cfg.Dispatch.BuilderRTTAdmitMs = 300
	e.streams.rtt[op7] = 45 * time.Millisecond  // 45 + 500 = 545 ms
	e.streams.rtt[op1] = 120 * time.Millisecond // 120 + 500 = 620 ms
	s := e.session(0xaa, 0)
	e.dispatch(e.order(s, 0, 1))
	_, first, _ := e.lastOffer()
	if got, want := first.GetAcceptDeadlineMs(), uint64(e.clock.Now().UnixMilli())+545; got != want {
		t.Fatalf("first deadline = %d, want %d", got, want)
	}
	e.clock.advance(545 * time.Millisecond)
	_, second, _ := e.lastOffer()
	if got, want := second.GetAcceptDeadlineMs(), uint64(e.clock.Now().UnixMilli())+620; got != want {
		t.Fatalf("second deadline = %d, want %d", got, want)
	}
	e.clock.advance(620 * time.Millisecond)
	e.accept()
	rec := checkRecordable(t, e, e.onlyBundle(), testBound)
	attempts := rec.GetRounds()[0].GetAttempts()
	if attempts[0].GetTimeoutTierOrZero() != 545 || attempts[1].GetTimeoutTierOrZero() != 620 {
		t.Fatalf("timeout waits = %d, %d; want 545, 620", attempts[0].GetTimeoutTierOrZero(), attempts[1].GetTimeoutTierOrZero())
	}
}

// Local free slots drop immediately when a ticket is dispatched, stay consumed on accept, and
// restore when a dispatched ticket is rejected or times out.
func TestLocalFreeSlotsDecrementImmediatelyOnDispatch(t *testing.T) {
	e := newEnv(t)
	e.handraises.setRoot(0xd1, 1, op1, op3, op7)
	s := e.session(0xaa, 0)
	e.dispatch(e.order(s, 0, 1))
	if free := e.d.slots.free(op7, e.handraises.current[op7], e.clock.Now()); free != 0 {
		t.Fatalf("free slots immediately after dispatch = %d, want 0", free)
	}
	// Rejecting releases op7's local slot so it is not permanently depleted until next heartbeat.
	e.reject()
	if free := e.d.slots.free(op7, e.handraises.current[op7], e.clock.Now()); free != 1 {
		t.Fatalf("free slots after reject = %d, want 1", free)
	}
}

// When Pricing is nil (exact order value unknown), stakeless pre-dispatch filtering fails open:
// bonded members are not falsely omitted by LiabilityFilter or pushed out of pass 1.
func TestStakelessUnknownOrderValueFailsOpen(t *testing.T) {
	e := newEnv(t)
	ep := dispatchdraw.Epoch{Number: 1, ReferenceHeight: 100, SnapshotID: fill32(0x34), WeightRuleVersion: 2, StakelessAdmission: true}
	members := []dispatch.RosterMember{
		{Slot: 7, SlotVersion: 1, OperatorAddress: op7, CandidateWeight: 30},
		{Slot: 3, SlotVersion: 1, OperatorAddress: op3, CandidateWeight: 50},
	}
	e.drawer.epoch = ep
	e.drawer.pool = dispatchdraw.NewPoolWithStaked(ep, testProfile, members, map[uint32]bool{7: true, 3: false})
	e.drawer.drawn = members
	e.d.cfg.Pricing = nil
	e.d.cfg.Liability = &fixedLiability{allow: map[string]bool{op7: false, op3: true}}
	s := e.session(0xac, 0)
	e.dispatch(e.order(s, 0, 1))
	if op, ticket, _ := e.lastOffer(); op != op7 || ticket.GetRank() != 0 {
		t.Fatalf("unknown order_value offer = (%s, rank=%d), want bonded op7 at rank 0", op, ticket.GetRank())
	}
}

// Under stakeless admission, exhausting pass 1 (cursor == len(members), pass == 1) does not mark
// the sequence epoch-exhausted on retry because pass 2/3 still remain.
func TestStakelessRetryNotBlockedBeforePass3(t *testing.T) {
	e := newEnv(t)
	ep := dispatchdraw.Epoch{Number: 1, ReferenceHeight: 100, SnapshotID: fill32(0x35), WeightRuleVersion: 2, StakelessAdmission: true}
	members := []dispatch.RosterMember{
		{Slot: 7, SlotVersion: 1, OperatorAddress: op7, CandidateWeight: 30},
		{Slot: 1, SlotVersion: 1, OperatorAddress: op1, CandidateWeight: 20},
	}
	e.drawer.epoch = ep
	e.drawer.pool = dispatchdraw.NewPoolWithStaked(ep, testProfile, members, map[uint32]bool{7: true, 1: true})
	e.drawer.drawn = members
	e.d.cfg.Pricing = rule2Pricing(1000)
	e.orderTerms = func(o *taskv1.TaskOrderV3) {
		o.GenerationParams = &taskv1.GenerationParamsV1{MaxOutputTokens: 1000}
		o.PriceBid = &sharedv1.Amount{AtomicUnits: "1000000"}
		o.MaxFee = &sharedv1.Amount{AtomicUnits: "5000"}
	}
	qsrc := &quotaSource{facts: map[string]workerquota.Facts{
		op1: {Period: 1, Quota: 5000, Remaining: 5000, Enforced: true},
		op7: {Period: 1, Quota: 5000, Remaining: 0, Enforced: true},
	}}
	e.d.cfg.Quota = workerquota.New(qsrc, workerquota.Options{Now: e.clock.Now})
	s := e.session(0xad, 0)
	ord := e.order(s, 0, 1)
	e.dispatch(ord)
	// Pass 1 offered op1 (rank 1), advancing st.Cursor to 2 == len(members) while st.Pass == 1.
	_ = e.sessions.HandleChainEvent(chaincli.ChainEvent{Type: chaincli.EventNewBlock, Height: 1000}) // force record deadline failure on accept -> phaseFailed with Cursor==2, Pass==1
	op, ticket, hash := e.lastOffer()
	m, from := e.acceptMsg(ticket, hash)
	_ = op
	_ = e.d.HandleDispatchAccept(context.Background(), from, m)
	if err := e.d.exhaustedRetry(context.Background(), ord, ep); err != nil {
		t.Fatalf("exhaustedRetry blocked pass-1 failure with pass 2 remaining: %v", err)
	}
}

// Under stakeless admission, dispatch walks pass 1 (bonded with quota left) -> pass 2 (bonded
// with quota exhausted) -> pass 3 (unbonded), skips candidates filtered by LiabilityFilter without
// writing attempts, ignores bond floors, disables rule-1 local reject suspension, and records the
// unstaked winner share in public stats.
func TestStakelessThreePassWalkLiabilityAndUnstakedShare(t *testing.T) {
	e := newMeteredEnv(t)
	e.orderTerms = func(o *taskv1.TaskOrderV3) {
		o.GenerationParams = &taskv1.GenerationParamsV1{MaxOutputTokens: 1000}
		o.PriceBid = &sharedv1.Amount{AtomicUnits: "1000000"}
		o.MaxFee = &sharedv1.Amount{AtomicUnits: "5000"}
	}
	ep := dispatchdraw.Epoch{
		Number:             1,
		ReferenceHeight:    100,
		SnapshotID:         fill32(0x33),
		WeightRuleVersion:  2,
		StakelessAdmission: true,
	}
	// op7 (bonded, quota exhausted -> pass 2), op1 (bonded, quota left -> pass 1),
	// op3 (unbonded -> pass 3).
	members := []dispatch.RosterMember{
		{Slot: 1, SlotVersion: 1, OperatorAddress: op1, CandidateWeight: 20},
		{Slot: 3, SlotVersion: 1, OperatorAddress: op3, CandidateWeight: 50},
		{Slot: 7, SlotVersion: 1, OperatorAddress: op7, CandidateWeight: 30},
	}
	pool := dispatchdraw.NewPoolWithStaked(ep, testProfile, members, map[uint32]bool{1: true, 3: false, 7: true})
	e.drawer.epoch = ep
	e.drawer.pool = pool
	// Partitioned order: bonded [op7 (rank 0), op1 (rank 1)], unbonded [op3 (rank 2)].
	e.drawer.drawn = []dispatch.RosterMember{members[2], members[0], members[1]}

	// Bond floor would reject everyone under rule 1, but must be ignored under stakeless admission.
	e.d.cfg.Pricing = rule2Pricing(1000)
	e.d.cfg.BondFloor = &fixedBondFloor{floor: 999_999, bonds: map[string]uint64{op1: 1, op3: 0, op7: 1}}
	qsrc := &quotaSource{facts: map[string]workerquota.Facts{
		op1: {Period: 1, Quota: 5000, Remaining: 5000, Enforced: true},
		op7: {Period: 1, Quota: 5000, Remaining: 0, Enforced: true},
		op3: {Period: 1, Quota: 0, Remaining: 0, Enforced: true},
	}}
	e.d.cfg.Quota = workerquota.New(qsrc, workerquota.Options{Now: e.clock.Now})
	e.d.cfg.Liability = &fixedLiability{allow: map[string]bool{op1: true, op7: true, op3: true}}

	s := e.session(0xab, 0)
	e.dispatch(e.order(s, 0, 1))

	// Pass 1 offers op1 (rank 1) first because op7 (rank 0) has quota exhausted.
	if op, ticket, _ := e.lastOffer(); op != op1 || ticket.GetRank() != 1 || ticket.GetDispatchRound() != 0 {
		t.Fatalf("pass 1 offer = (%s, rank=%d, round=%d), want (op1, 1, 0)", op, ticket.GetRank(), ticket.GetDispatchRound())
	}
	e.reject()

	// Pass 2 offers op7 (rank 0 < rank 1 from pass 1, allowed across passes!) in round 1.
	if op, ticket, _ := e.lastOffer(); op != op7 || ticket.GetRank() != 0 || ticket.GetDispatchRound() != 1 {
		t.Fatalf("pass 2 offer = (%s, rank=%d, round=%d), want (op7, 0, 1)", op, ticket.GetRank(), ticket.GetDispatchRound())
	}
	e.reject()

	// Pass 3 offers unbonded op3 (rank 2) in round 2.
	if op, ticket, _ := e.lastOffer(); op != op3 || ticket.GetRank() != 2 || ticket.GetDispatchRound() != 2 {
		t.Fatalf("pass 3 offer = (%s, rank=%d, round=%d), want (op3, 2, 2)", op, ticket.GetRank(), ticket.GetDispatchRound())
	}
	e.accept()

	b := e.onlyBundle()
	rec := b.Entry.GetRecord()
	rounds := rec.GetRounds()
	if len(rounds) != 3 {
		t.Fatalf("rounds = %d, want 3", len(rounds))
	}
	gotPasses := []uint32{rounds[0].GetPass(), rounds[1].GetPass(), rounds[2].GetPass()}
	if !reflect.DeepEqual(gotPasses, []uint32{1, 2, 3}) {
		t.Fatalf("passes = %v, want [1 2 3]", gotPasses)
	}
	if rounds[0].GetAttempts()[0].GetRank() != 1 || rounds[1].GetAttempts()[0].GetRank() != 0 || rounds[2].GetAttempts()[0].GetRank() != 2 {
		t.Fatalf("ranks = [%d %d %d], want [1 0 2]",
			rounds[0].GetAttempts()[0].GetRank(), rounds[1].GetAttempts()[0].GetRank(), rounds[2].GetAttempts()[0].GetRank())
	}

	// Rule 2 must not feed legacy local reject-rate suspension.
	if got := e.handraises.outcomeCalls(); len(got) != 0 {
		t.Fatalf("weight rule 2 fed legacy local suspension: %v", got)
	}

	// Unstaked winner share is 1/1 = 1.0 in public stats.
	stats := ops.BuildPublicStats(ops.PublicSources{Builder: e.d.cfg.Builder, Metrics: e.d.cfg.Metrics}, e.clock.Now())
	if stats.UnstakedOrders != 1 || stats.TotalAcceptedOrders != 1 || stats.UnstakedOrderShare != 1 {
		t.Fatalf("unstaked stats = %d/%d (%v), want 1/1 (1)", stats.UnstakedOrders, stats.TotalAcceptedOrders, stats.UnstakedOrderShare)
	}

	// Pre-dispatch LiabilityFilter skips op1 without creating an attempt, jumping straight to pass 2/3.
	e.d.cfg.Liability = &fixedLiability{allow: map[string]bool{op1: false, op7: false, op3: true}}
	e.dispatch(e.order(s, 1, 1))
	if op, ticket, _ := e.lastOffer(); op != op3 || ticket.GetRank() != 2 {
		t.Fatalf("liability-filtered offer = (%s, rank=%d), want (op3, 2)", op, ticket.GetRank())
	}
}

// Under stakeless admission, a member already tried in pass 1 stays present in pass 2's
// DispatchRosterV1 if its quota drops to 0 before pass 2 opens, while nextUntried skips retrying
// it and advances to the untried pass-2 member.
func TestStakelessTriedMemberRetainedInPassRoster(t *testing.T) {
	e := newEnv(t)
	e.orderTerms = func(o *taskv1.TaskOrderV3) {
		o.GenerationParams = &taskv1.GenerationParamsV1{MaxOutputTokens: 1000}
		o.PriceBid = &sharedv1.Amount{AtomicUnits: "1000000"}
		o.MaxFee = &sharedv1.Amount{AtomicUnits: "5000"}
	}
	ep := dispatchdraw.Epoch{
		Number:             1,
		ReferenceHeight:    100,
		SnapshotID:         fill32(0x36),
		WeightRuleVersion:  2,
		StakelessAdmission: true,
	}
	members := []dispatch.RosterMember{
		{Slot: 7, SlotVersion: 1, OperatorAddress: op7, CandidateWeight: 30},
		{Slot: 1, SlotVersion: 1, OperatorAddress: op1, CandidateWeight: 20},
	}
	e.drawer.epoch = ep
	e.drawer.pool = dispatchdraw.NewPoolWithStaked(ep, testProfile, members, map[uint32]bool{7: true, 1: true})
	e.drawer.drawn = members
	e.d.cfg.Pricing = rule2Pricing(1000)
	qsrc := &quotaSource{facts: map[string]workerquota.Facts{
		op7: {Period: 1, Quota: 5000, Remaining: 5000, Enforced: true},
		op1: {Period: 1, Quota: 5000, Remaining: 0, Enforced: true},
	}}
	e.d.cfg.Quota = workerquota.New(qsrc, workerquota.Options{Now: e.clock.Now, Refresh: time.Millisecond})

	s := e.session(0xae, 0)
	e.dispatch(e.order(s, 0, 1))
	// Pass 1 offers op7 (rank 0).
	if op, ticket, _ := e.lastOffer(); op != op7 || ticket.GetRank() != 0 {
		t.Fatalf("pass 1 offer = (%s, rank=%d), want (op7, 0)", op, ticket.GetRank())
	}
	// Before op7 rejects and pass 2 opens, op7's quota also hits 0.
	qsrc.facts[op7] = workerquota.Facts{Period: 1, Quota: 5000, Remaining: 0, Enforced: true}
	e.clock.advance(2 * time.Millisecond)
	e.reject()

	// Pass 2 must skip already-tried op7 and offer op1 (rank 1), while keeping op7 in round 1's roster.
	op, ticket, pass2Hash := e.lastOffer()
	if op != op1 || ticket.GetRank() != 1 || ticket.GetDispatchRound() != 1 {
		t.Fatalf("pass 2 offer = (%s, rank=%d, round=%d), want (op1, 1, 1)", op, ticket.GetRank(), ticket.GetDispatchRound())
	}
	e.accept()
	_ = e.onlyBundle()
	ev, _ := e.evidenceOf(pass2Hash)
	if len(ev.Rounds) != 2 {
		t.Fatalf("rounds = %d, want 2", len(ev.Rounds))
	}
	var pass2Roster taskv1.DispatchRosterV1
	if err := proto.Unmarshal(ev.Rounds[1].Roster, &pass2Roster); err != nil {
		t.Fatalf("unmarshal pass 2 roster: %v", err)
	}
	hasOp7, hasOp1 := false, false
	for _, entry := range pass2Roster.GetMembers() {
		if entry.GetSlot() == 7 {
			hasOp7 = true
		}
		if entry.GetSlot() == 1 {
			hasOp1 = true
		}
	}
	if !hasOp7 || !hasOp1 {
		t.Fatalf("pass 2 roster members = %v, want both slot 7 (tried) and slot 1", pass2Roster.GetMembers())
	}
}
