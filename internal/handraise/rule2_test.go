package handraise

import (
	"context"
	"testing"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
)

type fakeHardBlocker struct {
	rule2   bool
	blocked map[string]bool
}

func (f fakeHardBlocker) HardBlocked(context.Context, map[string]*taskv1.StandingHandraiseV1) (bool, map[string]bool) {
	return f.rule2, f.blocked
}

type rule2PoolQuerier struct {
	snap   []byte
	rule   uint32
	member *hubv1.CandidatePoolSnapshotMemberViewV1
}

func (q rule2PoolQuerier) QueryCurrentCandidatePool(context.Context) (*hubv1.CandidatePoolSnapshotViewV1, error) {
	return &hubv1.CandidatePoolSnapshotViewV1{SnapshotId: q.snap, WeightRuleVersion: q.rule}, nil
}
func (q rule2PoolQuerier) QueryCandidatePoolSnapshotMember(context.Context, chaincli.CandidatePoolMemberKey) (*hubv1.CandidatePoolSnapshotMemberViewV1, error) {
	return q.member, nil
}

func TestChainPoolIsEligibleMemberWeightRule2(t *testing.T) {
	snap := make([]byte, 32)
	snap[0] = 0x22
	ref := &taskv1.CandidateMemberRefV1{CandidatePoolSnapshotId: snap, Slot: 1, SlotVersion: 1, OperatorAddress: "trueopen1w"}
	q := rule2PoolQuerier{
		snap: snap,
		rule: 2,
		member: &hubv1.CandidatePoolSnapshotMemberViewV1{
			InPool: true, Slot: 1, SlotVersion: 1,
			WeightInputs: &hubv1.CandidateWeightInputsV1{
				CandidateJailFactorPpm: 0, // ignored under rule 2
				WorkerPenaltyFactorPpm: 850_000,
			},
		},
	}
	pool := NewChainPool(q)
	ok, err := pool.IsEligibleMember(context.Background(), ref)
	if err != nil || !ok {
		t.Fatalf("rule 2 member with nonzero penalty factor: ok=%v err=%v, want true nil", ok, err)
	}
	q.member.WeightInputs.WorkerPenaltyFactorPpm = 0
	pool2 := NewChainPool(q)
	ok, err = pool2.IsEligibleMember(context.Background(), ref)
	if err != nil || ok {
		t.Fatalf("rule 2 member with zero penalty factor: ok=%v err=%v, want false nil", ok, err)
	}
}

func TestHardBlockerReplacesLegacySuspensionUnderRule2(t *testing.T) {
	e := newEnv(t)
	bad := e.addCortex(0x21, 1)
	good := e.addCortex(0x22, 2)
	e.mustAccept(bad, e.handraise(bad, 100, 1))
	e.mustAccept(good, e.handraise(good, 100, 1))
	// Suspend good under legacy rule 1, then activate rule 2 hard blocker blocking bad only.
	for i := 0; i < minRejectRateSamples; i++ {
		if err := e.reg.RecordOutcome(good.operator(), 100, true); err != nil {
			t.Fatal(err)
		}
	}
	e.reg.opts.HardBlocker = fakeHardBlocker{rule2: true, blocked: map[string]bool{bad.operator(): true}}
	root := e.mustIssue()
	if leaf := leafOf(t, root, bad.operator()); leaf.GetAdmitted() || leaf.GetAdmitRejectReason() != reasonRejectRate {
		t.Fatalf("hard-blocked bad leaf = admitted:%v reason:%v", leaf.GetAdmitted(), leaf.GetAdmitRejectReason())
	}
	if leaf := leafOf(t, root, good.operator()); !leaf.GetAdmitted() {
		t.Fatalf("rule 2 should bypass legacy suspension on good, got reason=%v", leaf.GetAdmitRejectReason())
	}
}
