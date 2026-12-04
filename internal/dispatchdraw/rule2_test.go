package dispatchdraw

import (
	"context"
	"testing"

	"github.com/TrueOpen/wire/dispatch"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/handraise"
)

const rule2ChainID = "trueopen-localnet-1"

type rule2PoolSource struct {
	listed []*hubv1.CandidatePoolMemberViewV1
	views  map[string]*hubv1.CandidatePoolSnapshotMemberViewV1
}

func (s *rule2PoolSource) SnapshotMembers(context.Context, [32]byte) ([]*hubv1.CandidatePoolMemberViewV1, error) {
	return s.listed, nil
}
func (s *rule2PoolSource) SnapshotMember(_ context.Context, _ [32]byte, operator string, _ Profile) (*hubv1.CandidatePoolSnapshotMemberViewV1, error) {
	return s.views[operator], nil
}

func TestBuildPoolWeightRule2AndStakeless(t *testing.T) {
	testProfile := Profile{ModelID: fill32(0x77), Version: 1}
	ep := Epoch{
		Number:                     5,
		ReferenceHeight:            500,
		SnapshotID:                 fill32(0x44),
		WeightRuleVersion:          2,
		StakelessAdmission:         true,
		ScoreFloorPPM:              200_000,
		WorkerStakeWeightPPM:       500_000,
		WorkerPerformanceWeightPPM: 500_000,
	}
	wBonded, err := dispatch.CandidateWeightV2(3000, 1000, 200_000, 900_000, 850_000, 500_000, 500_000, 1_000_000)
	if err != nil {
		t.Fatal(err)
	}
	wUnbonded, err := dispatch.CandidateWeightV2(0, 1000, 200_000, 1_000_000, 1_000_000, 500_000, 500_000, 1_000_000)
	if err != nil {
		t.Fatal(err)
	}
	bucket := fill32(0x77)
	fresh := true
	wb, wu := uint64(wBonded), uint64(wUnbonded)
	src := &rule2PoolSource{
		listed: []*hubv1.CandidatePoolMemberViewV1{
			{CandidateSlot: 1, SlotVersion: 1, OperatorAddress: "trueopen1bonded"},
			{CandidateSlot: 2, SlotVersion: 1, OperatorAddress: "trueopen1unbonded"},
			{CandidateSlot: 3, SlotVersion: 1, OperatorAddress: "trueopen1zeropenalty"},
		},
		views: map[string]*hubv1.CandidatePoolSnapshotMemberViewV1{
			"trueopen1bonded": {
				InPool: true, Slot: 1, SlotVersion: 1,
				ProfileSupportFresh: &fresh, MinStakeSnapshot: amount("1000"), CandidateWeight: &wb,
				WeightInputs: &hubv1.CandidateWeightInputsV1{
					ActiveBond:             amount("3000"),
					AvailableBond:          amount("3000"),
					CandidateJailFactorPpm: 0, // ignored under rule 2
					WorkerPenaltyFactorPpm: 850_000,
					Staked:                 true,
					Profiles: []*hubv1.CandidateProfileWeightInputV1{{
						ModelId: testProfile.ModelID[:], ProfileVersion: testProfile.Version,
						ProfileSupportFresh: true, MinStakeSnapshot: amount("1000"), InferenceCapable: true,
						BucketId: bucket[:], WorkerPerformancePpm: 900_000,
					}},
				},
			},
			"trueopen1unbonded": {
				InPool: true, Slot: 2, SlotVersion: 1,
				ProfileSupportFresh: &fresh, MinStakeSnapshot: amount("1000"), CandidateWeight: &wu,
				WeightInputs: &hubv1.CandidateWeightInputsV1{
					ActiveBond:             amount("0"),
					AvailableBond:          amount("0"),
					CandidateJailFactorPpm: 0,
					WorkerPenaltyFactorPpm: 1_000_000,
					Staked:                 false,
					Profiles: []*hubv1.CandidateProfileWeightInputV1{{
						ModelId: testProfile.ModelID[:], ProfileVersion: testProfile.Version,
						ProfileSupportFresh: true, MinStakeSnapshot: amount("1000"), InferenceCapable: true,
						BucketId: bucket[:], WorkerPerformancePpm: 1_000_000,
					}},
				},
			},
			"trueopen1zeropenalty": {
				InPool: true, Slot: 3, SlotVersion: 1,
				ProfileSupportFresh: &fresh, MinStakeSnapshot: amount("1000"), CandidateWeight: &wb,
				WeightInputs: &hubv1.CandidateWeightInputsV1{
					ActiveBond:             amount("3000"),
					AvailableBond:          amount("3000"),
					WorkerPenaltyFactorPpm: 0,
					Staked:                 true,
					Profiles: []*hubv1.CandidateProfileWeightInputV1{{
						ModelId: testProfile.ModelID[:], ProfileVersion: testProfile.Version,
						ProfileSupportFresh: true, MinStakeSnapshot: amount("1000"), InferenceCapable: true,
						BucketId: bucket[:], WorkerPerformancePpm: 900_000,
					}},
				},
			},
		},
	}

	pool, err := BuildPool(context.Background(), rule2ChainID, src, ep, testProfile)
	if err != nil {
		t.Fatalf("BuildPool rule 2: %v", err)
	}
	if len(pool.Members) != 2 || pool.BondedCount() != 1 {
		t.Fatalf("members = %d bonded = %d, want 2 and 1 (excluded=%v)", len(pool.Members), pool.BondedCount(), pool.Excluded)
	}
	if !pool.IsStaked("trueopen1bonded") || pool.IsStaked("trueopen1unbonded") {
		t.Fatalf("staked flags wrong: bonded=%v unbonded=%v", pool.IsStaked("trueopen1bonded"), pool.IsStaked("trueopen1unbonded"))
	}
	if gotBucket, ok := pool.BucketID(); !ok || gotBucket != bucket {
		t.Fatalf("bucket = %x ok=%v, want %x", gotBucket, ok, bucket)
	}

	// Draw under stakeless_admission must partition bonded before unbonded.
	drawn, err := pool.Draw(rule2ChainID, fill32(0x99), 64)
	if err != nil {
		t.Fatal(err)
	}
	if drawn[0].OperatorAddress != "trueopen1bonded" || drawn[1].OperatorAddress != "trueopen1unbonded" {
		t.Fatalf("partitioned draw = %+v", drawn)
	}

	// Weight disagreement with CandidateWeightV2 must fail loudly.
	badW := wb + 1
	src.views["trueopen1bonded"].CandidateWeight = &badW
	if _, err := BuildPool(context.Background(), rule2ChainID, src, ep, testProfile); err == nil {
		t.Fatal("mismatched rule 2 candidate_weight accepted")
	}

	// Rule 2 snapshot header with missing score_floor_ppm must fail loudly instead of skipping verification.
	src.views["trueopen1bonded"].CandidateWeight = &wb
	badEp := ep
	badEp.ScoreFloorPPM = 0
	if _, err := BuildPool(context.Background(), rule2ChainID, src, badEp, testProfile); err == nil {
		t.Fatal("rule 2 snapshot header with zero score_floor_ppm accepted")
	}
}

func TestNewOrderForPoolStickyStaysInOwnClass(t *testing.T) {
	testProfile := Profile{ModelID: fill32(0x77), Version: 1}
	ep := Epoch{Number: 1, ReferenceHeight: 100, SnapshotID: fill32(0x11), WeightRuleVersion: 2, StakelessAdmission: true}
	members := []dispatch.RosterMember{
		{Slot: 1, SlotVersion: 1, OperatorAddress: vectorOp1, CandidateWeight: 100},
		{Slot: 3, SlotVersion: 1, OperatorAddress: vectorOp3, CandidateWeight: 100},
		{Slot: 7, SlotVersion: 1, OperatorAddress: vectorOp7, CandidateWeight: 100},
	}
	pool := NewPoolWithStaked(ep, testProfile, members, map[uint32]bool{1: true, 3: false, 7: false})
	rule2Leaf := func(op string, free uint32, expiry uint64, p Profile) *taskv1.HandraiseRootLeafV1 {
		return &taskv1.HandraiseRootLeafV1{
			Admitted: true,
			Handraise: &taskv1.StandingHandraiseV1{
				Member:        &taskv1.CandidateMemberRefV1{OperatorAddress: op},
				FreeSlotCount: free,
				ExpiryHeight:  expiry,
				Profiles:      []*taskv1.DispatchProfileV1{{ModelId: p.ModelID[:], ProfileVersion: p.Version}},
			},
		}
	}
	root := &handraise.IssuedRoot{
		Root:   &taskv1.SignedHandraiseRootV1{RootHeight: 100},
		Digest: fill32(0x55),
		Leaves: []*taskv1.HandraiseRootLeafV1{
			rule2Leaf(vectorOp1, 1, 200, testProfile),
			rule2Leaf(vectorOp3, 1, 200, testProfile),
			rule2Leaf(vectorOp7, 1, 200, testProfile),
		},
	}
	roster, err := BuildRoster(rule2ChainID, fill32(0x22), root, pool, 100, 1<<16)
	if err != nil {
		t.Fatal(err)
	}

	// Unbonded sticky winner (vectorOp7) moves to rank 1 (first unbonded slot), NOT rank 0.
	u2 := vectorOp7
	sticky := &taskv1.DispatchStickySnapshotV1{LastRecordWinner: &u2, AnchorSequence: 10, AnchorHeight: 90, RunCount: 1}
	ord, err := NewOrderForPool(members, pool, roster, sticky, StickyParams{MaxOrders: 3, WindowBlocks: 50}, 100, 11)
	if err != nil {
		t.Fatal(err)
	}
	if !ord.StickyApplied || ord.StickyRank != 1 {
		t.Fatalf("sticky = %v rank %d, want true rank 1", ord.StickyApplied, ord.StickyRank)
	}
	if ord.Members[0].OperatorAddress != vectorOp1 || ord.Members[1].OperatorAddress != vectorOp7 ||
		ord.Members[2].OperatorAddress != vectorOp3 {
		t.Fatalf("members order = %+v", ord.Members)
	}
	if seq, run := ord.Sticky(0); seq != 11 || run != 1 {
		t.Fatalf("rank 0 sticky = (%d, %d), want new run (11, 1)", seq, run)
	}
	if seq, run := ord.Sticky(1); seq != 10 || run != 2 {
		t.Fatalf("rank 1 sticky = (%d, %d), want continued run (10, 2)", seq, run)
	}
}
