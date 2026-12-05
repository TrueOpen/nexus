package app

import (
	"context"
	"testing"
	"time"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
)

type fakeLiabilityChain struct {
	lp           chaincli.LiabilityParams
	poolRule     uint32
	epochLength  uint64
	bonds        map[string]*hubv1.ServiceBondState
	bondNotFound map[string]bool
	nodes        map[string]chaincli.CortexNodeState
	bondReads    int
	nodeReads    int
	counters     map[string]chaincli.PerformanceCounter
}

func (f *fakeLiabilityChain) QueryLiabilityParams(context.Context) (chaincli.LiabilityParams, error) {
	return f.lp, nil
}
func (f *fakeLiabilityChain) QueryCurrentCandidatePool(context.Context) (*hubv1.CandidatePoolSnapshotViewV1, error) {
	rule := f.poolRule
	if rule == 0 {
		rule = f.lp.WeightRuleVersion
	}
	return &hubv1.CandidatePoolSnapshotViewV1{WeightRuleVersion: rule}, nil
}
func (f *fakeLiabilityChain) QueryEpochLengthBlocks(context.Context) (uint64, error) {
	return f.epochLength, nil
}
func (f *fakeLiabilityChain) QueryServiceBond(_ context.Context, op string) (*hubv1.ServiceBondState, error) {
	f.bondReads++
	if f.bondNotFound[op] {
		return nil, chaincli.ErrNotFound
	}
	return f.bonds[op], nil
}
func (f *fakeLiabilityChain) QueryCortexNode(_ context.Context, op string) (chaincli.CortexNodeState, error) {
	f.nodeReads++
	return f.nodes[op], nil
}
func (f *fakeLiabilityChain) QueryPerformanceBucketID(_ context.Context, modelID []byte, version uint32) ([32]byte, uint32, error) {
	var id [32]byte
	copy(id[:], modelID)
	id[0] ^= byte(version)
	return id, 1, nil
}
func (f *fakeLiabilityChain) QueryPerformanceCounter(_ context.Context, op string, _ []byte, _ sharedv1.Duty) (chaincli.PerformanceCounter, error) {
	c, ok := f.counters[op]
	if !ok {
		return chaincli.PerformanceCounter{}, chaincli.ErrNotFound
	}
	return c, nil
}
func (f *fakeLiabilityChain) QueryPenaltyState(context.Context, string) (chaincli.PenaltyInfo, error) {
	return chaincli.PenaltyInfo{WorkerPenaltyFactorPPM: 1_000_000, VerifierPenaltyFactorPPM: 1_000_000}, nil
}

func TestRequiredTaskLiabilityMath(t *testing.T) {
	if got := requiredTaskLiability(15_000, 100, 10_000); got != 15_000 {
		t.Fatalf("floor: got %d, want 15000", got)
	}
	if got := requiredTaskLiability(15_000, 10_001, 500_000); got != 500_050 {
		t.Fatalf("exact: got %d, want 500050", got)
	}
	if got := requiredTaskLiability(0, 1, 1); got != 1 {
		t.Fatalf("ceil 1: got %d, want 1", got)
	}
	if got := requiredTaskLiability(0, ^uint64(0), 500_000); got != ^uint64(0) {
		t.Fatalf("overflow: got %d, want MaxUint64", got)
	}
}

func TestWorkerLiabilityFilterZeroBondFallbackAndInvalidation(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	head := uint64(250)
	chain := &fakeLiabilityChain{
		lp:          chaincli.LiabilityParams{MinTaskLiability: 1000, TaskLiabilityOrderCoverageBps: 500_000, UnstakedInflightCap: 2, WeightRuleVersion: 2, StakelessAdmission: true},
		epochLength: 100,
		bonds: map[string]*hubv1.ServiceBondState{
			// epoch 2 < effectiveEpoch 3 => uses effective_active_bond 5000 - reserved 2000 = 3000 available
			"bonded": {ActiveBond: 9000, EffectiveActiveBond: 5000, EffectiveBondEpoch: 3, ReservedLiability: 2000},
			// snapshot-staked worker slashed to effective bond 0 mid-epoch
			"slashed": {ActiveBond: 0, EffectiveActiveBond: 0, ReservedLiability: 0},
		},
		nodes: map[string]chaincli.CortexNodeState{
			"unbonded": {OperatorAddress: "unbonded", ActiveTaskLiabilityCount: 1},
			"slashed":  {OperatorAddress: "slashed", ActiveTaskLiabilityCount: 1},
		},
	}
	l := newWorkerLiability(chain, chain, func() time.Time { return now }, func() uint64 { return head })

	if !l.CanTakeOrder(context.Background(), "bonded", true, 60) {
		t.Fatal("bonded with exact available bond refused")
	}
	if l.CanTakeOrder(context.Background(), "bonded", true, 61) {
		t.Fatal("bonded with insufficient available bond admitted")
	}
	if chain.bondReads != 1 {
		t.Fatalf("bondReads = %d, want 1 (per-block cache)", chain.bondReads)
	}

	// Snapshot-staked Worker whose live effective bond dropped to 0 falls back to unstaked cap (1 < 2).
	if !l.CanTakeOrder(context.Background(), "slashed", true, 60) {
		t.Fatal("slashed worker with live bond 0 and inflight below cap was falsely filtered out")
	}

	// Unbonded below cap (1 < 2) allowed; after event invalidation and cap reached (2 == 2), filtered.
	if !l.CanTakeOrder(context.Background(), "unbonded", false, 60) {
		t.Fatal("unbonded below inflight cap refused")
	}
	chain.nodes["unbonded"] = chaincli.CortexNodeState{OperatorAddress: "unbonded", ActiveTaskLiabilityCount: 2}
	l.HandleChainEvent(chaincli.ChainEvent{Type: chaincli.EventTaskStateChanged, EventCode: "DISPATCH_RECORDED"})
	if l.CanTakeOrder(context.Background(), "unbonded", false, 60) {
		t.Fatal("unbonded at inflight cap admitted after invalidation")
	}
	if chain.nodeReads != 3 {
		t.Fatalf("nodeReads = %d, want 3", chain.nodeReads)
	}
}

func TestPerformanceHardBlockerPreservesMinCandidatesAndReadsSnapshotRule(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	model := make([]byte, 32)
	model[0] = 0x55
	chain := &fakeLiabilityChain{
		lp:       chaincli.LiabilityParams{WeightRuleVersion: 2},
		poolRule: 1, // active snapshot is still rule 1 even though live params flipped to 2
		counters: map[string]chaincli.PerformanceCounter{
			"worst": {
				CurrentDay: 10,
				Counter: &hubv1.PerformanceCounterState{Days: []*hubv1.PerformanceDayV1{
					{Day: 3, Dispatched: 100, Rejected: 0},  // stale, outside [4..10]
					{Day: 10, Dispatched: 20, Rejected: 18}, // 90%
				}},
			},
			"bad": {
				CurrentDay: 10,
				Counter: &hubv1.PerformanceCounterState{Days: []*hubv1.PerformanceDayV1{
					{Day: 9, Dispatched: 10, Rejected: 6},
					{Day: 10, Dispatched: 15, Rejected: 9}, // 60%
				}},
			},
			"good": {
				CurrentDay: 10,
				Counter: &hubv1.PerformanceCounterState{Days: []*hubv1.PerformanceDayV1{
					{Day: 10, Dispatched: 30, Rejected: 5},
				}},
			},
		},
	}
	cfg := config.DispatchConfig{
		GPUHardBlockRejectRatePPM: 500_000,
		GPUHardBlockMinSamples:    20,
		GPUHardBlockMinCandidates: 2,
	}
	hb := newPerformanceHardBlocker(cfg, chain, chain, func() time.Time { return now })
	held := map[string]*taskv1.StandingHandraiseV1{
		"worst": {FreeSlotCount: 1, Profiles: []*taskv1.DispatchProfileV1{{ModelId: model, ProfileVersion: 1}}},
		"bad":   {FreeSlotCount: 1, Profiles: []*taskv1.DispatchProfileV1{{ModelId: model, ProfileVersion: 1}}},
		"good":  {FreeSlotCount: 1, Profiles: []*taskv1.DispatchProfileV1{{ModelId: model, ProfileVersion: 1}}},
	}

	// Active snapshot rule 1 => hard blocker stays inactive despite live HubParams rule 2.
	if rule2, blocked := hb.HardBlocked(context.Background(), held); rule2 || len(blocked) != 0 {
		t.Fatalf("snapshot rule 1: rule2=%v blocked=%v, want false empty", rule2, blocked)
	}

	// Advance clock past TTL and activate snapshot rule 2: 3 candidates, min_candidates=2 => only
	// the single worst offender ("worst", 90%) is blocked, preserving 2 remaining candidates!
	now = now.Add(5 * time.Second)
	chain.poolRule = 2
	rule2, blocked := hb.HardBlocked(context.Background(), held)
	if !rule2 || !blocked["worst"] || blocked["bad"] || blocked["good"] {
		t.Fatalf("snapshot rule 2 with 3 candidates / min 2: rule2=%v blocked=%v, want only worst blocked", rule2, blocked)
	}
}

func TestWorkerLiabilityMissingBondTreatedAsZero(t *testing.T) {
	chain := &fakeLiabilityChain{
		lp: chaincli.LiabilityParams{
			MinTaskLiability:              100,
			TaskLiabilityOrderCoverageBps: 10000,
			UnstakedInflightCap:           1,
		},
		bondNotFound: map[string]bool{"w-nobond": true},
		nodes: map[string]chaincli.CortexNodeState{
			"w-nobond": {ActiveTaskLiabilityCount: 1},
		},
	}
	wl := newWorkerLiability(chain, chain, func() time.Time { return time.Unix(1000, 0) }, func() uint64 { return 100 })
	// Missing ServiceBond (ErrNotFound) must be treated as zero bond -> unstaked cap check (1 >= 1 => false).
	if wl.CanTakeOrder(context.Background(), "w-nobond", true, 50) {
		t.Fatal("expected ErrNotFound bond with active_task_liability_count == cap to be rejected")
	}
	// Under cap (0 < 1) => allowed.
	chain.nodes["w-nobond"] = chaincli.CortexNodeState{ActiveTaskLiabilityCount: 0}
	wl.HandleChainEvent(chaincli.ChainEvent{Type: chaincli.EventNewBlock, Height: 101})
	wl.head = func() uint64 { return 101 }
	if !wl.CanTakeOrder(context.Background(), "w-nobond", true, 50) {
		t.Fatal("expected ErrNotFound bond with active_task_liability_count < cap to be allowed")
	}
}
