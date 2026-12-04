package dispatchdraw

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"strings"
	"sync"

	"github.com/TrueOpen/wire/dispatch"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
)

// ErrNoCapacity is returned to the user when no candidate can take the order. Its text is the
// ingress status code.
var ErrNoCapacity = errors.New("NEXUS_INGRESS_NO_CAPACITY")

// EpochExhaustedError is the NO_CAPACITY answer to a retry of a failed order sequence that cannot
// dispatch before the next epoch: within one epoch and binding generation a retry continues the
// earlier attempts' cursor and skip count, and they already passed the order's last member or
// max_skips. RetryHeight, when known (non-zero), is the first height of the next epoch: a retry
// re-signed with an earliest_submit_height at or above it is drawn afresh. OpenTask answers it
// as the OpenTaskResponse detail's dispatch_available_height, and the message ends with
// "dispatchable_height=<n>" as well.
type EpochExhaustedError struct {
	Epoch       uint64
	RetryHeight uint64
	Reason      string
}

func (e *EpochExhaustedError) Error() string {
	msg := fmt.Sprintf("%v: epoch %d: %s", ErrNoCapacity, e.Epoch, e.Reason)
	if e.RetryHeight != 0 {
		msg += fmt.Sprintf("; dispatchable_height=%d", e.RetryHeight)
	}
	return msg
}

func (e *EpochExhaustedError) Unwrap() error { return ErrNoCapacity }

// ErrInvalidSnapshot means a candidate pool snapshot lists an in-pool member without the frozen
// weight inputs every member must carry. No pool is built from it and nothing is read from live
// state instead; orders of the epoch have no capacity, so it wraps ErrNoCapacity.
var ErrInvalidSnapshot = fmt.Errorf("%w: invalid candidate pool snapshot", ErrNoCapacity)

// Profile is the (model_id, profile_version) an order runs.
type Profile struct {
	ModelID [32]byte
	Version uint32
}

// PoolSource reads a candidate pool snapshot from the chain. Both reads return the snapshot's
// frozen state, never the current one.
type PoolSource interface {
	// SnapshotMembers returns every member of the snapshot in ascending slot order.
	SnapshotMembers(ctx context.Context, snapshotID [32]byte) ([]*hubv1.CandidatePoolMemberViewV1, error)
	// SnapshotMember returns operator's frozen membership, eligibility inputs and candidate_weight
	// for profile (QueryCandidatePoolSnapshotMember with model_id and profile_version).
	SnapshotMember(ctx context.Context, snapshotID [32]byte, operator string, profile Profile) (*hubv1.CandidatePoolSnapshotMemberViewV1, error)
}

// Pool is the dispatch pool of one profile in one epoch: every snapshot member eligible for the
// profile at the reference height, in slot order, weighted by the chain's frozen candidate_weight.
// It is the domain of the draw and is shared read-only.
type Pool struct {
	Epoch   Epoch
	Profile Profile
	Members []dispatch.RosterMember
	// Listed is how many members the snapshot lists and Excluded how many of them BuildPool left
	// out, by the first pool condition each fails; they explain an empty pool or roster. Both are
	// empty in a pool not read from the chain (NewPool).
	Listed   int
	Excluded map[string]int

	byOperator map[string]int
	// stakedBySlot records each member's frozen staked flag (effective active bond > 0) when
	// built from a snapshot or explicitly configured; absent means bonded.
	stakedBySlot map[uint32]bool
	bucketID     [32]byte
	hasBucketID  bool
}

// IsStaked reports whether operator is frozen as bonded (staked = true) in the pool.
func (p *Pool) IsStaked(operator string) bool {
	m, ok := p.Member(operator)
	if !ok {
		return false
	}
	return p.slotStaked(m.Slot)
}

func (p *Pool) slotStaked(slot uint32) bool {
	if len(p.stakedBySlot) == 0 {
		return true
	}
	return p.stakedBySlot[slot]
}

// BondedCount returns how many members in the pool are bonded (staked = true).
func (p *Pool) BondedCount() int {
	n := 0
	for _, m := range p.Members {
		if p.slotStaked(m.Slot) {
			n++
		}
	}
	return n
}

// BucketID returns the profile's frozen performance bucket ID, if present on the snapshot members.
func (p *Pool) BucketID() ([32]byte, bool) {
	return p.bucketID, p.hasBucketID
}

// Summary describes the pool for a NO_CAPACITY answer: its profile and epoch, how many snapshot
// members it holds and why the others were left out.
func (p *Pool) Summary() string {
	s := fmt.Sprintf("pool of model %x profile %d at epoch %d: %d", p.Profile.ModelID[:], p.Profile.Version, p.Epoch.Number, len(p.Members))
	if p.Listed > 0 {
		s += fmt.Sprintf(" of %d snapshot members", p.Listed)
	} else {
		s += " members"
	}
	if len(p.Excluded) == 0 {
		return s
	}
	reasons := slices.Sorted(maps.Keys(p.Excluded))
	for i, r := range reasons {
		reasons[i] = fmt.Sprintf("%d %s", p.Excluded[r], r)
	}
	return s + " (left out: " + strings.Join(reasons, ", ") + ")"
}

// Member returns the pool member of operator.
func (p *Pool) Member(operator string) (dispatch.RosterMember, bool) {
	i, ok := p.byOperator[operator]
	if !ok {
		return dispatch.RosterMember{}, false
	}
	return p.Members[i], true
}

// Draw returns the full dispatch order of randomness r: the whole pool drawn without replacement,
// weighted, with at most maxAttempts rejection-sampling hashes per selection. When the snapshot
// header freezes stakeless_admission=true, the drawn order is stably partitioned by staked class
// (bonded members first, unbonded members second) via wire's dispatch.PartitionOrder. Availability
// does not enter it.
func (p *Pool) Draw(chainID string, r [32]byte, maxAttempts uint32) ([]dispatch.RosterMember, error) {
	if len(p.Members) == 0 {
		return nil, fmt.Errorf("%w: empty dispatch %s", ErrNoCapacity, p.Summary())
	}
	weighted := make([]dispatch.WeightedMember, len(p.Members))
	bySlot := make(map[uint32]dispatch.RosterMember, len(p.Members))
	for i, m := range p.Members {
		weighted[i] = dispatch.WeightedMember{Slot: m.Slot, Weight: m.CandidateWeight}
		bySlot[m.Slot] = m
	}
	order, err := dispatch.DrawOrder(chainID, r, weighted, maxAttempts)
	if err != nil {
		return nil, fmt.Errorf("draw dispatch order: %w", err)
	}
	if p.Epoch.StakelessAdmission {
		order, err = dispatch.PartitionOrder(order, func(slot uint32) (uint8, error) {
			if p.slotStaked(slot) {
				return 0, nil
			}
			return 1, nil
		})
		if err != nil {
			return nil, fmt.Errorf("partition dispatch order: %w", err)
		}
	}
	out := make([]dispatch.RosterMember, len(order))
	for i, slot := range order {
		out[i] = bySlot[slot]
	}
	return out, nil
}

// BuildPool reads the dispatch pool of profile at ep from the chain. A member is in the pool when
// the snapshot froze, in its weight_inputs.profiles entry for the profile, fresh declared support
// and inference capability, and froze for the member no tombstone or unbonding, a nonzero jail
// factor, an available bond of at least the entry's minimum stake, and a positive candidate_weight.
// Weights are taken as frozen, never computed: the chain derives candidate_weight from the same
// entry, the frozen member inputs and the Worker coefficients frozen on the snapshot header, never
// from current Task params. An in-pool member without weight inputs is ErrInvalidSnapshot.
func BuildPool(ctx context.Context, chainID string, src PoolSource, ep Epoch, profile Profile) (*Pool, error) {
	listed, err := src.SnapshotMembers(ctx, ep.SnapshotID)
	if err != nil {
		return nil, fmt.Errorf("read candidate pool snapshot %x: %w", ep.SnapshotID, err)
	}
	pool := &Pool{
		Epoch: ep, Profile: profile, Listed: len(listed),
		Excluded: map[string]int{}, byOperator: map[string]int{}, stakedBySlot: map[uint32]bool{},
	}
	for i, m := range listed {
		if i > 0 && listed[i-1].GetCandidateSlot() >= m.GetCandidateSlot() {
			return nil, fmt.Errorf("candidate pool snapshot %x members are not in ascending slot order", ep.SnapshotID)
		}
		view, err := src.SnapshotMember(ctx, ep.SnapshotID, m.GetOperatorAddress(), profile)
		if err != nil {
			return nil, fmt.Errorf("read candidate pool member %s: %w", m.GetOperatorAddress(), err)
		}
		if !view.GetInPool() || view.GetSlot() != m.GetCandidateSlot() || view.GetSlotVersion() != m.GetSlotVersion() {
			return nil, fmt.Errorf("candidate pool member %s: snapshot views disagree on its slot", m.GetOperatorAddress())
		}
		weight, excluded, entry, err := poolEligibility(ep, view, profile)
		if err != nil {
			return nil, fmt.Errorf("candidate pool member %s: %w", m.GetOperatorAddress(), err)
		}
		if excluded != "" {
			pool.Excluded[excluded]++
			continue
		}
		pool.byOperator[m.GetOperatorAddress()] = len(pool.Members)
		if ep.StakelessAdmission {
			pool.stakedBySlot[m.GetCandidateSlot()] = view.GetWeightInputs().GetStaked()
		} else {
			pool.stakedBySlot[m.GetCandidateSlot()] = true
		}
		if !pool.hasBucketID && entry != nil && len(entry.GetBucketId()) == 32 {
			copy(pool.bucketID[:], entry.GetBucketId())
			pool.hasBucketID = true
		}
		pool.Members = append(pool.Members, dispatch.RosterMember{
			Slot:            m.GetCandidateSlot(),
			SlotVersion:     m.GetSlotVersion(),
			OperatorAddress: m.GetOperatorAddress(),
			CandidateWeight: weight,
		})
	}
	return pool, nil
}

const candidateWeightPPMMax = uint32(1_000_000)

// poolEligibility applies the pool conditions for one (model_id, profile_version) under ep's frozen
// weight rule and stakeless-admission switch. It returns the accepted candidate weight and an empty
// reason when the member is in the pool, or a non-empty exclusion reason when left out.
func poolEligibility(ep Epoch, view *hubv1.CandidatePoolSnapshotMemberViewV1, profile Profile) (uint64, string, *hubv1.CandidateProfileWeightInputV1, error) {
	in := view.GetWeightInputs()
	if in == nil {
		return 0, "", nil, fmt.Errorf("%w: in-pool member without weight inputs", ErrInvalidSnapshot)
	}
	entry, failed, err := profileExclusion(ep, view, in, profile)
	if err != nil {
		return 0, "", nil, err
	}
	if view.GetCandidateWeight() == 0 {
		if failed != "" {
			return 0, "zero candidate_weight: " + failed, entry, nil
		}
		return 0, "zero candidate_weight", entry, nil
	}
	if failed != "" {
		return 0, failed, entry, nil
	}
	weight := view.GetCandidateWeight()
	if ep.EffectiveWeightRule() == 2 {
		if ep.ScoreFloorPPM == 0 || uint64(ep.WorkerStakeWeightPPM)+uint64(ep.WorkerPerformanceWeightPPM) != 1_000_000 {
			return 0, "", nil, fmt.Errorf("%w: weight rule 2 snapshot header has invalid scoring params (floor=%d, stake=%d, perf=%d)",
				ErrInvalidSnapshot, ep.ScoreFloorPPM, ep.WorkerStakeWeightPPM, ep.WorkerPerformanceWeightPPM)
		}
		activeBond, err := atomicUnitsU64(in.GetActiveBond())
		if err != nil {
			return 0, "", nil, fmt.Errorf("active bond: %w", err)
		}
		minStake, err := atomicUnitsU64(entry.GetMinStakeSnapshot())
		if err != nil {
			return 0, "", nil, fmt.Errorf("min stake: %w", err)
		}
		computed, err := dispatch.CandidateWeightV2(
			activeBond, minStake, ep.ScoreFloorPPM,
			entry.GetWorkerPerformancePpm(), in.GetWorkerPenaltyFactorPpm(),
			ep.WorkerStakeWeightPPM, ep.WorkerPerformanceWeightPPM, candidateWeightPPMMax,
		)
		if err != nil {
			return 0, "", nil, fmt.Errorf("compute weight rule 2: %w", err)
		}
		if uint64(computed) != weight {
			return 0, "", nil, fmt.Errorf("snapshot candidate_weight %d disagrees with weight rule 2 formula %d", weight, computed)
		}
	}
	return weight, "", entry, nil
}

// profileExclusion names the first pool condition other than the weight the member fails for the
// profile, empty when it meets them all. Support, minimum stake and inference capability are facts
// of that profile, so they are read from its weight_inputs.profiles entry, matched on both
// model_id and profile_version; a member without an entry is not in the pool. The member-wide
// inference_capable is only a summary and is not read. The view's top-level copies, when present,
// must agree with the entry: a pool built from contradicting facts could differ from the chain's
// by one member, and either direction fails a challenge.
func profileExclusion(ep Epoch, view *hubv1.CandidatePoolSnapshotMemberViewV1, in *hubv1.CandidateWeightInputsV1, profile Profile) (*hubv1.CandidateProfileWeightInputV1, string, error) {
	entry, err := profileEntry(in, profile)
	if err != nil {
		return nil, "", err
	}
	if entry == nil {
		return nil, "no weight inputs for the profile", nil
	}
	if view.ProfileSupportFresh != nil && view.GetProfileSupportFresh() != entry.GetProfileSupportFresh() {
		return nil, "", fmt.Errorf("profile_support_fresh disagrees with the profile entry")
	}
	minStake, err := atomicUnits(entry.GetMinStakeSnapshot())
	if err != nil {
		return nil, "", fmt.Errorf("min stake: %w", err)
	}
	if view.MinStakeSnapshot != nil {
		top, err := atomicUnits(view.GetMinStakeSnapshot())
		if err != nil {
			return nil, "", fmt.Errorf("min stake: %w", err)
		}
		if top.Cmp(minStake) != 0 {
			return nil, "", fmt.Errorf("min_stake_snapshot disagrees with the profile entry")
		}
	}
	switch {
	case !entry.GetProfileSupportFresh():
		return entry, "profile support not fresh", nil
	case !entry.GetInferenceCapable():
		return entry, "not inference capable for the profile", nil
	case in.GetUnbonding():
		return entry, "unbonding", nil
	case in.GetTombstoned():
		return entry, "tombstoned", nil
	}
	if ep.EffectiveWeightRule() == 2 {
		if in.GetWorkerPenaltyFactorPpm() == 0 {
			return entry, "zero worker_penalty_factor_ppm", nil
		}
		if entry.GetWorkerPerformancePpm() == 0 {
			return entry, "zero worker_performance_ppm", nil
		}
	} else if in.GetCandidateJailFactorPpm() == 0 {
		return entry, "jailed", nil
	}
	if !ep.StakelessAdmission {
		if in.GetActiveBond() != nil {
			active, err := atomicUnits(in.GetActiveBond())
			if err != nil {
				return nil, "", fmt.Errorf("active bond: %w", err)
			}
			if active.Cmp(minStake) < 0 {
				return entry, "active bond below min stake", nil
			}
		}
		available, err := atomicUnits(in.GetAvailableBond())
		if err != nil {
			return nil, "", fmt.Errorf("available bond: %w", err)
		}
		if available.Cmp(minStake) < 0 {
			return entry, "available bond below min stake", nil
		}
	}
	return entry, "", nil
}

func atomicUnitsU64(a *sharedv1.Amount) (uint64, error) {
	n, err := atomicUnits(a)
	if err != nil {
		return 0, err
	}
	if !n.IsUint64() {
		return 0, fmt.Errorf("amount %q exceeds uint64", a.GetAtomicUnits())
	}
	return n.Uint64(), nil
}

// profileEntry returns the weight inputs of profile, or nil when the member has none. Two entries
// for one profile are a malformed view.
func profileEntry(in *hubv1.CandidateWeightInputsV1, profile Profile) (*hubv1.CandidateProfileWeightInputV1, error) {
	var found *hubv1.CandidateProfileWeightInputV1
	for _, e := range in.GetProfiles() {
		if e.GetProfileVersion() != profile.Version || !bytes.Equal(e.GetModelId(), profile.ModelID[:]) {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("duplicate weight inputs for the profile")
		}
		found = e
	}
	return found, nil
}

// atomicUnits parses a canonical unsigned decimal amount: digits only, no leading zero.
func atomicUnits(a *sharedv1.Amount) (*big.Int, error) {
	s := a.GetAtomicUnits()
	if s == "" || len(s) > 1 && s[0] == '0' {
		return nil, fmt.Errorf("amount %q is not canonical", s)
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return nil, fmt.Errorf("amount %q is not canonical", s)
		}
	}
	n, _ := new(big.Int).SetString(s, 10)
	return n, nil
}

// PoolCache keeps built pools per (epoch, profile); a pool never changes once its snapshot is
// active.
type PoolCache struct {
	chainID string
	src     PoolSource

	mu    sync.Mutex
	pools map[poolKey]*Pool
}

type poolKey struct {
	epoch    uint64
	snapshot [32]byte
	profile  Profile
}

// NewPoolCache builds pools from src on first use.
func NewPoolCache(chainID string, src PoolSource) *PoolCache {
	return &PoolCache{chainID: chainID, src: src, pools: map[poolKey]*Pool{}}
}

// Pool returns the dispatch pool of profile at ep.
func (c *PoolCache) Pool(ctx context.Context, ep Epoch, profile Profile) (*Pool, error) {
	key := poolKey{epoch: ep.Number, snapshot: ep.SnapshotID, profile: profile}
	c.mu.Lock()
	pool, ok := c.pools[key]
	c.mu.Unlock()
	if ok {
		return pool, nil
	}
	pool, err := BuildPool(ctx, c.chainID, c.src, ep, profile)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if prev, ok := c.pools[key]; ok {
		return prev, nil
	}
	c.pools[key] = pool
	return pool, nil
}

// Cached returns the dispatch pool of profile at ep when it was built already, without reading the
// chain.
func (c *PoolCache) Cached(ep Epoch, profile Profile) (*Pool, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pool, ok := c.pools[poolKey{epoch: ep.Number, snapshot: ep.SnapshotID, profile: profile}]
	return pool, ok
}

// DropBefore forgets the pools of epochs before epoch, once no unexpired order can reference them.
func (c *PoolCache) DropBefore(epoch uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key := range c.pools {
		if key.epoch < epoch {
			delete(c.pools, key)
		}
	}
}
