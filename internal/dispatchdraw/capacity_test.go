package dispatchdraw

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
)

// fakeProfiles lists fixed profiles and counts the reads.
type fakeProfiles struct {
	mu       sync.Mutex
	profiles []Profile
	err      error
	calls    int
}

func (f *fakeProfiles) SnapshotProfiles(context.Context, [32]byte) ([]Profile, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.profiles, f.err
}

type reachableSet struct {
	mu  sync.Mutex
	ops map[string]bool
}

func (r *reachableSet) set(op string, up bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ops[op] = up
}

func (r *reachableSet) reachable(op string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ops[op]
}

func fixedHeight(h uint64) func(context.Context) (uint64, error) {
	return func(context.Context) (uint64, error) { return h, nil }
}

func capacityOf(v CapacityView, p Profile) (ProfileCapacity, bool) {
	for _, pc := range v.Profiles {
		if pc.Profile == p {
			return pc, true
		}
	}
	return ProfileCapacity{}, false
}

// The count follows reachability live: a Worker whose stream ends stops counting at the next View,
// without a chain read; the pool is read once per epoch.
func TestCapacityCountsReachablePoolMembersLive(t *testing.T) {
	src := vectorPoolSource()
	profiles := &fakeProfiles{profiles: []Profile{vectorProfile}}
	reach := &reachableSet{ops: map[string]bool{vectorOp1: true, vectorOp7: true, "trueopen1notinpool": true}}
	c := NewCapacity(&fakeEpochs{byHeight: map[uint64]Epoch{150: vectorEpoch}}, profiles, NewPoolCache(vectorChainID, src), fixedHeight(150), reach.reachable)

	if v := c.View(); v.Known || len(v.Profiles) != 0 {
		t.Fatalf("before the first read: %+v", v)
	}
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	v := c.View()
	pc, ok := capacityOf(v, vectorProfile)
	if !v.Known || v.Epoch != 1 || !ok || pc.PoolMembers != 3 || pc.Reachable != 2 {
		t.Fatalf("view = %+v", v)
	}
	reach.set(vectorOp1, false)
	reach.set(vectorOp7, false)
	if pc, _ := capacityOf(c.View(), vectorProfile); pc.Reachable != 0 {
		t.Fatalf("reachable after the streams ended = %d, want 0", pc.Reachable)
	}
	reach.set(vectorOp3, true)
	if pc, _ := capacityOf(c.View(), vectorProfile); pc.Reachable != 1 {
		t.Fatalf("reachable after a stream bound = %d, want 1", pc.Reachable)
	}
	for i := 0; i < 3; i++ {
		if err := c.Refresh(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if profiles.calls != 1 || src.listCalls != 1 {
		t.Fatalf("same epoch read the chain again: %d profile lists, %d pool lists", profiles.calls, src.listCalls)
	}
}

// A member not inference capable for the profile (a reference Verifier) is not in the pool and is
// never counted, even with a stream bound.
func TestCapacityLeavesOutMembersNotInferenceCapable(t *testing.T) {
	src := vectorPoolSource()
	src.members[1].views[vectorProfile].WeightInputs.Profiles[0].InferenceCapable = false
	reach := &reachableSet{ops: map[string]bool{vectorOp1: true, vectorOp3: true, vectorOp7: true}}
	c := NewCapacity(&fakeEpochs{byHeight: map[uint64]Epoch{150: vectorEpoch}}, &fakeProfiles{profiles: []Profile{vectorProfile}},
		NewPoolCache(vectorChainID, src), fixedHeight(150), reach.reachable)
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if pc, _ := capacityOf(c.View(), vectorProfile); pc.PoolMembers != 2 || pc.Reachable != 2 {
		t.Fatalf("capacity = %+v, want 2 pool members, 2 reachable", pc)
	}
}

// A failed read keeps the pools held and reports the error until a good read.
func TestCapacityKeepsPoolsOnAFailedRead(t *testing.T) {
	src := vectorPoolSource()
	profiles := &fakeProfiles{profiles: []Profile{vectorProfile}}
	reach := &reachableSet{ops: map[string]bool{vectorOp3: true}}
	next := vectorEpoch
	next.Number, next.SnapshotID = 2, fill32(0x67)
	epochs := &fakeEpochs{byHeight: map[uint64]Epoch{150: vectorEpoch, 250: next}}
	height := uint64(150)
	c := NewCapacity(epochs, profiles, NewPoolCache(vectorChainID, src), func(context.Context) (uint64, error) { return height, nil }, reach.reachable)
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	height = 250
	profiles.err = errors.New("chain down")
	if err := c.Refresh(context.Background()); err == nil {
		t.Fatal("a failed profile read must fail the refresh")
	}
	v := c.View()
	if pc, _ := capacityOf(v, vectorProfile); v.Err == nil || v.Epoch != 1 || pc.Reachable != 1 {
		t.Fatalf("view after a failed read = %+v", v)
	}
	profiles.err = nil
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v := c.View(); v.Err != nil || v.Epoch != 2 {
		t.Fatalf("view after the next good read = %+v", v)
	}
	height = 999
	if err := c.Refresh(context.Background()); err == nil || c.View().Epoch != 2 {
		t.Fatal("an unresolved epoch must fail the refresh and keep the pools held")
	}
}

// fakeProfileChain answers the member walk and the selector-less member views.
type fakeProfileChain struct {
	members []*hubv1.CandidatePoolMemberViewV1
	views   map[string]*hubv1.CandidatePoolSnapshotMemberViewV1
	keys    []chaincli.CandidatePoolMemberKey
}

func (f *fakeProfileChain) QueryCandidatePoolMembers(context.Context, []byte, []byte) ([]*hubv1.CandidatePoolMemberViewV1, []byte, error) {
	return f.members, nil, nil
}

func (f *fakeProfileChain) QueryCandidatePoolSnapshotMember(_ context.Context, key chaincli.CandidatePoolMemberKey) (*hubv1.CandidatePoolSnapshotMemberViewV1, error) {
	f.keys = append(f.keys, key)
	return f.views[key.Operator], nil
}

// The profiles are read without a selector and only inference-capable entries count.
func TestChainPoolsSnapshotProfiles(t *testing.T) {
	other := Profile{ModelID: otherModel, Version: 2}
	worker := eligibleViewFor(vectorProfile, 1, 1, 1, true)
	worker.WeightInputs.Profiles = append(worker.WeightInputs.Profiles, eligibleViewFor(other, 1, 1, 1, true).WeightInputs.Profiles[0])
	verifier := eligibleViewFor(vectorProfile, 3, 1, 1, true)
	verifierModel := fill32(0x79)
	verifier.WeightInputs.Profiles[0].ModelId = verifierModel[:]
	verifier.WeightInputs.Profiles[0].InferenceCapable = false
	chain := &fakeProfileChain{
		members: []*hubv1.CandidatePoolMemberViewV1{{CandidateSlot: 1, SlotVersion: 1, OperatorAddress: vectorOp1}, {CandidateSlot: 3, SlotVersion: 1, OperatorAddress: vectorOp3}},
		views:   map[string]*hubv1.CandidatePoolSnapshotMemberViewV1{vectorOp1: worker, vectorOp3: verifier},
	}
	got, err := ChainPools{Chain: chain}.SnapshotProfiles(context.Background(), vectorSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	if want := []Profile{vectorProfile, other}; !reflect.DeepEqual(got, want) {
		t.Fatalf("profiles = %v, want %v", got, want)
	}
	for _, key := range chain.keys {
		if key.ModelID != nil || key.ProfileVersion != 0 {
			t.Fatalf("member read with a profile selector: %+v", key)
		}
	}
}

// With RequireStanding a connected member counts only while it holds a live standing handraise
// naming the profile: a Worker that drains stays connected, stops re-signing, and stops counting
// when its last handraise lapses. A handraise with no free slot still counts (a busy Worker).
func TestCapacityRequiresALiveStandingHandraise(t *testing.T) {
	src := vectorPoolSource()
	reach := &reachableSet{ops: map[string]bool{vectorOp1: true, vectorOp7: true}}
	c := NewCapacity(&fakeEpochs{byHeight: map[uint64]Epoch{150: vectorEpoch}}, &fakeProfiles{profiles: []Profile{vectorProfile}},
		NewPoolCache(vectorChainID, src), fixedHeight(150), reach.reachable)
	other := Profile{ModelID: [32]byte{0xee}, Version: 1}
	handraiseFor := func(p Profile, free uint32) *taskv1.StandingHandraiseV1 {
		return &taskv1.StandingHandraiseV1{FreeSlotCount: free,
			Profiles: []*taskv1.DispatchProfileV1{{ModelId: p.ModelID[:], ProfileVersion: p.Version}}}
	}
	var mu sync.Mutex
	standing := map[string]*taskv1.StandingHandraiseV1{
		vectorOp1: handraiseFor(vectorProfile, 2),
		vectorOp7: handraiseFor(vectorProfile, 0), // every slot taken: still a Worker of the profile
		vectorOp3: handraiseFor(vectorProfile, 2), // a handraise but no stream
	}
	c.RequireStanding(func(op string) (*taskv1.StandingHandraiseV1, bool) {
		mu.Lock()
		defer mu.Unlock()
		h, ok := standing[op]
		return h, ok
	})
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		pc, ok := capacityOf(c.View(), vectorProfile)
		if !ok || pc.PoolMembers != 3 {
			t.Fatalf("view = %+v", c.View())
		}
		return pc.Reachable
	}
	set := func(op string, h *taskv1.StandingHandraiseV1) {
		mu.Lock()
		defer mu.Unlock()
		if h == nil {
			delete(standing, op)
			return
		}
		standing[op] = h
	}
	if got := count(); got != 2 {
		t.Fatalf("reachable = %d, want the 2 connected members with a handraise", got)
	}
	set(vectorOp1, nil) // it drained: its handraise lapsed, its stream is still bound
	if got := count(); got != 1 {
		t.Fatalf("reachable = %d after a connected member's handraise lapsed, want 1", got)
	}
	set(vectorOp7, handraiseFor(other, 2)) // connected and offering, but another profile
	if got := count(); got != 0 {
		t.Fatalf("reachable = %d, want 0: no connected member offers this profile", got)
	}
	set(vectorOp1, handraiseFor(vectorProfile, 1)) // it reopened
	if got := count(); got != 1 {
		t.Fatalf("reachable = %d after the member reopened, want 1", got)
	}
}
