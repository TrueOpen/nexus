package app

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
)

const (
	capWorker   = "trueopen1zvu7fv746e8xst25p73vy530l9nuv8v9fv5zaw"
	capVerifier = "trueopen1zf9uhzpsk53yhgjf2hm5cydkddtxf8dwxynlcy"
)

var (
	capModel   = [32]byte{0x09, 0xe8}
	capProfile = dispatchdraw.Profile{ModelID: capModel, Version: 1}
	capEpoch   = dispatchdraw.Epoch{Number: 23, ReferenceHeight: 13800, SnapshotID: [32]byte{0x14}}
)

type capEpochs struct{}

func (capEpochs) EpochOf(context.Context, uint64) (dispatchdraw.Epoch, error) { return capEpoch, nil }
func (capEpochs) StartHeight(_ context.Context, e uint64) (uint64, error)     { return e * 600, nil }

type capProfiles struct{}

func (capProfiles) SnapshotProfiles(context.Context, [32]byte) ([]dispatchdraw.Profile, error) {
	return []dispatchdraw.Profile{capProfile}, nil
}

// capPool is the testnet pool of 2026-12-16 in small: a Worker inference capable for the video
// profile and a reference Verifier that is not.
type capPool struct{}

func (capPool) SnapshotMembers(context.Context, [32]byte) ([]*hubv1.CandidatePoolMemberViewV1, error) {
	return []*hubv1.CandidatePoolMemberViewV1{
		{CandidateSlot: 0, SlotVersion: 1, OperatorAddress: capVerifier},
		{CandidateSlot: 1, SlotVersion: 1, OperatorAddress: capWorker},
	}, nil
}

func (capPool) SnapshotMember(_ context.Context, _ [32]byte, operator string, profile dispatchdraw.Profile) (*hubv1.CandidatePoolSnapshotMemberViewV1, error) {
	slot, inference := uint32(1), true
	if operator == capVerifier {
		slot, inference = 0, false
	}
	weight, fresh := uint64(1), true
	stake := &sharedv1.Amount{AtomicUnits: "1000000"}
	return &hubv1.CandidatePoolSnapshotMemberViewV1{
		InPool: true, Slot: slot, SlotVersion: 1, BindingHash: bytes.Repeat([]byte{0xbb}, 32),
		WeightInputs: &hubv1.CandidateWeightInputsV1{
			ActiveBond: &sharedv1.Amount{AtomicUnits: "5000000000"}, AvailableBond: &sharedv1.Amount{AtomicUnits: "5000000000"},
			CandidateJailFactorPpm: 1_000_000, InferenceCapable: inference,
			Profiles: []*hubv1.CandidateProfileWeightInputV1{{
				ModelId: profile.ModelID[:], ProfileVersion: profile.Version, ProfileSupportFresh: true, MinStakeSnapshot: stake, InferenceCapable: inference,
			}},
		},
		ProfileSupportFresh: &fresh, MinStakeSnapshot: stake, CandidateWeight: &weight,
	}, nil
}

// The public capacity counts only the profile's Workers with a bound stream: the reference Verifier
// is connected but never counted, a stopped Worker stops counting, and a draining Builder counts
// none.
func TestPublicCapacityCountsConnectedWorkersOnly(t *testing.T) {
	connected := map[string]bool{capVerifier: true, capWorker: true}
	c := dispatchdraw.NewCapacity(capEpochs{}, capProfiles{}, dispatchdraw.NewPoolCache("trueopen-testnet-1", capPool{}),
		func(context.Context) (uint64, error) { return 14000, nil }, func(op string) bool { return connected[op] })
	draining := false
	isDraining := func() bool { return draining }
	if got := publicCapacity(c, isDraining); got != nil {
		t.Fatalf("before the first read: %+v", got)
	}
	if err := c.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := publicCapacity(c, isDraining)
	if got == nil || got.Epoch != 23 || !got.AcceptingOrders || got.Stale || len(got.Profiles) != 1 {
		t.Fatalf("capacity = %+v", got)
	}
	p := got.Profiles[0]
	if p.ModelID != "0x09e8"+strings.Repeat("00", 30) || p.ProfileVersion != 1 || p.PoolWorkers != 1 || p.DispatchableWorkers != 1 {
		t.Fatalf("profile = %+v", p)
	}
	connected[capWorker] = false
	if p := publicCapacity(c, isDraining).Profiles[0]; p.PoolWorkers != 1 || p.DispatchableWorkers != 0 {
		t.Fatalf("after the Worker's stream ended: %+v", p)
	}
	connected[capWorker] = true
	draining = true
	got = publicCapacity(c, isDraining)
	if got.AcceptingOrders || got.Profiles[0].DispatchableWorkers != 0 {
		t.Fatalf("while draining: %+v", got)
	}
	raw, _ := json.Marshal(got)
	for _, field := range []string{`"dispatchable_workers":0`, `"pool_workers":1`, `"accepting_orders":false`, `"model_id":"0x09e8`} {
		if !strings.Contains(string(raw), field) {
			t.Fatalf("json %s lacks %s", raw, field)
		}
	}
	if publicCapacity(nil, nil) != nil {
		t.Fatal("no capacity must publish none")
	}
}
