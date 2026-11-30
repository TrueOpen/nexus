package app

import (
	"context"
	"errors"
	"testing"
	"time"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
)

// floorChain serves the three reads of the bond floor check.
type floorChain struct {
	chaincli.Client
	floors    chaincli.WorkerBondFloors
	floorsErr error
	tier      uint32
	tierErr   error
	bonds     map[string]uint64
	bondErr   error

	floorReads, tierReads, bondReads int
}

func (c *floorChain) QueryWorkerBondFloors(context.Context) (chaincli.WorkerBondFloors, error) {
	c.floorReads++
	return c.floors, c.floorsErr
}

func (c *floorChain) QueryProfile(_ context.Context, modelID string, version uint32) (chaincli.ProfileState, error) {
	c.tierReads++
	return chaincli.ProfileState{ModelID: modelID, ProfileVersion: version, ResourceTier: c.tier}, c.tierErr
}

func (c *floorChain) QueryServiceBond(_ context.Context, operator string) (*hubv1.ServiceBondState, error) {
	c.bondReads++
	if c.bondErr != nil {
		return nil, c.bondErr
	}
	bond, ok := c.bonds[operator]
	if !ok {
		return nil, chaincli.ErrNotFound
	}
	return &hubv1.ServiceBondState{OperatorAddress: operator, EffectiveActiveBond: bond, ActiveBond: bond + 500}, nil
}

func (c *floorChain) QueryWorkerQuota(context.Context, string) (chaincli.WorkerQuota, error) {
	return chaincli.WorkerQuota{}, nil
}

type floorClock struct{ t time.Time }

func (c *floorClock) now() time.Time { return c.t }

// The rule is the chain's: below when effective_active_bond < the floor of the Profile's resource
// tier. A tier without a floor, and a chain without floors, restrict nobody.
func TestWorkerBondFloorFollowsTheChainRule(t *testing.T) {
	chain := &floorChain{floors: chaincli.WorkerBondFloors{2: 1000, 3: 9000}, tier: 2,
		bonds: map[string]uint64{"low": 999, "exact": 1000, "high": 5000}}
	clock := &floorClock{t: time.Unix(1000, 0)}
	f := newWorkerBondFloor(chain, chain, time.Second, clock.now)
	ctx := context.Background()
	model := []byte{0xaa}

	for operator, want := range map[string]bool{"low": true, "exact": false, "high": false, "no-bond-row": true} {
		below, known, _, floor := f.BelowFloor(ctx, operator, model, 1)
		if !known || below != want || floor != 1000 {
			t.Fatalf("%s: below %v known %v floor %d, want below %v at floor 1000", operator, below, known, floor, want)
		}
	}
	// The effective bond decides, not the active bond (which is 500 higher in this fixture).
	if below, _, bond, _ := f.BelowFloor(ctx, "low", model, 1); !below || bond != 999 {
		t.Fatalf("the active bond was compared instead of the effective bond: bond %d", bond)
	}
	// Another tier has another floor; a tier without an entry has none and reads no bond.
	chain.tier = 3
	if below, known, _, floor := f.BelowFloor(ctx, "high", []byte{0xbb}, 1); !known || !below || floor != 9000 {
		t.Fatalf("tier 3: below %v known %v floor %d", below, known, floor)
	}
	chain.tier = 7
	reads := chain.bondReads
	if below, known, _, _ := f.BelowFloor(ctx, "low", []byte{0xcc}, 1); below || !known || chain.bondReads != reads {
		t.Fatalf("a tier without a floor: below %v known %v, bond reads %d", below, known, chain.bondReads-reads)
	}
	// A chain without floors: only the parameters are read.
	empty := &floorChain{floors: chaincli.WorkerBondFloors{}}
	g := newWorkerBondFloor(empty, empty, time.Second, clock.now)
	if below, known, _, _ := g.BelowFloor(ctx, "low", model, 1); below || !known || empty.tierReads+empty.bondReads != 0 {
		t.Fatalf("no floors: below %v known %v, %d other reads", below, known, empty.tierReads+empty.bondReads)
	}
}

// Reads are cached (parameters 30 s, a Profile's tier for good, a bond for the refresh interval);
// a bond that changes is seen after the interval; what cannot be read answers "not known".
func TestWorkerBondFloorCachesAndFailsOpen(t *testing.T) {
	chain := &floorChain{floors: chaincli.WorkerBondFloors{2: 1000}, tier: 2, bonds: map[string]uint64{"w": 1500}}
	clock := &floorClock{t: time.Unix(1000, 0)}
	f := newWorkerBondFloor(chain, chain, 2*time.Second, clock.now)
	ctx := context.Background()
	model := []byte{0xaa}
	for i := 0; i < 5; i++ {
		if below, known, _, _ := f.BelowFloor(ctx, "w", model, 1); below || !known {
			t.Fatalf("read %d: below %v known %v", i, below, known)
		}
	}
	if chain.floorReads != 1 || chain.tierReads != 1 || chain.bondReads != 1 {
		t.Fatalf("reads = params %d, profile %d, bond %d; want one each", chain.floorReads, chain.tierReads, chain.bondReads)
	}
	// A slash takes the Worker below the floor: seen once the bond is read again.
	chain.bonds["w"] = 800
	clock.t = clock.t.Add(3 * time.Second)
	if below, known, bond, _ := f.BelowFloor(ctx, "w", model, 1); !below || !known || bond != 800 {
		t.Fatalf("after the slash: below %v known %v bond %d", below, known, bond)
	}
	// A failed bond read keeps the last answer; a governance change of the floor is seen after 30 s.
	chain.bondErr = errors.New("endpoint unavailable")
	clock.t = clock.t.Add(3 * time.Second)
	if below, known, _, _ := f.BelowFloor(ctx, "w", model, 1); !below || !known {
		t.Fatalf("a failed read dropped the last known bond: below %v known %v", below, known)
	}
	chain.bondErr, chain.floors = nil, chaincli.WorkerBondFloors{2: 500}
	clock.t = clock.t.Add(31 * time.Second)
	if below, known, _, floor := f.BelowFloor(ctx, "w", model, 1); below || !known || floor != 500 {
		t.Fatalf("after the floor was lowered: below %v known %v floor %d", below, known, floor)
	}

	// Nothing readable at all: not known, so the order is offered and the chain decides.
	for name, broken := range map[string]*floorChain{
		"params":  {floorsErr: errors.New("down")},
		"profile": {floors: chaincli.WorkerBondFloors{2: 1000}, tierErr: errors.New("down")},
		"bond":    {floors: chaincli.WorkerBondFloors{2: 1000}, tier: 2, bondErr: errors.New("down")},
	} {
		h := newWorkerBondFloor(broken, broken, time.Second, clock.now)
		if below, known, _, _ := h.BelowFloor(ctx, "w", model, 1); below || known {
			t.Fatalf("unreadable %s: below %v known %v, want not known", name, below, known)
		}
	}
}

// The floor reader is built with the quota check and switched off with it.
func TestWorkerBondFloorWiring(t *testing.T) {
	chain := &floorChain{floors: chaincli.WorkerBondFloors{2: 1000}, tier: 2, bonds: map[string]uint64{"w": 1}}
	_, _, floor := workerQuota(orderDispatchDeps{Config: config.DispatchConfig{WorkerQuotaRefreshMs: 1}, HubChain: chain}, &orderDispatch{})
	if floor == nil {
		t.Fatal("the quota check is on but no bond floor reader was built")
	}
	if below, known, _, _ := floor.BelowFloor(context.Background(), "w", []byte{1}, 1); !below || !known {
		t.Fatalf("below %v known %v", below, known)
	}
	if _, _, off := workerQuota(orderDispatchDeps{Config: config.DispatchConfig{}, HubChain: chain}, &orderDispatch{}); off != nil {
		t.Fatal("worker_quota_refresh_ms 0 must switch the bond floor check off too")
	}
}
