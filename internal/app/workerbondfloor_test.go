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

// bondRow is a Worker's bond row as the chain stores it.
type bondRow struct {
	active, effective, effectiveEpoch uint64
}

// bonded is the row of a Worker that bonded amount once and never topped up: registration leaves
// effective_active_bond and effective_bond_epoch zero.
func bonded(amount uint64) bondRow { return bondRow{active: amount} }

// floorChain serves the reads of the bond floor check.
type floorChain struct {
	chaincli.Client
	floors      chaincli.WorkerBondFloors
	floorsErr   error
	tier        uint32
	tierErr     error
	bonds       map[string]bondRow
	bondErr     error
	epochLength uint64
	epochErr    error

	floorReads, tierReads, bondReads, epochReads int
}

func (c *floorChain) QueryEpochLengthBlocks(context.Context) (uint64, error) {
	c.epochReads++
	return c.epochLength, c.epochErr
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
	return &hubv1.ServiceBondState{OperatorAddress: operator, ActiveBond: bond.active,
		EffectiveActiveBond: bond.effective, EffectiveBondEpoch: bond.effectiveEpoch}, nil
}

func (c *floorChain) QueryWorkerQuota(context.Context, string) (chaincli.WorkerQuota, error) {
	return chaincli.WorkerQuota{}, nil
}

type floorClock struct{ t time.Time }

func (c *floorClock) now() time.Time { return c.t }

// floorHead is the chain height the order path has seen.
type floorHead struct{ height uint64 }

func (h *floorHead) head() uint64 { return h.height }

// The rule is the chain's: below when the bond in force in the current epoch < the floor of the
// Profile's resource tier. A tier without a floor, and a chain without floors, restrict nobody.
func TestWorkerBondFloorFollowsTheChainRule(t *testing.T) {
	chain := &floorChain{floors: chaincli.WorkerBondFloors{2: 1000, 3: 9000}, tier: 2, epochLength: 100,
		bonds: map[string]bondRow{"low": bonded(999), "exact": bonded(1000), "high": bonded(5000)}}
	clock := &floorClock{t: time.Unix(1000, 0)}
	head := &floorHead{height: 250}
	f := newWorkerBondFloor(chain, chain, time.Second, clock.now, head.head)
	ctx := context.Background()
	model := []byte{0xaa}

	for operator, want := range map[string]bool{"low": true, "exact": false, "high": false, "no-bond-row": true} {
		below, known, _, floor := f.BelowFloor(ctx, operator, model, 1)
		if !known || below != want || floor != 1000 {
			t.Fatalf("%s: below %v known %v floor %d, want below %v at floor 1000", operator, below, known, floor, want)
		}
	}
	// A Worker that never topped up has no pending amount: its bond is compared without the epoch.
	if chain.epochReads != 0 {
		t.Fatalf("epoch length reads = %d, want none while no top-up is pending", chain.epochReads)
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
	g := newWorkerBondFloor(empty, empty, time.Second, clock.now, head.head)
	if below, known, _, _ := g.BelowFloor(ctx, "low", model, 1); below || !known || empty.tierReads+empty.bondReads != 0 {
		t.Fatalf("no floors: below %v known %v, %d other reads", below, known, empty.tierReads+empty.bondReads)
	}
}

// The bond in force is the chain's: effective_active_bond, the amount frozen before a top-up, counts
// only while the current epoch is before effective_bond_epoch; from that epoch on, and for a Worker
// that never topped up (the chain stores zero in both fields), active_bond counts. The chain never
// rewrites effective_active_bond once the epoch has passed.
func TestWorkerBondFloorUsesTheBondInForceInTheCurrentEpoch(t *testing.T) {
	chain := &floorChain{floors: chaincli.WorkerBondFloors{2: 1000}, tier: 2, epochLength: 100, bonds: map[string]bondRow{
		// Bonded once above the floor.
		"bonded-once": bonded(5000),
		// Topped up from 800 to 5000, in force from epoch 3.
		"topped-up": {active: 5000, effective: 800, effectiveEpoch: 3},
		// Topped up from 1200 to 5000: the frozen amount is above the floor already.
		"topped-up-above": {active: 5000, effective: 1200, effectiveEpoch: 3},
	}}
	clock := &floorClock{t: time.Unix(1000, 0)}
	head := &floorHead{height: 299} // the last height of epoch 2
	f := newWorkerBondFloor(chain, chain, time.Second, clock.now, head.head)
	ctx := context.Background()
	model := []byte{0xaa}
	check := func(operator string, wantBelow bool, wantBond uint64) {
		t.Helper()
		below, known, bond, floor := f.BelowFloor(ctx, operator, model, 1)
		if !known || below != wantBelow || bond != wantBond || floor != 1000 {
			t.Fatalf("%s at height %d: below %v known %v bond %d floor %d, want below %v bond %d", operator, head.height, below, known, bond, floor, wantBelow, wantBond)
		}
	}
	check("bonded-once", false, 5000)
	// Before the top-up's epoch the frozen previous amount counts.
	check("topped-up", true, 800)
	check("topped-up-above", false, 1200)
	// From the first height of that epoch the whole bond counts.
	head.height = 300
	check("topped-up", false, 5000)
	check("topped-up-above", false, 5000)
	check("bonded-once", false, 5000)
	head.height = 100_000
	check("topped-up", false, 5000)
	// The epoch length is a governed parameter: read again at a new height.
	chain.epochLength = 50_000 // height 100001 is epoch 2
	head.height = 100_001
	check("topped-up", true, 800)
	// A row whose frozen amount is above active_bond (not a state the chain keeps) counts at most
	// active_bond, as NormalizeEffectiveActiveBond clamps it.
	chain.bonds["odd"] = bondRow{active: 900, effective: 5000, effectiveEpoch: 3}
	check("odd", true, 900)
}

// Reads at one chain height are reused within the refresh interval; a new height reads the
// parameters and the bond rows again, so a slash or a parameter change is seen in the next block.
func TestWorkerBondFloorReadsAgainAtANewHeight(t *testing.T) {
	chain := &floorChain{floors: chaincli.WorkerBondFloors{2: 1000}, tier: 2, epochLength: 100, bonds: map[string]bondRow{"w": bonded(1500)}}
	clock := &floorClock{t: time.Unix(1000, 0)}
	head := &floorHead{height: 250}
	f := newWorkerBondFloor(chain, chain, time.Hour, clock.now, head.head)
	ctx := context.Background()
	model := []byte{0xaa}
	for i := 0; i < 3; i++ {
		if below, known, _, _ := f.BelowFloor(ctx, "w", model, 1); below || !known {
			t.Fatalf("read %d: below %v known %v", i, below, known)
		}
	}
	if chain.floorReads != 1 || chain.bondReads != 1 {
		t.Fatalf("same height: params %d, bond %d reads; want one each", chain.floorReads, chain.bondReads)
	}
	chain.bonds["w"] = bonded(800) // slashed in block 251
	head.height = 251
	if below, known, bond, _ := f.BelowFloor(ctx, "w", model, 1); !below || !known || bond != 800 {
		t.Fatalf("next block: below %v known %v bond %d", below, known, bond)
	}
	if chain.floorReads != 2 || chain.bondReads != 2 || chain.tierReads != 1 {
		t.Fatalf("next block: params %d, bond %d, tier %d reads; want 2, 2, 1", chain.floorReads, chain.bondReads, chain.tierReads)
	}
}

// A pending top-up cannot be judged without the current epoch: with no height seen yet, or an
// epoch length that cannot be read, the lower of the two amounts counts. The chain's figure is never
// below it, and the record lands at a later height, where a top-up can only have come into force.
// An older epoch length is kept over none.
func TestWorkerBondFloorWithoutTheEpochTakesTheLowerAmount(t *testing.T) {
	rows := func() map[string]bondRow {
		return map[string]bondRow{"topped-up": {active: 5000, effective: 800, effectiveEpoch: 3}, "bonded-once": bonded(800)}
	}
	clock := &floorClock{t: time.Unix(1000, 0)}
	ctx := context.Background()
	model := []byte{0xaa}

	noHead := &floorChain{floors: chaincli.WorkerBondFloors{2: 1000}, tier: 2, epochLength: 100, bonds: rows()}
	head := &floorHead{}
	f := newWorkerBondFloor(noHead, noHead, time.Second, clock.now, head.head)
	if below, known, bond, floor := f.BelowFloor(ctx, "topped-up", model, 1); !below || !known || bond != 800 || floor != 1000 {
		t.Fatalf("no height seen: below %v known %v bond %d floor %d, want the frozen 800", below, known, bond, floor)
	}
	if below, known, bond, _ := f.BelowFloor(ctx, "bonded-once", model, 1); !below || !known || bond != 800 {
		t.Fatalf("no height seen, bonded once: below %v known %v bond %d", below, known, bond)
	}

	noLength := &floorChain{floors: chaincli.WorkerBondFloors{2: 1000}, tier: 2, epochErr: errors.New("down"), bonds: rows()}
	head = &floorHead{height: 350} // epoch 3 once the length is known
	g := newWorkerBondFloor(noLength, noLength, time.Second, clock.now, head.head)
	if below, known, bond, _ := g.BelowFloor(ctx, "topped-up", model, 1); !below || !known || bond != 800 {
		t.Fatalf("unreadable epoch length: below %v known %v bond %d, want the frozen 800", below, known, bond)
	}
	noLength.epochErr, noLength.epochLength = nil, 100
	head.height = 351
	if below, known, bond, _ := g.BelowFloor(ctx, "topped-up", model, 1); below || !known || bond != 5000 {
		t.Fatalf("epoch 3: below %v known %v bond %d", below, known, bond)
	}
	noLength.epochErr = errors.New("down")
	head.height = 352
	if below, known, bond, _ := g.BelowFloor(ctx, "topped-up", model, 1); below || !known || bond != 5000 {
		t.Fatalf("a failed read dropped the last known epoch length: below %v known %v bond %d", below, known, bond)
	}
}

// Reads are cached (parameters 30 s, a Profile's tier for good, a bond for the refresh interval);
// a bond that changes is seen after the interval; what cannot be read answers "not known", and the
// dispatcher then offers no ticket.
func TestWorkerBondFloorCachesAndReportsUnknown(t *testing.T) {
	chain := &floorChain{floors: chaincli.WorkerBondFloors{2: 1000}, tier: 2, bonds: map[string]bondRow{"w": bonded(1500)}}
	clock := &floorClock{t: time.Unix(1000, 0)}
	head := &floorHead{height: 250}
	f := newWorkerBondFloor(chain, chain, 2*time.Second, clock.now, head.head)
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
	chain.bonds["w"] = bonded(800)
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

	// Nothing readable at all: not known.
	for name, broken := range map[string]*floorChain{
		"params":  {floorsErr: errors.New("down")},
		"profile": {floors: chaincli.WorkerBondFloors{2: 1000}, tierErr: errors.New("down")},
		"bond":    {floors: chaincli.WorkerBondFloors{2: 1000}, tier: 2, bondErr: errors.New("down")},
	} {
		h := newWorkerBondFloor(broken, broken, time.Second, clock.now, head.head)
		if below, known, _, _ := h.BelowFloor(ctx, "w", model, 1); below || known {
			t.Fatalf("unreadable %s: below %v known %v, want not known", name, below, known)
		}
	}
}

// The floor reader is built with the quota check and switched off with it.
func TestWorkerBondFloorWiring(t *testing.T) {
	chain := &floorChain{floors: chaincli.WorkerBondFloors{2: 1000}, tier: 2, bonds: map[string]bondRow{"w": bonded(1)}}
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
