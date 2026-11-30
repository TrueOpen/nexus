package app

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/dispatcher"
	"github.com/TrueOpen/nexus/internal/workerquota"
)

// workerQuota builds the Worker quota ledger, the Profile pricing reader and the Worker bond floor
// reader of the dispatcher.
// The ledger is nil, and nothing is checked, when dispatch.worker_quota_refresh_ms is 0 or the
// chain client cannot read hub.v1.Query/WorkerQuota. The nil interface (not a nil *Ledger in an
// interface) is returned then, so the dispatcher's own nil check holds.
func workerQuota(deps orderDispatchDeps, od *orderDispatch) (dispatcher.Quota, dispatcher.Pricing, dispatcher.BondFloor) {
	if deps.Config.WorkerQuotaRefreshMs == 0 {
		return nil, nil, nil
	}
	chain := deps.HubChain
	if chain == nil {
		chain = deps.TaskChain
	}
	refresh := time.Duration(deps.Config.WorkerQuotaRefreshMs) * time.Millisecond
	var floor dispatcher.BondFloor
	if reader, ok := chain.(chaincli.WorkerBondFloorReader); ok {
		floor = newWorkerBondFloor(chain, reader, refresh, time.Now)
	}
	reader, ok := chain.(chaincli.WorkerQuotaReader)
	if !ok {
		return nil, nil, floor
	}
	od.Quota = workerquota.New(quotaSource{reader}, workerquota.Options{Refresh: refresh})
	return od.Quota, &profilePricing{chain: chain, ratios: map[string]uint32{}}, floor
}

// bondFloorParamsRefresh is how long the Hub's Worker bond floors are used before they are read
// again: a governed parameter.
const bondFloorParamsRefresh = 30 * time.Second

// bondFloorChain is what the bond floor check reads from the chain.
type bondFloorChain interface {
	QueryProfile(ctx context.Context, modelID string, profileVersion uint32) (chaincli.ProfileState, error)
	QueryServiceBond(ctx context.Context, operator string) (*hubv1.ServiceBondState, error)
}

// workerBondFloor answers the dispatcher's bond floor question from three chain reads, each
// cached: the Hub's worker_bond_floor_by_tier (bondFloorParamsRefresh), the Profile's
// resource_tier (a registered Profile version never changes) and the Worker's
// effective_active_bond (the quota refresh interval). The rule is the chain's: the dispatch record
// is refused when effective_active_bond < floor of the Profile's tier. Whatever cannot be read
// answers "not known" and the order is offered.
type workerBondFloor struct {
	chain   bondFloorChain
	params  chaincli.WorkerBondFloorReader
	refresh time.Duration
	now     func() time.Time

	mu       sync.Mutex
	floors   chaincli.WorkerBondFloors
	floorsAt time.Time
	tiers    map[string]uint32
	bonds    map[string]cachedBond
}

type cachedBond struct {
	bond uint64
	at   time.Time
}

func newWorkerBondFloor(chain bondFloorChain, params chaincli.WorkerBondFloorReader, refresh time.Duration, now func() time.Time) *workerBondFloor {
	return &workerBondFloor{chain: chain, params: params, refresh: refresh, now: now,
		tiers: map[string]uint32{}, bonds: map[string]cachedBond{}}
}

func (f *workerBondFloor) BelowFloor(ctx context.Context, operator string, modelID []byte, profileVersion uint32) (below, known bool, bond, floor uint64) {
	floors, ok := f.readFloors(ctx)
	if !ok {
		return false, false, 0, 0
	}
	if len(floors) == 0 {
		return false, true, 0, 0 // no floor on this chain: nothing else is read
	}
	tier, ok := f.readTier(ctx, modelID, profileVersion)
	if !ok {
		return false, false, 0, 0
	}
	floor = floors[tier]
	if floor == 0 {
		return false, true, 0, 0
	}
	bond, ok = f.readBond(ctx, operator)
	if !ok {
		return false, false, 0, floor
	}
	return bond < floor, true, bond, floor
}

func (f *workerBondFloor) readFloors(ctx context.Context) (chaincli.WorkerBondFloors, bool) {
	now := f.now()
	f.mu.Lock()
	floors, at := f.floors, f.floorsAt
	f.mu.Unlock()
	if floors != nil && now.Sub(at) < bondFloorParamsRefresh {
		return floors, true
	}
	fresh, err := f.params.QueryWorkerBondFloors(ctx)
	if err != nil || fresh == nil {
		return floors, floors != nil // keep an older answer rather than none
	}
	f.mu.Lock()
	f.floors, f.floorsAt = fresh, now
	f.mu.Unlock()
	return fresh, true
}

func (f *workerBondFloor) readTier(ctx context.Context, modelID []byte, profileVersion uint32) (uint32, bool) {
	key := fmt.Sprintf("%x@%d", modelID, profileVersion)
	f.mu.Lock()
	tier, ok := f.tiers[key]
	f.mu.Unlock()
	if ok {
		return tier, true
	}
	profile, err := f.chain.QueryProfile(ctx, hex.EncodeToString(modelID), profileVersion)
	if err != nil {
		return 0, false
	}
	f.mu.Lock()
	f.tiers[key] = profile.ResourceTier
	f.mu.Unlock()
	return profile.ResourceTier, true
}

func (f *workerBondFloor) readBond(ctx context.Context, operator string) (uint64, bool) {
	now := f.now()
	f.mu.Lock()
	cached, ok := f.bonds[operator]
	f.mu.Unlock()
	if ok && now.Sub(cached.at) < f.refresh {
		return cached.bond, true
	}
	state, err := f.chain.QueryServiceBond(ctx, operator)
	switch {
	case errors.Is(err, chaincli.ErrNotFound):
		state = &hubv1.ServiceBondState{} // no bond row: an effective bond of zero
	case err != nil:
		return cached.bond, ok // keep an older answer rather than none
	}
	f.mu.Lock()
	f.bonds[operator] = cachedBond{bond: state.GetEffectiveActiveBond(), at: now}
	f.mu.Unlock()
	return state.GetEffectiveActiveBond(), true
}

// workerQuotaViews is the public statistics' reader of the ledger; nil without one.
func (od *orderDispatch) workerQuotaViews() func() []workerquota.View {
	if od == nil || od.Quota == nil {
		return nil
	}
	return od.Quota.Snapshot
}

// quotaSource adapts the chain client to the ledger.
type quotaSource struct{ chain chaincli.WorkerQuotaReader }

func (s quotaSource) WorkerQuota(ctx context.Context, operator string) (workerquota.Facts, error) {
	q, err := s.chain.QueryWorkerQuota(ctx, operator)
	if errors.Is(err, chaincli.ErrWorkerQuotaUnsupported) {
		return workerquota.Facts{}, workerquota.ErrUnsupported
	}
	if err != nil {
		return workerquota.Facts{}, err
	}
	return workerquota.Facts{
		Period: q.Period, Quota: q.Quota, ReservedValue: q.ReservedValue, SettledValue: q.SettledValue, Remaining: q.Remaining,
		Enforced: q.Enforced, Paused: q.DispatchPaused, PauseReasons: q.PauseReasons,
	}, nil
}

// profilePricing reads PricingProfile.verify_ratio_bps of a Profile version once: a registered
// Profile version never changes.
type profilePricing struct {
	chain chaincli.Client

	mu     sync.Mutex
	ratios map[string]uint32
}

func (p *profilePricing) VerifyRatioBps(ctx context.Context, modelID []byte, profileVersion uint32) (uint32, error) {
	key := fmt.Sprintf("%x@%d", modelID, profileVersion)
	p.mu.Lock()
	ratio, ok := p.ratios[key]
	p.mu.Unlock()
	if ok {
		return ratio, nil
	}
	profile, err := p.chain.QueryProfile(ctx, hex.EncodeToString(modelID), profileVersion)
	if err != nil {
		return 0, err
	}
	p.mu.Lock()
	p.ratios[key] = profile.VerifyRatioBps
	p.mu.Unlock()
	return profile.VerifyRatioBps, nil
}
