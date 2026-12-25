package app

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"sync"
	"time"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/dispatcher"
	"github.com/TrueOpen/nexus/internal/preread"
	"github.com/TrueOpen/nexus/internal/servicekey"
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
		od.bondRules = newWorkerBondFloor(chain, reader, refresh, time.Now, od.chainHead)
		floor = od.bondRules
	}
	reader, ok := chain.(chaincli.WorkerQuotaReader)
	if !ok {
		return nil, nil, floor
	}
	od.Quota = workerquota.New(quotaSource{reader}, workerquota.Options{Refresh: refresh})
	return od.Quota, &profilePricing{chain: chain, ratios: map[string]uint32{}}, floor
}

// workerBondMultiple builds the reader of the chain's worker_bond_order_value_multiple rule; nil
// when the chain client cannot read it. Unlike the quota and the floor it is not switched by
// dispatch.worker_quota_refresh_ms: a Worker's bond row is then read again every
// bondFloorParamsRefresh. With the floor's reader it shares that one's bond rows, so an order
// checked against both rules reads the row once.
func workerBondMultiple(deps orderDispatchDeps, od *orderDispatch) dispatcher.BondMultiple {
	chain := deps.HubChain
	if chain == nil {
		chain = deps.TaskChain
	}
	reader, ok := chain.(chaincli.WorkerBondMultipleReader)
	if !ok {
		return nil
	}
	if od.bondRules == nil {
		refresh := time.Duration(deps.Config.WorkerQuotaRefreshMs) * time.Millisecond
		if refresh == 0 {
			refresh = bondFloorParamsRefresh
		}
		od.bondRules = newWorkerBondFloor(chain, nil, refresh, time.Now, od.chainHead)
	}
	od.bondRules.multiples = reader
	return od.bondRules
}

// maxPrereads bounds the chain reads under way ahead of the checks, over all orders. One ticket
// needs at most five.
const maxPrereads = 20

// prereadOffer returns the dispatcher's Preread: it starts together the chain reads its checks of
// a candidate make one after the other.
func prereadOffer(od *orderDispatch, keys servicekey.Resolver) func(context.Context, dispatcher.OfferReads) (context.Context, func()) {
	limit := preread.NewLimiter(maxPrereads)
	cache, _ := keys.(*servicekey.Cache)
	return func(ctx context.Context, r dispatcher.OfferReads) (context.Context, func()) {
		g := preread.Open(ctx, limit)
		if cache != nil {
			cache.Preread(g, servicekey.ParticipantCortex, r.Operator)
		}
		if od.bondRules != nil {
			od.bondRules.preread(g, r)
		}
		od.Quota.Preread(g, r.Operator)
		return g.Context(ctx), g.Close
	}
}

// bondFloorParamsRefresh bounds how long the Hub's Worker bond parameters (floors, the order
// value multiple, the epoch length) are used before they are read again. They are also read again
// at every new chain height the order path sees, so a governance change or an upgrade that sets
// them is followed within a block.
const bondFloorParamsRefresh = 30 * time.Second

// bondFloorChain is what the bond floor check reads from the chain.
type bondFloorChain interface {
	QueryProfile(ctx context.Context, modelID string, profileVersion uint32) (chaincli.ProfileState, error)
	QueryServiceBond(ctx context.Context, operator string) (*hubv1.ServiceBondState, error)
	QueryEpochLengthBlocks(ctx context.Context) (uint64, error)
}

// chainHead is the latest chain height the order path has seen, 0 before any.
func (od *orderDispatch) chainHead() uint64 {
	if od == nil || od.Sessions == nil {
		return 0
	}
	return od.Sessions.Head()
}

// workerBondFloor answers the dispatcher's bond floor and bond multiple questions from chain reads,
// each cached: the Hub's worker_bond_floor_by_tier, worker_bond_order_value_multiple and epoch
// length (bondFloorParamsRefresh), the Profile's resource_tier (a registered Profile version never
// changes) and the Worker's bond row (the quota refresh interval). Parameters and bond rows are
// also read again once the chain height the order path has seen moves on, so a slash, a jail or a
// parameter change lands in the next check after its block. The rule is the chain's: the dispatch
// record is refused when the effective active bond in the current epoch is below the floor of the
// Profile's tier (or below the multiple times the order's value). That bond is active_bond from
// effective_bond_epoch on and min(effective_active_bond, active_bond) before it
// (hub NormalizeEffectiveActiveBond); a Worker that never topped up has zero in both fields. The
// current epoch is the height the order path has seen last divided by the epoch length; while it
// is not known the lower of the two amounts is used, which is never above the chain's. Whatever
// else cannot be read answers "not known", and the dispatcher then offers no ticket that the rule
// could refuse.
type workerBondFloor struct {
	chain  bondFloorChain
	params chaincli.WorkerBondFloorReader
	// multiples reads worker_bond_order_value_multiple; nil for a floor-only reader.
	multiples chaincli.WorkerBondMultipleReader
	refresh   time.Duration
	now       func() time.Time
	// head is the latest chain height seen, 0 before any; it is not a chain read.
	head func() uint64

	mu            sync.Mutex
	floors        chaincli.WorkerBondFloors
	floorsAt      readStamp
	multiple      uint32
	multipleKnown bool
	multipleAt    readStamp
	epochLength   uint64
	epochLengthAt readStamp
	tiers         map[string]uint32
	bonds         map[string]cachedBond
}

// readStamp is when a cached chain read was made: the wall clock and the chain height the order
// path had seen then.
type readStamp struct {
	at     time.Time
	height uint64
}

// fresh reports whether a read stamped s is still used at now and height: within ttl and at the
// same chain height. A height of 0 (none seen yet) only ages by ttl.
func (s readStamp) fresh(now time.Time, height uint64, ttl time.Duration) bool {
	return !s.at.IsZero() && now.Sub(s.at) < ttl && (height == 0 || s.height == height)
}

func (f *workerBondFloor) stamp() readStamp { return readStamp{at: f.now(), height: f.head()} }

// cachedBond is a Worker's bond row as the chain stores it.
type cachedBond struct {
	active, effective, effectiveEpoch uint64
	at                                readStamp
}

func newWorkerBondFloor(chain bondFloorChain, params chaincli.WorkerBondFloorReader, refresh time.Duration, now func() time.Time, head func() uint64) *workerBondFloor {
	return &workerBondFloor{chain: chain, params: params, refresh: refresh, now: now, head: head,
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
	bond, ok = f.bondInForce(ctx, operator)
	if !ok {
		return false, false, 0, floor
	}
	return bond < floor, true, bond, floor
}

// BelowMultiple implements dispatcher.BondMultiple with the chain's rule: the dispatch record is
// refused when the bond in force in the current epoch (as for the floor) is below
// worker_bond_order_value_multiple * order_value, the product taken without overflow (one that
// overflows u64 is above every bond). A multiple of 0 is no rule: known and not below, without a
// bond read. A multiple or a bond that cannot be read is "not known".
func (f *workerBondFloor) BelowMultiple(ctx context.Context, operator string, orderValue uint64) (below, known bool, bond, required uint64) {
	k, ok := f.readMultiple(ctx)
	if !ok {
		return false, false, 0, 0
	}
	if k == 0 {
		return false, true, 0, 0
	}
	hi, lo := bits.Mul64(orderValue, uint64(k))
	required = lo
	if hi != 0 {
		required = ^uint64(0)
	}
	bond, ok = f.bondInForce(ctx, operator)
	if !ok {
		return false, false, 0, required
	}
	return hi != 0 || bond < required, true, bond, required
}

func (f *workerBondFloor) readMultiple(ctx context.Context) (uint32, bool) {
	if f.multiples == nil {
		return 0, false
	}
	stamp := f.stamp()
	f.mu.Lock()
	k, known, at := f.multiple, f.multipleKnown, f.multipleAt
	f.mu.Unlock()
	if known && at.fresh(stamp.at, stamp.height, bondFloorParamsRefresh) {
		return k, true
	}
	read, taken := preread.Take[stamped[uint32]](ctx, prereadMultiple)
	if !taken {
		read.Value.stamp = stamp
		read.Value.value, read.Err = f.multiples.QueryWorkerBondOrderValueMultiple(ctx)
	}
	if read.Err != nil {
		return k, known // keep an older answer rather than none
	}
	if known && at.at.After(read.Value.stamp.at) {
		return k, true // another order's read was started after this one
	}
	fresh, stamp := read.Value.value, read.Value.stamp
	f.mu.Lock()
	f.multiple, f.multipleKnown, f.multipleAt = fresh, true, stamp
	f.mu.Unlock()
	return fresh, true
}

// bondInForce is the Worker's effective active bond in the current epoch, as the chain's
// NormalizeEffectiveActiveBond leaves it: active_bond from effective_bond_epoch on,
// min(effective_active_bond, active_bond) before it. Without the current epoch the lower amount is
// taken: the chain's figure is never below it, and the record is made at a later height whose
// figure can only be higher (a top-up comes into force, nothing goes out of force).
func (f *workerBondFloor) bondInForce(ctx context.Context, operator string) (uint64, bool) {
	row, ok := f.readBond(ctx, operator)
	if !ok {
		return 0, false
	}
	return effectiveActiveBond(row, func() (uint64, bool) { return f.readEpoch(ctx) }), true
}

// effectiveActiveBond is hub NormalizeEffectiveActiveBond of row at the epoch epoch reads; the epoch
// is only read when the row's two amounts differ.
func effectiveActiveBond(row cachedBond, epoch func() (uint64, bool)) uint64 {
	lower := min(row.effective, row.active)
	if lower == row.active || row.effectiveEpoch == 0 {
		return row.active // every epoch is at or past epoch 0
	}
	if current, ok := epoch(); ok && current >= row.effectiveEpoch {
		return row.active
	}
	return lower
}

// readEpoch returns the Hub epoch of the latest height seen; not known before any height was seen
// or while the epoch length was never read.
func (f *workerBondFloor) readEpoch(ctx context.Context) (uint64, bool) {
	height := f.head()
	if height == 0 {
		return 0, false
	}
	stamp := f.stamp()
	f.mu.Lock()
	length, at := f.epochLength, f.epochLengthAt
	f.mu.Unlock()
	if length == 0 || !at.fresh(stamp.at, stamp.height, bondFloorParamsRefresh) {
		fresh, err := f.chain.QueryEpochLengthBlocks(ctx)
		if err != nil || fresh == 0 {
			if length == 0 {
				return 0, false
			}
			return height / length, true // keep an older answer rather than none
		}
		f.mu.Lock()
		f.epochLength, f.epochLengthAt = fresh, stamp
		f.mu.Unlock()
		length = fresh
	}
	return height / length, true
}

func (f *workerBondFloor) readFloors(ctx context.Context) (chaincli.WorkerBondFloors, bool) {
	stamp := f.stamp()
	f.mu.Lock()
	floors, at := f.floors, f.floorsAt
	f.mu.Unlock()
	if floors != nil && at.fresh(stamp.at, stamp.height, bondFloorParamsRefresh) {
		return floors, true
	}
	read, taken := preread.Take[stamped[chaincli.WorkerBondFloors]](ctx, prereadFloors)
	if !taken {
		read.Value.stamp = stamp
		read.Value.value, read.Err = f.params.QueryWorkerBondFloors(ctx)
	}
	if read.Err != nil || read.Value.value == nil {
		return floors, floors != nil // keep an older answer rather than none
	}
	if floors != nil && at.at.After(read.Value.stamp.at) {
		return floors, true // another order's read was started after this one
	}
	fresh, stamp := read.Value.value, read.Value.stamp
	f.mu.Lock()
	f.floors, f.floorsAt = fresh, stamp
	f.mu.Unlock()
	return fresh, true
}

func (f *workerBondFloor) readTier(ctx context.Context, modelID []byte, profileVersion uint32) (uint32, bool) {
	key := tierKey(modelID, profileVersion)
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

func (f *workerBondFloor) readBond(ctx context.Context, operator string) (cachedBond, bool) {
	stamp := f.stamp()
	f.mu.Lock()
	cached, ok := f.bonds[operator]
	f.mu.Unlock()
	if ok && cached.at.fresh(stamp.at, stamp.height, f.refresh) {
		return cached, true
	}
	read, taken := preread.Take[stamped[*hubv1.ServiceBondState]](ctx, prereadBond+operator)
	if !taken {
		read.Value.stamp = stamp
		read.Value.value, read.Err = f.chain.QueryServiceBond(ctx, operator)
	}
	state, stamp := read.Value.value, read.Value.stamp
	switch {
	case errors.Is(read.Err, chaincli.ErrNotFound):
		state = &hubv1.ServiceBondState{} // no bond row: a bond of zero
	case read.Err != nil:
		return cached, ok // keep an older answer rather than none
	}
	if ok && cached.at.at.After(stamp.at) {
		return cached, true // another order's read was started after this one
	}
	fresh := cachedBond{active: state.GetActiveBond(), effective: state.GetEffectiveActiveBond(), effectiveEpoch: state.GetEffectiveBondEpoch(), at: stamp}
	f.mu.Lock()
	f.bonds[operator] = fresh
	f.mu.Unlock()
	return fresh, true
}

// stamped is a chain answer read ahead with the stamp of its start.
type stamped[T any] struct {
	value T
	stamp readStamp
}

const (
	prereadFloors   = "worker-bond-floors"
	prereadMultiple = "worker-bond-multiple"
	prereadBond     = "service-bond/"
)

func startStamped[T any](g *preread.Group, key string, stamp readStamp, fn func(context.Context) (T, error)) {
	preread.Start(g, key, func(ctx context.Context) (stamped[T], error) {
		value, err := fn(ctx)
		return stamped[T]{value, stamp}, err
	})
}

// preread starts, in g, the chain reads BelowFloor and BelowMultiple need now for r. The bond row
// is read ahead only when a rule last seen in force needs it, so no order reads more than its
// checks do; the Profile's tier and the epoch length are left to them.
func (f *workerBondFloor) preread(g *preread.Group, r dispatcher.OfferReads) {
	stamp := f.stamp()
	f.mu.Lock()
	floors, multiple := f.floors, f.multiple
	bond, haveBond := f.bonds[r.Operator]
	tier, haveTier := f.tiers[tierKey(r.ModelID, r.ProfileVersion)]
	floorsFresh := floors != nil && f.floorsAt.fresh(stamp.at, stamp.height, bondFloorParamsRefresh)
	multipleFresh := f.multipleKnown && f.multipleAt.fresh(stamp.at, stamp.height, bondFloorParamsRefresh)
	f.mu.Unlock()

	checksFloor := f.params != nil && !r.Stakeless
	if checksFloor && !floorsFresh {
		startStamped(g, prereadFloors, stamp, f.params.QueryWorkerBondFloors)
	}
	if f.multiples != nil && !multipleFresh {
		startStamped(g, prereadMultiple, stamp, f.multiples.QueryWorkerBondOrderValueMultiple)
	}
	needsBond := checksFloor && haveTier && floors[tier] > 0 || f.multiples != nil && multiple > 0
	if needsBond && !(haveBond && bond.at.fresh(stamp.at, stamp.height, f.refresh)) {
		startStamped(g, prereadBond+r.Operator, stamp, func(ctx context.Context) (*hubv1.ServiceBondState, error) {
			return f.chain.QueryServiceBond(ctx, r.Operator)
		})
	}
}

func tierKey(modelID []byte, profileVersion uint32) string {
	return fmt.Sprintf("%x@%d", modelID, profileVersion)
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
