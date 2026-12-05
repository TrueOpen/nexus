package app

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"sync"
	"time"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
)

const (
	liabilityParamsRefresh    = 30 * time.Second
	hardBlockPoolRuleTTL      = 2 * time.Second
	hardBlockCounterTTL       = 10 * time.Second
	hardBlockUnsupportedRetry = 5 * time.Minute
	hardBlockEvalTimeout      = 2 * time.Second
	hardBlockMaxCounterCache  = 256
	ppmScale                  = uint64(1_000_000)
)

// liabilityChain is what workerLiability reads from the Hub chain.
type liabilityChain interface {
	QueryServiceBond(ctx context.Context, operator string) (*hubv1.ServiceBondState, error)
	QueryCortexNode(ctx context.Context, operator string) (chaincli.CortexNodeState, error)
	QueryEpochLengthBlocks(ctx context.Context) (uint64, error)
}

// currentPoolRuleReader reads the active candidate pool header's frozen weight_rule_version.
type currentPoolRuleReader interface {
	QueryCurrentCandidatePool(ctx context.Context) (*hubv1.CandidatePoolSnapshotViewV1, error)
}

// workerLiability implements dispatcher.LiabilityFilter with per-block caching and chain event
// invalidation. Bonded Workers must have available_bond >= max(min_task_liability,
// ceil(order_value * task_liability_order_coverage_bps / 10000)) (or, if their live effective
// bond dropped to 0 mid-epoch, active_task_liability_count < unstaked_inflight_cap, matching the
// chain's bondCoversDuty rule); unbonded Workers must have active_task_liability_count <
// unstaked_inflight_cap. Any unreadable chain state fails open.
type workerLiability struct {
	chain  liabilityChain
	params chaincli.LiabilityParamsReader
	now    func() time.Time
	head   func() uint64

	mu            sync.Mutex
	lp            chaincli.LiabilityParams
	lpKnown       bool
	lpAt          time.Time
	epochLength   uint64
	epochLengthAt time.Time
	cacheHeight   uint64
	gen           uint64
	bonds         map[string]cachedLiabilityBond
	nodes         map[string]uint32
}

type cachedLiabilityBond struct {
	active, effective, effectiveEpoch, reserved uint64
}

func newWorkerLiability(chain liabilityChain, params chaincli.LiabilityParamsReader, now func() time.Time, head func() uint64) *workerLiability {
	if now == nil {
		now = time.Now
	}
	return &workerLiability{
		chain: chain, params: params, now: now, head: head,
		bonds: map[string]cachedLiabilityBond{}, nodes: map[string]uint32{},
	}
}

// HandleChainEvent invalidates cached per-block ServiceBond and CortexNode entries whenever a new
// block, bond change, dispatch record or settlement event is observed.
func (l *workerLiability) HandleChainEvent(ev chaincli.ChainEvent) {
	if l == nil {
		return
	}
	switch ev.Type {
	case chaincli.EventNewBlock, chaincli.EventTaskStateChanged:
		l.InvalidateAll()
	}
}

// InvalidateAll drops all cached per-block bond and node liability snapshots and bumps the
// generation so any in-flight RPC from before the invalidation does not re-populate stale data.
func (l *workerLiability) InvalidateAll() {
	if l == nil {
		return
	}
	l.mu.Lock()
	clear(l.bonds)
	clear(l.nodes)
	l.gen++
	l.mu.Unlock()
}

// CanTakeOrder implements dispatcher.LiabilityFilter.
func (l *workerLiability) CanTakeOrder(ctx context.Context, operator string, staked bool, orderValue uint64) bool {
	if l == nil {
		return true
	}
	lp, ok := l.readParams(ctx)
	if !ok {
		return true
	}
	if !staked {
		return l.underUnstakedCap(ctx, operator, lp.UnstakedInflightCap)
	}
	required := requiredTaskLiability(lp.MinTaskLiability, orderValue, lp.TaskLiabilityOrderCoverageBps)
	if required == 0 {
		return true
	}
	row, ok := l.readBond(ctx, operator)
	if !ok {
		return true
	}
	bond := row.active
	if row.effectiveEpoch != 0 && row.effective != row.active {
		epoch, ok := l.readEpoch(ctx)
		if !ok {
			return true
		}
		if epoch < row.effectiveEpoch {
			bond = row.effective
		}
	}
	// If a snapshot-staked Worker's live effective bond dropped to 0 mid-epoch, the chain checks
	// the unbonded in-flight duty cap rather than comparing 0 against required_task_liability.
	if bond == 0 {
		return l.underUnstakedCap(ctx, operator, lp.UnstakedInflightCap)
	}
	var available uint64
	if bond > row.reserved {
		available = bond - row.reserved
	}
	return available >= required
}

func (l *workerLiability) underUnstakedCap(ctx context.Context, operator string, cap uint32) bool {
	if cap == 0 {
		return true
	}
	active, ok := l.readInflight(ctx, operator)
	if !ok {
		return true
	}
	return active < cap
}

// requiredTaskLiability returns max(minLiability, ceil(orderValue * coverageBps / 10000)) using
// exact 128-bit arithmetic. Overflow saturates to MaxUint64.
func requiredTaskLiability(minLiability, orderValue uint64, coverageBps uint32) uint64 {
	hi, lo := bits.Mul64(orderValue, uint64(coverageBps))
	lo2, carry := bits.Add64(lo, 9999, 0)
	hi2 := hi + carry
	if hi2 >= 10_000 {
		return ^uint64(0)
	}
	cov, _ := bits.Div64(hi2, lo2, 10_000)
	if cov > minLiability {
		return cov
	}
	return minLiability
}

func (l *workerLiability) readParams(ctx context.Context) (chaincli.LiabilityParams, bool) {
	now := l.now()
	l.mu.Lock()
	lp, known, at := l.lp, l.lpKnown, l.lpAt
	l.mu.Unlock()
	if known && now.Sub(at) < liabilityParamsRefresh {
		return lp, true
	}
	fresh, err := l.params.QueryLiabilityParams(ctx)
	if err != nil {
		return lp, known
	}
	l.mu.Lock()
	l.lp, l.lpKnown, l.lpAt = fresh, true, now
	l.mu.Unlock()
	return fresh, true
}

func (l *workerLiability) readEpoch(ctx context.Context) (uint64, bool) {
	if l.head == nil {
		return 0, false
	}
	height := l.head()
	if height == 0 {
		return 0, false
	}
	now := l.now()
	l.mu.Lock()
	length, at := l.epochLength, l.epochLengthAt
	l.mu.Unlock()
	if length == 0 || now.Sub(at) >= liabilityParamsRefresh {
		fresh, err := l.chain.QueryEpochLengthBlocks(ctx)
		if err != nil || fresh == 0 {
			if length == 0 {
				return 0, false
			}
			return height / length, true
		}
		l.mu.Lock()
		l.epochLength, l.epochLengthAt = fresh, now
		l.mu.Unlock()
		length = fresh
	}
	return height / length, true
}

func (l *workerLiability) currentHeight() uint64 {
	if l.head == nil {
		return 0
	}
	return l.head()
}

// advanceHeightLocked moves the per-block cache forward monotonically; a smaller height from a
// lagging goroutine never rewinds cacheHeight or clears newer entries.
func (l *workerLiability) advanceHeightLocked(height uint64) {
	if height > l.cacheHeight {
		clear(l.bonds)
		clear(l.nodes)
		l.cacheHeight = height
		l.gen++
	}
}

func (l *workerLiability) readBond(ctx context.Context, operator string) (cachedLiabilityBond, bool) {
	height := l.currentHeight()
	l.mu.Lock()
	l.advanceHeightLocked(height)
	gen := l.gen
	if height != 0 && height == l.cacheHeight {
		if row, ok := l.bonds[operator]; ok {
			l.mu.Unlock()
			return row, true
		}
	}
	l.mu.Unlock()

	state, err := l.chain.QueryServiceBond(ctx, operator)
	if err != nil {
		if errors.Is(err, chaincli.ErrNotFound) {
			row := cachedLiabilityBond{}
			l.mu.Lock()
			if height != 0 && l.gen == gen {
				l.bonds[operator] = row
			}
			l.mu.Unlock()
			return row, true
		}
		return cachedLiabilityBond{}, false
	}
	row := cachedLiabilityBond{
		active:         state.GetActiveBond(),
		effective:      state.GetEffectiveActiveBond(),
		effectiveEpoch: state.GetEffectiveBondEpoch(),
		reserved:       state.GetReservedLiability(),
	}
	if height != 0 {
		l.mu.Lock()
		if height == l.cacheHeight && gen == l.gen {
			l.bonds[operator] = row
		}
		l.mu.Unlock()
	}
	return row, true
}

func (l *workerLiability) readInflight(ctx context.Context, operator string) (uint32, bool) {
	height := l.currentHeight()
	l.mu.Lock()
	l.advanceHeightLocked(height)
	gen := l.gen
	if height != 0 && height == l.cacheHeight {
		if count, ok := l.nodes[operator]; ok {
			l.mu.Unlock()
			return count, true
		}
	}
	l.mu.Unlock()

	node, err := l.chain.QueryCortexNode(ctx, operator)
	if err != nil {
		return 0, false
	}
	count := node.ActiveTaskLiabilityCount
	if height != 0 {
		l.mu.Lock()
		if height == l.cacheHeight && gen == l.gen {
			l.nodes[operator] = count
		}
		l.mu.Unlock()
	}
	return count, true
}

// performanceHardBlocker implements handraise.HardBlocker for weight rule 2: it checks the active
// candidate pool snapshot's frozen weight_rule_version, queries on-chain 7-day Worker
// PerformanceCounters and marks an operator blocked (REJECT_RATE) only when its 7-day reject rate
// exceeds gpu_hard_block_reject_rate_ppm with at least gpu_hard_block_min_samples dispatched
// attempts, while preserving at least gpu_hard_block_min_candidates admitted candidates on every
// profile the operator serves.
type performanceHardBlocker struct {
	cfg  config.DispatchConfig
	perf chaincli.PerformanceReader
	pool currentPoolRuleReader
	now  func() time.Time

	mu               sync.Mutex
	rule             uint32
	ruleAt           time.Time
	buckets          map[string][32]byte
	counters         map[counterCacheKey]cachedCounter
	unsupportedUntil time.Time
}

type counterCacheKey struct {
	operator string
	bucket   [32]byte
}

type cachedCounter struct {
	dispatched uint64
	rejected   uint64
	at         time.Time
}

type hardBlockCandidate struct {
	operator   string
	profiles   []string
	hasSlots   bool
	breachRate uint64 // rejected * ppmScale / dispatched, highest across breaching profiles
}

func newPerformanceHardBlocker(cfg config.DispatchConfig, perf chaincli.PerformanceReader, pool currentPoolRuleReader, now func() time.Time) *performanceHardBlocker {
	if now == nil {
		now = time.Now
	}
	return &performanceHardBlocker{
		cfg: cfg, perf: perf, pool: pool, now: now,
		buckets: map[string][32]byte{}, counters: map[counterCacheKey]cachedCounter{},
	}
}

// HardBlocked implements handraise.HardBlocker.
func (b *performanceHardBlocker) HardBlocked(ctx context.Context, held map[string]*taskv1.StandingHandraiseV1) (bool, map[string]bool) {
	if b == nil || b.pool == nil || b.perf == nil {
		return false, nil
	}
	evalCtx, cancel := context.WithTimeout(ctx, hardBlockEvalTimeout)
	defer cancel()

	if b.weightRule(evalCtx) != 2 {
		return false, nil
	}
	if b.cfg.GPUHardBlockRejectRatePPM == 0 || len(held) == 0 {
		return true, nil
	}
	// Count available candidates (free_slot_count > 0) per (model_id, profile_version) and collect
	// unique profile keys per operator.
	remaining := map[string]uint32{}
	opProfiles := make(map[string][]string, len(held))
	for operator, h := range held {
		seen := map[string]bool{}
		var keys []string
		for _, p := range h.GetProfiles() {
			key := fmt.Sprintf("%x@%d", p.GetModelId(), p.GetProfileVersion())
			if seen[key] {
				continue
			}
			seen[key] = true
			keys = append(keys, key)
			if h.GetFreeSlotCount() > 0 {
				remaining[key]++
			}
		}
		opProfiles[operator] = keys
	}

	var breaching []hardBlockCandidate
	for operator, h := range held {
		var worstRate uint64
		var breached bool
		for _, p := range h.GetProfiles() {
			key := fmt.Sprintf("%x@%d", p.GetModelId(), p.GetProfileVersion())
			if remaining[key] < b.cfg.GPUHardBlockMinCandidates {
				continue
			}
			bucketID, ok := b.bucketID(evalCtx, p.GetModelId(), p.GetProfileVersion())
			if !ok {
				continue
			}
			dispatched, rejected, ok := b.sevenDayRejects(evalCtx, operator, bucketID)
			if !ok || dispatched < uint64(b.cfg.GPUHardBlockMinSamples) {
				continue
			}
			// rejected / dispatched > rate_ppm / 1e6  <=>  rejected * 1e6 > rate_ppm * dispatched
			if rejected*ppmScale > uint64(b.cfg.GPUHardBlockRejectRatePPM)*dispatched {
				rate := rejected * ppmScale / dispatched
				if !breached || rate > worstRate {
					worstRate = rate
					breached = true
				}
			}
		}
		if breached {
			breaching = append(breaching, hardBlockCandidate{
				operator:   operator,
				profiles:   opProfiles[operator],
				hasSlots:   h.GetFreeSlotCount() > 0,
				breachRate: worstRate,
			})
		}
	}
	if len(breaching) == 0 {
		return true, nil
	}
	// Block worst offenders first in deterministic order, stopping whenever blocking an operator
	// would drop any of its advertised profiles below gpu_hard_block_min_candidates.
	sort.Slice(breaching, func(i, j int) bool {
		if breaching[i].breachRate != breaching[j].breachRate {
			return breaching[i].breachRate > breaching[j].breachRate
		}
		return breaching[i].operator < breaching[j].operator
	})
	var blocked map[string]bool
	for _, c := range breaching {
		if c.hasSlots {
			canBlock := true
			for _, key := range c.profiles {
				if remaining[key] <= b.cfg.GPUHardBlockMinCandidates {
					canBlock = false
					break
				}
			}
			if !canBlock {
				continue
			}
			for _, key := range c.profiles {
				remaining[key]--
			}
		}
		if blocked == nil {
			blocked = map[string]bool{}
		}
		blocked[c.operator] = true
	}
	return true, blocked
}

func (b *performanceHardBlocker) weightRule(ctx context.Context) uint32 {
	now := b.now()
	b.mu.Lock()
	rule, at := b.rule, b.ruleAt
	b.mu.Unlock()
	if !at.IsZero() && now.Sub(at) < hardBlockPoolRuleTTL {
		return rule
	}
	view, err := b.pool.QueryCurrentCandidatePool(ctx)
	if err != nil {
		return rule
	}
	fresh := view.GetWeightRuleVersion()
	b.mu.Lock()
	b.rule, b.ruleAt = fresh, now
	b.mu.Unlock()
	return fresh
}

func (b *performanceHardBlocker) bucketID(ctx context.Context, modelID []byte, profileVersion uint32) ([32]byte, bool) {
	now := b.now()
	key := hex.EncodeToString(modelID) + fmt.Sprintf("@%d", profileVersion)
	b.mu.Lock()
	if now.Before(b.unsupportedUntil) {
		b.mu.Unlock()
		return [32]byte{}, false
	}
	if id, ok := b.buckets[key]; ok {
		b.mu.Unlock()
		return id, true
	}
	b.mu.Unlock()

	id, _, err := b.perf.QueryPerformanceBucketID(ctx, modelID, profileVersion)
	if err != nil {
		if errors.Is(err, chaincli.ErrPerformanceUnsupported) {
			b.mu.Lock()
			b.unsupportedUntil = now.Add(hardBlockUnsupportedRetry)
			b.mu.Unlock()
		}
		return [32]byte{}, false
	}
	b.mu.Lock()
	b.buckets[key] = id
	b.mu.Unlock()
	return id, true
}

func (b *performanceHardBlocker) sevenDayRejects(ctx context.Context, operator string, bucket [32]byte) (uint64, uint64, bool) {
	now := b.now()
	key := counterCacheKey{operator: operator, bucket: bucket}
	b.mu.Lock()
	if now.Before(b.unsupportedUntil) {
		b.mu.Unlock()
		return 0, 0, false
	}
	if c, ok := b.counters[key]; ok && now.Sub(c.at) < hardBlockCounterTTL {
		b.mu.Unlock()
		return c.dispatched, c.rejected, true
	}
	b.mu.Unlock()

	counter, err := b.perf.QueryPerformanceCounter(ctx, operator, bucket[:], sharedv1.Duty_DUTY_WORKER)
	if err != nil {
		if errors.Is(err, chaincli.ErrPerformanceUnsupported) {
			b.mu.Lock()
			b.unsupportedUntil = now.Add(hardBlockUnsupportedRetry)
			b.mu.Unlock()
		}
		if errors.Is(err, chaincli.ErrNotFound) {
			b.storeCounter(key, cachedCounter{at: now}, now)
			return 0, 0, true
		}
		return 0, 0, false
	}
	dispatched, rejected := counter.SevenDayRejects()
	b.storeCounter(key, cachedCounter{dispatched: dispatched, rejected: rejected, at: now}, now)
	return dispatched, rejected, true
}

func (b *performanceHardBlocker) storeCounter(key counterCacheKey, val cachedCounter, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.counters) >= hardBlockMaxCounterCache {
		for k, v := range b.counters {
			if now.Sub(v.at) >= hardBlockCounterTTL {
				delete(b.counters, k)
			}
		}
	}
	b.counters[key] = val
}
