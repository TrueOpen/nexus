package auditmat

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// ErrPanelUnknown is a panel question the chain could not answer (the query
// failed). The download is refused, as for a caller that holds no seat, but
// the refusal is this Task Builder's, not the caller's: a report that follows
// it is not ruled false (see Service.SetServeObserver).
var ErrPanelUnknown = errors.New("auditmat: the task's panel could not be read from the chain")

// ChainPanel answers the panel questions from the chain's V1 audit material
// view (V1AuditMaterialViewV1.panel and reference_verifiers, C3):
//
//   - MayDownload: the caller is a current seat occupant of the task's panel
//     (a primary, or an activated substitute that took a seat), or, while the
//     reference stage is open, an active reference Verifier of the panel's
//     model and environment class. The verify round is not consulted: the
//     panel names who may read the locked material now.
//   - InReferenceStage: panel.awaiting_reference_arb.
//
// No panel or a panel of another task denies the download; a failed query
// denies it with ErrPanelUnknown. InReferenceStage reports the reference stage
// as open whenever the panel is not known, so that uncertainty never leads to
// a ruling against the Worker.
//
// Package B (第 6 项): a ChainPanel made by NewEventPanel keeps an
// event-driven cache. The chain's panel events (EventV1PanelAssigned fills
// it; a backup activation, a seat fault, the reference stage, a new lock and
// the conclusion invalidate it) keep it current, and the query is the
// fallback: only a positive answer (the caller holds a seat, or is a
// reference Verifier of an open reference stage) is ever served from the
// cache, every refusal is checked against the chain first, and
// InReferenceStage (which a ruling depends on) always reads the chain. A
// cached entry also ages out after the cache's TTL.
type ChainPanel struct {
	Chain Chain
	cache *panelCache
}

// Panel cache bounds.
const (
	DefaultPanelCacheTTL     = 30 * time.Second
	DefaultPanelCacheEntries = 4096
)

// NewEventPanel returns a ChainPanel with the event-driven cache; ttl 0 is
// DefaultPanelCacheTTL, now nil is time.Now.
func NewEventPanel(chain Chain, ttl time.Duration, now func() time.Time) ChainPanel {
	if ttl <= 0 {
		ttl = DefaultPanelCacheTTL
	}
	if now == nil {
		now = time.Now
	}
	return ChainPanel{Chain: chain, cache: &panelCache{ttl: ttl, now: now, max: DefaultPanelCacheEntries,
		entries: map[string]*panelEntry{}, gens: map[string]uint64{}}}
}

// panelEntry is what the cache knows of one task's panel. refs is nil when the
// entry came from an event (the event does not name the reference Verifiers).
type panelEntry struct {
	seats       []string
	refs        []string
	awaitingRef bool
	at          time.Time
}

type panelCache struct {
	ttl time.Duration
	now func() time.Time
	max int

	mu      sync.Mutex
	entries map[string]*panelEntry
	// gens counts the invalidations of a task, so that a query that began
	// before an event does not overwrite what the event said.
	gens map[string]uint64
	// stats
	hits, queries, invalidations uint64
}

// PanelCacheStats are the cache counters (tests, diagnostics).
type PanelCacheStats struct {
	Entries                      int
	Hits, Queries, Invalidations uint64
}

// CacheStats returns the cache counters; zero without a cache.
func (p ChainPanel) CacheStats() PanelCacheStats {
	if p.cache == nil {
		return PanelCacheStats{}
	}
	c := p.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	return PanelCacheStats{Entries: len(c.entries), Hits: c.hits, Queries: c.queries, Invalidations: c.invalidations}
}

func (c *panelCache) gen(key string) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gens[key]
}

func (c *panelCache) allows(key, verifier string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[key]
	if e == nil || c.now().Sub(e.at) > c.ttl {
		return false
	}
	if slices.Contains(e.seats, verifier) || e.awaitingRef && slices.Contains(e.refs, verifier) {
		c.hits++
		return true
	}
	return false
}

// put stores an entry unless the task was invalidated since gen was read.
func (c *panelCache) put(key string, gen uint64, e *panelEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gens[key] != gen {
		return
	}
	c.putLocked(key, e)
}

func (c *panelCache) putLocked(key string, e *panelEntry) {
	if _, ok := c.entries[key]; !ok && len(c.entries) >= c.max {
		now := c.now()
		for k, old := range c.entries {
			if now.Sub(old.at) > c.ttl {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= c.max {
			// Still full of fresh entries: drop them all; every question is
			// then a query until the events fill the cache again.
			c.entries = map[string]*panelEntry{}
		}
	}
	c.entries[key] = e
}

func (c *panelCache) invalidate(key string, forget bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, key)
	c.invalidations++
	if forget {
		delete(c.gens, key)
		return
	}
	c.gens[key]++
	if len(c.gens) > 4*c.max {
		// The counters only need to differ across one query; drop them all
		// (an in-flight query then may store once more, and its entry ages out).
		c.gens = map[string]uint64{}
	}
}

// Invalidate drops what the cache knows of a task's panel (a panel event of
// the task was seen); the next question queries the chain. A no-op without a
// cache.
func (p ChainPanel) Invalidate(taskID []byte) {
	if p.cache != nil {
		p.cache.invalidate(hex.EncodeToString(taskID), false)
	}
}

// Forget drops a concluded task from the cache.
func (p ChainPanel) Forget(taskID []byte) {
	if p.cache != nil {
		p.cache.invalidate(hex.EncodeToString(taskID), true)
	}
}

// Assigned records a newly assigned panel from EventV1PanelAssigned: its
// primary Verifiers are the seat occupants. The reference Verifiers are not
// in the event; a reference-stage question queries the chain.
func (p ChainPanel) Assigned(taskID []byte, primaries []string) {
	if p.cache == nil || len(taskID) != 32 {
		return
	}
	key := hex.EncodeToString(taskID)
	seats := slices.Clone(primaries)
	c := p.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gens[key]++
	c.putLocked(key, &panelEntry{seats: seats, at: c.now()})
}

// panel queries the chain. err is set only when the query failed; a task
// without a panel (or with another task's) returns nil, nil, nil.
func (p ChainPanel) panel(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, *taskv1.V1PanelAssignmentState, error) {
	if p.cache != nil {
		p.cache.mu.Lock()
		p.cache.queries++
		p.cache.mu.Unlock()
	}
	view, err := p.Chain.AuditMaterial(ctx, taskID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	if view == nil {
		return nil, nil, nil
	}
	panel := view.GetPanel()
	if panel == nil || !bytes.Equal(panel.GetTaskId(), taskID) {
		return view, nil, nil
	}
	return view, panel, nil
}

// MayDownload implements PanelView.
func (p ChainPanel) MayDownload(ctx context.Context, taskID []byte, verifier string, _ uint32) (bool, error) {
	if verifier == "" {
		return false, nil
	}
	key := hex.EncodeToString(taskID)
	var gen uint64
	if p.cache != nil {
		if p.cache.allows(key, verifier) {
			return true, nil
		}
		gen = p.cache.gen(key)
	}
	view, panel, err := p.panel(ctx, taskID)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrPanelUnknown, err)
	}
	if panel == nil {
		return false, nil
	}
	if p.cache != nil {
		p.cache.put(key, gen, &panelEntry{seats: slices.Clone(panel.GetSeatOccupants()), refs: slices.Clone(view.GetReferenceVerifiers()),
			awaitingRef: panel.GetAwaitingReferenceArb(), at: p.cache.now()})
	}
	if slices.Contains(panel.GetSeatOccupants(), verifier) {
		return true, nil
	}
	return panel.GetAwaitingReferenceArb() && slices.Contains(view.GetReferenceVerifiers(), verifier), nil
}

// InReferenceStage implements PanelView. It always reads the chain.
func (p ChainPanel) InReferenceStage(ctx context.Context, taskID []byte) (bool, error) {
	_, panel, err := p.panel(ctx, taskID)
	if err != nil || panel == nil {
		return true, nil
	}
	return panel.GetAwaitingReferenceArb(), nil
}
