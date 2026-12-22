package ingress

import (
	"context"
	"sync"
	"time"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/stagetiming"
)

// The diffusion pre-dispatch check reads two chain facts on every image, video and speech order
// that do not depend on the order: the anchor panel params and the timeout bucket of the order's
// version. Both were read from the chain for every OpenTask, one after the other, inside the
// untimed remainder of "open task intake timing" (testnet 12-16..12-20: median 17 ms, mean 70 ms,
// up to 0.96 s when the Builder's chain node answered slowly). They are now kept here.
//
//   - Panel params change only by governance (x/task MsgUpdateParams). They are kept for at most
//     PanelParamsMaxAge and read again in the background once older than PanelParamsRefreshAfter;
//     RunWarm re-reads them every PanelParamsRefreshAfter, so with the warm loop running an order
//     is judged with params at most about PanelParamsRefreshAfter old. Without a value younger
//     than PanelParamsMaxAge (first order, or the warm reads kept failing) the order reads them
//     synchronously, exactly as before, and a failed read is still Unavailable.
//   - A timeout bucket version is immutable on chain (x/hub commitParameterBucketUpdate refuses a
//     second body for an existing version), so a version found once is kept; a version not found
//     is never kept and is read again by the next order.
//
// The chain stays the authority: these are the dispatching Builder's prechecks, which only refuse
// orders before dispatch.
const (
	// PanelParamsRefreshAfter is the age at which kept panel params are read again (in the
	// background for an order, every tick for RunWarm).
	PanelParamsRefreshAfter = 5 * time.Second
	// PanelParamsMaxAge is the oldest panel params an order is ever judged with.
	PanelParamsMaxAge = 30 * time.Second
	// panelRefreshTimeout bounds one background or warm read.
	panelRefreshTimeout = 5 * time.Second
	// maxKeptTimeoutBuckets bounds the kept timeout bucket versions.
	maxKeptTimeoutBuckets = 64
)

// panelParamsCache keeps the last anchor panel params read from the chain.
type panelParamsCache struct {
	read         func(context.Context) (chaincli.AnchorPanelParams, error)
	now          func() time.Time
	refreshAfter time.Duration
	maxAge       time.Duration

	mu         sync.Mutex
	have       bool
	value      chaincli.AnchorPanelParams
	at         time.Time
	refreshing bool
}

func newPanelParamsCache(q chaincli.AnchorPanelParamsQuerier) *panelParamsCache {
	if q == nil {
		return nil
	}
	return &panelParamsCache{
		read: q.QueryAnchorPanelParams, now: time.Now,
		refreshAfter: PanelParamsRefreshAfter, maxAge: PanelParamsMaxAge,
	}
}

// get returns params at most maxAge old, starting a background read when they are older than
// refreshAfter; without such params it reads the chain itself (stage chain_panel_params).
func (c *panelParamsCache) get(ctx context.Context) (chaincli.AnchorPanelParams, error) {
	c.mu.Lock()
	if c.have {
		age := c.now().Sub(c.at)
		if age >= 0 && age < c.maxAge {
			value := c.value
			if age >= c.refreshAfter && !c.refreshing {
				c.refreshing = true
				go c.refreshInBackground()
			}
			c.mu.Unlock()
			return value, nil
		}
	}
	c.mu.Unlock()
	readStart, start := c.now(), time.Now()
	value, err := c.read(ctx)
	stagetiming.From(ctx).Since("chain_panel_params", start)
	if err != nil {
		return chaincli.AnchorPanelParams{}, err
	}
	c.store(value, readStart)
	return value, nil
}

// refresh reads the params once and keeps them on success; a failure keeps what was kept.
func (c *panelParamsCache) refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, panelRefreshTimeout)
	defer cancel()
	start := c.now()
	value, err := c.read(ctx)
	if err != nil {
		return err
	}
	c.store(value, start)
	return nil
}

func (c *panelParamsCache) refreshInBackground() {
	_ = c.refresh(context.Background())
	c.mu.Lock()
	c.refreshing = false
	c.mu.Unlock()
}

// store keeps value read at readStart unless a read that started later was kept already.
func (c *panelParamsCache) store(value chaincli.AnchorPanelParams, readStart time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.have && c.at.After(readStart) {
		return
	}
	c.have, c.value, c.at = true, value, readStart
}

// timeoutBucketCache keeps the timeout bucket versions found on chain (immutable per version).
type timeoutBucketCache struct {
	read DiffusionTimeoutQuerier

	mu    sync.Mutex
	kept  map[timeoutBucketKey]chaincli.TimeoutBucketState
	order []timeoutBucketKey
}

type timeoutBucketKey struct {
	bucketKey string
	version   uint64
}

func newTimeoutBucketCache(q DiffusionTimeoutQuerier) *timeoutBucketCache {
	if q == nil {
		return nil
	}
	return &timeoutBucketCache{read: q, kept: map[timeoutBucketKey]chaincli.TimeoutBucketState{}}
}

// get returns the kept version or reads it (stage chain_timeout_bucket). Version 0 (the current
// version, which moves) is never kept.
func (c *timeoutBucketCache) get(ctx context.Context, bucketKey string, version uint64) (chaincli.TimeoutBucketState, error) {
	key := timeoutBucketKey{bucketKey: bucketKey, version: version}
	if version != 0 {
		c.mu.Lock()
		if state, ok := c.kept[key]; ok {
			c.mu.Unlock()
			return state, nil
		}
		c.mu.Unlock()
	}
	start := time.Now()
	state, err := c.read.QueryTimeoutBucket(ctx, bucketKey, version, 0)
	stagetiming.From(ctx).Since("chain_timeout_bucket", start)
	if err != nil || version == 0 {
		return state, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.kept[key]; !ok {
		if len(c.order) >= maxKeptTimeoutBuckets {
			delete(c.kept, c.order[0])
			c.order = c.order[1:]
		}
		c.order = append(c.order, key)
	}
	c.kept[key] = state
	return state, nil
}

// QueryTimeoutBucket makes timeoutBucketCache a DiffusionTimeoutQuerier.
func (c *timeoutBucketCache) QueryTimeoutBucket(ctx context.Context, bucketKey string, version, _ uint64) (chaincli.TimeoutBucketState, error) {
	return c.get(ctx, bucketKey, version)
}

// RunWarm keeps the anchor panel params read ahead: it reads them now and then every
// PanelParamsRefreshAfter until ctx ends, so no order waits for them while the chain answers. A
// failed read keeps what was kept (an order then reads synchronously once the kept params are
// PanelParamsMaxAge old). It returns nil at once without a panel params querier.
func (c *DiffusionChecker) RunWarm(ctx context.Context) error {
	if c == nil || c.panelCache == nil {
		return nil
	}
	tick := time.NewTicker(c.panelCache.refreshAfter)
	defer tick.Stop()
	for {
		_ = c.panelCache.refresh(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}
