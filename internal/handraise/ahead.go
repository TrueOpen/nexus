package handraise

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/TrueOpen/nexus/internal/lograte"
)

// Bounds of the handraises held for a chain node that is behind (hold).
const (
	// maxAheadBlocks is how far beyond the tolerance a handraise may be issued and still be held.
	// Further ahead is not a short lag: the chain node is stuck or syncing, or the height is made up.
	maxAheadBlocks = 30
	// maxAheadPerOperator is how many are held of one operator: a busy Cortex re-signs up to twice a
	// second. Past it the newest replaces the last one, so the earlier ones still come due in turn.
	maxAheadPerOperator = 8
	// maxAheadOperators bounds the operators with a held handraise.
	maxAheadOperators = 4096
	// aheadInterval is how often the held handraises are compared with the chain height.
	aheadInterval = 250 * time.Millisecond
)

// errNoLongerHeld means a held handraise was dropped (its stream ended) while it was being judged.
var errNoLongerHeld = errors.New("the handraise is no longer held")

// hold keeps got, issued too far above this Builder's chain height, until the height is reached.
//
// Holding accepts nothing: got is in no root and no roster and moves no watermark, and when it comes
// due it passes every check Accept makes, at that height. It keeps the time it arrived, so its TTL
// is not extended.
func (r *Registry) hold(operator string, got *held, height uint64) {
	if got.msg.GetIssuedHeight() > height+r.opts.Config.HandraiseIssuedHeightToleranceBlocks+maxAheadBlocks {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	queue, ok := r.ahead[operator]
	switch n := len(queue); {
	case !ok && len(r.ahead) >= maxAheadOperators:
		return
	case n > 0 && !orderOf(got.msg).after(orderOf(queue[n-1].msg)):
		return
	case n >= maxAheadPerOperator:
		queue[n-1] = got
	default:
		r.ahead[operator] = append(queue, got)
	}
}

// isHeldLocked reports whether got is still held for operator. Caller holds r.mu.
func (r *Registry) isHeldLocked(operator string, got *held) bool {
	return slices.Contains(r.ahead[operator], got)
}

// unhold drops got and those held before it.
func (r *Registry) unhold(operator string, got *held) {
	r.mu.Lock()
	defer r.mu.Unlock()
	i := slices.Index(r.ahead[operator], got)
	if i < 0 {
		return
	}
	if rest := r.ahead[operator][i+1:]; len(rest) > 0 {
		r.ahead[operator] = slices.Clone(rest)
	} else {
		delete(r.ahead, operator)
	}
}

// acceptDue judges, per operator, the newest held handraise the chain height has reached; the older
// ones are superseded by it. One past handraise_ttl_ms is dropped. After a failed chain read or store
// write the handraise stays held for the next call.
func (r *Registry) acceptDue(ctx context.Context) error {
	r.mu.Lock()
	waiting := len(r.ahead)
	r.mu.Unlock()
	if waiting == 0 {
		return nil
	}
	height, err := r.opts.Height.LatestHeight(ctx)
	if err != nil {
		return err
	}
	due := map[string]*held{}
	r.mu.Lock()
	for operator, queue := range r.ahead {
		for _, h := range queue {
			if h.msg.GetIssuedHeight() <= height+r.opts.Config.HandraiseIssuedHeightToleranceBlocks || r.expiredLocked(h, 0) {
				due[operator] = h
			}
		}
	}
	r.mu.Unlock()
	var failed error
	for operator, h := range due {
		r.mu.Lock()
		expired := r.expiredLocked(h, 0)
		r.mu.Unlock()
		if !expired {
			err := r.accept(ctx, operator, h, true)
			if errors.Is(err, ErrChainUnavailable) || errors.Is(err, ErrStorage) {
				failed = err
				continue
			}
			if err != nil && !errors.Is(err, errNoLongerHeld) {
				r.log.Info("held handraise refused", "operator", operator, "err", err)
			}
		}
		r.unhold(operator, h)
	}
	return failed
}

// RunAhead judges held handraises as this Builder's chain height advances, until ctx ends.
func (r *Registry) RunAhead(ctx context.Context) error {
	ticker := time.NewTicker(aheadInterval)
	defer ticker.Stop()
	failures := lograte.Limiter{Every: issueFailureLogEvery}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
		if err := r.acceptDue(ctx); err != nil {
			if suppressed, ok := failures.Allow(r.now()); ok {
				r.log.Warn("held handraises not judged yet", "error", err, "suppressed", suppressed)
			}
		}
	}
}
