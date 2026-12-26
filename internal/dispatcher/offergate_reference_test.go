package dispatcher

import (
	"slices"
	"sync"
	"time"
)

// arrivalGate is the offer gate as it was before dispatch.channel_priority (commit 60d0707), copied
// unchanged but for its names and comments: TestGateWithoutPriorityBehavesAsBefore runs the current
// gate against it.
type arrivalGate struct {
	limit   int // 0: no limit
	maxWait time.Duration
	mu      sync.Mutex
	out     map[string]map[offerKey]time.Time
	waiting map[string][]arrivalWaiter
	next    uint64
}

type arrivalWaiter struct {
	key   string
	since time.Time
}

func newArrivalGate(limit int, maxWait time.Duration) *arrivalGate {
	return &arrivalGate{limit: limit, maxWait: maxWait, out: map[string]map[offerKey]time.Time{}, waiting: map[string][]arrivalWaiter{}}
}

func (g *arrivalGate) reserve(operator, key string, now time.Time) (offerKey, bool, gateWait) {
	if g == nil || g.limit <= 0 {
		return offerKey{}, true, gateWait{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pruneWaitingLocked(operator, now)
	live := g.liveLocked(operator, now)
	queue := g.waiting[operator]
	pos := slices.IndexFunc(queue, func(w arrivalWaiter) bool { return w.key == key })
	ahead := pos
	if pos < 0 {
		ahead = len(queue)
	}
	if live+ahead >= g.limit {
		if pos >= 0 {
			return offerKey{}, false, gateWait{since: queue[pos].since}
		}
		g.waiting[operator] = append(queue, arrivalWaiter{key: key, since: now})
		return offerKey{}, false, gateWait{since: now, queued: true}
	}
	if pos >= 0 {
		g.removeWaiterLocked(operator, pos)
	}
	g.next++
	k := offerKey{reservation: g.next}
	m := g.out[operator]
	if m == nil {
		m = map[offerKey]time.Time{}
		g.out[operator] = m
	}
	m[k] = now.Add(reservationTTL)
	return k, true, gateWait{}
}

func (g *arrivalGate) mustWait(operator, key string, now time.Time) (bool, time.Time) {
	if g == nil || g.limit <= 0 {
		return false, time.Time{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pruneWaitingLocked(operator, now)
	queue := g.waiting[operator]
	pos := slices.IndexFunc(queue, func(w arrivalWaiter) bool { return w.key == key })
	ahead, since := len(queue), time.Time{}
	if pos >= 0 {
		ahead, since = pos, queue[pos].since
	}
	return g.liveLocked(operator, now)+ahead >= g.limit, since
}

func (g *arrivalGate) wait(operator, key string, now time.Time) (bool, gateWait) {
	if g == nil || g.limit <= 0 {
		return false, gateWait{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pruneWaitingLocked(operator, now)
	queue := g.waiting[operator]
	pos := slices.IndexFunc(queue, func(w arrivalWaiter) bool { return w.key == key })
	ahead := pos
	if pos < 0 {
		ahead = len(queue)
	}
	if g.liveLocked(operator, now)+ahead < g.limit {
		return false, gateWait{}
	}
	if pos >= 0 {
		return true, gateWait{since: queue[pos].since}
	}
	g.waiting[operator] = append(queue, arrivalWaiter{key: key, since: now})
	return true, gateWait{since: now, queued: true}
}

func (g *arrivalGate) waitedOut(w gateWait, now time.Time) bool {
	return g != nil && g.maxWait > 0 && !w.since.IsZero() && now.Sub(w.since) >= g.maxWait
}

func (g *arrivalGate) leave(operator, key string, now time.Time) []string {
	if g == nil || g.limit <= 0 {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if pos := slices.IndexFunc(g.waiting[operator], func(w arrivalWaiter) bool { return w.key == key }); pos >= 0 {
		g.removeWaiterLocked(operator, pos)
	}
	return g.admittedLocked(operator, now)
}

func (g *arrivalGate) commit(operator string, r offerKey, ticket [32]byte, deadline time.Time) {
	if g == nil || g.limit <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	m := g.out[operator]
	if m == nil {
		m = map[offerKey]time.Time{}
		g.out[operator] = m
	}
	delete(m, r)
	m[offerKey{ticket: ticket}] = deadline.Add(offerGateGrace)
}

func (g *arrivalGate) cancel(operator string, r offerKey, now time.Time) []string {
	return g.drop(operator, r, now)
}

func (g *arrivalGate) release(operator string, ticket [32]byte, now time.Time) []string {
	return g.drop(operator, offerKey{ticket: ticket}, now)
}

func (g *arrivalGate) drop(operator string, k offerKey, now time.Time) []string {
	if g == nil || g.limit <= 0 {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if m := g.out[operator]; m != nil {
		delete(m, k)
		if len(m) == 0 {
			delete(g.out, operator)
		}
	}
	return g.admittedLocked(operator, now)
}

func (g *arrivalGate) admittedLocked(operator string, now time.Time) []string {
	queue := g.waiting[operator]
	free := g.limit - g.liveLocked(operator, now)
	if len(queue) == 0 || free <= 0 {
		return nil
	}
	keys := make([]string, 0, min(free, len(queue)))
	for _, w := range queue[:min(free, len(queue))] {
		keys = append(keys, w.key)
	}
	return keys
}

func (g *arrivalGate) pruneWaitingLocked(operator string, now time.Time) {
	if g.maxWait <= 0 {
		return
	}
	queue := g.waiting[operator]
	kept := queue[:0]
	for _, w := range queue {
		if now.Sub(w.since) <= 2*g.maxWait+time.Second {
			kept = append(kept, w)
		}
	}
	clear(queue[len(kept):])
	if len(kept) == 0 {
		delete(g.waiting, operator)
		return
	}
	g.waiting[operator] = kept
}

func (g *arrivalGate) removeWaiterLocked(operator string, pos int) {
	queue := slices.Delete(g.waiting[operator], pos, pos+1)
	if len(queue) == 0 {
		delete(g.waiting, operator)
		return
	}
	g.waiting[operator] = queue
}

func (g *arrivalGate) liveLocked(operator string, now time.Time) int {
	m := g.out[operator]
	for k, until := range m {
		if !now.Before(until) {
			delete(m, k)
		}
	}
	if len(m) == 0 {
		delete(g.out, operator)
		return 0
	}
	return len(m)
}

func (g *arrivalGate) forget(key string, now time.Time) []string {
	if g == nil || g.limit <= 0 {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var kick []string
	for op, queue := range g.waiting {
		if pos := slices.IndexFunc(queue, func(w arrivalWaiter) bool { return w.key == key }); pos >= 0 {
			g.removeWaiterLocked(op, pos)
			kick = append(kick, g.admittedLocked(op, now)...)
		}
	}
	return kick
}

func (g *arrivalGate) queued(operator string) []string {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	keys := make([]string, 0, len(g.waiting[operator]))
	for _, w := range g.waiting[operator] {
		keys = append(keys, w.key)
	}
	return keys
}

func (g *arrivalGate) outstanding(operator string, now time.Time) int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.liveLocked(operator, now)
}
