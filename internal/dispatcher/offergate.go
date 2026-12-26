package dispatcher

import (
	"slices"
	"sync"
	"time"

	"github.com/TrueOpen/nexus/internal/opsmetrics"
)

// offerGate bounds how many offers this Builder has out to one Worker at a time
// (dispatch.max_offers_out_per_worker).
//
// A Worker answers the offers of its stream one after the other, and each answer costs it a
// synced write plus, for an accepted inline offer, the commit of the order's input before it reads
// the next frame. Every offer's accept window starts when the Builder stamps it, so an offer sent
// behind a burst of others spends its whole window queued at the Worker: under a burst of 16 orders
// to one Worker the offers after the first few arrived with no time left, the Worker dropped them
// (C4), the walk had no other member and the orders failed NO_CAPACITY although the Worker had free
// slots (GPU1 §8 item 5, INTEG1 item 5). With the gate an order whose Worker already has the limit
// out waits before its ticket is stamped, so its window starts when the Worker can look at it.
//
// An offer counts until the Worker answers it (accept or reject) or its ticket times out; one this
// Builder lost track of (the order ended some other way while the ticket was out) stops counting
// at its deadline plus offerGateGrace, so a missed release cannot close the gate for good.
type offerGate struct {
	limit int // 0: no limit
	// maxWait bounds an order's wait at the gate (dispatch.max_offer_gate_wait_ms); past it the
	// walk passes the candidate over (D9 round-01 #2).
	maxWait time.Duration
	mu      sync.Mutex
	// out holds, per operator, the offers counted against the limit: a reservation (an offer about
	// to be stamped and sent) until commit, then the ticket hash, each with when it stops counting.
	out map[string]map[offerKey]time.Time
	// waiting holds, per operator, the orders that found the gate full, in arrival order: a place
	// that frees goes to the first of them (with a policy, to the one it puts first), and a release
	// kicks only the ones it lets through.
	waiting map[string][]gateWaiter
	next    uint64
	// policy orders the waiting orders by class (dispatch.channel_priority); nil keeps the arrival
	// order. shares holds, per operator with waiting orders, what its policy counts, and lengths
	// the waiting orders of all operators by class.
	policy  *classPolicy
	shares  map[string]*classShares
	lengths [numClasses]int64
}

// gateWaiter is one order waiting at the gate for an operator, and since when.
type gateWaiter struct {
	key   string
	since time.Time
	class OrderClass
}

// gateWait is reserveClass's answer for an order that has to wait.
type gateWait struct {
	// since is when the order started waiting for this operator.
	since time.Time
	// queued reports that this call put the order in the queue (it was not waiting before).
	queued bool
	// kick are the orders the free places go to instead, to be kicked. Only with a policy and
	// several places: an order that arrived since the last kicks can change who is next, so one
	// kicked then finds its place owed to one that was not.
	kick []string
}

// offerKey names one counted offer: a reservation number before the ticket exists, then its hash.
type offerKey struct {
	reservation uint64
	ticket      [32]byte
}

// offerGateGrace is how long past its deadline an offer that was never released still counts: the
// ticket timer and the accept grace (acceptTimerGraceMs) have both run by then.
const offerGateGrace = acceptTimerGraceMs*time.Millisecond + time.Second

// reservationTTL bounds a reservation that is neither committed nor cancelled (a panic between
// the two): signing, storing and handing one offer to the stream takes milliseconds.
const reservationTTL = 10 * time.Second

func newOfferGate(limit int, maxWait time.Duration) *offerGate {
	return &offerGate{limit: limit, maxWait: maxWait, out: map[string]map[offerKey]time.Time{}, waiting: map[string][]gateWaiter{}, shares: map[string]*classShares{}}
}

// reserveClass takes one place for an offer to operator for the order key of class, or reports
// false when operator has the limit out, or as many as are left are owed to other waiting orders
// (those that came first; with a policy, those it puts first); the order then waits and is kicked
// when a place is its turn. A reservation is committed (commit) once the offer is on its way or
// given back (cancel).
func (g *offerGate) reserveClass(operator, key string, class OrderClass, now time.Time) (offerKey, bool, gateWait) {
	if g == nil || g.limit <= 0 {
		return offerKey{}, true, gateWait{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	t := g.turnLocked(operator, key, class, now)
	if !t.now {
		return offerKey{}, false, g.enqueueLocked(operator, t, now)
	}
	if g.policy != nil {
		g.policy.observePlace(t.queue, t.picks, t.pos, now)
		if s := g.shares[operator]; s != nil {
			g.policy.given(s, t.queue[t.pos].class, waitingClasses(t.queue))
		}
	}
	if t.waited {
		g.removeWaiterLocked(operator, t.pos)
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

// gateTurn is where an order stands at an operator's gate.
type gateTurn struct {
	// queue is the operator's queue with the order in it, at pos; waited reports that it was
	// already waiting (otherwise it is at the end here and not in g.waiting yet).
	queue  []gateWaiter
	pos    int
	waited bool
	// picks are the positions in queue the free places go to; now reports that pos is one.
	picks []int
	now   bool
}

// turnLocked finds where the order key stands at operator's gate. Caller holds g.mu.
func (g *offerGate) turnLocked(operator, key string, class OrderClass, now time.Time) gateTurn {
	g.pruneWaitingLocked(operator, now)
	t := gateTurn{queue: g.waiting[operator]}
	t.pos = slices.IndexFunc(t.queue, func(w gateWaiter) bool { return w.key == key })
	if t.waited = t.pos >= 0; !t.waited {
		t.pos = len(t.queue)
		t.queue = append(t.queue, gateWaiter{key: key, since: now, class: class})
	}
	t.picks = g.policy.picks(g.sharesLocked(operator), t.queue, g.limit-g.liveLocked(operator, now))
	t.now = slices.Contains(t.picks, t.pos)
	return t
}

// enqueueLocked leaves the order of t waiting (once). Caller holds g.mu.
func (g *offerGate) enqueueLocked(operator string, t gateTurn, now time.Time) gateWait {
	var kick []string
	if g.policy != nil {
		for _, i := range t.picks {
			kick = append(kick, t.queue[i].key)
		}
	}
	if t.waited {
		return gateWait{since: t.queue[t.pos].since, kick: kick}
	}
	g.waiting[operator] = t.queue
	if g.policy != nil {
		if g.shares[operator] == nil {
			g.shares[operator] = &classShares{}
		}
		g.countLocked(t.queue[t.pos].class, 1)
	}
	return gateWait{since: now, queued: true, kick: kick}
}

// sharesLocked is a copy of what the policy counted for operator. Caller holds g.mu.
func (g *offerGate) sharesLocked(operator string) classShares {
	if s := g.shares[operator]; s != nil {
		return *s
	}
	return classShares{}
}

// countLocked moves the queue length of class by n. Caller holds g.mu.
func (g *offerGate) countLocked(class OrderClass, n int64) {
	if g.policy == nil {
		return
	}
	g.lengths[class] += n
	g.policy.metrics.SetGauge(opsmetrics.GaugeOfferQueueLength, class.String(), g.lengths[class])
}

// mustWait reports, without changing anything, whether the order key would wait at operator's
// gate now, and since when it has been waiting there (zero when it is not queued). The walk asks
// it before the reads and quota a candidate costs, so an order kicked while it still has to wait
// does not pay them again (D9 round-01 #11).
func (g *offerGate) mustWait(operator, key string, now time.Time) (bool, time.Time) {
	if g == nil || g.limit <= 0 {
		return false, time.Time{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	t := g.turnLocked(operator, key, ClassP3, now)
	if t.waited {
		return !t.now, t.queue[t.pos].since
	}
	return !t.now, time.Time{}
}

// waitClass reports whether the order key of class has to wait at operator's gate now (the limit is
// out, or the places left are owed to orders that go first) and, when it does, queues it (once)
// and returns since when it has waited. It takes no place: reserveClass does, once the order's
// turn comes.
func (g *offerGate) waitClass(operator, key string, class OrderClass, now time.Time) (bool, gateWait) {
	if g == nil || g.limit <= 0 {
		return false, gateWait{}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	t := g.turnLocked(operator, key, class, now)
	if t.now {
		return false, gateWait{}
	}
	return true, g.enqueueLocked(operator, t, now)
}

// waitedOut reports whether a wait that started at w.since has reached the bound.
func (g *offerGate) waitedOut(w gateWait, now time.Time) bool {
	return g != nil && g.maxWait > 0 && !w.since.IsZero() && now.Sub(w.since) >= g.maxWait
}

// leave takes the order key out of operator's queue (it gave up on the operator) and returns the
// orders that are now let through, to be kicked.
func (g *offerGate) leave(operator, key string, now time.Time) []string {
	if g == nil || g.limit <= 0 {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if pos := slices.IndexFunc(g.waiting[operator], func(w gateWaiter) bool { return w.key == key }); pos >= 0 {
		g.removeWaiterLocked(operator, pos)
	}
	return g.admittedLocked(operator, now)
}

// commit turns the reservation r into the sent offer ticket, which counts until it is released or
// until deadline plus offerGateGrace.
func (g *offerGate) commit(operator string, r offerKey, ticket [32]byte, deadline time.Time) {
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

// cancel gives back a reservation whose offer was not sent, and returns the orders to kick.
func (g *offerGate) cancel(operator string, r offerKey, now time.Time) []string {
	return g.drop(operator, r, now)
}

// release ends the count of the offer ticket to operator (answered or timed out) and returns the
// orders that waited for operator, to be kicked.
func (g *offerGate) release(operator string, ticket [32]byte, now time.Time) []string {
	return g.drop(operator, offerKey{ticket: ticket}, now)
}

func (g *offerGate) drop(operator string, k offerKey, now time.Time) []string {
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

// admittedLocked returns the waiting orders the places free now go to: they are kicked, and the
// rest keep waiting for their turn. Caller holds g.mu.
func (g *offerGate) admittedLocked(operator string, now time.Time) []string {
	queue := g.waiting[operator]
	picks := g.policy.picks(g.sharesLocked(operator), queue, g.limit-g.liveLocked(operator, now))
	if len(picks) == 0 {
		return nil
	}
	keys := make([]string, 0, len(picks))
	for _, i := range picks {
		keys = append(keys, queue[i].key)
	}
	return keys
}

// pruneWaitingLocked drops the waiters that have outlived twice the wait bound: their order
// passed the operator over or left without telling the gate, and must not hold the queue. Caller
// holds g.mu.
func (g *offerGate) pruneWaitingLocked(operator string, now time.Time) {
	if g.maxWait <= 0 {
		return
	}
	queue := g.waiting[operator]
	kept := queue[:0]
	for _, w := range queue {
		if now.Sub(w.since) <= 2*g.maxWait+time.Second {
			kept = append(kept, w)
		} else {
			g.countLocked(w.class, -1)
		}
	}
	clear(queue[len(kept):])
	if len(kept) == 0 {
		delete(g.waiting, operator)
		delete(g.shares, operator)
		return
	}
	g.waiting[operator] = kept
}

// removeWaiterLocked removes the waiter at pos of operator's queue. Caller holds g.mu.
func (g *offerGate) removeWaiterLocked(operator string, pos int) {
	g.countLocked(g.waiting[operator][pos].class, -1)
	queue := slices.Delete(g.waiting[operator], pos, pos+1)
	if len(queue) == 0 {
		delete(g.waiting, operator)
		delete(g.shares, operator)
		return
	}
	g.waiting[operator] = queue
}

// liveLocked counts operator's offers that still count at now, dropping the expired ones.
// Caller holds g.mu.
func (g *offerGate) liveLocked(operator string, now time.Time) int {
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

// forget drops the order key from every queue (the order left the walk) and returns the orders
// that are let through in its place, to be kicked.
func (g *offerGate) forget(key string, now time.Time) []string {
	if g == nil || g.limit <= 0 {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var kick []string
	for op, queue := range g.waiting {
		if pos := slices.IndexFunc(queue, func(w gateWaiter) bool { return w.key == key }); pos >= 0 {
			g.removeWaiterLocked(op, pos)
			kick = append(kick, g.admittedLocked(op, now)...)
		}
	}
	return kick
}

// queued is the order keys waiting for operator, in order (tests and diagnostics).
func (g *offerGate) queued(operator string) []string {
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

// outstanding is the number of offers counted against operator now (tests and diagnostics).
func (g *offerGate) outstanding(operator string, now time.Time) int {
	if g == nil {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.liveLocked(operator, now)
}
