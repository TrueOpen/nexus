package dispatcher

import (
	"sync"
	"time"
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
	mu    sync.Mutex
	// out holds, per operator, the offers counted against the limit: a reservation (an offer about
	// to be stamped and sent) until commit, then the ticket hash, each with when it stops counting.
	out map[string]map[offerKey]time.Time
	// waiting holds, per operator, the orders that found the gate full; a release kicks them.
	waiting map[string]map[string]struct{}
	next    uint64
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

func newOfferGate(limit int) *offerGate {
	return &offerGate{limit: limit, out: map[string]map[offerKey]time.Time{}, waiting: map[string]map[string]struct{}{}}
}

// reserve takes one place for an offer to operator for the order key, or reports false when
// operator already has the limit out; the order is then remembered and kicked by the next release.
// A reservation is committed (commit) once the offer is on its way or given back (cancel).
func (g *offerGate) reserve(operator, key string, now time.Time) (offerKey, bool) {
	if g == nil || g.limit <= 0 {
		return offerKey{}, true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.liveLocked(operator, now) >= g.limit {
		w := g.waiting[operator]
		if w == nil {
			w = map[string]struct{}{}
			g.waiting[operator] = w
		}
		w[key] = struct{}{}
		return offerKey{}, false
	}
	if w := g.waiting[operator]; w != nil {
		delete(w, key)
	}
	g.next++
	k := offerKey{reservation: g.next}
	m := g.out[operator]
	if m == nil {
		m = map[offerKey]time.Time{}
		g.out[operator] = m
	}
	m[k] = now.Add(reservationTTL)
	return k, true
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
func (g *offerGate) cancel(operator string, r offerKey) []string {
	return g.drop(operator, r)
}

// release ends the count of the offer ticket to operator (answered or timed out) and returns the
// orders that waited for operator, to be kicked.
func (g *offerGate) release(operator string, ticket [32]byte) []string {
	return g.drop(operator, offerKey{ticket: ticket})
}

func (g *offerGate) drop(operator string, k offerKey) []string {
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
	return g.takeWaitingLocked(operator)
}

// takeWaitingLocked returns and forgets the orders waiting for operator. Every one of them is
// kicked; the ones that find the gate full again wait again. Caller holds g.mu.
func (g *offerGate) takeWaitingLocked(operator string) []string {
	w := g.waiting[operator]
	if len(w) == 0 {
		return nil
	}
	delete(g.waiting, operator)
	keys := make([]string, 0, len(w))
	for k := range w {
		keys = append(keys, k)
	}
	return keys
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

// forget drops the order key from every waiting list (the order left the walk).
func (g *offerGate) forget(key string) {
	if g == nil || g.limit <= 0 {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for op, w := range g.waiting {
		delete(w, key)
		if len(w) == 0 {
			delete(g.waiting, op)
		}
	}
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
