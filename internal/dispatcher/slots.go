package dispatcher

import (
	"sync"
	"time"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// slotBook counts, per Worker, the tickets dispatched to it against its current standing
// handraise: its local free slot count drops immediately on dispatch without waiting for the
// Worker to re-sign its handraise.
//
// A Worker's free_slot_count is its capacity less the leases it holds when it signs, and it takes
// a ticket's lease when it reads the offer, before it answers it. Its handraise and its answers
// travel on one stream and this Builder handles them in order, so every ticket answered before a
// new handraise arrives is already in that handraise's count. The tickets still unanswered when
// it arrives may not be: the Worker may lease them after it signed. They are carried into the new
// handraise's count, at its arrival (observe) (D9 round-02): without that the book restarted at zero, this Builder took a
// full Worker for one with free slots, and the Worker's no_free_slot rejects counted as rejects
// with a free slot — a full Worker was suspended for its reject rate (D9 round-01, r01c).
//
// An unanswered ticket counts until it is answered: a reject, a timeout or a failed send gives
// its slot back; an accept keeps it until the next handraise, which counts the lease itself. One
// this Builder lost track of stops counting at its deadline plus offerGateGrace.
//
// A handraise the registry held for a chain node that was behind becomes current later than it
// arrived. Tickets accepted in between were leased after the Worker signed it, so they are added to
// its count (accepts).
type slotBook struct {
	mu   sync.Mutex
	used map[string]slotUse
	// accepts is, per operator, when each ticket was accepted since the current handraise arrived.
	accepts map[string][]time.Time
}

// slotUse is the dispatched count against one handraise, named by (issued_height, handraise_nonce),
// and the tickets of it not answered yet with when each stops counting.
type slotUse struct {
	issued, nonce uint64
	used          uint32
	pending       map[[32]byte]time.Time
}

// switchLocked returns operator's book under current: the stored one, or a new one for a newer
// handraise that starts with the unanswered tickets of the old one. Caller holds b.mu.
func (b *slotBook) switchLocked(operator string, current *taskv1.StandingHandraiseV1, now time.Time) slotUse {
	u := b.used[operator]
	for h, until := range u.pending {
		if !now.Before(until) {
			delete(u.pending, h)
			if u.used > 0 {
				u.used--
			}
		}
	}
	issued, nonce := current.GetIssuedHeight(), current.GetHandraiseNonce()
	if u.issued == issued && u.nonce == nonce {
		return u
	}
	return slotUse{issued: issued, nonce: nonce, used: uint32(len(u.pending)), pending: u.pending}
}

// observe switches operator's book to current as it arrives on the operator's stream. The book
// also switches on first use (a handraise that arrived before this process watched), but only an
// arrival-time switch sees exactly the tickets still unanswered when the handraise came: one
// answered between its arrival and the next dispatch was leased after the Worker signed it.
// receivedAt is that arrival, before now for a handraise the registry held.
func (b *slotBook) observe(operator string, current *taskv1.StandingHandraiseV1, receivedAt, now time.Time) {
	if current == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	u := b.switchLocked(operator, current, now)
	var since []time.Time
	for _, at := range b.accepts[operator] {
		if at.After(receivedAt) {
			since = append(since, at)
		}
	}
	u.used += uint32(len(since))
	if len(since) > 0 {
		b.accepts[operator] = since
	} else {
		delete(b.accepts, operator)
	}
	if u.used == 0 && len(u.pending) == 0 {
		delete(b.used, operator)
		return
	}
	b.used[operator] = u
}

// accepted is settle for a ticket the Worker accepted at now.
func (b *slotBook) accepted(operator string, ticket []byte, now time.Time) {
	if len(ticket) != 32 {
		return
	}
	b.mu.Lock()
	if _, ok := b.used[operator].pending[[32]byte(ticket)]; ok {
		if b.accepts == nil {
			b.accepts = map[string][]time.Time{}
		}
		b.accepts[operator] = append(b.accepts[operator], now)
	}
	b.mu.Unlock()
	b.settle(operator, ticket, true)
}

// tryDispatch atomically reports whether operator has a local free slot under current and reserves
// one for ticket, which counts until it is answered (settle) or until its deadline plus
// offerGateGrace.
func (b *slotBook) tryDispatch(operator string, current *taskv1.StandingHandraiseV1, ticket [32]byte, deadline time.Time, now time.Time) (hadFree bool, issued, nonce uint64) {
	if current == nil {
		return false, 0, 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	u := b.switchLocked(operator, current, now)
	hadFree = u.used < current.GetFreeSlotCount()
	u.used++
	if u.pending == nil {
		u.pending = map[[32]byte]time.Time{}
	}
	u.pending[ticket] = deadline.Add(offerGateGrace)
	b.used[operator] = u
	return hadFree, u.issued, u.nonce
}

// settle records the answer to ticket: kept (an accept) leaves its slot used until the Worker's
// next handraise; otherwise (a reject, a timeout, a failed send) the slot goes back. A ticket the
// book no longer tracks (a newer handraise already counted it, or a restart) changes nothing.
func (b *slotBook) settle(operator string, ticket []byte, kept bool) {
	if len(ticket) != 32 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	u, ok := b.used[operator]
	if !ok {
		return
	}
	if _, ok := u.pending[[32]byte(ticket)]; !ok {
		return
	}
	delete(u.pending, [32]byte(ticket))
	if !kept && u.used > 0 {
		u.used--
	}
	if u.used == 0 && len(u.pending) == 0 {
		delete(b.used, operator)
		return
	}
	b.used[operator] = u
}

// free is the local free slot count of operator under its current handraise; 0 without one.
func (b *slotBook) free(operator string, current *taskv1.StandingHandraiseV1, now time.Time) uint32 {
	if current == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	u := b.switchLocked(operator, current, now)
	if u.used == 0 && len(u.pending) == 0 {
		delete(b.used, operator)
	} else {
		b.used[operator] = u
	}
	if u.used >= current.GetFreeSlotCount() {
		return 0
	}
	return current.GetFreeSlotCount() - u.used
}
