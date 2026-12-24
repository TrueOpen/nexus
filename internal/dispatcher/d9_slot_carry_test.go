package dispatcher

import (
	"context"
	"testing"
	"time"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// hb is a ticket hash as a slice.
func hb(b byte) []byte {
	h := [32]byte{b}
	return h[:]
}

func testHandraise(nonce uint64, free uint32) *taskv1.StandingHandraiseV1 {
	return &taskv1.StandingHandraiseV1{FreeSlotCount: free, IssuedHeight: 100 + nonce, HandraiseNonce: nonce}
}

// D9 round-02: a ticket still unanswered when the Worker's newer handraise arrives is carried into
// that handraise's count (the Worker may lease it after it signed); one answered before is not (the
// handraise already counts its lease).
func TestSlotBookCarriesUnansweredTicketsIntoANewerHandraise(t *testing.T) {
	b := &slotBook{used: map[string]slotUse{}}
	now := time.Unix(1000, 0)
	dl := now.Add(time.Second)
	h1 := testHandraise(1, 1)
	if free, _, _ := b.tryDispatch("w", h1, [32]byte{1}, dl, now); !free {
		t.Fatal("the first ticket had a free slot")
	}
	// The Worker re-signs with one free slot before it leases ticket 1.
	h2 := testHandraise(2, 1)
	if f := b.free("w", h2, now); f != 0 {
		t.Fatalf("free under the newer handraise = %d, want 0 (ticket 1 still unanswered)", f)
	}
	if free, _, _ := b.tryDispatch("w", h2, [32]byte{2}, dl, now); free {
		t.Fatal("a second ticket to a Worker whose one slot is taken by an unanswered ticket had a free slot")
	}
	b.settle("w", hb(2), false) // ticket 2 rejected no_free_slot: its slot goes back
	b.settle("w", hb(1), true)  // ticket 1 accepted: stays until the next handraise
	if f := b.free("w", h2, now); f != 0 {
		t.Fatalf("free after the accept = %d, want 0", f)
	}
	// The next handraise counts ticket 1's lease itself: nothing is carried.
	h3 := testHandraise(3, 0)
	if f := b.free("w", h3, now); f != 0 {
		t.Fatalf("free under a full handraise = %d", f)
	}
	// Ticket 1's task ends; the Worker re-signs with its slot free again.
	h4 := testHandraise(4, 1)
	if f := b.free("w", h4, now); f != 1 {
		t.Fatalf("free after the old task ended = %d, want 1", f)
	}
}

// D9 round-02 (r02c on the mock engine): the book switched to a newer handraise only on its next
// use, so a ticket unanswered when the handraise arrived but answered before the next dispatch was
// dropped from the count, although the Worker leased it after signing. The switch at arrival keeps
// it.
func TestSlotBookSwitchesWhenTheHandraiseArrives(t *testing.T) {
	b := &slotBook{used: map[string]slotUse{}}
	now := time.Unix(1000, 0)
	dl := now.Add(time.Second)
	h0 := testHandraise(0, 4)
	b.tryDispatch("w", h0, [32]byte{1}, dl, now)
	b.settle("w", hb(1), true)
	b.tryDispatch("w", h0, [32]byte{2}, dl, now)
	// The Worker leased ticket 1 and signed h1 (3 free); h1 arrives while ticket 2 is unanswered.
	h1 := testHandraise(1, 3)
	b.observe("w", h1, now, now)
	b.settle("w", hb(2), true) // ticket 2 accepted after h1 arrived: leased after h1 was signed
	b.tryDispatch("w", h1, [32]byte{3}, dl, now)
	b.settle("w", hb(3), true)
	b.tryDispatch("w", h1, [32]byte{4}, dl, now)
	b.settle("w", hb(4), true)
	if free, _, _ := b.tryDispatch("w", h1, [32]byte{5}, dl, now); free {
		t.Fatal("the fifth ticket to a Worker with four leases and a three-slot handraise had a free slot")
	}
}

// An accepted ticket is not counted twice: a handraise arriving after its accept already excludes
// its lease.
func TestSlotBookDoesNotCountAnAnsweredTicketTwice(t *testing.T) {
	b := &slotBook{used: map[string]slotUse{}}
	now := time.Unix(1000, 0)
	b.tryDispatch("w", testHandraise(1, 2), [32]byte{1}, now.Add(time.Second), now)
	b.settle("w", hb(1), true)
	if f := b.free("w", testHandraise(2, 1), now); f != 1 {
		t.Fatalf("free = %d, want the 1 the newer handraise advertises", f)
	}
}

// A carried ticket that is rejected or times out gives its slot back under the handraise it was
// carried into, and one nobody answers stops counting after its deadline plus the grace.
func TestSlotBookReleasesCarriedTickets(t *testing.T) {
	b := &slotBook{used: map[string]slotUse{}}
	now := time.Unix(1000, 0)
	dl := now.Add(time.Second)
	b.tryDispatch("w", testHandraise(1, 2), [32]byte{1}, dl, now)
	b.tryDispatch("w", testHandraise(1, 2), [32]byte{2}, dl, now)
	h2 := testHandraise(2, 2)
	if f := b.free("w", h2, now); f != 0 {
		t.Fatalf("free with two carried tickets = %d, want 0", f)
	}
	b.settle("w", hb(1), false)
	if f := b.free("w", h2, now); f != 1 {
		t.Fatalf("free after a carried ticket was rejected = %d, want 1", f)
	}
	if f := b.free("w", h2, dl.Add(offerGateGrace)); f != 2 {
		t.Fatalf("free after the other carried ticket's deadline = %d, want 2", f)
	}
}

// D9 round-02, through the dispatcher: the Worker re-signs its handraise while an offer to it is
// still unanswered, then rejects the next offer no_free_slot. That reject is not a reject with a
// free slot, so it does not feed the reject rate; once the old order's task ends and the Worker
// re-signs, its slot is free again.
func TestResignedHandraiseKeepsAFullWorkersRejectsOutOfTheRejectRate(t *testing.T) {
	e := newEnv(t)
	e.handraises.setRoot(0xd1, 1, op1, op3, op7)
	sa, sb := e.session(0xa1, 0), e.session(0xb1, 0)
	e.dispatch(e.order(sa, 0, 1))
	opA, ticketA, hashA := e.lastOffer()
	if opA != op7 {
		t.Fatalf("first order offered to %s", opA)
	}
	// The Worker re-signs (one free slot) before it has leased ticket A.
	e.handraises.setRoot(0xd2, 1, op1, op3, op7)
	if f := e.d.slots.free(op7, e.handraises.current[op7], e.clock.Now()); f != 0 {
		t.Fatalf("op7 free under its re-signed handraise = %d, want 0", f)
	}
	e.dispatch(e.order(sb, 0, 1))
	if op, _, _ := e.lastOffer(); op != op7 {
		t.Fatalf("second order offered to %s", op)
	}
	e.reject() // op7 is full: no_free_slot
	got := e.handraises.outcomeCalls()
	for _, c := range got {
		if c.operator == op7 && c.rejected {
			t.Fatalf("op7's reject at a full slot counted as a reject with a free slot: %v", got)
		}
	}
	m, from := e.acceptMsg(ticketA, hashA)
	if err := e.d.HandleDispatchAccept(context.Background(), from, m); err != nil {
		t.Fatalf("accept A: %v", err)
	}
	// A's task ends and op7 re-signs with its slot free: it is offered work again with a free slot.
	e.handraises.setRoot(0xd3, 1, op1, op3, op7)
	if f := e.d.slots.free(op7, e.handraises.current[op7], e.clock.Now()); f != 1 {
		t.Fatalf("op7 free after its old task ended = %d, want 1", f)
	}
}

// A handraise the registry held while its chain node was behind becomes current after tickets were
// accepted that its count does not have: they are added, and the one accepted before it arrived is not.
func TestSlotBookCountsAcceptsWhileTheHandraiseWasHeld(t *testing.T) {
	b := &slotBook{used: map[string]slotUse{}}
	t0 := time.Unix(1000, 0)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	h0 := testHandraise(0, 4)
	b.tryDispatch("w", h0, [32]byte{1}, at(1), t0)
	b.accepted("w", hb(1), t0)
	// h1 (3 free: ticket 1 is leased) arrives at 1 s with ticket 2 unanswered and is held until 4 s.
	b.tryDispatch("w", h0, [32]byte{2}, at(3), at(1))
	b.accepted("w", hb(2), at(2))
	b.tryDispatch("w", h0, [32]byte{3}, at(4), at(3))
	b.accepted("w", hb(3), at(3))
	h1 := testHandraise(1, 3)
	b.observe("w", h1, at(1), at(4))
	if f := b.free("w", h1, at(4)); f != 1 {
		t.Fatalf("free = %d, want 1: three slots less the two leased since the handraise arrived", f)
	}
	h2 := testHandraise(2, 1)
	b.observe("w", h2, at(5), at(5))
	if f := b.free("w", h2, at(5)); f != 1 {
		t.Fatalf("free = %d, want the 1 the newer handraise advertises", f)
	}
}
