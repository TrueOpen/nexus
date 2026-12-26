package dispatcher

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// offeredAfter runs the clock in steps of 10 ms, with a block every 500 ms, until an offer of the
// session's order went out or the order failed, and returns how long that took and the Worker
// offered ("" when it failed).
func (e *env) offeredAfter(q *queuedBackground, session string) (time.Duration, string) {
	e.t.Helper()
	const step = 10 * time.Millisecond
	for waited := time.Duration(0); waited <= 10*time.Second; waited += step {
		q.drain()
		o := e.d.get(stateKey(session, 0))
		o.mu.Lock()
		pending, failed := o.st.pending(), o.st.Phase == phaseFailed
		o.mu.Unlock()
		if pending != nil {
			return waited, pending.Operator
		}
		if failed {
			return waited, ""
		}
		e.clock.advance(step)
		if (waited+step)%(500*time.Millisecond) == 0 {
			e.d.onBlock()
		}
	}
	e.t.Fatal("the order was neither offered nor failed")
	return 0, ""
}

// A Worker fills up while orders wait for it: the next root shows no free slot, so the waiting
// order fails NO_CAPACITY at the next block. Once the Worker has a slot again, a new order is
// offered to it at once. Before the fix the failed order kept its place in the queue: the new order
// waited dispatch.max_offer_gate_wait_ms (3 s) for the idle Worker and failed NO_CAPACITY.
func TestOrderFailedWhileItsWorkerFilledUpHoldsBackNoOther(t *testing.T) {
	e, q := newGatedEnv(t, 1)
	e.handraises.setRoot(0xd2, 1, op7)
	out, waiting, next := e.session(0xa0, 0), e.session(0xa1, 0), e.session(0xa2, 0)
	e.dispatch(e.order(out, 0, 1))
	e.dispatch(e.order(waiting, 0, 1))
	q.drain()
	if got := e.d.offers.queued(op7); !slices.Equal(got, []string{stateKey(waiting, 0)}) {
		t.Fatalf("queue = %v, want the second order", got)
	}
	e.handraises.setRoot(0xd3, 0, op7)
	e.d.onBlock()
	q.drain()
	if failed := e.observer.snapshot().failed; len(failed) != 1 {
		t.Fatalf("failed orders = %v, want the waiting one", failed)
	}
	e.accept()
	q.drain()

	e.handraises.setRoot(0xd4, 1, op7) // a slot is free again
	e.dispatch(e.order(next, 0, 1))
	waited, op := e.offeredAfter(q, next)
	t.Logf("the next order waited %v, offered to %q", waited, op)
	if waited != 0 || op != op7 {
		t.Fatalf("the next order waited %v for an idle Worker (offered to %q), want none", waited, op)
	}
}

// An order suspended while it waits (the record of an earlier order of its session was refused)
// leaves the queue: the one behind it gets the Worker's next place, not a lower ranked Worker after
// the wait bound.
func TestOrderSuspendedAtTheGateHoldsBackNoOther(t *testing.T) {
	e, q := newGatedEnv(t, 1)
	out, suspended, behind := e.session(0xa0, 0), e.session(0xa1, 0), e.session(0xa2, 0)
	for _, s := range []string{out, suspended, behind} {
		e.dispatch(e.order(s, 0, 1))
	}
	q.drain()
	first, _, _ := e.lastOffer()
	e.d.Suspend(context.Background(), suspended, 0, errors.New("record refused"))
	q.drain()
	if n := len(e.streams.offers()); n != 1 {
		t.Fatalf("offers = %d while the first is unanswered, want 1", n)
	}
	e.accept()
	waited, op := e.offeredAfter(q, behind)
	t.Logf("the order behind waited %v after the answer, offered to %q (first choice %q)", waited, op, first)
	if waited != 0 || op != first {
		t.Fatalf("the order behind waited %v and went to %s, want %s at once", waited, op, first)
	}
}
