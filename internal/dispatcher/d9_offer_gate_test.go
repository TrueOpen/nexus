package dispatcher

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// queuedBackground collects the order work the dispatcher hands off, so a test runs it after the
// handler that kicked it returned (as the goroutines of a real run would), never under its locks.
type queuedBackground struct {
	mu   sync.Mutex
	work []func()
}

func (q *queuedBackground) run(f func()) {
	q.mu.Lock()
	q.work = append(q.work, f)
	q.mu.Unlock()
}

func (q *queuedBackground) drain() {
	for {
		q.mu.Lock()
		work := q.work
		q.work = nil
		q.mu.Unlock()
		if len(work) == 0 {
			return
		}
		for _, f := range work {
			f()
		}
	}
}

// newGatedEnv is newEnv with dispatch.max_offers_out_per_worker = limit and queued order work.
func newGatedEnv(t *testing.T, limit int) (*env, *queuedBackground) {
	t.Helper()
	e := newEnv(t)
	q := &queuedBackground{}
	e.d.cfg.Background = q.run
	e.d.offers = newOfferGate(limit)
	return e, q
}

// GPU1 §8 item 5: a burst of orders to one Worker. With one offer out per Worker the second order
// is not stamped (no window started) until the Worker answered the first; then it is offered with
// a full window.
func TestSecondOrderWaitsForTheWorkersAnswerBeforeItsTicketIsStamped(t *testing.T) {
	e, q := newGatedEnv(t, 1)
	sa, sb := e.session(0xa1, 0), e.session(0xb2, 0)
	e.dispatch(e.order(sa, 0, 1))
	q.drain()
	if n := len(e.streams.offers()); n != 1 {
		t.Fatalf("offers after the first order = %d, want 1", n)
	}
	first, ticketA, hashA := e.lastOffer()
	e.dispatch(e.order(sb, 0, 1))
	q.drain()
	if n := len(e.streams.offers()); n != 1 {
		t.Fatalf("the second order to %s was offered while the first was out (offers %d)", first, n)
	}
	// 300 ms later the Worker accepts the first: the second goes out now, with a whole window.
	e.clock.advance(300 * time.Millisecond)
	m, from := e.acceptMsg(ticketA, hashA)
	if err := e.d.HandleDispatchAccept(context.Background(), from, m); err != nil {
		t.Fatalf("accept: %v", err)
	}
	q.drain()
	offers := e.streams.offers()
	if len(offers) != 2 {
		t.Fatalf("offers after the answer = %d, want 2", len(offers))
	}
	op, ticketB, _ := e.lastOffer()
	if op != first {
		t.Fatalf("second offer went to %s, want %s", op, first)
	}
	window := int64(ticketB.GetAcceptDeadlineMs()) - e.clock.Now().UnixMilli()
	if want := int64(e.d.cfg.Dispatch.AcceptTimeoutWaitMs(0, false)); window != want {
		t.Fatalf("the second offer's window = %d ms, want the full %d ms", window, want)
	}
}

// A ticket the Worker never answers still frees the Worker's place when it times out, and the
// order waiting for it is offered.
func TestTimedOutOfferReleasesTheWorker(t *testing.T) {
	e, q := newGatedEnv(t, 1)
	sa, sb := e.session(0xa3, 0), e.session(0xb4, 0)
	e.dispatch(e.order(sa, 0, 1))
	e.dispatch(e.order(sb, 0, 1))
	q.drain()
	if n := len(e.streams.offers()); n != 1 {
		t.Fatalf("offers = %d, want 1", n)
	}
	first, _, _ := e.lastOffer()
	e.clock.advance(time.Duration(e.d.cfg.Dispatch.AcceptTimeoutWaitMs(0, false))*time.Millisecond + time.Millisecond)
	q.drain()
	offers := e.streams.offers()
	if len(offers) < 2 {
		t.Fatalf("offers after the timeout = %d, want the waiting order offered too", len(offers))
	}
	var toFirst int
	for _, o := range offers {
		if o.operator == first {
			toFirst++
		}
	}
	if toFirst < 2 {
		t.Fatalf("the waiting order was not offered to %s after the timeout (offers %+v)", first, offers)
	}
	if n := e.d.offers.outstanding(first, e.clock.Now()); n > 1 {
		t.Fatalf("outstanding offers to %s = %d", first, n)
	}
}

// A reject frees the place as an accept does.
func TestRejectedOfferReleasesTheWorker(t *testing.T) {
	e, q := newGatedEnv(t, 1)
	sa, sb := e.session(0xa5, 0), e.session(0xb6, 0)
	e.dispatch(e.order(sa, 0, 1))
	e.dispatch(e.order(sb, 0, 1))
	q.drain()
	first, _, _ := e.lastOffer()
	e.reject()
	q.drain()
	var toFirst int
	for _, o := range e.streams.offers() {
		if o.operator == first {
			toFirst++
		}
	}
	if toFirst != 2 {
		t.Fatalf("offers to %s after its reject = %d, want 2 (the waiting order)", first, toFirst)
	}
}

// An order that ends while its ticket is out (its session suspended: the ticket is VOIDED) frees
// the Worker's place at once, not only at the ticket's deadline.
func TestVoidedTicketReleasesTheWorker(t *testing.T) {
	e, q := newGatedEnv(t, 1)
	sa, sb := e.session(0xa7, 0), e.session(0xb8, 0)
	e.dispatch(e.order(sa, 0, 1))
	e.dispatch(e.order(sb, 0, 1))
	q.drain()
	first, _, _ := e.lastOffer()
	if n := len(e.streams.offers()); n != 1 {
		t.Fatalf("offers = %d, want 1", n)
	}
	e.d.Suspend(context.Background(), sa, 0, errors.New("record refused"))
	q.drain()
	if n := e.d.offers.outstanding(first, e.clock.Now()); n != 1 {
		t.Fatalf("outstanding offers to %s after the void = %d, want 1 (the waiting order's)", first, n)
	}
	if n := len(e.streams.offers()); n != 2 {
		t.Fatalf("offers after the void = %d, want 2", n)
	}
}

// The quota held for an offer goes back while the order waits for the Worker's place.
func TestWaitingOrderHoldsNoTicketState(t *testing.T) {
	e, q := newGatedEnv(t, 1)
	sa, sb := e.session(0xa9, 0), e.session(0xba, 0)
	e.dispatch(e.order(sa, 0, 1))
	ob := e.order(sb, 0, 1)
	e.dispatch(ob)
	q.drain()
	o := e.d.get(stateKey(sb, 0))
	o.mu.Lock()
	pending, parked := o.st.pending(), o.parked
	o.mu.Unlock()
	if pending != nil || !parked {
		t.Fatalf("waiting order: pending=%v parked=%v, want no ticket and parked", pending, parked)
	}
}
