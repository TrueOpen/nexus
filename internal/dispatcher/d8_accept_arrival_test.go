package dispatcher

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/dispatchstream"
)

// An accept that reached the Builder inside its window is taken even when the stream loop only
// gets to it after the deadline (it waited behind other frames' synced writes); one that arrived
// after the deadline is still refused.
func TestAcceptIsJudgedByItsArrival(t *testing.T) {
	e, _ := newLoggedEnv(t)
	s := e.session(0xaa, 0)
	e.dispatch(e.order(s, 0, 1))
	_, ticket, hash := e.lastOffer()
	arrived := e.clock.Now().Add(480 * time.Millisecond) // inside the 500 ms window
	e.clock.mu.Lock()
	e.clock.now = e.clock.now.Add(520 * time.Millisecond) // handled past it; no timer fired
	e.clock.mu.Unlock()
	m, from := e.acceptMsg(ticket, hash)
	if err := e.d.HandleDispatchAccept(dispatchstream.WithArrival(context.Background(), arrived), from, m); err != nil {
		t.Fatalf("accept that arrived in time = %v", err)
	}

	e2, _ := newLoggedEnv(t)
	s2 := e2.session(0xab, 0)
	e2.dispatch(e2.order(s2, 0, 1))
	_, ticket2, hash2 := e2.lastOffer()
	late := e2.clock.Now().Add(510 * time.Millisecond)
	e2.clock.mu.Lock()
	e2.clock.now = e2.clock.now.Add(520 * time.Millisecond)
	e2.clock.mu.Unlock()
	m2, from2 := e2.acceptMsg(ticket2, hash2)
	if err := e2.d.HandleDispatchAccept(dispatchstream.WithArrival(context.Background(), late), from2, m2); !errors.Is(err, ErrTicketClosed) {
		t.Fatalf("accept that arrived after the deadline = %v, want ErrTicketClosed", err)
	}
}
