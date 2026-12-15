package dispatcher

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/dispatchstream"
)

// At the deadline, while the Worker's stream still holds unhandled frames, the ticket timer waits
// (up to acceptTimerGraceMs): an accept that arrived in time and is handled within the grace is
// taken. Without a backlog the ticket times out at its deadline as before.
func TestTicketTimerWaitsForQueuedFramesThenJudgesByArrival(t *testing.T) {
	e, logs := newLoggedEnv(t)
	s := e.session(0xaa, 0)
	e.dispatch(e.order(s, 0, 1))
	_, ticket, hash := e.lastOffer()
	arrived := e.clock.Now().Add(490 * time.Millisecond)
	e.streams.mu.Lock()
	e.streams.backlog = 1
	e.streams.mu.Unlock()
	e.clock.advance(520 * time.Millisecond) // the timer fires past the 500 ms window
	if strings.Contains(logs.String(), "dispatch ticket timed out") {
		t.Fatalf("the ticket timed out with frames still queued:\n%s", logs)
	}
	m, from := e.acceptMsg(ticket, hash)
	if err := e.d.HandleDispatchAccept(dispatchstream.WithArrival(context.Background(), arrived), from, m); err != nil {
		t.Fatalf("accept that arrived in time, handled in the grace = %v", err)
	}

	e2, logs2 := newLoggedEnv(t)
	s2 := e2.session(0xab, 0)
	e2.dispatch(e2.order(s2, 0, 1))
	e2.clock.advance(520 * time.Millisecond)
	if !strings.Contains(logs2.String(), "dispatch ticket timed out") {
		t.Fatalf("without a backlog the ticket did not time out at its deadline:\n%s", logs2)
	}

	// The grace is bounded: a backlog that never drains does not hold the ticket past it.
	e3, logs3 := newLoggedEnv(t)
	s3 := e3.session(0xac, 0)
	e3.dispatch(e3.order(s3, 0, 1))
	e3.streams.mu.Lock()
	e3.streams.backlog = 1
	e3.streams.mu.Unlock()
	for i := 0; i < 60; i++ {
		e3.clock.advance(5 * time.Millisecond)
		e3.clock.advance(0)
	}
	e3.clock.advance(500 * time.Millisecond)
	if !strings.Contains(logs3.String(), "dispatch ticket timed out") {
		t.Fatalf("a backlog held the ticket past the grace:\n%s", logs3)
	}
}
