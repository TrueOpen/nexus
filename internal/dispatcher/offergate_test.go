package dispatcher

import (
	"slices"
	"testing"
	"time"
)

const testGateWait = 3 * time.Second

func reserveOK(g *offerGate, op, key string, now time.Time) (offerKey, bool) {
	k, ok, _ := g.reserve(op, key, now)
	return k, ok
}

func TestOfferGateHoldsTheSecondOfferUntilTheFirstIsAnswered(t *testing.T) {
	g := newOfferGate(1, testGateWait)
	now := time.Unix(1000, 0)
	r1, ok := reserveOK(g, "w1", "s|1", now)
	if !ok {
		t.Fatal("the first offer to a Worker must pass")
	}
	g.commit("w1", r1, [32]byte{1}, now.Add(500*time.Millisecond))
	if _, ok := reserveOK(g, "w1", "s|2", now); ok {
		t.Fatal("a second offer to a Worker that has one out must wait")
	}
	if _, ok := reserveOK(g, "w2", "s|3", now); !ok {
		t.Fatal("another Worker is not held by w1's offer")
	}
	kicked := g.release("w1", [32]byte{1}, now)
	if !slices.Equal(kicked, []string{"s|2"}) {
		t.Fatalf("the release kicks the waiting order, got %v", kicked)
	}
	if _, ok := reserveOK(g, "w1", "s|2", now); !ok {
		t.Fatal("after the answer the next offer passes")
	}
}

func TestOfferGateCancelledReservationFreesThePlace(t *testing.T) {
	g := newOfferGate(1, testGateWait)
	now := time.Unix(1000, 0)
	r, _ := reserveOK(g, "w1", "a", now)
	if _, ok := reserveOK(g, "w1", "b", now); ok {
		t.Fatal("the reservation counts")
	}
	if kicked := g.cancel("w1", r, now); !slices.Equal(kicked, []string{"b"}) {
		t.Fatalf("a cancelled reservation kicks the waiter, got %v", kicked)
	}
	if n := g.outstanding("w1", now); n != 0 {
		t.Fatalf("outstanding %d after cancel", n)
	}
}

func TestOfferGateForgetsAnOfferNeverReleasedAfterItsDeadline(t *testing.T) {
	g := newOfferGate(1, testGateWait)
	now := time.Unix(1000, 0)
	r, _ := reserveOK(g, "w1", "a", now)
	deadline := now.Add(500 * time.Millisecond)
	g.commit("w1", r, [32]byte{7}, deadline)
	if _, ok := reserveOK(g, "w1", "b", deadline); ok {
		t.Fatal("the offer counts up to its deadline plus the grace")
	}
	if _, ok := reserveOK(g, "w1", "b", deadline.Add(offerGateGrace)); !ok {
		t.Fatal("an offer nobody released stops counting after its deadline plus the grace")
	}
}

func TestOfferGateReservationExpires(t *testing.T) {
	g := newOfferGate(1, testGateWait)
	now := time.Unix(1000, 0)
	reserveOK(g, "w1", "a", now)
	if _, ok := reserveOK(g, "w1", "b", now.Add(reservationTTL)); !ok {
		t.Fatal("a reservation neither committed nor cancelled stops counting after reservationTTL")
	}
}

func TestOfferGateOffAndLimitTwo(t *testing.T) {
	var off *offerGate
	if _, ok := reserveOK(off, "w1", "a", time.Now()); !ok {
		t.Fatal("a nil gate never holds an order")
	}
	g := newOfferGate(0, testGateWait)
	for i := 0; i < 5; i++ {
		if _, ok := reserveOK(g, "w1", "a", time.Now()); !ok {
			t.Fatal("limit 0 is no limit")
		}
	}
	two := newOfferGate(2, testGateWait)
	now := time.Unix(1000, 0)
	reserveOK(two, "w1", "a", now)
	reserveOK(two, "w1", "b", now)
	if _, ok := reserveOK(two, "w1", "c", now); ok {
		t.Fatal("limit 2 holds the third offer")
	}
	two.forget("c", now)
	if kicked := two.release("w1", [32]byte{9}, now); len(kicked) != 0 {
		t.Fatalf("a forgotten order is not kicked, got %v", kicked)
	}
}

// D9 round-01 #2: waiting orders go in the order they arrived. A release kicks only the first;
// a later order that tries first (any kick, a new block) does not overtake it.
func TestOfferGateServesWaitersFirstComeFirstServed(t *testing.T) {
	g := newOfferGate(1, testGateWait)
	now := time.Unix(1000, 0)
	r, _ := reserveOK(g, "w1", "head", now)
	g.commit("w1", r, [32]byte{1}, now.Add(time.Second))
	for i, key := range []string{"o1", "o2", "o3", "o4"} {
		if wait, w := g.wait("w1", key, now.Add(time.Duration(i)*time.Millisecond)); !wait || !w.queued {
			t.Fatalf("%s: wait = %v %+v, want queued", key, wait, w)
		}
	}
	if q := g.queued("w1"); !slices.Equal(q, []string{"o1", "o2", "o3", "o4"}) {
		t.Fatalf("queue = %v", q)
	}
	kicked := g.release("w1", [32]byte{1}, now)
	if !slices.Equal(kicked, []string{"o1"}) {
		t.Fatalf("the release kicks only the first waiter, got %v", kicked)
	}
	// o3 tries before o1: it still waits.
	if _, ok := reserveOK(g, "w1", "o3", now); ok {
		t.Fatal("a later order overtook the first waiter")
	}
	if wait, _ := g.mustWait("w1", "o1", now); wait {
		t.Fatal("the first waiter must not wait once a place is free")
	}
	var served []string
	at := now
	for len(served) < 4 {
		var next string
		for _, key := range []string{"o4", "o3", "o2", "o1"} { // tried in reverse arrival order
			if k, ok := reserveOK(g, "w1", key, at); ok {
				next = key
				g.commit("w1", k, [32]byte{byte(len(served) + 10)}, at.Add(time.Second))
				break
			}
		}
		if next == "" {
			t.Fatalf("nobody served with a free place; queue %v", g.queued("w1"))
		}
		served = append(served, next)
		g.release("w1", [32]byte{byte(len(served) + 9)}, at)
		at = at.Add(10 * time.Millisecond)
	}
	if !slices.Equal(served, []string{"o1", "o2", "o3", "o4"}) {
		t.Fatalf("served %v, want arrival order", served)
	}
}

// D9 round-01 #2: the wait is bounded. A waiter reports when it has waited the bound out, and a
// waiter that left (passed over) lets the next one through.
func TestOfferGateWaitIsBounded(t *testing.T) {
	g := newOfferGate(1, testGateWait)
	now := time.Unix(1000, 0)
	r, _ := reserveOK(g, "w1", "head", now)
	g.commit("w1", r, [32]byte{1}, now.Add(time.Hour)) // a Worker that never answers
	_, w := g.wait("w1", "o1", now)
	g.wait("w1", "o2", now.Add(time.Second))
	if g.waitedOut(w, now.Add(testGateWait-time.Millisecond)) {
		t.Fatal("waited out before the bound")
	}
	_, w = g.wait("w1", "o1", now.Add(testGateWait))
	if !g.waitedOut(w, now.Add(testGateWait)) || w.queued {
		t.Fatalf("at the bound: %+v waitedOut=%v; want the original wait, waited out", w, g.waitedOut(w, now.Add(testGateWait)))
	}
	g.leave("w1", "o1", now.Add(testGateWait))
	if q := g.queued("w1"); !slices.Equal(q, []string{"o2"}) {
		t.Fatalf("queue after o1 left = %v", q)
	}
	// Waiters long past the bound that never came back are pruned, not held for ever.
	if q := (func() []string { g.wait("w1", "o9", now.Add(time.Minute)); return g.queued("w1") })(); !slices.Equal(q, []string{"o9"}) {
		t.Fatalf("queue after the stale waiters' bound = %v, want only the new waiter", q)
	}
}
