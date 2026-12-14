package dispatcher

import (
	"slices"
	"testing"
	"time"
)

func TestOfferGateHoldsTheSecondOfferUntilTheFirstIsAnswered(t *testing.T) {
	g := newOfferGate(1)
	now := time.Unix(1000, 0)
	r1, ok := g.reserve("w1", "s|1", now)
	if !ok {
		t.Fatal("the first offer to a Worker must pass")
	}
	g.commit("w1", r1, [32]byte{1}, now.Add(500*time.Millisecond))
	if _, ok := g.reserve("w1", "s|2", now); ok {
		t.Fatal("a second offer to a Worker that has one out must wait")
	}
	if _, ok := g.reserve("w2", "s|3", now); !ok {
		t.Fatal("another Worker is not held by w1's offer")
	}
	kicked := g.release("w1", [32]byte{1})
	if !slices.Equal(kicked, []string{"s|2"}) {
		t.Fatalf("the release kicks the waiting order, got %v", kicked)
	}
	if _, ok := g.reserve("w1", "s|2", now); !ok {
		t.Fatal("after the answer the next offer passes")
	}
}

func TestOfferGateCancelledReservationFreesThePlace(t *testing.T) {
	g := newOfferGate(1)
	now := time.Unix(1000, 0)
	r, _ := g.reserve("w1", "a", now)
	if _, ok := g.reserve("w1", "b", now); ok {
		t.Fatal("the reservation counts")
	}
	if kicked := g.cancel("w1", r); !slices.Equal(kicked, []string{"b"}) {
		t.Fatalf("a cancelled reservation kicks the waiters, got %v", kicked)
	}
	if n := g.outstanding("w1", now); n != 0 {
		t.Fatalf("outstanding %d after cancel", n)
	}
}

func TestOfferGateForgetsAnOfferNeverReleasedAfterItsDeadline(t *testing.T) {
	g := newOfferGate(1)
	now := time.Unix(1000, 0)
	r, _ := g.reserve("w1", "a", now)
	deadline := now.Add(500 * time.Millisecond)
	g.commit("w1", r, [32]byte{7}, deadline)
	if _, ok := g.reserve("w1", "b", deadline); ok {
		t.Fatal("the offer counts up to its deadline plus the grace")
	}
	if _, ok := g.reserve("w1", "b", deadline.Add(offerGateGrace)); !ok {
		t.Fatal("an offer nobody released stops counting after its deadline plus the grace")
	}
}

func TestOfferGateReservationExpires(t *testing.T) {
	g := newOfferGate(1)
	now := time.Unix(1000, 0)
	g.reserve("w1", "a", now)
	if _, ok := g.reserve("w1", "b", now.Add(reservationTTL)); !ok {
		t.Fatal("a reservation neither committed nor cancelled stops counting after reservationTTL")
	}
}

func TestOfferGateOffAndLimitTwo(t *testing.T) {
	var off *offerGate
	if _, ok := off.reserve("w1", "a", time.Now()); !ok {
		t.Fatal("a nil gate never holds an order")
	}
	g := newOfferGate(0)
	for i := 0; i < 5; i++ {
		if _, ok := g.reserve("w1", "a", time.Now()); !ok {
			t.Fatal("limit 0 is no limit")
		}
	}
	two := newOfferGate(2)
	now := time.Unix(1000, 0)
	two.reserve("w1", "a", now)
	two.reserve("w1", "b", now)
	if _, ok := two.reserve("w1", "c", now); ok {
		t.Fatal("limit 2 holds the third offer")
	}
	two.forget("c")
	if kicked := two.release("w1", [32]byte{9}); len(kicked) != 0 {
		t.Fatalf("a forgotten order is not kicked, got %v", kicked)
	}
}
