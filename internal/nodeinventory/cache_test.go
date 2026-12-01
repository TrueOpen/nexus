package nodeinventory

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// A read in flight when its key is forgotten answers its callers but is not cached, and a caller
// arriving after the forget starts a fresh read rather than joining the old one.
func TestFlightCacheForgetDiscardsAReadInFlight(t *testing.T) {
	clock := &fakeClock{now: time.UnixMilli(1_800_000_000_000)}
	c := newFlightCache[int](time.Minute, clock.Now)
	var reads atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	stale := make(chan int, 1)
	go func() {
		v, _ := c.load(context.Background(), "op", func(context.Context) (int, error) {
			reads.Add(1)
			close(started)
			<-release
			return 1, nil
		})
		stale <- v
	}()
	<-started
	c.forget("op")
	fresh, err := c.load(context.Background(), "op", func(context.Context) (int, error) {
		reads.Add(1)
		return 2, nil
	})
	if err != nil || fresh != 2 {
		t.Fatalf("load after forget = %d, %v; want a fresh read", fresh, err)
	}
	close(release)
	if v := <-stale; v != 1 {
		t.Fatalf("the read in flight answered %d to its caller", v)
	}
	if v, ok := c.get("op"); !ok || v != 2 {
		t.Fatalf("cached %d, %v; want the fresh read, not the one in flight at the forget", v, ok)
	}
	if reads.Load() != 2 {
		t.Fatalf("reads = %d", reads.Load())
	}

	// Without a forget, a finished read is cached until its TTL.
	c.forgetAll()
	if _, ok := c.get("op"); ok {
		t.Fatal("forgetAll kept an entry")
	}
	if v, _ := c.load(context.Background(), "op", func(context.Context) (int, error) { return 3, nil }); v != 3 {
		t.Fatalf("load = %d", v)
	}
	if v, ok := c.get("op"); !ok || v != 3 {
		t.Fatalf("cached %d, %v", v, ok)
	}
	clock.advance(time.Minute)
	if _, ok := c.get("op"); ok {
		t.Fatal("entry served past its TTL")
	}
}
