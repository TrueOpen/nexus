package recorder

import (
	"context"
	"testing"
	"time"
)

// waitBroadcasts waits until the submitter has seen n record transactions, or fails.
func waitBroadcasts(t *testing.T, ts *timedSubmitter, n int, within time.Duration, what string) []timedBroadcast {
	t.Helper()
	deadline := time.Now().Add(within)
	for {
		if bcs := ts.broadcasts(); len(bcs) >= n {
			return bcs
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: %d record transactions after %v, want %d", what, len(ts.broadcasts()), within, n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// startAndSettle starts the Recorder and returns once the flush its loop does at startup is over,
// so an entry recorded next is not taken by that flush. The sign that the flush ran is a stop
// that has already expired: the first pack clears it, holding packMu until it returns.
func startAndSettle(t *testing.T, r *Recorder) {
	t.Helper()
	if r.latest.Load() == 0 {
		t.Fatal("startAndSettle needs an observed height")
	}
	r.mu.Lock()
	r.sizing.stoppedUntil = 1
	r.mu.Unlock()
	if err := r.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		r.mu.Lock()
		packed := r.sizing.stoppedUntil == 0
		r.mu.Unlock()
		if packed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the startup flush never ran")
		}
		time.Sleep(time.Millisecond)
	}
	r.packMu.Lock() // wait for that pack to return
	defer r.packMu.Unlock()
}

// Without Config.IdleFlush an entry waits for the batch timer, as before.
func TestRecorderIdleFlushOffWaitsForTheTimer(t *testing.T) {
	ctx := context.Background()
	e, ts := newTimerEnv(t, 5*time.Second, 0, 0)
	startAndSettle(t, e.r)
	defer func() { _ = e.r.Stop(ctx) }()
	if err := e.r.Record(ctx, bundle(0xa1, 0, 1, 50)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	if got := len(ts.broadcasts()); got != 0 {
		t.Fatalf("record transactions before the 5s tick = %d, want 0", got)
	}
}

// With Config.IdleFlush an entry handed to an idle Recorder goes out at once; the timer starts
// over with it, so the entries that follow within the interval are batched at the next tick, one
// interval later; and ticks with nothing waiting leave the Recorder idle.
func TestRecorderIdleFlushSendsAtOnceWhenIdleAndStillBatchesABurst(t *testing.T) {
	const interval = time.Second
	ctx := context.Background()
	e, ts := newTimerEnv(t, interval, 0, 0)
	e.r.cfg.IdleFlush = true
	if err := e.r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.r.Stop(ctx) }()

	// Half an interval into the timer: without the restart the next tick would be 500 ms away.
	time.Sleep(interval / 2)
	t0 := time.Now()
	if err := e.r.Record(ctx, bundle(0xa1, 0, 1, 50)); err != nil {
		t.Fatal(err)
	}
	bcs := waitBroadcasts(t, ts, 1, 400*time.Millisecond, "idle entry")
	if bcs[0].entries != 1 || bcs[0].at.Sub(t0) > 300*time.Millisecond {
		t.Fatalf("idle entry: broadcast %d entries after %v, want 1 at once", bcs[0].entries, bcs[0].at.Sub(t0))
	}

	// A burst right behind it is not sent entry by entry: it waits for the restarted timer.
	for i := byte(0); i < 3; i++ {
		if err := e.r.Record(ctx, bundle(0xb1+i, 0, 10+i, 50)); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(300 * time.Millisecond)
	if got := len(ts.broadcasts()); got != 1 {
		t.Fatalf("record transactions 300 ms into the interval = %d, want 1 (the burst waits for the tick)", got)
	}
	bcs = waitBroadcasts(t, ts, 2, 2*interval, "burst")
	if bcs[1].entries != 3 {
		t.Fatalf("burst: %d entries in the second transaction, want 3 in one batch", bcs[1].entries)
	}
	if gap := bcs[1].at.Sub(bcs[0].at); gap < interval*8/10 {
		t.Fatalf("burst sent %v after the idle flush, want a whole interval (the timer restarts with the flush)", gap)
	}

	// The tick after the burst finds nothing waiting, so the Recorder is idle again and the next
	// entry goes out at once, not at the tick after.
	time.Sleep(interval + interval*3/10)
	t1 := time.Now()
	if err := e.r.Record(ctx, bundle(0xc1, 0, 20, 50)); err != nil {
		t.Fatal(err)
	}
	bcs = waitBroadcasts(t, ts, 3, 400*time.Millisecond, "entry after an empty tick")
	if bcs[2].entries != 1 || bcs[2].at.Sub(t1) > 300*time.Millisecond {
		t.Fatalf("entry after an empty tick: broadcast %d entries after %v, want 1 at once", bcs[2].entries, bcs[2].at.Sub(t1))
	}
}
