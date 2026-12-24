package app

import (
	"testing"
	"time"
)

func TestSweepStartsAtItsSecond(t *testing.T) {
	start := time.Date(2026, 12, 24, 17, 0, 0, 0, time.UTC)
	for _, second := range []uint32{0, 20, 59} {
		for s := range 60 {
			now := start.Add(time.Duration(s)*time.Second + 300*time.Millisecond)
			d := sweepDelay(now, time.Minute, second)
			if at := now.Add(d); at.Second() != int(second) || d < time.Second || d > time.Minute+time.Second {
				t.Fatalf("from %s: next sweep at %s, want second %d within a minute", now, at, second)
			}
		}
		at := start.Add(sweepDelay(start, 3*time.Minute, second))
		if d := sweepDelay(at, 3*time.Minute, second); d != 3*time.Minute {
			t.Fatalf("a 3 minute interval ran after %s", d)
		}
		// A timer that fires a few milliseconds early does not sweep twice.
		if d := sweepDelay(at.Add(-5*time.Millisecond), time.Minute, second); d < time.Minute {
			t.Fatalf("early timer: next sweep after %s", d)
		}
	}
	if d := sweepDelay(start, 5*time.Second, 30); d != 5*time.Second {
		t.Fatalf("a short interval was moved: %s", d)
	}
}
