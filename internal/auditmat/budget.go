package auditmat

import (
	"context"
	"sync"
)

// memoryBudget is a first-come first-served weighted semaphore over the
// memory of the confirmations in progress (C4 code audit round 3 R3). A
// request larger than the whole budget takes the whole budget, so it runs
// alone; first-come order keeps a large request from waiting behind a stream
// of small ones.
type memoryBudget struct {
	mu      sync.Mutex
	limit   int64
	used    int64
	waiters []*budgetWaiter
}

type budgetWaiter struct {
	n     int64
	ready chan struct{}
}

func newMemoryBudget(limit int64) *memoryBudget {
	if limit <= 0 {
		limit = 1
	}
	return &memoryBudget{limit: limit}
}

// acquire takes n (at most the whole budget) and returns the amount taken,
// to pass to release. It fails only when ctx ends first.
func (b *memoryBudget) acquire(ctx context.Context, n int64) (int64, error) {
	n = max(min(n, b.limit), 1)
	b.mu.Lock()
	if len(b.waiters) == 0 && b.used+n <= b.limit {
		b.used += n
		b.mu.Unlock()
		return n, nil
	}
	w := &budgetWaiter{n: n, ready: make(chan struct{})}
	b.waiters = append(b.waiters, w)
	b.mu.Unlock()
	select {
	case <-w.ready:
		return n, nil
	case <-ctx.Done():
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	select {
	case <-w.ready:
		// Granted while ctx ended: give it back.
		b.used -= n
	default:
		for i, x := range b.waiters {
			if x == w {
				b.waiters = append(b.waiters[:i], b.waiters[i+1:]...)
				break
			}
		}
	}
	b.grantLocked()
	return 0, ctx.Err()
}

// release returns what acquire took.
func (b *memoryBudget) release(n int64) {
	if n <= 0 {
		return
	}
	b.mu.Lock()
	b.used -= n
	b.grantLocked()
	b.mu.Unlock()
}

func (b *memoryBudget) grantLocked() {
	for len(b.waiters) > 0 && b.used+b.waiters[0].n <= b.limit {
		w := b.waiters[0]
		b.waiters = b.waiters[1:]
		b.used += w.n
		close(w.ready)
	}
}

// inUse reports the memory taken (tests).
func (b *memoryBudget) inUse() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}
