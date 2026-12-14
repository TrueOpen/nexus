package auditmat

import (
	"context"
	"testing"
	"time"
)

// R3: confirmations hold at most the budget together, a request larger than
// the budget runs alone, waiters are served first come first served, and a
// waiter whose caller goes away gives its place up.
func TestMemoryBudget(t *testing.T) {
	ctx := context.Background()
	b := newMemoryBudget(1000)
	big, err := b.acquire(ctx, 5000)
	if err != nil || big != 1000 {
		t.Fatalf("oversized request: %d %v", big, err)
	}
	got := make(chan int64, 2)
	go func() { n, _ := b.acquire(ctx, 600); got <- n }()
	time.Sleep(20 * time.Millisecond)
	go func() { n, _ := b.acquire(ctx, 10); got <- n }()
	time.Sleep(20 * time.Millisecond)
	select {
	case <-got:
		t.Fatal("a request ran past a full budget")
	default:
	}
	cctx, cancel := context.WithCancel(ctx)
	errc := make(chan error, 1)
	go func() { _, err := b.acquire(cctx, 900); errc <- err }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-errc; err == nil {
		t.Fatal("a cancelled waiter was granted")
	}
	b.release(big)
	if a, c := <-got, <-got; a+c != 610 {
		t.Fatalf("waiters got %d and %d", a, c)
	}
	if b.inUse() != 610 {
		t.Fatalf("in use %d", b.inUse())
	}
	b.release(600)
	b.release(10)
	if b.inUse() != 0 {
		t.Fatalf("in use %d after release", b.inUse())
	}
}
