package preread

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestTakeReturnsTheAnswerOfTheStartedRead(t *testing.T) {
	g := Open(context.Background(), NewLimiter(4))
	defer g.Close()
	if ctx := context.Background(); g.Context(ctx) != ctx {
		t.Fatal("a group without reads changed the context")
	}
	failed := errors.New("unreadable")
	Start(g, "a", func(context.Context) (int, error) { return 7, nil })
	Start(g, "a", func(context.Context) (int, error) { t.Error("the same read started twice"); return 0, nil })
	Start(g, "b", func(context.Context) (string, error) { return "", failed })
	ctx := g.Context(context.Background())
	for range 2 { // every check of the decision gets the same answer
		if r, ok := Take[int](ctx, "a"); !ok || r.Value != 7 || r.Err != nil || r.Completed.Before(r.Started) {
			t.Fatalf("a = %+v, %v", r, ok)
		}
	}
	if r, ok := Take[string](ctx, "b"); !ok || !errors.Is(r.Err, failed) {
		t.Fatalf("b = %+v, %v; want its own error", r, ok)
	}
	if _, ok := Take[int](ctx, "c"); ok {
		t.Fatal("a read that was not started has an answer")
	}
	if _, ok := Take[int](context.Background(), "a"); ok {
		t.Fatal("an answer without the group in the context")
	}
}

func TestReadsRunTogetherAndEndWithTheGroup(t *testing.T) {
	g := Open(context.Background(), NewLimiter(4))
	started := make(chan struct{}, 2)
	ended := make(chan error, 2)
	for _, key := range []string{"a", "b"} {
		Start(g, key, func(ctx context.Context) (int, error) {
			started <- struct{}{}
			<-ctx.Done()
			ended <- ctx.Err()
			return 0, ctx.Err()
		})
	}
	<-started
	<-started // both are under way before anyone waits for either
	ctx, cancel := context.WithCancel(g.Context(context.Background()))
	cancel()
	if r, ok := Take[int](ctx, "a"); !ok || !errors.Is(r.Err, context.Canceled) {
		t.Fatalf("take with an ended context = %+v, %v", r, ok)
	}
	g.Close()
	for range 2 {
		select {
		case err := <-ended:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a read went on after the group was closed")
		}
	}
}

// A full limiter starts nothing and delays nobody: the check reads by itself.
func TestFullLimiterLeavesTheReadToTheCheck(t *testing.T) {
	limit := NewLimiter(1)
	release := make(chan struct{})
	first := Open(context.Background(), limit)
	defer first.Close()
	Start(first, "a", func(context.Context) (int, error) { <-release; return 1, nil })
	second := Open(context.Background(), limit)
	defer second.Close()
	Start(second, "a", func(context.Context) (int, error) { t.Error("started above the limit"); return 0, nil })
	if _, ok := Take[int](second.Context(context.Background()), "a"); ok {
		t.Fatal("an answer to a read that was not started")
	}
	close(release)
	if r, ok := Take[int](first.Context(context.Background()), "a"); !ok || r.Value != 1 {
		t.Fatalf("first = %+v, %v", r, ok)
	}
	for i := 0; len(limit) != 0; i++ {
		if i > 1000 {
			t.Fatal("the finished read still counts against the limit")
		}
		time.Sleep(time.Millisecond)
	}
}
