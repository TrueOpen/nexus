// Package preread runs the chain reads one decision needs side by side, without changing the
// decision.
//
// The checks that decide keep running one after the other, each through its own cache. A Group
// starts the reads those checks are about to make and is handed to them in the context. Where a
// cache would read the chain it takes the group's answer to the same read instead (Take), an error
// included, so each check sees what its own read could have returned, in the same order as before,
// and no read is made twice. A read the group did not start is made by the check itself, as
// without a group.
//
// Every answer was read after the group was opened, which is also the earliest moment the first of
// the serial reads would have started.
package preread

import (
	"context"
	"time"
)

// Limiter bounds the reads all groups have under way at a time.
type Limiter chan struct{}

// NewLimiter returns a Limiter of n reads.
func NewLimiter(n int) Limiter { return make(Limiter, n) }

// Result is a finished read: its answer and when it was started and answered.
type Result[T any] struct {
	Value     T
	Err       error
	Started   time.Time
	Completed time.Time
}

type read struct {
	done   chan struct{}
	result any
}

// Group holds the reads started for one decision. It is used by one goroutine: Start every read,
// then hand Context to the checks, then Close.
type Group struct {
	ctx    context.Context
	cancel context.CancelFunc
	limit  Limiter
	reads  map[string]*read
}

type groupKey struct{}

// Open returns a group whose reads end with ctx or with Close.
func Open(ctx context.Context, limit Limiter) *Group {
	g := &Group{limit: limit, reads: map[string]*read{}}
	g.ctx, g.cancel = context.WithCancel(ctx)
	return g
}

// Context is ctx carrying the group to the checks. Without a started read it is ctx itself.
func (g *Group) Context(ctx context.Context) context.Context {
	if len(g.reads) == 0 {
		return ctx
	}
	return context.WithValue(ctx, groupKey{}, g)
}

// Close cancels the reads still under way: the decision is made and nobody waits for them.
func (g *Group) Close() { g.cancel() }

// Start starts fn as the read key. It does nothing when the read is started already or when the
// limiter is full: the check then reads by itself, so a full limiter never delays an order beyond
// the serial reads.
func Start[T any](g *Group, key string, fn func(context.Context) (T, error)) {
	if _, ok := g.reads[key]; ok {
		return
	}
	select {
	case g.limit <- struct{}{}:
	default:
		return
	}
	r := &read{done: make(chan struct{})}
	g.reads[key] = r
	go func() {
		defer func() { <-g.limit }()
		defer close(r.done)
		res := Result[T]{Started: time.Now()}
		res.Value, res.Err = fn(g.ctx)
		res.Completed = time.Now()
		r.result = res
	}()
}

// Take waits for the read key of the group in ctx. ok is false when there is none, and the caller
// reads by itself. When ctx ends first the result is its error, as for a read of the caller.
func Take[T any](ctx context.Context, key string) (Result[T], bool) {
	g, _ := ctx.Value(groupKey{}).(*Group)
	if g == nil {
		return Result[T]{}, false
	}
	r, ok := g.reads[key]
	if !ok {
		return Result[T]{}, false
	}
	select {
	case <-r.done:
	case <-ctx.Done():
		return Result[T]{Err: ctx.Err()}, true
	}
	res, ok := r.result.(Result[T])
	return res, ok
}
