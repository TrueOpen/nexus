package buildersync

import (
	"context"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/taskdata"
)

// What is outstanding: a change still queued, then per member the items it has not acknowledged,
// and once the order is recorded the winner's output until the member holds its Fin.
func TestOutstandingListsWhatMembersHaveNotAcknowledged(t *testing.T) {
	e := newEnv(t)
	f := e.fx
	f.putAccepted()
	f.recordOnChain()
	f.writeOutput(e.dData, e.worker, []string{"hello"}, false)
	e.s.OrderChanged(f.issued())
	order := Outstanding{SessionID: f.sessionHex(), Sequence: f.sequence, TaskID: f.taskHex()}
	if got := e.s.Outstanding(); !reflect.DeepEqual(got, []Outstanding{order}) {
		t.Fatalf("queued change = %+v", got)
	}
	e.s.drain()
	last := e.s.streams[streamKey(f.sessionHex(), f.sequence)].Last
	got := e.s.Outstanding()
	if len(got) != 2 || got[0].Items != last || got[1].Items != last || got[0].Output || got[1].Output {
		t.Fatalf("items for both members = %+v", got)
	}
	e.s.deliverPeer(context.Background(), e.m.op)
	if got := e.s.Outstanding(); len(got) != 1 || got[0].Peer != e.x.op {
		t.Fatalf("after M acknowledged = %+v", got)
	}

	e.s.OrderChanged(f.accepted())
	e.s.Recorded(f.recordedAttempt())
	e.sync()
	for _, o := range e.s.Outstanding() {
		if o.Peer == e.m.op && (o.Items != 0 || !o.Output) {
			t.Fatalf("M with the output unsealed = %+v", o)
		}
	}
	f.writeOutput(e.dData, e.worker, []string{"hello", "!"}, true)
	e.s.deliverPeer(context.Background(), e.m.op)
	for _, o := range e.s.Outstanding() {
		if o.Peer == e.m.op {
			t.Fatalf("M holds everything but is listed: %+v", o)
		}
	}
}

// A member that keeps no output replicas (a Builder serving no streamed output) is never sent the
// winner's output: once it applied every item nothing is outstanding for it, so a drain can finish.
func TestOutstandingLeavesOutTheOutputOfAMemberThatKeepsNone(t *testing.T) {
	e := newEnv(t)
	f := e.fx
	e.member.r.cfg.OutputConfig = taskdata.OutputStreamConfig{}
	f.putAccepted()
	f.recordOnChain()
	e.s.OrderChanged(f.accepted())
	e.s.Recorded(f.recordedAttempt())
	e.sync()
	for range 3 {
		e.clock.advance(time.Hour)
		e.s.deliverPeer(context.Background(), e.m.op)
	}
	if ack := e.s.streams[streamKey(f.sessionHex(), f.sequence)].Output[e.m.op]; !ack.NotHeld || ack.Sealed {
		t.Fatalf("M's answer about the output = %+v, want not held", ack)
	}
	for _, o := range e.s.Outstanding() {
		if o.Peer == e.m.op {
			t.Fatalf("M is owed nothing but is listed: %+v", o)
		}
	}
}

// Outstanding reads the queue under its own lock: changes handed over while it lists them are no
// data race (run with -race).
func TestOutstandingWhileChangesAreQueued(t *testing.T) {
	e := newEnv(t)
	f := e.fx
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			e.s.OrderChanged(f.issued())
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_ = e.s.Outstanding()
		}
	}()
	wg.Wait()
	if got := e.s.Outstanding(); len(got) != 200 {
		t.Fatalf("%d queued changes listed, want 200", len(got))
	}
}
