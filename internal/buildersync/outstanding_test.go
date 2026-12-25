package buildersync

import (
	"context"
	"reflect"
	"sync"
	"testing"
	"time"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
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

// An image, video or speech order streams no output: its Worker delivers the file to every member. Once
// the members applied its items nothing is outstanding, also for a stream stored by a version that
// did not keep the order's kind.
func TestOutstandingLeavesOutTheOutputOfAnOrderThatDeliversAFile(t *testing.T) {
	for _, kind := range []sharedv1.TaskType{
		sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION,
		sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION, sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION,
	} {
		t.Run(kind.String(), func(t *testing.T) { testNoOutputOwed(t, kind) })
	}
}

func testNoOutputOwed(t *testing.T, kind sharedv1.TaskType) {
	e := newEnv(t)
	e.taskType = kind
	e.fx = newFixture(e)
	f := e.fx
	f.putAccepted()
	f.recordOnChain()
	e.s.OrderChanged(f.accepted())
	e.s.Recorded(f.recordedAttempt())
	e.sync()
	key := streamKey(f.sessionHex(), f.sequence)
	owed := func() (out []Outstanding) {
		for _, o := range e.s.Outstanding() {
			if o.Peer == e.m.op {
				out = append(out, o)
			}
		}
		return out
	}
	if st := e.s.streams[key]; st.Winner == nil || st.Output[e.m.op].NotHeld || st.Output[e.m.op].Sealed {
		t.Fatalf("stream = %+v, want a recorded winner and a member that would keep output", st)
	}
	if got := owed(); len(got) != 0 {
		t.Fatalf("M applied every item of the order but is listed: %+v", got)
	}

	old := e.s.streams[key].clone()
	old.FileOutput = false
	op, err := streamOp(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.dStore.WriteBatch(op); err != nil {
		t.Fatal(err)
	}
	e.openSender()
	if got := owed(); len(got) != 0 {
		t.Fatalf("after a restart over an older store M is listed: %+v", got)
	}
}

// A text order streams its output: it stays outstanding until the output is sealed at the member, also
// after a restart, which looks for file orders among the stored streams.
func TestOutstandingKeepsTheUnsealedOutputOfATextOrder(t *testing.T) {
	e := newEnv(t)
	f := e.fx
	if kind := f.order.GetTaskType(); kind != sharedv1.TaskType_TASK_TYPE_CHAT {
		t.Fatalf("fixture order is %s, want a chat order", kind)
	}
	f.putAccepted()
	f.recordOnChain()
	f.writeOutput(e.dData, e.worker, []string{"hello"}, false)
	e.s.OrderChanged(f.accepted())
	e.s.Recorded(f.recordedAttempt())
	e.sync()
	owed := func() bool {
		for _, o := range e.s.Outstanding() {
			if o.Peer == e.m.op && o.Output {
				return true
			}
		}
		return false
	}
	if !owed() {
		t.Fatal("the unsealed output is not outstanding")
	}
	e.openSender()
	if e.s.streams[streamKey(f.sessionHex(), f.sequence)].FileOutput || !owed() {
		t.Fatal("after a restart the unsealed output is not outstanding")
	}
	f.writeOutput(e.dData, e.worker, []string{"hello", "!"}, true)
	e.s.deliverPeer(context.Background(), e.m.op)
	if owed() {
		t.Fatal("the sealed output is still outstanding")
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
