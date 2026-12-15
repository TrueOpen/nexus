package coordinator

import (
	"context"
	"errors"
	"testing"

	"github.com/TrueOpen/nexus/internal/dispatchdraw"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/types"
)

// GPU1 §8 item 6: an acknowledged attempt failed NO_CAPACITY (abandoned record kept); a resend of
// the same sequence is then refused by the dispatcher before it dispatches. The refusal must not
// take the earlier attempt's record with it: that attempt's reader (the gateway's GetTaskEvents,
// whose owner check reads the record) would otherwise get NotFound, could not tell the order is
// off chain, and held the session for the whole order window.
func TestRefusedResendKeepsTheEarlierAttemptsRecord(t *testing.T) {
	c, _ := newTaskTrackingCoordinator(t, kv.NewMemStore())
	o := startAbandonedTestTask(t, c)
	c.SetDispatcher(&fakeDispatcher{dispatchEr: errors.New("not reserved")})
	if err := c.OnOrder(context.Background(), o); err == nil {
		t.Fatal("OnOrder ignored the dispatcher's refusal")
	}
	owner, err := c.TaskOwner(context.Background(), o.SessionID, o.TaskID)
	if err != nil || owner != abandonedTestOwner {
		t.Fatalf("TaskOwner after a refused resend = %q, %v; want the earlier attempt's owner", owner, err)
	}
	replay, cancel := replayCodes(t, c, o, 0)
	cancel()
	if got := joinCodes(replay); got != EvOrderReceived+","+EvNoCapacity+","+EvOrderReceived+","+EvTaskFailed {
		t.Fatalf("events = %s", got)
	}
	if status, err := c.TaskStatus(context.Background(), o.SessionID, o.TaskID); err != nil || status.State != types.Failed.String() {
		t.Fatalf("TaskStatus = %+v, %v", status, err)
	}
}

// A resend refused NO_CAPACITY (the sequence's draw of the epoch is used up) closes its journal
// entry with NO_CAPACITY, which the reader of either attempt takes as the answer.
func TestResendRefusedNoCapacityIsJournaled(t *testing.T) {
	c, _ := newTaskTrackingCoordinator(t, kv.NewMemStore())
	o := startAbandonedTestTask(t, c)
	c.SetDispatcher(&fakeDispatcher{dispatchEr: dispatchdraw.ErrNoCapacity})
	if err := c.OnOrder(context.Background(), o); !errors.Is(err, dispatchdraw.ErrNoCapacity) {
		t.Fatalf("OnOrder = %v", err)
	}
	replay, cancel := replayCodes(t, c, o, 0)
	cancel()
	if got := joinCodes(replay); got != EvOrderReceived+","+EvNoCapacity+","+EvOrderReceived+","+EvNoCapacity {
		t.Fatalf("events = %s", got)
	}
}

// A resend that does dispatch supersedes the record (the new task is what the user reads).
func TestDispatchedResendClearsTheRecord(t *testing.T) {
	c, _ := newTaskTrackingCoordinator(t, kv.NewMemStore())
	o := startAbandonedTestTask(t, c)
	c.SetDispatcher(&fakeDispatcher{})
	if err := c.OnOrder(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if c.hasAbandonedRecord(taskKey(o.SessionID, o.TaskID)) {
		t.Fatal("a dispatched resend kept the earlier attempt's abandoned record")
	}
}

// A task being dropped with a record is still owned while it is in neither the task map nor the
// record index (the window between the two in dropTask, where GetTaskEvents answered NotFound).
func TestTaskOwnerCoversTheDropWindow(t *testing.T) {
	c, _ := newTaskTrackingCoordinator(t, kv.NewMemStore())
	o := abandonedTestOrder()
	key := taskKey(o.SessionID, o.TaskID)
	c.mu.Lock()
	c.dropping[key] = abandonedTestOwner
	c.mu.Unlock()
	if owner, err := c.TaskOwner(context.Background(), o.SessionID, o.TaskID); err != nil || owner != abandonedTestOwner {
		t.Fatalf("TaskOwner in the drop window = %q, %v", owner, err)
	}
	// After a real drop the window entry is gone and the record answers.
	o2 := startAbandonedTestTask(t, c)
	c.mu.RLock()
	_, left := c.dropping[taskKey(o2.SessionID, o2.TaskID)]
	c.mu.RUnlock()
	if left {
		t.Fatal("dropTask left its window entry behind")
	}
}

// racingDispatcher dispatches, then runs during before returning: the background walk of the
// order failing and the drop writing a new record before OnOrder gets control back.
type racingDispatcher struct {
	*fakeDispatcher
	during func()
}

func (r *racingDispatcher) Dispatch(ctx context.Context, o types.Order) error {
	err := r.fakeDispatcher.Dispatch(ctx, o)
	r.during()
	return err
}

// D9 round-01 #8: the order runs in the background once Dispatch kicked it. If it fails and its
// drop registers a new abandoned record before OnOrder clears the superseded one, that new record
// must stay (its reader would otherwise get NotFound and hold the session).
func TestDispatchedResendKeepsARecordWrittenMeanwhile(t *testing.T) {
	c, _ := newTaskTrackingCoordinator(t, kv.NewMemStore())
	o := startAbandonedTestTask(t, c)
	key := taskKey(o.SessionID, o.TaskID)
	if c.abandonedRecordGen(key) == 0 {
		t.Fatal("the earlier attempt's record has no registration number")
	}
	c.SetDispatcher(&racingDispatcher{fakeDispatcher: &fakeDispatcher{}, during: func() {
		c.amu.Lock()
		c.abandonedNext++
		c.abandonedGen[key] = c.abandonedNext
		c.amu.Unlock()
	}})
	if err := c.OnOrder(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if !c.hasAbandonedRecord(key) {
		t.Fatal("the record written while the dispatch ran was cleared as the superseded one")
	}
}
