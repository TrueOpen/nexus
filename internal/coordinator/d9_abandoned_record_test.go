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
