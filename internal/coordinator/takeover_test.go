package coordinator

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/types"
)

// An order held for a takeover has a task and a journal from intake on, but goes to the dispatcher
// only once the takeover took effect: ORDER_RECEIVED, TAKEOVER_PENDING (chain_height is the
// activation height) and TAKEOVER_RECORDED, and the task status names the takeover stage.
func TestTakeoverJournal(t *testing.T) {
	c, _ := newTaskTrackingCoordinator(t, kv.NewMemStore())
	d := &fakeDispatcher{}
	c.SetDispatcher(d)
	ctx := context.Background()
	o := testPlaceholderOrder("session-1", "task-1")
	if err := c.OnTakeover(ctx, o); err != nil {
		t.Fatal(err)
	}
	if err := c.OnTakeover(ctx, o); err != nil {
		t.Fatalf("again: %v", err)
	}
	if len(d.dispatched) != 0 {
		t.Fatal("a held order was dispatched")
	}
	c.TakeoverRegistered(o.SessionID, o.TaskID, 130)
	status, err := c.TaskStatus(ctx, o.SessionID, o.TaskID)
	if err != nil || status.Stage != EvTakeoverPending {
		t.Fatalf("status = %+v, %v", status, err)
	}
	events := c.journalFor(taskKey(o.SessionID, o.TaskID)).snapshot()
	if last := events[len(events)-1]; last.EventCode != EvTakeoverPending || last.ChainHeight != 130 {
		t.Fatalf("last event = %+v", last)
	}
	c.TakeoverActivated(o.SessionID, o.TaskID, 130)
	if err := c.OnOrder(ctx, o); err != nil {
		t.Fatal(err)
	}
	if len(d.dispatched) != 1 {
		t.Fatalf("dispatched %d", len(d.dispatched))
	}
	if got := strings.Join(eventCodes(c, o.SessionID, o.TaskID), ","); got != "ORDER_RECEIVED,TAKEOVER_PENDING,TAKEOVER_RECORDED" {
		t.Fatalf("events = %s", got)
	}
	if status, _ := c.TaskStatus(ctx, o.SessionID, o.TaskID); status.Stage != EvTakeoverRecorded {
		t.Fatalf("stage after activation = %q", status.Stage)
	}
	// An ordinary order has no stage.
	other := testPlaceholderOrder("session-2", "task-2")
	if err := c.OnOrder(ctx, other); err != nil {
		t.Fatal(err)
	}
	if status, _ := c.TaskStatus(ctx, other.SessionID, other.TaskID); status.Stage != "" {
		t.Fatalf("stage of an ordinary order = %q", status.Stage)
	}
}

// A takeover that ends without taking effect drops the task with its code, and where the session
// went when known; the journal stays. A voided takeover also drops the input, an expired order
// keeps it for the resend.
func TestTakeoverEnded(t *testing.T) {
	backend := kv.NewMemStore()
	taskStore, payloads := newCoordinatorTaskData(t, backend)
	c, _ := newTestCoordinator(t, WithPayloadStore(payloads))
	c.SetDispatcher(&fakeDispatcher{})
	ctx := context.Background()
	voided := taskPayloadOrder(t, testPayloadSession, testPayloadTask, testUserAddress, []byte("voided input"), 100)
	voidedKey := stageOrderInput(t, taskStore, voided, []byte("voided input"), true)
	expired := taskPayloadOrder(t, testPayloadSession, strings.Repeat("7", 64), testUserAddress, []byte("expired input"), 100)
	expiredKey := stageOrderInput(t, taskStore, expired, []byte("expired input"), true)
	if err := c.OnTakeover(ctx, voided); err != nil {
		t.Fatal(err)
	}
	if err := c.OnTakeover(ctx, expired); err != nil {
		t.Fatal(err)
	}
	where := &types.TaskEventDetail{RecordingBuilder: "trueopen1bound", RecordedTaskID: "task-at-p"}
	c.TakeoverEnded(voided.SessionID, voided.TaskID, EvTakeoverVoided, 120, true, where)
	c.TakeoverEnded(expired.SessionID, expired.TaskID, EvOrderExpired, 131, false, nil)
	for _, o := range []string{voided.TaskID, expired.TaskID} {
		if _, ok := c.getFSM(testPayloadSession, o); ok {
			t.Fatalf("%s kept its task", o)
		}
	}
	if got := strings.Join(eventCodes(c, voided.SessionID, voided.TaskID), ","); got != "ORDER_RECEIVED,TAKEOVER_VOIDED" {
		t.Fatalf("voided events = %s", got)
	}
	events := c.journalFor(taskKey(voided.SessionID, voided.TaskID)).snapshot()
	if last := events[len(events)-1]; last.Detail == nil || *last.Detail != *where || last.ChainHeight != 120 {
		t.Fatalf("voided event = %+v", last)
	}
	if got := strings.Join(eventCodes(c, expired.SessionID, expired.TaskID), ","); got != "ORDER_RECEIVED,ORDER_EXPIRED" {
		t.Fatalf("expired events = %s", got)
	}
	if !inputDeleted(t, taskStore, voidedKey) {
		t.Fatal("the input of a voided takeover stayed")
	}
	if inputDeleted(t, taskStore, expiredKey) {
		t.Fatal("the input of an expired order was dropped")
	}
	// Ending an unknown or already ended takeover does nothing.
	c.TakeoverEnded(voided.SessionID, voided.TaskID, EvTakeoverVoided, 121, true, nil)
}

// The log line of an ended takeover names where the session went.
func TestTakeoverEndedLogsWhereTheSessionWent(t *testing.T) {
	c, _ := newTaskTrackingCoordinator(t, kv.NewMemStore())
	var out bytes.Buffer
	c.log = slog.New(slog.NewTextHandler(&out, nil))
	o := testPlaceholderOrder("session-1", "task-1")
	if err := c.OnTakeover(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	c.TakeoverEnded(o.SessionID, o.TaskID, EvTakeoverVoided, 120, true, &types.TaskEventDetail{CandidateBuilder: "trueopen1other", TakeoverActivationHeight: 7})
	for _, want := range []string{"CandidateBuilder:trueopen1other", "TakeoverActivationHeight:7"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("log %q lacks %s", out.String(), want)
		}
	}
}

// The chain's record of a held order is the bound Builder's: it voids the takeover. Whether this
// Builder reads the record before or after the takeover ends, the task stays Pending until then
// and ends TAKEOVER_VOIDED with its input dropped; it never follows the other Builder's task.
func TestHeldOrderDoesNotFollowAnotherBuildersRecord(t *testing.T) {
	backend := kv.NewMemStore()
	taskStore, payloads := newCoordinatorTaskData(t, backend)
	c, _ := newTestCoordinator(t, WithPayloadStore(payloads))
	c.SetDispatcher(&fakeDispatcher{})
	ctx := context.Background()
	o := taskPayloadOrder(t, testPayloadSession, testPayloadTask, testUserAddress, []byte("held input"), 100)
	inputKey := stageOrderInput(t, taskStore, o, []byte("held input"), true)
	if err := c.OnTakeover(ctx, o); err != nil {
		t.Fatal(err)
	}
	fsm, ok := c.getFSM(o.SessionID, o.TaskID)
	if !ok {
		t.Fatal("no task for the held order")
	}
	recorded := chaincli.OnChainTask{
		SessionID: o.SessionID, TaskID: o.TaskID, State: types.Assigned, Winner: testOperator("worker-1"),
		Assignment: chaincli.TaskAssignmentState{WinnerConfirmHeight: 110},
	}
	// The record is read first.
	if !c.applyAuthoritativeTask(fsm, recorded, 110) {
		t.Fatal("the reconcile of a held order asks for a retry")
	}
	fsm.mu.Lock()
	fsm.reconcile(recorded)
	state, winner := fsm.state, fsm.winner
	fsm.mu.Unlock()
	if state != types.Pending || winner != "" {
		t.Fatalf("held task followed another Builder's record: state=%s winner=%q", state, winner)
	}
	if got := strings.Join(eventCodes(c, o.SessionID, o.TaskID), ","); got != "ORDER_RECEIVED" {
		t.Fatalf("events before the takeover ended = %s", got)
	}
	where := &types.TaskEventDetail{RecordingBuilder: "trueopen1bound", RecordedTaskID: o.TaskID}
	c.TakeoverEnded(o.SessionID, o.TaskID, EvTakeoverVoided, 111, true, where)
	if _, ok := c.getFSM(o.SessionID, o.TaskID); ok {
		t.Fatal("the task of a voided takeover stayed")
	}
	if got := strings.Join(eventCodes(c, o.SessionID, o.TaskID), ","); got != "ORDER_RECEIVED,TAKEOVER_VOIDED" {
		t.Fatalf("events = %s", got)
	}
	if !inputDeleted(t, taskStore, inputKey) {
		t.Fatal("the input of a voided takeover stayed")
	}
}

// A restart keeps a held order held: the recovery does not take the chain's task for it either.
func TestHeldOrderStaysHeldAcrossRestart(t *testing.T) {
	c, _ := newTaskTrackingCoordinator(t, kv.NewMemStore())
	c.SetDispatcher(&fakeDispatcher{})
	o := testPlaceholderOrder("session-1", "task-1")
	if err := c.OnTakeover(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	raw, ok := c.kv.Get(kv.NSTask, taskKey(o.SessionID, o.TaskID))
	if !ok {
		t.Fatal("snapshot missing")
	}
	var sn taskSnapshot
	if err := json.Unmarshal(raw, &sn); err != nil {
		t.Fatal(err)
	}
	if !sn.HeldForTakeover {
		t.Fatal("the snapshot of a held order does not say so")
	}
	restored := c.newFSM(o)
	restored.restoreFrom(sn)
	restored.mu.Lock()
	restored.reconcile(chaincli.OnChainTask{SessionID: o.SessionID, TaskID: o.TaskID, State: types.Assigned, Winner: testOperator("worker-1")})
	state := restored.state
	restored.mu.Unlock()
	if state != types.Pending {
		t.Fatalf("restored held task followed another Builder's record: state=%s", state)
	}
}

// Once the takeover took effect the order is this Builder's to dispatch and its task follows the
// chain: through OnOrder, or, for an order dispatched before a restart, through TakeoverDispatched.
func TestTakenOverOrderFollowsTheChain(t *testing.T) {
	recorded := func(o types.Order) chaincli.OnChainTask {
		return chaincli.OnChainTask{
			SessionID: o.SessionID, TaskID: o.TaskID, State: types.Assigned, Winner: testOperator("worker-1"),
			Assignment: chaincli.TaskAssignmentState{WinnerConfirmHeight: 140},
		}
	}
	for name, release := range map[string]func(*Coordinator, types.Order) error{
		"OnOrder": func(c *Coordinator, o types.Order) error {
			c.TakeoverActivated(o.SessionID, o.TaskID, 130)
			return c.OnOrder(context.Background(), o)
		},
		"TakeoverDispatched": func(c *Coordinator, o types.Order) error {
			c.TakeoverDispatched(o.SessionID, o.TaskID)
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, _ := newTaskTrackingCoordinator(t, kv.NewMemStore())
			c.SetDispatcher(&fakeDispatcher{})
			o := testPlaceholderOrder("session-1", "task-1")
			if err := c.OnTakeover(context.Background(), o); err != nil {
				t.Fatal(err)
			}
			if err := release(c, o); err != nil {
				t.Fatal(err)
			}
			fsm, _ := c.getFSM(o.SessionID, o.TaskID)
			if fsm.isHeldForTakeover() {
				t.Fatal("still held")
			}
			raw, _ := c.kv.Get(kv.NSTask, taskKey(o.SessionID, o.TaskID))
			var sn taskSnapshot
			if err := json.Unmarshal(raw, &sn); err != nil || sn.HeldForTakeover {
				t.Fatalf("snapshot still held: %v", err)
			}
			c.applyAuthoritativeTask(fsm, recorded(o), 140)
			fsm.mu.Lock()
			state := fsm.state
			fsm.mu.Unlock()
			if state != types.Assigned {
				t.Fatalf("state = %s", state)
			}
		})
	}
}

// A held order whose takeover is gone after a restart (dropped right before it) has nothing left
// to end or dispatch it: it ends TASK_FAILED with its input kept. One still held stays.
func TestEndOrphanedHolds(t *testing.T) {
	c, _ := newTaskTrackingCoordinator(t, kv.NewMemStore())
	c.SetDispatcher(&fakeDispatcher{})
	ctx := context.Background()
	orphan := testPlaceholderOrder("session-1", "task-1")
	kept := testPlaceholderOrder("session-2", "task-2")
	ordinary := testPlaceholderOrder("session-3", "task-3")
	for _, o := range []types.Order{orphan, kept} {
		if err := c.OnTakeover(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.OnOrder(ctx, ordinary); err != nil {
		t.Fatal(err)
	}
	c.EndOrphanedHolds(func(sessionID, taskID string) bool { return sessionID == kept.SessionID && taskID == kept.TaskID })
	if _, ok := c.getFSM(orphan.SessionID, orphan.TaskID); ok {
		t.Fatal("the orphaned held task stayed")
	}
	if got := strings.Join(eventCodes(c, orphan.SessionID, orphan.TaskID), ","); got != "ORDER_RECEIVED,TASK_FAILED" {
		t.Fatalf("orphan events = %s", got)
	}
	for _, o := range []types.Order{kept, ordinary} {
		if _, ok := c.getFSM(o.SessionID, o.TaskID); !ok {
			t.Fatalf("%s was ended", o.TaskID)
		}
	}
}
