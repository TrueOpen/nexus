package coordinator

import (
	"context"
	"strings"

	"github.com/TrueOpen/nexus/internal/types"
)

// OnTakeover starts the task of an order this Builder holds while a takeover of its session is
// registered (ORDER_RECEIVED). The order is not dispatched: once the takeover took effect,
// OnOrder hands it to the dispatcher on the same task. The same order again changes nothing.
// Until then the task does not follow the chain: a record of the order there is another Builder's,
// and the takeover ends voided whichever of the record and the voiding this Builder sees first.
func (c *Coordinator) OnTakeover(_ context.Context, o types.Order) error {
	key := taskKey(o.SessionID, o.TaskID)
	o.Payload = nil
	c.mu.Lock()
	fsm, exists := c.tasks[key]
	if exists && fsm.order.TaskHash != o.TaskHash {
		// Another version failed before; this order replaces it.
		c.mu.Unlock()
		c.abandonTask(key, fsm)
		c.mu.Lock()
		fsm, exists = c.tasks[key]
	}
	if exists {
		c.mu.Unlock()
		return nil
	}
	fsm = c.newFSM(o)
	c.clearAbandonedRecord(key)
	fsm.heldForTakeover = true
	c.tasks[key] = fsm
	c.mu.Unlock()
	if err := c.trackTaskEvents(key, fsm); err != nil {
		c.abandonTask(key, fsm)
		return err
	}
	fsm.mu.Lock()
	fsm.emit(EvOrderReceived, 0)
	err := fsm.save()
	fsm.mu.Unlock()
	if err != nil {
		c.abandonTask(key, fsm)
		return err
	}
	return nil
}

// TakeoverRegistered reports that the chain registered the takeover the task's order was held
// for; it takes effect at activation (TAKEOVER_PENDING with chain_height = activation).
func (c *Coordinator) TakeoverRegistered(sessionID, taskID string, activation uint64) {
	c.takeoverEvent(sessionID, taskID, EvTakeoverPending, activation,
		&types.TaskEventDetail{CandidateBuilder: c.active.self, TakeoverActivationHeight: activation})
}

// TakeoverActivated reports that the takeover took effect at height (TAKEOVER_RECORDED); OnOrder
// follows with the order.
func (c *Coordinator) TakeoverActivated(sessionID, taskID string, height uint64) {
	c.takeoverEvent(sessionID, taskID, EvTakeoverRecorded, height, &types.TaskEventDetail{BoundBuilder: c.active.self})
}

func (c *Coordinator) takeoverEvent(sessionID, taskID, code string, height uint64, detail *types.TaskEventDetail) {
	fsm, ok := c.getFSM(sessionID, taskID)
	if !ok {
		return
	}
	fsm.mu.Lock()
	fsm.emitDetail(code, int64(height), detail)
	if err := fsm.save(); err != nil {
		c.log.Warn("takeover event not saved", "session_id", sessionID, "task_id", taskID, "code", code, "err", err)
	}
	fsm.mu.Unlock()
}

// TakeoverDispatched reports that the takeover took effect on a held order this Builder had
// dispatched before, so no OnOrder follows: what the chain holds of the task is this Builder's
// again, and the task is reconciled with it.
func (c *Coordinator) TakeoverDispatched(sessionID, taskID string) {
	fsm, ok := c.getFSM(sessionID, taskID)
	if !ok {
		return
	}
	fsm.mu.Lock()
	held := fsm.heldForTakeover
	if held {
		fsm.heldForTakeover = false
		if err := fsm.save(); err != nil {
			c.log.Warn("takeover release not saved", "session_id", sessionID, "task_id", taskID, "err", err)
		}
	}
	fsm.mu.Unlock()
	if held {
		c.requestTaskReconcile(sessionID, taskID, 0, "takeover took effect on a dispatched order")
	}
}

// EndOrphanedHolds ends, as TASK_FAILED, the tasks of held orders whose takeover held reports
// gone: a restart between the drop of a takeover and the end of its task left the task held with
// nothing to end it or to dispatch it. Their journal and input stay, as for a takeover that
// cannot be read. Called once the stored takeovers are loaded, before any is resolved.
func (c *Coordinator) EndOrphanedHolds(held func(sessionID, taskID string) bool) {
	c.mu.Lock()
	tasks := make([]*taskFSM, 0, len(c.tasks))
	for _, fsm := range c.tasks {
		tasks = append(tasks, fsm)
	}
	c.mu.Unlock()
	height, _ := c.currentChainHeight()
	for _, fsm := range tasks {
		if !fsm.isHeldForTakeover() || held(fsm.sessionID, fsm.taskID) {
			continue
		}
		c.log.Warn("held order has no takeover left; its task is ended", "session_id", fsm.sessionID, "task_id", fsm.taskID)
		c.TakeoverEnded(fsm.sessionID, fsm.taskID, EvTaskFailed, height, false, nil)
	}
}

// TakeoverEnded drops the task of a held order whose takeover will not dispatch it, with code
// (TAKEOVER_VOIDED, ORDER_EXPIRED, or the refusal) and detail, when known, where the session went
// or why the takeover entry was refused; its journal stays. dropInput removes the order's input as
// well: a voided takeover leaves nothing for a resend here.
func (c *Coordinator) TakeoverEnded(sessionID, taskID, code string, height uint64, dropInput bool, detail *types.TaskEventDetail) {
	fsm, ok := c.getFSM(sessionID, taskID)
	if !ok {
		return
	}
	if !fsm.failPendingDetail(code, types.VerdictUnspecified, height, detail) {
		return
	}
	c.abandonFailedTask(taskKey(sessionID, taskID), fsm)
	if dropInput {
		c.deletePayload(orderInput(fsm.order))
	}
	attrs := []any{"session_id", sessionID, "task_id", taskID, "code", code}
	if detail != nil {
		attrs = append(attrs, "detail", *detail)
	}
	c.log.Info("takeover ended", attrs...)
}

// takeoverStage is the latest takeover event of a pending task, the stage GetTaskStatus reports;
// empty for an ordinary order.
func (c *Coordinator) takeoverStage(sessionID, taskID string) string {
	c.jmu.Lock()
	j, ok := c.journals[taskKey(sessionID, taskID)]
	c.jmu.Unlock()
	if !ok {
		return ""
	}
	return takeoverStageOf(j.snapshot())
}

// takeoverStageOf is the latest takeover event code among events; empty when there is none.
func takeoverStageOf(events []types.TaskEvent) string {
	for i := len(events) - 1; i >= 0; i-- {
		if strings.HasPrefix(events[i].EventCode, "TAKEOVER_") {
			return events[i].EventCode
		}
	}
	return ""
}

// isHeldForTakeover reports whether the task's order is held for a takeover and not dispatched here.
func (f *taskFSM) isHeldForTakeover() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.heldForTakeover
}
