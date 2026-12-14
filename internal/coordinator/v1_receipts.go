package coordinator

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/types"
)

// V1 receipt routing (dev/V1_OFFCHAIN_WIRING_PLAN.md package A, items 1 and 8).
//
// A task frozen under the V1 protocol (V1Mode) never has its receipt sent as
// MsgSubmitInferReceipt: on chain that is the Worker's slow channel, which takes one of its
// per-period unchecked slow receipts, and an image or video receipt is refused outright. Its
// receipt goes to the package A outbox (internal/v1receipt), which sends it, with the Task
// Builder's billing check, in a MsgBatchSubmitInferReceipts. The pre-V1 flows the chain refuses
// for a V1 task are not run for it: OPEN_VERIFY, Verifier hand-raise proposals, Verifier commit
// and result relays and MsgSettleTask (the chain settles a V1 task itself, at the draw or at the
// audit's conclusion, and the FSM follows it there by reconciliation).

// V1ReceiptItem is one V1 receipt handed to the outbox.
type V1ReceiptItem struct {
	SessionID string
	TaskID    string
	Receipt   *taskv1.InferReceiptV3
	Worker    string
	// ModelID is lowercase hex; empty when this Builder holds no order for the task.
	ModelID string
	// TaskType is the order's task type; UNSPECIFIED when not known locally (the outbox reads it).
	TaskType sharedv1.TaskType
	// MaxOutputTokens is the order's work units bound (0: not known locally).
	MaxOutputTokens     uint64
	InferDeadlineHeight uint64
	// Primary is set on the Builder that dispatched the order and carried its output stream: it
	// holds the billing check and submits first; any other selected Task Builder waits the
	// secondary grace (plan package A item 10).
	Primary bool
	// ObservedHeight is the chain height the FSM last saw (0: unknown).
	ObservedHeight uint64
}

// V1ReceiptOnChain tells the outbox that the chain holds a V1 task's receipt, so the Builder's
// billing check of it can be followed up (slow channel, billing hold).
type V1ReceiptOnChain struct {
	SessionID string
	TaskID    string
	Worker    string
	ModelID   string
	TaskType  sharedv1.TaskType
	Primary   bool
	Height    uint64
}

// V1ReceiptSink is the package A outbox seen from the coordinator.
type V1ReceiptSink interface {
	// EnqueueReceipt stores the receipt durably before it returns (a crash after it does not lose
	// the receipt) and is idempotent per task.
	EnqueueReceipt(item V1ReceiptItem) error
	// NoteReceiptOnChain must not block.
	NoteReceiptOnChain(note V1ReceiptOnChain)
	// EscalateUnknownMode reports whether a receipt whose task's V1 mode cannot be read must go to
	// the outbox now: close to its deadline while the chain runs V1. From memory, no I/O.
	EscalateUnknownMode(inferDeadline, expiry, height uint64) bool
}

// SetV1Receipts wires the package A outbox. Call before Start. With none wired the receipt path is
// the pre-V1 one.
func (c *Coordinator) SetV1Receipts(sink V1ReceiptSink) {
	c.v1.mu.Lock()
	c.v1.receipts = sink
	c.v1.mu.Unlock()
}

func (c *Coordinator) v1ReceiptSink() V1ReceiptSink {
	c.v1.mu.Lock()
	defer c.v1.mu.Unlock()
	return c.v1.receipts
}

// v1Route is what a task FSM needs of package A: nil on a node that does not run it.
type v1Route struct {
	sink    V1ReceiptSink
	mode    func(ctx context.Context, taskID string) (bool, error)
	primary func(taskID string) bool
}

func (c *Coordinator) v1RouteForFSM() *v1Route {
	sink := c.v1ReceiptSink()
	if sink == nil {
		return nil
	}
	return &v1Route{sink: sink, mode: c.V1Mode, primary: c.dispatchedHere}
}

// dispatchedHere reports whether this Builder dispatched the task (it holds its winning attempt),
// i.e. it carried the output stream and holds the billing check.
func (c *Coordinator) dispatchedHere(taskID string) bool {
	if c.attempts == nil {
		return false
	}
	_, ok := c.attempts.Current(taskID)
	return ok
}

// v1ModeState is a task FSM's knowledge of its V1 mode. It is not persisted: the frozen
// parameters are read again after a restart (and cached by V1Mode).
type v1ModeState uint8

const (
	v1ModeUnknown v1ModeState = iota
	v1ModeOff
	v1ModeOn
)

// v1ModeWarnEvery spaces out the warning about an unreadable V1 mode of one task.
const v1ModeWarnEvery = time.Minute

// v1KnownLocked returns the task's V1 mode, starting a read when it is not known. Caller must hold
// the lock.
func (f *taskFSM) v1KnownLocked() v1ModeState {
	if f.v1route == nil {
		return v1ModeOff
	}
	if f.v1Mode == v1ModeUnknown {
		f.resolveV1ModeLocked()
	}
	return f.v1Mode
}

// v1TaskLocked reports a task known to run under the V1 protocol. Caller must hold the lock.
func (f *taskFSM) v1TaskLocked() bool { return f.v1KnownLocked() == v1ModeOn }

// legacyFlowHeldLocked reports whether a pre-V1 flow (OPEN_VERIFY, hand-raise proposals, settle)
// must not run now: the task is a V1 task, or its mode is not known yet (the read was started; the
// flow runs on a later trigger once the task is known not to be one). Caller must hold the lock.
func (f *taskFSM) legacyFlowHeldLocked() bool { return f.v1KnownLocked() != v1ModeOff }

// resolveV1ModeLocked reads the task's V1 mode off the lock; once known, a receipt waiting for it
// goes on. Caller must hold the lock.
func (f *taskFSM) resolveV1ModeLocked() {
	if f.v1route == nil || f.v1Mode != v1ModeUnknown || f.v1ModeResolving {
		return
	}
	if !f.beginHandler() {
		return
	}
	f.v1ModeResolving = true
	route, taskID := f.v1route, f.taskID
	go func() {
		defer f.endHandler()
		ctx, cancel := context.WithTimeout(context.Background(), reconcileQueryTimeout)
		v1, err := route.mode(ctx, taskID)
		cancel()
		f.mu.Lock()
		defer f.mu.Unlock()
		f.v1ModeResolving = false
		if err != nil {
			if now := time.Now(); now.Sub(f.v1ModeWarnAt) >= v1ModeWarnEvery {
				f.v1ModeWarnAt = now
				f.log.Warn("V1 mode of the task unreadable; its receipt waits (never sent as a single receipt)",
					"task_id", taskID, "err", err)
			}
			return
		}
		if v1 {
			f.v1Mode = v1ModeOn
		} else {
			f.v1Mode = v1ModeOff
		}
		if len(f.outputHash) > 0 && !f.openVerifySubmitted && !f.receiptOnChain {
			f.submitOpenVerifyLocked()
		}
		if v1 && f.receiptOnChain {
			f.noteV1ReceiptOnChainLocked()
		}
	}()
}

// v1ReceiptPendingLocked reports a receipt this Builder holds that the V1 route has not taken yet
// (its mode was unknown, or the outbox refused to store it): onHeight tries again. Caller must
// hold the lock.
func (f *taskFSM) v1ReceiptPendingLocked() bool {
	return f.v1route != nil && f.v1Mode != v1ModeOff && len(f.outputHash) > 0 && !f.openVerifySubmitted &&
		!f.receiptOnChain && !f.terminal && (f.state == types.Assigned || f.state == types.Verifying)
}

// v1ModeUnknownLocked handles a receipt whose task's V1 mode is not known yet (audit round 1 #3):
// it records how long the receipt waits, alerts once after v1ModeAlertBlocks, and reports true
// when the outbox says the receipt must go now anyway (close to its deadline, the chain running
// V1). Caller must hold the lock.
func (f *taskFSM) v1ModeUnknownLocked() bool {
	if f.v1ModeWaitSince == 0 {
		f.v1ModeWaitSince = max(f.observedHeight, 1)
	}
	if !f.v1ModeAlerted && f.observedHeight >= f.v1ModeWaitSince+v1ModeAlertBlocks {
		f.v1ModeAlerted = true
		f.log.Error("V1 mode of the task still unreadable; its receipt waits", "alert", "v1_mode_unreadable",
			"task_id", f.taskID, "waiting_blocks", f.observedHeight-f.v1ModeWaitSince,
			"infer_deadline_height", f.inferDeadlineHeight, "expiry_height", f.inferReceipt.ExpiryHeight)
	}
	return f.v1route.sink.EscalateUnknownMode(f.inferDeadlineHeight, f.inferReceipt.ExpiryHeight, f.observedHeight)
}

// v1ModeAlertBlocks is how long a receipt waits for its task's V1 mode before the alert.
const v1ModeAlertBlocks = 10

// submitV1ReceiptLocked hands the receipt to the outbox. Caller must hold the lock.
func (f *taskFSM) submitV1ReceiptLocked(receipt *taskv1.InferReceiptV3) {
	item := V1ReceiptItem{
		SessionID: f.sessionID, TaskID: f.taskID, Receipt: receipt, Worker: f.winner, ModelID: f.modelID,
		InferDeadlineHeight: f.inferDeadlineHeight, Primary: f.v1route.primary(f.taskID),
		ObservedHeight: f.observedHeight,
	}
	if meta, ok := f.localOrderFactsLocked(); ok {
		item.TaskType, item.MaxOutputTokens = meta.taskType, meta.maxOutputTokens
		if item.ModelID == "" {
			item.ModelID = meta.modelID
		}
	}
	if err := f.v1route.sink.EnqueueReceipt(item); err != nil {
		f.log.Warn("V1 receipt not queued; retrying on the next block", "task_id", f.taskID, "err", err)
		return
	}
	f.openVerifySubmitted = true
	f.emit(EvV1ReceiptQueued, int64(f.observedHeight))
	f.log.Info("V1 receipt queued for MsgBatchSubmitInferReceipts", "task_id", f.taskID, "worker", f.winner,
		"primary", item.Primary, "generated_token_count", receipt.GetGeneratedTokenCount())
}

// EvV1ReceiptQueued is the task event of a V1 receipt handed to the batch outbox.
const EvV1ReceiptQueued = "V1_RECEIPT_QUEUED"

// noteV1ReceiptOnChainLocked tells the outbox once per process that the chain holds this V1
// task's receipt. Caller must hold the lock.
func (f *taskFSM) noteV1ReceiptOnChainLocked() {
	if f.v1route == nil || f.v1Mode != v1ModeOn || f.v1OnChainNoted {
		return
	}
	f.v1OnChainNoted = true
	note := V1ReceiptOnChain{SessionID: f.sessionID, TaskID: f.taskID, Worker: f.winner, ModelID: f.modelID,
		Primary: f.v1route.primary(f.taskID), Height: f.observedHeight}
	if meta, ok := f.localOrderFactsLocked(); ok {
		note.TaskType = meta.taskType
	}
	f.v1route.sink.NoteReceiptOnChain(note)
}

func decodeSignedOrder(raw []byte) (*taskv1.TaskOrderV3, error) {
	if len(raw) == 0 {
		return nil, errors.New("no signed order")
	}
	var signed taskv1.SignedOrderV2
	if err := proto.Unmarshal(raw, &signed); err != nil {
		return nil, err
	}
	return signed.GetOrder(), nil
}

type localOrderFacts struct {
	modelID         string
	taskType        sharedv1.TaskType
	maxOutputTokens uint64
}

// localOrderFactsLocked reads the task type and work units bound from the order this Builder holds.
// Caller must hold the lock.
func (f *taskFSM) localOrderFactsLocked() (localOrderFacts, bool) {
	order, err := decodeSignedOrder(f.order.SignedOrder)
	if err != nil || order == nil {
		return localOrderFacts{}, false
	}
	return localOrderFacts{
		modelID:         fmt.Sprintf("%x", order.GetModelId()),
		taskType:        order.GetTaskType(),
		maxOutputTokens: order.GetGenerationParams().GetMaxOutputTokens(),
	}, true
}

// ---- Coordinator helpers for package A ----

// V1RequestTaskReconcile asks for a reconciliation of a task by its id, when this Builder tracks it
// (a V1 settlement or conclusion event, so the FSM follows the chain at once instead of at the
// next periodic reconciliation). Unknown tasks are ignored.
func (c *Coordinator) V1RequestTaskReconcile(taskID, reason string) {
	sessionID, err := c.SessionForTask(context.Background(), taskID)
	if err != nil || sessionID == "" {
		return
	}
	if _, ok := c.getFSM(sessionID, taskID); !ok {
		return
	}
	c.requestTaskReconcile(sessionID, taskID, 0, reason)
}

// V1TaskModel returns the model id (lowercase hex) of a task this Builder holds the order of.
func (c *Coordinator) V1TaskModel(taskID string) (string, bool) {
	sessionID, err := c.SessionForTask(context.Background(), taskID)
	if err != nil || sessionID == "" {
		return "", false
	}
	meta, ok := c.LocalTaskMeta(sessionID, taskID)
	if !ok || meta.ModelID == "" {
		return "", false
	}
	return meta.ModelID, true
}

// V1DispatchedHere reports whether this Builder dispatched the task.
func (c *Coordinator) V1DispatchedHere(taskID string) bool { return c.dispatchedHere(taskID) }

// ErrNotSelectedTaskBuilder: this Builder is not a selected Task Builder of the task.
var ErrNotSelectedTaskBuilder = errors.New("this Builder is not a selected Task Builder of the task")

// V1SelectedTaskBuilder reports whether this Builder is a selected Task Builder of the task (the
// chain accepts a receipt batch entry or a slow-receipt attestation only from one): nil when it
// is, ErrNotSelectedTaskBuilder when it is not, ErrTaskNotFound for a task the chain does not
// hold, another error when the chain could not be read.
func (c *Coordinator) V1SelectedTaskBuilder(ctx context.Context, taskID string) error {
	if c.taskBuildersByID == nil {
		return fmt.Errorf("task builder selection is not readable")
	}
	err := c.requireSelectedTaskBuilder(ctx, taskID)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, types.ErrUnauthorized):
		return ErrNotSelectedTaskBuilder
	default:
		return err
	}
}

// v1ExternalDiffusionReceipt routes a version-3 diffusion receipt this Builder received without
// holding the order (a selected Task Builder that did not dispatch it) to the outbox when the
// task runs under the V1 protocol. handled is false for a pre-V1 task, which goes on as before.
func (c *Coordinator) v1ExternalDiffusionReceipt(ctx context.Context, receipt types.InferReceiptSubmission) (handled bool, err error) {
	sink := c.v1ReceiptSink()
	if sink == nil {
		return false, nil
	}
	v1, err := c.V1Mode(ctx, receipt.TaskID)
	if err != nil {
		// Never fall through to a single receipt while the mode is unknown; the Worker retries.
		return true, fmt.Errorf("%w: V1 mode of the task unreadable: %v", types.ErrUnavailable, err)
	}
	if !v1 {
		return false, nil
	}
	protoReceipt, err := nodecontract.InferReceiptV3FromSubmission(receipt)
	if err != nil {
		return true, fmt.Errorf("%w: %v", types.ErrInvalidArgument, err)
	}
	height, _ := c.currentChainHeight()
	item := V1ReceiptItem{
		SessionID: receipt.SessionID, TaskID: receipt.TaskID, Receipt: protoReceipt, Worker: receipt.WorkerAddress,
		Primary:        c.dispatchedHere(receipt.TaskID),
		ObservedHeight: height,
	}
	// The winner, session and infer deadline come from the task (audit round 2 N4). A task read
	// that fails (the chain's Query/Task, which failed for V1 tasks before CHAINFIX1) still lets the
	// receipt through, bounded by its own expiry: the chain checks it against the task anyway.
	queryCtx, cancel := context.WithTimeout(ctx, reconcileQueryTimeout)
	task, terr := c.taskByID.QueryTaskByID(queryCtx, receipt.TaskID)
	cancel()
	switch {
	case terr == nil:
		if task.SessionID != "" && task.SessionID != receipt.SessionID {
			return true, fmt.Errorf("%w: task session_id mismatch", types.ErrInvalidArgument)
		}
		if task.Winner == "" || task.Winner != receipt.WorkerAddress {
			return true, fmt.Errorf("%w: receipt worker is not the selected winner", types.ErrUnauthorized)
		}
		if task.ReceiptAccepted || task.InferReceipt.InferReceiptHash != "" {
			if task.InferReceipt.OutputHash != "" && task.InferReceipt.OutputHash != hex.EncodeToString(receipt.OutputHash) {
				return true, fmt.Errorf("%w: accepted infer receipt differs", types.ErrInvalidArgument)
			}
		}
		item.InferDeadlineHeight = task.Assignment.InferDeadlineHeight
	case errors.Is(terr, chaincli.ErrNotFound):
		return true, ErrTaskNotFound
	default:
		c.log.Warn("task unreadable; the V1 diffusion receipt is queued bounded by its own expiry",
			"task_id", receipt.TaskID, "err", terr)
	}
	if err := sink.EnqueueReceipt(item); err != nil {
		return true, fmt.Errorf("%w: queue V1 receipt: %v", types.ErrUnavailable, err)
	}
	c.log.Info("external V1 diffusion receipt queued for MsgBatchSubmitInferReceipts", "task_id", receipt.TaskID,
		"worker", receipt.WorkerAddress, "primary", item.Primary)
	return true, nil
}
