package coordinator

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/taskdata"
	"github.com/TrueOpen/nexus/internal/types"
)

// DiffusionOutputStore is the narrow taskdata hook Coordinator uses to promote a stored
// version-3 diffusion OUTPUT to READY once its receipt is accepted on chain and to discard
// an unaccepted one if its dispatch record is refused.
type DiffusionOutputStore interface {
	MarkDiffusionOutputReady(ctx context.Context, sessionID, taskID string, outputHash []byte) error
	DiscardUnacceptedDiffusionOutput(ctx context.Context, sessionID, taskID, taskHash string) error
}

// WithDiffusionOutputStore wires version-3 diffusion OUTPUT lifecycle hooks onto the Coordinator.
func WithDiffusionOutputStore(store DiffusionOutputStore) Option {
	return func(c *Coordinator) {
		c.diffusionOutputs = store
	}
}

// SetDiffusionOutputStore wires version-3 diffusion OUTPUT lifecycle hooks onto the Coordinator
// after construction (needed when taskService is initialized after coord).
func (c *Coordinator) SetDiffusionOutputStore(store DiffusionOutputStore) {
	c.diffusionOutputs = store
}

// LocalTaskMeta returns the immutable order facts held locally for a task this Builder is
// dispatching (needed before MsgRecordDispatch is accepted on chain).
func (c *Coordinator) LocalTaskMeta(sessionID, taskID string) (taskdata.LocalTaskMeta, bool) {
	fsm, ok := c.getFSM(sessionID, taskID)
	if !ok {
		return taskdata.LocalTaskMeta{}, false
	}
	fsm.mu.Lock()
	raw := append([]byte(nil), fsm.order.SignedOrder...)
	fsm.mu.Unlock()
	if len(raw) == 0 {
		return taskdata.LocalTaskMeta{}, false
	}
	var signed taskv1.SignedOrderV2
	if err := proto.Unmarshal(raw, &signed); err != nil {
		return taskdata.LocalTaskMeta{}, false
	}
	order := signed.GetOrder()
	if order == nil {
		return taskdata.LocalTaskMeta{}, false
	}
	genDigest, _ := nodecontract.GenerationParamsDigestHex(order)
	return taskdata.LocalTaskMeta{
		ModelID:                hex.EncodeToString(order.GetModelId()),
		ProfileVersion:         order.GetProfileVersion(),
		TaskType:               order.GetTaskType(),
		MaxOutputTokens:        order.GetGenerationParams().GetMaxOutputTokens(),
		GenerationParamsDigest: genDigest,
		StopSequences:          append([]string(nil), order.GetGenerationParams().GetDecodingParams().GetStopSequences()...),
		StopTokenIDs:           append([]uint32(nil), order.GetGenerationParams().GetDecodingParams().GetStopTokenIds()...),
	}, true
}

// OnDiffusionInferReceipt submits (or stages until MsgRecordDispatch is accepted) a verified
// version-3 diffusion InferReceipt.
//   - On the dispatching Builder (local FSM exists), it uses OnInferReceipt so pre-record
//     receipts stage in kv.NSReceiptStaging and recorded receipts submit immediately.
//   - On a non-dispatching Task Builder (no local FSM), it verifies Task Builder membership
//     against on-chain state and submits MsgSubmitInferReceipt directly when the chain has not
//     yet accepted the receipt.
func (c *Coordinator) OnDiffusionInferReceipt(ctx context.Context, receipt types.InferReceiptSubmission) error {
	if err := validateInferReceiptShape(receipt); err != nil {
		return err
	}
	if _, ok := c.getFSM(receipt.SessionID, receipt.TaskID); ok {
		return c.OnInferReceipt(ctx, receipt)
	}
	return c.relayExternalDiffusionInferReceipt(ctx, receipt)
}

func (c *Coordinator) relayExternalDiffusionInferReceipt(ctx context.Context, receipt types.InferReceiptSubmission) error {
	if c.taskByID == nil || c.taskBuildersByID == nil {
		return ErrTaskNotFound
	}
	if c.active.self == "" {
		return fmt.Errorf("%w: this Builder has no configured identity", types.ErrUnauthorized)
	}
	if err := c.requireSelectedTaskBuilder(ctx, receipt.TaskID); err != nil {
		return err
	}
	// V1 protocol (package A): the receipt of a V1 task goes to the batch outbox, before any read
	// of the task itself (audit round 1 #13); the chain checks the receipt against the task.
	if handled, err := c.v1ExternalDiffusionReceipt(ctx, receipt); handled {
		return err
	}
	queryCtx, cancel := context.WithTimeout(ctx, reconcileQueryTimeout)
	task, err := c.taskByID.QueryTaskByID(queryCtx, receipt.TaskID)
	cancel()
	if err != nil {
		if errors.Is(err, chaincli.ErrNotFound) {
			return ErrTaskNotFound
		}
		return fmt.Errorf("query task %s: %w", receipt.TaskID, err)
	}
	if task.SessionID != "" && task.SessionID != receipt.SessionID {
		return fmt.Errorf("%w: task session_id mismatch", types.ErrInvalidArgument)
	}
	if task.Winner == "" || task.Winner != receipt.WorkerAddress {
		return fmt.Errorf("%w: receipt worker is not the selected winner", types.ErrUnauthorized)
	}
	if task.ReceiptAccepted || task.InferReceipt.InferReceiptHash != "" {
		if task.InferReceipt.OutputHash != "" && task.InferReceipt.OutputHash != hex.EncodeToString(receipt.OutputHash) {
			return fmt.Errorf("%w: accepted infer receipt differs", types.ErrInvalidArgument)
		}
		return nil
	}

	protoReceipt, err := nodecontract.InferReceiptV3FromSubmission(receipt)
	if err != nil {
		return fmt.Errorf("%w: %v", types.ErrInvalidArgument, err)
	}
	tx := chaincli.OpenVerifyTx{
		InferReceipt:           protoReceipt,
		BuilderOperatorAddress: c.active.self,
		SessionID:              receipt.SessionID,
		TaskID:                 receipt.TaskID,
		WorkerOperatorAddress:  receipt.WorkerAddress,
		Submitter:              submitterAddress(c.submit, c.active.self),
	}
	if _, err := c.submit.SubmitOpenVerify(ctx, tx); err != nil {
		return fmt.Errorf("submit diffusion infer receipt: %w", err)
	}
	c.log.Info("external diffusion infer receipt submitted", "task_id", receipt.TaskID, "worker", receipt.WorkerAddress)
	return nil
}

func (c *Coordinator) promoteDiffusionOutput(fsm *taskFSM, snapshot chaincli.OnChainTask) {
	if c.diffusionOutputs == nil {
		return
	}
	var outHash []byte
	if snapshot.InferReceipt.OutputHash != "" {
		outHash, _ = hex.DecodeString(snapshot.InferReceipt.OutputHash)
	}
	if len(outHash) != 32 {
		fsm.mu.Lock()
		outHash, _ = fsm.acceptedReceiptHashesLocked()
		fsm.mu.Unlock()
	}
	if len(outHash) != 32 {
		return
	}
	if err := c.diffusionOutputs.MarkDiffusionOutputReady(context.Background(), fsm.sessionID, fsm.taskID, outHash); err != nil {
		c.log.Warn("promote diffusion output to READY failed", "task_id", fsm.taskID, "err", err)
	}
}

func (c *Coordinator) discardDiffusionOutput(fsm *taskFSM) {
	if c.diffusionOutputs == nil || fsm == nil {
		return
	}
	if err := c.diffusionOutputs.DiscardUnacceptedDiffusionOutput(context.Background(), fsm.sessionID, fsm.taskID, fsm.order.TaskHash); err != nil {
		c.log.Warn("discard unaccepted diffusion output failed", "task_id", fsm.taskID, "err", err)
	}
}
