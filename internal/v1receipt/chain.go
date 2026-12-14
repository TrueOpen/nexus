package v1receipt

import (
	"context"
	"encoding/hex"
	"fmt"

	"connectrpc.com/connect"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/task/v1/taskv1connect"
	"github.com/TrueOpen/nexus/internal/chaincli"
)

// Chain is what the outbox reads from the chain.
type Chain interface {
	LatestHeight(ctx context.Context) (uint64, error)
	// Params are the current task parameters (batch limits, self-rescue margin, windows).
	Params(ctx context.Context) (*taskv1.TaskParamsV1, error)
	// BillingAttestation is task.v1.Query/TaskBillingAttestation; chaincli.ErrNotFound while the
	// task has no V1 receipt (or its audit record is gone).
	BillingAttestation(ctx context.Context, taskID string) (*taskv1.QueryTaskBillingAttestationResponse, error)
	// InferReceipt is the receipt the chain accepted; chaincli.ErrNotFound when it holds none.
	InferReceipt(ctx context.Context, taskID string) (*taskv1.InferReceiptState, error)
	// Task reads the task's type and model; chaincli.ErrNotFound when the chain no longer holds it.
	Task(ctx context.Context, taskID string) (TaskFacts, error)
	QueryTx(ctx context.Context, txHash []byte) (chaincli.TxResult, error)
}

// TaskFacts are what the outbox needs of a task it holds no order for.
type TaskFacts struct {
	TaskType sharedv1.TaskType
	ModelID  string
	Terminal bool
}

// heightReader is the shared chain client's height read.
type heightReader interface {
	LatestHeight(ctx context.Context) (uint64, error)
}

// NewChain reads with the task query client q, the shared client's height and its tx reads.
func NewChain(q taskv1connect.QueryClient, c heightReader, tx chaincli.TxQuerier) Chain {
	return &chainReader{q: q, c: c, tx: tx}
}

type chainReader struct {
	q  taskv1connect.QueryClient
	c  heightReader
	tx chaincli.TxQuerier
}

func taskIDBytes(taskID string) ([]byte, error) {
	raw, err := hex.DecodeString(taskID)
	if err != nil || len(raw) != 32 {
		return nil, fmt.Errorf("task id %q is not 32-byte hex", taskID)
	}
	return raw, nil
}

func queryErr(kind string, err error) error {
	if connect.CodeOf(err) == connect.CodeNotFound {
		return fmt.Errorf("query %s: %w", kind, chaincli.ErrNotFound)
	}
	return fmt.Errorf("query %s: %w", kind, err)
}

func (r *chainReader) LatestHeight(ctx context.Context) (uint64, error) { return r.c.LatestHeight(ctx) }

func (r *chainReader) QueryTx(ctx context.Context, txHash []byte) (chaincli.TxResult, error) {
	return r.tx.QueryTx(ctx, txHash)
}

func (r *chainReader) Params(ctx context.Context) (*taskv1.TaskParamsV1, error) {
	resp, err := r.q.Params(ctx, connect.NewRequest(&taskv1.QueryTaskParamsRequest{}))
	if err != nil {
		return nil, queryErr("task params", err)
	}
	if resp.Msg.GetParams() == nil {
		return nil, fmt.Errorf("query task params: empty")
	}
	return resp.Msg.GetParams(), nil
}

func (r *chainReader) BillingAttestation(ctx context.Context, taskID string) (*taskv1.QueryTaskBillingAttestationResponse, error) {
	id, err := taskIDBytes(taskID)
	if err != nil {
		return nil, err
	}
	resp, err := r.q.TaskBillingAttestation(ctx, connect.NewRequest(&taskv1.QueryTaskBillingAttestationRequest{TaskId: id}))
	if err != nil {
		return nil, queryErr("task billing attestation", err)
	}
	return resp.Msg, nil
}

func (r *chainReader) InferReceipt(ctx context.Context, taskID string) (*taskv1.InferReceiptState, error) {
	id, err := taskIDBytes(taskID)
	if err != nil {
		return nil, err
	}
	resp, err := r.q.InferReceipt(ctx, connect.NewRequest(&taskv1.QueryInferReceiptRequest{TaskId: id}))
	if err != nil {
		return nil, queryErr("infer receipt", err)
	}
	if resp.Msg.GetReceipt() == nil || len(resp.Msg.GetReceipt().GetInferReceiptHash()) == 0 {
		return nil, fmt.Errorf("query infer receipt: %w", chaincli.ErrNotFound)
	}
	return resp.Msg.GetReceipt(), nil
}

func (r *chainReader) Task(ctx context.Context, taskID string) (TaskFacts, error) {
	id, err := taskIDBytes(taskID)
	if err != nil {
		return TaskFacts{}, err
	}
	resp, err := r.q.Task(ctx, connect.NewRequest(&taskv1.QueryTaskRequest{TaskId: id}))
	if err != nil {
		return TaskFacts{}, queryErr("task", err)
	}
	view := resp.Msg.GetTask()
	if a := view.GetActive(); a != nil && a.GetCore() != nil {
		return TaskFacts{TaskType: a.GetCore().GetTaskType(), ModelID: hex.EncodeToString(a.GetCore().GetModelId())}, nil
	}
	if t := view.GetTerminal(); t != nil {
		return TaskFacts{TaskType: t.GetTaskType(), ModelID: hex.EncodeToString(t.GetModelId()), Terminal: true}, nil
	}
	return TaskFacts{}, fmt.Errorf("query task: %w", chaincli.ErrNotFound)
}
