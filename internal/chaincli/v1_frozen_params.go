package chaincli

import (
	"context"
	"fmt"

	"connectrpc.com/connect"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/nodecontract"
)

// TaskFrozenParamsReader reads the parameter body a task bound when it was accepted
// (task.v1.Query/TaskFrozenParams). It is kept out of Client so that the test chains need not
// implement it; the app finds it on the production client by type assertion.
type TaskFrozenParamsReader interface {
	QueryTaskFrozenParams(ctx context.Context, taskID string) (*taskv1.TaskParamsV1, error)
}

var _ TaskFrozenParamsReader = (*client)(nil)

// QueryTaskFrozenParams returns the task's frozen parameters. A task the chain no longer keeps
// (compacted or unknown) returns ErrNotFound.
func (c *client) QueryTaskFrozenParams(ctx context.Context, taskID string) (*taskv1.TaskParamsV1, error) {
	id, err := nodecontract.Hash32Bytes("task_id", taskID)
	if err != nil {
		return nil, fmt.Errorf("query task frozen params task=%q: %w", taskID, err)
	}
	resp, err := c.taskQuery.TaskFrozenParams(ctx, connect.NewRequest(&taskv1.QueryTaskFrozenParamsRequest{TaskId: id}))
	if err != nil {
		return nil, applicationQueryError("task frozen params", err)
	}
	if resp.Msg.GetParams() == nil {
		return nil, fmt.Errorf("query task frozen params task=%q: empty parameter body", taskID)
	}
	return resp.Msg.GetParams(), nil
}
