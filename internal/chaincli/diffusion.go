package chaincli

import (
	"bytes"
	"context"
	"fmt"

	"connectrpc.com/connect"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/nodecontract"
)

// TaskBudgetQuerier reads a task's authoritative TaskBudgetState (used for max_output_tokens / W).
type TaskBudgetQuerier interface {
	QueryTaskBudget(ctx context.Context, taskID string) (TaskBudgetState, error)
}

// AnchorPanelParamsQuerier reads the chain's panel and generation bounds for diffusion precheck.
type AnchorPanelParamsQuerier interface {
	QueryAnchorPanelParams(ctx context.Context) (AnchorPanelParams, error)
}

// QueryTaskBudget reads task.v1.Query/TaskBudget for taskID.
func (c *client) QueryTaskBudget(ctx context.Context, taskID string) (TaskBudgetState, error) {
	id, err := nodecontract.Hash32Bytes("task_id", taskID)
	if err != nil {
		return TaskBudgetState{}, fmt.Errorf("query task budget task=%q: %w", taskID, err)
	}
	resp, err := c.taskQuery.TaskBudget(ctx, connect.NewRequest(&taskv1.QueryTaskBudgetRequest{TaskId: id}))
	if err != nil {
		return TaskBudgetState{}, applicationQueryError("task budget", err)
	}
	budget := resp.Msg.GetBudget()
	if budget == nil || !bytes.Equal(budget.GetTaskId(), id) {
		return TaskBudgetState{}, fmt.Errorf("query task budget: response task does not match request")
	}
	return TaskBudgetState{
		TaskID:          taskID,
		MaxOutputTokens: budget.GetMaxOutputTokens(),
	}, nil
}

// QueryAnchorPanelParams reads task.v1.Query/Params and returns the Verifier panel parameters
// and generation.max_output_tokens limit needed to validate diffusion orders before dispatch.
func (c *client) QueryAnchorPanelParams(ctx context.Context) (AnchorPanelParams, error) {
	resp, err := c.taskQuery.Params(ctx, connect.NewRequest(&taskv1.QueryTaskParamsRequest{}))
	if err != nil {
		return AnchorPanelParams{}, applicationQueryError("task params", err)
	}
	params := resp.Msg.GetParams()
	ver := params.GetVerification()
	ch := params.GetChallenge()
	cl := params.GetCleanup()
	gen := params.GetGeneration()
	return AnchorPanelParams{
		PanelSize:                          ver.GetAnchorPanelSize(),
		PanelThreshold:                     ver.GetAnchorPanelThreshold(),
		VoteWindowBlocks:                   ver.GetAnchorPanelVoteWindowBlocks(),
		OpenWindowBlocks:                   ver.GetAnchorOpenWindowBlocks(),
		ProofWindowBlocks:                  ver.GetAnchorProofWindowBlocks(),
		VerdictWindowBlocks:                ver.GetAnchorVerdictWindowBlocks(),
		PublicationWindowBlocks:            ver.GetAnchorPublicationWindowBlocks(),
		LateWindowBlocks:                   ver.GetAnchorLateWindowBlocks(),
		ListWindowBlocks:                   ver.GetAnchorListWindowBlocks(),
		PositionBeaconBlocks:               ver.GetAnchorPositionBeaconBlocks(),
		CandidateWindowDelayBlocks:         ch.GetCandidateWindowDelayBlocks(),
		HandraiseWindowBlocks:              ch.GetHandraiseWindowBlocks(),
		AssignmentDelayBlocks:              ch.GetAssignmentDelayBlocks(),
		TaskTerminalSummaryRetentionBlocks: cl.GetTaskTerminalSummaryRetentionBlocks(),
		GenerationMaxOutputTokens:          gen.GetMaxOutputTokens(),
	}, nil
}
