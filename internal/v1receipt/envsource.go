package v1receipt

import (
	"context"
	"fmt"

	"connectrpc.com/connect"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
)

// envQuerier is the part of task.v1.Query the environment class reads use (CHAINFIX1, node 800312f).
type envQuerier interface {
	OperatorEnvClass(context.Context, *connect.Request[taskv1.QueryOperatorEnvClassRequest]) (*connect.Response[taskv1.QueryOperatorEnvClassResponse], error)
	V1DispatchPauses(context.Context, *connect.Request[taskv1.QueryV1DispatchPausesRequest]) (*connect.Response[taskv1.QueryV1DispatchPausesResponse], error)
}

// NewEnvSource reads environment classes and the current dispatch pauses from the chain. A chain
// that does not serve the queries (before CHAINFIX1) answers ErrEnvQueryUnsupported, which keeps the
// event-fed pauses and the configured classes.
func NewEnvSource(q envQuerier) EnvSource { return chainEnvSource{q: q} }

type chainEnvSource struct{ q envQuerier }

func envErr(kind string, err error) error {
	switch connect.CodeOf(err) {
	case connect.CodeUnimplemented:
		return fmt.Errorf("query %s: %w", kind, ErrEnvQueryUnsupported)
	case connect.CodeNotFound:
		return fmt.Errorf("query %s: %w", kind, chaincli.ErrNotFound)
	}
	return fmt.Errorf("query %s: %w", kind, err)
}

// OperatorEnvClass implements EnvSource. The chain keeps one class per operator; the model only
// asks whether the model's audit configuration allows it. A declared class is returned either way:
// the pause gate matches (model, class), and a class the model does not allow is refused by the
// chain's admission anyway.
func (s chainEnvSource) OperatorEnvClass(ctx context.Context, operator string, modelID []byte) (string, bool, error) {
	resp, err := s.q.OperatorEnvClass(ctx, connect.NewRequest(&taskv1.QueryOperatorEnvClassRequest{OperatorAddress: operator, ModelId: modelID}))
	if err != nil {
		return "", false, envErr("operator env class", err)
	}
	if !resp.Msg.GetDeclared() || resp.Msg.GetState().GetEnvClassId() == "" {
		return "", false, nil
	}
	return resp.Msg.GetState().GetEnvClassId(), true, nil
}

// ModelEnvPauses implements EnvSource, with the height the chain read the list at. A list the chain cut at its row bound is not used: replacing
// the set with a partial list could lift a pause, so the event-fed set is kept.
func (s chainEnvSource) ModelEnvPauses(ctx context.Context) ([]PauseRow, uint64, error) {
	resp, err := s.q.V1DispatchPauses(ctx, connect.NewRequest(&taskv1.QueryV1DispatchPausesRequest{}))
	if err != nil {
		return nil, 0, envErr("v1 dispatch pauses", err)
	}
	if resp.Msg.GetTruncated() {
		return nil, 0, fmt.Errorf("query v1 dispatch pauses: the chain cut the list at its row bound")
	}
	rows := make([]PauseRow, 0, len(resp.Msg.GetPauses()))
	for _, p := range resp.Msg.GetPauses() {
		if len(p.GetModelId()) != 32 || p.GetEnvClassId() == "" {
			return nil, 0, fmt.Errorf("query v1 dispatch pauses: malformed entry %v", p)
		}
		rows = append(rows, PauseRow{ModelID: append([]byte(nil), p.GetModelId()...), Class: p.GetEnvClassId(),
			Reason: p.GetReason(), Height: p.GetSinceHeight()})
	}
	return rows, resp.Msg.GetHeight(), nil
}
