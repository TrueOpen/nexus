package v1receipt

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"connectrpc.com/connect"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

type fakeEnvQuerier struct {
	env     *taskv1.QueryOperatorEnvClassResponse
	pauses  *taskv1.QueryV1DispatchPausesResponse
	err     error
	lastReq *taskv1.QueryOperatorEnvClassRequest
}

func (f *fakeEnvQuerier) OperatorEnvClass(_ context.Context, r *connect.Request[taskv1.QueryOperatorEnvClassRequest]) (*connect.Response[taskv1.QueryOperatorEnvClassResponse], error) {
	f.lastReq = r.Msg
	if f.err != nil {
		return nil, f.err
	}
	return connect.NewResponse(f.env), nil
}

func (f *fakeEnvQuerier) V1DispatchPauses(context.Context, *connect.Request[taskv1.QueryV1DispatchPausesRequest]) (*connect.Response[taskv1.QueryV1DispatchPausesResponse], error) {
	if f.err != nil {
		return nil, f.err
	}
	return connect.NewResponse(f.pauses), nil
}

// TestChainEnvSourceMapsTheCHAINFIX1Queries: the (Worker, model) class and the pause list come from
// node 800312f's OperatorEnvClass and V1DispatchPauses; a chain without them keeps the old behaviour.
func TestChainEnvSourceMapsTheCHAINFIX1Queries(t *testing.T) {
	ctx := context.Background()
	model := bytes.Repeat([]byte{0xab}, 32)
	q := &fakeEnvQuerier{env: &taskv1.QueryOperatorEnvClassResponse{Declared: true,
		State: &taskv1.OperatorEnvClassState{OperatorAddress: "w1", EnvClassId: "integ-cpu"}}}
	src := NewEnvSource(q)
	if class, found, err := src.OperatorEnvClass(ctx, "w1", model); err != nil || !found || class != "integ-cpu" {
		t.Fatalf("declared: %q %v %v", class, found, err)
	}
	if q.lastReq.GetOperatorAddress() != "w1" || !bytes.Equal(q.lastReq.GetModelId(), model) {
		t.Fatalf("request %+v", q.lastReq)
	}
	q.env = &taskv1.QueryOperatorEnvClassResponse{}
	if _, found, err := src.OperatorEnvClass(ctx, "w2", model); err != nil || found {
		t.Fatalf("undeclared: found %v err %v", found, err)
	}

	q.pauses = &taskv1.QueryV1DispatchPausesResponse{Pauses: []*taskv1.V1DispatchPauseEntryV1{
		{ModelId: model, EnvClassId: "integ-cpu", Reason: 1, SinceHeight: 251, PauseSeq: 1},
		{ModelId: model, EnvClassId: "integ-cpu", Reason: 2, SinceHeight: 260, PauseSeq: 2},
	}}
	rows, err := src.ModelEnvPauses(ctx)
	if err != nil || len(rows) != 2 || rows[0].Class != "integ-cpu" || rows[0].Reason != 1 || rows[0].Height != 251 ||
		rows[1].Reason != 2 || rows[1].Height != 260 || !bytes.Equal(rows[0].ModelID, model) {
		t.Fatalf("pauses: %+v %v", rows, err)
	}
	// A list cut at the chain's row bound must not replace the set (it could lift a pause).
	q.pauses.Truncated = true
	if _, err := src.ModelEnvPauses(ctx); err == nil {
		t.Fatal("a truncated pause list was used")
	}

	// Before CHAINFIX1 the queries are unimplemented: ErrEnvQueryUnsupported, the old behaviour.
	q.err = connect.NewError(connect.CodeUnimplemented, errors.New("unknown method"))
	if _, _, err := src.OperatorEnvClass(ctx, "w1", model); !errors.Is(err, ErrEnvQueryUnsupported) {
		t.Fatalf("unimplemented class query: %v", err)
	}
	if _, err := src.ModelEnvPauses(ctx); !errors.Is(err, ErrEnvQueryUnsupported) {
		t.Fatalf("unimplemented pause query: %v", err)
	}
}
