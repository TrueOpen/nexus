package v1receipt

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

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

	q.pauses = &taskv1.QueryV1DispatchPausesResponse{Height: 300, Pauses: []*taskv1.V1DispatchPauseEntryV1{
		{ModelId: model, EnvClassId: "integ-cpu", Reason: 1, SinceHeight: 251, PauseSeq: 1},
		{ModelId: model, EnvClassId: "integ-cpu", Reason: 2, SinceHeight: 260, PauseSeq: 2},
	}}
	rows, at, err := src.ModelEnvPauses(ctx)
	if err != nil || at != 300 || len(rows) != 2 || rows[0].Class != "integ-cpu" || rows[0].Reason != 1 || rows[0].Height != 251 ||
		rows[1].Reason != 2 || rows[1].Height != 260 || !bytes.Equal(rows[0].ModelID, model) {
		t.Fatalf("pauses: %+v %v", rows, err)
	}
	// A list cut at the chain's row bound must not replace the set (it could lift a pause).
	q.pauses.Truncated = true
	if _, _, err := src.ModelEnvPauses(ctx); err == nil {
		t.Fatal("a truncated pause list was used")
	}

	// Before CHAINFIX1 the queries are unimplemented: ErrEnvQueryUnsupported, the old behaviour.
	q.err = connect.NewError(connect.CodeUnimplemented, errors.New("unknown method"))
	if _, _, err := src.OperatorEnvClass(ctx, "w1", model); !errors.Is(err, ErrEnvQueryUnsupported) {
		t.Fatalf("unimplemented class query: %v", err)
	}
	if _, _, err := src.ModelEnvPauses(ctx); !errors.Is(err, ErrEnvQueryUnsupported) {
		t.Fatalf("unimplemented pause query: %v", err)
	}
}

// TestAWorkerWhoseClassIsBeingReadIsHeldBackFromAPausedModel (real chain, run 3): with the chain
// serving OperatorEnvClass, a Worker whose class has not been read yet is not dispatched for a
// paused model, even with unknown_env_pauses_model off; once the class is read the gate is exact.
func TestAWorkerWhoseClassIsBeingReadIsHeldBackFromAPausedModel(t *testing.T) {
	model := bytes.Repeat([]byte{0xab}, 32)
	mhex := "abababababababababababababababababababababababababababababababab"
	p := NewPauseSet(nil, false)
	p.apply(model, "integ-cpu", 1, 100, true)
	// No chain class source: unknown_env_pauses_model off lets the unknown Worker through.
	if p.Paused(mhex, "w1", 200) {
		t.Fatal("unknown class without a chain source paused the Worker")
	}
	p.envCache.Delete("w1|" + mhex)
	p.chainClasses.Store(true)
	if !p.Paused(mhex, "w1", 200) {
		t.Fatal("a Worker whose class is being read went to a paused model")
	}
	p.envCache.Store("w1|"+mhex, envEntry{class: "integ-gpu", found: true, at: time.Now()})
	if p.Paused(mhex, "w1", 200) {
		t.Fatal("a Worker of another class is not paused")
	}
	p.envCache.Store("w1|"+mhex, envEntry{class: "integ-cpu", found: true, at: time.Now()})
	if !p.Paused(mhex, "w1", 200) {
		t.Fatal("a Worker of the paused class went through")
	}
	// Declared no class (read, not found): the configuration's choice applies again.
	p.envCache.Store("w1|"+mhex, envEntry{found: false, at: time.Now()})
	if p.Paused(mhex, "w1", 200) {
		t.Fatal("an undeclared Worker follows unknown_env_pauses_model")
	}
}

// TestAChainPauseListMergesWithNewerEvents (audit round 2 N3): the list the chain read at height at
// replaces what it covers; a pause that began after at, and a resume after at, both survive it.
func TestAChainPauseListMergesWithNewerEvents(t *testing.T) {
	model := bytes.Repeat([]byte{0xab}, 32)
	mhex := "abababababababababababababababababababababababababababababababab"
	p := NewPauseSet(func(op string) (string, bool) { return map[string]string{"wa": "a", "wb": "b", "wc": "c"}[op], true }, false)
	p.apply(model, "a", 1, 90, true)  // stale: the chain at 100 no longer lists it
	p.apply(model, "b", 1, 105, true) // began after the chain's read
	p.apply(model, "c", 1, 80, true)
	p.apply(model, "c", 1, 104, false) // lifted after the chain's read
	ops := p.replaceFromChain([]PauseRow{{ModelID: model, Class: "c", Reason: 1, Height: 80}}, 100)
	if len(ops) == 0 {
		t.Fatal("no ops")
	}
	if p.Paused(mhex, "wa", 1000) {
		t.Fatal("a pause the chain no longer lists was kept")
	}
	if !p.Paused(mhex, "wb", 1000) {
		t.Fatal("a pause newer than the chain's read was lost")
	}
	if p.Paused(mhex, "wc", 1000) {
		t.Fatal("a pause lifted after the chain's read came back")
	}
	// The next list, read after the resume, is taken as it is.
	p.replaceFromChain([]PauseRow{{ModelID: model, Class: "c", Reason: 1, Height: 200}}, 210)
	if !p.Paused(mhex, "wc", 1000) || p.Paused(mhex, "wb", 1000) {
		t.Fatal("a later list must be authoritative")
	}
}
