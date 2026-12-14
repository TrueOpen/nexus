package coordinator

import (
	"context"
	"errors"
	"testing"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

type fakeFrozen struct {
	params map[string]*taskv1.TaskParamsV1
	calls  int
}

func (f *fakeFrozen) QueryTaskFrozenParams(_ context.Context, taskID string) (*taskv1.TaskParamsV1, error) {
	f.calls++
	p, ok := f.params[taskID]
	if !ok {
		return nil, errors.New("not found")
	}
	return p, nil
}

func v1Params(schema uint32, enabled bool) *taskv1.TaskParamsV1 {
	return &taskv1.TaskParamsV1{SchemaVersion: schema, Verification: &taskv1.VerificationParamsV1{V1ProtocolEnabled: enabled}}
}

func TestV1ModeOfParamsFollowsTheChainRule(t *testing.T) {
	for _, tc := range []struct {
		p    *taskv1.TaskParamsV1
		want bool
	}{
		{nil, false},
		{v1Params(2, true), false},
		{v1Params(3, false), false},
		{v1Params(3, true), true},
		{v1Params(4, true), true},
		{&taskv1.TaskParamsV1{SchemaVersion: 3}, false},
	} {
		if got := V1ModeOfParams(tc.p); got != tc.want {
			t.Fatalf("V1ModeOfParams(%v) = %v, want %v", tc.p, got, tc.want)
		}
	}
}

func TestCoordinatorV1ModeCachesFrozenAnswersAndNeverGuesses(t *testing.T) {
	c := &Coordinator{}
	if _, err := c.V1Mode(context.Background(), "t1"); !errors.Is(err, ErrV1ModeUnknown) {
		t.Fatalf("no source: err = %v", err)
	}
	src := &fakeFrozen{params: map[string]*taskv1.TaskParamsV1{"v1": v1Params(3, true), "old": v1Params(2, false)}}
	c.SetV1ModeSource(src)
	for i := 0; i < 3; i++ {
		if v, err := c.V1Mode(context.Background(), "v1"); err != nil || !v {
			t.Fatalf("v1 task: %v %v", v, err)
		}
		if v, err := c.V1Mode(context.Background(), "old"); err != nil || v {
			t.Fatalf("pre-V1 task: %v %v", v, err)
		}
	}
	if src.calls != 2 {
		t.Fatalf("frozen params read %d times, want 2 (cached)", src.calls)
	}
	if _, err := c.V1Mode(context.Background(), "gone"); err == nil {
		t.Fatal("read failure answered")
	}
	if _, err := c.V1Mode(context.Background(), "gone"); err == nil || src.calls != 4 {
		t.Fatal("read failure cached")
	}
}

type forceSet map[string]bool

func (f forceSet) ShouldForce(taskID string) bool { return f[taskID] }

func TestForceAuditDefaultsToFalse(t *testing.T) {
	c := &Coordinator{}
	if c.ForceAudit().ShouldForce("t") {
		t.Fatal("empty force set forced a task")
	}
	c.ForceAudit().Add(forceSet{"probe": true})
	c.ForceAudit().Add(forceSet{"ops": true})
	if !c.ForceAudit().ShouldForce("probe") || !c.ForceAudit().ShouldForce("ops") || c.ForceAudit().ShouldForce("t") {
		t.Fatal("force set is not the OR of its sources")
	}
}
