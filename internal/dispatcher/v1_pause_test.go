package dispatcher

import (
	"bytes"
	"encoding/hex"
	"testing"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

type fakePauseGate struct {
	model    string
	operator string
	from     uint64
	calls    int
}

func (g *fakePauseGate) Paused(model, operator string, esh uint64) bool {
	g.calls++
	return model == g.model && operator == g.operator && esh > g.from
}

// The walk's pause check: no gate costs nothing and pauses nothing; with a gate the order's model,
// the candidate and the order's earliest_submit_height decide.
func TestV1PauseGateIsAskedPerCandidate(t *testing.T) {
	modelID := bytes.Repeat([]byte{0xab}, 32)
	o := &order{signed: &taskv1.SignedOrderV2{Order: &taskv1.TaskOrderV3{ModelId: modelID, EarliestSubmitHeight: 50}}}
	d := &Dispatcher{}
	if d.v1Paused(o, "w1") {
		t.Fatal("no gate pauses nothing")
	}
	g := &fakePauseGate{model: hex.EncodeToString(modelID), operator: "w1", from: 40}
	d.SetV1PauseGate(g)
	if !d.v1Paused(o, "w1") || d.v1Paused(o, "w2") || d.v1Paused(o, "") {
		t.Fatal("gate answers by model, operator and earliest submit height")
	}
	g.from = 50
	if d.v1Paused(o, "w1") {
		t.Fatal("an order issued by H_cut + grace is admitted")
	}
	d.SetV1PauseGate(nil)
	if d.v1Paused(o, "w1") {
		t.Fatal("removed gate")
	}
}
