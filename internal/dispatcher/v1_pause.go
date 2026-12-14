package dispatcher

import "sync/atomic"

// V1 dispatch pauses (dev/V1_OFFCHAIN_WIRING_PLAN.md package A, item 7).
//
// While a (model, environment class) pair is paused for its reference backlog or lost coverage,
// the chain refuses a dispatch record of an order issued after H_cut + pause_propagation_grace
// (MODEL_ENV_BACKLOG_PAUSED / MODEL_ENV_UNCOVERED): the Worker would compute an order it is never
// paid for. Package A follows EventModelEnvDispatchPaused/Resumed and answers here; the walk asks
// once per candidate, with one atomic load when no gate is set.

// SkipV1EnvPaused is the skip label of a candidate whose (model, environment class) is paused.
const SkipV1EnvPaused = "v1_env_paused"

// V1PauseGate answers whether a Worker may be offered an order of a model now.
type V1PauseGate interface {
	// Paused must answer from memory, without I/O or blocking.
	Paused(modelHex, operator string, earliestSubmitHeight uint64) bool
}

type v1PauseGateBox struct{ g V1PauseGate }

// SetV1PauseGate installs the gate (package A). Safe at any time; nil removes it.
func (d *Dispatcher) SetV1PauseGate(g V1PauseGate) {
	if g == nil {
		d.v1Pause.Store(nil)
		return
	}
	d.v1Pause.Store(&v1PauseGateBox{g: g})
}

// v1Paused is the walk's one check.
func (d *Dispatcher) v1Paused(o *order, operator string) bool {
	box := d.v1Pause.Load()
	if box == nil || operator == "" {
		return false
	}
	return box.g.Paused(d.orderModelHex(o), operator, o.signed.GetOrder().GetEarliestSubmitHeight())
}

// v1PauseSlot is embedded in Dispatcher.
type v1PauseSlot = atomic.Pointer[v1PauseGateBox]
