package v1receipt

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/TrueOpen/nexus/internal/kv"
)

// PauseSet is the set of (model, environment class) pairs the chain paused new dispatch of
// (EventModelEnvDispatchPaused / Resumed, C3), kept in Pebble so a restart resumes with it, and
// read by the dispatcher's walk with one atomic load (dispatcher.V1PauseGate).
//
// The chain refuses the record of an order whose earliest_submit_height lies past
// H_cut + pause_propagation_grace_blocks, H_cut being the height the pause began; an order issued
// up to there is still admitted. A pair can be paused for two causes at once (reference backlog,
// lost coverage), each lifted by its own event, so the entries are kept per cause.
type PauseSet struct {
	mu    sync.Mutex
	rows  map[string]pauseRow // key: model|class|reason
	snap  atomic.Pointer[pauseSnapshot]
	grace atomic.Uint64
	// envOf names a Worker's environment class; unknownPausesModel decides for a Worker whose
	// class is not known.
	envOf              func(operator string) (string, bool)
	unknownPausesModel bool
}

type pauseRow struct {
	ModelID string `json:"model_id"`
	Class   string `json:"env_class_id"`
	Reason  uint32 `json:"reason"`
	Height  uint64 `json:"height"`
}

// pauseSnapshot: model hex -> class -> earliest cut height among its active causes.
type pauseSnapshot struct{ byModel map[string]map[string]uint64 }

// NewPauseSet returns an empty set.
func NewPauseSet(envOf func(string) (string, bool), unknownPausesModel bool) *PauseSet {
	if envOf == nil {
		envOf = func(string) (string, bool) { return "", false }
	}
	return &PauseSet{rows: make(map[string]pauseRow), envOf: envOf, unknownPausesModel: unknownPausesModel}
}

// SetGrace sets pause_propagation_grace_blocks.
func (p *PauseSet) SetGrace(blocks uint64) { p.grace.Store(blocks) }

// Paused implements dispatcher.V1PauseGate.
func (p *PauseSet) Paused(modelHex, operator string, earliestSubmitHeight uint64) bool {
	snap := p.snap.Load()
	if snap == nil || len(snap.byModel) == 0 {
		return false
	}
	classes := snap.byModel[strings.ToLower(modelHex)]
	if len(classes) == 0 {
		return false
	}
	grace := p.grace.Load()
	refused := func(cut uint64) bool { return earliestSubmitHeight > cut+grace }
	if class, known := p.envOf(operator); known {
		cut, paused := classes[class]
		return paused && refused(cut)
	}
	if !p.unknownPausesModel {
		return false
	}
	for _, cut := range classes {
		if refused(cut) {
			return true
		}
	}
	return false
}

// Active lists the paused pairs as "model|class" (diagnostics, tests).
func (p *PauseSet) Active() []string {
	snap := p.snap.Load()
	if snap == nil {
		return nil
	}
	var out []string
	for m, classes := range snap.byModel {
		for c := range classes {
			out = append(out, m+"|"+c)
		}
	}
	return out
}

func pauseKey(model, class string, reason uint32) string {
	return fmt.Sprintf("%s|%s|%d", model, class, reason)
}

// apply records a pause or a resume and returns the op that persists it. Idempotent.
func (p *PauseSet) apply(modelID []byte, class string, reason uint32, height uint64, paused bool) (kv.WriteOp, bool) {
	model := hex.EncodeToString(modelID)
	key := pauseKey(model, class, reason)
	p.mu.Lock()
	defer p.mu.Unlock()
	var op kv.WriteOp
	if paused {
		if old, ok := p.rows[key]; ok && old.Height <= height {
			return kv.WriteOp{}, false
		}
		row := pauseRow{ModelID: model, Class: class, Reason: reason, Height: height}
		raw, _ := json.Marshal(row)
		p.rows[key] = row
		op = kv.WriteOp{NS: NSPause, Key: key, Val: raw}
	} else {
		if _, ok := p.rows[key]; !ok {
			return kv.WriteOp{}, false
		}
		delete(p.rows, key)
		op = del(NSPause, key)
	}
	p.publishLocked()
	return op, true
}

func (p *PauseSet) load(store kv.Store) error {
	rows, err := loadAll[pauseRow](store, NSPause)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, r := range rows {
		p.rows[k] = *r
	}
	p.publishLocked()
	return nil
}

func (p *PauseSet) publishLocked() {
	snap := &pauseSnapshot{byModel: make(map[string]map[string]uint64)}
	for _, r := range p.rows {
		classes := snap.byModel[r.ModelID]
		if classes == nil {
			classes = make(map[string]uint64)
			snap.byModel[r.ModelID] = classes
		}
		if cut, ok := classes[r.Class]; !ok || r.Height < cut {
			classes[r.Class] = r.Height
		}
	}
	p.snap.Store(snap)
}
