package v1receipt

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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
	// envCache holds the chain's environment class per (Worker, model) read through EnvSource
	// ("operator|model hex" -> envEntry); envReq queues the misses for the debt loop to read.
	envCache sync.Map
	envReq   chan string
	// chainClasses: the chain serves OperatorEnvClass (CHAINFIX1). A Worker whose class is still
	// being read is then held back from a paused model until the read lands, whatever
	// unknownPausesModel says: that switch is for a class nothing can tell (real chain, run 3: after
	// a restart in a pause the first walk dispatched before its class read finished).
	chainClasses atomic.Bool

	mu   sync.Mutex
	rows map[string]pauseRow // key: model|class|reason
	// resumedAt keeps the height of the last resume event per key, so a chain list read before
	// that resume does not bring the pause back (audit round 2 N3).
	resumedAt map[string]uint64
	snap      atomic.Pointer[pauseSnapshot]
	grace     atomic.Uint64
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
	return &PauseSet{rows: make(map[string]pauseRow), resumedAt: make(map[string]uint64), envOf: envOf, unknownPausesModel: unknownPausesModel,
		envReq: make(chan string, 1024)}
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
	class, known := p.envOf(operator)
	pending := false
	if !known {
		var cached bool
		class, known, cached = p.cachedEnv(operator, strings.ToLower(modelHex))
		pending = !cached && p.chainClasses.Load()
	}
	if known {
		cut, paused := classes[class]
		return paused && refused(cut)
	}
	if !p.unknownPausesModel && !pending {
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
		if height > p.resumedAt[key] {
			p.resumedAt[key] = height
		}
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

// ---- The chain's environment classes and pauses (CHAINFIX1 queries; audit round 1 #8) ----

// EnvSource reads what the chain holds about environment classes: the class a Worker declared for
// a model (MsgDeclareOperatorEnvClass carries the model) and the (model, class) pairs paused now.
type EnvSource interface {
	OperatorEnvClass(ctx context.Context, operator string, modelID []byte) (class string, found bool, err error)
	// ModelEnvPauses returns the pauses in force and the height the chain read them at.
	ModelEnvPauses(ctx context.Context) ([]PauseRow, uint64, error)
}

// PauseRow is one paused (model, class) pair with its cause and cut height.
type PauseRow struct {
	ModelID []byte
	Class   string
	Reason  uint32
	Height  uint64
}

// ErrEnvQueryUnsupported: the chain does not serve the environment class queries yet.
var ErrEnvQueryUnsupported = errors.New("the chain does not serve the environment class queries (CHAINFIX1)")

// envRefresh is how long a cached class is trusted before it is read again.
const envRefresh = 10 * time.Minute

type envEntry struct {
	class string
	found bool
	at    time.Time
}

// cachedEnv answers from the cache; a miss or a stale entry is queued for a read (never blocks).
// cached is false when no answer has been read yet.
func (p *PauseSet) cachedEnv(operator, model string) (class string, found, cached bool) {
	key := operator + "|" + model
	if v, ok := p.envCache.Load(key); ok {
		e := v.(envEntry)
		if time.Since(e.at) > envRefresh {
			p.requestEnv(key)
		}
		return e.class, e.found, true
	}
	p.requestEnv(key)
	return "", false, false
}

func (p *PauseSet) requestEnv(key string) {
	select {
	case p.envReq <- key:
	default:
	}
}

// replaceFromChain makes the set the chain's pauses read at height at, merged with what the event
// bus wrote after that read (audit round 2 N3): a pause that began after at is kept, and a pause the
// chain listed that a later event lifted stays lifted. It returns the ops that persist the set.
func (p *PauseSet) replaceFromChain(rows []PauseRow, at uint64) []kv.WriteOp {
	p.mu.Lock()
	defer p.mu.Unlock()
	next := make(map[string]pauseRow, len(rows))
	for k, row := range p.rows {
		if row.Height > at {
			next[k] = row // began after the chain's read
		}
	}
	for _, r := range rows {
		row := pauseRow{ModelID: hex.EncodeToString(r.ModelID), Class: r.Class, Reason: r.Reason, Height: r.Height}
		key := pauseKey(row.ModelID, row.Class, row.Reason)
		if p.resumedAt[key] > at {
			continue // lifted after the chain's read
		}
		if _, newer := next[key]; !newer {
			next[key] = row
		}
	}
	var ops []kv.WriteOp
	for k := range p.rows {
		if _, ok := next[k]; !ok {
			ops = append(ops, del(NSPause, k))
		}
	}
	for k, row := range next {
		raw, _ := json.Marshal(row)
		ops = append(ops, kv.WriteOp{NS: NSPause, Key: k, Val: raw})
	}
	p.rows = next
	for k, h := range p.resumedAt {
		if h <= at {
			delete(p.resumedAt, k) // the chain's list already reflects it
		}
	}
	p.publishLocked()
	return ops
}

// resolveEnvClasses reads up to 32 queued (Worker, model) classes from the chain (debt loop).
func (s *Service) resolveEnvClasses(ctx context.Context) {
	p := s.d.Pauses
	if p == nil || s.d.Envs == nil {
		return
	}
	for i := 0; i < 32; i++ {
		var key string
		select {
		case key = <-p.envReq:
		default:
			return
		}
		operator, model, ok := strings.Cut(key, "|")
		modelID, err := hex.DecodeString(model)
		if !ok || err != nil {
			continue
		}
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		class, found, err := s.d.Envs.OperatorEnvClass(qctx, operator, modelID)
		cancel()
		if errors.Is(err, ErrEnvQueryUnsupported) {
			p.chainClasses.Store(false)
			continue
		}
		if err != nil {
			continue // unknown stays unknown: the conservative answer
		}
		p.chainClasses.Store(true)
		p.envCache.Store(key, envEntry{class: class, found: found, at: time.Now()})
	}
}

// syncPausesFromChain replaces the event-fed pauses with the chain's current list (at start, and
// every pauseResync): a fresh data directory, or a bus that started after a pause, still knows it.
func (s *Service) syncPausesFromChain(ctx context.Context) {
	if s.d.Pauses == nil || s.d.Envs == nil {
		return
	}
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	rows, at, err := s.d.Envs.ModelEnvPauses(qctx)
	cancel()
	if err != nil {
		if !errors.Is(err, ErrEnvQueryUnsupported) {
			s.log.Warn("current dispatch pauses unreadable; keeping the event-fed set", "err", err)
		}
		return
	}
	// The chain serves the CHAINFIX1 queries: hold Workers whose class is still being read.
	s.d.Pauses.chainClasses.Store(true)
	if err := s.d.Store.WriteBatch(s.d.Pauses.replaceFromChain(rows, at)...); err != nil {
		s.log.Warn("dispatch pauses from the chain not stored", "err", err)
	}
	s.log.Info("dispatch pauses synced from the chain", "paused_pairs", len(rows))
}

// pauseResync is how often the pauses are re-read from the chain.
const pauseResync = 10 * time.Minute

// UnsupportedEnvSource is the EnvSource until the chain serves the CHAINFIX1 queries.
type UnsupportedEnvSource struct{}

// OperatorEnvClass implements EnvSource.
func (UnsupportedEnvSource) OperatorEnvClass(context.Context, string, []byte) (string, bool, error) {
	return "", false, ErrEnvQueryUnsupported
}

// ModelEnvPauses implements EnvSource.
func (UnsupportedEnvSource) ModelEnvPauses(context.Context) ([]PauseRow, uint64, error) {
	return nil, 0, ErrEnvQueryUnsupported
}
