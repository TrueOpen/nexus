package coordinator

import (
	"context"
	"errors"
	"sync"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// TaskParamsSchemaVersionV3 is the first parameter schema that carries the V1 protocol (node
// x/task/types TaskParamsSchemaVersionV3).
const TaskParamsSchemaVersionV3 = 3

// V1ModeOfParams reports whether a task with these frozen parameters runs under the V1
// protocol, exactly as the chain decides it (node x/task/keeper v1TaskEnabled): parameter
// schema 3 or later and verification.v1_protocol_enabled. Current chain parameters must never
// stand in for a task's frozen ones.
func V1ModeOfParams(p *taskv1.TaskParamsV1) bool {
	return p != nil && p.GetSchemaVersion() >= TaskParamsSchemaVersionV3 && p.GetVerification().GetV1ProtocolEnabled()
}

// TaskFrozenParamsSource reads a task's frozen parameters (chaincli.TaskFrozenParamsReader).
type TaskFrozenParamsSource interface {
	QueryTaskFrozenParams(ctx context.Context, taskID string) (*taskv1.TaskParamsV1, error)
}

// ErrV1ModeUnknown is returned by V1Mode when no frozen parameter source is wired.
var ErrV1ModeUnknown = errors.New("coordinator: V1 mode unknown: no task frozen parameter source")

// ForceAuditSource tells whether a task must carry the forced-audit mark (ops_force_audit) on its
// V1 receipt. Package A asks it when it builds a receipt; package D (probe orders) and the
// operator's manual forced audits register into the coordinator's ForceAuditSet. It is called on
// the receipt path: it must answer from memory, without I/O.
type ForceAuditSource interface {
	ShouldForce(taskID string) bool
}

// ForceAuditSet is the coordinator's forced-audit source: the OR of the sources added to it.
// Empty, it forces nothing.
type ForceAuditSet struct {
	mu      sync.RWMutex
	sources []ForceAuditSource
}

// Add registers a source.
func (s *ForceAuditSet) Add(src ForceAuditSource) {
	if src == nil {
		return
	}
	s.mu.Lock()
	s.sources = append(s.sources, src)
	s.mu.Unlock()
}

// ShouldForce is true when any registered source forces the task; false when none is registered.
func (s *ForceAuditSet) ShouldForce(taskID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, src := range s.sources {
		if src.ShouldForce(taskID) {
			return true
		}
	}
	return false
}

// v1ModeCacheMax bounds the per-task V1 mode cache. Frozen parameters never change for a task, so
// an entry never goes stale; the bound only caps memory (the oldest entries go first).
const v1ModeCacheMax = 1 << 16

type v1Hooks struct {
	mu     sync.Mutex
	source TaskFrozenParamsSource
	cache  map[string]bool
	order  []string
	force  ForceAuditSet
	// receipts is the package A outbox (v1_receipts.go); nil keeps the pre-V1 receipt path.
	receipts V1ReceiptSink
}

// SetV1ModeSource wires the frozen parameter reader V1Mode uses. Call before Start.
func (c *Coordinator) SetV1ModeSource(src TaskFrozenParamsSource) {
	c.v1.mu.Lock()
	c.v1.source = src
	c.v1.mu.Unlock()
}

// V1Mode reports whether the task runs under the V1 protocol, by its frozen parameters
// (V1ModeOfParams). The answer is cached per task. A read failure is returned and not cached:
// the caller must not guess (a V1 task sent down a pre-V1 path costs an honest Worker its slow
// channel quota, dev/V1_OFFCHAIN_WIRING_PLAN.md section 0 item 1).
func (c *Coordinator) V1Mode(ctx context.Context, taskID string) (bool, error) {
	c.v1.mu.Lock()
	if v, ok := c.v1.cache[taskID]; ok {
		c.v1.mu.Unlock()
		return v, nil
	}
	src := c.v1.source
	c.v1.mu.Unlock()
	if src == nil {
		return false, ErrV1ModeUnknown
	}
	params, err := src.QueryTaskFrozenParams(ctx, taskID)
	if err != nil {
		return false, err
	}
	v := V1ModeOfParams(params)
	c.v1.mu.Lock()
	if c.v1.cache == nil {
		c.v1.cache = make(map[string]bool)
	}
	if _, ok := c.v1.cache[taskID]; !ok {
		if len(c.v1.order) >= v1ModeCacheMax {
			delete(c.v1.cache, c.v1.order[0])
			c.v1.order = c.v1.order[1:]
		}
		c.v1.order = append(c.v1.order, taskID)
	}
	c.v1.cache[taskID] = v
	c.v1.mu.Unlock()
	return v, nil
}

// ForceAudit is the coordinator's forced-audit source. It forces nothing until a source is added
// (ForceAuditSet.Add).
func (c *Coordinator) ForceAudit() *ForceAuditSet { return &c.v1.force }
