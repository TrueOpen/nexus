package billingcheck

import (
	"sync"

	"github.com/TrueOpen/wire/dispatch"
)

// maxFedTasks bounds the per-task memory of the outcome feeder.
const maxFedTasks = 65_536

// OutcomeFeeder turns the D5 Service's outcome stream into C6 §3.3 window samples. A task's
// outcome can be re-derived several times (Worker metadata, receipt, finalized token commitment),
// so a task enters the window once; a later SUSPECTED_MISMATCH for a task first sampled as clean
// adds that suspicion once more (it only grows the denominator by one, never double-counts K), and
// a later VERIFIED for a task sampled as suspected takes the anomaly back.
type OutcomeFeeder struct {
	tracker *AnomalyTracker
	// Resolve returns the Worker operator, the model id (hex, the dispatcher's form) and the chain
	// head for a task; ok false skips the sample (the task is not one this Builder dispatched).
	resolve func(sessionID, taskID string) (worker, modelID string, height uint64, ok bool)

	mu    sync.Mutex
	seen  map[string]bool // task id -> sampled as SUSPECTED_MISMATCH
	order []string
}

// NewOutcomeFeeder returns a feeder over tracker; resolve supplies the Worker, model and height.
func NewOutcomeFeeder(tracker *AnomalyTracker, resolve func(sessionID, taskID string) (string, string, uint64, bool)) *OutcomeFeeder {
	return &OutcomeFeeder{tracker: tracker, resolve: resolve, seen: make(map[string]bool)}
}

// Observe is the SubscribeOutcomes callback.
func (f *OutcomeFeeder) Observe(o TaskBillingOutcome) {
	if f == nil || f.tracker == nil || f.resolve == nil {
		return
	}
	suspected := o.BillingStatus == dispatch.BillingCheckStatusPending && o.BillingAnomalyClass == dispatch.BillingAnomalySuspectedMismatch
	// Re-derived as VERIFIED or as RULE_UNCOVERED, a suspicion no longer stands (round 2 audit 6,
	// round 3 new 5).
	cleared := o.BillingStatus == dispatch.BillingCheckStatusVerified ||
		(o.BillingStatus == dispatch.BillingCheckStatusPending && o.BillingAnomalyClass == dispatch.BillingAnomalyRuleUncovered)
	f.mu.Lock()
	prevSuspected, seen := f.seen[o.TaskID]
	if seen && prevSuspected && cleared {
		// Take the anomaly back.
		f.seen[o.TaskID] = false
		f.mu.Unlock()
		if worker, modelID, height, ok := f.resolve(o.SessionID, o.TaskID); ok {
			f.tracker.RetractAnomaly(modelID, worker, o.TaskID, height)
		}
		return
	}
	if seen && (prevSuspected || !suspected) {
		f.mu.Unlock()
		return
	}
	if !seen {
		f.order = append(f.order, o.TaskID)
		if len(f.order) > maxFedTasks {
			delete(f.seen, f.order[0])
			f.order = f.order[1:]
		}
	}
	f.seen[o.TaskID] = suspected
	f.mu.Unlock()
	worker, modelID, height, ok := f.resolve(o.SessionID, o.TaskID)
	if !ok {
		return
	}
	f.tracker.RecordOrder(AnomalySampleFromOutcome(o, worker, modelID, height))
}
