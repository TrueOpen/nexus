package v1receipt

import (
	"context"
	"encoding/hex"
	"fmt"
	"sync"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/hash32text"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/v1events"
)

// Event names package A follows on the V1 event bus.
const (
	EventTaskAuditConcluded         = "task.v1.EventTaskAuditConcluded"
	EventTaskSampledForAudit        = "task.v1.EventTaskSampledForAudit"
	EventTaskUnselectedSettled      = "task.v1.EventTaskUnselectedSettled"
	EventModelEnvDispatchPaused     = "task.v1.EventModelEnvDispatchPaused"
	EventModelEnvDispatchResumed    = "task.v1.EventModelEnvDispatchResumed"
	EventBillingHoldExpiredRefunded = "task.v1.EventBillingHoldExpiredRefunded"
	EventInferReceiptAccepted       = "task.v1.EventInferReceiptAccepted"
)

// Register puts package A's handlers on the bus. Every handler returns at once: chain reads and
// coordinator calls go to the outbox loop (Service.do); state it must keep across a crash is
// returned as ops and committed with the bus cursor.
func (s *Service) Register(bus *v1events.Bus) error {
	for name, h := range map[string]v1events.Handler{
		EventTaskAuditConcluded:         s.onAuditConcluded,
		EventTaskSampledForAudit:        s.onSettlementStep,
		EventTaskUnselectedSettled:      s.onSettlementStep,
		EventModelEnvDispatchPaused:     s.onPause(true),
		EventModelEnvDispatchResumed:    s.onPause(false),
		EventBillingHoldExpiredRefunded: s.onHoldExpired,
		EventInferReceiptAccepted:       s.onReceiptAccepted,
	} {
		if err := bus.Register(name, h); err != nil {
			return fmt.Errorf("register %s: %w", name, err)
		}
	}
	return nil
}

// onAuditConcluded is the C6 write-back (plan package A item 6): a PASS conclusion takes back the
// billing anomaly the task counted in the Worker x model window. It runs inline (audit round 1
// #15): the tracker is in memory, the model of a task this Builder handled is known from memory
// (taskModels, filled when its receipt or debt was taken, or the coordinator), and a task this
// Builder did not handle has nothing in the tracker, so it is skipped without a chain read (#6).
// The task's FSM follows the chain at once.
func (s *Service) onAuditConcluded(_ context.Context, ev v1events.Event) ([]kv.WriteOp, error) {
	m, ok := ev.Msg.(*taskv1.EventTaskAuditConcluded)
	if !ok {
		s.log.Warn("EventTaskAuditConcluded undecodable; skipped", "err", ev.DecodeErr)
		return nil, nil
	}
	taskID := hex.EncodeToString(m.GetTaskId())
	s.do(func(context.Context) { s.d.Coord.V1RequestTaskReconcile(taskID, "V1 audit concluded") })
	if s.d.Tracker == nil {
		return nil, nil
	}
	model, ok := s.taskModel(taskID)
	if !ok {
		return nil, nil
	}
	// The tracker keys tasks in the IngressAPI spelling the D5 outcomes carry (0x + hex).
	// billingMismatchConfirmed stays false: the event does not say why a task was rejected.
	s.d.Tracker.OnAuditConcluded(model, m.GetWorker(), hash32text.FromInternal(taskID), m.GetConclusion(), false, ev.Position.Height)
	s.bump(func(st *Stats) { st.Retractions++ })
	return nil, nil
}

// taskModels remembers the model of the tasks this outbox handled (bounded, oldest out).
type taskModels struct {
	mu    sync.Mutex
	m     map[string]string
	order []string
}

const taskModelsMax = 1 << 16

func (t *taskModels) put(taskID, model string) {
	if model == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.m == nil {
		t.m = make(map[string]string)
	}
	if _, ok := t.m[taskID]; !ok {
		if len(t.order) >= taskModelsMax {
			delete(t.m, t.order[0])
			t.order = t.order[1:]
		}
		t.order = append(t.order, taskID)
	}
	t.m[taskID] = model
}

func (t *taskModels) get(taskID string) (string, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	m, ok := t.m[taskID]
	return m, ok
}

func (s *Service) taskModel(taskID string) (string, bool) {
	if m, ok := s.models.get(taskID); ok {
		return m, true
	}
	return s.d.Coord.V1TaskModel(taskID)
}

// onSettlementStep: a V1 task was drawn for audit or settled unselected; the FSM follows the chain
// at once instead of at the next periodic reconciliation.
func (s *Service) onSettlementStep(_ context.Context, ev v1events.Event) ([]kv.WriteOp, error) {
	var taskID []byte
	switch m := ev.Msg.(type) {
	case *taskv1.EventTaskSampledForAudit:
		taskID = m.GetTaskId()
	case *taskv1.EventTaskUnselectedSettled:
		taskID = m.GetTaskId()
	default:
		return nil, nil
	}
	id, name := hex.EncodeToString(taskID), ev.Name
	s.do(func(context.Context) { s.d.Coord.V1RequestTaskReconcile(id, name) })
	return nil, nil
}

func (s *Service) onPause(paused bool) v1events.Handler {
	return func(_ context.Context, ev v1events.Event) ([]kv.WriteOp, error) {
		if s.d.Pauses == nil {
			return nil, nil
		}
		var model []byte
		var class string
		var reason uint32
		var height uint64
		switch m := ev.Msg.(type) {
		case *taskv1.EventModelEnvDispatchPaused:
			model, class, reason, height = m.GetModelId(), m.GetEnvClassId(), m.GetReason(), m.GetHeight()
		case *taskv1.EventModelEnvDispatchResumed:
			model, class, reason, height = m.GetModelId(), m.GetEnvClassId(), m.GetReason(), m.GetHeight()
		default:
			s.log.Warn("dispatch pause event undecodable; skipped", "event", ev.Name, "err", ev.DecodeErr)
			return nil, nil
		}
		if height == 0 {
			height = ev.Position.Height
		}
		op, changed := s.d.Pauses.apply(model, class, reason, height, paused)
		if !changed {
			return nil, nil
		}
		if paused {
			s.bump(func(st *Stats) { st.Pauses++ })
		} else {
			s.bump(func(st *Stats) { st.Resumes++ })
		}
		s.log.Warn("V1 dispatch pause", "paused", paused, "model_id", hex.EncodeToString(model), "env_class_id", class,
			"reason", reason, "height", height)
		return []kv.WriteOp{op}, nil
	}
}

// onHoldExpired: a held settlement was refunded for a missing Task Builder check. For a task this
// Builder owed the check of, that is the failure the debt queue exists to prevent.
func (s *Service) onHoldExpired(_ context.Context, ev v1events.Event) ([]kv.WriteOp, error) {
	m, ok := ev.Msg.(*taskv1.EventBillingHoldExpiredRefunded)
	if !ok {
		return nil, nil
	}
	taskID := hex.EncodeToString(m.GetTaskId())
	s.mu.Lock()
	_, owed := s.debts[taskID]
	delete(s.debts, taskID)
	s.mu.Unlock()
	if !owed {
		return nil, nil
	}
	s.bump(func(st *Stats) { st.HoldsExpired++ })
	s.inc("hold_expired")
	s.log.Error("a settlement held for this Builder's billing check expired: refunded, the Worker is paid 0",
		"alert", "v1_billing_hold_expired", "task_id", taskID, "worker", m.GetWorker(), "hold_expire_height", m.GetHoldExpireHeight())
	return []kv.WriteOp{del(NSAttestDebt, taskID)}, nil
}

// onReceiptAccepted is the event trigger of an attestation debt: a receipt landed on chain without
// going through this outbox (the Worker's slow channel, or another Builder's batch). A receipt still
// in the outbox or done is left to it; the debt is checked against the chain (membership, V1 mode,
// attestation) before anything is sent, so a task this Builder is not a selected Task Builder of
// costs one cached membership read.
func (s *Service) onReceiptAccepted(ctx context.Context, ev v1events.Event) ([]kv.WriteOp, error) {
	m, ok := ev.Msg.(*taskv1.EventInferReceiptAccepted)
	if !ok {
		return nil, nil
	}
	taskID := hex.EncodeToString(m.GetTaskId())
	sessionID, err := s.d.Coord.SessionForTask(ctx, taskID)
	if err != nil || sessionID == "" {
		// Not an order this Builder holds (no sync of it reached here): it may still be one of the
		// task's selected Task Builders, the backup that attests when the dispatching one cannot
		// (plan package A item 10). The debt loop checks the membership on chain first and closes
		// the debt at once when this Builder is not selected.
		sessionID = ""
	}
	primary := sessionID != "" && s.d.Coord.V1DispatchedHere(taskID)
	return s.openDebt(taskID, sessionID, m.GetWorker(), "", 0, primary, ev.Position.Height, "event", false), nil
}
