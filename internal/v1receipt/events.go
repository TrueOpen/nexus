package v1receipt

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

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
// billing anomaly the task counted in the Worker x model window. The tracker is in memory, so a
// write-back lost to a crash loses nothing it held. The task's FSM follows the chain at once.
func (s *Service) onAuditConcluded(_ context.Context, ev v1events.Event) ([]kv.WriteOp, error) {
	m, ok := ev.Msg.(*taskv1.EventTaskAuditConcluded)
	if !ok {
		s.log.Warn("EventTaskAuditConcluded undecodable; skipped", "err", ev.DecodeErr)
		return nil, nil
	}
	taskID := hex.EncodeToString(m.GetTaskId())
	worker, conclusion, height := m.GetWorker(), m.GetConclusion(), ev.Position.Height
	s.do(func(ctx context.Context) {
		s.d.Coord.V1RequestTaskReconcile(taskID, "V1 audit concluded")
		if s.d.Tracker == nil {
			return
		}
		model, ok := s.d.Coord.V1TaskModel(taskID)
		if !ok {
			qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			facts, err := s.d.Chain.Task(qctx, taskID)
			cancel()
			if err != nil {
				s.log.Debug("audit conclusion: task model unreadable; no write-back", "task_id", taskID, "err", err)
				return
			}
			model = facts.ModelID
		}
		// The tracker keys tasks in the IngressAPI spelling the D5 outcomes carry (0x + hex).
		// billingMismatchConfirmed stays false: the event does not say why a task was rejected.
		s.d.Tracker.OnAuditConcluded(model, worker, hash32text.FromInternal(taskID), conclusion, false, height)
		s.bump(func(st *Stats) { st.Retractions++ })
	})
	return nil, nil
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

// onReceiptAccepted is the event trigger of an attestation debt: a receipt of a task this Builder
// holds the order of landed on chain without going through this outbox (the Worker's slow
// channel). A receipt still in the outbox or done is left to it; the debt is checked against the
// chain (membership, V1 mode, attestation) before anything is sent.
func (s *Service) onReceiptAccepted(ctx context.Context, ev v1events.Event) ([]kv.WriteOp, error) {
	m, ok := ev.Msg.(*taskv1.EventInferReceiptAccepted)
	if !ok {
		return nil, nil
	}
	taskID := hex.EncodeToString(m.GetTaskId())
	sessionID, err := s.d.Coord.SessionForTask(ctx, taskID)
	if err != nil || sessionID == "" {
		return nil, nil // not a task this Builder holds the order of
	}
	primary := s.d.Coord.V1DispatchedHere(taskID)
	return s.openDebt(taskID, sessionID, m.GetWorker(), "", 0, primary, ev.Position.Height, "event", false), nil
}
