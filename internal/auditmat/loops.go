package auditmat

import (
	"bytes"
	"context"
	"encoding/hex"
	"time"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/c4heartbeat"
)

// Attester sends the Builder's material transactions with its account signer.
type Attester interface {
	Address() string
	SendAttest(ctx context.Context, msg *taskv1.MsgBatchAttestMaterialReceipts) error
	SendDispute(ctx context.Context, msg *taskv1.MsgResolveMaterialDispute) error
}

// Loop limits.
const (
	OutboxBatchMax    = 256
	OutboxPeriod      = 200 * time.Millisecond
	OutboxResendAfter = 10 // blocks without a lock on chain before a resend
	CleanupPerPass    = 64
	// DefaultLifecycleCap is max_audit_lifecycle_blocks' recommended value,
	// used when the chain parameter cannot be read.
	DefaultLifecycleCap = 195000
)

// FlushOutbox sends one batch of pending receipts and drops the entries the
// chain shows locked (or no longer awaiting). It returns the number sent.
func (s *Service) FlushOutbox(ctx context.Context, tx Attester) (int, error) {
	entries, err := s.store.Outbox(0)
	if err != nil || len(entries) == 0 {
		return 0, err
	}
	head, err := s.chain.LatestHeight(ctx)
	if err != nil {
		return 0, err
	}
	msg := &taskv1.MsgBatchAttestMaterialReceipts{SubmitterAddress: tx.Address()}
	var sent []OutboxEntry
	for _, e := range entries {
		id, _ := hex.DecodeString(e.TaskID)
		view, err := s.chain.AuditMaterial(ctx, id)
		if err != nil {
			continue
		}
		if s.outboxDone(view, e) {
			if err := s.store.DeleteOutbox(e.Seq); err != nil {
				return len(sent), err
			}
			continue
		}
		if e.LastSentHeight != 0 && head < e.LastSentHeight+OutboxResendAfter {
			continue
		}
		hash, _ := hex.DecodeString(e.BundleHash)
		fp, _ := hex.DecodeString(e.KeyFingerprint)
		msg.Items = append(msg.Items, &taskv1.MaterialReceiptAttestationV1{
			TaskId: id, MaterialBundleHash: hash, MaterialSizeBytes: e.SizeBytes, LockedAtHeight: e.LockedAtHeight,
			IsReupload: e.IsReupload, AuditKeyFingerprint: fp,
		})
		sent = append(sent, e)
		if len(msg.Items) >= OutboxBatchMax {
			break
		}
	}
	if len(msg.Items) == 0 {
		return 0, nil
	}
	if err := tx.SendAttest(ctx, msg); err != nil {
		return 0, err
	}
	for _, e := range sent {
		e.LastSentHeight = head
		if err := s.store.UpdateOutbox(e); err != nil {
			return len(sent), err
		}
	}
	return len(sent), nil
}

// outboxDone reports whether the chain no longer needs the entry: the
// material is locked with the entry's bundle (by this batch or by the
// Worker's self-rescue), or the audit no longer awaits it.
func (s *Service) outboxDone(view *taskv1.V1AuditMaterialViewV1, e OutboxEntry) bool {
	if !view.GetAuditKnown() || view.GetConclusion() != taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED {
		return true
	}
	lock := view.GetMaterial()
	if lock.GetPhase() == taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED || lock.GetPhase() == taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_CLOSED {
		hash, _ := hex.DecodeString(e.BundleHash)
		return bytes.Equal(lock.GetBundleHash(), hash) || lock.GetPhase() == taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_CLOSED
	}
	return !phaseAwaits(view, e.IsReupload)
}

// OldestOutboxPending is the age of the oldest pending receipt.
func (s *Service) OldestOutboxPending(now time.Time) time.Duration {
	entries, err := s.store.Outbox(1)
	if err != nil {
		return time.Hour // an unreadable WAL is a failed gate
	}
	if len(entries) == 0 {
		return 0
	}
	return now.Sub(time.UnixMilli(entries[0].EnqueuedUnixMs))
}

// Cleanup removes the material of concluded audits, and of audits past
// draw_height + lifecycleCap, at most CleanupPerPass per call: the key is
// zeroed, the locked version deleted with bypass and the record dropped.
func (s *Service) Cleanup(ctx context.Context, lifecycleCap uint64) (int, error) {
	if lifecycleCap == 0 {
		lifecycleCap = DefaultLifecycleCap
	}
	records, err := s.store.Records()
	if err != nil {
		return 0, err
	}
	head, err := s.chain.LatestHeight(ctx)
	if err != nil {
		return 0, err
	}
	done := 0
	for _, rec := range records {
		if done >= CleanupPerPass {
			break
		}
		id, _ := hex.DecodeString(rec.TaskID)
		view, err := s.chain.AuditMaterial(ctx, id)
		if err != nil {
			continue // unknown: keep the material
		}
		concluded := view.GetConclusion() != taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED
		capped := view.GetDrawHeight() != 0 && head > view.GetDrawHeight()+lifecycleCap
		replaced := view.GetMaterialKnown() && view.GetMaterial().GetPhase() == taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED &&
			hex.EncodeToString(view.GetMaterial().GetBundleHash()) != rec.BundleHash
		if !concluded && !capped && !replaced {
			continue
		}
		if err := s.ForgetTask(ctx, rec); err != nil {
			s.log.Warn("audit material cleanup failed; retrying later", "task", rec.TaskID, "error", err)
			continue
		}
		done++
	}
	return done, nil
}

// ProbeDCs runs one read/write probe per data center.
func (s *Service) ProbeDCs(ctx context.Context) {
	for _, dc := range s.dcs {
		if err := dc.S3.Probe(ctx, c4heartbeat.ProbeFreshness); err != nil {
			s.log.Warn("audit bucket probe failed", "dc", dc.ID, "error", err)
			continue
		}
		s.mu.Lock()
		s.dcHealthy[dc.ID] = s.cfg.Now()
		s.mu.Unlock()
	}
}

// DCProbeHealthy implements c4heartbeat.Health: at least one data center
// passed a probe within the last two probe periods.
func (s *Service) DCProbeHealthy(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.dcHealthy {
		if now.Sub(t) <= 2*c4heartbeat.ProbeFreshness {
			return true
		}
	}
	return false
}

// Confirm implements c4heartbeat.Health.
func (s *Service) Confirm(head uint64, now time.Time) c4heartbeat.WindowStats {
	return s.monitor.Stats(head, now)
}

// Run drives the outbox (every 200 ms) and the cleanup (every 5 s); the DC
// probes (every 3 s) run on their own goroutine so that a slow data center
// never delays the outbox.
func (s *Service) Run(ctx context.Context, tx Attester, lifecycleCap func(context.Context) uint64) {
	go func() {
		probe := time.NewTicker(c4heartbeat.ProbeFreshness)
		defer probe.Stop()
		s.ProbeDCs(ctx)
		for {
			select {
			case <-ctx.Done():
				return
			case <-probe.C:
				s.ProbeDCs(ctx)
			}
		}
	}()
	outbox := time.NewTicker(OutboxPeriod)
	cleanup := time.NewTicker(5 * time.Second)
	defer outbox.Stop()
	defer cleanup.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-outbox.C:
			if _, err := s.FlushOutbox(ctx, tx); err != nil {
				s.log.Warn("audit receipt outbox", "error", err)
			}
		case <-cleanup.C:
			if _, err := s.Cleanup(ctx, lifecycleCap(ctx)); err != nil {
				s.log.Warn("audit material cleanup", "error", err)
			}
		}
	}
}

// ResolveDispute rechecks a reported task and submits the ruling.
func (s *Service) ResolveDispute(ctx context.Context, tx Attester, taskID []byte, reporter string) (Ruling, error) {
	r, err := s.Recheck(ctx, taskID)
	if err != nil {
		return r, err
	}
	return r, tx.SendDispute(ctx, r.ToMsg(taskID, reporter, tx.Address()))
}
