package auditmat

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/c4heartbeat"
	"github.com/TrueOpen/nexus/internal/s3lock"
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
	// StagingSweepBlocks: an unconfirmed staging object is deleted this many
	// blocks after its ticket (C4 §3.2 ⑤).
	StagingSweepBlocks = 240
	// ProbeFailuresMax consecutive failed probes (3 s apart, so 9 s) mark a
	// data center down (C4 §3.1 第 1 条, M6).
	ProbeFailuresMax = 3
)

// FlushOutbox sends one batch of pending receipts and drops the entries the
// chain no longer needs or will deterministically refuse. It returns the
// number sent.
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
		if errors.Is(err, ErrNotFound) {
			// The chain no longer knows the task: nothing can be locked.
			if err := s.store.DeleteOutbox(e.Seq); err != nil {
				return len(sent), err
			}
			continue
		}
		if err != nil {
			continue
		}
		if drop, why := outboxDrop(view, e); drop {
			if why != "" {
				s.log.Warn("audit receipt dropped from the outbox: the chain refuses it", "task", e.TaskID, "reason", why)
			}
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

// outboxDrop reports whether an entry is done or can never be accepted, by
// the phase rules the chain applies to MsgBatchAttestMaterialReceipts
// (node v1LockMaterial). why is empty when the entry is simply done (locked
// with this bundle, or the audit concluded).
func outboxDrop(view *taskv1.V1AuditMaterialViewV1, e OutboxEntry) (bool, string) {
	if !view.GetAuditKnown() || !view.GetSampled() || view.GetConclusion() != taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED {
		return true, ""
	}
	if !view.GetMaterialKnown() {
		return true, "no material row"
	}
	lock := view.GetMaterial()
	hash, _ := hex.DecodeString(e.BundleHash)
	same := bytes.Equal(lock.GetBundleHash(), hash)
	switch lock.GetPhase() {
	case taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_CLOSED:
		return true, ""
	case taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED:
		if same {
			return true, ""
		}
		return true, "the chain locked another bundle"
	}
	if !phaseAwaits(view, e.IsReupload) {
		return true, "the chain awaits another upload phase"
	}
	if e.IsReupload && e.LockedAtHeight <= lock.GetReuploadRequestedHeight() {
		return true, "locked_at_height is not after the re-upload request"
	}
	return false, ""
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

// recordStale reports whether a record no longer serves the audit: its
// audit concluded or passed the lifecycle cap, or the chain locked another
// bundle and this one is not a candidate of the phase the chain awaits. The
// bundle the chain locked (and its key) is always kept.
func recordStale(view *taskv1.V1AuditMaterialViewV1, rec Record, head, lifecycleCap uint64) bool {
	if !view.GetAuditKnown() || view.GetConclusion() != taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED {
		return true
	}
	if view.GetDrawHeight() != 0 && head > view.GetDrawHeight()+lifecycleCap {
		return true
	}
	if !view.GetMaterialKnown() {
		return false
	}
	lock := view.GetMaterial()
	if lock.GetPhase() == taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_CLOSED {
		return true
	}
	locked := len(lock.GetBundleHash()) == 32
	if !locked || hex.EncodeToString(lock.GetBundleHash()) == rec.BundleHash {
		return false
	}
	// Another bundle is (or was) locked. Keep this one only while it is the
	// pending candidate of the phase the chain awaits now.
	return !phaseAwaits(view, rec.IsReupload) || awaitedPhase(view, rec.IsReupload) != rec.Phase()
}

// Cleanup removes stale material (see recordStale), the material of tasks
// the chain no longer knows once their lifecycle cap has passed (L2), and
// staging objects of tickets never confirmed within StagingSweepBlocks (M4)
// with the locked copies no record names once the chain no longer needs the
// task's material (N6); at most CleanupPerPass records per call. A removed bundle's key is zeroed
// (memory and ramfs), its locked version deleted with bypass and its record
// dropped.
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
		stale := false
		switch {
		case errors.Is(err, ErrNotFound):
			// L2: the chain pruned the task. The draw height is at most the
			// receipt height; past the cap the audit concluded long ago.
			base := rec.DrawHeight
			if base == 0 {
				base = rec.ReceivedHeightHint
			}
			stale = head > base+lifecycleCap
		case err != nil:
			continue // unknown: keep the material
		default:
			stale = recordStale(view, rec, head, lifecycleCap)
		}
		if !stale {
			continue
		}
		if err := s.ForgetRecord(ctx, rec); err != nil {
			s.log.Warn("audit material cleanup failed; retrying later", "task", rec.TaskID, "error", err)
			continue
		}
		done++
	}
	s.sweepTickets(ctx, head, lifecycleCap)
	return done, nil
}

// sweepTickets deletes the staging objects of tickets issued more than
// StagingSweepBlocks ago that were never confirmed. A ticket whose locked copy
// must stay (see sweepUnrecordedLocked) is kept and looked at again later.
func (s *Service) sweepTickets(ctx context.Context, head, lifecycleCap uint64) {
	if lifecycleCap == 0 {
		lifecycleCap = DefaultLifecycleCap
	}
	tickets, err := s.store.Tickets()
	if err != nil {
		s.log.Warn("audit ticket sweep", "error", err)
		return
	}
	for _, t := range tickets {
		if head <= t.IssuedHeight+StagingSweepBlocks {
			continue
		}
		s.mu.Lock()
		busy := s.confirming[t.Nonce]
		s.mu.Unlock()
		if busy {
			continue
		}
		if dc := s.dcByID(t.DCID); dc != nil {
			if _, err := deleteAllVersions(ctx, dc.S3, t.StagingKey, false); err != nil {
				s.log.Warn("staging sweep failed; retrying later", "task", t.TaskID, "error", err)
				continue
			}
			keep, err := s.sweepUnrecordedLocked(ctx, dc, t, head, lifecycleCap)
			if err != nil {
				s.log.Warn("locked sweep failed; retrying later", "task", t.TaskID, "error", err)
				continue
			}
			if keep {
				continue
			}
		}
		s.mu.Lock()
		delete(s.tickets, t.Nonce)
		s.mu.Unlock()
		if err := s.store.DeleteTicket(t.Nonce); err != nil {
			s.log.Warn("staging sweep: ticket record", "task", t.TaskID, "error", err)
		}
	}
}

// auditLive reports whether the chain may still need a task's audit
// material: the task is sampled, its audit not concluded, its material not
// closed and its lifecycle cap not passed. A conclusion is final, so once
// this is false it stays false.
func auditLive(view *taskv1.V1AuditMaterialViewV1, head, lifecycleCap uint64) bool {
	if !view.GetAuditKnown() || !view.GetSampled() || view.GetConclusion() != taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED {
		return false
	}
	if view.GetDrawHeight() != 0 && head > view.GetDrawHeight()+lifecycleCap {
		return false
	}
	return !view.GetMaterialKnown() || view.GetMaterial().GetPhase() != taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_CLOSED
}

// lockedInFlight reports whether a confirmation in progress copies to key.
func (s *Service) lockedInFlight(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.confirmingLocked[key] > 0
}

// sweepUnrecordedLocked drops the locked copy of a ticket's bundle when no
// record names it (N6): a confirmation that locked the copy and stopped
// before its WAL write. No receipt of this Task Builder exists for such a
// copy (receipts are signed after the WAL).
//
// A locked object is never dropped while the chain may still need the task's
// material (auditLive), nor while a confirmation in progress copies to its
// key: keep is then true and the ticket stays for a later pass. Objects of
// another Task Builder are out of reach (keys are scoped by Builder), but a
// ticket written before the scoping names the shared key, and an unreadable
// chain keeps the object too. The record is read under commitMu, which a
// confirmation holds from its WAL write to its receipt.
func (s *Service) sweepUnrecordedLocked(ctx context.Context, dc *DC, t TicketRecord, head, lifecycleCap uint64) (keep bool, err error) {
	if t.LockedKey == "" || t.BundleHash == "" {
		return false, nil // a ticket recorded before the field existed
	}
	if s.lockedInFlight(t.LockedKey) {
		return true, nil
	}
	if _, _, err := dc.S3.Head(ctx, t.LockedKey, ""); s3lock.IsStatus(err, 404) {
		return false, nil // nothing was locked under the key
	} else if err != nil {
		return true, err
	}
	id, _ := hex.DecodeString(t.TaskID)
	view, err := s.chain.AuditMaterial(ctx, id)
	switch {
	case errors.Is(err, ErrNotFound):
		// The chain pruned the task: its audit concluded long ago.
	case err != nil:
		return true, err
	case auditLive(view, head, lifecycleCap):
		return true, nil
	}
	s.commitMu.Lock()
	defer s.commitMu.Unlock()
	if _, found, err := s.store.Record(t.TaskID, t.BundleHash); err != nil {
		return true, err
	} else if found {
		return false, nil
	}
	if s.lockedInFlight(t.LockedKey) {
		return true, nil
	}
	n, err := deleteAllVersions(ctx, dc.S3, t.LockedKey, true)
	if err != nil {
		return true, err
	}
	if n > 0 {
		s.log.Info("locked audit object without a record dropped", "task", t.TaskID, "bundle", t.BundleHash, "key", t.LockedKey, "versions", n)
	}
	return false, nil
}

// ProbeDCs runs one read/write probe per data center with the admin key pair, and tries the key
// pairs that sign the addresses of Workers and Verifiers until they have worked once.
func (s *Service) ProbeDCs(ctx context.Context) {
	for _, dc := range s.dcs {
		s.recordProbe(dc.ID, s.probeDC(ctx, dc) == nil)
	}
	if s.StorageKeysRefused() {
		select {
		case s.fatal <- ErrStorageKeysRefused:
		default:
		}
	}
}

// ErrStorageKeysRefused is delivered by Fatal.
var ErrStorageKeysRefused = errors.New("audit_material: every data center refuses a configured key, so no audit material can be taken")

// Fatal delivers ErrStorageKeysRefused when the storage was not reachable at the start and then
// refuses a key pair. The process must exit, as it does when the refusal is found at the start. A
// gateway that goes on serving takes orders and sends transactions; when all gateways of a task share
// that storage, its Worker can upload nowhere, and the chain does not pause the upload window, because
// it only does so when no gateway sends anything.
func (s *Service) Fatal() <-chan error { return s.fatal }

// CheckStorageKeys tries every key pair of every data center once, before the gateway takes orders.
// It fails only when a storage refuses a key pair, which is a mistake in this gateway's own
// configuration. A storage that cannot be reached is an outage, and the probes watch for it.
func (s *Service) CheckStorageKeys(ctx context.Context) error {
	for _, dc := range s.dcs {
		if err := s.probeDC(ctx, dc); refusedKey(err) != "" {
			return fmt.Errorf("audit_material: data center %s refuses its %s key: %w", dc.ID, refusedKey(err), err)
		}
	}
	return nil
}

// refusedKey names the key pair an error of probeDC says the storage refused, or "".
func refusedKey(err error) string {
	if name := s3lock.RefusedKey(err); name != "" {
		return name
	}
	if s3lock.IsStatus(err, http.StatusUnauthorized) || s3lock.IsStatus(err, http.StatusForbidden) {
		return "admin"
	}
	return ""
}

// keyState is what the storage of a data center has said about its key pairs.
type keyState int

const (
	keysUnknown keyState = iota
	keysAccepted
	// keysRefused ends only when the storage accepts all key pairs in use: a timeout or a server
	// error after a refusal says nothing about the keys.
	keysRefused
)

// probeDC probes one data center and, until its key pairs have worked once, tries them. Until then a
// refusal is a mistake in the configuration of this gateway: no upload ticket is issued, no outage is
// declared for the whole network (StorageKeysRefused), and the process exits (Fatal). Once the pairs
// have worked, only the admin pair is used here, and a refusal of it is a failed probe like any other;
// an uploader or downloader that stops working later is not noticed.
func (s *Service) probeDC(ctx context.Context, dc *DC) error {
	s.mu.Lock()
	before, proxied := s.dcStateLocked(dc.ID).keys, s.proxy != nil
	s.mu.Unlock()
	err := dc.S3.Probe(ctx, c4heartbeat.ProbeFreshness)
	if before == keysAccepted {
		if err != nil {
			s.log.Warn("audit bucket probe failed", "dc", dc.ID, "error", err)
		}
		return err
	}
	probed := err == nil
	if probed {
		// The download proxy reads with the admin key pair, so nothing is signed with the
		// downloader while it is on.
		err = s.tryPresignKeys(ctx, dc, !proxied)
	}
	kind := refusedKey(err)
	after := before
	switch {
	case err == nil:
		after = keysAccepted
		s.log.Info("audit bucket accepts the configured keys", "dc", dc.ID, "downloader_checked", !proxied)
	case kind != "":
		after = keysRefused
		if before != keysRefused {
			s.log.Error("audit bucket refuses a configured key; no upload ticket is issued for it", "dc", dc.ID, "kind", kind, "error", err)
		}
	case !probed:
		s.log.Warn("audit bucket probe failed", "dc", dc.ID, "error", err)
	default:
		// The public address of the storage may not be reachable from here, which says nothing
		// about the keys. The next probe tries again.
		s.mu.Lock()
		st := s.dcStateLocked(dc.ID)
		first := !st.uncheckedLogged
		st.uncheckedLogged = true
		s.mu.Unlock()
		if first {
			s.log.Warn("audit bucket presigning keys could not be checked; trying again with every probe", "dc", dc.ID, "kind", s3lock.PresignKey(err), "error", err)
		}
		err = nil
	}
	s.mu.Lock()
	s.dcStateLocked(dc.ID).keys = after
	s.mu.Unlock()
	return err
}

func (s *Service) tryPresignKeys(ctx context.Context, dc *DC, download bool) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	// The key layout of a real object, for access policies that name the gateway.
	return dc.S3.CheckPresignKeys(ctx, objectScope(s.cfg.BuilderOperator)+"probe-"+hex.EncodeToString(nonce[:]), download, c4heartbeat.ProbeFreshness)
}

// StorageKeysRefused implements c4heartbeat.Health: every data center refuses a key pair.
func (s *Service) StorageKeysRefused() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, dc := range s.dcs {
		if s.dcStateLocked(dc.ID).keys != keysRefused {
			return false
		}
	}
	return len(s.dcs) > 0
}

func (s *Service) dcStateLocked(id string) *dcState {
	st := s.dcState[id]
	if st == nil {
		st = &dcState{}
		s.dcState[id] = st
	}
	return st
}

func (s *Service) recordProbe(dcID string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.dcStateLocked(dcID)
	if ok {
		st.fails, st.lastOK = 0, s.cfg.Now()
		return
	}
	st.fails++
}

// dcUpLocked: a data center is down after ProbeFailuresMax consecutive
// failures, or when no probe succeeded for ProbeFailuresMax+1 probe periods
// (a stalled prober); before its first probe it counts from the start. It is
// also down while its storage refuses a key pair.
func (s *Service) dcUpLocked(id string, now time.Time) bool {
	st := s.dcState[id]
	last := s.started
	if st != nil {
		if st.keys == keysRefused || st.fails >= ProbeFailuresMax {
			return false
		}
		if !st.lastOK.IsZero() {
			last = st.lastOK
		}
	}
	return now.Sub(last) <= (ProbeFailuresMax+1)*c4heartbeat.ProbeFreshness
}

// pickDC returns the first data center that is up, else the first one, never one whose storage
// refuses a key pair.
func (s *Service) pickDC(now time.Time) *DC {
	s.mu.Lock()
	defer s.mu.Unlock()
	var fallback *DC
	for _, dc := range s.dcs {
		if s.dcStateLocked(dc.ID).keys == keysRefused {
			continue
		}
		if s.dcUpLocked(dc.ID, now) {
			return dc
		}
		if fallback == nil {
			fallback = dc
		}
	}
	return fallback
}

// DCProbeHealthy implements c4heartbeat.Health: at least one data center is
// up (M6: three consecutive failed probes, 9 s, mark one down).
func (s *Service) DCProbeHealthy(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, dc := range s.dcs {
		if s.dcUpLocked(dc.ID, now) {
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
