package v1receipt

import (
	"context"
	"encoding/hex"
	"errors"
	"sort"
	"time"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/kv"
)

// Attestation debts (plan package A item 5; section 3 defence 3).
//
// A V1 receipt the Worker filed itself waits slow_receipt_check_window_blocks (20) for a Task
// Builder's check and then turns billing-pending (always audited); its unchecked count is the
// Worker's slow-channel quota. A settlement held for a missing check is refunded in full once
// billing_attest_max_hold_blocks pass, and the Worker is paid nothing for the task. So a debt is
// followed every block until the chain shows a Task Builder check, whatever opened it.

const (
	// maxDebtsPerBlock bounds the chain reads of one block's pass over the debts of tasks this
	// Builder holds the order of (its own slow receipts and outbox hand-overs), served first.
	maxDebtsPerBlock = 64
	// Debts of tasks this Builder holds no order of (every EventInferReceiptAccepted opens one, so
	// it can back up the dispatching Builder) have their own queue (audit round 2 N2): they wait
	// foreignGraceBlocks (a receipt the dispatching Builder batched is attested by then and closes
	// on one read), at most maxForeignDebtsPerBlock are read per block, and no more than
	// maxForeignDebts are kept.
	foreignGraceBlocks      = 3
	maxForeignDebtsPerBlock = 32
	maxForeignDebts         = 8192
	// longDebtBackoff is the retry period of an attestation the chain keeps refusing past
	// maxDebtRejections: it is never closed for that (audit round 2 N5), only by the chain (hold
	// expiry, audit record gone).
	longDebtBackoff = 100
	// debtMissLimit: a debt whose task shows no audit record and no receipt this many reads in a
	// row is closed (the receipt never landed); reads back off up to maxBackoffBlocks apart.
	debtMissLimit = 60
	// maxDebtRejections: after this many refusals in a row (the chain's own receipt quantity is
	// re-read each time, audit round 1 #11) an attestation is retried every longDebtBackoff blocks,
	// with an alert at every maxDebtRejections-th refusal.
	maxDebtRejections = 10
	// modeEscalationMisses: after this many failed reads of a debt's V1 mode, a chain that runs V1
	// now is taken to mean the task does (an attestation of a pre-V1 task is only REJECTED).
	modeEscalationMisses = 3
)

// debtUrgency orders the debts: the earliest due height first (a slow receipt's window end), then
// the unread ones (no due height yet, first seen first).
func debtUrgency(a, b *debtRecord) bool {
	da, db := a.DueHeight, b.DueHeight
	if da == 0 {
		da = a.FirstSeen + 20
	}
	if db == 0 {
		db = b.FirstSeen + 20
	}
	if da != db {
		return da < db
	}
	return a.TaskID < b.TaskID
}

// openDebt records that the chain holds (or is about to hold) a V1 task's receipt that may lack
// this Builder's billing check. Idempotent; a task whose receipt is in the outbox or done is left
// to that.
func (s *Service) openDebt(taskID, sessionID, worker, modelID string, taskType sharedv1.TaskType, primary bool, height uint64, source string, verified bool) []kv.WriteOp {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.receipts[taskID]; ok {
		return nil
	}
	if _, ok := s.debts[taskID]; ok {
		return nil
	}
	if _, done, err := s.d.Store.GetWithError(NSDone, taskID); err != nil || done {
		return nil
	}
	if height == 0 {
		height = s.height.Load()
	}
	d := &debtRecord{TaskID: taskID, SessionID: sessionID, Worker: worker, ModelID: modelID, TaskType: taskType,
		Primary: primary, Source: source, FirstSeen: height, FirstSeenMS: time.Now().UnixMilli(), Verified: verified}
	if d.foreign() {
		if len(s.debts) >= maxForeignDebts && s.foreignDebtsLocked() >= maxForeignDebts {
			s.bump(func(st *Stats) { st.ForeignDebtsDropped++ })
			if now := time.Now(); now.Sub(s.foreignDropAt) >= time.Minute {
				s.foreignDropAt = now
				s.log.Error("backup attestation backlog full; a receipt of another Builder's order is not followed",
					"alert", "v1_foreign_debts_full", "task_id", taskID, "limit", maxForeignDebts)
			}
			return nil
		}
		d.NotBefore = height + foreignGraceBlocks
	}
	op, err := putJSON(NSAttestDebt, taskID, d)
	if err != nil {
		return nil
	}
	s.debts[taskID] = d
	s.models.put(taskID, modelID)
	s.bump(func(st *Stats) { st.AttestDebtsOpened++ })
	if source != "event" {
		// The event path commits the op with the bus cursor; the others write it here.
		if err := s.d.Store.WriteBatch(op); err != nil {
			s.log.Warn("attestation debt not stored (kept in memory)", "task_id", taskID, "err", err)
		}
		return nil
	}
	return []kv.WriteOp{op}
}

// foreign: a debt of a task this Builder holds no order of (opened from a chain event).
func (d *debtRecord) foreign() bool { return d.SessionID == "" }

// foreignDebtsLocked counts the foreign debts (s.mu held).
func (s *Service) foreignDebtsLocked() int {
	n := 0
	for _, d := range s.debts {
		if d.foreign() {
			n++
		}
	}
	return n
}

func (s *Service) persistDebt(d *debtRecord) {
	op, err := putJSON(NSAttestDebt, d.TaskID, d)
	if err == nil {
		err = s.d.Store.WriteBatch(op)
	}
	if err != nil {
		s.log.Warn("attestation debt not stored", "task_id", d.TaskID, "err", err)
	}
}

func (s *Service) closeDebt(d *debtRecord, h uint64, how string, done bool) {
	ops := []kv.WriteOp{del(NSAttestDebt, d.TaskID)}
	if done {
		ops = append(ops, doneOp(d.TaskID, h))
	}
	if err := s.d.Store.WriteBatch(ops...); err != nil {
		s.log.Warn("attestation debt close not stored; retried", "task_id", d.TaskID, "err", err)
		return
	}
	s.mu.Lock()
	delete(s.debts, d.TaskID)
	s.mu.Unlock()
	s.bump(func(st *Stats) { st.DebtsSettled++ })
	s.log.Info("attestation debt closed", "task_id", d.TaskID, "how", how, "source", d.Source, "age_blocks", int64(h)-int64(d.FirstSeen))
}

// processDebts runs once per block.
func (s *Service) processDebts(ctx context.Context, h uint64, now time.Time) {
	s.mu.Lock()
	var own, foreign []*debtRecord
	for _, d := range s.debts {
		if d.TxHash == "" && d.NotBefore <= h {
			if d.foreign() {
				foreign = append(foreign, d)
			} else {
				own = append(own, d)
			}
		}
	}
	s.mu.Unlock()
	if len(own)+len(foreign) == 0 {
		return
	}
	// The debts of this Builder's own orders first, each queue by urgency with its own quota
	// (audit round 2 N2): a flood of other Builders' receipts never delays an own slow receipt.
	sort.Slice(own, func(i, j int) bool { return debtUrgency(own[i], own[j]) })
	sort.Slice(foreign, func(i, j int) bool { return debtUrgency(foreign[i], foreign[j]) })
	if len(own) > maxDebtsPerBlock {
		own = own[:maxDebtsPerBlock]
	}
	if len(foreign) > maxForeignDebtsPerBlock {
		foreign = foreign[:maxForeignDebtsPerBlock]
	}
	due := append(own, foreign...)
	var ready []*debtRecord
	for _, d := range due {
		if s.examineDebt(ctx, d, h, now) {
			ready = append(ready, d)
		}
	}
	if len(ready) == 0 {
		return
	}
	maxItems, _ := s.limits()
	for len(ready) > 0 {
		n := min(len(ready), int(maxItems))
		batch := ready[:n]
		ready = ready[n:]
		var isolated, rest []*debtRecord
		for _, d := range batch {
			if d.Isolate {
				isolated = append(isolated, d)
			} else {
				rest = append(rest, d)
			}
		}
		for _, d := range isolated {
			s.sendAttestBatch(ctx, []*debtRecord{d}, h)
		}
		if len(rest) > 0 {
			s.sendAttestBatch(ctx, rest, h)
		}
	}
}

// examineDebt reads the chain for one debt and reports whether an attestation is to be sent now.
func (s *Service) examineDebt(ctx context.Context, d *debtRecord, h uint64, now time.Time) bool {
	if !d.Verified && d.foreign() {
		// Most receipts of other Builders' orders came in a batch with their check: one read of the
		// attestation closes them before any membership read (audit round 2 N2).
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		att, err := s.d.Chain.BillingAttestation(qctx, d.TaskID)
		cancel()
		if err == nil && att.GetHasBuilderBillingAttestation() {
			s.closeDebt(d, h, "attested", true)
			return false
		}
	}
	if !d.Verified {
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err := s.d.Coord.V1SelectedTaskBuilder(qctx, d.TaskID)
		cancel()
		switch {
		case errors.Is(err, coordinator.ErrNotSelectedTaskBuilder), errors.Is(err, coordinator.ErrTaskNotFound):
			s.closeDebt(d, h, "not_a_task_builder_of_it", false)
			return false
		case err != nil:
			d.NotBefore = h + 1
			return false
		}
		qctx, cancel = context.WithTimeout(ctx, 3*time.Second)
		v1, err := s.d.Coord.V1Mode(qctx, d.TaskID)
		cancel()
		if err != nil {
			// The mode is unreadable (audit round 1 #3): after a few tries, a chain that runs V1 now
			// stands for the task's mode; an attestation of a pre-V1 task is merely REJECTED.
			d.ModeMisses++
			if on, known := s.ChainV1Now(); !known || !on || d.ModeMisses < modeEscalationMisses {
				d.NotBefore = h + backoff(d.ModeMisses)
				return false
			}
			s.bump(func(st *Stats) { st.ModeEscalations++ })
			s.log.Warn("V1 mode of a debt unreadable; attesting as V1 (the chain runs V1)", "alert", "v1_mode_unreadable",
				"task_id", d.TaskID, "misses", d.ModeMisses, "err", err)
			v1 = true
		}
		if !v1 {
			s.closeDebt(d, h, "not_a_v1_task", false)
			return false
		}
		d.Verified = true
		s.persistDebt(d)
	}
	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	att, err := s.d.Chain.BillingAttestation(qctx, d.TaskID)
	cancel()
	if errors.Is(err, chaincli.ErrNotFound) {
		// No audit record (audit round 1 #5): a receipt on chain without one means the record is
		// gone (settled and pruned); no receipt is waited for with a backoff, and closed after
		// debtMissLimit reads.
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		_, rerr := s.d.Chain.InferReceipt(qctx, d.TaskID)
		cancel()
		if rerr == nil {
			s.closeDebt(d, h, "audit_record_gone", false)
			return false
		}
		d.Misses++
		if d.Misses >= debtMissLimit {
			s.closeDebt(d, h, "no_receipt_on_chain", false)
			return false
		}
		d.NotBefore = h + backoff(d.Misses)
		return false
	}
	if err != nil {
		return false
	}
	d.Misses = 0
	if att.GetHasBuilderBillingAttestation() {
		s.closeDebt(d, h, "attested", true)
		return false
	}
	d.Status = int32(att.GetBillingCheckStatus())
	switch att.GetBillingCheckStatus() {
	case taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_UNCHECKED_SLOW:
		if d.DueHeight == 0 {
			d.DueHeight = d.FirstSeen + s.params.Load().GetVerification().GetSlowReceiptCheckWindowBlocks()
		}
	case taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING:
		// Past the slow window (or a hold): the hold's expiry is far; keep it behind slow ones.
		if d.DueHeight == 0 || d.DueHeight < h {
			d.DueHeight = h + s.params.Load().GetVerification().GetBillingAttestMaxHoldBlocks()/10
		}
	default:
		// VERIFIED without a Task Builder check cannot happen; leave it to the next read.
		return false
	}
	s.debtAlerts(d, h)
	if !d.Primary && h < d.FirstSeen+s.cfg.SecondaryGrace {
		return false // the Builder that carried the stream goes first
	}
	if d.Units == 0 || d.Fields == nil {
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		rc, err := s.d.Chain.InferReceipt(qctx, d.TaskID)
		cancel()
		if err != nil {
			return false
		}
		d.Units = rc.GetGeneratedTokenCount()
		if d.Fields == nil {
			receipt := &taskv1.InferReceiptV3{RequiredEvidenceCommitments: rc.GetRequiredEvidenceCommitments()}
			f, decided := Uncovered(d.Units, "chain_rejected_fields"), true
			if !d.FallbackOnly {
				f, decided = s.resolveFields(ctx, d.SessionID, d.TaskID, receipt, &d.TaskType, d.Units, time.UnixMilli(d.FirstSeenMS), now)
			}
			if !decided {
				return false
			}
			if err := ValidateFields(f, d.Units); err != nil {
				f = Uncovered(d.Units, "fields_failed_local_check")
			}
			var ops []kv.WriteOp
			if !d.ForceDecided {
				d.OpsForce, ops = s.forced(d.TaskID, d.Worker, h)
				d.ForceDecided = true
			}
			d.Fields = &f
			op, err := putJSON(NSAttestDebt, d.TaskID, d)
			if err == nil {
				err = s.d.Store.WriteBatch(append(ops, op)...)
			}
			if err != nil {
				d.Fields = nil
				return false
			}
			s.countFields(f)
		}
	}
	if d.Fields.Status == taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_VERIFIED && d.Fields.Units != d.Units {
		f := Uncovered(d.Units, "receipt_units_changed")
		d.Fields = &f
	}
	if d.Fields.Source == SourceFallback && d.Fields.Units != d.Units {
		d.Fields.Units = d.Units // the fallback always attests the chain's own receipt quantity
	}
	return true
}

// debtAlerts raises the overdue alerts once each: past the slow-receipt window (the task is now
// always audited), and past the configured share of billing_attest_max_hold_blocks (plan section 3,
// defence 3: alert at 10%).
func (s *Service) debtAlerts(d *debtRecord, h uint64) {
	v := s.params.Load().GetVerification()
	age := uint64(0)
	if h > d.FirstSeen {
		age = h - d.FirstSeen
	}
	if w := v.GetSlowReceiptCheckWindowBlocks(); w > 0 && age > w && !d.AlertedWindow {
		d.AlertedWindow = true
		s.bump(func(st *Stats) { st.DebtsOverdueWindow++ })
		s.inc("attest_overdue_window")
		s.log.Warn("V1 attestation debt past the slow-receipt window: the task is now audited in full",
			"alert", "v1_attest_overdue_window", "task_id", d.TaskID, "age_blocks", age, "window_blocks", w)
		s.persistDebt(d)
	}
	if hold := v.GetBillingAttestMaxHoldBlocks(); hold > 0 && !d.AlertedHold && age*10_000 >= hold*s.cfg.AlertFractionBps {
		d.AlertedHold = true
		s.bump(func(st *Stats) { st.DebtsOverdueHold++ })
		s.inc("attest_overdue_hold")
		s.log.Error("V1 attestation debt still open: a held settlement is refunded and the Worker paid 0 at billing_attest_max_hold_blocks",
			"alert", "v1_attest_overdue_hold", "task_id", d.TaskID, "age_blocks", age, "max_hold_blocks", hold)
		s.persistDebt(d)
	}
}

func (s *Service) attestMsg(debts []*debtRecord) (*taskv1.MsgAttestSlowReceipts, error) {
	msg := &taskv1.MsgAttestSlowReceipts{SubmitterAddress: s.d.Submit.SignerAddress()}
	for _, d := range debts {
		id, err := hex.DecodeString(d.TaskID)
		if err != nil {
			return nil, err
		}
		msg.Items = append(msg.Items, attestation(id, *d.Fields, d.OpsForce))
	}
	return msg, nil
}

func (s *Service) sendAttestBatch(ctx context.Context, debts []*debtRecord, h uint64) {
	if len(debts) == 0 {
		return
	}
	msg, err := s.attestMsg(debts)
	if err != nil {
		return
	}
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	sim, err := s.d.Submit.SimulateAttestSlowReceipts(qctx, msg)
	cancel()
	if err != nil {
		return
	}
	if !sim.OK {
		s.log.Info("attestation batch refused in simulation", "items", len(debts), "error", chaincli.TruncateRawLog(sim.Error))
		if i := entryIndex(sim.Error); i >= 0 && i < len(debts) {
			bad := debts[i]
			if bad.Fields != nil && bad.Fields.Source != SourceFallback {
				f := Uncovered(bad.Units, "chain_refused_fields")
				bad.Fields = &f
				s.persistDebt(bad)
			} else {
				bad.NotBefore = h + 10
				bad.TxFailures++
			}
			rest := append(append([]*debtRecord(nil), debts[:i]...), debts[i+1:]...)
			s.sendAttestBatch(ctx, rest, h)
			return
		}
		if len(debts) > 1 {
			mid := len(debts) / 2
			s.sendAttestBatch(ctx, debts[:mid], h)
			s.sendAttestBatch(ctx, debts[mid:], h)
			return
		}
		debts[0].TxFailures++
		debts[0].NotBefore = h + backoff(debts[0].TxFailures)
		s.persistDebt(debts[0])
		return
	}
	gas := gasFor(sim)
	if gas > s.cfg.MaxGas && len(debts) > 1 {
		mid := len(debts) / 2
		s.sendAttestBatch(ctx, debts[:mid], h)
		s.sendAttestBatch(ctx, debts[mid:], h)
		return
	}
	persist := func(txHash []byte) error {
		hx := hex.EncodeToString(txHash)
		ops := make([]kv.WriteOp, 0, len(debts))
		for i, d := range debts {
			d.TxHash, d.TxIndex, d.SentHeight = hx, i, h
			op, err := putJSON(NSAttestDebt, d.TaskID, d)
			if err != nil {
				return err
			}
			ops = append(ops, op)
		}
		return s.d.Store.WriteBatch(ops...)
	}
	res, err := s.d.Submit.SubmitAttestSlowReceipts(ctx, msg, gas, persist)
	s.lastAttst = time.Now()
	if err != nil {
		var sub *coordinator.SubmissionError
		if errors.As(err, &sub) && (sub.Phase == coordinator.SubmissionPrepare || (sub.Definitive && res.Code != 0)) {
			for _, d := range debts {
				d.TxHash = ""
				d.TxFailures++
				d.Isolate = len(debts) > 1
				s.persistDebt(d)
			}
		}
		s.log.Warn("attestation batch broadcast failed", "items", len(debts), "err", err)
		return
	}
	s.bump(func(st *Stats) { st.AttestBatches++ })
	s.log.Info("V1 slow-receipt attestation batch broadcast", "items", len(debts), "gas", gas,
		"tx_hash", hex.EncodeToString(res.TxHash), "height", h)
}

func (s *Service) applyAttestResult(hx string, debts []*debtRecord, res chaincli.TxResult, h uint64) {
	if res.Code != 0 {
		chaincli.LogTxFailure(s.log, "MsgAttestSlowReceipts", debts[0].TaskID, res)
		for _, d := range debts {
			d.TxHash = ""
			d.TxFailures++
			d.Isolate = len(debts) > 1
			d.NotBefore = h + backoff(d.TxFailures)
			s.persistDebt(d)
		}
		return
	}
	var resp taskv1.MsgAttestSlowReceiptsResponse
	if err := chaincli.DecodeMsgResponse(res, 0, &resp); err != nil {
		for _, d := range debts {
			d.TxHash = ""
			s.persistDebt(d)
		}
		return
	}
	results := resp.GetResults()
	for _, d := range debts {
		status := sharedv1.MutationStatusV1_MUTATION_STATUS_V1_REJECTED
		if d.TxIndex < len(results) {
			status = results[d.TxIndex].GetStatus()
		}
		switch status {
		case sharedv1.MutationStatusV1_MUTATION_STATUS_V1_APPLIED:
			s.bump(func(st *Stats) { st.AttestApplied++ })
			s.inc("attest_applied")
			s.closeDebt(d, h, "attest_applied", true)
		case sharedv1.MutationStatusV1_MUTATION_STATUS_V1_NOOP:
			s.bump(func(st *Stats) { st.AttestNoop++ })
			s.inc("attest_noop")
			s.closeDebt(d, h, "attest_noop", true)
		default:
			s.bump(func(st *Stats) { st.AttestRejected++ })
			s.inc("attest_rejected")
			d.TxHash = ""
			d.Rejections++
			d.Units = 0 // re-read the chain's receipt quantity before the next try (audit round 1 #11)
			if d.Fields != nil && d.Fields.Source != SourceFallback {
				// A refused check goes again at once as the fallback (audit round 2 N1).
				d.Fields, d.FallbackOnly = nil, true
				d.NotBefore = h + 1
				s.bump(func(st *Stats) { st.FieldsCorrected++ })
				s.log.Warn("slow-receipt attestation with a billing check refused; sent again with the fallback fields",
					"task_id", d.TaskID, "tx_hash", hx)
				s.persistDebt(d)
				continue
			}
			if d.Rejections >= maxDebtRejections {
				// Never closed for being refused (audit round 2 N5): a long backoff until the chain
				// closes the matter (hold expiry, audit record gone).
				d.NotBefore = h + longDebtBackoff
				if d.Rejections%maxDebtRejections == 0 {
					s.bump(func(st *Stats) { st.AttestRefusalAlerts++ })
					s.log.Error("slow-receipt attestation keeps being refused; retried every longDebtBackoff blocks",
						"alert", "v1_attest_refused", "task_id", d.TaskID, "rejections", d.Rejections, "every_blocks", longDebtBackoff)
				}
			} else {
				d.NotBefore = h + backoff(d.Rejections)
				s.log.Warn("slow-receipt attestation refused; re-read from the chain", "task_id", d.TaskID,
					"rejections", d.Rejections, "tx_hash", hx)
			}
			s.persistDebt(d)
		}
	}
}

// followDebtResults reads the block results of the attestation batches on their way. A batch with
// no result after ResultWaitBlocks is dropped from its debts: the next pass re-reads the chain's
// attestation before anything is sent again.
func (s *Service) followDebtResults(ctx context.Context, h uint64) {
	s.mu.Lock()
	byHash := make(map[string][]*debtRecord)
	for _, d := range s.debts {
		if d.TxHash != "" {
			byHash[d.TxHash] = append(byHash[d.TxHash], d)
		}
	}
	s.mu.Unlock()
	for hx, debts := range byHash {
		res, found, ok := s.readTx(ctx, hx)
		if !ok {
			continue
		}
		if !found {
			if h > debts[0].SentHeight+s.cfg.ResultWaitBlocks {
				s.bump(func(st *Stats) { st.ResultMisses++ })
				for _, d := range debts {
					d.TxHash = ""
					s.persistDebt(d)
				}
			}
			continue
		}
		s.applyAttestResult(hx, debts, res, h)
	}
}
