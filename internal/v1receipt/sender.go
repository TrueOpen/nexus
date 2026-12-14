package v1receipt

import (
	"context"
	"encoding/hex"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"time"

	"google.golang.org/protobuf/proto"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/kv"
)

// Retry bounds.
const (
	// maxTxFailures: a receipt whose batch failed as a whole this many times (alone, after the
	// first) is dropped with an alert; the Worker's own self-rescue still covers it.
	maxTxFailures = 6
	// maxRejections: a receipt the chain refused this many times while it holds none for the task
	// is dropped with an alert.
	maxRejections = 3
	// gas sizing from a simulation (as the coordinator's estimateGasLocked).
	gasMargin   = 1.3
	gasHeadroom = 20_000
	// msgOverheadBytes is the message's own encoding besides its entries (submitter address).
	msgOverheadBytes = 128
)

var entryIndexRE = regexp.MustCompile(`(?:entries|items)\[(\d+)\]`)

// entryIndex returns the batch index a whole-transaction refusal names, or -1.
func entryIndex(errText string) int {
	m := entryIndexRE.FindStringSubmatch(errText)
	if len(m) != 2 {
		return -1
	}
	i, err := strconv.Atoi(m[1])
	if err != nil {
		return -1
	}
	return i
}

func (s *Service) limits() (uint32, uint64) {
	p := s.params.Load().GetBatch()
	items, size := p.GetMaxBatchReceiptItems(), p.GetMaxBatchReceiptBytes()
	if items == 0 {
		items = 128
	}
	if size == 0 {
		size = 1 << 20
	}
	if s.cfg.MaxItems != 0 && s.cfg.MaxItems < items {
		items = s.cfg.MaxItems
	}
	if s.cfg.MaxBytes != 0 && s.cfg.MaxBytes < size {
		size = s.cfg.MaxBytes
	}
	return items, size
}

func gasFor(sim chaincli.SimResult) uint64 {
	return uint64(float64(sim.GasEstimate)*gasMargin) + gasHeadroom
}

// ---- Receipts ----

// sendReceipts picks the receipts ready to go and sends them in batches.
func (s *Service) sendReceipts(ctx context.Context, h uint64, now time.Time) {
	selfRescue := s.params.Load().GetDeadlines().GetSelfRescueMarginBlocks()
	s.mu.Lock()
	cands := make([]*receiptRecord, 0, len(s.receipts))
	inflight := 0
	for _, r := range s.receipts {
		switch {
		case r.TxHash != "":
			inflight++
		case r.NotBefore <= h:
			cands = append(cands, r)
		}
	}
	s.mu.Unlock()
	if len(cands) == 0 {
		return
	}
	ready := make([]*receiptRecord, 0, len(cands))
	urgent := false
	for _, r := range cands {
		due := r.due(selfRescue)
		isUrgent := h+s.cfg.DeadlineMargin >= due
		if (r.Recovered || !r.Primary) && !r.Checked {
			// A restored or secondary receipt: the chain may already hold a Task Builder check of it
			// (sent before a crash, or by the Builder that carried the stream).
			if s.alreadyAttested(ctx, r, h) {
				continue
			}
			if !r.Checked && !isUrgent {
				continue // the chain could not be read; try again next tick
			}
		}
		if r.Fields == nil {
			if !s.decideFields(ctx, r, h, now, isUrgent) {
				continue
			}
		}
		ready = append(ready, r)
		urgent = urgent || isUrgent
	}
	if len(ready) == 0 {
		return
	}
	// An idle outbox sends at once; with a batch on its way the next one waits for company, at
	// most BatchInterval, unless a receipt is near its deadline.
	if inflight > 0 && !urgent && now.Sub(s.lastSend) < s.cfg.BatchInterval {
		return
	}
	sort.Slice(ready, func(i, j int) bool {
		di, dj := ready[i].due(selfRescue), ready[j].due(selfRescue)
		if di != dj {
			return di < dj
		}
		return ready[i].TaskID < ready[j].TaskID
	})
	maxItems, maxBytes := s.limits()
	var batch []*receiptRecord
	size := uint64(msgOverheadBytes)
	flush := func() {
		if len(batch) > 0 {
			s.sendReceiptBatch(ctx, batch, h)
		}
		batch, size = nil, msgOverheadBytes
	}
	for _, r := range ready {
		if r.Isolate {
			s.sendReceiptBatch(ctx, []*receiptRecord{r}, h)
			continue
		}
		e, err := s.entryOf(r)
		if err != nil {
			s.dropReceipt(r, h, "stored receipt unreadable: "+err.Error())
			continue
		}
		n := uint64(proto.Size(e)) + 8
		if len(batch) > 0 && (uint32(len(batch)) >= maxItems || size+n > maxBytes) {
			flush()
		}
		batch = append(batch, r)
		size += n
	}
	flush()
}

// alreadyAttested compares a restored or secondary receipt with the chain: done when the chain
// holds a Task Builder billing check of the task. It sets r.Checked once the chain answered.
func (s *Service) alreadyAttested(ctx context.Context, r *receiptRecord, h uint64) bool {
	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	att, err := s.d.Chain.BillingAttestation(qctx, r.TaskID)
	cancel()
	switch {
	case err == nil:
		r.Checked = true
		if att.GetHasBuilderBillingAttestation() {
			s.completeReceipt(r, h, "already_attested", 0)
			return true
		}
	case errors.Is(err, chaincli.ErrNotFound):
		r.Checked = true // no receipt on chain yet: send it
	default:
		s.log.Debug("billing attestation unreadable; receipt waits", "task_id", r.TaskID, "err", err)
	}
	return false
}

// decideFields fixes a receipt's billing check fields and forced-audit flag and stores them. It
// reports false while the D5 outcome is still awaited.
func (s *Service) decideFields(ctx context.Context, r *receiptRecord, h uint64, now time.Time, urgent bool) bool {
	receipt, err := r.proto()
	if err != nil {
		s.dropReceipt(r, h, err.Error())
		return false
	}
	f, decided := s.resolveFields(ctx, r.SessionID, r.TaskID, receipt, &r.TaskType, r.Units, time.UnixMilli(r.EnqueuedMS), now)
	if !decided {
		if !urgent {
			return false
		}
		f = Uncovered(r.Units, "outcome_wait_cut_short_by_deadline")
	}
	if err := ValidateFields(f, r.Units); err != nil {
		s.log.Error("billing check fields would be refused; using the fallback", "task_id", r.TaskID, "err", err)
		s.bump(func(st *Stats) { st.FieldsCorrected++ })
		f = Uncovered(r.Units, "fields_failed_local_check")
	}
	forced, ops := s.forced(r.TaskID, r.Worker, h)
	r.Fields, r.OpsForce = &f, forced
	op, err := putJSON(NSOutbox, r.TaskID, r)
	if err == nil {
		err = s.d.Store.WriteBatch(append(ops, op)...)
	}
	if err != nil {
		s.log.Warn("receipt fields not stored; retried", "task_id", r.TaskID, "err", err)
		r.Fields = nil
		return false
	}
	s.countFields(f)
	return true
}

func (s *Service) countFields(f Fields) {
	s.bump(func(st *Stats) {
		switch f.Source {
		case SourceFallback:
			st.Fallbacks++
		case SourceFixedUnits:
			st.FixedUnitFields++
		default:
			st.D5Fields++
		}
	})
}

// resolveFields is the billing check of one receipt: the fixed work units of an image or video
// order, the D5 outcome, or the fallback once the outcome wait is over. decided false: wait.
func (s *Service) resolveFields(ctx context.Context, sessionID, taskID string, receipt *taskv1.InferReceiptV3, taskType *sharedv1.TaskType, units uint64, since, now time.Time) (Fields, bool) {
	if IsDiffusionReceipt(receipt) {
		if *taskType == sharedv1.TaskType_TASK_TYPE_UNSPECIFIED {
			qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			facts, err := s.d.Chain.Task(qctx, taskID)
			cancel()
			if err != nil {
				return Fields{}, false
			}
			*taskType = facts.TaskType
		}
		if !IsSpeech(*taskType) {
			return FixedUnits(units), true
		}
	}
	if s.d.Outcomes == nil || !s.d.Outcomes.Enabled() {
		return Uncovered(units, "billing_check_disabled"), true
	}
	o, found := s.d.Outcomes.LookupSessionTaskOutcome(sessionID, taskID)
	if found && OutcomeDefinitive(o) {
		return FieldsFromOutcome(o, true, units), true
	}
	if now.Sub(since) < s.cfg.OutcomeWait {
		return Fields{}, false
	}
	return FieldsFromOutcome(o, found, units), true
}

func (s *Service) entryOf(r *receiptRecord) (*taskv1.BatchReceiptEntryV1, error) {
	receipt, err := r.proto()
	if err != nil {
		return nil, err
	}
	return entry(receipt, *r.Fields, r.OpsForce), nil
}

type receiptPlan struct {
	recs []*receiptRecord
	gas  uint64
}

// sendReceiptBatch simulates, fits and broadcasts one batch.
func (s *Service) sendReceiptBatch(ctx context.Context, recs []*receiptRecord, h uint64) {
	plans, err := s.fitReceipts(ctx, recs, h)
	if err != nil {
		s.log.Warn("receipt batch not simulated; retried", "entries", len(recs), "err", err)
		return
	}
	for _, p := range plans {
		s.broadcastReceipts(ctx, p, h)
	}
}

func (s *Service) receiptMsg(recs []*receiptRecord) (*taskv1.MsgBatchSubmitInferReceipts, error) {
	msg := &taskv1.MsgBatchSubmitInferReceipts{SubmitterAddress: s.d.Submit.SignerAddress()}
	for _, r := range recs {
		e, err := s.entryOf(r)
		if err != nil {
			return nil, err
		}
		msg.Entries = append(msg.Entries, e)
	}
	return msg, nil
}

// fitReceipts returns the batches to send for recs: the chain refuses a batch as a whole when one
// entry's billing fields fail its rule (InvalidArgument "entries[i]"), when it is over its limits,
// and when its gas is over the cap; the named entry is corrected or taken out, an unnamed refusal
// splits the batch in two, and a batch over the gas cap is split.
func (s *Service) fitReceipts(ctx context.Context, recs []*receiptRecord, h uint64) ([]receiptPlan, error) {
	if len(recs) == 0 {
		return nil, nil
	}
	msg, err := s.receiptMsg(recs)
	if err != nil {
		return nil, err
	}
	qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	sim, err := s.d.Submit.SimulateBatchReceipts(qctx, msg)
	cancel()
	if err != nil {
		return nil, err
	}
	if sim.OK {
		gas := gasFor(sim)
		if gas > s.cfg.MaxGas && len(recs) > 1 {
			s.bump(func(st *Stats) { st.Splits++ })
			return s.splitReceipts(ctx, recs, h)
		}
		return []receiptPlan{{recs: recs, gas: gas}}, nil
	}
	s.log.Info("receipt batch refused in simulation", "entries", len(recs), "error", chaincli.TruncateRawLog(sim.Error))
	if i := entryIndex(sim.Error); i >= 0 && i < len(recs) {
		s.bump(func(st *Stats) { st.SimRefusedEntries++ })
		s.refusedEntry(recs[i], h, sim.Error)
		rest := append(append([]*receiptRecord(nil), recs[:i]...), recs[i+1:]...)
		return s.fitReceipts(ctx, rest, h)
	}
	if len(recs) == 1 {
		// Refused as a whole with no entry named (the submitter's authority, a limit): wait and
		// count it as a transaction failure.
		s.receiptTxFailed(recs, h, "simulation: "+chaincli.TruncateRawLog(sim.Error))
		return nil, nil
	}
	s.bump(func(st *Stats) { st.Splits++ })
	return s.splitReceipts(ctx, recs, h)
}

func (s *Service) splitReceipts(ctx context.Context, recs []*receiptRecord, h uint64) ([]receiptPlan, error) {
	mid := len(recs) / 2
	left, err := s.fitReceipts(ctx, recs[:mid], h)
	if err != nil {
		return nil, err
	}
	right, err := s.fitReceipts(ctx, recs[mid:], h)
	if err != nil {
		return left, err
	}
	return append(left, right...), nil
}

// refusedEntry handles an entry the chain refused by name: fields from a check become the
// fallback; a fallback refused is a bug and the receipt is dropped (the Worker's self-rescue
// still covers it).
func (s *Service) refusedEntry(r *receiptRecord, h uint64, why string) {
	if r.Fields != nil && r.Fields.Source != SourceFallback {
		f := Uncovered(r.Units, "chain_refused_fields")
		r.Fields = &f
		s.bump(func(st *Stats) { st.FieldsCorrected++ })
		s.persistReceipt(r)
		return
	}
	s.dropReceipt(r, h, "the chain refuses even the fallback fields: "+chaincli.TruncateRawLog(why))
}

func (s *Service) broadcastReceipts(ctx context.Context, p receiptPlan, h uint64) {
	msg, err := s.receiptMsg(p.recs)
	if err != nil {
		s.log.Error("receipt batch unbuildable", "err", err)
		return
	}
	persisted := false
	persist := func(txHash []byte) error {
		hx := hex.EncodeToString(txHash)
		ops := make([]kv.WriteOp, 0, len(p.recs))
		for i, r := range p.recs {
			r.TxHash, r.TxIndex, r.SentHeight = hx, i, h
			op, err := putJSON(NSOutbox, r.TaskID, r)
			if err != nil {
				return err
			}
			ops = append(ops, op)
		}
		if err := s.d.Store.WriteBatch(ops...); err != nil {
			for _, r := range p.recs {
				r.TxHash = ""
			}
			return err
		}
		persisted = true
		return nil
	}
	res, err := s.d.Submit.SubmitBatchReceipts(ctx, msg, p.gas, persist)
	s.lastSend = time.Now()
	if err != nil {
		var sub *coordinator.SubmissionError
		refused := errors.As(err, &sub) && sub.Definitive && res.Code != 0
		notSent := errors.As(err, &sub) && sub.Phase == coordinator.SubmissionPrepare
		if refused || notSent || !persisted {
			for _, r := range p.recs {
				r.TxHash = ""
			}
			if refused {
				s.receiptTxFailed(p.recs, h, "CheckTx: "+chaincli.TruncateRawLog(res.RawLog))
			} else {
				s.persistReceipts(p.recs)
			}
		}
		// Otherwise the broadcast may have reached the node: the hash is kept and the block
		// result decides (a resend after ResultWaitBlocks is a NOOP if it was included).
		s.log.Warn("receipt batch broadcast failed", "entries", len(p.recs), "refused", refused, "err", err)
		return
	}
	s.bump(func(st *Stats) {
		st.Batches++
		st.BatchEntries += uint64(len(p.recs))
		st.MaxBatch = max(st.MaxBatch, uint64(len(p.recs)))
	})
	s.log.Info("V1 receipt batch broadcast", "entries", len(p.recs), "gas", p.gas,
		"tx_hash", hex.EncodeToString(res.TxHash), "height", h)
}

// receiptTxFailed: the whole transaction was refused. Each receipt is sent alone from now on.
func (s *Service) receiptTxFailed(recs []*receiptRecord, h uint64, why string) {
	s.bump(func(st *Stats) { st.TxFailed++ })
	for _, r := range recs {
		r.TxHash = ""
		r.TxFailures++
		if len(recs) > 1 {
			r.Isolate = true
		} else {
			r.NotBefore = h + backoff(r.TxFailures)
		}
		if r.TxFailures >= maxTxFailures {
			s.dropReceipt(r, h, "batch refused "+strconv.Itoa(r.TxFailures)+" times: "+why)
			continue
		}
		s.persistReceipt(r)
	}
}

func backoff(n int) uint64 {
	if n <= 0 {
		return 1
	}
	if n > 6 {
		n = 6
	}
	return 1 << uint(n-1)
}

func (s *Service) persistReceipt(r *receiptRecord) {
	op, err := putJSON(NSOutbox, r.TaskID, r)
	if err == nil {
		err = s.d.Store.WriteBatch(op)
	}
	if err != nil {
		s.log.Warn("outbox record not stored", "task_id", r.TaskID, "err", err)
	}
}

func (s *Service) persistReceipts(recs []*receiptRecord) {
	for _, r := range recs {
		s.persistReceipt(r)
	}
}

// completeReceipt: the chain holds the receipt with a Task Builder billing check.
func (s *Service) completeReceipt(r *receiptRecord, h uint64, how string, inclusion uint64) {
	if err := s.d.Store.WriteBatch(del(NSOutbox, r.TaskID), doneOp(r.TaskID, h)); err != nil {
		s.log.Warn("outbox completion not stored; retried", "task_id", r.TaskID, "err", err)
		return
	}
	s.mu.Lock()
	delete(s.receipts, r.TaskID)
	s.mu.Unlock()
	if r.EnqueuedMS > 0 && s.d.Metrics != nil {
		s.d.Metrics.ObserveStage(StageV1ReceiptOn, time.Since(time.UnixMilli(r.EnqueuedMS)))
	}
	if inclusion > 0 {
		margin := int64(r.due(s.params.Load().GetDeadlines().GetSelfRescueMarginBlocks())) - int64(inclusion)
		s.statsMu.Lock()
		if len(s.margins) >= 4096 {
			s.margins = s.margins[1:]
		}
		s.margins = append(s.margins, margin)
		s.statsMu.Unlock()
	}
	s.bump(func(st *Stats) {
		switch how {
		case "applied":
			st.Applied++
		default:
			st.Noop++
		}
	})
	s.inc(how)
	s.d.Coord.V1RequestTaskReconcile(r.TaskID, "V1 receipt on chain")
	s.log.Info("V1 receipt on chain with this Builder's billing check", "task_id", r.TaskID, "how", how,
		"status", r.fieldStatus(), "units", r.Units, "ops_force", r.OpsForce, "height", inclusion)
}

func (r *receiptRecord) fieldStatus() string {
	if r.Fields == nil {
		return ""
	}
	return r.Fields.Status.String() + "/" + r.Fields.Class.String()
}

// dropReceipt gives a receipt up with an alert.
func (s *Service) dropReceipt(r *receiptRecord, h uint64, why string) {
	if err := s.d.Store.WriteBatch(del(NSOutbox, r.TaskID)); err != nil {
		s.log.Warn("outbox drop not stored", "task_id", r.TaskID, "err", err)
		return
	}
	s.mu.Lock()
	delete(s.receipts, r.TaskID)
	s.mu.Unlock()
	s.bump(func(st *Stats) { st.Dropped++ })
	s.inc("dropped")
	s.log.Error("V1 receipt given up; the Worker's own self-rescue is its remaining path",
		"alert", "v1_receipt_dropped", "task_id", r.TaskID, "worker", r.Worker, "height", h, "why", why)
}

// ---- Block results ----

// followResults reads the block results of the batches on their way.
func (s *Service) followResults(ctx context.Context, h uint64) {
	s.mu.Lock()
	byHash := make(map[string][]*receiptRecord)
	for _, r := range s.receipts {
		if r.TxHash != "" {
			byHash[r.TxHash] = append(byHash[r.TxHash], r)
		}
	}
	debtsByHash := make(map[string][]*debtRecord)
	for _, d := range s.debts {
		if d.TxHash != "" {
			debtsByHash[d.TxHash] = append(debtsByHash[d.TxHash], d)
		}
	}
	s.mu.Unlock()
	for hx, recs := range byHash {
		res, found, ok := s.readTx(ctx, hx)
		if !ok {
			continue
		}
		if !found {
			if h > recs[0].SentHeight+s.cfg.ResultWaitBlocks {
				s.log.Info("receipt batch has no block result; its entries go again", "tx_hash", hx, "entries", len(recs))
				for _, r := range recs {
					r.TxHash = ""
				}
				s.persistReceipts(recs)
			}
			continue
		}
		s.applyReceiptResult(ctx, hx, recs, res, h)
	}
	for hx, debts := range debtsByHash {
		res, found, ok := s.readTx(ctx, hx)
		if !ok {
			continue
		}
		if !found {
			if h > debts[0].SentHeight+s.cfg.ResultWaitBlocks {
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

// readTx: ok false when the query failed for a reason other than "not in a block".
func (s *Service) readTx(ctx context.Context, hx string) (chaincli.TxResult, bool, bool) {
	raw, err := hex.DecodeString(hx)
	if err != nil {
		return chaincli.TxResult{}, false, true
	}
	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	res, err := s.d.Chain.QueryTx(qctx, raw)
	cancel()
	switch {
	case err == nil:
		return res, true, true
	case errors.Is(err, chaincli.ErrNotFound):
		return chaincli.TxResult{}, false, true
	default:
		return chaincli.TxResult{}, false, false
	}
}

func (s *Service) applyReceiptResult(ctx context.Context, hx string, recs []*receiptRecord, res chaincli.TxResult, h uint64) {
	if res.Code != 0 {
		chaincli.LogTxFailure(s.log, "MsgBatchSubmitInferReceipts", recs[0].TaskID, res)
		s.receiptTxFailed(recs, h, chaincli.TruncateRawLog(res.RawLog))
		return
	}
	var resp taskv1.MsgBatchSubmitInferReceiptsResponse
	if err := chaincli.DecodeMsgResponse(res, 0, &resp); err != nil {
		s.log.Warn("receipt batch response unreadable; entries checked on chain", "tx_hash", hx, "err", err)
		for _, r := range recs {
			r.TxHash, r.Checked = "", false
			r.Recovered = true
			s.persistReceipt(r)
		}
		return
	}
	inclusion := uint64(max(res.Height, 0))
	results := resp.GetResults()
	for _, r := range recs {
		if r.TxIndex >= len(results) {
			r.TxHash = ""
			s.persistReceipt(r)
			continue
		}
		switch results[r.TxIndex].GetStatus() {
		case sharedv1.MutationStatusV1_MUTATION_STATUS_V1_APPLIED:
			s.completeReceipt(r, h, "applied", inclusion)
		case sharedv1.MutationStatusV1_MUTATION_STATUS_V1_NOOP:
			s.completeReceipt(r, h, "noop", inclusion)
		default:
			s.receiptRejected(ctx, r, h)
		}
	}
}

// receiptRejected: the chain refused the entry inside a batch that went through. When the chain
// holds a receipt for the task (the Worker's own, say), the follow-up is its attestation; otherwise
// the receipt is retried a few times and then given up with an alert.
func (s *Service) receiptRejected(ctx context.Context, r *receiptRecord, h uint64) {
	s.bump(func(st *Stats) { st.Rejected++ })
	s.inc("rejected")
	r.TxHash = ""
	r.Rejections++
	qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	_, err := s.d.Chain.InferReceipt(qctx, r.TaskID)
	cancel()
	if err == nil {
		// Its billing check now goes through MsgAttestSlowReceipts.
		s.log.Info("receipt entry refused while the chain holds a receipt; following it as an attestation debt",
			"task_id", r.TaskID)
		d := &debtRecord{TaskID: r.TaskID, SessionID: r.SessionID, Worker: r.Worker, ModelID: r.ModelID, TaskType: r.TaskType,
			Primary: r.Primary, Source: "outbox", FirstSeen: h, FirstSeenMS: r.EnqueuedMS, Verified: true, Units: r.Units,
			Fields: r.Fields, OpsForce: r.OpsForce}
		dop, perr := putJSON(NSAttestDebt, d.TaskID, d)
		if perr == nil {
			perr = s.d.Store.WriteBatch(dop, del(NSOutbox, r.TaskID))
		}
		if perr != nil {
			s.persistReceipt(r)
			return
		}
		s.mu.Lock()
		delete(s.receipts, r.TaskID)
		if _, ok := s.debts[d.TaskID]; !ok {
			s.debts[d.TaskID] = d
		}
		s.mu.Unlock()
		s.bump(func(st *Stats) { st.AttestDebtsOpened++ })
		return
	}
	if r.Rejections >= maxRejections || h > r.due(s.params.Load().GetDeadlines().GetSelfRescueMarginBlocks()) {
		s.dropReceipt(r, h, "refused by the chain "+strconv.Itoa(r.Rejections)+" times")
		return
	}
	r.NotBefore = h + backoff(r.Rejections)
	s.persistReceipt(r)
}
