package recorder

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
)

// split cuts entries, in record order, into transactions of at most maxEntries entries and
// maxBytes encoded message bytes. base is the encoded size of a message without entries and
// sizes[i] what entry i adds to it. An entry that does not fit in a message alone is left out and
// listed in tooLarge.
func split(base int, sizes []int, maxEntries uint32, maxBytes uint64) (batches [][]int, tooLarge []int) {
	return splitWithChainCap(base, sizes, maxEntries, maxBytes, maxBytes)
}

func splitWithChainCap(base int, sizes []int, maxEntries uint32, batchMaxBytes, chainMaxBytes uint64) (batches [][]int, tooLarge []int) {
	var current []int
	size := base
	for i, s := range sizes {
		if uint64(base+s) > chainMaxBytes {
			tooLarge = append(tooLarge, i)
			continue
		}
		if len(current) > 0 && (uint32(len(current)) >= maxEntries || uint64(size+s) > batchMaxBytes) {
			batches = append(batches, current)
			current, size = nil, base
		}
		current = append(current, i)
		size += s
	}
	if len(current) > 0 {
		batches = append(batches, current)
	}
	return batches, tooLarge
}

// pack sends the waiting entries: not sent yet, not held until their sequence is the
// session's next (release), not ahead of an unready earlier sequence of the same session, and
// still recordable after height, sorted by (session_id, order_sequence) and split by the effective
// batch and chain params. Nothing goes out while the compensation account is known to be below its
// minimum: the chain would refuse the whole transaction.
func (r *Recorder) pack(ctx context.Context, height uint64) {
	r.packMu.Lock()
	defer r.packMu.Unlock()
	params := r.params.Load()
	if until, why := r.stopped(height); until != 0 {
		if suppressed, ok := r.stopWarn.Allow(time.Now()); ok {
			r.log.Warn("dispatch records stopped after a refusal sending again cannot fix",
				"until_height", until, "reason", why, "suppressed", suppressed)
		}
		return
	}
	capEntries := params.MaxEntries
	if r.cfg.BatchMaxEntries > 0 && r.cfg.BatchMaxEntries < capEntries {
		capEntries = r.cfg.BatchMaxEntries
	}
	maxEntries, gasFactor := r.limits(capEntries)
	batchMaxBytes := params.MaxBytes
	if r.cfg.BatchMaxBytes > 0 && r.cfg.BatchMaxBytes < batchMaxBytes {
		batchMaxBytes = r.cfg.BatchMaxBytes
	}

	var maxSeqBySession map[string]uint64
	seqChecker, hasSeqChecker := r.cfg.Ledger.(sessionSequenceChecker)
	if hasSeqChecker || r.cfg.Sessions != nil {
		r.mu.Lock()
		for _, e := range r.entries {
			if !e.Takeover && e.Tx == "" && !e.Withdrawn && r.deadlineLocked(e) > height &&
				!e.Held && !r.outOfGas[e.ObjectID] && !r.tooLarge[e.ObjectID] {
				if maxSeqBySession == nil {
					maxSeqBySession = make(map[string]uint64)
				}
				if e.Sequence >= maxSeqBySession[e.SessionID] {
					maxSeqBySession[e.SessionID] = e.Sequence
				}
			}
		}
		r.mu.Unlock()
	}

	var unrecordedBySession map[string][]uint64
	var chainNextBySession map[string]uint64
	if len(maxSeqBySession) > 0 {
		if hasSeqChecker {
			unrecordedBySession = make(map[string][]uint64, len(maxSeqBySession))
		}
		if r.cfg.Sessions != nil {
			chainNextBySession = make(map[string]uint64, len(maxSeqBySession))
		}
		for sid, maxSeq := range maxSeqBySession {
			if hasSeqChecker && maxSeq > 0 {
				if earlier := seqChecker.UnrecordedBefore(sid, maxSeq); len(earlier) > 0 {
					unrecordedBySession[sid] = earlier
				}
			}
			if r.cfg.Sessions != nil {
				if nextSeq, ok := r.cfg.Sessions.CachedNextExpectedSequence(sid); ok {
					chainNextBySession[sid] = nextSeq
				}
			}
		}
	}

	r.mu.Lock()
	effectiveNextOf := func(sid string) uint64 {
		next := r.admittedNext[sid]
		if chainNext := chainNextBySession[sid]; chainNext > next {
			next = chainNext
		}
		return next
	}
	var candidates []*entry
	inFlightSeqs := make(map[string]map[uint64]bool)
	unreadyMinSeq := make(map[string]uint64)
	for _, e := range r.entries {
		if e.Withdrawn {
			continue
		}
		if e.Takeover {
			if e.Tx == "" && r.deadlineLocked(e) > height && !e.Held && !r.outOfGas[e.ObjectID] && !r.tooLarge[e.ObjectID] {
				candidates = append(candidates, e)
			}
			continue
		}
		if e.Tx != "" {
			m := inFlightSeqs[e.SessionID]
			if m == nil {
				m = make(map[uint64]bool)
				inFlightSeqs[e.SessionID] = m
			}
			m[e.Sequence] = true
			continue
		}
		if r.deadlineLocked(e) > height && !e.Held && !r.outOfGas[e.ObjectID] && !r.tooLarge[e.ObjectID] {
			candidates = append(candidates, e)
			continue
		}
		if e.Sequence >= effectiveNextOf(e.SessionID) {
			if cur, exists := unreadyMinSeq[e.SessionID]; !exists || e.Sequence < cur {
				unreadyMinSeq[e.SessionID] = e.Sequence
			}
		}
	}
	sortEntries(candidates)
	var waiting []*entry
	if len(candidates) > 0 {
		blockedSession := make(map[string]bool)
		packedSeqs := make(map[string]map[uint64]bool)
		for _, e := range candidates {
			if e.Takeover {
				e.packing = true
				r.syncWaitingLocked(e)
				waiting = append(waiting, e)
				continue
			}
			sid := e.SessionID
			wouldHold := blockedSession[sid]
			if !wouldHold {
				if minUnready, hasUnready := unreadyMinSeq[sid]; hasUnready && e.Sequence > minUnready {
					wouldHold = true
				}
			}
			if !wouldHold {
				effectiveNext := effectiveNextOf(sid)
				for _, q := range unrecordedBySession[sid] {
					if q >= e.Sequence {
						break
					}
					if q < effectiveNext || inFlightSeqs[sid][q] || packedSeqs[sid][q] {
						continue
					}
					wouldHold = true
					break
				}
			}
			if wouldHold {
				timedOut := false
				if height > 0 {
					if e.holdSinceHeight == 0 {
						e.holdSinceHeight = height
					} else if height >= e.holdSinceHeight+MaxSameSessionHoldBlocks {
						timedOut = true
					}
					if r.deadlineLocked(e) <= height+1 {
						timedOut = true
					}
				}
				if !timedOut {
					blockedSession[sid] = true
					continue
				}
			}
			e.holdSinceHeight = 0
			e.packing = true
			r.syncWaitingLocked(e)
			m := packedSeqs[sid]
			if m == nil {
				m = make(map[uint64]bool)
				packedSeqs[sid] = m
			}
			m[e.Sequence] = true
			waiting = append(waiting, e)
		}
	}
	r.mu.Unlock()
	// Whatever the sends did, the chosen entries are carried by a transaction (Tx) or waiting
	// again; one withdrawn meanwhile that no transaction carried is dropped now.
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		var ops []kv.WriteOp
		for _, e := range waiting {
			e.packing = false
			if e.Withdrawn && e.Tx == "" && r.entries[e.ObjectID] == e {
				r.removeLocked(e, &ops)
			} else {
				r.syncWaitingLocked(e)
			}
		}
		r.writeLocked(ops)
	}()
	if len(waiting) == 0 {
		return
	}
	if r.cfg.Gate.belowMin() {
		if suppressed, ok := r.belowMinWarn.Allow(time.Now()); ok {
			r.log.Warn("dispatch entries not recorded: the compensation account is below its minimum",
				"entries", len(waiting), "suppressed", suppressed)
		}
		return
	}
	msgs := make([]*taskv1.DispatchRecordEntryV1, 0, len(waiting))
	sizes := make([]int, 0, len(waiting))
	var kept []*entry
	atts := make([]*taskv1.OrderInputTokensAttestationV1, 0, len(waiting))
	decodeBlocked := make(map[string]bool)
	for _, e := range waiting {
		if !e.Takeover && decodeBlocked[e.SessionID] {
			continue
		}
		var m taskv1.DispatchRecordEntryV1
		if err := proto.Unmarshal(e.Entry, &m); err != nil {
			r.log.Error("stored dispatch entry does not decode", "session_id", e.SessionID, "order_sequence", e.Sequence, "err", err)
			if !e.Takeover {
				decodeBlocked[e.SessionID] = true
			}
			continue
		}
		one := &taskv1.MsgRecordDispatch{Entries: []*taskv1.DispatchRecordEntryV1{&m}}
		// The attestation rides with its entry: an entry whose attestation does not decode is
		// recorded without it (the chain then applies no input token rule to that task). Only the
		// fields this mirror knows are forwarded: the chain's transaction decoder refuses a
		// transaction that carries unknown fields, and the signature covers known fields only.
		// No attestation is forwarded while the chain's input token rule is off: the entry keeps
		// it, and a transaction built after the rule is switched on carries it.
		var att *taskv1.OrderInputTokensAttestationV1
		if params.ForwardInputTokens && len(e.InputTokens) != 0 {
			att = &taskv1.OrderInputTokensAttestationV1{}
			if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(e.InputTokens, att); err != nil {
				r.log.Error("stored input token attestation does not decode; the entry is recorded without it", "session_id", e.SessionID, "order_sequence", e.Sequence, "err", err)
				att = nil
			} else {
				one.InputTokensAttestations = []*taskv1.OrderInputTokensAttestationV1{att}
			}
		}
		kept = append(kept, e)
		msgs = append(msgs, &m)
		atts = append(atts, att)
		sizes = append(sizes, proto.Size(one))
	}
	base := proto.Size(&taskv1.MsgRecordDispatch{SubmitterAddress: r.cfg.Signer.Address()})
	_, tooLarge := splitWithChainCap(base, sizes, maxEntries, batchMaxBytes, params.MaxBytes)
	if len(tooLarge) > 0 {
		tooLargeBlocked := make(map[string]uint64)
		r.mu.Lock()
		for _, i := range tooLarge {
			e := kept[i]
			if !e.Takeover {
				if cur, exists := tooLargeBlocked[e.SessionID]; !exists || e.Sequence < cur {
					tooLargeBlocked[e.SessionID] = e.Sequence
				}
			}
			if !r.tooLarge[e.ObjectID] {
				r.tooLarge[e.ObjectID] = true
				r.syncWaitingLocked(e)
				r.log.Error("dispatch entry larger than max_dispatch_record_bytes; it cannot be recorded", "session_id", e.SessionID,
					"order_sequence", e.Sequence, "bytes", base+sizes[i], "max_dispatch_record_bytes", params.MaxBytes)
			}
		}
		r.mu.Unlock()
		if len(tooLargeBlocked) > 0 {
			fKept := kept[:0]
			fMsgs := msgs[:0]
			fAtts := atts[:0]
			fSizes := sizes[:0]
			for i, e := range kept {
				if !e.Takeover {
					if blockedSeq, blocked := tooLargeBlocked[e.SessionID]; blocked && e.Sequence >= blockedSeq {
						continue
					}
				}
				fKept = append(fKept, e)
				fMsgs = append(fMsgs, msgs[i])
				fAtts = append(fAtts, atts[i])
				fSizes = append(fSizes, sizes[i])
			}
			kept, msgs, atts, sizes = fKept, fMsgs, fAtts, fSizes
		}
	}
	batches, _ := splitWithChainCap(base, sizes, maxEntries, batchMaxBytes, params.MaxBytes)
	submitBlocked := make(map[string]bool)
	for _, batch := range batches {
		entries := make([]*entry, 0, len(batch))
		msg := &taskv1.MsgRecordDispatch{SubmitterAddress: r.cfg.Signer.Address()}
		for _, i := range batch {
			e := kept[i]
			if !e.Takeover && submitBlocked[e.SessionID] {
				continue
			}
			entries = append(entries, e)
			msg.Entries = append(msg.Entries, msgs[i])
			if atts[i] != nil {
				msg.InputTokensAttestations = append(msg.InputTokensAttestations, atts[i])
			}
		}
		if len(entries) == 0 {
			continue
		}
		gas := gasFactor * r.recordGas(msg)
		if r.cfg.GasMax != 0 {
			gas = min(gas, r.cfg.GasMax)
		}
		r.submit(ctx, height, msg, entries, gas, gasFactor)
		r.mu.Lock()
		for _, e := range entries {
			if !e.Takeover && e.Tx == "" {
				submitBlocked[e.SessionID] = true
			}
		}
		r.mu.Unlock()
	}
}

// recordGas is the gas a record message needs at gas factor 1: the base, a share per entry and a
// share per encoded byte, which the chain charges for what the record stores, plus
// recordGasMarginPercent. The formula is a fit with no room of its own: what a record costs also
// grows with chain state it reads (GPU1: 1,111,850 wanted, 1,111,893 used; D9 before: 7 of 61
// record transactions refused), and every refusal costs a block before the batch goes again at
// twice the gas.
func (r *Recorder) recordGas(msg *taskv1.MsgRecordDispatch) uint64 {
	gas := r.cfg.GasBase + r.cfg.GasPerEntry*uint64(len(msg.GetEntries())) + r.cfg.GasPerByte*uint64(proto.Size(msg))
	return gas + gas*recordGasMarginPercent/100
}

// recordGasMarginPercent is the room recordGas adds to the fitted formula. The submitter also
// raises a record transaction to its simulation (formulaGasLocked), but a batch whose entries
// follow entries still in the mempool simulates against a state without them and comes out low:
// with 10% one 6-entry batch of 111 still ran short (3,211,945 wanted, 3,214,703 used; the plain
// formula was 10.1% under it). 25% covers what the D9 and GPU1 runs saw.
const recordGasMarginPercent = 25

// submit signs and broadcasts one record transaction, with gasLimit (gasFactor times the formula's
// gas, at most GasMax). Each signed transaction is stored, and its
// entries point at it, before it is broadcast. A transaction refused before it reached the
// mempool is dropped and its entries wait for the next block; one whose broadcast outcome is
// unknown is followed on chain.
func (r *Recorder) submit(ctx context.Context, height uint64, msg *taskv1.MsgRecordDispatch, entries []*entry, gasLimit, gasFactor uint64) {
	objects := make([]string, len(entries))
	for i, e := range entries {
		objects[i] = e.ObjectID
	}
	var current string
	persist := func(raw []byte) error {
		sum := sha256.Sum256(raw)
		// The gas the transaction was signed with, which the submitter may have raised to its
		// simulation: an out-of-gas refusal is judged against it (D9 round-01 #10).
		signedGas := gasLimit
		if g, err := chaincli.TxGasLimit(raw); err == nil && g != 0 {
			signedGas = g
		}
		tx := &txRecord{Hash: hex.EncodeToString(sum[:]), Raw: append([]byte(nil), raw...), Objects: objects, SentHeight: height, GasFactor: gasFactor, GasLimit: signedGas}
		r.mu.Lock()
		defer r.mu.Unlock()
		op, err := putOp(txKey(tx.Hash), tx)
		if err != nil {
			return err
		}
		ops := []kv.WriteOp{op}
		if current != "" {
			ops = append(ops, deleteOp(txKey(current)))
		}
		var carried []*entry
		for _, id := range objects {
			if e := r.entries[id]; e != nil && (e.Tx == "" || e.Tx == current) {
				updated := *e
				updated.Tx, updated.Held = tx.Hash, false
				op, err := putOp(entryKey(e.ObjectID), &updated)
				if err != nil {
					return err
				}
				ops = append(ops, op)
				carried = append(carried, e)
			}
		}
		if err := r.cfg.Store.WriteBatch(ops...); err != nil {
			return fmt.Errorf("store record transaction: %w", err)
		}
		delete(r.txs, current)
		r.txs[tx.Hash] = tx
		for _, e := range carried {
			e.Tx, e.Held = tx.Hash, false
			r.syncWaitingLocked(e)
		}
		current = tx.Hash
		return nil
	}
	_, err := r.cfg.Tx.SubmitRecordDispatch(ctx, msg, gasLimit, persist)
	if err == nil {
		r.broadcast(objects)
		r.log.Info("record transaction broadcast", "tx_hash", current, "entries", len(entries), "height", height)
		return
	}
	var se *coordinator.SubmissionError
	if errors.As(err, &se) && se.Phase == coordinator.SubmissionBroadcast && !se.Definitive && current != "" {
		r.broadcast(objects)
		r.log.Warn("record transaction broadcast outcome unknown; following it on chain", "tx_hash", current, "err", err)
		return
	}
	r.log.Warn("record transaction not sent; its entries go out at the next block", "entries", len(entries), "err", err)
	if errors.As(err, &se) && se.Definitive && se.Result.Code != 0 {
		r.refused(se.Result, objects, gasFactor, gasLimit, height)
	}
	if current != "" {
		r.requeue(current)
	}
}

// broadcast times the first broadcast of each entry of this run since it was handed over.
func (r *Recorder) broadcast(objects []string) {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, id := range objects {
		if _, live := r.entries[id]; !live {
			continue
		}
		if _, sent := r.sentAt[id]; sent {
			continue
		}
		r.sentAt[id] = now
		if at, ok := r.queuedAt[id]; ok {
			r.cfg.Metrics.ObserveStage(opsmetrics.StageAcceptToRecordSubmit, now.Sub(at))
		}
	}
}
