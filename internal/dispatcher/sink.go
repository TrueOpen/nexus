package dispatcher

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/diffusion"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
	"github.com/TrueOpen/nexus/internal/dispatchevidence"
	"github.com/TrueOpen/nexus/internal/dispatchstream"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

// The dispatcher is the stream hub's DispatchSink: the hub verified each answer's signature under
// the key its nonce selects for the answered ticket's order before it arrives here.
var _ dispatchstream.DispatchSink = (*Dispatcher)(nil)

// TicketProofContext implements dispatchstream.DispatchSink: the earliest_submit_height of the
// signed order a ticket of this Builder was issued for, and the bound_change_height the ticket
// commits. The height is the one the ticket's round names: a re-signed retry continues the rounds
// of a failed version under a later height, and an answer to the failed version's ticket is signed
// under the key generation of that version's. A round stored before rounds named it takes the
// order's.
func (d *Dispatcher) TicketProofContext(ticketHash []byte) (earliestSubmitHeight, boundChangeHeight uint64, ok bool) {
	d.mu.Lock()
	o := d.tickets[string(ticketHash)]
	d.mu.Unlock()
	if o == nil {
		return 0, 0, false
	}
	o.mu.Lock()
	var raw []byte
	esh := o.signed.GetOrder().GetEarliestSubmitHeight()
	for _, r := range o.st.Rounds {
		for _, a := range r.Attempts {
			if string(a.Hash) == string(ticketHash) {
				raw = a.Ticket
				if r.EarliestSubmitHeight != 0 {
					esh = r.EarliestSubmitHeight
				}
			}
		}
	}
	o.mu.Unlock()
	var ticket taskv1.DispatchTicketV1
	if raw == nil || proto.Unmarshal(raw, &ticket) != nil {
		return 0, 0, false
	}
	return esh, ticket.GetBoundChangeHeight(), true
}

// answered finds the ticket an accept or reject answers and checks the answer names that ticket's
// task, order version and target. Caller holds nothing; on success the order is locked and the
// attempt and decoded ticket returned.
func (d *Dispatcher) answered(from dispatchstream.Origin, hash []byte, chainID string, taskID, taskHash []byte, member *taskv1.CandidateMemberRefV1, schema uint32) (*order, *attemptState, *taskv1.DispatchTicketV1, error) {
	d.mu.Lock()
	o := d.tickets[string(hash)]
	d.mu.Unlock()
	if o == nil {
		return nil, nil, nil, fmt.Errorf("%w %x", ErrUnknownTicket, hash)
	}
	o.mu.Lock()
	a := o.st.attemptByHash(hash)
	var ticket taskv1.DispatchTicketV1
	if a == nil || proto.Unmarshal(a.Ticket, &ticket) != nil {
		o.mu.Unlock()
		return nil, nil, nil, fmt.Errorf("%w %x", ErrUnknownTicket, hash)
	}
	if schema != schemaVersion || chainID != ticket.GetChainId() || !bytes.Equal(taskID, ticket.GetTaskId()) || !bytes.Equal(taskHash, ticket.GetTaskHash()) ||
		!proto.Equal(member, ticket.GetTarget()) || from.Operator != a.Operator {
		o.mu.Unlock()
		return nil, nil, nil, fmt.Errorf("%w: ticket %x", ErrAnswerInvalid, hash)
	}
	// The Worker answered the offer: it no longer counts against the Worker's offers out.
	d.releaseOffer(a.Operator, a.Hash)
	return o, a, &ticket, nil
}

// HandleDispatchAccept takes a Worker's accept. Only the ticket out, answered before its accept
// deadline on the Builder's clock while the order can still be recorded in time, can win; any
// other accept is DISPATCH_TICKET_CLOSED. The winner ends the walk: the order is ACCEPTED in the
// ledger, its local free slot (reserved on dispatch) stays consumed, the record is signed, the
// winner goes to the attempt book and, in the background (finishLater), the dispatch entry to the
// Recorder. A state that cannot be stored leaves the accept unacknowledged (ErrTransient) so the
// Cortex sends it again.
//
// Only the accepted state, with its evidence, is a synced write before the accept is answered.
// The ledger's ACCEPTED and the book's PENDING winner do not wait for the disk: recover derives
// both again from that state (an accepted state under a committed entry is marked ACCEPTED and
// handed to the book and the Recorder).
func (d *Dispatcher) HandleDispatchAccept(ctx context.Context, from dispatchstream.Origin, m *taskv1.DispatchAcceptV1) error {
	o, a, ticket, err := d.answered(from, m.GetDispatchTicketHash(), m.GetChainId(), m.GetTaskId(), m.GetTaskHash(), m.GetMember(), m.GetSchemaVersion())
	if err != nil {
		return err
	}
	st := o.st
	if st.Phase != phaseDispatching || st.pending() != a {
		var revoke *nexusv1.DispatchStreamFrameV1
		if a.Outcome == outcomeTimeout && a.Sent {
			// How late a Worker answers a ticket that already timed out tells how far its window
			// fell short.
			d.log.Info("dispatch accept of a timed-out ticket", append([]any{"session_id", st.SessionID, "order_sequence", st.Sequence,
				"operator", a.Operator}, d.answerTiming(o, a, false)...)...)
			revoke = d.lateAcceptRevoke(o, a, ticket)
		}
		o.mu.Unlock()
		d.sendLateAcceptRevoke(ctx, a.Operator, a.Hash, revoke)
		return fmt.Errorf("%w: ticket %x is not out", ErrTicketClosed, a.Hash)
	}
	timing := d.answerTiming(o, a, true)
	taken, offers, refusals := o.timing.Attrs(), o.offers, strings.Join(o.refusals, ",")
	// The accept is judged by when it reached this Builder, not by when the stream loop got to it:
	// uplink frames of one Cortex are handled one at a time, each answer with a synced write, so
	// under a burst an accept that arrived in time could otherwise be refused for the time it spent
	// queued here behind the others. The ticket timer still closes a ticket whose accept never
	// arrived.
	arrived := d.clock.Now()
	if at, ok := dispatchstream.ArrivedAt(ctx); ok && at.Before(arrived) {
		arrived = at
	}
	if now := uint64(arrived.UnixMilli()); now > a.DeadlineMs {
		// The accept came past the deadline before the timer fired: a near miss, logged apart
		// from a ticket the Worker never answered.
		d.log.Info("dispatch accept after its deadline", append([]any{"session_id", st.SessionID, "order_sequence", st.Sequence,
			"operator", a.Operator}, timing...)...)
		d.timeoutLocked(o, a, true)
		revoke := d.lateAcceptRevoke(o, a, ticket)
		out := d.step(ctx, o)
		o.mu.Unlock()
		d.sendLateAcceptRevoke(ctx, a.Operator, a.Hash, revoke)
		d.finish(ctx, out)
		return fmt.Errorf("%w: accept of ticket %x after its deadline", ErrTicketClosed, a.Hash)
	}
	if deadline, ok := d.liveRecordDeadline(ctx, o); ok && TooLateToRecord(d.cfg.Sessions.Head(), deadline) {
		// The entry can no longer be recorded in time, and a late record is charged to this
		// Builder. The Worker answered in time, so the attempt is not its timeout: it is VOIDED
		// with the accept kept as received, the reject rate is not fed, and the order fails on its
		// record deadline.
		a.Outcome, a.LateAccept, a.LateAcceptDigest = outcomeVoided, from.Raw, append([]byte(nil), from.Digest[:]...)
		out := d.fail(o, fmt.Errorf("%w: deadline %d", ErrRecordDeadline, deadline))
		o.mu.Unlock()
		d.finish(ctx, out)
		return fmt.Errorf("%w: accept of ticket %x after the record deadline %d", ErrTicketClosed, a.Hash, deadline)
	}
	key := d.cfg.Signer.Key()
	if key.Revoked {
		// This Builder's current service key was revoked after it signed the ticket: it signs no
		// record, and the chain would admit none. The attempt is VOIDED with the accept kept as
		// received, as above, and the order fails as no capacity.
		a.Outcome, a.LateAccept, a.LateAcceptDigest = outcomeVoided, from.Raw, append([]byte(nil), from.Digest[:]...)
		out := d.fail(o, fmt.Errorf("%w: %w", dispatchdraw.ErrNoCapacity, servicekey.ErrRevoked))
		o.mu.Unlock()
		d.finish(ctx, out)
		return fmt.Errorf("%w: accept of ticket %x while this Builder's service key is revoked", ErrTicketClosed, a.Hash)
	}
	prev := cloneState(st)
	a.Outcome = outcomeAccepted
	// The accepted ticket keeps its slot until the Worker's next handraise, which counts its lease.
	d.slots.accepted(a.Operator, a.Hash, d.clock.Now())
	st.Phase, st.Accept, st.AcceptDigest = phaseAccepted, from.Raw, append([]byte(nil), from.Digest[:]...)
	// A Worker serves the input others refused after reading it: each held refusal was not
	// corroborated, and costs its operator one reject (stored released with the accept).
	refusers := st.takeHeldRefusers()
	record, err := buildRecord(d.cfg.ChainID, d.cfg.Builder, st, ticket, a.Hash)
	if err == nil {
		st.Record, _, err = signRecord(key, record)
	}
	if err == nil {
		err = d.saveWithEvidence(st)
	}
	if err != nil {
		o.st = prev
		o.mu.Unlock()
		return fmt.Errorf("%w: store accept: %v", dispatchstream.ErrTransient, err)
	}
	if o.timer != nil {
		o.timer.Stop()
	}
	d.bindAcceptedAffinityAnchor(o, a.Operator)
	if err := d.cfg.Ledger.MarkAccepted(st.SessionID, st.Sequence); err != nil {
		d.log.Error("accept not written to the ledger", "session_id", st.SessionID, "order_sequence", st.Sequence, "err", err)
	}
	if d.cfg.Quota != nil {
		d.cfg.Quota.Extend(stateKey(st.SessionID, st.Sequence), quotaRecordHold)
	}
	d.recordOutcome(o, a, opsmetrics.OutcomeAccepted)
	for _, operator := range refusers {
		d.log.Info("input refusal not corroborated: another Worker accepted the order; counted as a reject",
			"session_id", st.SessionID, "order_sequence", st.Sequence, "operator", operator)
		d.recordReject(o, operator)
	}
	if !o.ticketAt.IsZero() {
		d.cfg.Metrics.ObserveStage(opsmetrics.StageTicketToAccept, d.clock.Now().Sub(o.ticketAt))
	}
	d.cfg.Metrics.Accepted(st.TaskID)
	if st.stakeless() && a.Rank >= st.BondedCount {
		d.cfg.Metrics.Inc(opsmetrics.CounterWinnerClass, opsmetrics.WinnerUnstaked)
	} else {
		d.cfg.Metrics.Inc(opsmetrics.CounterWinnerClass, opsmetrics.WinnerBonded)
	}
	d.orderLeft(st, "accepted")
	out := done{session: st.SessionID, sequence: st.Sequence, taskID: st.TaskID, worker: a.Operator, ticket: [32]byte(a.Hash)}
	if entry, ok := d.cfg.Ledger.Get(st.SessionID, st.Sequence); ok {
		out.accepted, err = d.bundle(st, entry, d.recordDeadline(o, entry))
	} else {
		err = errors.New("ledger entry missing")
	}
	o.mu.Unlock()
	if err != nil {
		d.log.Error("accepted order has no dispatch entry", "session_id", out.session, "order_sequence", out.sequence, "err", err)
		out.accepted = nil
		d.cfg.Observer.DispatchAccepted(out.session, out.taskID, out.ticket, out.worker)
		return nil
	}
	timing = append(timing, "offers", offers, "refusals", refusals)
	d.log.Info("dispatch accepted", append(append([]any{"session_id", out.session, "order_sequence", out.sequence, "worker", out.worker}, timing...), taken...)...)
	d.accepted(out.accepted)
	d.finishLater(out)
	return nil
}

// lateAcceptRevoke builds the signed DispatchRevokeV1 that answers a Worker's accept of a ticket
// that timed out with its input sent inline (attemptState.InlineInput). Such a Worker verified the
// input it was pushed and, as far as it knows, holds an accepted order: without an answer it
// computes an order this Builder already offered elsewhere and keeps a slot for it until the
// ticket's claim height. The revoke is the one Builder message that ends a ticket at the Worker:
// it stops the inference, returns the lease and keeps the ticket unclaimed. Its reason is RBF, the
// only value of the closed DispatchRevokeReasonV1 registry (wire PHASE1_CONTRACT "Inline offer
// input"). A ticket whose input was not inline keeps the earlier behaviour (no answer): its Worker
// holds no input and computes nothing. nil when there is nothing to send or it cannot be signed.
// Caller holds o.mu.
func (d *Dispatcher) lateAcceptRevoke(o *order, a *attemptState, ticket *taskv1.DispatchTicketV1) *nexusv1.DispatchStreamFrameV1 {
	if !a.InlineInput || o.lateRevoked[string(a.Hash)] {
		return nil
	}
	key := d.cfg.Signer.Key()
	if key.Revoked {
		return nil
	}
	revoke := &nexusv1.DispatchRevokeV1{
		TaskId: append([]byte(nil), ticket.GetTaskId()...), DispatchTicketHash: append([]byte(nil), a.Hash...),
		RevokedHeight: d.cfg.Sessions.Head(), Reason: nexusv1.DispatchRevokeReasonV1_DISPATCH_REVOKE_REASON_V1_RBF,
	}
	if _, _, err := signTicketBound(key, ticket.GetServiceAuthorizationNonce(), revokeName, revoke,
		func(nonce uint64) { revoke.ServiceAuthorizationNonce = nonce }, func(sig []byte) { revoke.BuilderServiceSignature = sig }); err != nil {
		d.log.Warn("late accept of an inline offer not answered with a revoke", "session_id", o.st.SessionID, "order_sequence", o.st.Sequence,
			"operator", a.Operator, "err", err)
		return nil
	}
	if o.lateRevoked == nil {
		o.lateRevoked = map[string]bool{}
	}
	o.lateRevoked[string(a.Hash)] = true
	return &nexusv1.DispatchStreamFrameV1{Message: &nexusv1.DispatchStreamFrameV1_Revoke{Revoke: revoke}}
}

// sendLateAcceptRevoke sends the revoke lateAcceptRevoke built, outside the order's lock. A send
// that fails is logged: the Worker then behaves as before this message existed.
func (d *Dispatcher) sendLateAcceptRevoke(ctx context.Context, operator string, ticket []byte, revoke *nexusv1.DispatchStreamFrameV1) {
	if revoke == nil {
		return
	}
	if err := d.cfg.Streams.Send(ctx, operator, revoke); err != nil {
		d.log.Warn("revoke of a late-accepted inline ticket not sent", "operator", operator, "ticket", fmt.Sprintf("%x", ticket), "err", err)
		return
	}
	d.log.Info("late accept of an inline offer answered with a revoke", "operator", operator, "ticket", fmt.Sprintf("%x", ticket))
}

// HandleDispatchReject takes a Worker's reject of the ticket out: the attempt is REJECTED with
// the reject's digest (its bytes are kept for a skip challenge), it counts as a skip and in the
// Worker's reject rate when it advertised a free slot, and the walk goes on.
//
// INVALID_TICKET is the one reason a Worker may give without it counting at once. The chain counts
// it against nobody because it cannot tell a ticket the Builder got wrong from a Worker that picks
// its orders; this Builder knows its tickets are well formed, so:
//   - an INVALID_TICKET from a Worker that read nothing of the input at the offer stage
//     (InputReads == 0) counts like any other reject;
//   - one after an offer-stage read is an input refusal: the Worker says the input breaks its
//     rules. It is held on the order. If another Worker then accepts the order the input was
//     serviceable, and each held refuser's operator gets one reject. If
//     dispatch.input_refusal_limit distinct operators refused it, the refusals corroborate each
//     other: the order fails (ErrInputRefusedByWorkers) and none of them counts. An order that ends
//     any other way counts none.
//
// Operators, not Workers or tickets, are counted, so one operator's identities refuse once.
// Colluding operators, as many as the limit, can still fail an order; each of them is bonded and
// identified. A reject of a ticket no longer out changes nothing.
func (d *Dispatcher) HandleDispatchReject(ctx context.Context, from dispatchstream.Origin, m *taskv1.DispatchRejectV1) error {
	o, a, _, err := d.answered(from, m.GetDispatchTicketHash(), m.GetChainId(), m.GetTaskId(), m.GetTaskHash(), m.GetMember(), m.GetSchemaVersion())
	if err != nil {
		return err
	}
	st := o.st
	if st.Phase != phaseDispatching || st.pending() != a {
		o.mu.Unlock()
		return fmt.Errorf("%w: ticket %x is not out", ErrTicketClosed, a.Hash)
	}
	reason := m.GetRejectReason()
	if reason == taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_UNSPECIFIED || taskv1.DispatchRejectReasonV1_name[int32(reason)] == "" {
		o.mu.Unlock()
		return fmt.Errorf("%w: ticket %x invalid reject_reason %d", ErrAnswerInvalid, a.Hash, reason)
	}
	timing := d.answerTiming(o, a, true)
	prev := cloneState(st)
	a.Outcome, a.Reject, a.RejectDigest, a.RejectReason = outcomeRejected, from.Raw, append([]byte(nil), from.Digest[:]...), reason
	st.Skips++
	// An input refusal: the Worker read the input before it answered, and its input rules refuse
	// what this Builder's accepted (wire PHASE1_CONTRACT "Offer-stage input read"). Inline offer
	// input does not count as a read: it goes to text orders only, which have no offer-stage
	// input rules, so an INVALID_TICKET after it counts like any other reject.
	inputRefusal := reason == taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_INVALID_TICKET && a.InputReads > 0
	refused := false
	var refusals uint32
	if inputRefusal {
		refusals = st.addInputRefusal(a.Operator)
		limit := d.cfg.Dispatch.InputRefusalLimit
		refused = limit != 0 && refusals >= limit
	}
	if err := d.save(st); err != nil {
		o.st = prev
		o.mu.Unlock()
		return fmt.Errorf("%w: store reject: %v", dispatchstream.ErrTransient, err)
	}
	if o.timer != nil {
		o.timer.Stop()
	}
	d.slots.settle(a.Operator, a.Hash, false)
	var hadFree bool
	if a.HadFreeSlot != nil {
		hadFree = *a.HadFreeSlot
	} else {
		current, _ := d.cfg.Handraises.Current(a.Operator)
		hadFree = d.slots.free(a.Operator, current, d.clock.Now()) > 0
	}
	outcome := opsmetrics.OutcomeRejectedWithoutFreeSlot
	if hadFree {
		outcome = opsmetrics.OutcomeRejected
	}
	d.cfg.Metrics.Inc(opsmetrics.CounterSkips, opsmetrics.SkipRejected)
	if inputRefusal {
		// Held until the order ends: see the function's comment.
		d.cfg.Metrics.WorkerOutcome(a.Operator, a.Tier, opsmetrics.OutcomeRejectedInvalidTicket)
	} else if reason == taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_NO_CAPACITY && d.overExemptBudget(o.signed.GetOrder()) {
		// Not a ticket the reject rate is measured on: the order asks for more than every Worker
		// is expected to serve, so refusing it says nothing about the Worker.
		d.cfg.Metrics.WorkerOutcome(a.Operator, a.Tier, opsmetrics.OutcomeRejectedOverExemptBudget)
	} else {
		d.recordOutcome(o, a, outcome)
	}
	o.refusals = append(o.refusals, strings.TrimPrefix(reason.String(), "DISPATCH_REJECT_REASON_V1_"))
	d.log.Info("dispatch rejected", append([]any{"session_id", st.SessionID, "order_sequence", st.Sequence, "operator", a.Operator,
		"reject_reason", reason.String(), "free_slot", outcome == opsmetrics.OutcomeRejected, "input_read", a.InputReads > 0}, timing...)...)
	var out done
	if refused {
		out = d.fail(o, fmt.Errorf("%w: %d distinct operators refused it INVALID_TICKET", ErrInputRefusedByWorkers, refusals))
	} else {
		out = d.step(ctx, o)
	}
	o.mu.Unlock()
	d.finish(ctx, out)
	return nil
}

// overExemptBudget reports an order above this Builder's reject-rate exemption bounds: its output
// budget or its input size is more than every Worker of the network is expected to serve. Both are
// fields of the user-signed order, so the Worker cannot claim the exemption for another order.
func (d *Dispatcher) overExemptBudget(o *taskv1.TaskOrderV3) bool {
	return d.cfg.Dispatch.RejectRateExempt(o.GetModelId(), o.GetProfileVersion()).
		Exempts(uint64(o.GetGenerationParams().GetMaxOutputTokens()), o.GetInputSizeBytes())
}

// offerStageAcceptDigest is the dispatch_accept_digest of an offer-stage input read: 32 zero
// bytes, which no accept digest is.
var offerStageAcceptDigest [32]byte

// maxOfferInputReads bounds the offer-stage reads served for one ticket: a Worker that lost the
// stream mid-read asks again, nothing else needs more.
const maxOfferInputReads = 3

// HandleDispatchInputRequest serves the order's input to the Worker that won it: the request must
// name the winner ticket of an ACCEPTED order, come from its target and carry the
// dispatch_accept_digest of the accept this Builder holds. The input goes back as signed
// DispatchInputResponseV1 chunks of at most InputChunkBytes. A request whose
// dispatch_accept_digest is 32 zero bytes is an offer-stage read (serveOfferInput).
func (d *Dispatcher) HandleDispatchInputRequest(ctx context.Context, from dispatchstream.Origin, m *nexusv1.DispatchInputRequestV1) error {
	if bytes.Equal(m.GetDispatchAcceptDigest(), offerStageAcceptDigest[:]) {
		return d.serveOfferInput(ctx, from, m)
	}
	d.mu.Lock()
	o := d.tickets[string(m.GetDispatchTicketHash())]
	d.mu.Unlock()
	if o == nil {
		return d.serveRecordedInput(ctx, from, m)
	}
	o.mu.Lock()
	st := o.st
	w := st.winner()
	var ticket taskv1.DispatchTicketV1
	ok := st.Phase == phaseAccepted && w != nil && bytes.Equal(w.Hash, m.GetDispatchTicketHash()) && w.Operator == from.Operator &&
		proto.Unmarshal(w.Ticket, &ticket) == nil && proto.Equal(m.GetMember(), ticket.GetTarget()) &&
		bytes.Equal(m.GetTaskId(), ticket.GetTaskId()) && bytes.Equal(m.GetDispatchAcceptDigest(), st.AcceptDigest)
	sessionID, taskID, taskHash := st.SessionID, st.TaskID, st.TaskHash
	inputHash := o.signed.GetOrder().GetInputHash()
	o.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: ticket %x is not an accepted winner with that accept", ErrInputRefused, m.GetDispatchTicketHash())
	}
	return d.sendInput(ctx, from.Operator, sessionID, taskID, taskHash, ticket.GetTaskId(), m.GetDispatchTicketHash(), inputHash,
		ticket.GetServiceAuthorizationNonce())
}

// dispatchAcceptMessage is the wire name of DispatchAcceptV1, which selects its signing projection.
const dispatchAcceptMessage = "task.v1.DispatchAcceptV1"

// EvidenceReader reads the dispatch evidence of a ticket (dispatchevidence.Store).
type EvidenceReader interface {
	ByTicket(hash []byte) (*dispatchevidence.Order, *dispatchevidence.Attempt, bool, error)
}

// serveRecordedInput serves the input request of a winner whose order this Builder no longer
// holds because the chain recorded it (Recorded forgets the order). The first input request rides
// right behind the accept, but on a slow link it can arrive after the record, which may follow
// the accept within a second; every retry of it was then refused as an unknown ticket and the
// Worker, whose only input source is this stream, could never start the task. The request is
// checked against the retained evidence exactly as against a live order: this Builder's own
// order, recorded, the ticket named is the accepted winner's, the requester is its target, and
// the dispatch_accept_digest is the digest of the accept the evidence holds.
func (d *Dispatcher) serveRecordedInput(ctx context.Context, from dispatchstream.Origin, m *nexusv1.DispatchInputRequestV1) error {
	unknown := fmt.Errorf("%w: unknown ticket %x", ErrInputRefused, m.GetDispatchTicketHash())
	reader, ok := d.cfg.Evidence.(EvidenceReader)
	if !ok {
		return unknown
	}
	ev, att, found, err := reader.ByTicket(m.GetDispatchTicketHash())
	if err != nil {
		return fmt.Errorf("%w: read dispatch evidence: %v", dispatchstream.ErrTransient, err)
	}
	if !found || att == nil || ev.Builder != "" || !ev.Recorded || len(ev.Accept) == 0 {
		return unknown
	}
	var accept taskv1.DispatchAcceptV1
	var ticket taskv1.DispatchTicketV1
	var signed taskv1.SignedOrderV2
	digest, derr := dispatch.SigningDigest(dispatchAcceptMessage, ev.Accept)
	ok = derr == nil && proto.Unmarshal(ev.Accept, &accept) == nil && proto.Unmarshal(att.Ticket, &ticket) == nil &&
		proto.Unmarshal(ev.SignedOrder, &signed) == nil &&
		bytes.Equal(accept.GetDispatchTicketHash(), m.GetDispatchTicketHash()) && bytes.Equal(att.Hash, m.GetDispatchTicketHash()) &&
		att.Operator == from.Operator && proto.Equal(m.GetMember(), ticket.GetTarget()) &&
		bytes.Equal(m.GetTaskId(), ticket.GetTaskId()) && bytes.Equal(accept.GetTaskHash(), ticket.GetTaskHash()) &&
		hex.EncodeToString(ticket.GetTaskHash()) == ev.TaskHash && bytes.Equal(m.GetDispatchAcceptDigest(), digest[:])
	if !ok {
		return fmt.Errorf("%w: ticket %x is not the recorded accepted winner with that accept", ErrInputRefused, m.GetDispatchTicketHash())
	}
	return d.sendInput(ctx, from.Operator, ev.SessionID, ev.TaskID, ev.TaskHash, ticket.GetTaskId(), m.GetDispatchTicketHash(),
		signed.GetOrder().GetInputHash(), ticket.GetServiceAuthorizationNonce())
}

// sendInput sends the input as signed chunks answering the ticket of ticketHash, whose nonce is
// ticketNonce. Each chunk is signed with the current service key. The chunks go to the stream as
// one batch: one synced write for the whole input instead of one per chunk; the stream keeps every
// chunk until the Cortex acknowledged it either way, so the memory held is the same.
func (d *Dispatcher) sendInput(ctx context.Context, operator, sessionID, taskID, taskHash string, rawTaskID, ticketHash, inputHash []byte, ticketNonce uint64) error {
	input, size, err := d.cfg.Inputs.OpenInput(ctx, sessionID, taskID, taskHash)
	if err != nil {
		return fmt.Errorf("%w: open input: %v", dispatchstream.ErrTransient, err)
	}
	defer input.Close()
	chunk := d.cfg.InputChunkBytes
	count := (size + chunk - 1) / chunk
	if size == 0 || count > uint64(^uint32(0)) {
		return fmt.Errorf("%w: input of %d bytes cannot be served", ErrInputRefused, size)
	}
	buf := make([]byte, chunk)
	frames := make([]*nexusv1.DispatchStreamFrameV1, 0, count)
	for index := uint64(0); index < count; index++ {
		n := min(chunk, size-index*chunk)
		if _, err := io.ReadFull(input, buf[:n]); err != nil {
			return fmt.Errorf("%w: read input: %v", dispatchstream.ErrTransient, err)
		}
		resp := &nexusv1.DispatchInputResponseV1{
			TaskId:             append([]byte(nil), rawTaskID...),
			DispatchTicketHash: append([]byte(nil), ticketHash...),
			InputHash:          append([]byte(nil), inputHash...),
			InputSizeBytes:     size,
			Input:              append([]byte(nil), buf[:n]...),
			ChunkIndex:         uint32(index),
			ChunkCount:         uint32(count),
		}
		if _, _, err := signInputResponse(d.cfg.Signer.Key(), ticketNonce, resp); err != nil {
			return fmt.Errorf("%w: %v", dispatchstream.ErrTransient, err)
		}
		frames = append(frames, &nexusv1.DispatchStreamFrameV1{Message: &nexusv1.DispatchStreamFrameV1_InputResponse{InputResponse: resp}})
	}
	if err := d.cfg.Streams.SendBatch(ctx, operator, frames); err != nil {
		return fmt.Errorf("%w: send input: %v", dispatchstream.ErrTransient, err)
	}
	return nil
}

// serveOfferInput serves an offer-stage read (wire PHASE1_CONTRACT "Offer-stage input read"): the
// input of an image, video or speech order goes to the Worker whose ticket is out, before it
// answers, so it can check the input against its own rules and refuse INVALID_TICKET rather than
// accept an order it cannot build a request from and time out on it. The request must name the
// ticket out, come from its target, arrive before the ticket's accept deadline, and the order's
// input must be at most dispatch.offer_input_max_bytes; at most maxOfferInputReads are served
// per ticket. The Worker already sees the input of every order it wins, so this shows it nothing
// it would not see anyway. The chunks are the same signed DispatchInputResponseV1 as after the
// accept.
func (d *Dispatcher) serveOfferInput(ctx context.Context, from dispatchstream.Origin, m *nexusv1.DispatchInputRequestV1) error {
	d.mu.Lock()
	o := d.tickets[string(m.GetDispatchTicketHash())]
	d.mu.Unlock()
	if o == nil {
		return fmt.Errorf("%w: offer-stage read of unknown ticket %x", ErrInputRefused, m.GetDispatchTicketHash())
	}
	o.mu.Lock()
	st, order := o.st, o.signed.GetOrder()
	a := st.pending()
	var ticket taskv1.DispatchTicketV1
	refusal := ""
	switch limit := d.cfg.Dispatch.OfferInputMaxBytes; {
	case st.Phase != phaseDispatching || a == nil || !a.Sent || !bytes.Equal(a.Hash, m.GetDispatchTicketHash()) || a.Operator != from.Operator ||
		proto.Unmarshal(a.Ticket, &ticket) != nil || !proto.Equal(m.GetMember(), ticket.GetTarget()) || !bytes.Equal(m.GetTaskId(), ticket.GetTaskId()):
		refusal = "it does not name the ticket out to this Worker"
	case limit == 0 || !diffusion.IsDiffusionTaskType(order.GetTaskType()):
		refusal = "this Builder serves no offer-stage read for the order"
	case order.GetInputSizeBytes() > limit:
		refusal = fmt.Sprintf("the input of %d bytes is above dispatch.offer_input_max_bytes %d", order.GetInputSizeBytes(), limit)
	case uint64(d.clock.Now().UnixMilli()) >= a.DeadlineMs:
		refusal = "the ticket's accept deadline passed"
	case a.InputReads >= maxOfferInputReads:
		refusal = "the ticket's offer-stage reads are used up"
	}
	if refusal != "" {
		o.mu.Unlock()
		return fmt.Errorf("%w: offer-stage read of ticket %x: %s", ErrInputRefused, m.GetDispatchTicketHash(), refusal)
	}
	a.InputReads++
	sessionID, taskID, taskHash, inputHash := st.SessionID, st.TaskID, st.TaskHash, order.GetInputHash()
	o.mu.Unlock()
	return d.sendInput(ctx, from.Operator, sessionID, taskID, taskHash, ticket.GetTaskId(), m.GetDispatchTicketHash(), inputHash,
		ticket.GetServiceAuthorizationNonce())
}
