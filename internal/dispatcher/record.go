package dispatcher

import (
	"fmt"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/inflight"
)

// buildRecord is the unsigned DispatchRecordV1 of an accepted order. The fields the chain compares
// with the winner ticket (reference height, pool snapshot, VRF epoch, output, proof and scheme,
// bound_change_height and the sticky commitments) are copied from that ticket; sticky_applied is
// the order's first-round decision, true even when the promoted Worker did not win. The rounds
// list every attempt in rank order with its outcome, the reject digest of a REJECTED attempt and
// the RTT tier of a TIMEOUT.
//
// For an order without a winner (the evidence of a failed order) winner is its last ticket and
// winnerHash zero32: the record then only shows how each attempt ended.
func buildRecord(chainID, builder string, st *orderState, winner *taskv1.DispatchTicketV1, winnerHash []byte) (*taskv1.DispatchRecordV1, error) {
	r := &taskv1.DispatchRecordV1{
		SchemaVersion:           schemaVersion,
		ChainId:                 chainID,
		TaskId:                  mustHex(st.TaskID),
		TaskHash:                mustHex(st.TaskHash),
		SessionId:               append([]byte(nil), winner.GetSessionId()...),
		OrderSequence:           st.Sequence,
		BuilderAddress:          builder,
		ReferenceHeight:         winner.GetReferenceHeight(),
		CandidatePoolSnapshotId: append([]byte(nil), winner.GetCandidatePoolSnapshotId()...),
		VrfEpoch:                winner.GetVrfEpoch(),
		VrfOutput:               append([]byte(nil), winner.GetVrfOutput()...),
		VrfProof:                append([]byte(nil), winner.GetVrfProof()...),
		RandomnessScheme:        winner.GetRandomnessScheme(),
		BoundChangeHeight:       winner.GetBoundChangeHeight(),
		StickyAnchorSequence:    winner.GetStickyAnchorSequence(),
		StickyRunCount:          winner.GetStickyRunCount(),
		StickyApplied:           st.StickyApplied,
		DispatchTicketHash:      append([]byte(nil), winnerHash...),
	}
	for _, round := range st.Rounds {
		out := &taskv1.DispatchRoundV1{
			DispatchRound:       round.Number,
			HandraiseRootDigest: append([]byte(nil), round.RootDigest...),
			Pass:                round.Pass,
		}
		for i, a := range round.Attempts {
			var ticket taskv1.DispatchTicketV1
			if err := proto.Unmarshal(a.Ticket, &ticket); err != nil {
				return nil, fmt.Errorf("stored ticket of rank %d: %w", a.Rank, err)
			}
			if i == 0 {
				out.RosterHash = append([]byte(nil), ticket.GetRosterHash()...)
			}
			attempt := &taskv1.DispatchAttemptV1{
				DispatchTicketHash:   append([]byte(nil), a.Hash...),
				Rank:                 a.Rank,
				Member:               ticket.GetTarget(),
				Outcome:              a.Outcome,
				RejectDigestOrZero32: make([]byte, 32),
			}
			switch a.Outcome {
			case outcomeRejected:
				attempt.RejectDigestOrZero32 = append([]byte(nil), a.RejectDigest...)
				reason := a.RejectReason
				if reason == taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_UNSPECIFIED && len(a.Reject) > 0 {
					var rej taskv1.DispatchRejectV1
					if proto.Unmarshal(a.Reject, &rej) == nil {
						reason = rej.GetRejectReason()
					}
				}
				attempt.RejectReason = reason
			case outcomeTimeout:
				attempt.TimeoutTierOrZero = a.timeoutValue()
			}
			out.Attempts = append(out.Attempts, attempt)
		}
		r.Rounds = append(r.Rounds, out)
	}
	return r, nil
}

// bundle is the dispatch entry of an accepted order from its stored bytes, with its record deadline
// and the session's record_deadline_blocks from its ledger entry e.
func (d *Dispatcher) bundle(st *orderState, e inflight.Entry, deadline uint64) (*Bundle, error) {
	w := st.winner()
	if w == nil || len(st.Accept) == 0 || len(st.Record) == 0 {
		return nil, fmt.Errorf("order has no complete accept")
	}
	entry := &taskv1.DispatchEntryV1{
		SignedOrder:  &taskv1.SignedOrderV2{},
		Record:       &taskv1.DispatchRecordV1{},
		WinnerTicket: &taskv1.DispatchTicketV1{},
		Accept:       &taskv1.DispatchAcceptV1{},
	}
	for _, part := range []struct {
		raw []byte
		msg proto.Message
	}{{st.SignedOrder, entry.SignedOrder}, {st.Record, entry.Record}, {w.Ticket, entry.WinnerTicket}, {st.Accept, entry.Accept}} {
		if err := proto.Unmarshal(part.raw, part.msg); err != nil {
			return nil, fmt.Errorf("stored dispatch entry part: %w", err)
		}
	}
	return &Bundle{SessionID: st.SessionID, Sequence: st.Sequence, TaskID: st.TaskID, Deadline: deadline, DeadlineBlocks: e.DeadlineBlocks, Entry: entry,
		InputTokens: st.InputTokens}, nil
}
