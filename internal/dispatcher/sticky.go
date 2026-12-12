package dispatcher

import (
	"math"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/inflight"
)

// unknownAnchorHeight stands for the anchor height A of a run an earlier, not yet recorded order of
// the session starts: A becomes that order's record height, which is not known yet. With
// sticky_window_blocks >= 1, earliest_submit_height - A is at most 1 (since precheck admits orders
// with earliest_submit_height <= head + 1 and A >= head), so unknownAnchorHeight keeps the order
// inside the window.
const unknownAnchorHeight = math.MaxUint64

// stickyDecision is the zero-wait stickiness resolution for an order opening round 0.
//
// It never parks or blocks an order waiting for earlier concurrent orders of the same session or
// for future block heights:
//   - deterministic is non-nil only when every earlier order [NextExpectedSequence, o.st.Sequence)
//     already has an accepted winner, the chain's validateDispatchSticky continuation window is
//     guaranteed to hold at record time, and that winner is currently connected with at least one
//     local free slot;
//   - otherwise deterministic is nil (so tickets commit a chain-valid new run (orderSequence, 1)),
//     and preferredOp carries the last known session worker if it is currently connected and has
//     at least one local free slot, or "" if no known worker exists or that worker is busy.
type stickyDecision struct {
	deterministic *taskv1.DispatchStickySnapshotV1
	preferredOp   string
}

func (d *Dispatcher) isWorkerReadyForPreference(operator string) bool {
	if operator == "" || !d.cfg.Streams.Connected(operator) {
		return false
	}
	cur, ok := d.cfg.Handraises.Current(operator)
	return ok && d.slots.free(operator, cur) > 0
}

// resolveSticky computes the session stickiness decision without blocking. Caller holds o.mu;
// locks on earlier orders (lower sequence numbers of the same session) are acquired in sequence
// order, respecting the session lock hierarchy.
func (d *Dispatcher) resolveSticky(o *order, session inflight.Session) stickyDecision {
	snap := &taskv1.DispatchStickySnapshotV1{
		AnchorSequence: session.StickyAnchorSequence,
		AnchorHeight:   session.StickyAnchorHeight,
		RunCount:       session.StickyRunCount,
	}
	lastKnownOp := session.LastRecordWinner
	if lastKnownOp != "" {
		snap.LastRecordWinner = proto.String(lastKnownOp)
	}

	deterministic := true
	for seq := session.NextExpectedSequence; seq < o.st.Sequence; seq++ {
		pred := d.get(stateKey(o.st.SessionID, seq))
		if pred == nil {
			deterministic = false
			continue
		}
		pred.mu.Lock()
		w := pred.st.winner()
		var ticket taskv1.DispatchTicketV1
		ok := pred.st.Phase == phaseAccepted && w != nil && proto.Unmarshal(w.Ticket, &ticket) == nil
		pred.mu.Unlock()
		if !ok {
			deterministic = false
			continue
		}
		op := ticket.GetTarget().GetOperatorAddress()
		if op != "" {
			lastKnownOp = op
		}
		if deterministic {
			snap.LastRecordWinner = proto.String(op)
			if ticket.GetStickyAnchorSequence() == seq {
				snap.AnchorSequence, snap.AnchorHeight, snap.RunCount = seq, unknownAnchorHeight, 1
			} else {
				snap.RunCount = ticket.GetStickyRunCount()
			}
		}
	}

	stickyParams := d.params.Load().Sticky
	if deterministic && snap.AnchorHeight == unknownAnchorHeight && stickyParams.WindowBlocks == 0 &&
		snap.RunCount < stickyParams.MaxOrders &&
		o.signed.GetOrder().GetEarliestSubmitHeight() >= d.cfg.Sessions.Head() {
		// Under WindowBlocks == 0, an unrecorded predecessor could land at head < esh, which would
		// violate continuation distance 0 on chain; fall back to zero-wait new-run preference
		// instead of parking for a new block.
		deterministic = false
	}

	if deterministic {
		winner := snap.GetLastRecordWinner()
		if winner != "" && !d.isWorkerReadyForPreference(winner) {
			// Sticky worker is disconnected or has exhausted its local free slots ("busy"):
			// skip sticky promotion immediately so concurrent orders fan out without waiting.
			return stickyDecision{}
		}
		return stickyDecision{deterministic: snap}
	}

	if d.isWorkerReadyForPreference(lastKnownOp) {
		return stickyDecision{preferredOp: lastKnownOp}
	}
	return stickyDecision{}
}
