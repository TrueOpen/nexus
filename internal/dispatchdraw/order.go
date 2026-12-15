package dispatchdraw

import (
	"fmt"
	"iter"

	"github.com/TrueOpen/wire/dispatch"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// StickyParams are the chain's session stickiness limits (sticky_max_orders,
// sticky_window_blocks).
type StickyParams struct {
	MaxOrders    uint32
	WindowBlocks uint64
}

// Order is the complete dispatch order of one order: the full-pool draw, with the previous
// recorded winner moved to the front of its class when stickiness applies. It is fixed for every
// round of the order in its epoch; rosters only filter it. The index of a member is its ticket rank.
type Order struct {
	Members []dispatch.RosterMember
	// StickyApplied is the record's and every ticket's sticky_applied.
	StickyApplied bool
	// StickyRank is the rank of the promoted sticky target when StickyApplied is true (0 when
	// stakeless admission is off or the sticky target is bonded; BondedCount when unbonded).
	StickyRank uint32

	sequence       uint64
	anchorSequence uint64
	runCount       uint32
}

// NewOrder decides stickiness once, from the first round's roster and the chain's sticky state
// (StreamState's last_record_winner, sticky_anchor_sequence, sticky_anchor_height and
// sticky_run_count as of this order's admission; while earlier orders of the session are still
// unrecorded, the state they will leave once all are admitted). The previous winner moves to the front exactly
// when it is in the first roster (so it has a free slot), its run count is below MaxOrders, and
// earliestSubmitHeight is at most WindowBlocks past the run's anchor height (an
// earliestSubmitHeight below it is inside); otherwise the drawn order stands.
func NewOrder(drawn []dispatch.RosterMember, firstRoster *Roster, sticky *taskv1.DispatchStickySnapshotV1, params StickyParams, earliestSubmitHeight, orderSequence uint64) (*Order, error) {
	return NewOrderForPool(drawn, nil, firstRoster, sticky, params, earliestSubmitHeight, orderSequence)
}

// NewOrderForPool is NewOrder with optional pool class awareness: when pool has stakeless
// admission enabled, drawn is already partitioned (bonded first, unbonded second) and a sticky
// winner moves to the front of its own class (rank 0 if bonded, rank bondedCount if unbonded).
// firstRoster is the full availability roster of the round (before pass partitioning) so an
// unbonded or quota-exhausted sticky winner is still promoted within its class.
func NewOrderForPool(drawn []dispatch.RosterMember, pool *Pool, firstRoster *Roster, sticky *taskv1.DispatchStickySnapshotV1, params StickyParams, earliestSubmitHeight, orderSequence uint64) (*Order, error) {
	if len(drawn) == 0 {
		return nil, ErrNoCapacity
	}
	if firstRoster == nil {
		return nil, fmt.Errorf("dispatch order needs the first round's roster")
	}
	o := &Order{Members: append([]dispatch.RosterMember(nil), drawn...), sequence: orderSequence}
	target := -1
	if winner := sticky.GetLastRecordWinner(); winner != "" && withinStickyLimits(sticky, params, earliestSubmitHeight) {
		for i, m := range o.Members {
			if m.OperatorAddress == winner && firstRoster.Contains(m) {
				target = i
				break
			}
		}
	}
	if target >= 0 {
		dest := 0
		if pool != nil && pool.Epoch.StakelessAdmission && !pool.IsStaked(o.Members[target].OperatorAddress) {
			dest = pool.BondedCount()
		}
		if dest > target {
			dest = target
		}
		m := o.Members[target]
		copy(o.Members[dest+1:target+1], o.Members[dest:target])
		o.Members[dest] = m
		o.StickyApplied = true
		o.StickyRank = uint32(dest)
		o.anchorSequence = sticky.GetAnchorSequence()
		o.runCount = sticky.GetRunCount() + 1
	}
	return o, nil
}

// NewOrderWithPreferences builds the dispatch order from the VRF-weighted full-pool draw while
// promoting eligible preferred operators (e.g. prefix cache affinity hits and/or non-blocking
// last-known session worker) to the front of their own bond class (bonded vs unbonded under
// stakeless admission), preserving relative VRF draw order for all other members.
//
// When len(preferred) == 0, it delegates directly to NewOrderForPool. When len(preferred) > 0,
// any deterministic sticky winner within limits is appended after explicit preferred operators,
// and StickyApplied is set only if that deterministic sticky winner remains at the head of its
// bond class; otherwise StickyApplied is false and every ticket commits a fresh run
// (orderSequence, 1), which on-chain validateDispatchSticky admits unconditionally.
func NewOrderWithPreferences(
	drawn []dispatch.RosterMember,
	pool *Pool,
	firstRoster *Roster,
	sticky *taskv1.DispatchStickySnapshotV1,
	params StickyParams,
	earliestSubmitHeight, orderSequence uint64,
	preferred []string,
) (*Order, error) {
	if len(preferred) == 0 {
		return NewOrderForPool(drawn, pool, firstRoster, sticky, params, earliestSubmitHeight, orderSequence)
	}
	if len(drawn) == 0 {
		return nil, ErrNoCapacity
	}
	if firstRoster == nil {
		return nil, fmt.Errorf("dispatch order needs the first round's roster")
	}

	stickyValid := false
	stickyWinner := sticky.GetLastRecordWinner()
	if stickyWinner != "" && withinStickyLimits(sticky, params, earliestSubmitHeight) {
		for _, m := range drawn {
			if m.OperatorAddress == stickyWinner && firstRoster.Contains(m) {
				stickyValid = true
				break
			}
		}
	}

	seenPref := make(map[string]int, len(preferred)+1)
	orderedPrefs := make([]string, 0, len(preferred)+1)
	for _, op := range preferred {
		if op == "" {
			continue
		}
		if _, dup := seenPref[op]; dup {
			continue
		}
		seenPref[op] = len(orderedPrefs)
		orderedPrefs = append(orderedPrefs, op)
	}
	if stickyValid {
		if _, dup := seenPref[stickyWinner]; !dup {
			seenPref[stickyWinner] = len(orderedPrefs)
			orderedPrefs = append(orderedPrefs, stickyWinner)
		}
	}

	stakeless := pool != nil && pool.Epoch.StakelessAdmission
	reorderClass := func(slice []dispatch.RosterMember) []dispatch.RosterMember {
		if len(slice) <= 1 || len(orderedPrefs) == 0 {
			return append([]dispatch.RosterMember(nil), slice...)
		}
		byOp := make(map[string]dispatch.RosterMember, len(slice))
		for _, m := range slice {
			if firstRoster.Contains(m) {
				byOp[m.OperatorAddress] = m
			}
		}
		promoted := make([]dispatch.RosterMember, 0, len(orderedPrefs))
		promotedOps := make(map[string]bool, len(orderedPrefs))
		for _, op := range orderedPrefs {
			if m, ok := byOp[op]; ok {
				promoted = append(promoted, m)
				promotedOps[op] = true
			}
		}
		if len(promoted) == 0 {
			return append([]dispatch.RosterMember(nil), slice...)
		}
		out := make([]dispatch.RosterMember, 0, len(slice))
		out = append(out, promoted...)
		for _, m := range slice {
			if !promotedOps[m.OperatorAddress] {
				out = append(out, m)
			}
		}
		return out
	}

	var members []dispatch.RosterMember
	if stakeless {
		bc := pool.BondedCount()
		if bc > len(drawn) {
			bc = len(drawn)
		}
		bonded := reorderClass(drawn[:bc])
		unbonded := reorderClass(drawn[bc:])
		members = make([]dispatch.RosterMember, 0, len(drawn))
		members = append(members, bonded...)
		members = append(members, unbonded...)
	} else {
		members = reorderClass(drawn)
	}

	o := &Order{Members: members, sequence: orderSequence}
	if stickyValid {
		dest := 0
		if stakeless && !pool.IsStaked(stickyWinner) {
			dest = pool.BondedCount()
		}
		if dest < len(o.Members) && o.Members[dest].OperatorAddress == stickyWinner {
			o.StickyApplied = true
			o.StickyRank = uint32(dest)
			o.anchorSequence = sticky.GetAnchorSequence()
			o.runCount = sticky.GetRunCount() + 1
		}
	}
	return o, nil
}

func withinStickyLimits(s *taskv1.DispatchStickySnapshotV1, params StickyParams, esh uint64) bool {
	if s.GetRunCount() >= params.MaxOrders {
		return false
	}
	// An earliest_submit_height below the anchor height (an order signed before its anchor was
	// recorded) is at distance 0, inside the window.
	var distance uint64
	if esh > s.GetAnchorHeight() {
		distance = esh - s.GetAnchorHeight()
	}
	return distance <= params.WindowBlocks
}

// Sticky returns the ticket sticky commitments (sticky_anchor_sequence, sticky_run_count) of rank:
// the promoted previous winner's ticket continues its run; every other ticket starts a new run at
// this order.
func (o *Order) Sticky(rank uint32) (anchorSequence uint64, runCount uint32) {
	if o.StickyApplied && rank == o.StickyRank {
		return o.anchorSequence, o.runCount
	}
	return o.sequence, 1
}

// Candidate is one dispatch attempt target: a member of the order that is in the round's roster.
type Candidate struct {
	Rank                 uint32
	Member               dispatch.RosterMember
	StickyAnchorSequence uint64
	StickyRunCount       uint32
}

// Next returns the first member at rank from or later that is in roster. Members not in roster
// are skipped: they are not attempts and do not count as skips.
func (o *Order) Next(roster *Roster, from uint32) (Candidate, bool) {
	for c := range o.Candidates(roster, from) {
		return c, true
	}
	return Candidate{}, false
}

// Candidates yields, in rank order from rank from, the members of the order that are in roster.
func (o *Order) Candidates(roster *Roster, from uint32) iter.Seq[Candidate] {
	return func(yield func(Candidate) bool) {
		for i := uint64(from); i < uint64(len(o.Members)); i++ {
			m := o.Members[i]
			if !roster.Contains(m) {
				continue
			}
			rank := uint32(i)
			seq, run := o.Sticky(rank)
			if !yield(Candidate{Rank: rank, Member: m, StickyAnchorSequence: seq, StickyRunCount: run}) {
				return
			}
		}
	}
}
