package dispatcher

import (
	"encoding/hex"
	"math"
	"math/bits"
	"slices"

	"github.com/TrueOpen/wire/dispatch"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/billingcheck"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
)

func (d *Dispatcher) billingDemotionActive() bool {
	return d.cfg.Dispatch.BillingDemotion.Enabled && d.cfg.BillingDemoter != nil
}

func (d *Dispatcher) orderModelHex(o *order) string {
	if o == nil || o.signed == nil || o.signed.GetOrder() == nil {
		return ""
	}
	return hex.EncodeToString(o.signed.GetOrder().GetModelId())
}

// billingPaused reports whether operator is currently paused (0.0x) by C6 §3.3 billing anomaly
// demotion on o's model. Always returns false when Dispatch.BillingDemotion.Enabled is false.
func (d *Dispatcher) billingPaused(o *order, operator string) bool {
	if !d.billingDemotionActive() || operator == "" {
		return false
	}
	multBps, paused := d.cfg.BillingDemoter.WorkerBillingPriority(d.orderModelHex(o), operator, d.cfg.Sessions.Head())
	return paused || multBps == 0
}

func billingStickyWithinLimits(s *taskv1.DispatchStickySnapshotV1, params dispatchdraw.StickyParams, esh uint64) bool {
	if s == nil || s.GetLastRecordWinner() == "" || s.GetRunCount() >= params.MaxOrders {
		return false
	}
	var distance uint64
	if esh > s.GetAnchorHeight() {
		distance = esh - s.GetAnchorHeight()
	}
	return distance <= params.WindowBlocks
}

// scaleBillingWeight computes floor(baseWeight * multBps / 10000) >= 1 when exactScale is false,
// or exact baseWeight * multBps when exactScale is true (preserving exact 1.0x : 0.5x : 0.1x
// ratios even on small integer weights such as CandidateWeight == 1).
func scaleBillingWeight(baseWeight uint64, multBps uint32, exactScale bool) uint64 {
	if baseWeight == 0 || multBps == 0 {
		return 0
	}
	if exactScale {
		return baseWeight * uint64(multBps)
	}
	hi, lo := bits.Mul64(baseWeight, uint64(multBps))
	q, _ := bits.Div64(hi, lo, uint64(billingcheck.PriorityMultiplierNormalBps))
	if q == 0 {
		return 1
	}
	return q
}

// applyBillingPriorityPreferences orders eligible roster candidates by true C6 §3.3 scheduling
// weights (multiplying each unpaused candidate's frozen CandidateWeight by its billing multiplier:
// 10000 bps [1.0x], 5000 bps [0.5x], or 1000 bps [0.1x]) using deterministic without-replacement
// VRF rejection sampling, leaving 0 bps / paused members at the tail where issue() skips them
// unsent with SkipWorkerPaused.
//
// When BillingCheck.Enabled is false or every roster member is at full 10000 bps priority, it
// returns (basePrefs, sticky, false) so baseline D2 VRF and deterministic sticky behavior remain
// byte-identical.
func (d *Dispatcher) applyBillingPriorityPreferences(
	o *order,
	draw *dispatchdraw.Draw,
	firstRoster *dispatchdraw.Roster,
	basePrefs []string,
	sticky *taskv1.DispatchStickySnapshotV1,
	stickyParams dispatchdraw.StickyParams,
	esh uint64,
) ([]string, *taskv1.DispatchStickySnapshotV1, bool) {
	if !d.billingDemotionActive() || firstRoster == nil || draw == nil || len(draw.Drawn) == 0 {
		return basePrefs, sticky, false
	}
	modelID := d.orderModelHex(o)
	head := d.cfg.Sessions.Head()

	type candidatePrio struct {
		member  dispatch.RosterMember
		multBps uint32
		paused  bool
	}
	byOp := make(map[string]candidatePrio, len(draw.Drawn))
	unpausedMembers := make([]candidatePrio, 0, len(draw.Drawn))
	anyDemotedOrPaused := false
	var sumBaseWeight uint64
	sumOverflow := false

	for _, m := range draw.Drawn {
		if !firstRoster.Contains(m) {
			continue
		}
		op := m.OperatorAddress
		if _, seen := byOp[op]; seen {
			continue
		}
		mult, paused := d.cfg.BillingDemoter.WorkerBillingPriority(modelID, op, head)
		if paused || mult == 0 {
			paused = true
			mult = 0
		} else if mult > billingcheck.PriorityMultiplierNormalBps {
			mult = billingcheck.PriorityMultiplierNormalBps
		}
		cp := candidatePrio{member: m, multBps: mult, paused: paused}
		byOp[op] = cp
		if paused || mult < billingcheck.PriorityMultiplierNormalBps {
			anyDemotedOrPaused = true
		}
		if !paused && m.CandidateWeight > 0 {
			unpausedMembers = append(unpausedMembers, cp)
			if sumBaseWeight > math.MaxUint64-m.CandidateWeight {
				sumOverflow = true
			} else {
				sumBaseWeight += m.CandidateWeight
			}
		}
	}
	if !anyDemotedOrPaused {
		return basePrefs, sticky, false
	}

	// Demoted or paused sticky winners lose front-of-line session sticky promotion so stickiness
	// cannot bypass C6 §3.3 weight reduction or dispatch pause.
	stickyOut := sticky
	stickyWinner := sticky.GetLastRecordWinner()
	stickyHealthy := false
	if billingStickyWithinLimits(sticky, stickyParams, esh) {
		if p, ok := byOp[stickyWinner]; ok && !p.paused && p.multBps >= billingcheck.PriorityMultiplierNormalBps {
			stickyHealthy = true
		} else {
			stickyOut = nil
		}
	} else if stickyWinner != "" {
		if p, ok := byOp[stickyWinner]; ok && (p.paused || p.multBps < billingcheck.PriorityMultiplierNormalBps) {
			stickyOut = nil
		}
	}

	out := make([]string, 0, len(unpausedMembers))
	added := make(map[string]bool, len(unpausedMembers))
	addOut := func(op string) {
		if op == "" || added[op] {
			return
		}
		added[op] = true
		out = append(out, op)
	}

	// Preserve healthy (1.0x) explicit prefix-affinity / non-blocking sticky preferences and
	// within-window deterministic sticky winner at the front.
	for _, op := range basePrefs {
		if p, ok := byOp[op]; ok && !p.paused && p.multBps >= billingcheck.PriorityMultiplierNormalBps {
			addOut(op)
		}
	}
	if stickyHealthy {
		addOut(stickyWinner)
	}

	if len(unpausedMembers) > 0 {
		// Sort by strictly ascending Slot as required by dispatch.DrawOrder.
		slices.SortFunc(unpausedMembers, func(a, b candidatePrio) int {
			if a.member.Slot < b.member.Slot {
				return -1
			}
			if a.member.Slot > b.member.Slot {
				return 1
			}
			return 0
		})
		exactScale := !sumOverflow && sumBaseWeight <= math.MaxUint64/uint64(billingcheck.PriorityMultiplierNormalBps)
		weighted := make([]dispatch.WeightedMember, 0, len(unpausedMembers))
		opBySlot := make(map[uint32]string, len(unpausedMembers))
		for _, cp := range unpausedMembers {
			wEff := scaleBillingWeight(cp.member.CandidateWeight, cp.multBps, exactScale)
			if wEff == 0 {
				continue
			}
			weighted = append(weighted, dispatch.WeightedMember{
				Slot:   cp.member.Slot,
				Weight: wEff,
			})
			opBySlot[cp.member.Slot] = cp.member.OperatorAddress
		}

		var sessionBytes []byte
		var seq uint64
		if o != nil {
			if o.signed != nil && o.signed.GetOrder() != nil {
				sessionBytes = o.signed.GetOrder().GetSessionId()
			}
			if o.st != nil {
				seq = o.st.Sequence
			}
		}
		weightedSeed := dispatch.HashFields(
			"TRUEOPEN_BILLING_WEIGHTED_DRAW_V1",
			[]byte(d.cfg.ChainID),
			draw.VRF.Output[:],
			sessionBytes,
			dispatch.Uint64(seq),
		)
		maxAttempts := uint32(256)
		if p := d.params.Load(); p != nil && p.MaxDrawAttempts > 0 {
			maxAttempts = p.MaxDrawAttempts
		}
		if drawnSlots, err := dispatch.DrawOrder(d.cfg.ChainID, weightedSeed, weighted, maxAttempts); err == nil {
			for _, slot := range drawnSlots {
				addOut(opBySlot[slot])
			}
		} else {
			for _, m := range draw.Drawn {
				if p, ok := byOp[m.OperatorAddress]; ok && !p.paused {
					addOut(m.OperatorAddress)
				}
			}
		}
	}

	return out, stickyOut, true
}
