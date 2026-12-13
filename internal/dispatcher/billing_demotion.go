package dispatcher

import (
	"encoding/hex"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/nexus/internal/billingcheck"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
)

func (d *Dispatcher) billingDemotionActive() bool {
	return d.cfg.Dispatch.BillingCheck.Enabled && d.cfg.BillingDemoter != nil
}

func (d *Dispatcher) orderModelHex(o *order) string {
	if o == nil || o.signed == nil || o.signed.GetOrder() == nil {
		return ""
	}
	return hex.EncodeToString(o.signed.GetOrder().GetModelId())
}

// billingPaused reports whether operator is currently paused (0.0x) by C6 §3.3 billing anomaly
// demotion on o's model. Always returns false when Dispatch.BillingCheck.Enabled is false.
func (d *Dispatcher) billingPaused(o *order, operator string) bool {
	if !d.billingDemotionActive() || operator == "" {
		return false
	}
	multBps, paused := d.cfg.BillingDemoter.WorkerBillingPriority(d.orderModelHex(o), operator, d.cfg.Sessions.Head())
	return paused || multBps == 0
}

// applyBillingPriorityPreferences orders eligible roster candidates by C6 §3.3 priority tier
// (10000 bps [1.0x] -> 5000 bps [0.5x] -> 1000 bps [0.1x], leaving 0 bps / paused members at the
// tail) while preserving relative VRF draw order within each tier. When BillingCheck.Enabled is
// false or every roster member is at full 10000 bps priority, it returns (basePrefs, false) so
// baseline VRF and deterministic sticky behavior are completely untouched.
func (d *Dispatcher) applyBillingPriorityPreferences(
	o *order,
	drawn []dispatch.RosterMember,
	firstRoster *dispatchdraw.Roster,
	basePrefs []string,
	deterministicStickyOp string,
) ([]string, bool) {
	if !d.billingDemotionActive() || firstRoster == nil || len(drawn) == 0 {
		return basePrefs, false
	}
	modelID := d.orderModelHex(o)
	head := d.cfg.Sessions.Head()

	type prio struct {
		multBps uint32
		paused  bool
	}
	byOp := make(map[string]prio, len(drawn))
	anyDemotedOrPaused := false
	for _, m := range drawn {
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
		}
		byOp[op] = prio{multBps: mult, paused: paused}
		if paused || mult < billingcheck.PriorityMultiplierNormalBps {
			anyDemotedOrPaused = true
		}
	}
	if !anyDemotedOrPaused {
		return basePrefs, false
	}

	var tierNormal, tierMild, tierHeavy []string
	added := make(map[string]bool, len(byOp))
	addTo := func(dst *[]string, op string) {
		if op == "" || added[op] {
			return
		}
		added[op] = true
		*dst = append(*dst, op)
	}

	// Keep healthy (1.0x) explicit affinity/nonblocking-sticky preferences and deterministic sticky
	// winner at the head of Tier 0; demoted/paused workers lose front-of-line promotion.
	for _, op := range basePrefs {
		if p, ok := byOp[op]; ok && !p.paused && p.multBps >= billingcheck.PriorityMultiplierNormalBps {
			addTo(&tierNormal, op)
		}
	}
	if deterministicStickyOp != "" {
		if p, ok := byOp[deterministicStickyOp]; ok && !p.paused && p.multBps >= billingcheck.PriorityMultiplierNormalBps {
			addTo(&tierNormal, deterministicStickyOp)
		}
	}

	// Partition remaining roster members in VRF draw order across 1.0x, 0.5x, and 0.1x tiers.
	// Paused (0.0x) workers are intentionally omitted so NewOrderWithPreferences places them last,
	// where issue() skips them unsent with SkipWorkerPaused.
	for _, m := range drawn {
		if !firstRoster.Contains(m) {
			continue
		}
		op := m.OperatorAddress
		p, ok := byOp[op]
		if !ok || p.paused {
			continue
		}
		switch {
		case p.multBps >= billingcheck.PriorityMultiplierNormalBps:
			addTo(&tierNormal, op)
		case p.multBps >= billingcheck.PriorityMultiplierMildBps:
			addTo(&tierMild, op)
		default:
			addTo(&tierHeavy, op)
		}
	}

	out := make([]string, 0, len(tierNormal)+len(tierMild)+len(tierHeavy))
	out = append(out, tierNormal...)
	out = append(out, tierMild...)
	out = append(out, tierHeavy...)
	return out, true
}
