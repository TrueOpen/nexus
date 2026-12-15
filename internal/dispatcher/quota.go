package dispatcher

import (
	"container/list"
	"context"
	"encoding/hex"
	"math/bits"
	"strconv"
	"time"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/inflight"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/workerquota"
)

const (
	// quotaOfferMargin is added to a ticket's accept window for the hold of its quota: the
	// answer's way back and its handling.
	quotaOfferMargin = 5 * time.Second
	// quotaRecordHold is how long an accepted order keeps its quota while its dispatch entry is on
	// the way to the chain. Recorded settles it and a refused record releases it; the bound only
	// ends a reservation nothing else ended.
	quotaRecordHold = 30 * time.Minute
	// maxTrackedQuotaTasks bounds the recent-task metadata cache used to reconcile Worker quota and
	// update rolling output-token estimates when InferReceipt arrives after DispatchRecorded.
	maxTrackedQuotaTasks = 8192
)

// quotaChecker is implemented by workerquota.Ledger for non-mutating pass classification.
type quotaChecker interface {
	Check(ctx context.Context, operator, orderKey string, value uint64) workerquota.Decision
}

// quotaReconciler is implemented by workerquota.Ledger for mid-stream and receipt reconciliation.
type quotaReconciler interface {
	Reconcile(orderKey string, value uint64, ratchetOnly bool)
}

type trackedQuotaTask struct {
	key              string
	orderKey         string
	modelID          string
	modelRaw         []byte
	profileVersion   uint32
	taskType         sharedv1.TaskType
	maxOutputTokens  uint64
	lastStreamTokens uint64
	priceBid         string
	maxFee           string
	txFeeReserve     string
	completed        bool
	elem             *list.Element
}

// quotaExhausted reports whether operator's period order quota is enforced and insufficient for
// orderVal (without mutating reservations). When quota is disabled, not enforced, or unreadable,
// it returns false so bonded members stay in pass 1.
func (d *Dispatcher) quotaExhausted(ctx context.Context, o *order, operator string, orderVal uint64) bool {
	checker, ok := d.cfg.Quota.(quotaChecker)
	if !ok || checker == nil {
		return false
	}
	dec := checker.Check(ctx, operator, stateKey(o.st.SessionID, o.st.Sequence), orderVal)
	return dec.Known && dec.Facts.Enforced && !dec.OK && dec.Reason == workerquota.ReasonQuota
}

// quotaSkip asks the chain's Worker bond rules whether the order may be offered to operator: the
// bond floor of the order's Profile resource tier first, then the bond multiple of the order's
// value (under either admission mode), then the quota ledger. It returns the
// skip reason of a member that may not ("" otherwise) and, when the member may, holds the order's
// value for it. The floor is checked first so a member below it holds no quota. Under stakeless
// admission, bond floors are not checked, pass 2 (quota exhausted) and pass 3 (unbonded) do not
// reject for exhausted period quota (only on-chain dispatch pause applies). Without a floor reader
// and a ledger nothing is checked.
//
// The bond rules fail closed: a member whose bond, or a parameter of the rule, cannot be read gets
// no ticket (SkipWorkerBondUnknown), and without the order's exact value the multiple is checked
// against the largest value the chain can derive for it. An offer the chain then refuses at record
// time fails the user's order, so a ticket is only offered when the rule surely admits it.
// Caller holds o.mu.
func (d *Dispatcher) quotaSkip(ctx context.Context, o *order, operator string, hold time.Duration) string {
	order := o.signed.GetOrder()
	stakeless := o.st.stakeless()
	if !stakeless && d.cfg.BondFloor != nil {
		below, known, bond, floor := d.cfg.BondFloor.BelowFloor(ctx, operator, order.GetModelId(), order.GetProfileVersion())
		switch {
		case !known:
			d.log.Warn("dispatch member's bond or the Worker bond floor cannot be read; ticket times out unsent",
				"operator", operator, "bond_floor", floor)
			return opsmetrics.SkipWorkerBondUnknown
		case below:
			d.log.Info("dispatch member is below the Worker bond floor of the order's resource tier; ticket times out unsent",
				"operator", operator, "effective_bond", bond, "bond_floor", floor)
			return opsmetrics.SkipWorkerBondFloor
		}
	}
	if d.cfg.BondMultiple != nil {
		value, exact := d.exactOrderValue(ctx, order)
		if !exact {
			value = d.orderValue(ctx, order) // never below the chain's order_value
		}
		below, known, bond, required := d.cfg.BondMultiple.BelowMultiple(ctx, operator, value)
		switch {
		case !known:
			d.log.Warn("dispatch member's bond or worker_bond_order_value_multiple cannot be read; ticket times out unsent",
				"operator", operator, "order_value", value)
			return opsmetrics.SkipWorkerBondUnknown
		case below:
			d.log.Info("dispatch member's bond is below worker_bond_order_value_multiple times the order's value; ticket times out unsent",
				"operator", operator, "bond", bond, "required", required, "order_value", value, "order_value_exact", exact)
			return opsmetrics.SkipWorkerBondMultiple
		}
	}
	if d.cfg.Quota == nil {
		return ""
	}
	fullVal := d.orderValue(ctx, order)
	resVal := d.estimatedOrderValue(ctx, order)
	orderKey := stateKey(o.st.SessionID, o.st.Sequence)
	if !stakeless && resVal < fullVal {
		if checker, ok := d.cfg.Quota.(quotaChecker); ok && checker != nil {
			probe := checker.Check(ctx, operator, orderKey, resVal)
			if probe.Known && !probe.Facts.Paused && probe.Facts.Enforced && probe.Facts.Remaining < fullVal {
				d.log.Info("dispatch member's remaining on-chain quota is below the order's full value; ticket times out unsent",
					"operator", operator, "period", probe.Facts.Period, "quota", probe.Facts.Quota,
					"remaining", probe.Facts.Remaining, "full_order_value", fullVal)
				return opsmetrics.SkipWorkerQuota
			}
		}
	}
	dec := d.cfg.Quota.Admit(ctx, operator, orderKey, resVal, hold)
	switch {
	case dec.OK:
		if !dec.Known {
			d.log.Warn("Worker quota unreadable; the order is offered and the chain decides at record time", "operator", operator)
		}
		return ""
	case dec.Reason == workerquota.ReasonPaused:
		d.log.Info("dispatch member is paused on chain; ticket times out unsent", "operator", operator, "pause_reasons", dec.Facts.PauseReasons)
		return opsmetrics.SkipWorkerPaused
	default:
		if stakeless {
			// Under stakeless admission, period quota overflow is allowed at record time in every
			// pass; never emit an unsent TIMEOUT (which would count as a reject and drop the
			// Worker from later passes) if quota runs out mid-round.
			return ""
		}
		d.log.Info("dispatch member has no order quota left for this order; ticket times out unsent", "operator", operator,
			"period", dec.Facts.Period, "quota", dec.Facts.Quota, "remaining", dec.Facts.Remaining, "held_here", dec.Local)
		return opsmetrics.SkipWorkerQuota
	}
}

func (d *Dispatcher) quotaRelease(st *orderState) {
	if d.cfg.Quota != nil {
		d.cfg.Quota.Release(stateKey(st.SessionID, st.Sequence))
	}
}

func (d *Dispatcher) quotaSettle(sessionID string, sequence uint64) {
	if d.cfg.Quota != nil {
		d.cfg.Quota.Settle(stateKey(sessionID, sequence))
	}
}

// exactOrderValue computes order_value using the Profile's exact on-chain verify_ratio_bps.
// When Pricing is unset or unreadable, or PriceBid cannot be parsed, it returns (0, false); the
// stakeless liability filter then fails open, the bond multiple check uses orderValue's bound.
func (d *Dispatcher) exactOrderValue(ctx context.Context, order *taskv1.TaskOrderV3) (uint64, bool) {
	if d.cfg.Pricing == nil {
		return 0, false
	}
	ratio, err := d.cfg.Pricing.VerifyRatioBps(ctx, order.GetModelId(), order.GetProfileVersion())
	if err != nil {
		return 0, false
	}
	price, ok := amountUnits(order.GetPriceBid().GetAtomicUnits())
	if !ok {
		return 0, false
	}
	return OrderValue(order.GetGenerationParams().GetMaxOutputTokens(), price, ratio), true
}

func (d *Dispatcher) estimateOrderTokens(order *taskv1.TaskOrderV3) uint64 {
	maxTokens := order.GetGenerationParams().GetMaxOutputTokens()
	if d.cfg.Estimator == nil || maxTokens == 0 {
		return maxTokens
	}
	return d.cfg.Estimator.EstimateOutputTokens(
		hex.EncodeToString(order.GetModelId()),
		order.GetProfileVersion(),
		order.GetTaskType(),
		maxTokens,
	)
}

// exactEstimatedOrderValue computes the in-memory Worker quota pre-reservation value using the
// Profile's exact on-chain verify_ratio_bps and the configured TokenEstimator (falling back to
// exactOrderValue when Estimator is nil).
func (d *Dispatcher) exactEstimatedOrderValue(ctx context.Context, order *taskv1.TaskOrderV3) (uint64, bool) {
	fullVal, ok := d.exactOrderValue(ctx, order)
	if !ok || d.cfg.Estimator == nil {
		return fullVal, ok
	}
	ratio, err := d.cfg.Pricing.VerifyRatioBps(ctx, order.GetModelId(), order.GetProfileVersion())
	if err != nil {
		return 0, false
	}
	price, ok := amountUnits(order.GetPriceBid().GetAtomicUnits())
	if !ok {
		return 0, false
	}
	estTokens := d.estimateOrderTokens(order)
	val := OrderValue(estTokens, price, ratio)
	if fullVal > 0 && estTokens > 0 && val == 0 {
		val = 1
	}
	return min(val, fullVal), true
}

// estimatedOrderValue returns the in-memory Worker quota pre-reservation value for order, bounded
// above by orderValue(ctx, order). When Estimator is nil it equals orderValue(ctx, order).
func (d *Dispatcher) estimatedOrderValue(ctx context.Context, order *taskv1.TaskOrderV3) uint64 {
	fullVal := d.orderValue(ctx, order)
	if d.cfg.Estimator == nil {
		return fullVal
	}
	estTokens := d.estimateOrderTokens(order)
	return d.orderValueForTokens(
		ctx,
		order.GetModelId(),
		order.GetProfileVersion(),
		order.GetGenerationParams().GetMaxOutputTokens(),
		estTokens,
		order.GetPriceBid().GetAtomicUnits(),
		order.GetMaxFee().GetAtomicUnits(),
		order.GetTxFeeReserve().GetAtomicUnits(),
	)
}

func (d *Dispatcher) orderValueForTokens(
	ctx context.Context,
	modelID []byte,
	profileVersion uint32,
	maxOutputTokens, tokens uint64,
	rawPriceBid, rawMaxFee, rawTxFeeReserve string,
) uint64 {
	ratio, known := uint32(10000), false
	if d.cfg.Pricing != nil {
		if got, err := d.cfg.Pricing.VerifyRatioBps(ctx, modelID, profileVersion); err == nil {
			ratio, known = got, true
		}
	}
	price, ok := amountUnits(rawPriceBid)
	if !ok {
		return ^uint64(0)
	}
	fullVal := OrderValue(maxOutputTokens, price, ratio)
	if !known {
		if limit, ok := amountUnits(rawMaxFee); ok && limit != 0 {
			if reserve, ok := amountUnits(rawTxFeeReserve); ok && reserve < limit {
				limit -= reserve
			}
			fullVal = min(fullVal, limit)
		}
	}
	if maxOutputTokens == 0 || tokens >= maxOutputTokens {
		return fullVal
	}
	val := OrderValue(tokens, price, ratio)
	if fullVal > 0 && tokens > 0 && val == 0 {
		val = 1
	}
	return min(val, fullVal)
}

func (d *Dispatcher) trackQuotaTask(o *order) {
	if d.cfg.Estimator == nil || o == nil || o.st == nil || o.signed == nil || o.signed.GetOrder() == nil {
		return
	}
	ord := o.signed.GetOrder()
	tKey := o.st.SessionID + "|" + o.st.TaskID
	entry := &trackedQuotaTask{
		key:             tKey,
		orderKey:        stateKey(o.st.SessionID, o.st.Sequence),
		modelID:         hex.EncodeToString(ord.GetModelId()),
		modelRaw:        append([]byte(nil), ord.GetModelId()...),
		profileVersion:  ord.GetProfileVersion(),
		taskType:        ord.GetTaskType(),
		maxOutputTokens: ord.GetGenerationParams().GetMaxOutputTokens(),
		priceBid:        ord.GetPriceBid().GetAtomicUnits(),
		maxFee:          ord.GetMaxFee().GetAtomicUnits(),
		txFeeReserve:    ord.GetTxFeeReserve().GetAtomicUnits(),
	}
	d.quotaTasksMu.Lock()
	defer d.quotaTasksMu.Unlock()
	if d.quotaTasks == nil {
		return
	}
	if prev, ok := d.quotaTasks[tKey]; ok {
		d.quotaTaskOrder.Remove(prev.elem)
		delete(d.quotaTasks, tKey)
	}
	for d.quotaTaskOrder.Len() >= maxTrackedQuotaTasks {
		front := d.quotaTaskOrder.Front()
		evicted := front.Value.(*trackedQuotaTask)
		d.quotaTaskOrder.Remove(front)
		delete(d.quotaTasks, evicted.key)
	}
	entry.elem = d.quotaTaskOrder.PushBack(entry)
	d.quotaTasks[tKey] = entry
}

// ObserveTaskTokens updates the rolling token estimator (only when final is true, i.e. after the
// task is recorded on chain) and reconciles any active in-memory Worker quota reservation for
// (sessionID, taskID). Mid-stream progress (final == false) is coalesced by
// inflight.StreamReconcileTokenStep and only ratchets upward.
func (d *Dispatcher) ObserveTaskTokens(ctx context.Context, sessionID, taskID string, tokens uint64, final bool) {
	if d.cfg.Estimator == nil || sessionID == "" || taskID == "" {
		return
	}
	tKey := sessionID + "|" + taskID
	d.quotaTasksMu.Lock()
	meta, ok := d.quotaTasks[tKey]
	var snap trackedQuotaTask
	shouldRecordCompletion := false
	skipCoalescedStream := false
	if ok && meta != nil {
		clamped := tokens
		if meta.maxOutputTokens > 0 && clamped > meta.maxOutputTokens {
			clamped = meta.maxOutputTokens
		}
		if !final {
			if clamped <= meta.lastStreamTokens ||
				(meta.maxOutputTokens > 0 && clamped < meta.maxOutputTokens && clamped-meta.lastStreamTokens < inflight.StreamReconcileTokenStep) {
				skipCoalescedStream = true
			} else {
				meta.lastStreamTokens = clamped
			}
		} else if !meta.completed {
			meta.completed = true
			meta.lastStreamTokens = clamped
			shouldRecordCompletion = true
		}
		snap = *meta
	}
	d.quotaTasksMu.Unlock()
	if !ok || skipCoalescedStream {
		return
	}
	if shouldRecordCompletion && d.cfg.Estimator != nil {
		d.cfg.Estimator.ObserveCompletion(snap.modelID, snap.profileVersion, snap.taskType, tokens)
	}
	reconciler, hasReconciler := d.cfg.Quota.(quotaReconciler)
	if !hasReconciler || reconciler == nil || snap.maxOutputTokens == 0 {
		return
	}
	clamped := min(tokens, snap.maxOutputTokens)
	val := d.orderValueForTokens(ctx, snap.modelRaw, snap.profileVersion, snap.maxOutputTokens, clamped,
		snap.priceBid, snap.maxFee, snap.txFeeReserve)
	reconciler.Reconcile(snap.orderKey, val, !final)
}

// orderValue is the value the chain reserves in the Worker's quota for the order: its
// order_value, worker_max + verify_max, derived exactly as the chain derives it. Without the
// Profile's verify ratio the largest possible value is charged (verify share equal to the Worker
// share), never above what max_fee leaves after the transaction fee reserve.
func (d *Dispatcher) orderValue(ctx context.Context, order *taskv1.TaskOrderV3) uint64 {
	ratio, known := uint32(10000), false
	if d.cfg.Pricing != nil {
		if got, err := d.cfg.Pricing.VerifyRatioBps(ctx, order.GetModelId(), order.GetProfileVersion()); err == nil {
			ratio, known = got, true
		}
	}
	price, ok := amountUnits(order.GetPriceBid().GetAtomicUnits())
	if !ok {
		return ^uint64(0)
	}
	value := OrderValue(order.GetGenerationParams().GetMaxOutputTokens(), price, ratio)
	if !known {
		if limit, ok := amountUnits(order.GetMaxFee().GetAtomicUnits()); ok && limit != 0 {
			if reserve, ok := amountUnits(order.GetTxFeeReserve().GetAtomicUnits()); ok && reserve < limit {
				limit -= reserve
			}
			value = min(value, limit)
		}
	}
	return value
}

// OrderValue derives order_value with one floor per step in u64 with a 128-bit intermediate:
// worker_max = floor(max_output_tokens * price_bid / 1e6), verify_max = floor(worker_max *
// verify_ratio_bps / 1e4), order_value = worker_max + verify_max. A step that overflows u64
// saturates: such an order is refused by the chain anyway and fits no quota.
func OrderValue(maxOutputTokens, priceBid uint64, verifyRatioBps uint32) uint64 {
	workerMax, ok := mulDiv(maxOutputTokens, priceBid, 1_000_000)
	if !ok {
		return ^uint64(0)
	}
	verifyMax, ok := mulDiv(workerMax, uint64(verifyRatioBps), 10_000)
	if !ok {
		return ^uint64(0)
	}
	value, carry := bits.Add64(workerMax, verifyMax, 0)
	if carry != 0 {
		return ^uint64(0)
	}
	return value
}

// amountUnits parses a shared.v1.Amount's atomic units (a base-10 u64; empty is zero).
func amountUnits(s string) (uint64, bool) {
	if s == "" {
		return 0, true
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil
}

func mulDiv(a, b, div uint64) (uint64, bool) {
	hi, lo := bits.Mul64(a, b)
	if hi >= div {
		return 0, false
	}
	q, _ := bits.Div64(hi, lo, div)
	return q, true
}
