// Package opsmetrics keeps the operational statistics of the direct dispatch order path in
// process: how long each stage of an order took, counters by label (skips by reason, tickets per
// order, record and takeover outcomes) and each Worker's ticket outcomes. They are read as a
// Snapshot for the diagnostics and the public statistics; nothing is persisted, so a restart starts
// them again (Snapshot.Since).
//
// Like a stagetiming.Recorder, every method is safe on a nil *Registry: code wired without one pays
// only the nil check.
package opsmetrics

import (
	"maps"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/nexus/internal/stagetiming"
)

// Stages of the order path.
const (
	// StagePrecheck is the OpenTask precheck of a dispatching Builder.
	StagePrecheck = "precheck"
	// StageWaitESH is from the dispatcher taking an order until the head was at most one block
	// below its earliest_submit_height (at once for an order the precheck just admitted).
	StageWaitESH = "wait_for_esh"
	// StageDraw is the Builder VRF draw of an order's Worker order.
	StageDraw = "draw"
	// StageTicketToAccept is from issuing the winning ticket until its accept arrived.
	StageTicketToAccept = "ticket_to_accept"
	// StageAcceptToRecordSubmit is from an accept until its dispatch entry was broadcast.
	StageAcceptToRecordSubmit = "accept_to_record_submit"
	// StageRecordToAdmitted is from broadcasting a dispatch entry until the chain admitted it.
	StageRecordToAdmitted = "record_to_admitted"
	// StageAcceptToFirstOutput is from an accept until the Worker's first output frame was stored.
	StageAcceptToFirstOutput = "accept_to_first_output"
	// StageOfferQueueWait, with "_" and a class (p0 to p3) after it, is from an order asking for a
	// Worker's place until it got it, zero for one that did not wait. Only with
	// dispatch.channel_priority enabled.
	StageOfferQueueWait = "offer_queue_wait"
)

// GaugeOfferQueueLength is the number of orders waiting for a Worker's place now, by class. Only
// with dispatch.channel_priority enabled.
const GaugeOfferQueueLength = "offer_queue_length"

// Counters and their labels.
const (
	// CounterSkips counts skipped roster members by reason (the Skip* labels).
	CounterSkips = "skips"
	// CounterTicketsPerOrder counts the dispatch attempts that ended (accepted or failed) by the
	// tickets the order held then, label the count ("10+" above nine). A retry of a failed
	// sequence (an SDK resend) is a new attempt counted again, with the earlier tickets.
	CounterTicketsPerOrder = "tickets_per_order"
	// CounterOrders counts the dispatch attempts that ended: "accepted" or "failed"; a resend of a
	// failed sequence counts again.
	CounterOrders = "orders"
	// CounterRecordOutcomes counts resolved dispatch entries: "ADMITTED", the reject code without
	// its DISPATCH_REJECT_CODE_V1_ prefix (RECORD_LATE for an entry past its deadline), or
	// "CASCADED" for a later entry of a session failed with a refused one.
	CounterRecordOutcomes = "record_outcomes"
	// CounterTakeoverOutcomes counts ended takeovers by how they ended.
	CounterTakeoverOutcomes = "takeover_outcomes"
	// CounterSyncRateLimited counts the Builder sync batches a group member rate-limited, by the
	// member's operator address; they are not failures.
	CounterSyncRateLimited = "sync_rate_limited"
	// CounterWinnerClass counts accepted orders by whether the winning Worker was bonded or
	// unbonded in its candidate pool snapshot (WinnerBonded / WinnerUnstaked).
	CounterWinnerClass = "winner_class"
	// CounterInputRefusalsCharged counts the input refusals (INVALID_TICKET after an offer-stage
	// read) charged to their operator's reject rate because another Worker accepted the order:
	// "uncorroborated".
	CounterInputRefusalsCharged = "input_refusals_charged"
	// CounterBillingChecks counts D5/C6 async off-chain billing verification outcomes:
	// "verified", "pending_suspected_mismatch", "pending_rule_uncovered".
	CounterBillingChecks = "billing_checks"
	// CounterBillingAlerts counts structured ops alerts raised for suspected billing inflation/mismatches.
	CounterBillingAlerts = "billing_alerts"
	// CounterInlineMedia counts D5 zero-chain-wait inline multimedia streaming outcomes:
	// "streamed_verified", "hash_mismatch_aborted", "fallback_oversize", "upload_aborted",
	// "upload_auth_timeout", "busy_rejected", "chunk_signature_rejected", "output_conflict",
	// "receipt_output_match".
	CounterInlineMedia = "inline_media"
	// CounterReplayCache counts "nonces_not_persisted": accepted request nonces whose record did not
	// reach the disk. A restart before they expire would accept those requests once more.
	CounterReplayCache = "replay_cache"
	// CounterOfferQueueOvertaken counts, by the class of the order that kept waiting, the places
	// that went to an order that had arrived after it; one order can be counted several times.
	// CounterOfferQueueWaitedOut counts, by class, the orders that waited
	// dispatch.max_offer_gate_wait_ms and passed the Worker over. Both only with
	// dispatch.channel_priority enabled.
	CounterOfferQueueOvertaken = "offer_queue_overtaken"
	CounterOfferQueueWaitedOut = "offer_queue_waited_out"
)

// Winner class labels for CounterWinnerClass.
const (
	WinnerBonded   = "bonded"
	WinnerUnstaked = "unstaked"
)

// Skip reasons.
const (
	SkipRejected        = "rejected"
	SkipTimeout         = "timeout"
	SkipUnreachable     = "unreachable"
	SkipRotationPending = "rotation_pending"
	// SkipWorkerPaused counts members the chain has paused for dispatch (late submission
	// pending, unbonding or jailed); their ticket times out unsent.
	SkipWorkerPaused = "worker_paused"
	// SkipWorkerQuota counts members whose remaining order quota of the period does not cover
	// the order; their ticket times out unsent.
	SkipWorkerQuota = "worker_quota"
	// SkipWorkerBondFloor counts members whose effective bond is below the chain's Worker bond
	// floor of the order's Profile resource tier; their ticket times out unsent.
	SkipWorkerBondFloor = "worker_bond_floor"
	// SkipWorkerBondMultiple counts members whose bond in force is below the chain's
	// worker_bond_order_value_multiple times the order's value; their ticket times out unsent.
	SkipWorkerBondMultiple = "worker_bond_order_multiple"
	// SkipWorkerBondUnknown counts members whose bond, or a parameter of the chain's Worker bond
	// rules, could not be read: the rules fail closed and their ticket times out unsent.
	SkipWorkerBondUnknown = "worker_bond_unknown"
	// SkipNotInRoster counts drawn pool members passed over because the round's roster does not
	// hold them; they are not attempts.
	SkipNotInRoster = "not_in_roster"
	// SkipOfferGateWait counts members passed over because the order waited
	// dispatch.max_offer_gate_wait_ms for their offers out to be answered; their ticket times out
	// unsent.
	SkipOfferGateWait = "offer_gate_wait"
)

// Outcome is how one ticket of a Worker ended.
type Outcome uint8

const (
	// OutcomeAccepted: the Worker accepted the ticket.
	OutcomeAccepted Outcome = iota + 1
	// OutcomeRejected: a signed reject while the Worker advertised a free slot; it counts in the
	// reject rate.
	OutcomeRejected
	// OutcomeRejectedWithoutFreeSlot: a signed reject at no free slot.
	OutcomeRejectedWithoutFreeSlot
	// OutcomeRejectedOverExemptBudget: a signed reject of an order above the Builder's
	// reject-rate exemption bounds; it feeds neither rate.
	OutcomeRejectedOverExemptBudget
	// OutcomeTimeout: the Worker received the ticket and did not answer before its deadline.
	OutcomeTimeout
	// OutcomeUnsent: the ticket never reached the Worker (no stream, a send failure or its key
	// rotation pending); it timed out unsent.
	OutcomeUnsent
	// OutcomeRejectedInvalidTicket: a signed INVALID_TICKET reject, the dispatch Builder's fault
	// (the order has no full request, or its input breaks the Worker's input rules); like the
	// chain, it feeds neither rate.
	OutcomeRejectedInvalidTicket
)

// Bounds of the accept times kept for the first output frame.
const (
	maxAwaitingOutput    = 4096
	awaitingOutputMaxAge = 10 * time.Minute
)

// Timing sums one stage.
type Timing struct {
	Count   uint64  `json:"count"`
	TotalMs float64 `json:"total_ms"`
	MaxMs   float64 `json:"max_ms"`
	MeanMs  float64 `json:"mean_ms"`
}

// WorkerStats are the ticket outcomes of one Worker. Received, the tickets that reached it and fed
// its reject rate, is the denominator of both rates, as for the reject-rate suspension. A ticket
// accepted in time after its order could no longer be recorded (VOIDED) feeds neither and is not
// counted.
type WorkerStats struct {
	Received                uint64 `json:"received"`
	Accepted                uint64 `json:"accepted"`
	Rejected                uint64 `json:"rejected"`
	RejectedWithoutFreeSlot uint64 `json:"rejected_without_free_slot"`
	// RejectedOverExemptBudget counts signed rejects of orders above the reject-rate exemption
	// bounds; they are not in Received.
	RejectedOverExemptBudget uint64 `json:"rejected_over_exempt_budget"`
	// RejectedInvalidTicket counts signed INVALID_TICKET rejects; they are not in Received.
	RejectedInvalidTicket uint64            `json:"rejected_invalid_ticket"`
	Timeouts              uint64            `json:"timeouts"`
	Unsent                uint64            `json:"unsent"`
	ReceivedByTier        map[uint32]uint64 `json:"received_by_rtt_tier,omitempty"`
	TimeoutsByTier        map[uint32]uint64 `json:"timeouts_by_rtt_tier,omitempty"`
}

// RejectRate is Rejected over Received; 0 without tickets.
func (w WorkerStats) RejectRate() float64 { return ratio(w.Rejected, w.Received) }

// TimeoutRate is Timeouts over Received; 0 without tickets.
func (w WorkerStats) TimeoutRate() float64 { return ratio(w.Timeouts, w.Received) }

func ratio(n, d uint64) float64 {
	if d == 0 {
		return 0
	}
	return float64(n) / float64(d)
}

// Snapshot is a copy of the statistics.
type Snapshot struct {
	Since    time.Time                    `json:"since"`
	Stages   map[string]Timing            `json:"stages"`
	Counters map[string]map[string]uint64 `json:"counters"`
	Workers  map[string]WorkerStats       `json:"workers"`
	// Gauges are current values by label; absent while none was set.
	Gauges map[string]map[string]int64 `json:"gauges,omitempty"`
}

// Registry holds the statistics.
type Registry struct {
	now   func() time.Time
	since time.Time

	mu       sync.Mutex
	stages   map[string]*Timing
	counters map[string]map[string]uint64
	workers  map[string]*WorkerStats
	gauges   map[string]map[string]int64

	// acceptedAt maps a task id to its accept time until its first output frame, awaiting counts
	// its entries. Every output frame looks it up, so it takes no lock shared with the rest.
	acceptedAt sync.Map
	awaiting   atomic.Int64
}

// New starts a Registry.
func New() *Registry {
	return &Registry{
		now: time.Now, since: time.Now(), stages: map[string]*Timing{}, counters: map[string]map[string]uint64{},
		workers: map[string]*WorkerStats{},
	}
}

// ObserveStage adds one run of stage that took d.
func (r *Registry) ObserveStage(stage string, d time.Duration) {
	if r == nil {
		return
	}
	ms := stagetiming.Millis(d)
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.stages[stage]
	if t == nil {
		t = &Timing{}
		r.stages[stage] = t
	}
	t.Count++
	t.TotalMs += ms
	t.MaxMs = max(t.MaxMs, ms)
}

// Inc adds one to counter under label.
func (r *Registry) Inc(counter, label string) { r.Add(counter, label, 1) }

// Add adds n to counter under label; 0 changes nothing.
func (r *Registry) Add(counter, label string, n uint64) {
	if r == nil || n == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.counters[counter]
	if c == nil {
		c = map[string]uint64{}
		r.counters[counter] = c
	}
	c[label] += n
}

// SetGauge sets gauge under label to v.
func (r *Registry) SetGauge(gauge, label string, v int64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.gauges == nil {
		r.gauges = map[string]map[string]int64{}
	}
	if r.gauges[gauge] == nil {
		r.gauges[gauge] = map[string]int64{}
	}
	r.gauges[gauge][label] = v
}

// WorkerOutcome records how a ticket offered to operator under accept timeout tier ended.
func (r *Registry) WorkerOutcome(operator string, tier uint32, o Outcome) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	w := r.workers[operator]
	if w == nil {
		w = &WorkerStats{ReceivedByTier: map[uint32]uint64{}, TimeoutsByTier: map[uint32]uint64{}}
		r.workers[operator] = w
	}
	if o == OutcomeUnsent {
		w.Unsent++
		return
	}
	if o == OutcomeRejectedOverExemptBudget {
		w.RejectedOverExemptBudget++
		return
	}
	if o == OutcomeRejectedInvalidTicket {
		w.RejectedInvalidTicket++
		return
	}
	w.Received++
	w.ReceivedByTier[tier]++
	switch o {
	case OutcomeAccepted:
		w.Accepted++
	case OutcomeRejected:
		w.Rejected++
	case OutcomeRejectedWithoutFreeSlot:
		w.RejectedWithoutFreeSlot++
	case OutcomeTimeout:
		w.Timeouts++
		w.TimeoutsByTier[tier]++
	}
}

// Accepted notes when the winner of taskID accepted, for StageAcceptToFirstOutput. At most
// maxAwaitingOutput tasks wait for their first frame; older than awaitingOutputMaxAge are dropped.
func (r *Registry) Accepted(taskID string) {
	if r == nil {
		return
	}
	now := r.now()
	if r.awaiting.Load() >= maxAwaitingOutput {
		r.acceptedAt.Range(func(id, at any) bool {
			if now.Sub(at.(time.Time)) > awaitingOutputMaxAge {
				if _, ok := r.acceptedAt.LoadAndDelete(id); ok {
					r.awaiting.Add(-1)
				}
			}
			return true
		})
		if r.awaiting.Load() >= maxAwaitingOutput {
			return
		}
	}
	// Counted before it is stored: an output frame that finds the count at zero skips the lookup,
	// so the count must never trail a stored accept.
	r.awaiting.Add(1)
	if _, loaded := r.acceptedAt.Swap(taskID, now); loaded {
		r.awaiting.Add(-1)
	}
}

// OutputFrame notes an output frame of taskID; the first after its accept is timed.
func (r *Registry) OutputFrame(taskID string) {
	if r == nil {
		return
	}
	if r.awaiting.Load() == 0 {
		return
	}
	at, ok := r.acceptedAt.LoadAndDelete(taskID)
	if !ok {
		return
	}
	r.awaiting.Add(-1)
	r.ObserveStage(StageAcceptToFirstOutput, r.now().Sub(at.(time.Time)))
}

// Snapshot copies the statistics.
func (r *Registry) Snapshot() Snapshot {
	s := Snapshot{Stages: map[string]Timing{}, Counters: map[string]map[string]uint64{}, Workers: map[string]WorkerStats{}}
	if r == nil {
		return s
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s.Since = r.since
	for name, t := range r.stages {
		c := *t
		if c.Count > 0 {
			c.MeanMs = c.TotalMs / float64(c.Count)
		}
		s.Stages[name] = c
	}
	for name, labels := range r.counters {
		s.Counters[name] = copyMap(labels)
	}
	for name, labels := range r.gauges {
		if s.Gauges == nil {
			s.Gauges = map[string]map[string]int64{}
		}
		s.Gauges[name] = maps.Clone(labels)
	}
	for operator, w := range r.workers {
		c := *w
		c.ReceivedByTier, c.TimeoutsByTier = copyMap(w.ReceivedByTier), copyMap(w.TimeoutsByTier)
		s.Workers[operator] = c
	}
	return s
}

func copyMap[K comparable](m map[K]uint64) map[K]uint64 {
	out := make(map[K]uint64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
