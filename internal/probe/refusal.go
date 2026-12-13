package probe

import (
	"errors"
	"fmt"
	"sync"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// RejectReason is task.v1.DispatchRejectReasonV1.
type RejectReason uint32

const (
	RejectNoCapacity         RejectReason = 1
	RejectProfileUnavailable RejectReason = 2
	RejectExpired            RejectReason = 3
	RejectInvalidTicket      RejectReason = 4
	RejectLiabilityExhausted RejectReason = 5
)

// Delivery is what the Builder knows about getting the probe's input to the
// Worker before its reject (C5 §3.1 第 3 条, C5-04).
type Delivery struct {
	// InlineOffer: the input went inline with the offer (D3) and the offer
	// frame was written without an error.
	InlineOffer bool
	// InputRequested: the Worker sent its signed DispatchInputRequestV1.
	InputRequested bool
	// ChunksTotal/ChunksWritten: the DispatchInputResponseV1 chunks of the
	// input and how many were written without an I/O error.
	ChunksTotal   int
	ChunksWritten int
	// WriteError: any write of the offer or of a chunk failed.
	WriteError bool
	// ConnectionLost: the stream dropped between the offer and the reject.
	ConnectionLost bool
}

// Delivered reports a complete input delivery with no transport fault.
func (d Delivery) Delivered() bool {
	if d.WriteError || d.ConnectionLost {
		return false
	}
	if d.InlineOffer {
		return true
	}
	return d.InputRequested && d.ChunksTotal > 0 && d.ChunksWritten == d.ChunksTotal
}

// RejectObservation is one reject of a probe ticket as the Builder saw it.
type RejectObservation struct {
	Reason RejectReason
	// Signed: the reject carries the Worker's service signature that the
	// Builder verified against its current key.
	Signed bool
	// InputChecked: the probe input passed the Cortex-equivalent CheckInput
	// and CheckTicket before it was stored, so the Worker had no honest reason
	// to call the ticket invalid.
	InputChecked bool
	Delivery     Delivery
	// Outage: an infrastructure outage was in force (the chain refuses the
	// report anyway; the Builder does not send it).
	Outage bool
	// RoundZeroRankZero: the reject is of the targeted probe ticket.
	RoundZeroRankZero bool
	// TicketCheckedAtIssue: the Cortex-equivalent CheckTicket ran on this
	// ticket and its order when the order was issued, not only when the probe
	// input was stored (C5 code audit round 1, C5-2).
	TicketCheckedAtIssue bool
	// SameInputRejectedElsewhere: another Worker already answered
	// INVALID_TICKET for the same probe input or template (RejectStats); the
	// rules of the Workers and the Builder disagree, so nobody is reported.
	SameInputRejectedElsewhere bool
}

// RefusalVerdict says whether a reject is reported and why not.
type RefusalVerdict struct {
	Report bool
	Reason string
}

// JudgeReject applies the Builder-side filter before any refusal report. A
// report is sent only for a signed INVALID_TICKET reject of a delivered,
// pre-checked probe input on the targeted ticket outside any outage. Every
// capacity and operating reason (NO_CAPACITY, PROFILE_UNAVAILABLE,
// LIABILITY_EXHAUSTED, EXPIRED), any transport fault and any unsigned or
// unknown reject counts zero. The chain repeats the reason and outage checks.
func JudgeReject(obs RejectObservation) RefusalVerdict {
	switch {
	case obs.Reason != RejectInvalidTicket:
		return RefusalVerdict{Reason: "capacity, operating or unknown reason"}
	case !obs.Signed:
		return RefusalVerdict{Reason: "no Worker signature"}
	case !obs.RoundZeroRankZero:
		return RefusalVerdict{Reason: "not the targeted probe ticket"}
	case !obs.InputChecked:
		return RefusalVerdict{Reason: "probe input was not pre-checked"}
	case !obs.TicketCheckedAtIssue:
		return RefusalVerdict{Reason: "ticket and order were not checked at issue"}
	case obs.SameInputRejectedElsewhere:
		return RefusalVerdict{Reason: "another Worker refused the same input or template"}
	case !obs.Delivery.Delivered():
		return RefusalVerdict{Reason: "input delivery incomplete"}
	case obs.Outage:
		return RefusalVerdict{Reason: "outage"}
	}
	return RefusalVerdict{Report: true}
}

// RefusalWindow mirrors the chain's rolling count for monitoring. The chain
// keeps the authoritative ledger; a report must reach it within
// record_deadline_blocks of the order's issue height, so every report is sent
// as soon as the reject passes JudgeReject, and the chain counts three.
type RefusalWindow struct {
	window    uint64
	threshold int
	mu        sync.Mutex
	heights   map[string][]uint64
}

// NewRefusalWindow follows probe_refusal_window_blocks and
// probe_refusal_threshold.
func NewRefusalWindow(window uint64, threshold int) *RefusalWindow {
	return &RefusalWindow{window: window, threshold: threshold, heights: map[string][]uint64{}}
}

// Note records a reported refusal at its issue height and returns the
// refusals inside the window and whether they reach the threshold (in which
// case the count starts again, like the chain's).
func (w *RefusalWindow) Note(worker string, issued uint64) (int, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	kept := w.heights[worker][:0:0]
	for _, h := range w.heights[worker] {
		if issued-min(issued, h) < w.window {
			kept = append(kept, h)
		}
	}
	kept = append(kept, issued)
	if w.threshold > 0 && len(kept) >= w.threshold {
		delete(w.heights, worker)
		return len(kept), true
	}
	w.heights[worker] = kept
	return len(kept), false
}

// RejectStats is the Builder's record of INVALID_TICKET answers per probe
// input or template and per declared Worker version (C5-2). An input or
// template that any other Worker refused is never reported for anyone, and the
// counts per Worker version show a version whose input rules differ from the
// Builder's.
type RejectStats struct {
	mu       sync.Mutex
	byInput  map[string]map[string]bool // input or template key -> workers
	byVerion map[string]int             // declared Worker version -> refusals
}

func NewRejectStats() *RejectStats {
	return &RejectStats{byInput: map[string]map[string]bool{}, byVerion: map[string]int{}}
}

// Note records one INVALID_TICKET of worker (running version) for key and
// reports whether another Worker had already refused the same key.
func (r *RejectStats) Note(key, worker, version string) (refusedElsewhere bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	workers := r.byInput[key]
	if workers == nil {
		workers = map[string]bool{}
		r.byInput[key] = workers
	}
	for other := range workers {
		if other != worker {
			refusedElsewhere = true
			break
		}
	}
	workers[worker] = true
	r.byVerion[version]++
	return refusedElsewhere
}

// ByVersion is the refusal count of a declared Worker version.
func (r *RejectStats) ByVersion(version string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.byVerion[version]
}

// SessionRetirer takes a probe session or wallet out of use for good.
type SessionRetirer interface {
	Retire(Session) error
}

// ErrNotRetired is returned when the session of a probe could not be retired:
// the report must not be sent, because it publishes the probe order and with
// it the session or wallet that paid for it (C5 code audit round 1, C5-3).
var ErrNotRetired = errors.New("probe refusal: the probe's session was not retired")

// RetireThenReport is the order the wiring must follow: retire the session or
// wallet the probe order came from, and only then build the report.
func RetireThenReport(retirer SessionRetirer, session Session, report RefusalReport, submitter string) (*taskv1.MsgReportProbeRefusal, error) {
	if retirer == nil {
		return nil, ErrNotRetired
	}
	if err := retirer.Retire(session); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotRetired, err)
	}
	return ReportRefusalMsg(report, submitter), nil
}
