package probe

import (
	"sync"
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
