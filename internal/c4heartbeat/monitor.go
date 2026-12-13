// Package c4heartbeat is the Task Builder's keep-alive for the V1 audit pause
// clock (C4 §2.1 第 3 条, C1 R4-2): it sends MsgBuilderHeartbeat while the
// Builder is healthy, and stops - so that the chain's silent-outage rule pauses
// every Worker-side material window - as soon as one of five self-checks fails,
// in particular when the material confirmation endpoint errs or stalls and
// Workers therefore cannot obtain a signed receipt to rescue themselves with.
package c4heartbeat

import (
	"sort"
	"sync"
	"time"
)

// Outcome classifies one material RPC (IssueAuditUploadTicket or
// ConfirmAuditMaterialUpload).
type Outcome int

const (
	// OutcomeOK is a served request.
	OutcomeOK Outcome = iota
	// OutcomeBusiness is a deterministic refusal caused by the caller
	// (INVALID_MATERIAL_BUNDLE, UNAUTHORIZED, TICKET_EXPIRED, wrong phase); it
	// says nothing about the Builder's health and is not counted.
	OutcomeBusiness
	// OutcomeInternal is a failure of the Builder: S3 5xx or timeout, WAL
	// fsync error, chain read error, any non-deterministic refusal.
	OutcomeInternal
	// OutcomeSigner is a failure of the Builder's service key signer.
	OutcomeSigner
)

// Thresholds of the confirmation self-checks (C4 §2.1 第 3 条 gates 4 and 5).
const (
	WindowBlocks         = 15
	SignerErrorsMax      = 0 // >= 1 signer error trips
	InternalErrorsMin    = 3
	InternalRateBpsLimit = 2000 // >= 20 %
	ConfirmLatencyLimit  = 5000 * time.Millisecond
	monitorCapacity      = 8192
)

type sample struct {
	height  uint64
	outcome Outcome
	latency time.Duration
	confirm bool
}

// Monitor records material RPC outcomes by block height. It is safe for
// concurrent use; memory is bounded by monitorCapacity samples.
type Monitor struct {
	mu      sync.Mutex
	samples []sample
	pending map[uint64]time.Time
	nextID  uint64
	// firstErrorHeight is the height of the oldest unhealthy sample still in
	// the window; zero when none.
}

// NewMonitor returns an empty monitor.
func NewMonitor() *Monitor { return &Monitor{pending: map[uint64]time.Time{}} }

// Begin marks a confirmation in flight; End must follow with the same id.
func (m *Monitor) Begin(now time.Time) uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	m.pending[m.nextID] = now
	return m.nextID
}

// End records the outcome of the confirmation begun with id.
func (m *Monitor) End(id uint64, now time.Time, height uint64, outcome Outcome) {
	m.mu.Lock()
	defer m.mu.Unlock()
	start, ok := m.pending[id]
	delete(m.pending, id)
	latency := time.Duration(0)
	if ok {
		latency = now.Sub(start)
	}
	m.add(sample{height: height, outcome: outcome, latency: latency, confirm: true})
}

// Record records a request that is not a confirmation (the ticket RPC).
func (m *Monitor) Record(height uint64, outcome Outcome) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.add(sample{height: height, outcome: outcome})
}

func (m *Monitor) add(s sample) {
	if len(m.samples) >= monitorCapacity {
		m.samples = append(m.samples[:0], m.samples[len(m.samples)-monitorCapacity/2:]...)
	}
	m.samples = append(m.samples, s)
}

// WindowStats is one evaluation of the last WindowBlocks blocks.
type WindowStats struct {
	OK, Internal, Signer, Business int
	ConfirmP99                     time.Duration
	OldestPending                  time.Duration
	// FirstBadHeight is the lowest height of an internal or signer failure in
	// the window (0 when none).
	FirstBadHeight uint64
}

// Stats evaluates the window ending at head.
func (m *Monitor) Stats(head uint64, now time.Time) WindowStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	var st WindowStats
	from := uint64(0)
	if head >= WindowBlocks {
		from = head - WindowBlocks + 1
	}
	kept := m.samples[:0]
	var latencies []time.Duration
	for _, s := range m.samples {
		if s.height < from {
			continue // aged out
		}
		kept = append(kept, s)
		switch s.outcome {
		case OutcomeOK:
			st.OK++
		case OutcomeBusiness:
			st.Business++
		case OutcomeInternal:
			st.Internal++
		case OutcomeSigner:
			st.Signer++
		}
		if s.outcome == OutcomeInternal || s.outcome == OutcomeSigner {
			if st.FirstBadHeight == 0 || s.height < st.FirstBadHeight {
				st.FirstBadHeight = s.height
			}
		}
		if s.confirm && s.outcome != OutcomeBusiness {
			latencies = append(latencies, s.latency)
		}
	}
	m.samples = kept
	if len(latencies) > 0 {
		sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
		idx := (len(latencies)*99+99)/100 - 1
		st.ConfirmP99 = latencies[min(max(idx, 0), len(latencies)-1)]
	}
	for _, start := range m.pending {
		if age := now.Sub(start); age > st.OldestPending {
			st.OldestPending = age
		}
	}
	return st
}

// Degraded reports whether the confirmation gates (4 and 5) trip, and why.
func (st WindowStats) Degraded() (bool, string) {
	if st.Signer > SignerErrorsMax {
		return true, "signer error"
	}
	served := st.OK + st.Internal + st.Signer
	if st.Internal >= InternalErrorsMin && served > 0 && st.Internal*10000 >= InternalRateBpsLimit*served {
		return true, "internal error rate"
	}
	if st.ConfirmP99 > ConfirmLatencyLimit {
		return true, "confirm P99 latency"
	}
	if st.OldestPending > ConfirmLatencyLimit {
		return true, "confirm request pending"
	}
	return false, ""
}
