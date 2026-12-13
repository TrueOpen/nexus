package probe

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// ---- probe subledger (C5 §3.3 第 1、2 条) ------------------------------------

// PassSpend is what one PASS probe cost the probe subledger: the seven ways a
// settled order's payment goes (kuntai 7 items). Amounts in the chain's micro
// unit. Verifier rewards are paid by the audit pool, not here.
type PassSpend struct {
	WorkerNet         uint64
	MaintenancePool   uint64
	MaintenanceTreas  uint64
	VerifierUserShare uint64
	RouteFee          uint64
	ModelFee          uint64
	Gas               uint64
}

func (p PassSpend) Total() uint64 {
	return p.WorkerNet + p.MaintenancePool + p.MaintenanceTreas + p.VerifierUserShare + p.RouteFee + p.ModelFee + p.Gas
}

// Subledger is the probe budget, kept apart from every customer fund. A GRAY
// or HARD_REJECT probe is refunded to its session in full, so it costs the
// subledger nothing.
type Subledger struct {
	mu             sync.Mutex
	Granted        uint64 // treasury grants to the probe subledger
	Relayers       uint64 // in the relay wallets
	SessionsFree   uint64 // free balance of the probe sessions
	InFlightFrozen uint64 // MaxFee frozen by probes in flight
	PassSpent      uint64 // sum of the PASS probes' seven items
}

// ErrSubledger is returned for a move the books cannot cover.
var ErrSubledger = errors.New("probe subledger: insufficient balance")

// Grant books a treasury grant into the relay wallets.
func (l *Subledger) Grant(amount uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.Granted += amount
	l.Relayers += amount
}

// Fund moves relay wallet funds into probe sessions.
func (l *Subledger) Fund(amount uint64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if amount > l.Relayers {
		return ErrSubledger
	}
	l.Relayers -= amount
	l.SessionsFree += amount
	return nil
}

// Freeze books the MaxFee of an issued probe.
func (l *Subledger) Freeze(maxFee uint64) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if maxFee > l.SessionsFree {
		return ErrSubledger
	}
	l.SessionsFree -= maxFee
	l.InFlightFrozen += maxFee
	return nil
}

// Settle releases a probe's freeze: a PASS spends its seven items and
// returns the rest; any other conclusion returns everything.
func (l *Subledger) Settle(maxFee uint64, pass bool, spend PassSpend) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if maxFee > l.InFlightFrozen {
		return errors.New("probe subledger: settle more than frozen")
	}
	cost := uint64(0)
	if pass {
		cost = spend.Total()
		if cost > maxFee {
			return errors.New("probe subledger: a probe cannot spend more than its MaxFee")
		}
	}
	l.InFlightFrozen -= maxFee
	l.SessionsFree += maxFee - cost
	l.PassSpent += cost
	return nil
}

// Check is the daily identity of C5 §3.3 第 2 条:
// granted = relayers + sessions free + in-flight frozen + PASS spend.
func (l *Subledger) Check() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if got := l.Relayers + l.SessionsFree + l.InFlightFrozen + l.PassSpent; got != l.Granted {
		return fmt.Errorf("probe subledger: books %d, granted %d", got, l.Granted)
	}
	return nil
}

// Throttle is the three-level budget floor of C5 §3.3 第 1 条.
type Throttle struct {
	Routine        bool
	GrayWatchBps   uint32 // traffic share of the gray watch probes
	GrayWatch      bool
	ForceAuditHalf bool
}

// ThrottleFor maps the available balance against the 30-day warning level.
// Escalation and gray review probes are never throttled.
func ThrottleFor(available, warn uint64, watchBps uint32) Throttle {
	t := Throttle{Routine: true, GrayWatch: true, GrayWatchBps: watchBps}
	if warn == 0 {
		return t
	}
	pct := available * 100 / warn
	if pct < 40 {
		t.Routine, t.ForceAuditHalf = false, true
	}
	if pct < 20 {
		// linear from watchBps at 20% down to 1% (100 bps) at 5%
		floor := uint32(100)
		if watchBps > floor && pct > 5 {
			t.GrayWatchBps = floor + uint32(uint64(watchBps-floor)*(pct-5)/15)
		} else {
			t.GrayWatchBps = min(watchBps, floor)
		}
	}
	if pct < 5 {
		t.GrayWatch, t.GrayWatchBps = false, 0
	}
	return t
}

// ---- customer downvotes: an alert, never an audit (C5 §3.3 第 3 条, 裁定 6) ---

// DownvoteAlert is the P1 operations alert EventOpsWorkerDownvoteSpike.
type DownvoteAlert struct {
	Worker  string
	Tenants int
	At      time.Time
}

// DownvoteMonitor counts distinct qualified tenants that downvote a Worker
// inside one hour. Its only output is an alert; it never sets
// ops_force_audit.
type DownvoteMonitor struct {
	Window    time.Duration
	Threshold int
	mu        sync.Mutex
	votes     map[string]map[string]time.Time // worker -> tenant -> last vote
	alerted   map[string]time.Time
}

func NewDownvoteMonitor() *DownvoteMonitor {
	return &DownvoteMonitor{Window: time.Hour, Threshold: 3, votes: map[string]map[string]time.Time{}, alerted: map[string]time.Time{}}
}

// Record takes one downvote. qualified is the tenant's standing: at least
// 1.00 USDC of settled spend in the last 7 days (several keys of one tenant
// are one tenant). It returns an alert when the threshold is reached.
func (m *DownvoteMonitor) Record(worker, tenant string, qualified bool, at time.Time) (DownvoteAlert, bool) {
	if !qualified || worker == "" || tenant == "" {
		return DownvoteAlert{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	votes := m.votes[worker]
	if votes == nil {
		votes = map[string]time.Time{}
		m.votes[worker] = votes
	}
	votes[tenant] = at
	n := 0
	for t, when := range votes {
		if at.Sub(when) > m.Window {
			delete(votes, t)
			continue
		}
		n++
	}
	if n >= m.Threshold {
		if last, ok := m.alerted[worker]; ok && at.Sub(last) < m.Window {
			return DownvoteAlert{}, false
		}
		m.alerted[worker] = at
		return DownvoteAlert{Worker: worker, Tenants: n, At: at}, true
	}
	return DownvoteAlert{}, false
}

// ForceAuditBudget is the operator's manual ops_force_audit, capped per
// settlement period (200 USDC of audit subsidy across the network) and
// suspended when the verify capacity is short.
type ForceAuditBudget struct {
	PeriodCap uint64
	mu        sync.Mutex
	period    uint64
	spent     uint64
}

// Approve takes cost from the period's budget when the environment's idle
// verify capacity is at least 15% and the reference queue is under its line.
func (b *ForceAuditBudget) Approve(period, cost uint64, idleCapacityBps uint32, referenceQueueOK bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if period != b.period {
		b.period, b.spent = period, 0
	}
	if idleCapacityBps < 1500 || !referenceQueueOK || b.spent+cost > b.PeriodCap {
		return false
	}
	b.spent += cost
	return true
}

// ---- GrayRateHonest calibration and drift (C5 §3.2) -------------------------

// RegisteredGrayRateBps is the gray_rate_honest_bps to register from the
// measured honest rate of the probe generator under production batching:
// max(ceil(1.5 * p), p + 100), at least 1.5 times the measurement (裁定 7).
// samples must be at least 2,000.
func RegisteredGrayRateBps(grayCount, samples uint64) (uint32, error) {
	if samples < 2000 {
		return 0, fmt.Errorf("probe calibration: %d samples, at least 2000 are required", samples)
	}
	pBps := (grayCount*10_000 + samples - 1) / samples // rounded up
	oneAndHalf := (pBps*3 + 1) / 2
	rate := max(oneAndHalf, pBps+100)
	if rate > 10_000 {
		return 0, errors.New("probe calibration: honest rate too high to register")
	}
	return uint32(rate), nil
}

// DriftGuard pauses the gray review and gray watch probes of a model when the
// live parameter distribution drifts from the calibration (PSI > 0.15) or the
// canary Worker's 7-day gray rate passes 75% of the registered rate.
func DriftGuard(psi float64, canaryGrayBps, registeredBps uint32) (pause bool, reason string) {
	if psi > 0.15 {
		return true, "parameter distribution drifted from the calibration"
	}
	if uint64(canaryGrayBps)*4 > uint64(registeredBps)*3 {
		return true, "canary gray rate above 75% of the registered honest rate"
	}
	return false, ""
}
