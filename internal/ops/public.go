package ops

import (
	"strings"
	"time"

	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/handraise"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/workerquota"
)

// PublicStatsPath is the public statistics route on the ingress port.
const PublicStatsPath = "/v1/dispatch/stats"

// PublicStatsNote heads the public statistics.
const PublicStatsNote = "observed locally by this Builder since its start; not chain facts"

// Handraises is what the public statistics read from the standing handraise registry.
type Handraises interface {
	RTTThreshold() (uint64, time.Time)
	RTTThresholdHistory() ([]handraise.RTTThresholdChange, error)
	Suspensions(height uint64) map[string]uint64
	LatestRoot() (*handraise.IssuedRoot, bool)
}

// PublicSources are what the public statistics are built from.
type PublicSources struct {
	Builder    string
	Dispatch   config.DispatchConfig
	Metrics    *opsmetrics.Registry
	Handraises Handraises
	// Height is the local chain height the reject-rate suspensions are judged at.
	Height func() uint64
	// WorkerQuota lists the Worker quota and pause states this Builder holds; nil when the check
	// is off.
	WorkerQuota func() []workerquota.View
	// Capacity counts the Workers this Builder can dispatch to now, per profile; nil serves none.
	Capacity func() *PublicCapacity
}

// PublicCapacity is, per profile of the current epoch's candidate pool, how many Workers this
// Builder can dispatch an order to now: the members of the profile's dispatch pool (inference
// capable for it with fresh support, enough bond and no jail; reference Verifiers are never in it)
// whose dispatch stream to this Builder is bound, while the Builder takes new orders. A Worker that
// is stopped or cut off stops counting once its stream ends (keepalive: three missed probes). It is
// the live online signal a gateway lists models by; the per-order gates (quota, pauses, the offer
// gate) can still pass a counted Worker over.
type PublicCapacity struct {
	// Epoch is the epoch the pools are of; PoolsReadAt when the epoch was last confirmed.
	Epoch       uint64    `json:"epoch"`
	PoolsReadAt time.Time `json:"pools_read_at"`
	// AcceptingOrders is false while this Builder drains: every count is then 0.
	AcceptingOrders bool `json:"accepting_orders"`
	// Stale is set while the last chain read failed; the counts are then over the pools last read.
	Stale    bool                    `json:"stale,omitempty"`
	Profiles []PublicProfileCapacity `json:"profiles"`
}

// PublicProfileCapacity is one profile's count.
type PublicProfileCapacity struct {
	ModelID        string `json:"model_id"`
	ProfileVersion uint32 `json:"profile_version"`
	// PoolWorkers counts the profile's dispatch pool, DispatchableWorkers its members reachable now:
	// a bound dispatch stream and a live standing handraise naming the profile.
	PoolWorkers         int `json:"pool_workers"`
	DispatchableWorkers int `json:"dispatchable_workers"`
}

// PublicStats are this Builder's public dispatch statistics: the RTT admission threshold it
// applies, its timeout and reject rate rules, and per Worker the tickets offered and how they
// ended, the reject-rate suspension and the latest root's admission. They hold operator addresses,
// which are public chain identities, and counts; no session, task, user, payload or secret.
type PublicStats struct {
	// Note says what the statistics are: this Builder's local observations, not chain facts.
	Note        string    `json:"note"`
	Builder     string    `json:"builder_address"`
	GeneratedAt time.Time `json:"generated_at"`
	// Since is when the counts started (the process start).
	Since time.Time `json:"since"`
	// RTTAdmit is builder_rtt_admit_ms in effect, since when, and every value used before.
	RTTAdmit RTTAdmit `json:"builder_rtt_admit"`
	// TimeoutRate is TIMEOUT over tickets the Workers received, against
	// builder_timeout_rate_threshold.
	TimeoutRate          float64 `json:"timeout_rate"`
	TimeoutRateThreshold float64 `json:"builder_timeout_rate_threshold"`
	TimeoutRateExceeded  bool    `json:"timeout_rate_exceeded"`
	// RejectRate is the reject-rate rule: above Threshold, over at least MinSamples tickets in the
	// last SuspensionBlocks blocks, a Worker's handraise is not admitted (REJECT_RATE) for
	// SuspensionBlocks blocks.
	RejectRate RejectRateRule `json:"gpu_reject_rate"`
	// WorkerQuota is, per Worker this Builder considered since the last refresh, the chain's order
	// quota of the settlement period, what the chain and this Builder hold reserved, and the
	// chain's pause flag (pause_reasons: 1 late submission pending, 2 unbonding, 4 jailed). The
	// chain's own figures are authoritative; these are the copies this Builder decides on.
	WorkerQuota []workerquota.View `json:"worker_quota,omitempty"`
	// UnstakedOrderShare is the fraction (0..1) of accepted orders won by unbonded Workers
	// (snapshot staked=false), reported alongside the accepted counts for operator review.
	UnstakedOrderShare  float64 `json:"unstaked_order_share"`
	UnstakedOrders      uint64  `json:"unstaked_orders,omitempty"`
	TotalAcceptedOrders uint64  `json:"total_accepted_orders,omitempty"`
	// Skips counts skipped roster members by reason.
	Skips   map[string]uint64       `json:"skips"`
	Workers map[string]PublicWorker `json:"workers"`
	// Root is the admission of the latest handraise root, nil before the first.
	Root *PublicRoot `json:"latest_handraise_root,omitempty"`
	// Capacity is the Workers this Builder can dispatch to now, nil when not read yet.
	Capacity *PublicCapacity `json:"capacity,omitempty"`
}

// RTTAdmit is the public RTT admission threshold.
type RTTAdmit struct {
	ThresholdMs uint64           `json:"threshold_ms"`
	Since       time.Time        `json:"since"`
	History     []RTTAdmitChange `json:"history,omitempty"`
}

// RTTAdmitChange is one threshold value and when it took effect.
type RTTAdmitChange struct {
	ThresholdMs uint64    `json:"threshold_ms"`
	Since       time.Time `json:"since"`
}

// RejectRateRule is the reject-rate admission rule.
type RejectRateRule struct {
	Threshold        float64 `json:"threshold"`
	SuspensionBlocks uint64  `json:"suspension_blocks"`
	MinSamples       uint64  `json:"min_samples"`
	// Exempt are the bounds above which a signed reject of an order is left out of the rate
	// (counted per Worker as rejected_over_exempt_budget): Default for every Profile version
	// without an entry of its own, ByProfile keyed "<model_id hex>@<profile_version>". A Worker
	// can refuse orders above the bound of a version at no cost, and no others; its count of
	// such refusals is in its statistics.
	Exempt RejectRateExempt `json:"exempt"`
}

// RejectRateExempt are the reject-rate exemption bounds in effect; 0 is "no exemption".
type RejectRateExempt struct {
	Default   config.RejectRateExemptBounds            `json:"default"`
	ByProfile map[string]config.RejectRateExemptBounds `json:"by_profile,omitempty"`
}

// PublicWorker is one Worker's tickets from this Builder. Received is the denominator of both
// rates.
type PublicWorker struct {
	opsmetrics.WorkerStats
	RejectRate  float64 `json:"reject_rate"`
	TimeoutRate float64 `json:"timeout_rate"`
	// SuspendedUntil is the first height its handraise is admitted again after a reject-rate
	// suspension; 0 when not suspended.
	SuspendedUntil uint64 `json:"reject_rate_suspended_until,omitempty"`
	// Admitted and AdmitRejectReason are its leaf in the latest root; nil when it has none.
	Admitted          *bool  `json:"admitted,omitempty"`
	AdmitRejectReason string `json:"admit_reject_reason,omitempty"`
}

// PublicRoot is the admission of the latest handraise root.
type PublicRoot struct {
	RootHeight  uint64 `json:"root_height"`
	RootVersion uint64 `json:"root_version"`
	Leaves      int    `json:"leaves"`
	// NotAdmitted counts the leaves not admitted by reason.
	NotAdmitted map[string]int `json:"not_admitted"`
}

// BuildPublicStats builds the public statistics now.
func BuildPublicStats(src PublicSources, now time.Time) PublicStats {
	snap := src.Metrics.Snapshot()
	s := PublicStats{
		Note:    PublicStatsNote,
		Builder: src.Builder, GeneratedAt: now, Since: snap.Since,
		TimeoutRateThreshold: src.Dispatch.BuilderTimeoutRateThreshold,
		RejectRate: RejectRateRule{
			Threshold: src.Dispatch.GPURejectRateThreshold, SuspensionBlocks: src.Dispatch.GPURejectRateSuspensionBlocks,
			MinSamples: src.Dispatch.GPURejectRateMinSamples,
			Exempt: RejectRateExempt{
				Default: config.RejectRateExemptBounds{
					OutputTokens: src.Dispatch.RejectRateExemptOutputTokens, InputBytes: src.Dispatch.RejectRateExemptInputBytes,
				},
				ByProfile: src.Dispatch.RejectRateExemptByProfile,
			},
		},
		Skips: snap.Counters[opsmetrics.CounterSkips], Workers: map[string]PublicWorker{},
	}
	if s.Skips == nil {
		s.Skips = map[string]uint64{}
	}
	if wc := snap.Counters[opsmetrics.CounterWinnerClass]; wc != nil {
		bonded := wc[opsmetrics.WinnerBonded]
		unstaked := wc[opsmetrics.WinnerUnstaked]
		total := bonded + unstaked
		s.UnstakedOrders = unstaked
		s.TotalAcceptedOrders = total
		if total > 0 {
			s.UnstakedOrderShare = float64(unstaked) / float64(total)
		}
	}
	if src.WorkerQuota != nil {
		s.WorkerQuota = src.WorkerQuota()
	}
	if src.Capacity != nil {
		s.Capacity = src.Capacity()
	}
	var received, timeouts uint64
	for operator, w := range snap.Workers {
		s.Workers[operator] = PublicWorker{WorkerStats: w, RejectRate: w.RejectRate(), TimeoutRate: w.TimeoutRate()}
		received += w.Received
		timeouts += w.Timeouts
	}
	if received > 0 {
		s.TimeoutRate = float64(timeouts) / float64(received)
	}
	s.TimeoutRateExceeded = s.TimeoutRateThreshold > 0 && s.TimeoutRate > s.TimeoutRateThreshold
	if src.Handraises == nil {
		return s
	}
	s.RTTAdmit.ThresholdMs, s.RTTAdmit.Since = src.Handraises.RTTThreshold()
	if history, err := src.Handraises.RTTThresholdHistory(); err == nil {
		for _, c := range history {
			s.RTTAdmit.History = append(s.RTTAdmit.History, RTTAdmitChange{ThresholdMs: c.ThresholdMs, Since: c.Since})
		}
	}
	var height uint64
	if src.Height != nil {
		height = src.Height()
	}
	for operator, until := range src.Handraises.Suspensions(height) {
		w := s.Workers[operator]
		w.SuspendedUntil = until
		s.Workers[operator] = w
	}
	if root, ok := src.Handraises.LatestRoot(); ok {
		r := &PublicRoot{
			RootHeight: root.Root.GetRootHeight(), RootVersion: root.Root.GetRootVersion(), Leaves: len(root.Leaves),
			NotAdmitted: map[string]int{},
		}
		for _, leaf := range root.Leaves {
			operator := leaf.GetHandraise().GetMember().GetOperatorAddress()
			admitted := leaf.GetAdmitted()
			reason := ""
			if !admitted {
				reason = strings.TrimPrefix(leaf.GetAdmitRejectReason().String(), "ADMIT_REJECT_REASON_V1_")
				r.NotAdmitted[reason]++
			}
			if operator == "" {
				continue
			}
			w := s.Workers[operator]
			w.Admitted, w.AdmitRejectReason = &admitted, reason
			s.Workers[operator] = w
		}
		s.Root = r
	}
	return s
}
