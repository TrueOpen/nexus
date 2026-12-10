package fasttrack

import (
	"sync/atomic"
)

const (
	// DefaultRetryBudgetRatioBps caps global failover retries at <= 3.00% (300 bps).
	DefaultRetryBudgetRatioBps = 300
	// DefaultMaxRetryBurstTokens bounds the maximum accumulated retry credits after idle/healthy runs.
	DefaultMaxRetryBurstTokens = 32
	retryTokenUnitBps          = 10_000
)

// RetryBudgetConfig configures the lock-free global retry budget token bucket.
type RetryBudgetConfig struct {
	// RatioBps is the retry budget in basis points of primary requests (default 300 = 3.00%).
	RatioBps int
	// MaxBurstTokens bounds the maximum stored retry credits (default 32).
	MaxBurstTokens int
	// DisableBootstrap disables the 1-token cold-start bootstrap loan (repaid from subsequent requests).
	DisableBootstrap bool
}

// RetryBudgetStats exposes atomic counters for retry-storm observability.
type RetryBudgetStats struct {
	RequestsTotal    uint64  `json:"requests_total"`
	RetriesAllowed   uint64  `json:"retries_allowed"`
	RetriesThrottled uint64  `json:"retries_throttled"`
	BalanceTokens    float64 `json:"balance_tokens"`
}

// RetryBudgetBucket enforces a strict global <= 3% retry token bucket using lock-free
// 64-bit fixed-point atomic CAS arithmetic.
//
// Each primary request deposits +RatioBps units (default +300), and each failover retry
// consumes 10,000 units. On cold start, up to 1 bootstrap retry may borrow down to
// -(10,000 - RatioBps) once so single-request failover works immediately while cumulative
// retries over N >= ceil(10,000/RatioBps) requests remain strictly <= floor(N * RatioBps / 10,000).
type RetryBudgetBucket struct {
	ratioBps       int64
	maxBalanceBps  int64
	allowBootstrap bool

	balanceBps     atomic.Int64
	bootstrapUsed  atomic.Bool
	requestsTotal  atomic.Uint64
	retriesAllowed atomic.Uint64
	retriesDenied  atomic.Uint64
}

// NewRetryBudgetBucket constructs a lock-free global <= 3% retry budget token bucket.
func NewRetryBudgetBucket(cfg RetryBudgetConfig) *RetryBudgetBucket {
	ratio := cfg.RatioBps
	if ratio < 0 {
		ratio = 0
	} else if ratio == 0 {
		ratio = DefaultRetryBudgetRatioBps
	} else if ratio > retryTokenUnitBps {
		ratio = retryTokenUnitBps
	}
	burst := cfg.MaxBurstTokens
	if burst <= 0 {
		burst = DefaultMaxRetryBurstTokens
	}
	return &RetryBudgetBucket{
		ratioBps:       int64(ratio),
		maxBalanceBps:  int64(burst) * retryTokenUnitBps,
		allowBootstrap: !cfg.DisableBootstrap && ratio > 0,
	}
}

// RecordRequest deposits RatioBps (0.03 token at 300 bps) for one incoming primary request.
func (b *RetryBudgetBucket) RecordRequest() {
	b.requestsTotal.Add(1)
	if b.ratioBps <= 0 {
		return
	}
	for {
		cur := b.balanceBps.Load()
		next := cur + b.ratioBps
		if next > b.maxBalanceBps {
			next = b.maxBalanceBps
		}
		if b.balanceBps.CompareAndSwap(cur, next) {
			return
		}
	}
}

// TryAcquireRetry attempts to spend 1 retry token (10,000 bps). Returns false when the
// global <= 3% retry budget is exhausted, preventing retry avalanches during cluster faults.
func (b *RetryBudgetBucket) TryAcquireRetry() bool {
	if b.ratioBps <= 0 {
		b.retriesDenied.Add(1)
		return false
	}
	for {
		cur := b.balanceBps.Load()
		if cur >= retryTokenUnitBps {
			if b.balanceBps.CompareAndSwap(cur, cur-retryTokenUnitBps) {
				b.retriesAllowed.Add(1)
				return true
			}
			continue
		}
		// One-time cold-start bootstrap loan: repaid automatically by subsequent RecordRequest deposits!
		if b.allowBootstrap && !b.bootstrapUsed.Load() && cur > -retryTokenUnitBps {
			if b.bootstrapUsed.CompareAndSwap(false, true) {
				b.balanceBps.Add(-retryTokenUnitBps)
				b.retriesAllowed.Add(1)
				return true
			}
			continue
		}
		b.retriesDenied.Add(1)
		return false
	}
}

// Snapshot returns an atomic view of retry budget counters.
func (b *RetryBudgetBucket) Snapshot() RetryBudgetStats {
	return RetryBudgetStats{
		RequestsTotal:    b.requestsTotal.Load(),
		RetriesAllowed:   b.retriesAllowed.Load(),
		RetriesThrottled: b.retriesDenied.Load(),
		BalanceTokens:    float64(b.balanceBps.Load()) / float64(retryTokenUnitBps),
	}
}
