// Package quotaest estimates reasonable output token usage and pre-reserved fees for Nexus
// in-memory session and Worker concurrency admission.
//
// On-chain MaxFee escrow freezing and Worker liability/bond rules remain unchanged; this estimator
// governs only Nexus in-memory pre-reservations so orders with high max_output_tokens ceilings do
// not artificially lock out concurrent orders on the same session or Worker.
package quotaest

import (
	"math/bits"
	"strings"
	"sync"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/config"
)

type profileKey struct {
	modelID        string
	profileVersion uint32
}

type sampleWindow struct {
	samples []uint64
	cursor  int
	count   int
	sumHi   uint64
	sumLo   uint64
}

func (w *sampleWindow) add(v uint64) {
	if len(w.samples) == 0 {
		return
	}
	if w.count == len(w.samples) {
		old := w.samples[w.cursor]
		var borrow uint64
		w.sumLo, borrow = bits.Sub64(w.sumLo, old, 0)
		w.sumHi, _ = bits.Sub64(w.sumHi, 0, borrow)
	} else {
		w.count++
	}
	w.samples[w.cursor] = v
	var carry uint64
	w.sumLo, carry = bits.Add64(w.sumLo, v, 0)
	w.sumHi += carry
	w.cursor++
	if w.cursor >= len(w.samples) {
		w.cursor = 0
	}
}

func (w *sampleWindow) meanCeil() (uint64, bool) {
	if w.count == 0 {
		return 0, false
	}
	div := uint64(w.count)
	if w.sumHi >= div {
		return ^uint64(0), true
	}
	q, rem := bits.Div64(w.sumHi, w.sumLo, div)
	if rem != 0 && q < ^uint64(0) {
		q++
	}
	return q, true
}

// Estimator maintains a thread-safe rolling window of observed output token counts per
// (model_id, profile_version) and derives reasonable output token and fee pre-reservations.
// A nil *Estimator disables estimation and returns full maxOutputTokens / maxFee.
type Estimator struct {
	defaultTokens uint64
	minTokens     uint64
	safetyBps     uint32
	windowSize    int

	mu      sync.RWMutex
	windows map[profileKey]*sampleWindow
}

// New constructs an Estimator from cfg. When cfg.Enabled is false (the default until on-chain task
// C7 lands), New returns nil so callers reserve 100% full max_output_tokens / MaxFee.
func New(cfg config.QuotaEstimateConfig) *Estimator {
	if !cfg.Enabled {
		return nil
	}
	defTokens := cfg.DefaultOutputTokens
	if defTokens == 0 {
		defTokens = config.DefaultQuotaEstimateOutputTokens
	}
	minTokens := cfg.MinOutputTokens
	if minTokens == 0 {
		minTokens = config.DefaultQuotaEstimateMinTokens
	}
	if minTokens > defTokens {
		minTokens = defTokens
	}
	safetyBps := cfg.SafetyFactorBps
	if safetyBps == 0 {
		safetyBps = config.DefaultQuotaEstimateSafetyFactorBps
	}
	if safetyBps < 10_000 {
		safetyBps = 10_000
	}
	winSamples := cfg.WindowSamples
	if winSamples == 0 {
		winSamples = config.DefaultQuotaEstimateWindowSamples
	}
	return &Estimator{
		defaultTokens: defTokens,
		minTokens:     minTokens,
		safetyBps:     safetyBps,
		windowSize:    int(winSamples),
		windows:       make(map[profileKey]*sampleWindow),
	}
}

// IsVariableTokenTask reports whether taskType uses generation_params.max_output_tokens as an
// autoregressive upper ceiling rather than deterministic work units W (such as image/video steps
// or speech duration units).
func IsVariableTokenTask(taskType sharedv1.TaskType) bool {
	switch taskType {
	case sharedv1.TaskType_TASK_TYPE_UNSPECIFIED,
		sharedv1.TaskType_TASK_TYPE_TEXT_GENERATION,
		sharedv1.TaskType_TASK_TYPE_CHAT,
		sharedv1.TaskType_TASK_TYPE_MULTIMODAL:
		return true
	default:
		return false
	}
}

func canonicalModelKey(modelID string, profileVersion uint32) profileKey {
	clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(modelID), "0x"))
	return profileKey{modelID: clean, profileVersion: profileVersion}
}

// EstimateOutputTokens returns the estimated output token count for an order, always clamped to
// [1, maxOutputTokens] when maxOutputTokens > 0. For non-variable-token tasks or when e is nil, it
// returns maxOutputTokens unchanged.
func (e *Estimator) EstimateOutputTokens(
	modelID string,
	profileVersion uint32,
	taskType sharedv1.TaskType,
	maxOutputTokens uint64,
) uint64 {
	if e == nil || maxOutputTokens == 0 || !IsVariableTokenTask(taskType) {
		return maxOutputTokens
	}
	key := canonicalModelKey(modelID, profileVersion)
	e.mu.RLock()
	var mean uint64
	var haveSamples bool
	if w := e.windows[key]; w != nil {
		mean, haveSamples = w.meanCeil()
	}
	e.mu.RUnlock()

	var est uint64
	if !haveSamples {
		est = e.defaultTokens
	} else {
		est = MulDivCeil(mean, uint64(e.safetyBps), 10_000)
		if est < e.minTokens {
			est = e.minTokens
		}
	}
	if est == 0 {
		est = 1
	}
	if est > maxOutputTokens {
		est = maxOutputTokens
	}
	return est
}

// ObserveCompletion records an actual completed output token count for (modelID, profileVersion)
// so future pre-reservations adapt to observed workload distributions.
func (e *Estimator) ObserveCompletion(
	modelID string,
	profileVersion uint32,
	taskType sharedv1.TaskType,
	actualTokens uint64,
) {
	if e == nil || !IsVariableTokenTask(taskType) {
		return
	}
	key := canonicalModelKey(modelID, profileVersion)
	e.mu.Lock()
	defer e.mu.Unlock()
	w := e.windows[key]
	if w == nil {
		w = &sampleWindow{samples: make([]uint64, e.windowSize)}
		e.windows[key] = w
	}
	w.add(actualTokens)
}

// EstimateFee derives the proportional session fee pre-reservation for tokens out of
// maxOutputTokens: txFeeReserve (clamped to maxFee) plus ceil((maxFee - txFeeReserve) * tokens /
// maxOutputTokens), always bounded within [min(maxFee, 1), maxFee] when maxFee > 0.
func EstimateFee(maxFee, txFeeReserve, maxOutputTokens, tokens uint64) uint64 {
	if maxFee == 0 {
		return 0
	}
	if maxOutputTokens == 0 || tokens >= maxOutputTokens {
		return maxFee
	}
	reserve := min(txFeeReserve, maxFee)
	varBudget := maxFee - reserve
	if varBudget == 0 {
		return maxFee
	}
	if tokens == 0 {
		if reserve > 0 {
			return reserve
		}
		return 1
	}
	scaled := MulDivCeil(varBudget, tokens, maxOutputTokens)
	if scaled == 0 {
		scaled = 1
	}
	if scaled >= varBudget {
		return maxFee
	}
	return reserve + scaled
}

// MulDivCeil computes ceil(a * b / div) with a 128-bit intermediate, saturating to MaxUint64 on
// overflow. div must be positive.
func MulDivCeil(a, b, div uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	hi, lo := bits.Mul64(a, b)
	if hi >= div {
		return ^uint64(0)
	}
	q, rem := bits.Div64(hi, lo, div)
	if rem != 0 && q < ^uint64(0) {
		q++
	}
	return q
}
