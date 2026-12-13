package billingcheck

import (
	"math/big"
	"sort"
	"sync"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// Priority multipliers in basis points (10000 = 1.0x, 5000 = 0.5x, 1000 = 0.1x, 0 = paused).
const (
	PriorityMultiplierNormalBps = uint32(10_000)
	PriorityMultiplierMildBps   = uint32(5_000)
	PriorityMultiplierHeavyBps  = uint32(1_000)
	PriorityMultiplierPausedBps = uint32(0)

	ppmDenominator = uint64(1_000_000)

	// Default block-height durations at 0.5 s/block (C6 §3.3):
	//   15 minutes = 1,800 blocks
	//   30 minutes = 3,600 blocks
	//   24 hours   = 172,800 blocks
	DefaultRecent15MinBlocks   = uint64(1_800)
	DefaultPauseFirstBlocks    = uint64(3_600)
	DefaultPauseRepeatBlocks   = uint64(172_800)
	DefaultBaselineFloorPPM    = uint64(5_000)  // 0.5% minimum baseline
	DefaultMildExcessPPM       = uint64(15_000) // +1.5% above model median
	DefaultHeavyExcessPPM      = uint64(40_000) // +4.0% above model median
	DefaultPauseExcessPPM      = uint64(100_000)
	DefaultModelMedianBreakPPM = uint64(30_000) // >3.0% network-wide median trips model breaker
)

// AnomalyTrackerConfig parameterizes the C6 §3.3 worker billing-anomaly tracker
// and model-level rule circuit breaker.
type AnomalyTrackerConfig struct {
	Enabled                bool
	MinSamples             uint32
	WindowOrders           uint32
	ModelBreakerMinWorkers uint32
	ModelBreakerShareBps   uint32
	RecentWindowBlocks     uint64
	PauseFirstBlocks       uint64
	PauseRepeatBlocks      uint64
}

func (c AnomalyTrackerConfig) withDefaults() AnomalyTrackerConfig {
	if c.MinSamples == 0 {
		c.MinSamples = 100
	}
	if c.WindowOrders == 0 {
		c.WindowOrders = 500
	}
	if c.ModelBreakerMinWorkers == 0 {
		c.ModelBreakerMinWorkers = 3
	}
	if c.ModelBreakerShareBps == 0 {
		c.ModelBreakerShareBps = 2_500
	}
	if c.RecentWindowBlocks == 0 {
		c.RecentWindowBlocks = DefaultRecent15MinBlocks
	}
	if c.PauseFirstBlocks == 0 {
		c.PauseFirstBlocks = DefaultPauseFirstBlocks
	}
	if c.PauseRepeatBlocks == 0 {
		c.PauseRepeatBlocks = DefaultPauseRepeatBlocks
	}
	return c
}

// OrderBillingSample records one completed order's billing classification for C6 §3.3.
type OrderBillingSample struct {
	TaskID                     string
	Worker                     string
	ModelID                    string
	Height                     uint64
	AnomalyClass               taskv1.BillingAnomalyClassV1
	IsUnforwardedSlowReceipt   bool
	DuringOutageOrDisconnect   bool
}

// WorkerBillingStatus describes a Worker's current C6 §3.3 priority tier on one model.
type WorkerBillingStatus struct {
	EvaluatedOrders  uint32
	AnomalyCount     uint32
	BaselinePPM      uint64
	ObservedRatePPM  uint64
	MultiplierBps    uint32
	Paused           bool
	PausedUntilBlock uint64
	AlertP1          bool
	ModelBreakerOpen bool
}

type windowSlot struct {
	taskID  string
	counted bool
	height  uint64
}

type workerModelWindow struct {
	ring              []windowSlot
	head              int
	size              int
	counted           uint32
	byTask            map[string]int // taskID -> ring index (while present and counted)
	hardRejectHeights []uint64
	pausedUntil       uint64
	pauseTrips        uint32
	lastTripHeight    uint64
}

// AnomalyTracker maintains per-(worker, model) sliding windows, exact integer
// binomial tail probability demotions, EventTaskAuditConcluded PASS write-backs,
// and the per-model template-bug circuit breaker (C6 §3.3 / C6-02).
type AnomalyTracker struct {
	mu          sync.Mutex
	cfg         AnomalyTrackerConfig
	windows     map[string]map[string]*workerModelWindow // modelID -> worker -> window
	breakerOpen map[string]bool                          // modelID -> open
}

// NewAnomalyTracker builds a C6 §3.3 billing anomaly tracker.
func NewAnomalyTracker(cfg AnomalyTrackerConfig) *AnomalyTracker {
	return &AnomalyTracker{
		cfg:         cfg.withDefaults(),
		windows:     make(map[string]map[string]*workerModelWindow),
		breakerOpen: make(map[string]bool),
	}
}

func (t *AnomalyTracker) getOrCreateLocked(modelID, worker string) *workerModelWindow {
	byWorker := t.windows[modelID]
	if byWorker == nil {
		byWorker = make(map[string]*workerModelWindow)
		t.windows[modelID] = byWorker
	}
	w := byWorker[worker]
	if w == nil {
		w = &workerModelWindow{
			ring:   make([]windowSlot, int(t.cfg.WindowOrders)),
			byTask: make(map[string]int),
		}
		byWorker[worker] = w
	}
	return w
}

// RecordOrder records one completed order's billing check classification (C6 §3.3.1):
//   - Numerator K_{i,m} counts ONLY:
//     (1) SUSPECTED_MISMATCH (1), and
//     (2) unforwarded slow-channel receipts outside an outage/disconnect window.
//   - Outage/disconnect self-rescue slow-channel receipts and RULE_UNCOVERED (2)
//     samples are explicitly excluded from the numerator (counted = false).
func (t *AnomalyTracker) RecordOrder(sample OrderBillingSample) WorkerBillingStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.cfg.Enabled {
		return WorkerBillingStatus{MultiplierBps: PriorityMultiplierNormalBps}
	}

	w := t.getOrCreateLocked(sample.ModelID, sample.Worker)
	counted := false
	switch {
	case sample.DuringOutageOrDisconnect:
		// Outage / Nexus disconnect self-rescue slow-channel receipts count 0 in numerator (C6-02).
		counted = false
	case sample.AnomalyClass == taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED:
		// RULE_UNCOVERED counts 0 in numerator (N-12 / C6-02).
		counted = false
	case sample.AnomalyClass == taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH:
		counted = !t.breakerOpen[sample.ModelID]
	case sample.IsUnforwardedSlowReceipt:
		counted = true
	}

	// Evict oldest slot if ring is full.
	idx := (w.head + w.size) % len(w.ring)
	if w.size == len(w.ring) {
		idx = w.head
		old := w.ring[idx]
		if old.counted && w.counted > 0 {
			w.counted--
		}
		if old.taskID != "" {
			if curIdx, ok := w.byTask[old.taskID]; ok && curIdx == idx {
				delete(w.byTask, old.taskID)
			}
		}
		w.head = (w.head + 1) % len(w.ring)
	} else {
		w.size++
	}

	w.ring[idx] = windowSlot{taskID: sample.TaskID, counted: counted, height: sample.Height}
	if counted {
		w.counted++
		if sample.TaskID != "" {
			w.byTask[sample.TaskID] = idx
		}
	}

	t.evaluateModelBreakerLocked(sample.ModelID, sample.Height)
	return t.evaluateWorkerLocked(sample.ModelID, sample.Worker, sample.Height, true)
}

// OnAuditConcluded handles EventTaskAuditConcluded from chain (C6 §3.3.1):
//   - AUDIT_CONCLUSION_V1_PASS on a previously counted SUSPECTED_MISMATCH order
//     immediately decrements K_{i,m} by 1 (PASS write-back).
//   - AUDIT_CONCLUSION_V1_HARD_REJECT (when billingMismatchConfirmed is true)
//     records a confirmed billing hard-reject at height.
func (t *AnomalyTracker) OnAuditConcluded(
	modelID, worker, taskID string,
	conclusion taskv1.AuditConclusionV1,
	billingMismatchConfirmed bool,
	height uint64,
) WorkerBillingStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.cfg.Enabled {
		return WorkerBillingStatus{MultiplierBps: PriorityMultiplierNormalBps}
	}
	w := t.getOrCreateLocked(modelID, worker)
	switch conclusion {
	case taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS:
		if idx, ok := w.byTask[taskID]; ok {
			if w.ring[idx].taskID == taskID && w.ring[idx].counted {
				w.ring[idx].counted = false
				if w.counted > 0 {
					w.counted--
				}
			}
			delete(w.byTask, taskID)
		}
	case taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_HARD_REJECT:
		if billingMismatchConfirmed && !t.breakerOpen[modelID] {
			w.hardRejectHeights = append(w.hardRejectHeights, height)
			w.hardRejectHeights = pruneHeightsBefore(w.hardRejectHeights, height, t.cfg.RecentWindowBlocks)
		}
	}
	t.evaluateModelBreakerLocked(modelID, height)
	return t.evaluateWorkerLocked(modelID, worker, height, true)
}

// Status returns a Worker's current C6 §3.3 priority multiplier and pause status on modelID.
func (t *AnomalyTracker) Status(modelID, worker string, height uint64) WorkerBillingStatus {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.cfg.Enabled {
		return WorkerBillingStatus{MultiplierBps: PriorityMultiplierNormalBps}
	}
	return t.evaluateWorkerLocked(modelID, worker, height, false)
}

// WorkerBillingPriority implements dispatcher.BillingDemoter.
func (t *AnomalyTracker) WorkerBillingPriority(modelID, worker string, height uint64) (multiplierBps uint32, paused bool) {
	st := t.Status(modelID, worker, height)
	return st.MultiplierBps, st.Paused
}

// IsModelBreakerOpen reports whether ModelBillingRuleBreaker(modelID) is OPEN.
func (t *AnomalyTracker) IsModelBreakerOpen(modelID string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.cfg.Enabled {
		return false
	}
	return t.breakerOpen[modelID]
}

// ResetModelBreaker closes ModelBillingRuleBreaker(modelID) after operators deploy an updated template spec.
func (t *AnomalyTracker) ResetModelBreaker(modelID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.breakerOpen, modelID)
}

func pruneHeightsBefore(heights []uint64, now, window uint64) []uint64 {
	var minH uint64
	if now > window {
		minH = now - window
	}
	kept := heights[:0]
	for _, h := range heights {
		if h >= minH {
			kept = append(kept, h)
		}
	}
	return kept
}

// modelMedianPPM computes max(5000 ppm [0.5%], Median_j(floor(K_{j,m} * 1e6 / N_{j,m})))
// across active evaluated workers (N_{j,m} >= MinSamples) on modelID in deterministic order.
func (t *AnomalyTracker) modelMedianPPM(modelID string) (baselinePPM, rawMedianPPM uint64, activeCount int) {
	byWorker := t.windows[modelID]
	if len(byWorker) == 0 {
		return DefaultBaselineFloorPPM, 0, 0
	}
	rates := make([]uint64, 0, len(byWorker))
	for _, w := range byWorker {
		if uint32(w.size) < t.cfg.MinSamples {
			continue
		}
		rate := (uint64(w.counted) * ppmDenominator) / uint64(w.size)
		rates = append(rates, rate)
	}
	activeCount = len(rates)
	if activeCount == 0 {
		return DefaultBaselineFloorPPM, 0, 0
	}
	sort.Slice(rates, func(i, j int) bool { return rates[i] < rates[j] })
	if activeCount%2 == 1 {
		rawMedianPPM = rates[activeCount/2]
	} else {
		rawMedianPPM = (rates[activeCount/2-1] + rates[activeCount/2]) / 2
	}
	baselinePPM = max(DefaultBaselineFloorPPM, rawMedianPPM)
	return baselinePPM, rawMedianPPM, activeCount
}

// evaluateModelBreakerLocked checks C6 §3.3.3: if within the 15-minute window on
// modelID, >= ModelBreakerMinWorkers (3) distinct workers (or >= 25% of active
// workers with at least 2 workers, or network median > 3%) trip P_tail < 10^-3,
// open ModelBillingRuleBreaker(modelID) and revoke all local billing demotions/pauses on modelID!
func (t *AnomalyTracker) evaluateModelBreakerLocked(modelID string, height uint64) {
	if t.breakerOpen[modelID] {
		return
	}
	byWorker := t.windows[modelID]
	if len(byWorker) < 2 {
		return
	}
	baselinePPM, rawMedianPPM, activeCount := t.modelMedianPPM(modelID)
	if activeCount < 2 {
		return
	}

	tripped := uint32(0)
	var minH uint64
	if height > t.cfg.RecentWindowBlocks {
		minH = height - t.cfg.RecentWindowBlocks
	}
	for _, w := range byWorker {
		if uint32(w.size) < t.cfg.MinSamples {
			continue
		}
		// Check whether this worker had an anomaly in the recent 15-minute window and breaches P_tail < 1e-3.
		hasRecent := false
		for i := 0; i < w.size; i++ {
			slot := w.ring[(w.head+i)%len(w.ring)]
			if slot.counted && slot.height >= minH {
				hasRecent = true
				break
			}
		}
		if hasRecent && BinomialUpperTailLessThanNeg10Pow(uint32(w.size), w.counted, baselinePPM, 3) {
			tripped++
		}
	}

	shareTrip := tripped >= 2 && uint64(tripped)*10_000 >= uint64(activeCount)*uint64(t.cfg.ModelBreakerShareBps)
	medianTrip := activeCount >= 2 && rawMedianPPM > DefaultModelMedianBreakPPM
	if tripped >= t.cfg.ModelBreakerMinWorkers || shareTrip || medianTrip {
		t.breakerOpen[modelID] = true
		for _, w := range byWorker {
			w.pausedUntil = 0
		}
	}
}

func (t *AnomalyTracker) evaluateWorkerLocked(modelID, worker string, height uint64, mutatePause bool) WorkerBillingStatus {
	baselinePPM, _, _ := t.modelMedianPPM(modelID)
	byWorker := t.windows[modelID]
	if byWorker == nil || byWorker[worker] == nil {
		return WorkerBillingStatus{
			BaselinePPM:      baselinePPM,
			MultiplierBps:    PriorityMultiplierNormalBps,
			ModelBreakerOpen: t.breakerOpen[modelID],
		}
	}
	w := byWorker[worker]
	n := uint32(w.size)
	k := w.counted
	var ratePPM uint64
	if n > 0 {
		ratePPM = (uint64(k) * ppmDenominator) / uint64(n)
	}

	// If ModelBillingRuleBreaker is OPEN, immediately restore 1.0x and alert P1 (C6 §3.3.3).
	if t.breakerOpen[modelID] {
		return WorkerBillingStatus{
			EvaluatedOrders:  n,
			AnomalyCount:     k,
			BaselinePPM:      baselinePPM,
			ObservedRatePPM:  ratePPM,
			MultiplierBps:    PriorityMultiplierNormalBps,
			Paused:           false,
			AlertP1:          true,
			ModelBreakerOpen: true,
		}
	}

	recentHardRejects := len(pruneHeightsBefore(append([]uint64(nil), w.hardRejectHeights...), height, t.cfg.RecentWindowBlocks))

	// Check existing active pause first.
	if w.pausedUntil > height {
		return WorkerBillingStatus{
			EvaluatedOrders:  n,
			AnomalyCount:     k,
			BaselinePPM:      baselinePPM,
			ObservedRatePPM:  ratePPM,
			MultiplierBps:    PriorityMultiplierPausedBps,
			Paused:           true,
			PausedUntilBlock: w.pausedUntil,
			AlertP1:          true,
		}
	}

	// Pause trigger: >= 3 confirmed HARD_REJECT (MISMATCH) in 15m, OR (N >= MinSamples, r > p_base + 10%, P_tail < 1e-7).
	statPause := n >= t.cfg.MinSamples &&
		ratePPM > baselinePPM+DefaultPauseExcessPPM &&
		BinomialUpperTailLessThanNeg10Pow(n, k, baselinePPM, 7)
	if recentHardRejects >= 3 || statPause {
		dur := t.cfg.PauseFirstBlocks
		if w.pauseTrips > 0 {
			dur = t.cfg.PauseRepeatBlocks
		}
		until := height + dur
		if mutatePause {
			w.pausedUntil = until
			w.pauseTrips++
			w.lastTripHeight = height
		}
		return WorkerBillingStatus{
			EvaluatedOrders:  n,
			AnomalyCount:     k,
			BaselinePPM:      baselinePPM,
			ObservedRatePPM:  ratePPM,
			MultiplierBps:    PriorityMultiplierPausedBps,
			Paused:           true,
			PausedUntilBlock: until,
			AlertP1:          true,
		}
	}

	// Below MinSamples (100 orders): keep 1.0x unless >= 2 on-chain confirmed HARD_REJECT (MISMATCH) (C6 §3.3.2).
	if n < t.cfg.MinSamples {
		if recentHardRejects >= 2 {
			return WorkerBillingStatus{
				EvaluatedOrders: n,
				AnomalyCount:    k,
				BaselinePPM:     baselinePPM,
				ObservedRatePPM: ratePPM,
				MultiplierBps:   PriorityMultiplierHeavyBps,
				AlertP1:         true,
			}
		}
		return WorkerBillingStatus{
			EvaluatedOrders: n,
			AnomalyCount:    k,
			BaselinePPM:     baselinePPM,
			ObservedRatePPM: ratePPM,
			MultiplierBps:   PriorityMultiplierNormalBps,
		}
	}

	// Heavy demotion 0.1x: r_hat > p_base + 4.0% AND P_tail < 1e-5.
	if ratePPM > baselinePPM+DefaultHeavyExcessPPM && BinomialUpperTailLessThanNeg10Pow(n, k, baselinePPM, 5) {
		return WorkerBillingStatus{
			EvaluatedOrders: n,
			AnomalyCount:    k,
			BaselinePPM:     baselinePPM,
			ObservedRatePPM: ratePPM,
			MultiplierBps:   PriorityMultiplierHeavyBps,
			AlertP1:         true,
		}
	}

	// Mild demotion 0.5x: r_hat > p_base + 1.5% AND P_tail < 1e-3.
	if ratePPM > baselinePPM+DefaultMildExcessPPM && BinomialUpperTailLessThanNeg10Pow(n, k, baselinePPM, 3) {
		return WorkerBillingStatus{
			EvaluatedOrders: n,
			AnomalyCount:    k,
			BaselinePPM:     baselinePPM,
			ObservedRatePPM: ratePPM,
			MultiplierBps:   PriorityMultiplierMildBps,
		}
	}

	return WorkerBillingStatus{
		EvaluatedOrders: n,
		AnomalyCount:    k,
		BaselinePPM:     baselinePPM,
		ObservedRatePPM: ratePPM,
		MultiplierBps:   PriorityMultiplierNormalBps,
	}
}

// BinomialUpperTailLessThanNeg10Pow decides with 100% exact big.Int integer
// arithmetic (zero floating-point operations!) whether:
//
//	Pr[Binom(n, pPPM / 1_000_000) >= k] < 10^(-negExp10)
//
// i.e.:
//
//	10^(negExp10) * sum_{j=k}^{n} C(n, j) * pPPM^j * (1_000_000 - pPPM)^(n - j) < 1_000_000^n
func BinomialUpperTailLessThanNeg10Pow(n, k uint32, pPPM uint64, negExp10 uint32) bool {
	if k == 0 {
		return false // Pr[X >= 0] == 1
	}
	if k > n {
		return true // Pr[X >= k] == 0 < 10^(-negExp10)
	}
	if pPPM == 0 {
		return true
	}
	if pPPM >= ppmDenominator {
		return false
	}

	D := big.NewInt(int64(ppmDenominator))
	p := new(big.Int).SetUint64(pPPM)
	q := new(big.Int).SetUint64(ppmDenominator - pPPM)

	// Precompute q^(n-j) iteratively from j = n down to k to avoid repeated exponentiation,
	// or step term-by-term from j = k up to n using exact integer recurrence:
	//   term(j) = C(n, j) * p^j * q^(n-j)
	comb := new(big.Int).Binomial(int64(n), int64(k))
	pPow := new(big.Int).Exp(p, big.NewInt(int64(k)), nil)
	qPow := new(big.Int).Exp(q, big.NewInt(int64(n-k)), nil)

	sum := new(big.Int)
	term := new(big.Int)
	for j := k; j <= n; j++ {
		if j > k {
			// comb(n, j) = comb(n, j-1) * (n - j + 1) / j
			comb.Mul(comb, big.NewInt(int64(n-j+1)))
			comb.Div(comb, big.NewInt(int64(j)))
			pPow.Mul(pPow, p)
			qPow.Exp(q, big.NewInt(int64(n-j)), nil)
		}
		term.Mul(comb, pPow)
		term.Mul(term, qPow)
		sum.Add(sum, term)
	}

	scale := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(negExp10)), nil)
	lhs := new(big.Int).Mul(sum, scale)
	rhs := new(big.Int).Exp(D, big.NewInt(int64(n)), nil)
	return lhs.Cmp(rhs) < 0
}
