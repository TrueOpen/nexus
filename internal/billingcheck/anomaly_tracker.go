package billingcheck

import (
	"math"
	"slices"
	"sync"
	"sync/atomic"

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

const precomputedLnFactMax = 1024

var lnFactorialTable [precomputedLnFactMax + 1]float64

func init() {
	var acc float64
	for i := 1; i <= precomputedLnFactMax; i++ {
		acc += math.Log(float64(i))
		lnFactorialTable[i] = acc
	}
}

func lnFactorial(n uint32) float64 {
	if n <= precomputedLnFactMax {
		return lnFactorialTable[n]
	}
	v, _ := math.Lgamma(float64(n) + 1.0)
	return v
}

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
	TaskID                   string
	Worker                   string
	ModelID                  string
	Height                   uint64
	AnomalyClass             taskv1.BillingAnomalyClassV1
	IsUnforwardedSlowReceipt bool
	DuringOutageOrDisconnect bool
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

type pauseTriggerKind uint8

const (
	pauseTriggerNone pauseTriggerKind = iota
	pauseTriggerStat
	pauseTriggerHardReject
)

type pauseMutationMode uint8

const (
	pauseMutateNone pauseMutationMode = iota
	pauseMutateHonestOrder
	pauseMutateAnomalousOrder
	pauseMutateAuditPass
	pauseMutateAuditHardReject
)

type workerModelWindow struct {
	ring              []windowSlot
	head              int
	size              int
	counted           uint32
	ratePPM           uint64
	byTask            map[string]int // taskID -> ring index (while present and counted)
	hardRejectHeights []uint64

	pausedUntil             uint64
	pauseTrips              uint32
	lastTripHeight          uint64
	pauseReleaseFloor       uint64
	activePauseTriggerFloor uint64
	activePauseKind         pauseTriggerKind
}

// workerSnapshot is an immutable precomputed snapshot of one (model, worker) entry
// read lock-free on the scheduling hot path (Status / WorkerBillingPriority).
type workerSnapshot struct {
	evaluatedOrders      uint32
	anomalyCount         uint32
	baselinePPM          uint64
	observedRatePPM      uint64
	modelBreakerOpen     bool
	pausedUntil          uint64
	hardRejectHeavyUntil uint64
	statMultBps          uint32
	statAlertP1          bool
}

func (ws *workerSnapshot) resolve(height uint64) WorkerBillingStatus {
	st := WorkerBillingStatus{
		EvaluatedOrders:  ws.evaluatedOrders,
		AnomalyCount:     ws.anomalyCount,
		BaselinePPM:      ws.baselinePPM,
		ObservedRatePPM:  ws.observedRatePPM,
		ModelBreakerOpen: ws.modelBreakerOpen,
	}
	if ws.modelBreakerOpen {
		st.MultiplierBps = PriorityMultiplierNormalBps
		st.AlertP1 = true
		return st
	}
	if ws.pausedUntil > height {
		st.MultiplierBps = PriorityMultiplierPausedBps
		st.Paused = true
		st.PausedUntilBlock = ws.pausedUntil
		st.AlertP1 = true
		return st
	}
	// Once pausedUntil <= height, the pause has expired and the miner is released
	// so new orders can refresh its sliding window (C6 §3.3 / Issue 6).
	if ws.hardRejectHeavyUntil > height && ws.statMultBps > PriorityMultiplierHeavyBps {
		st.MultiplierBps = PriorityMultiplierHeavyBps
		st.AlertP1 = true
		return st
	}
	st.MultiplierBps = ws.statMultBps
	st.AlertP1 = ws.statAlertP1
	return st
}

type modelMeta struct {
	baselinePPM uint64
	breakerOpen bool
}

type modelSnapshot struct {
	meta    *atomic.Pointer[modelMeta]
	workers map[string]*atomic.Pointer[workerSnapshot] // immutable map; COW when a new worker joins
}

type trackerSnapshot struct {
	models map[string]*modelSnapshot // immutable map; COW when a new model or worker joins
}

// AnomalyTracker maintains per-(worker, model) sliding windows, O(N)-recurrence
// binomial tail probability demotions with anomaly-rate pre-filtering,
// EventTaskAuditConcluded PASS write-backs, two-tier (30m / 24h) pause expiry &
// release, and the per-model template-bug circuit breaker (C6 §3.3 / C6-02).
//
// Status / WorkerBillingPriority / IsModelBreakerOpen on the dispatch hot path are
// O(1) lock-free atomic reads with zero heap allocations and zero binomial math.
type AnomalyTracker struct {
	cfg AnomalyTrackerConfig

	// snap holds the lock-free read snapshot for Status / WorkerBillingPriority / IsModelBreakerOpen.
	snap atomic.Pointer[trackerSnapshot]

	mu            sync.Mutex
	windows       map[string]map[string]*workerModelWindow // modelID -> worker -> window
	breakerOpen   map[string]bool                          // modelID -> open
	lastBasePPM   map[string]uint64                        // modelID -> last published baselinePPM
	lastBreaker   map[string]bool                          // modelID -> last published breakerOpen
	medianScratch []uint64
	// statPauseAllowed is set under mu for the model being rebuilt: the statistical pause needs a
	// model breaker able to tell a model-wide rule error from one bad Worker, i.e. at least two
	// Workers with enough samples. Below that the condition only raises the P1 alert.
	statPauseAllowed bool
}

// NewAnomalyTracker builds a C6 §3.3 billing anomaly tracker.
func NewAnomalyTracker(cfg AnomalyTrackerConfig) *AnomalyTracker {
	t := &AnomalyTracker{
		cfg:         cfg.withDefaults(),
		windows:     make(map[string]map[string]*workerModelWindow),
		breakerOpen: make(map[string]bool),
		lastBasePPM: make(map[string]uint64),
		lastBreaker: make(map[string]bool),
	}
	t.snap.Store(&trackerSnapshot{
		models: make(map[string]*modelSnapshot),
	})
	return t
}

func (t *AnomalyTracker) getOrCreateLocked(modelID, worker string) (*workerModelWindow, *atomic.Pointer[workerSnapshot]) {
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

	curTS := t.snap.Load()
	curMS := curTS.models[modelID]
	if curMS != nil {
		if wp, ok := curMS.workers[worker]; ok {
			return w, wp
		}
	}

	// Copy-on-write registration of new (modelID, worker) slot into lock-free snapshot index.
	var metaPtr *atomic.Pointer[modelMeta]
	newWorkers := make(map[string]*atomic.Pointer[workerSnapshot], len(byWorker))
	if curMS != nil {
		metaPtr = curMS.meta
		for k, v := range curMS.workers {
			newWorkers[k] = v
		}
	} else {
		metaPtr = new(atomic.Pointer[modelMeta])
		metaPtr.Store(&modelMeta{
			baselinePPM: DefaultBaselineFloorPPM,
			breakerOpen: t.breakerOpen[modelID],
		})
	}
	wp := new(atomic.Pointer[workerSnapshot])
	wp.Store(&workerSnapshot{
		baselinePPM:      metaPtr.Load().baselinePPM,
		modelBreakerOpen: metaPtr.Load().breakerOpen,
		statMultBps:      PriorityMultiplierNormalBps,
	})
	newWorkers[worker] = wp
	newMS := &modelSnapshot{
		meta:    metaPtr,
		workers: newWorkers,
	}

	newModels := make(map[string]*modelSnapshot, len(curTS.models)+1)
	for k, v := range curTS.models {
		newModels[k] = v
	}
	newModels[modelID] = newMS
	t.snap.Store(&trackerSnapshot{models: newModels})
	return w, wp
}

// RecordOrder records one completed order's billing check classification (C6 §3.3.1):
//   - Numerator K_{i,m} counts ONLY:
//     (1) SUSPECTED_MISMATCH (1), and
//     (2) unforwarded slow-channel receipts outside an outage/disconnect window.
//   - Outage/disconnect self-rescue slow-channel receipts and RULE_UNCOVERED (2)
//     samples are explicitly excluded from the numerator (counted = false).
func (t *AnomalyTracker) RecordOrder(sample OrderBillingSample) WorkerBillingStatus {
	if !t.cfg.Enabled {
		return WorkerBillingStatus{MultiplierBps: PriorityMultiplierNormalBps}
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	w, _ := t.getOrCreateLocked(sample.ModelID, sample.Worker)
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
	w.ratePPM = (uint64(w.counted) * ppmDenominator) / uint64(w.size)

	mode := pauseMutateHonestOrder
	if counted {
		mode = pauseMutateAnomalousOrder
	}
	return t.reconcileModelAndWorkerLocked(sample.ModelID, sample.Worker, sample.Height, mode)
}

// OnAuditConcluded handles EventTaskAuditConcluded from chain (C6 §3.3.1):
//   - AUDIT_CONCLUSION_V1_PASS on a previously counted SUSPECTED_MISMATCH order
//     immediately decrements K_{i,m} by 1 (PASS write-back) and lifts any active
//     statistical demotion or pause no longer above threshold.
//   - AUDIT_CONCLUSION_V1_HARD_REJECT (when billingMismatchConfirmed is true)
//     records a confirmed billing hard-reject at height.
func (t *AnomalyTracker) OnAuditConcluded(
	modelID, worker, taskID string,
	conclusion taskv1.AuditConclusionV1,
	billingMismatchConfirmed bool,
	height uint64,
) WorkerBillingStatus {
	if !t.cfg.Enabled {
		return WorkerBillingStatus{MultiplierBps: PriorityMultiplierNormalBps}
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	w, _ := t.getOrCreateLocked(modelID, worker)
	mode := pauseMutateNone
	switch conclusion {
	case taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS:
		mode = pauseMutateAuditPass
		if idx, ok := w.byTask[taskID]; ok {
			if w.ring[idx].taskID == taskID && w.ring[idx].counted {
				w.ring[idx].counted = false
				if w.counted > 0 {
					w.counted--
				}
			}
			delete(w.byTask, taskID)
		}
		if w.size > 0 {
			w.ratePPM = (uint64(w.counted) * ppmDenominator) / uint64(w.size)
		} else {
			w.ratePPM = 0
		}
	case taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_HARD_REJECT:
		if billingMismatchConfirmed && !t.breakerOpen[modelID] {
			mode = pauseMutateAuditHardReject
			w.hardRejectHeights = append(w.hardRejectHeights, height)
			w.hardRejectHeights = pruneHeightsBefore(w.hardRejectHeights, height, t.cfg.RecentWindowBlocks)
			if len(w.hardRejectHeights) > 1 && !slices.IsSorted(w.hardRejectHeights) {
				slices.Sort(w.hardRejectHeights)
			}
		}
	}
	return t.reconcileModelAndWorkerLocked(modelID, worker, height, mode)
}

// RetractAnomaly takes back taskID's counted anomaly when its billing check is re-derived as
// VERIFIED (round 2 audit 6); it is the PASS write-back without a chain conclusion.
func (t *AnomalyTracker) RetractAnomaly(modelID, worker, taskID string, height uint64) WorkerBillingStatus {
	return t.OnAuditConcluded(modelID, worker, taskID, taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS, false, height)
}

// Status returns a Worker's current C6 §3.3 priority multiplier and pause status on modelID.
// Hot-path execution is O(1) lock-free with zero heap allocations and zero binomial math.
func (t *AnomalyTracker) Status(modelID, worker string, height uint64) WorkerBillingStatus {
	if !t.cfg.Enabled {
		return WorkerBillingStatus{MultiplierBps: PriorityMultiplierNormalBps}
	}
	ts := t.snap.Load()
	ms := ts.models[modelID]
	if ms == nil {
		return WorkerBillingStatus{
			BaselinePPM:   DefaultBaselineFloorPPM,
			MultiplierBps: PriorityMultiplierNormalBps,
		}
	}
	if wp := ms.workers[worker]; wp != nil {
		if ws := wp.Load(); ws != nil {
			return ws.resolve(height)
		}
	}
	meta := ms.meta.Load()
	st := WorkerBillingStatus{
		BaselinePPM:      meta.baselinePPM,
		MultiplierBps:    PriorityMultiplierNormalBps,
		ModelBreakerOpen: meta.breakerOpen,
	}
	if meta.breakerOpen {
		st.AlertP1 = true
	}
	return st
}

// WorkerBillingPriority implements dispatcher.BillingDemoter via lock-free O(1) snapshot lookup.
func (t *AnomalyTracker) WorkerBillingPriority(modelID, worker string, height uint64) (multiplierBps uint32, paused bool) {
	st := t.Status(modelID, worker, height)
	return st.MultiplierBps, st.Paused
}

// IsModelBreakerOpen reports whether ModelBillingRuleBreaker(modelID) is OPEN via lock-free O(1) read.
func (t *AnomalyTracker) IsModelBreakerOpen(modelID string) bool {
	if !t.cfg.Enabled {
		return false
	}
	ts := t.snap.Load()
	ms := ts.models[modelID]
	if ms == nil {
		return false
	}
	return ms.meta.Load().breakerOpen
}

// ResetModelBreaker closes ModelBillingRuleBreaker(modelID) after operators deploy an updated template spec,
// refreshing precomputed worker snapshots without retroactively triggering new pauses from stale samples.
func (t *AnomalyTracker) ResetModelBreaker(modelID string) {
	if !t.cfg.Enabled {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.breakerOpen, modelID)
	t.refreshAllWorkersOnModelLocked(modelID, 0)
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

func countRecentHeights(heights []uint64, now, window uint64) (count int, hasAtOrAfter func(floor uint64) bool) {
	var minH uint64
	if now > window {
		minH = now - window
	}
	var maxKept uint64
	for _, h := range heights {
		if h >= minH {
			count++
			if h > maxKept {
				maxKept = h
			}
		}
	}
	return count, func(floor uint64) bool {
		return count > 0 && maxKept >= floor
	}
}

func hasCountedAnomalyAtOrAfter(w *workerModelWindow, floor uint64) bool {
	if w.counted == 0 {
		return false
	}
	if floor == 0 {
		return true
	}
	ringLen := len(w.ring)
	for i := w.size - 1; i >= 0; i-- {
		slot := w.ring[(w.head+i)%ringLen]
		if slot.counted && slot.height >= floor {
			return true
		}
	}
	return false
}

// modelMedianPPM computes max(5000 ppm [0.5%], Median_j(floor(K_{j,m} * 1e6 / N_{j,m})))
// across active evaluated workers (N_{j,m} >= MinSamples) on modelID without heap allocation in steady state.
func (t *AnomalyTracker) modelMedianPPM(modelID string) (baselinePPM, rawMedianPPM uint64, activeCount int) {
	byWorker := t.windows[modelID]
	if len(byWorker) == 0 {
		return DefaultBaselineFloorPPM, 0, 0
	}
	rates := t.medianScratch[:0]
	for _, w := range byWorker {
		if uint32(w.size) < t.cfg.MinSamples {
			continue
		}
		rates = append(rates, w.ratePPM)
	}
	t.medianScratch = rates
	activeCount = len(rates)
	if activeCount == 0 {
		return DefaultBaselineFloorPPM, 0, 0
	}
	slices.Sort(rates)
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
// workers with at least 2 workers, or network median > 3%) trip r_hat > p_base + 1.5%
// and P_tail < 10^-3, open ModelBillingRuleBreaker(modelID) and revoke all local
// billing demotions/pauses on modelID.
func (t *AnomalyTracker) evaluateModelBreakerLocked(modelID string, height uint64, baselinePPM, rawMedianPPM uint64, activeCount int) bool {
	if t.breakerOpen[modelID] {
		return true
	}
	if activeCount < 2 {
		return false
	}
	medianTrip := rawMedianPPM > DefaultModelMedianBreakPPM
	tripped := uint32(0)
	if !medianTrip {
		var minH uint64
		if height > t.cfg.RecentWindowBlocks {
			minH = height - t.cfg.RecentWindowBlocks
		}
		mildFloorPPM := baselinePPM + DefaultMildExcessPPM
		for _, w := range t.windows[modelID] {
			// Fast anomaly-rate pre-filter (Issue 9a): skip ring scan & binomial evaluation
			// completely whenever N < MinSamples or r_hat <= p_base + 1.5%!
			if uint32(w.size) < t.cfg.MinSamples || w.counted == 0 || w.ratePPM <= mildFloorPPM {
				continue
			}
			if !hasCountedAnomalyAtOrAfter(w, minH) {
				continue
			}
			if BinomialUpperTailLessThanNeg10Pow(uint32(w.size), w.counted, baselinePPM, 3) {
				tripped++
			}
		}
	}

	shareTrip := tripped >= 2 && uint64(tripped)*10_000 >= uint64(activeCount)*uint64(t.cfg.ModelBreakerShareBps)
	if tripped >= t.cfg.ModelBreakerMinWorkers || shareTrip || medianTrip {
		t.breakerOpen[modelID] = true
		for _, w := range t.windows[modelID] {
			if w.activePauseKind == pauseTriggerStat && w.pauseTrips > 0 {
				w.pauseTrips--
			}
			w.pausedUntil = 0
			w.activePauseKind = pauseTriggerNone
		}
		return true
	}
	return false
}

func (t *AnomalyTracker) isStatPause(n, k uint32, ratePPM, baselinePPM uint64) bool {
	return n >= t.cfg.MinSamples &&
		ratePPM > baselinePPM+DefaultPauseExcessPPM &&
		BinomialUpperTailLessThanNeg10Pow(n, k, baselinePPM, 7)
}

func (t *AnomalyTracker) buildWorkerSnapshotLocked(
	w *workerModelWindow,
	baselinePPM uint64,
	breakerOpen bool,
	height uint64,
	mode pauseMutationMode,
) workerSnapshot {
	n := uint32(w.size)
	k := w.counted
	ratePPM := w.ratePPM

	if breakerOpen {
		return workerSnapshot{
			evaluatedOrders:  n,
			anomalyCount:     k,
			baselinePPM:      baselinePPM,
			observedRatePPM:  ratePPM,
			modelBreakerOpen: true,
			statMultBps:      PriorityMultiplierNormalBps,
			statAlertP1:      true,
		}
	}

	// Settle any previously active pause that has already expired by height (Issue 6).
	if w.pausedUntil > 0 && height >= w.pausedUntil {
		if w.pausedUntil > w.pauseReleaseFloor {
			w.pauseReleaseFloor = w.pausedUntil
		}
		w.pausedUntil = 0
		w.activePauseKind = pauseTriggerNone
	}

	recentHardRejects, hasRecentHRAtOrAfter := countRecentHeights(w.hardRejectHeights, height, t.cfg.RecentWindowBlocks)

	// If an active pause is still running (w.pausedUntil > height) and OnAuditConcluded(PASS)
	// decremented K_{i,m}, check whether the pause condition was cleared and lift immediately (Issue 6d).
	if w.pausedUntil > height && mode == pauseMutateAuditPass {
		stillHardReject := recentHardRejects >= 3 &&
			(w.activePauseTriggerFloor == 0 || hasRecentHRAtOrAfter(w.activePauseTriggerFloor))
		stillStatPause := t.isStatPause(n, k, ratePPM, baselinePPM) &&
			(w.activePauseTriggerFloor == 0 || hasCountedAnomalyAtOrAfter(w, w.activePauseTriggerFloor))
		if !stillHardReject && !stillStatPause {
			if w.activePauseKind == pauseTriggerStat && w.pauseTrips > 0 {
				w.pauseTrips--
			}
			w.pausedUntil = 0
			w.pauseReleaseFloor = w.activePauseTriggerFloor
			w.activePauseKind = pauseTriggerNone
		}
	}

	// Evaluate new pause trigger when not currently paused.
	// Post-release rule (Issue 6): after a pause expires (w.pauseTrips > 0), stale pre-pause
	// window anomalies NEVER re-trigger pause on Status() or on honest post-release orders;
	// a repeat 24h pause triggers only when a NEW post-release offense (height >= pauseReleaseFloor)
	// pushes/keeps the miner across the pause threshold.
	if w.pausedUntil <= height && mode != pauseMutateNone && mode != pauseMutateAuditPass {
		tripHardReject := false
		tripStat := false

		if mode == pauseMutateAuditHardReject && recentHardRejects >= 3 {
			if w.pauseTrips == 0 || height >= w.pauseReleaseFloor {
				tripHardReject = true
			}
		}
		if !tripHardReject && t.statPauseAllowed && t.isStatPause(n, k, ratePPM, baselinePPM) {
			switch {
			case w.pauseTrips == 0 && (mode == pauseMutateAnomalousOrder || mode == pauseMutateHonestOrder):
				tripStat = true
			case w.pauseTrips > 0 && mode == pauseMutateAnomalousOrder && height >= w.pauseReleaseFloor:
				tripStat = true
			}
		}

		if tripHardReject || tripStat {
			dur := t.cfg.PauseFirstBlocks
			if w.pauseTrips > 0 {
				dur = t.cfg.PauseRepeatBlocks
			}
			w.activePauseTriggerFloor = w.pauseReleaseFloor
			if tripHardReject {
				w.activePauseKind = pauseTriggerHardReject
			} else {
				w.activePauseKind = pauseTriggerStat
			}
			w.pausedUntil = height + dur
			w.pauseTrips++
			w.lastTripHeight = height
		}
	}

	// Precompute non-paused multiplier and hard-reject heavy-demotion expiry so Status()
	// can resolve any future height in O(1) lock-free without touching the window or binomial math.
	statMultBps := PriorityMultiplierNormalBps
	statAlertP1 := false

	// Fast anomaly-rate pre-filter (Issue 9a): skip binomial tail evaluation completely
	// whenever N < MinSamples (100) OR r_hat <= p_base + 1.5% (DefaultMildExcessPPM).
	if n >= t.cfg.MinSamples && ratePPM > baselinePPM+DefaultMildExcessPPM {
		if ratePPM > baselinePPM+DefaultHeavyExcessPPM && BinomialUpperTailLessThanNeg10Pow(n, k, baselinePPM, 5) {
			statMultBps = PriorityMultiplierHeavyBps
			statAlertP1 = true
		} else if BinomialUpperTailLessThanNeg10Pow(n, k, baselinePPM, 3) {
			statMultBps = PriorityMultiplierMildBps
		}
	}

	if !t.statPauseAllowed && t.isStatPause(n, k, ratePPM, baselinePPM) {
		// Round 2 (audit 6): with a single Worker the breaker cannot run, so a pause-level rate is
		// an alert for operators, never a dispatch pause.
		statAlertP1 = true
	}

	var hardRejectHeavyUntil uint64
	if n < t.cfg.MinSamples && len(w.hardRejectHeights) >= 2 {
		secondNewest := w.hardRejectHeights[len(w.hardRejectHeights)-2]
		hardRejectHeavyUntil = secondNewest + t.cfg.RecentWindowBlocks + 1
	}

	return workerSnapshot{
		evaluatedOrders:      n,
		anomalyCount:         k,
		baselinePPM:          baselinePPM,
		observedRatePPM:      ratePPM,
		modelBreakerOpen:     false,
		pausedUntil:          w.pausedUntil,
		hardRejectHeavyUntil: hardRejectHeavyUntil,
		statMultBps:          statMultBps,
		statAlertP1:          statAlertP1,
	}
}

func (t *AnomalyTracker) reconcileModelAndWorkerLocked(
	modelID, targetWorker string,
	height uint64,
	mode pauseMutationMode,
) WorkerBillingStatus {
	baselinePPM, rawMedianPPM, activeCount := t.modelMedianPPM(modelID)
	breakerOpen := t.evaluateModelBreakerLocked(modelID, height, baselinePPM, rawMedianPPM, activeCount)
	t.statPauseAllowed = activeCount >= 2

	ms := t.snap.Load().models[modelID]
	modelChanged := t.lastBasePPM[modelID] != baselinePPM || t.lastBreaker[modelID] != breakerOpen
	if modelChanged {
		t.lastBasePPM[modelID] = baselinePPM
		t.lastBreaker[modelID] = breakerOpen
		ms.meta.Store(&modelMeta{
			baselinePPM: baselinePPM,
			breakerOpen: breakerOpen,
		})
	}

	byWorker := t.windows[modelID]
	var targetSnap workerSnapshot
	if modelChanged {
		for wName, w := range byWorker {
			wMode := pauseMutateNone
			if wName == targetWorker {
				wMode = mode
			}
			ws := t.buildWorkerSnapshotLocked(w, baselinePPM, breakerOpen, height, wMode)
			if wp := ms.workers[wName]; wp != nil {
				wsCopy := ws
				wp.Store(&wsCopy)
			}
			if wName == targetWorker {
				targetSnap = ws
			}
		}
	} else {
		w := byWorker[targetWorker]
		targetSnap = t.buildWorkerSnapshotLocked(w, baselinePPM, breakerOpen, height, mode)
		if wp := ms.workers[targetWorker]; wp != nil {
			wsCopy := targetSnap
			wp.Store(&wsCopy)
		}
	}
	return targetSnap.resolve(height)
}

func (t *AnomalyTracker) refreshAllWorkersOnModelLocked(modelID string, height uint64) {
	ms := t.snap.Load().models[modelID]
	if ms == nil {
		return
	}
	baselinePPM, _, activeCount := t.modelMedianPPM(modelID)
	breakerOpen := t.breakerOpen[modelID]
	t.statPauseAllowed = activeCount >= 2
	t.lastBasePPM[modelID] = baselinePPM
	t.lastBreaker[modelID] = breakerOpen
	ms.meta.Store(&modelMeta{
		baselinePPM: baselinePPM,
		breakerOpen: breakerOpen,
	})
	for wName, w := range t.windows[modelID] {
		ws := t.buildWorkerSnapshotLocked(w, baselinePPM, breakerOpen, height, pauseMutateNone)
		if wp := ms.workers[wName]; wp != nil {
			wsCopy := ws
			wp.Store(&wsCopy)
		}
	}
}

// BinomialUpperTailLessThanNeg10Pow decides in O(N) time with zero heap allocations
// using a log-space anchor at j = k and a monotonic ratio recurrence
//
//	term_{j+1} = term_j * (n - j) / (j + 1) * p / (1 - p)
//
// whether:
//
//	Pr[Binom(n, pPPM / 1_000_000) >= k] < 10^(-negExp10)
func BinomialUpperTailLessThanNeg10Pow(n, k uint32, pPPM uint64, negExp10 uint32) bool {
	if k == 0 || negExp10 == 0 {
		return false // Pr[X >= 0] == 1 >= 10^(-negExp10)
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
	// For all k <= floor(n * p), the binomial median theorem guarantees Pr[Binom(n, p) >= k] >= 0.5 > 10^(-negExp10).
	if uint64(k)*ppmDenominator <= uint64(n)*pPPM {
		return false
	}

	p := float64(pPPM) / float64(ppmDenominator)
	q := float64(ppmDenominator-pPPM) / float64(ppmDenominator)
	lnTermK := lnFactorial(n) - lnFactorial(k) - lnFactorial(n-k) +
		float64(k)*math.Log(p) + float64(n-k)*math.Log(q)
	threshold := -float64(negExp10) * math.Ln10

	// Since k > n*p, T_k is the largest term in the upper tail: if T_k >= 10^(-negExp10), the sum cannot be smaller.
	if lnTermK >= threshold+1e-12 {
		return false
	}

	pOverQ := p / q
	firstRatio := (float64(n-k) / float64(k+1)) * pOverQ
	if firstRatio < 1.0 && lnTermK-math.Log1p(-firstRatio) < threshold-1e-12 {
		return true
	}

	ratio := 1.0
	sumRatio := 1.0
	for j := k; j < n; j++ {
		ratio *= (float64(n-j) / float64(j+1)) * pOverQ
		sumRatio += ratio
		if ratio <= 1e-17*sumRatio {
			break
		}
	}
	return lnTermK+math.Log(sumRatio) < threshold
}
