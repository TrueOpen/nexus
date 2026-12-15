package affinity

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Canonical homogeneous microarchitecture EnvClassID identifiers (ADR-0047 Pool-C/D).
const (
	EnvClassBlackwellSM120 = "blackwell_sm120"
	EnvClassHopperSM90     = "hopper_sm90"
	EnvClassAdaSM89        = "ada_sm89"
	EnvClassAmpereSM86     = "ampere_sm86"

	DefaultVirtualNodesPerWorker  = 64
	DefaultQueueDepthThreshold    = 16
	DefaultAnchorMaxLoadRatio     = 0.90
	DefaultWorkerCapacityTokens   = 32_768
	DefaultMaxSessionAnchorsShard = 4_096
	sessionAnchorShardCount       = 64
)

var (
	// ErrNoEligibleWorker indicates no healthy, non-blacklisted worker supports the requested model.
	ErrNoEligibleWorker = errors.New("affinity: no eligible worker available for model")
	// ErrNoHomogeneousWorker indicates no healthy worker matches the order's required env_class_id.
	ErrNoHomogeneousWorker = errors.New("affinity: no homogeneous worker matching required env_class_id")
)

// IsCanonicalMicroArchEnvClass reports whether envClassID is one of the 4 standard GPU SM classes.
func IsCanonicalMicroArchEnvClass(envClassID string) bool {
	switch envClassID {
	case EnvClassBlackwellSM120, EnvClassHopperSM90, EnvClassAdaSM89, EnvClassAmpereSM86:
		return true
	default:
		return false
	}
}

// WorkerSpec configures or updates a worker node in the L2 affinity router.
type WorkerSpec struct {
	ID             string
	OperatorAddr   string
	Endpoint       string
	EnvClassID     string
	Models         []string
	WarmLoRAs      []string
	InflightTokens uint64
	CapacityTokens uint64
	QueueDepth     uint32
	Healthy        bool
}

// WorkerSnapshot is an immutable point-in-time view of a routed worker node.
type WorkerSnapshot struct {
	ID             string
	OperatorAddr   string
	Endpoint       string
	EnvClassID     string
	InflightTokens uint64
	CapacityTokens uint64
	QueueDepth     uint32
	WarmLoRAHit    bool
	Healthy        bool
}

// LoadRatio returns inflight_tokens / capacity (lower is less loaded).
func (w WorkerSnapshot) LoadRatio() float64 {
	capTok := w.CapacityTokens
	if capTok == 0 {
		capTok = DefaultWorkerCapacityTokens
	}
	return float64(w.InflightTokens) / float64(capTok)
}

type workerState struct {
	id           string
	operatorAddr string
	endpoint     string
	envClassID   string
	models       map[string]struct{}
	warmLoRAs    map[string]struct{}

	inflightTokens atomic.Uint64
	capacityTokens atomic.Uint64
	queueDepth     atomic.Uint32
	healthy        atomic.Bool
}

func (w *workerState) snapshot(loras []LoRAItem) WorkerSnapshot {
	warmHit := len(loras) > 0 && len(w.warmLoRAs) > 0
	if warmHit {
		for _, l := range loras {
			key := strings.ToLower(strings.TrimSpace(l.SHA256))
			if _, ok := w.warmLoRAs[key]; !ok {
				warmHit = false
				break
			}
		}
	}
	capTok := w.capacityTokens.Load()
	if capTok == 0 {
		capTok = DefaultWorkerCapacityTokens
	}
	return WorkerSnapshot{
		ID:             w.id,
		OperatorAddr:   w.operatorAddr,
		Endpoint:       w.endpoint,
		EnvClassID:     w.envClassID,
		InflightTokens: w.inflightTokens.Load(),
		CapacityTokens: capTok,
		QueueDepth:     w.queueDepth.Load(),
		WarmLoRAHit:    warmHit,
		Healthy:        w.healthy.Load(),
	}
}

func (w *workerState) supportsModel(model string) bool {
	if len(w.models) == 0 {
		return true
	}
	if model == "" {
		return true
	}
	_, ok := w.models[model]
	return ok
}

type ringEntry struct {
	point  uint64
	worker *workerState
}

type topologySnapshot struct {
	workersByID map[string]*workerState
	ordered     []*workerState
	ring        []ringEntry
}

type anchorShard struct {
	mu      sync.RWMutex
	entries map[[32]byte]string
	order   [][32]byte
	pos     int
	cap     int
}

func newAnchorShard(capacity int) anchorShard {
	if capacity <= 0 {
		capacity = DefaultMaxSessionAnchorsShard
	}
	return anchorShard{
		entries: make(map[[32]byte]string, 64),
		cap:     capacity,
	}
}

func (s *anchorShard) get(k2 [32]byte) (string, bool) {
	s.mu.RLock()
	id, ok := s.entries[k2]
	s.mu.RUnlock()
	return id, ok
}

func (s *anchorShard) put(k2 [32]byte, workerID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.entries[k2]; ok {
		if existing != workerID {
			s.entries[k2] = workerID
		}
		return
	}
	if len(s.order) < s.cap {
		s.order = append(s.order, k2)
		s.entries[k2] = workerID
		return
	}
	evict := s.order[s.pos]
	delete(s.entries, evict)
	s.order[s.pos] = k2
	s.pos = (s.pos + 1) % s.cap
	s.entries[k2] = workerID
}

// RouterConfig configures the L2 two-level salted HMAC affinity + CMS + P2C router.
type RouterConfig struct {
	// Salt is K_nexus; when all-zero, a fresh 256-bit cryptographic random salt is generated.
	Salt                  [32]byte
	CMS                   CMSConfig
	VirtualNodesPerWorker int
	QueueDepthThreshold   uint32
	AnchorMaxLoadRatio    float64
	MaxAnchorsPerShard    int
}

// TextRouteRequest carries routing attributes for /v1/chat/completions and /v1/responses.
type TextRouteRequest struct {
	TenantID           string
	AnchorScope        string    // optional scope for Level-2 k2 session anchors; defaults to TenantID when empty
	Model              string
	SystemPrompt       []byte
	SystemPromptHash   *[32]byte // optional pre-hashed H(system_prompt)
	ConversationID     string
	RootResponseID     string
	RequiredEnvClassID string // optional homogeneous constraint (e.g. VLM / specific pool)
}

// DiffusionRouteRequest carries routing attributes for diffusion/image/video/TTS + LoRA orders.
type DiffusionRouteRequest struct {
	ModelID            string
	RequiredEnvClassID string
	LoRAs              []LoRAItem
}

// RouteDecision contains the chosen Primary worker, an optional P2C Secondary failover
// runner-up, and telemetry on R(f) fan-out, prefix heat f, P2C usage, and session anchoring.
type RouteDecision struct {
	Primary       WorkerSnapshot
	Secondary     *WorkerSnapshot
	Candidates    []WorkerSnapshot
	AffinityKey   [32]byte
	PrefixFreq    float64
	ReplicaFanout int
	AnchoredHit   bool
	UsedP2C       bool
}

// Router performs concurrent-safe two-level HMAC affinity + 30s CMS dynamic R(f) + P2C +
// homogeneous env_class_id worker selection.
type Router struct {
	salt                [32]byte
	cms                 *SlidingCountMinSketch
	vnodes              int
	queueDepthThreshold uint32
	anchorMaxLoadRatio  float64

	topoMu sync.Mutex
	topo   atomic.Pointer[topologySnapshot]

	blacklistMu sync.RWMutex
	blacklist   map[string]string // workerID -> reason

	anchors [sessionAnchorShardCount]anchorShard
	rngSeq  atomic.Uint64
	rngSeed uint64
}

// NewRouter creates a production L2 affinity router with private Nexus HMAC salt K_nexus.
func NewRouter(cfg RouterConfig) (*Router, error) {
	salt := cfg.Salt
	var zero [32]byte
	if salt == zero {
		var err error
		salt, err = NewRandomSalt()
		if err != nil {
			return nil, fmt.Errorf("affinity: generate nexus salt: %w", err)
		}
	}
	vnodes := cfg.VirtualNodesPerWorker
	if vnodes <= 0 {
		vnodes = DefaultVirtualNodesPerWorker
	}
	qThresh := cfg.QueueDepthThreshold
	if qThresh == 0 {
		qThresh = DefaultQueueDepthThreshold
	}
	maxLoad := cfg.AnchorMaxLoadRatio
	if maxLoad <= 0 {
		maxLoad = DefaultAnchorMaxLoadRatio
	}

	var seedBytes [8]byte
	_, _ = rand.Read(seedBytes[:])
	seed := binary.LittleEndian.Uint64(seedBytes[:])
	if seed == 0 {
		seed = 0x9e3779b97f4a7c15
	}

	r := &Router{
		salt:                salt,
		cms:                 NewSlidingCountMinSketch(cfg.CMS),
		vnodes:              vnodes,
		queueDepthThreshold: qThresh,
		anchorMaxLoadRatio:  maxLoad,
		blacklist:           make(map[string]string),
		rngSeed:             seed,
	}
	for i := range r.anchors {
		r.anchors[i] = newAnchorShard(cfg.MaxAnchorsPerShard)
	}
	r.topo.Store(&topologySnapshot{
		workersByID: make(map[string]*workerState),
	})
	return r, nil
}

// Salt returns the router's 256-bit HMAC salt (used internally / in deterministic vector tests).
func (r *Router) Salt() [32]byte { return r.salt }

// CMS returns the underlying 30s sliding-window Count-Min Sketch.
func (r *Router) CMS() *SlidingCountMinSketch { return r.cms }

// UpsertWorkers atomically registers or updates worker specifications and rebuilds the consistent
// hash ring while preserving live atomic load counters for existing workers when spec values are zero.
func (r *Router) UpsertWorkers(specs ...WorkerSpec) {
	r.topoMu.Lock()
	defer r.topoMu.Unlock()

	prev := r.topo.Load()
	nextMap := make(map[string]*workerState, len(prev.workersByID)+len(specs))
	for k, v := range prev.workersByID {
		nextMap[k] = v
	}

	for _, sp := range specs {
		id := strings.TrimSpace(sp.ID)
		if id == "" {
			continue
		}
		models := make(map[string]struct{}, len(sp.Models))
		for _, m := range sp.Models {
			if clean := strings.TrimSpace(m); clean != "" {
				models[clean] = struct{}{}
			}
		}
		loras := make(map[string]struct{}, len(sp.WarmLoRAs))
		for _, l := range sp.WarmLoRAs {
			if clean := strings.ToLower(strings.TrimSpace(l)); clean != "" {
				loras[clean] = struct{}{}
			}
		}
		capTok := sp.CapacityTokens
		if capTok == 0 {
			capTok = DefaultWorkerCapacityTokens
		}

		ws := &workerState{
			id:           id,
			operatorAddr: strings.TrimSpace(sp.OperatorAddr),
			endpoint:     strings.TrimSpace(sp.Endpoint),
			envClassID:   strings.TrimSpace(sp.EnvClassID),
			models:       models,
			warmLoRAs:    loras,
		}
		ws.inflightTokens.Store(sp.InflightTokens)
		ws.capacityTokens.Store(capTok)
		ws.queueDepth.Store(sp.QueueDepth)
		ws.healthy.Store(sp.Healthy)
		nextMap[id] = ws
	}

	r.storeTopologyLocked(nextMap)
}

// RemoveWorker removes a worker from the consistent hash ring.
func (r *Router) RemoveWorker(workerID string) {
	r.topoMu.Lock()
	defer r.topoMu.Unlock()
	prev := r.topo.Load()
	if _, exists := prev.workersByID[workerID]; !exists {
		return
	}
	nextMap := make(map[string]*workerState, len(prev.workersByID)-1)
	for k, v := range prev.workersByID {
		if k != workerID {
			nextMap[k] = v
		}
	}
	r.storeTopologyLocked(nextMap)
}

// HealthyWorkersForModel returns all healthy, non-blacklisted workers supporting model.
func (r *Router) HealthyWorkersForModel(model string) []WorkerSnapshot {
	topo := r.topo.Load()
	if topo == nil || len(topo.workersByID) == 0 {
		return nil
	}
	r.blacklistMu.RLock()
	defer r.blacklistMu.RUnlock()

	out := make([]WorkerSnapshot, 0, len(topo.workersByID))
	for id, ws := range topo.workersByID {
		if _, banned := r.blacklist[id]; banned {
			continue
		}
		if !ws.healthy.Load() || !ws.supportsModel(model) {
			continue
		}
		out = append(out, ws.snapshot(nil))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (r *Router) storeTopologyLocked(workersByID map[string]*workerState) {
	ordered := make([]*workerState, 0, len(workersByID))
	for _, w := range workersByID {
		ordered = append(ordered, w)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].id < ordered[j].id })

	ring := make([]ringEntry, 0, len(ordered)*r.vnodes)
	for _, w := range ordered {
		for v := 0; v < r.vnodes; v++ {
			ring = append(ring, ringEntry{
				point:  saltedVNodePoint(r.salt, w.id, uint32(v)),
				worker: w,
			})
		}
	}
	sort.Slice(ring, func(i, j int) bool {
		if ring[i].point != ring[j].point {
			return ring[i].point < ring[j].point
		}
		return ring[i].worker.id < ring[j].worker.id
	})

	r.topo.Store(&topologySnapshot{
		workersByID: workersByID,
		ordered:     ordered,
		ring:        ring,
	})
}

// UpdateWorkerLoad updates live telemetry counters for workerID in O(1) without rebuilding the ring.
func (r *Router) UpdateWorkerLoad(workerID string, inflightTokens, capacityTokens uint64, queueDepth uint32) bool {
	snap := r.topo.Load()
	w, ok := snap.workersByID[workerID]
	if !ok {
		return false
	}
	w.inflightTokens.Store(inflightTokens)
	if capacityTokens > 0 {
		w.capacityTokens.Store(capacityTokens)
	}
	w.queueDepth.Store(queueDepth)
	return true
}

// SetWorkerHealthy toggles worker health in O(1).
func (r *Router) SetWorkerHealthy(workerID string, healthy bool) bool {
	snap := r.topo.Load()
	w, ok := snap.workersByID[workerID]
	if !ok {
		return false
	}
	w.healthy.Store(healthy)
	return true
}

// AcquireLoad atomically increments a worker's in-flight tokens and queue depth for an admitted request.
// Calling the returned release closure decrements both safely.
func (r *Router) AcquireLoad(workerID string, estTokens uint64) func() {
	snap := r.topo.Load()
	w, ok := snap.workersByID[workerID]
	if !ok {
		return func() {}
	}
	if estTokens > 0 {
		w.inflightTokens.Add(estTokens)
	}
	w.queueDepth.Add(1)
	var once sync.Once
	return func() {
		once.Do(func() {
			if estTokens > 0 {
				for {
					cur := w.inflightTokens.Load()
					var next uint64
					if cur > estTokens {
						next = cur - estTokens
					}
					if w.inflightTokens.CompareAndSwap(cur, next) {
						break
					}
				}
			}
			for {
				curQ := w.queueDepth.Load()
				var nextQ uint32
				if curQ > 0 {
					nextQ = curQ - 1
				}
				if w.queueDepth.CompareAndSwap(curQ, nextQ) {
					break
				}
			}
		})
	}
}

// BindTextSessionAnchor updates the Level-2 multi-turn session anchor for (tenantID,
// conversationID, rootResponseID) to workerID (for example, when formal dispatch lands on a
// failover candidate within the replica set).
func (r *Router) BindTextSessionAnchor(tenantID, conversationID, rootResponseID, workerID string) {
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		return
	}
	k2, ok := TextSessionKey(r.salt, tenantID, conversationID, rootResponseID)
	if !ok {
		return
	}
	shardIdx := int(k2[0]) % sessionAnchorShardCount
	r.anchors[shardIdx].put(k2, workerID)
}

// BlacklistWorker immediately quarantines a worker (e.g., triggered by BlindShadowCanary).
func (r *Router) BlacklistWorker(workerID, reason string) {
	workerID = strings.TrimSpace(workerID)
	if workerID == "" {
		return
	}
	r.blacklistMu.Lock()
	r.blacklist[workerID] = reason
	r.blacklistMu.Unlock()
}

// UnblacklistWorker clears a worker from the quarantine set.
func (r *Router) UnblacklistWorker(workerID string) {
	r.blacklistMu.Lock()
	delete(r.blacklist, strings.TrimSpace(workerID))
	r.blacklistMu.Unlock()
}

// IsBlacklisted reports whether workerID is quarantined and returns its reason.
func (r *Router) IsBlacklisted(workerID string) (bool, string) {
	r.blacklistMu.RLock()
	reason, ok := r.blacklist[strings.TrimSpace(workerID)]
	r.blacklistMu.RUnlock()
	return ok, reason
}

// AllWorkers returns snapshots of every registered worker in deterministic order regardless of
// current Healthy or Blacklist state so background health probers can detect recovery (N-P1).
func (r *Router) AllWorkers() []WorkerSnapshot {
	snap := r.topo.Load()
	out := make([]WorkerSnapshot, len(snap.ordered))
	for i, w := range snap.ordered {
		out[i] = w.snapshot(nil)
	}
	return out
}

func (r *Router) isEligible(w *workerState, model, reqEnvClass string) bool {
	if !w.healthy.Load() {
		return false
	}
	if banned, _ := r.IsBlacklisted(w.id); banned {
		return false
	}
	if reqEnvClass != "" && w.envClassID != reqEnvClass {
		return false
	}
	return w.supportsModel(model)
}

func (r *Router) filterEligible(snap *topologySnapshot, model, reqEnvClass string) ([]*workerState, error) {
	var out []*workerState
	var anyModelHealthy bool
	for _, w := range snap.ordered {
		if !w.healthy.Load() {
			continue
		}
		if banned, _ := r.IsBlacklisted(w.id); banned {
			continue
		}
		if !w.supportsModel(model) {
			continue
		}
		anyModelHealthy = true
		if reqEnvClass != "" && w.envClassID != reqEnvClass {
			continue
		}
		out = append(out, w)
	}
	if len(out) == 0 {
		if reqEnvClass != "" && anyModelHealthy {
			return nil, fmt.Errorf("%w: %s", ErrNoHomogeneousWorker, reqEnvClass)
		}
		if reqEnvClass != "" {
			return nil, fmt.Errorf("%w: model=%s env_class_id=%s", ErrNoHomogeneousWorker, model, reqEnvClass)
		}
		return nil, fmt.Errorf("%w: %s", ErrNoEligibleWorker, model)
	}
	return out, nil
}

// selectRingCandidates walks clockwise from ringKey on the salted consistent hash ring to collect
// targetCount distinct eligible workers.
func (r *Router) selectRingCandidates(snap *topologySnapshot, ringKey [32]byte, model, reqEnvClass string, targetCount int, eligibleCount int) []*workerState {
	if targetCount > eligibleCount {
		targetCount = eligibleCount
	}
	if targetCount <= 0 || len(snap.ring) == 0 {
		return nil
	}
	pivot := binary.BigEndian.Uint64(ringKey[:8])
	startIdx := sort.Search(len(snap.ring), func(i int) bool {
		return snap.ring[i].point >= pivot
	})
	if startIdx >= len(snap.ring) {
		startIdx = 0
	}

	chosen := make([]*workerState, 0, targetCount)
	seen := make(map[string]struct{}, targetCount)
	n := len(snap.ring)
	for step := 0; step < n && len(chosen) < targetCount; step++ {
		w := snap.ring[(startIdx+step)%n].worker
		if _, dup := seen[w.id]; dup {
			continue
		}
		if !r.isEligible(w, model, reqEnvClass) {
			continue
		}
		seen[w.id] = struct{}{}
		chosen = append(chosen, w)
	}
	return chosen
}

// fastRandPair draws 2 distinct indices in [0, n) without lock contention using SplitMix64.
func (r *Router) fastRandPair(n int) (int, int) {
	if n <= 1 {
		return 0, 0
	}
	if n == 2 {
		return 0, 1
	}
	x := r.rngSeed + r.rngSeq.Add(1)*0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	x ^= x >> 31

	i := int(x % uint64(n))
	y := (x >> 17) ^ (x * 0xd6e8feb86659fd93)
	j := int(y % uint64(n-1))
	if j >= i {
		j++
	}
	return i, j
}

func betterWorker(a, b WorkerSnapshot, preferWarmLoRA bool) bool {
	if preferWarmLoRA && a.WarmLoRAHit != b.WarmLoRAHit {
		return a.WarmLoRAHit
	}
	la, lb := a.LoadRatio(), b.LoadRatio()
	if math.Abs(la-lb) > 1e-9 {
		return la < lb
	}
	if a.QueueDepth != b.QueueDepth {
		return a.QueueDepth < b.QueueDepth
	}
	return a.ID < b.ID
}

func (r *Router) pickP2C(pool []WorkerSnapshot, excludeID string, preferWarmLoRA bool) (best WorkerSnapshot, runnerUp *WorkerSnapshot, usedP2C bool) {
	filtered := pool
	if excludeID != "" && len(pool) > 2 {
		filtered = make([]WorkerSnapshot, 0, len(pool)-1)
		for _, w := range pool {
			if w.ID != excludeID {
				filtered = append(filtered, w)
			}
		}
	}
	if len(filtered) == 1 {
		return filtered[0], nil, false
	}
	i, j := r.fastRandPair(len(filtered))
	cA, cB := filtered[i], filtered[j]
	if betterWorker(cA, cB, preferWarmLoRA) {
		return cA, &cB, true
	}
	return cB, &cA, true
}

func (r *Router) pickSecondaryFromPool(candidates []WorkerSnapshot, allEligible []*workerState, primaryID string, loras []LoRAItem, preferWarmLoRA bool) *WorkerSnapshot {
	// Prefer a P2C secondary from within the R(f) replica candidate set first.
	if len(candidates) >= 2 {
		sec, _, _ := r.pickP2C(candidates, primaryID, preferWarmLoRA)
		if sec.ID != primaryID {
			return &sec
		}
	}
	if len(allEligible) < 2 {
		return nil
	}
	others := make([]WorkerSnapshot, 0, len(allEligible)-1)
	for _, w := range allEligible {
		if w.id != primaryID {
			others = append(others, w.snapshot(loras))
		}
	}
	if len(others) == 0 {
		return nil
	}
	sec, _, _ := r.pickP2C(others, "", preferWarmLoRA)
	return &sec
}

// RouteText executes two-level salted HMAC affinity + 30s CMS dynamic fan-out R(f) + P2C
// for /v1/chat/completions and /v1/responses.
func (r *Router) RouteText(req TextRouteRequest) (RouteDecision, error) {
	model := strings.TrimSpace(req.Model)
	reqEnv := strings.TrimSpace(req.RequiredEnvClassID)

	snap := r.topo.Load()
	eligible, err := r.filterEligible(snap, model, reqEnv)
	if err != nil {
		return RouteDecision{}, err
	}

	var sysHash [32]byte
	if req.SystemPromptHash != nil {
		sysHash = *req.SystemPromptHash
	} else {
		sysHash = HashSystemPrompt(req.SystemPrompt)
	}
	k1 := TextPrimaryKey(r.salt, strings.TrimSpace(req.TenantID), model, sysHash, strings.TrimSpace(req.RootResponseID))
	f := r.cms.ObserveForPool(k1, 1, len(eligible))
	fanout := ComputeReplicaFanout(len(eligible), f)

	ringWorkers := r.selectRingCandidates(snap, k1, model, reqEnv, fanout, len(eligible))
	if len(ringWorkers) == 0 {
		ringWorkers = eligible[:1]
	}
	candidates := make([]WorkerSnapshot, len(ringWorkers))
	for i, w := range ringWorkers {
		candidates[i] = w.snapshot(nil)
	}

	anchorScope := strings.TrimSpace(req.AnchorScope)
	if anchorScope == "" {
		anchorScope = strings.TrimSpace(req.TenantID)
	}
	k2, hasK2 := TextSessionKey(r.salt, anchorScope, req.ConversationID, req.RootResponseID)
	shardIdx := int(k2[0]) % sessionAnchorShardCount

	// Level-2 session/response chain anchor check: anchor to historical node if within queue threshold.
	if hasK2 {
		if anchoredID, ok := r.anchors[shardIdx].get(k2); ok {
			inCandidates := slices.ContainsFunc(candidates, func(c WorkerSnapshot) bool { return c.ID == anchoredID })
			if inCandidates {
				if w, exists := snap.workersByID[anchoredID]; exists && r.isEligible(w, model, reqEnv) {
					ws := w.snapshot(nil)
					if ws.QueueDepth <= r.queueDepthThreshold && ws.LoadRatio() <= r.anchorMaxLoadRatio {
						sec := r.pickSecondaryFromPool(candidates, eligible, ws.ID, nil, false)
						return RouteDecision{
							Primary:       ws,
							Secondary:     sec,
							Candidates:    candidates,
							AffinityKey:   k1,
							PrefixFreq:    f,
							ReplicaFanout: fanout,
							AnchoredHit:   true,
							UsedP2C:       false,
						}, nil
					}
					// Anchored node queue depth exceeded threshold -> fall through to P2C across R(f) (or eligible pool if R(f)==1)!
					p2cPool := candidates
					if len(p2cPool) < 2 && len(eligible) >= 2 {
						p2cPool = make([]WorkerSnapshot, len(eligible))
						for idx, ew := range eligible {
							p2cPool[idx] = ew.snapshot(nil)
						}
					}
					if len(p2cPool) >= 2 {
						primary, runnerUp, usedP2C := r.pickP2C(p2cPool, anchoredID, false)
						if runnerUp == nil {
							runnerUp = r.pickSecondaryFromPool(candidates, eligible, primary.ID, nil, false)
						}
						r.anchors[shardIdx].put(k2, primary.ID)
						return RouteDecision{
							Primary:       primary,
							Secondary:     runnerUp,
							Candidates:    candidates,
							AffinityKey:   k1,
							PrefixFreq:    f,
							ReplicaFanout: fanout,
							AnchoredHit:   false,
							UsedP2C:       usedP2C,
						}, nil
					}
				}
			}
		}
	}

	var (
		primary  WorkerSnapshot
		runnerUp *WorkerSnapshot
		usedP2C  bool
	)
	if len(candidates) == 1 {
		primary = candidates[0]
		runnerUp = r.pickSecondaryFromPool(candidates, eligible, primary.ID, nil, false)
	} else {
		primary, runnerUp, usedP2C = r.pickP2C(candidates, "", false)
		if runnerUp == nil {
			runnerUp = r.pickSecondaryFromPool(candidates, eligible, primary.ID, nil, false)
		}
	}

	if hasK2 {
		r.anchors[shardIdx].put(k2, primary.ID)
	}

	return RouteDecision{
		Primary:       primary,
		Secondary:     runnerUp,
		Candidates:    candidates,
		AffinityKey:   k1,
		PrefixFreq:    f,
		ReplicaFanout: fanout,
		AnchoredHit:   false,
		UsedP2C:       usedP2C,
	}, nil
}

// RouteDiffusionLoRA executes salted HMAC(model_id || lora_1.sha256 || scale_1 || ...) affinity
// with strict homogeneous env_class_id enforcement, warm-LoRA preference, and P2C spillover.
func (r *Router) RouteDiffusionLoRA(req DiffusionRouteRequest) (RouteDecision, error) {
	modelID := strings.TrimSpace(req.ModelID)
	reqEnv := strings.TrimSpace(req.RequiredEnvClassID)

	snap := r.topo.Load()
	eligible, err := r.filterEligible(snap, modelID, reqEnv)
	if err != nil {
		return RouteDecision{}, err
	}

	kLoRA := LoRAAffinityKey(r.salt, modelID, req.LoRAs)
	f := r.cms.ObserveForPool(kLoRA, 1, len(eligible))
	fanout := ComputeReplicaFanout(len(eligible), f)

	ringWorkers := r.selectRingCandidates(snap, kLoRA, modelID, reqEnv, fanout, len(eligible))
	if len(ringWorkers) == 0 {
		ringWorkers = eligible[:1]
	}

	// If any homogeneous workers already hold all requested LoRAs warm in VRAM/RAM, ensure the
	// first ring-ordered warm worker is included in the candidate set when R(f) == 1 so hot-standby
	// LoRA caches are coalesced immediately.
	if len(req.LoRAs) > 0 {
		hasWarmInCandidates := false
		for _, w := range ringWorkers {
			if w.snapshot(req.LoRAs).WarmLoRAHit {
				hasWarmInCandidates = true
				break
			}
		}
		if !hasWarmInCandidates {
			for _, w := range eligible {
				if w.snapshot(req.LoRAs).WarmLoRAHit && w.queueDepth.Load() <= r.queueDepthThreshold {
					if len(ringWorkers) == 1 {
						ringWorkers[0] = w
					} else {
						ringWorkers = append([]*workerState{w}, ringWorkers[:len(ringWorkers)-1]...)
					}
					break
				}
			}
		}
	}

	candidates := make([]WorkerSnapshot, len(ringWorkers))
	for i, w := range ringWorkers {
		candidates[i] = w.snapshot(req.LoRAs)
	}

	var (
		primary  WorkerSnapshot
		runnerUp *WorkerSnapshot
		usedP2C  bool
	)
	if len(candidates) == 1 {
		if candidates[0].QueueDepth > r.queueDepthThreshold && len(eligible) >= 2 {
			// Single affinity target overloaded -> spill over via P2C across homogeneous env_class_id pool!
			allSnaps := make([]WorkerSnapshot, len(eligible))
			for i, w := range eligible {
				allSnaps[i] = w.snapshot(req.LoRAs)
			}
			primary, runnerUp, usedP2C = r.pickP2C(allSnaps, candidates[0].ID, true)
		} else {
			primary = candidates[0]
		}
		if runnerUp == nil {
			runnerUp = r.pickSecondaryFromPool(candidates, eligible, primary.ID, req.LoRAs, true)
		}
	} else {
		primary, runnerUp, usedP2C = r.pickP2C(candidates, "", true)
		if runnerUp == nil {
			runnerUp = r.pickSecondaryFromPool(candidates, eligible, primary.ID, req.LoRAs, true)
		}
	}

	return RouteDecision{
		Primary:       primary,
		Secondary:     runnerUp,
		Candidates:    candidates,
		AffinityKey:   kLoRA,
		PrefixFreq:    f,
		ReplicaFanout: fanout,
		AnchoredHit:   false,
		UsedP2C:       usedP2C,
	}, nil
}
