// Package affinity implements ADR-0047 v4.0 Regional Edge Nexus L2 salted two-level
// HMAC affinity routing, a 30s dual-buffer sliding-window Count-Min Sketch for
// dynamic replica fan-out R(f) in [1, 256], Power-of-Two-Choices (P2C) load
// balancing, and strict homogeneous env_class_id multimodal/LoRA dispatch.
package affinity

import (
	"encoding/binary"
	"math"
	"math/bits"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultCMSWindow is the 30-second sliding window for prefix heat estimation.
	DefaultCMSWindow = 30 * time.Second
	// DefaultCMSDepth is the number of independent hash rows per Count-Min Sketch buffer.
	DefaultCMSDepth = 4
	// DefaultCMSWidth is the power-of-two column count per row (4096 * 8B * 4 = 128 KiB/table).
	DefaultCMSWidth = 4096
	// DefaultCMSMinDenominator dampens cold-start single-request spikes while disappearing
	// once window traffic reaches >= 16 requests.
	DefaultCMSMinDenominator = 16
)

// CMSConfig configures a dual-buffer sliding-window Count-Min Sketch.
type CMSConfig struct {
	Window         time.Duration
	Depth          int
	Width          int
	MinDenominator uint64
	Now            func() time.Time
}

type cmsTable struct {
	total atomic.Uint64
	cells []atomic.Uint64 // flat [depth * width]
}

func newCMSTable(depth, width int) cmsTable {
	return cmsTable{
		cells: make([]atomic.Uint64, depth*width),
	}
}

func (t *cmsTable) clear() {
	t.total.Store(0)
	for i := range t.cells {
		t.cells[i].Store(0)
	}
}

// SlidingCountMinSketch estimates real-time prefix heat share f in [0, 1] over a
// smooth 30s sliding window using two time-interpolated atomic Count-Min Sketch buffers.
//
// Hot-path Observe and Frequency operations execute concurrently under a read lock
// using pure atomic cell increments/loads; the write lock is acquired only once per
// 30s window boundary to retire and zero the expired buffer without data races.
type SlidingCountMinSketch struct {
	window         time.Duration
	windowNs       int64
	depth          int
	width          uint64
	widthMask      uint64
	minDenominator uint64
	now            func() time.Time

	fastEpoch atomic.Int64

	mu        sync.RWMutex
	curEpoch  int64
	prevEpoch int64
	curSlot   int
	tables    [2]cmsTable
}

// NewSlidingCountMinSketch constructs a concurrent-safe dual-buffer sliding Count-Min Sketch.
func NewSlidingCountMinSketch(cfg CMSConfig) *SlidingCountMinSketch {
	win := cfg.Window
	if win <= 0 {
		win = DefaultCMSWindow
	}
	depth := cfg.Depth
	if depth <= 0 {
		depth = DefaultCMSDepth
	}
	if depth > 8 {
		depth = 8
	}
	width := nextPowerOfTwo(cfg.Width)
	if width == 0 {
		width = DefaultCMSWidth
	}
	minDenom := cfg.MinDenominator
	if minDenom == 0 {
		minDenom = DefaultCMSMinDenominator
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	winNs := win.Nanoseconds()
	if winNs <= 0 {
		winNs = int64(DefaultCMSWindow)
	}
	initEpoch := nowFn().UnixNano() / winNs

	s := &SlidingCountMinSketch{
		window:         win,
		windowNs:       winNs,
		depth:          depth,
		width:          width,
		widthMask:      width - 1,
		minDenominator: minDenom,
		now:            nowFn,
		curEpoch:       initEpoch,
		prevEpoch:      initEpoch - 1,
		curSlot:        0,
		tables: [2]cmsTable{
			newCMSTable(depth, int(width)),
			newCMSTable(depth, int(width)),
		},
	}
	s.fastEpoch.Store(initEpoch)
	return s
}

func nextPowerOfTwo(v int) uint64 {
	if v <= 0 {
		return 0
	}
	if v <= 64 {
		return 64
	}
	u := uint64(v - 1)
	return 1 << uint(bits.Len64(u))
}

var cmsRowSeeds = [8]uint64{
	0x9e3779b97f4a7c15,
	0xbf58476d1ce4e5b9,
	0x94d049bb133111eb,
	0xd6e8feb86659fd93,
	0xa0761d6478bd642f,
	0xe7037ed1a0b428db,
	0x8ebc6af09c88c6e3,
	0x589965cc75374cc3,
}

func (s *SlidingCountMinSketch) rowIndex(row int, h0, h1 uint64) int {
	// Double-hashing + SplitMix64 finalizer across 256-bit HMAC digest halves.
	mixed := h0 + uint64(row+1)*h1 + cmsRowSeeds[row]
	mixed ^= mixed >> 30
	mixed *= 0xbf58476d1ce4e5b9
	mixed ^= mixed >> 27
	mixed *= 0x94d049bb133111eb
	mixed ^= mixed >> 31
	col := mixed & s.widthMask
	return row*int(s.width) + int(col)
}

func (s *SlidingCountMinSketch) ensureEpoch(epoch int64) {
	if s.fastEpoch.Load() == epoch {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.advanceLocked(epoch)
}

func (s *SlidingCountMinSketch) advanceLocked(epoch int64) {
	if epoch <= s.curEpoch {
		return
	}
	if epoch == s.curEpoch+1 {
		nextSlot := 1 - s.curSlot
		s.tables[nextSlot].clear()
		s.prevEpoch = s.curEpoch
		s.curEpoch = epoch
		s.curSlot = nextSlot
	} else {
		// Idle across >= 2 full windows: both buffers are stale.
		s.tables[0].clear()
		s.tables[1].clear()
		s.prevEpoch = epoch - 1
		s.curEpoch = epoch
		s.curSlot = 0
	}
	s.fastEpoch.Store(s.curEpoch)
}

// Observe increments the count of key by delta (typically 1) and returns its
// updated sliding-window prefix heat ratio f in [0, 1].
func (s *SlidingCountMinSketch) Observe(key [32]byte, delta uint64) float64 {
	return s.ObserveForPool(key, delta, 0)
}

// ObserveForPool increments key by delta and computes f using max(estTotal, minDenominator, ceil(poolSize/0.65))
// so cold-start single requests on an idle pool keep R(f)=1 while busy pools use exact estKey/estTotal.
func (s *SlidingCountMinSketch) ObserveForPool(key [32]byte, delta uint64, poolSize int) float64 {
	if delta == 0 {
		return s.FrequencyForPool(key, poolSize)
	}
	nowNs := s.now().UnixNano()
	epoch := nowNs / s.windowNs
	s.ensureEpoch(epoch)

	h0 := binary.LittleEndian.Uint64(key[0:8]) ^ binary.LittleEndian.Uint64(key[16:24])
	h1 := binary.LittleEndian.Uint64(key[8:16]) ^ binary.LittleEndian.Uint64(key[24:32])

	s.mu.RLock()
	// Handle rare race where time moved backwards or another epoch ticked before RLock.
	if epoch > s.curEpoch {
		s.mu.RUnlock()
		s.ensureEpoch(epoch)
		s.mu.RLock()
	}

	cur := &s.tables[s.curSlot]
	curTotal := cur.total.Add(delta)
	var curMin uint64 = math.MaxUint64
	for r := 0; r < s.depth; r++ {
		idx := s.rowIndex(r, h0, h1)
		v := cur.cells[idx].Add(delta)
		if v < curMin {
			curMin = v
		}
	}

	f := s.interpolateLocked(nowNs, h0, h1, curMin, curTotal, poolSize)
	s.mu.RUnlock()
	return f
}

// Frequency queries the current sliding-window heat ratio f in [0, 1] for key without modifying counts.
func (s *SlidingCountMinSketch) Frequency(key [32]byte) float64 {
	return s.FrequencyForPool(key, 0)
}

// FrequencyForPool queries the sliding-window heat ratio f in [0, 1] normalized for poolSize on cold start.
func (s *SlidingCountMinSketch) FrequencyForPool(key [32]byte, poolSize int) float64 {
	nowNs := s.now().UnixNano()
	epoch := nowNs / s.windowNs
	s.ensureEpoch(epoch)

	h0 := binary.LittleEndian.Uint64(key[0:8]) ^ binary.LittleEndian.Uint64(key[16:24])
	h1 := binary.LittleEndian.Uint64(key[8:16]) ^ binary.LittleEndian.Uint64(key[24:32])

	s.mu.RLock()
	if epoch > s.curEpoch {
		s.mu.RUnlock()
		s.ensureEpoch(epoch)
		s.mu.RLock()
	}

	cur := &s.tables[s.curSlot]
	curTotal := cur.total.Load()
	var curMin uint64 = math.MaxUint64
	for r := 0; r < s.depth; r++ {
		idx := s.rowIndex(r, h0, h1)
		v := cur.cells[idx].Load()
		if v < curMin {
			curMin = v
		}
	}

	f := s.interpolateLocked(nowNs, h0, h1, curMin, curTotal, poolSize)
	s.mu.RUnlock()
	return f
}

func (s *SlidingCountMinSketch) interpolateLocked(nowNs int64, h0, h1, curMin, curTotal uint64, poolSize int) float64 {
	var prevWeight float64
	var prevMin, prevTotal uint64

	if s.prevEpoch == s.curEpoch-1 {
		epochStartNs := s.curEpoch * s.windowNs
		elapsedNs := nowNs - epochStartNs
		if elapsedNs < 0 {
			elapsedNs = 0
		}
		if elapsedNs < s.windowNs {
			prevWeight = 1.0 - float64(elapsedNs)/float64(s.windowNs)
			prev := &s.tables[1-s.curSlot]
			prevTotal = prev.total.Load()
			if prevTotal > 0 {
				prevMin = math.MaxUint64
				for r := 0; r < s.depth; r++ {
					idx := s.rowIndex(r, h0, h1)
					v := prev.cells[idx].Load()
					if v < prevMin {
						prevMin = v
					}
				}
			}
		}
	}

	estKey := float64(curMin) + prevWeight*float64(prevMin)
	estTotal := float64(curTotal) + prevWeight*float64(prevTotal)
	if estTotal <= 0 || estKey <= 0 {
		return 0
	}
	minFloor := float64(s.minDenominator)
	if poolSize > 1 {
		poolBaseline := math.Ceil(float64(poolSize) / TargetReplicaUtilization)
		if poolBaseline > minFloor {
			minFloor = poolBaseline
		}
	}
	denom := math.Max(estTotal, minFloor)
	f := estKey / denom
	if f < 0 {
		return 0
	}
	if f > 1 {
		return 1
	}
	return f
}
