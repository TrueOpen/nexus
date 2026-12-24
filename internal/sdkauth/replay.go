package sdkauth

import (
	"container/heap"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"

	"github.com/TrueOpen/nexus/internal/kv"
)

const (
	// DefaultReplayCacheMaxEntries is the default hard upper bound on active replay entries.
	DefaultReplayCacheMaxEntries = 262_144
	// DefaultReplayCacheBucketMS groups expiry timestamps into 1-second buckets for O(1) amortized eviction.
	DefaultReplayCacheBucketMS = int64(1_000)

	memoryEvictStepBudget = 64
)

// ReplayCacheConfig configures capacity and bucket granularity for replay caches.
type ReplayCacheConfig struct {
	// MaxEntries bounds the number of live entries retained simultaneously; 0 selects DefaultReplayCacheMaxEntries.
	MaxEntries int
	// BucketMS sets the time-bucket width in milliseconds; 0 selects DefaultReplayCacheBucketMS.
	BucketMS int64
	// OnPersistError, when set, is called after accepted nonces could not be written to disk
	// (PebbleReplayCache only). They stay refused until this process ends. It may be called from
	// several goroutines.
	OnPersistError func(nonces int, err error)
}

func (cfg ReplayCacheConfig) normalized() (int, int64) {
	maxEntries := cfg.MaxEntries
	if maxEntries <= 0 {
		maxEntries = DefaultReplayCacheMaxEntries
	}
	bucketMS := cfg.BucketMS
	if bucketMS <= 0 {
		bucketMS = DefaultReplayCacheBucketMS
	}
	return maxEntries, bucketMS
}

type bucketMinHeap []int64

func (h bucketMinHeap) Len() int           { return len(h) }
func (h bucketMinHeap) Less(i, j int) bool { return h[i] < h[j] }
func (h bucketMinHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *bucketMinHeap) Push(x any)        { *h = append(*h, x.(int64)) }
func (h *bucketMinHeap) Pop() any {
	old := *h
	n := len(old)
	v := old[n-1]
	*h = old[:n-1]
	return v
}

// MemoryReplayCache is a bounded in-process replay cache with time-bucketed incremental eviction.
type MemoryReplayCache struct {
	mu          sync.Mutex
	maxEntries  int
	bucketMS    int64
	entries     map[string]int64
	buckets     map[int64][]string
	bucketOrder bucketMinHeap
	queuedSlots int
	// onEvict, when set, is called with the lock held for every expired entry dropped.
	onEvict func(key string, expiresAtMS int64)
}

// NewMemoryReplayCache returns a MemoryReplayCache with default capacity and bucket width.
func NewMemoryReplayCache() *MemoryReplayCache {
	return NewMemoryReplayCacheWithConfig(ReplayCacheConfig{})
}

// NewMemoryReplayCacheWithConfig returns a MemoryReplayCache configured by cfg.
func NewMemoryReplayCacheWithConfig(cfg ReplayCacheConfig) *MemoryReplayCache {
	maxEntries, bucketMS := cfg.normalized()
	return &MemoryReplayCache{
		maxEntries: maxEntries,
		bucketMS:   bucketMS,
		entries:    make(map[string]int64),
		buckets:    make(map[int64][]string),
	}
}

// Len reports the number of retained entries currently in the cache.
func (c *MemoryReplayCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

func (c *MemoryReplayCache) bucketFor(expiresAtMS int64) int64 {
	if expiresAtMS <= 0 {
		return 0
	}
	return expiresAtMS / c.bucketMS
}

// StoreOnce records key until expiresAtMS. Expired buckets are reclaimed incrementally in O(1)
// amortized work; if capacity remains full after sweeping all expired entries, StoreOnce returns
// ErrReplayCacheSaturated rather than growing memory past maxEntries.
func (c *MemoryReplayCache) StoreOnce(key string, expiresAtMS int64, nowMS int64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.storeOnceLocked(key, expiresAtMS, nowMS)
}

func (c *MemoryReplayCache) dropLocked(key string, expiresAtMS int64) {
	delete(c.entries, key)
	if c.onEvict != nil {
		c.onEvict(key, expiresAtMS)
	}
}

func (c *MemoryReplayCache) storeOnceLocked(key string, expiresAtMS int64, nowMS int64) error {
	c.evictExpiredBucketsLocked(nowMS, memoryEvictStepBudget)

	if exp, ok := c.entries[key]; ok {
		if exp <= 0 || exp >= nowMS {
			return ErrReplay
		}
		c.dropLocked(key, exp)
	}

	if len(c.entries) >= c.maxEntries {
		c.evictAllExpiredLocked(nowMS)
		if len(c.entries) >= c.maxEntries {
			return ErrReplayCacheSaturated
		}
	}

	c.insertLocked(key, expiresAtMS)
	if c.queuedSlots > 2*c.maxEntries {
		c.compactBucketsLocked(nowMS)
	}
	return nil
}

func (c *MemoryReplayCache) insertLocked(key string, expiresAtMS int64) {
	c.entries[key] = expiresAtMS
	if expiresAtMS > 0 {
		b := c.bucketFor(expiresAtMS)
		list, exists := c.buckets[b]
		if !exists {
			heap.Push(&c.bucketOrder, b)
		}
		c.buckets[b] = append(list, key)
		c.queuedSlots++
	}
}

// evictExpiredBucketsLocked drains up to budget keys from buckets whose entire time range lies
// strictly below nowMS ((b+1)*bucketMS <= nowMS).
func (c *MemoryReplayCache) evictExpiredBucketsLocked(nowMS int64, budget int) {
	steps := 0
	for len(c.bucketOrder) > 0 && (budget <= 0 || steps < budget) {
		b := c.bucketOrder[0]
		// Bucket b holds timestamps in [b*bucketMS, (b+1)*bucketMS - 1]. Every entry in bucket b is
		// strictly < nowMS once (b+1)*bucketMS <= nowMS (written without overflow).
		if b > nowMS/c.bucketMS || (b+1)*c.bucketMS > nowMS {
			break
		}
		keys := c.buckets[b]
		limit := len(keys)
		if budget > 0 && limit > budget-steps {
			limit = budget - steps
		}
		for i := 0; i < limit; i++ {
			k := keys[i]
			keys[i] = ""
			if exp, ok := c.entries[k]; ok && exp > 0 && exp < nowMS {
				c.dropLocked(k, exp)
			}
		}
		c.queuedSlots -= limit
		steps += limit
		if limit == len(keys) {
			delete(c.buckets, b)
			heap.Pop(&c.bucketOrder)
		} else {
			c.buckets[b] = keys[limit:]
		}
	}
}

// evictAllExpiredLocked drains all completely expired buckets and filters the current boundary
// bucket so no entry with exp < nowMS occupies capacity.
func (c *MemoryReplayCache) evictAllExpiredLocked(nowMS int64) {
	c.evictExpiredBucketsLocked(nowMS, 0)
	if nowMS <= 0 {
		return
	}
	nowBucket := c.bucketFor(nowMS)
	keys, ok := c.buckets[nowBucket]
	if !ok {
		return
	}
	kept := keys[:0]
	removed := 0
	for _, k := range keys {
		exp, exists := c.entries[k]
		if !exists {
			removed++
			continue
		}
		if exp > 0 && exp < nowMS {
			c.dropLocked(k, exp)
			removed++
			continue
		}
		if c.bucketFor(exp) != nowBucket {
			removed++
			continue
		}
		kept = append(kept, k)
	}
	for i := len(kept); i < len(keys); i++ {
		keys[i] = ""
	}
	c.queuedSlots -= removed
	c.buckets[nowBucket] = kept
}

func (c *MemoryReplayCache) compactBucketsLocked(nowMS int64) {
	rebuilt := make(map[int64][]string, len(c.buckets))
	var order bucketMinHeap
	slots := 0
	for k, exp := range c.entries {
		if exp > 0 && exp < nowMS {
			c.dropLocked(k, exp)
			continue
		}
		if exp <= 0 {
			continue
		}
		b := c.bucketFor(exp)
		if _, exists := rebuilt[b]; !exists {
			order = append(order, b)
		}
		rebuilt[b] = append(rebuilt[b], k)
		slots++
	}
	heap.Init(&order)
	c.buckets = rebuilt
	c.bucketOrder = order
	c.queuedSlots = slots
}

// PebbleReplayCache is a persistent ReplayCache backed by kv.Store (Pebble in production) so
// accepted request nonces survive process restarts within their validity horizon.
//
// Memory decides: every live record is held in mem, and a request passes as soon as its nonce is
// recorded there. The disk write follows in the background, so a disk that stalls for seconds does
// not hold up signed requests.
//
// The price is a short window: when the process or the machine crashes, the nonces accepted just
// before it, normally those of the last write or of a disk stall in progress, may not be on disk,
// and those requests can be replayed after the restart until they expire (ingress.max_request_ttl
// at most; SDK requests expire after about 5 minutes). The same holds for nonces whose write failed,
// which are reported to OnPersistError. A regular stop loses nothing: Close writes what is left.
type PebbleReplayCache struct {
	store     kv.Store
	ownsStore bool

	mem            *MemoryReplayCache
	onPersistError func(nonces int, err error)
	// maxPending bounds pending, so a disk that never answers cannot grow it without limit.
	maxPending int

	// Guarded by mem.mu.

	// evicted collects the disk deletes of the expired records mem dropped during one call.
	evicted []kv.WriteOp
	// pending waits for the background write, which runs while writing is true; idle signals its end.
	pending []kv.WriteOp
	writing bool
	closed  bool
	idle    *sync.Cond
}

var errReplayBacklogFull = errors.New("replay cache write backlog is full")

// NewPebbleReplayCache constructs a persistent ReplayCache over store using NSSDKAuthReplay and
// loads the records already there.
func NewPebbleReplayCache(store kv.Store, cfg ReplayCacheConfig) (*PebbleReplayCache, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: nil kv store", ErrMisconfigured)
	}
	mem := NewMemoryReplayCacheWithConfig(cfg)
	c := &PebbleReplayCache{
		store: store, mem: mem, onPersistError: cfg.OnPersistError,
		maxPending: 2 * mem.maxEntries, // a write and a later delete for every live record
		idle:       sync.NewCond(&mem.mu),
	}
	c.mem.onEvict = func(hashed string, expiresAtMS int64) {
		c.evicted = append(c.evicted, kv.WriteOp{
			NS: kv.NSSDKAuthReplay, Key: sdkReplayRecordKey(expiresAtMS, hashed), Delete: true,
		})
	}
	if err := store.Scan(kv.NSSDKAuthReplay, func(recordKey string, _ []byte) bool {
		exp, hashed, ok := parseSDKReplayRecordKey(recordKey)
		if !ok { // names no nonce that could be checked; deleted with the next write
			c.evicted = append(c.evicted, kv.WriteOp{NS: kv.NSSDKAuthReplay, Key: recordKey, Delete: true})
			return true
		}
		// A reused nonce can leave its expired record beside the live one; records come in expiry
		// order, so the later one wins and the superseded one is deleted with the next write.
		if prev, dup := c.mem.entries[hashed]; dup {
			c.mem.dropLocked(hashed, prev)
		}
		c.mem.insertLocked(hashed, exp)
		return true
	}); err != nil {
		return nil, fmt.Errorf("%w: scan persisted replay cache: %v", ErrUnavailable, err)
	}
	return c, nil
}

// OpenPebbleReplayCache opens a dedicated Pebble database at dir for replay tracking.
func OpenPebbleReplayCache(dir string, log *slog.Logger, cfg ReplayCacheConfig) (*PebbleReplayCache, error) {
	store, err := kv.NewPebble(dir, log)
	if err != nil {
		return nil, fmt.Errorf("%w: open pebble replay cache: %v", ErrUnavailable, err)
	}
	cache, err := NewPebbleReplayCache(store, cfg)
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	cache.ownsStore = true
	return cache, nil
}

// Close refuses further nonces and returns once everything accepted was written. Call it before the
// store is closed. It closes the store itself only if OpenPebbleReplayCache opened it.
func (c *PebbleReplayCache) Close() error {
	c.mem.mu.Lock()
	c.closed = true
	for c.writing {
		c.idle.Wait()
	}
	c.mem.mu.Unlock()
	if !c.ownsStore || c.store == nil {
		return nil
	}
	return c.store.Close()
}

// Len reports the number of retained records currently tracked.
func (c *PebbleReplayCache) Len() int { return c.mem.Len() }

func hashReplayKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// sdkReplayRecordKey names one record by expiry and nonce hash. With the expiry in the key, the
// delete of an expired record can never remove a later record of the same nonce, whatever order the
// two writes reach the store in.
func sdkReplayRecordKey(expiresAtMS int64, hashedKey string) string {
	return fmt.Sprintf("%020d:%s", max(expiresAtMS, 0), hashedKey)
}

func parseSDKReplayRecordKey(recordKey string) (int64, string, bool) {
	expStr, hashedKey, ok := strings.Cut(recordKey, ":")
	if !ok || len(expStr) != 20 || len(hashedKey) != 64 {
		return 0, "", false
	}
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || exp < 0 {
		return 0, "", false
	}
	return exp, hashedKey, true
}

// StoreOnce decides key in memory and returns at once; an accepted record is handed to the
// background write. After Close it refuses every key: nothing would record it any more.
func (c *PebbleReplayCache) StoreOnce(key string, expiresAtMS int64, nowMS int64) error {
	hashed := hashReplayKey(key)

	c.mem.mu.Lock()
	if c.closed {
		c.mem.mu.Unlock()
		return fmt.Errorf("%w: replay cache is closed", ErrUnavailable)
	}
	decision := c.mem.storeOnceLocked(hashed, expiresAtMS, nowMS)
	ops := c.evicted
	c.evicted = nil
	if decision == nil {
		ops = append(ops, kv.WriteOp{NS: kv.NSSDKAuthReplay, Key: sdkReplayRecordKey(expiresAtMS, hashed)})
	}
	queued := c.enqueueLocked(ops)
	c.mem.mu.Unlock()

	if !queued {
		c.reportLost(ops, errReplayBacklogFull)
	}
	return decision
}

// enqueueLocked hands ops to the background write, starting it if it is not running. It reports
// false, and drops ops, when the disk is so far behind that the backlog is full.
func (c *PebbleReplayCache) enqueueLocked(ops []kv.WriteOp) bool {
	if len(ops) == 0 {
		return true
	}
	// An empty backlog takes any size: one sweep of a large cache can drop many expired records.
	if len(c.pending) > 0 && len(c.pending)+len(ops) > c.maxPending {
		return false
	}
	c.pending = append(c.pending, ops...)
	if !c.writing {
		c.writing = true
		go c.writePending()
	}
	return true
}

// writePending writes the backlog in order, everything that gathered during one write as the next
// batch, and ends when nothing is left.
func (c *PebbleReplayCache) writePending() {
	c.mem.mu.Lock()
	defer c.mem.mu.Unlock()
	for len(c.pending) > 0 {
		ops := c.pending
		c.pending = nil
		c.mem.mu.Unlock()
		if err := c.store.WriteBatch(ops...); err != nil {
			c.reportLost(ops, err)
		}
		c.mem.mu.Lock()
	}
	c.writing = false
	c.idle.Broadcast()
}

// reportLost reports the accepted nonces among ops that did not reach the disk. A lost delete needs
// no report: the expired record is loaded and dropped at the next start.
func (c *PebbleReplayCache) reportLost(ops []kv.WriteOp, err error) {
	lost := 0
	for _, op := range ops {
		if !op.Delete {
			lost++
		}
	}
	if lost > 0 && c.onPersistError != nil {
		c.onPersistError(lost, err)
	}
}
