package sdkauth

import (
	"container/heap"
	"crypto/sha256"
	"encoding/hex"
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
// Memory decides: every live record is held in mem, and the lock covers only that decision, never a
// disk wait. An accepted nonce is reserved in memory first, then written synced outside the lock, and
// StoreOnce returns nil only once it is durable. Concurrent requests therefore share one log sync
// (Pebble group commit) instead of queueing for one each.
type PebbleReplayCache struct {
	store     kv.Store
	ownsStore bool

	mem *MemoryReplayCache
	// evicted collects the disk deletes of the expired records mem dropped during one call; guarded
	// by mem.mu.
	evicted []kv.WriteOp
}

// NewPebbleReplayCache constructs a persistent ReplayCache over store using NSSDKAuthReplay and
// loads the records already there.
func NewPebbleReplayCache(store kv.Store, cfg ReplayCacheConfig) (*PebbleReplayCache, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: nil kv store", ErrMisconfigured)
	}
	c := &PebbleReplayCache{store: store, mem: NewMemoryReplayCacheWithConfig(cfg)}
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

// Close closes the underlying store if OpenPebbleReplayCache opened it directly.
func (c *PebbleReplayCache) Close() error {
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

// StoreOnce records key until expiresAtMS and returns nil once the record is durable. A second use
// is refused at once, also while the first is still being written. If the write fails the nonce stays
// reserved: the request is refused as unavailable and the client signs a new one.
func (c *PebbleReplayCache) StoreOnce(key string, expiresAtMS int64, nowMS int64) error {
	hashed := hashReplayKey(key)

	c.mem.mu.Lock()
	decision := c.mem.storeOnceLocked(hashed, expiresAtMS, nowMS)
	ops := c.evicted
	c.evicted = nil
	c.mem.mu.Unlock()

	if decision != nil {
		if len(ops) > 0 {
			// Only deletes of expired records: one lost in a crash is loaded and dropped again.
			if err := kv.WriteDeferred(c.store, ops...); err != nil {
				return fmt.Errorf("%w: prune replay cache: %v", ErrUnavailable, err)
			}
		}
		return decision
	}
	ops = append(ops, kv.WriteOp{NS: kv.NSSDKAuthReplay, Key: sdkReplayRecordKey(expiresAtMS, hashed)})
	if err := c.store.WriteBatch(ops...); err != nil {
		return fmt.Errorf("%w: persist replay record: %v", ErrUnavailable, err)
	}
	return nil
}
