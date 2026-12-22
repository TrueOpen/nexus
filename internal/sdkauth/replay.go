package sdkauth

import (
	"container/heap"
	"crypto/sha256"
	"encoding/binary"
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
	pebblePruneStepBudget = 64
)

// ReplayCacheConfig configures capacity and bucket granularity for replay caches.
type ReplayCacheConfig struct {
	// MaxEntries bounds the number of live entries retained simultaneously; 0 selects DefaultReplayCacheMaxEntries.
	MaxEntries int
	// BucketMS sets the time-bucket width in milliseconds for MemoryReplayCache; 0 selects DefaultReplayCacheBucketMS.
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

	c.evictExpiredBucketsLocked(nowMS, memoryEvictStepBudget)

	if exp, ok := c.entries[key]; ok {
		if exp <= 0 || exp >= nowMS {
			return ErrReplay
		}
		delete(c.entries, key)
	}

	if len(c.entries) >= c.maxEntries {
		c.evictAllExpiredLocked(nowMS)
		if len(c.entries) >= c.maxEntries {
			return ErrReplayCacheSaturated
		}
	}

	c.entries[key] = expiresAtMS
	if expiresAtMS > 0 {
		b := c.bucketFor(expiresAtMS)
		list, exists := c.buckets[b]
		if !exists {
			heap.Push(&c.bucketOrder, b)
		}
		c.buckets[b] = append(list, key)
		c.queuedSlots++
		if c.queuedSlots > 2*c.maxEntries {
			c.compactBucketsLocked(nowMS)
		}
	}
	return nil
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
				delete(c.entries, k)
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
			delete(c.entries, k)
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
			delete(c.entries, k)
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
type PebbleReplayCache struct {
	mu         sync.Mutex
	store      kv.Store
	ownsStore  bool
	maxEntries int
	count      int
}

// NewPebbleReplayCache constructs a persistent ReplayCache over store using NSSDKAuthReplay and
// NSSDKAuthReplayExpiry.
func NewPebbleReplayCache(store kv.Store, cfg ReplayCacheConfig) (*PebbleReplayCache, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: nil kv store", ErrMisconfigured)
	}
	maxEntries, _ := cfg.normalized()
	count := 0
	if err := store.Scan(kv.NSSDKAuthReplay, func(_ string, _ []byte) bool {
		count++
		return true
	}); err != nil {
		return nil, fmt.Errorf("%w: scan persisted replay cache: %v", ErrUnavailable, err)
	}
	return &PebbleReplayCache{
		store:      store,
		maxEntries: maxEntries,
		count:      count,
	}, nil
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
func (c *PebbleReplayCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.count
}

func hashReplayKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

func sdkReplayExpiryKey(expiresAtMS int64, hashedKey string) string {
	var clamped uint64
	if expiresAtMS > 0 {
		clamped = uint64(expiresAtMS)
	}
	return fmt.Sprintf("%020d:%s", clamped, hashedKey)
}

func parseSDKReplayExpiryKey(indexKey string) (int64, string, bool) {
	expStr, hashedKey, ok := strings.Cut(indexKey, ":")
	if !ok || len(expStr) != 20 || len(hashedKey) != 64 {
		return 0, "", false
	}
	u, err := strconv.ParseUint(expStr, 10, 64)
	if err != nil {
		return 0, "", false
	}
	return int64(u), hashedKey, true
}

// StoreOnce persists key until expiresAtMS, pruning expired index entries incrementally and
// enforcing maxEntries.
func (c *PebbleReplayCache) StoreOnce(key string, expiresAtMS int64, nowMS int64) error {
	hashed := hashReplayKey(key)

	c.mu.Lock()
	defer c.mu.Unlock()

	raw, found, err := c.store.GetWithError(kv.NSSDKAuthReplay, hashed)
	if err != nil {
		return fmt.Errorf("%w: read replay record: %v", ErrUnavailable, err)
	}

	var ops []kv.WriteOp
	delta := 0
	if found {
		if len(raw) != 8 {
			return fmt.Errorf("%w: corrupt replay record", ErrUnavailable)
		}
		prevExp := int64(binary.BigEndian.Uint64(raw))
		if prevExp <= 0 || prevExp >= nowMS {
			return ErrReplay
		}
		ops = append(ops,
			kv.WriteOp{NS: kv.NSSDKAuthReplay, Key: hashed, Delete: true},
			kv.WriteOp{NS: kv.NSSDKAuthReplayExpiry, Key: sdkReplayExpiryKey(prevExp, hashed), Delete: true},
		)
		delta--
	}

	budget := pebblePruneStepBudget
	if c.count+delta >= c.maxEntries {
		budget = 0 // full sweep of expired entries before declaring saturation
	}
	pruneOps, prunedRecords, err := c.expiredPruneOpsLocked(nowMS, budget, hashed)
	if err != nil {
		return err
	}
	ops = append(ops, pruneOps...)
	delta -= prunedRecords

	if c.count+delta >= c.maxEntries {
		if len(ops) > 0 {
			if wErr := c.store.WriteBatch(ops...); wErr != nil {
				return fmt.Errorf("%w: prune replay cache: %v", ErrUnavailable, wErr)
			}
			c.count += delta
		}
		return ErrReplayCacheSaturated
	}

	var encoded [8]byte
	if expiresAtMS > 0 {
		binary.BigEndian.PutUint64(encoded[:], uint64(expiresAtMS))
	}
	ops = append(ops,
		kv.WriteOp{NS: kv.NSSDKAuthReplay, Key: hashed, Val: encoded[:]},
		kv.WriteOp{NS: kv.NSSDKAuthReplayExpiry, Key: sdkReplayExpiryKey(expiresAtMS, hashed)},
	)
	if err := c.store.WriteBatch(ops...); err != nil {
		return fmt.Errorf("%w: persist replay record: %v", ErrUnavailable, err)
	}
	c.count += delta + 1
	return nil
}

func (c *PebbleReplayCache) expiredPruneOpsLocked(nowMS int64, limit int, skipHashed string) ([]kv.WriteOp, int, error) {
	type item struct {
		indexKey  string
		hashedKey string
	}
	var expired []item
	if err := c.store.Scan(kv.NSSDKAuthReplayExpiry, func(indexKey string, _ []byte) bool {
		exp, hashedKey, ok := parseSDKReplayExpiryKey(indexKey)
		if !ok {
			expired = append(expired, item{indexKey: indexKey})
			return limit <= 0 || len(expired) < limit
		}
		if exp >= nowMS {
			return false
		}
		expired = append(expired, item{indexKey: indexKey, hashedKey: hashedKey})
		return limit <= 0 || len(expired) < limit
	}); err != nil {
		return nil, 0, fmt.Errorf("%w: scan replay expiry index: %v", ErrUnavailable, err)
	}

	var ops []kv.WriteOp
	pruned := 0
	for _, it := range expired {
		ops = append(ops, kv.WriteOp{NS: kv.NSSDKAuthReplayExpiry, Key: it.indexKey, Delete: true})
		if it.hashedKey == "" || it.hashedKey == skipHashed {
			continue
		}
		raw, found, err := c.store.GetWithError(kv.NSSDKAuthReplay, it.hashedKey)
		if err != nil {
			return nil, 0, fmt.Errorf("%w: read indexed replay record: %v", ErrUnavailable, err)
		}
		if !found {
			continue
		}
		if len(raw) == 8 {
			storedExp := int64(binary.BigEndian.Uint64(raw))
			if storedExp <= 0 || storedExp >= nowMS {
				continue
			}
		}
		ops = append(ops, kv.WriteOp{NS: kv.NSSDKAuthReplay, Key: it.hashedKey, Delete: true})
		pruned++
	}
	return ops, pruned, nil
}
