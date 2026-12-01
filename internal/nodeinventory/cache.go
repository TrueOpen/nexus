package nodeinventory

import (
	"context"
	"sync"
	"time"
)

// maxCacheEntries bounds a flightCache. Keys are operator addresses a caller names, so a flood of
// made-up addresses must not grow it without limit: past the bound expired entries are dropped,
// and if that is not enough, every entry.
const maxCacheEntries = 1 << 16

// flightTimeout bounds one shared read: it outlives the context of the caller that started it,
// since others may be waiting on it.
const flightTimeout = 10 * time.Second

// flightCache keeps successful chain reads per key for a TTL and joins concurrent reads of one
// key into a single query (single flight). Failed reads are not kept, and neither is a read that
// was in flight when its key was forgotten: it may have seen the state the forget is about.
type flightCache[V any] struct {
	ttl time.Duration
	now func() time.Time

	mu      sync.Mutex
	entries map[string]cacheEntry[V]
	flights map[string]*flight[V]
	// generation counts forgets; a read started before one does not store its result.
	generation uint64
}

type cacheEntry[V any] struct {
	value   V
	expires time.Time
}

type flight[V any] struct {
	done       chan struct{}
	generation uint64
	value      V
	err        error
}

func newFlightCache[V any](ttl time.Duration, now func() time.Time) *flightCache[V] {
	return &flightCache[V]{ttl: ttl, now: now, entries: map[string]cacheEntry[V]{}, flights: map[string]*flight[V]{}}
}

// get returns key's cached value when it has not expired.
func (c *flightCache[V]) get(key string) (V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok || !c.now().Before(e.expires) {
		var zero V
		return zero, false
	}
	return e.value, true
}

// load returns key's cached value, or reads it with read: once, however many callers ask at the
// same time. A joining caller whose context ends stops waiting; the read goes on for the others.
func (c *flightCache[V]) load(ctx context.Context, key string, read func(context.Context) (V, error)) (V, error) {
	c.mu.Lock()
	if e, ok := c.entries[key]; ok && c.now().Before(e.expires) {
		c.mu.Unlock()
		return e.value, nil
	}
	f, joined := c.flights[key]
	if !joined {
		f = &flight[V]{done: make(chan struct{}), generation: c.generation}
		c.flights[key] = f
	}
	c.mu.Unlock()
	if !joined {
		readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flightTimeout)
		f.value, f.err = read(readCtx)
		cancel()
		c.mu.Lock()
		if c.flights[key] == f {
			delete(c.flights, key)
		}
		if f.err == nil && c.generation == f.generation {
			c.storeLocked(key, f.value)
		}
		c.mu.Unlock()
		close(f.done)
	}
	select {
	case <-f.done:
		return f.value, f.err
	case <-ctx.Done():
		var zero V
		return zero, ctx.Err()
	}
}

// forget drops key's cached value. A read of key already in flight still answers its callers but
// is not cached, and later callers start a new read instead of joining it.
func (c *flightCache[V]) forget(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	delete(c.entries, key)
	delete(c.flights, key)
}

// forgetAll is forget for every key.
func (c *flightCache[V]) forgetAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.generation++
	clear(c.entries)
	clear(c.flights)
}

func (c *flightCache[V]) storeLocked(key string, value V) {
	now := c.now()
	if len(c.entries) >= maxCacheEntries {
		for k, e := range c.entries {
			if !now.Before(e.expires) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxCacheEntries {
			clear(c.entries)
		}
	}
	c.entries[key] = cacheEntry[V]{value: value, expires: now.Add(c.ttl)}
}
