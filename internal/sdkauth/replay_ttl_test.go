package sdkauth

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/kv"
)

func TestVerifyEnforcesMaxExpiryHorizon(t *testing.T) {
	f := loadAccountSigning(t)

	t.Run("unix millisecond horizon default and custom bounds", func(t *testing.T) {
		grant := grantFrom(t, f)
		grantHash, err := SessionGrantHash(grant)
		if err != nil {
			t.Fatal(err)
		}
		const baseNow = int64(1_789_999_940_000)

		build := func(expiry int64) (*Envelope, VerifyOpts) {
			e := envelopeFrom(t, f.SDKRequestSession)
			e.SessionGrant = grantFrom(t, f)
			opts := optsFor(t, f, f.SDKRequestSession, chainFor(t, f))
			opts.SessionAllowed = true
			opts.NowMS = baseNow
			e.ExpiryHeightOrTime = expiry
			resign(t, e, opts.Body, grantHash, sessionKeyHex)
			return e, opts
		}

		// MaxInt64 far-future expiry is rejected.
		eMax, optsMax := build(math.MaxInt64)
		if err := Verify(context.Background(), eMax, optsMax); !errors.Is(err, ErrExpired) {
			t.Fatalf("Verify(MaxInt64) = %v, want %v", err, ErrExpired)
		}

		// Exact upper edge NowMS + DefaultMaxTTLMS is accepted.
		eEdge, optsEdge := build(baseNow + DefaultMaxTTLMS)
		if err := Verify(context.Background(), eEdge, optsEdge); err != nil {
			t.Fatalf("Verify(NowMS+DefaultMaxTTLMS) = %v, want nil", err)
		}

		// A request with the SDK's default expiry passes from a client whose clock runs ahead.
		for _, ahead := range []int64{1, 50, 60_000} {
			e, opts := build(baseNow + ahead + ClientDefaultTTLMS)
			if err := Verify(context.Background(), e, opts); err != nil {
				t.Fatalf("Verify(client clock %d ms ahead) = %v, want nil", ahead, err)
			}
		}

		// One millisecond beyond DefaultMaxTTLMS is rejected.
		eOver, optsOver := build(baseNow + DefaultMaxTTLMS + 1)
		if err := Verify(context.Background(), eOver, optsOver); !errors.Is(err, ErrExpired) {
			t.Fatalf("Verify(NowMS+DefaultMaxTTLMS+1) = %v, want %v", err, ErrExpired)
		}

		// Custom MaxTTLMS overrides default.
		eCustom, optsCustom := build(baseNow + 30_000)
		optsCustom.MaxTTLMS = 10_000
		if err := Verify(context.Background(), eCustom, optsCustom); !errors.Is(err, ErrExpired) {
			t.Fatalf("Verify(custom MaxTTLMS exceeded) = %v, want %v", err, ErrExpired)
		}

		// Negative MaxTTLMS is rejected as misconfigured.
		eMis, optsMis := build(baseNow + 1_000)
		optsMis.MaxTTLMS = -1
		if err := Verify(context.Background(), eMis, optsMis); !errors.Is(err, ErrMisconfigured) {
			t.Fatalf("Verify(negative MaxTTLMS) = %v, want %v", err, ErrMisconfigured)
		}
	})

	t.Run("chain height horizon default and custom bounds", func(t *testing.T) {
		const currentHeight = uint64(1200)

		build := func(expiryHeight int64) (*Envelope, VerifyOpts) {
			e := envelopeFrom(t, f.SDKRequest)
			opts := optsFor(t, f, f.SDKRequest, chainFor(t, f))
			opts.HeightExpiry = true
			opts.Chain.(*fakeChain).height = currentHeight
			e.ExpiryHeightOrTime = expiryHeight
			resign(t, e, opts.Body, [32]byte{}, accountKeyHex)
			return e, opts
		}

		// One block below CurrentHeight is rejected as expired.
		ePast, optsPast := build(int64(currentHeight - 1))
		if err := Verify(context.Background(), ePast, optsPast); !errors.Is(err, ErrExpired) {
			t.Fatalf("Verify(CurrentHeight-1) = %v, want %v", err, ErrExpired)
		}

		// Exact lower edge CurrentHeight is accepted.
		eAtHeight, optsAtHeight := build(int64(currentHeight))
		if err := Verify(context.Background(), eAtHeight, optsAtHeight); err != nil {
			t.Fatalf("Verify(CurrentHeight) = %v, want nil", err)
		}

		// DeferHeightExpiry still enforces the lower bound when Height is already resolved.
		eDeferredPast, optsDeferredPast := build(int64(currentHeight - 1))
		optsDeferredPast.DeferHeightExpiry = true
		optsDeferredPast.Height = currentHeight
		if err := Verify(context.Background(), eDeferredPast, optsDeferredPast); !errors.Is(err, ErrExpired) {
			t.Fatalf("Verify(DeferHeightExpiry with resolved Height, CurrentHeight-1) = %v, want %v", err, ErrExpired)
		}

		// Exact upper edge CurrentHeight + DefaultMaxTTLBlocks is accepted.
		eEdge, optsEdge := build(int64(currentHeight + DefaultMaxTTLBlocks))
		if err := Verify(context.Background(), eEdge, optsEdge); err != nil {
			t.Fatalf("Verify(CurrentHeight+DefaultMaxTTLBlocks) = %v, want nil", err)
		}

		// One block beyond DefaultMaxTTLBlocks is rejected.
		eOver, optsOver := build(int64(currentHeight + DefaultMaxTTLBlocks + 1))
		if err := Verify(context.Background(), eOver, optsOver); !errors.Is(err, ErrExpired) {
			t.Fatalf("Verify(CurrentHeight+DefaultMaxTTLBlocks+1) = %v, want %v", err, ErrExpired)
		}

		// Custom MaxTTLBlocks overrides default.
		eCustom, optsCustom := build(int64(currentHeight + 50))
		optsCustom.MaxTTLBlocks = 25
		if err := Verify(context.Background(), eCustom, optsCustom); !errors.Is(err, ErrExpired) {
			t.Fatalf("Verify(custom MaxTTLBlocks exceeded) = %v, want %v", err, ErrExpired)
		}
	})
}

func TestMemoryReplayCacheBucketedEvictionAndCapacityBound(t *testing.T) {
	const capLimit = 64
	cache := NewMemoryReplayCacheWithConfig(ReplayCacheConfig{
		MaxEntries: capLimit,
		BucketMS:   1_000,
	})
	const t0 = int64(1_790_000_000_000)

	// Fill cache to capacity across multiple 1s buckets.
	for i := 0; i < capLimit; i++ {
		key := "nonce-" + strconv.Itoa(i)
		exp := t0 + int64((i%4)+1)*1_000
		if err := cache.StoreOnce(key, exp, t0); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}
	if got := cache.Len(); got != capLimit {
		t.Fatalf("Len() = %d, want %d", got, capLimit)
	}

	// Duplicate active key is rejected with ErrReplay.
	if err := cache.StoreOnce("nonce-0", t0+1_000, t0); !errors.Is(err, ErrReplay) {
		t.Fatalf("duplicate active key = %v, want %v", err, ErrReplay)
	}

	// Fresh key while all entries remain active returns ErrReplayCacheSaturated without exceeding capLimit.
	if err := cache.StoreOnce("overflow-key", t0+2_000, t0); !errors.Is(err, ErrReplayCacheSaturated) {
		t.Fatalf("saturated insert = %v, want %v", err, ErrReplayCacheSaturated)
	}
	if got := cache.Len(); got != capLimit {
		t.Fatalf("Len() after saturation = %d, want %d", got, capLimit)
	}

	// Advance clock past the first bucket (t0 + 1_000 < t0 + 1_500); expired bucket is reclaimed and new key fits.
	if err := cache.StoreOnce("after-bucket-1-expired", t0+5_000, t0+1_500); err != nil {
		t.Fatalf("insert after bucket expiry: %v", err)
	}
	if got := cache.Len(); got > capLimit {
		t.Fatalf("Len() exceeded capLimit: %d > %d", got, capLimit)
	}

	// Sustained multi-bucket churn (20,000 entries under a 512-entry cap) reclaims expired buckets incrementally.
	rolling := NewMemoryReplayCacheWithConfig(ReplayCacheConfig{
		MaxEntries: 512,
		BucketMS:   1_000,
	})
	for i := 0; i < 20_000; i++ {
		now := t0 + int64(i)*100 // 10 requests/sec, 5s TTL => ~50 active at any point
		k := "roll-" + strconv.Itoa(i)
		if err := rolling.StoreOnce(k, now+5_000, now); err != nil {
			t.Fatalf("rolling insert %d: %v", i, err)
		}
	}
	if got := rolling.Len(); got > 512 {
		t.Fatalf("rolling Len() = %d, exceeded 512", got)
	}
}

func TestPebbleReplayCachePersistsAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	quietLog := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := ReplayCacheConfig{MaxEntries: 8}

	f := loadAccountSigning(t)
	grant := grantFrom(t, f)
	grantHash, err := SessionGrantHash(grant)
	if err != nil {
		t.Fatal(err)
	}
	const nowMS = int64(1_789_999_940_000)

	makeSigned := func(nonceSeed uint64, expiryMS int64) (*Envelope, VerifyOpts) {
		e := envelopeFrom(t, f.SDKRequestSession)
		e.SessionGrant = grantFrom(t, f)
		nonce := make([]byte, 32)
		binary.BigEndian.PutUint64(nonce[24:], nonceSeed)
		e.RequestNonce = nonce
		e.ExpiryHeightOrTime = expiryMS
		opts := optsFor(t, f, f.SDKRequestSession, chainFor(t, f))
		opts.SessionAllowed = true
		opts.NowMS = nowMS
		resign(t, e, opts.Body, grantHash, sessionKeyHex)
		return e, opts
	}

	cache1, err := OpenPebbleReplayCache(dir, quietLog, cfg)
	if err != nil {
		t.Fatalf("OpenPebbleReplayCache: %v", err)
	}
	e1, opts1 := makeSigned(1, nowMS+60_000)
	opts1.ReplayCache = cache1
	if err := Verify(context.Background(), e1, opts1); err != nil {
		t.Fatalf("first Verify: %v", err)
	}
	if err := cache1.Close(); err != nil {
		t.Fatalf("Close cache1: %v", err)
	}

	// Reopen Pebble at the same directory (simulating process restart) and verify replay is rejected.
	store2, err := kv.NewPebble(dir, quietLog)
	if err != nil {
		t.Fatalf("NewPebble reopen: %v", err)
	}
	defer func() { _ = store2.Close() }()

	cache2, err := NewPebbleReplayCache(store2, cfg)
	if err != nil {
		t.Fatalf("NewPebbleReplayCache: %v", err)
	}
	defer func() { _ = cache2.Close() }() // before store2 closes
	if got := cache2.Len(); got != 1 {
		t.Fatalf("reopened Len() = %d, want 1", got)
	}
	opts1.ReplayCache = cache2
	if err := Verify(context.Background(), e1, opts1); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay after restart = %v, want %v", err, ErrReplay)
	}

	// Fill remaining capacity (7 more entries -> total 8), then verify saturation and post-expiry reclamation.
	for i := uint64(2); i <= 8; i++ {
		ei, optsi := makeSigned(i, nowMS+30_000)
		optsi.ReplayCache = cache2
		if err := Verify(context.Background(), ei, optsi); err != nil {
			t.Fatalf("Verify(%d): %v", i, err)
		}
	}
	e9, opts9 := makeSigned(9, nowMS+30_000)
	opts9.ReplayCache = cache2
	if err := Verify(context.Background(), e9, opts9); !errors.Is(err, ErrReplayCacheSaturated) {
		t.Fatalf("Verify while saturated = %v, want %v", err, ErrReplayCacheSaturated)
	}

	// Advance clock past the 30s entries (but before e1's 60s expiry): expired entries prune and e10 succeeds.
	laterMS := nowMS + 45_000
	e10, opts10 := makeSigned(10, laterMS+30_000)
	opts10.NowMS = laterMS
	opts10.ReplayCache = cache2
	if err := Verify(context.Background(), e10, opts10); err != nil {
		t.Fatalf("Verify after expiry pruning: %v", err)
	}
	// e1 (expiring at nowMS+60_000) is still live at laterMS and still blocks replay.
	opts1.NowMS = laterMS
	if err := Verify(context.Background(), e1, opts1); !errors.Is(err, ErrReplay) {
		t.Fatalf("e1 replay at +45s = %v, want %v", err, ErrReplay)
	}
}

// gatedStore holds every WriteBatch until release is closed, like a stalled disk.
type gatedStore struct {
	kv.Store
	entered chan struct{}
	release chan struct{}
	err     error
}

func (s *gatedStore) WriteBatch(ops ...kv.WriteOp) error {
	s.entered <- struct{}{}
	<-s.release
	if s.err != nil {
		return s.err
	}
	return s.Store.WriteBatch(ops...)
}

func newGatedStore(err error) *gatedStore {
	return &gatedStore{Store: kv.NewMemStore(), entered: make(chan struct{}, 64), release: make(chan struct{}), err: err}
}

// While the disk stalls, requests pass and duplicates are refused; Close waits for the disk, and
// after it a new process refuses every nonce accepted before.
func TestPebbleReplayCacheStalledDiskDoesNotHoldRequests(t *testing.T) {
	const requests = 32
	const now = int64(1_790_000_000_000)
	store := newGatedStore(nil)
	cache, err := NewPebbleReplayCache(store, ReplayCacheConfig{
		OnPersistError: func(n int, err error) { t.Errorf("%d nonces lost: %v", n, err) },
	})
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, requests)
	go func() {
		for i := range requests {
			served <- cache.StoreOnce("nonce-"+strconv.Itoa(i), now+60_000, now)
		}
	}()
	for i := range requests {
		select {
		case err := <-served:
			if err != nil {
				t.Fatalf("request %d during the stall: %v", i, err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("request %d waits for the disk", i)
		}
	}
	<-store.entered // the write is stuck in the store, not skipped
	if err := cache.StoreOnce("nonce-0", now+60_000, now); !errors.Is(err, ErrReplay) {
		t.Fatalf("duplicate during the stall = %v, want %v", err, ErrReplay)
	}

	closed := make(chan error, 1)
	go func() { closed <- cache.Close() }()
	select {
	case err := <-closed:
		t.Fatalf("Close returned %v with nonces still unwritten", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(store.release)
	select {
	case err := <-closed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Close did not return after the disk recovered")
	}
	if err := cache.StoreOnce("late", now+60_000, now); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("StoreOnce after Close = %v, want %v", err, ErrUnavailable)
	}

	restarted, err := NewPebbleReplayCache(store.Store, ReplayCacheConfig{})
	if err != nil {
		t.Fatal(err)
	}
	for i := range requests {
		if err := restarted.StoreOnce("nonce-"+strconv.Itoa(i), now+60_000, now); !errors.Is(err, ErrReplay) {
			t.Fatalf("nonce %d after a regular restart = %v, want %v", i, err, ErrReplay)
		}
	}
}

func TestPebbleReplayCacheFailedWriteIsReportedAndDoesNotRefuse(t *testing.T) {
	const now = int64(1_790_000_000_000)
	diskFull := errors.New("disk full")
	store := newGatedStore(diskFull)
	close(store.release)
	lost, cause := 0, error(nil) // written before Close returns
	cache, err := NewPebbleReplayCache(store, ReplayCacheConfig{OnPersistError: func(n int, err error) { lost, cause = lost+n, err }})
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.StoreOnce("nonce", now+60_000, now); err != nil {
		t.Fatalf("StoreOnce on a failing disk = %v, want nil", err)
	}
	if err := cache.StoreOnce("nonce", now+60_000, now); !errors.Is(err, ErrReplay) {
		t.Fatalf("same nonce after a failed write = %v, want %v", err, ErrReplay)
	}
	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}
	if lost != 1 || !errors.Is(cause, diskFull) {
		t.Fatalf("reported %d lost nonces (%v), want 1 (%v)", lost, cause, diskFull)
	}
}

// A disk that never answers must not grow the backlog without limit, nor refuse requests.
func TestPebbleReplayCacheBacklogIsBounded(t *testing.T) {
	const now = int64(1_790_000_000_000)
	store := newGatedStore(nil)
	var lost atomic.Int64
	cache, err := NewPebbleReplayCache(store, ReplayCacheConfig{
		MaxEntries: 2, OnPersistError: func(n int, _ error) { lost.Add(int64(n)) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cache.StoreOnce("nonce-0", now+1_000, now); err != nil {
		t.Fatal(err)
	}
	<-store.entered // the first write is stuck; everything after it waits in the backlog
	for i := 1; i <= 10; i++ {
		later := now + int64(i)*10_000 // the nonce before has expired, so capacity is free
		if err := cache.StoreOnce("nonce-"+strconv.Itoa(i), later+1_000, later); err != nil {
			t.Fatalf("request %d with a full backlog: %v", i, err)
		}
	}
	cache.mem.mu.Lock()
	pending := len(cache.pending)
	cache.mem.mu.Unlock()
	if pending > cache.maxPending || lost.Load() == 0 {
		t.Fatalf("backlog = %d (limit %d), reported lost = %d", pending, cache.maxPending, lost.Load())
	}
	close(store.release)
	if err := cache.Close(); err != nil {
		t.Fatal(err)
	}
}

// Expired records leave the disk too, also when a nonce is used again after its record expired.
func TestPebbleReplayCacheDeletesExpiredRecords(t *testing.T) {
	const now = int64(1_790_000_000_000)
	store := kv.NewMemStore()
	cache, err := NewPebbleReplayCache(store, ReplayCacheConfig{})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"a", "b"} {
		if err := cache.StoreOnce(key, now+1_000, now); err != nil {
			t.Fatal(err)
		}
	}
	later := now + 10_000
	if err := cache.StoreOnce("a", later+60_000, later); err != nil {
		t.Fatalf("nonce reused after expiry: %v", err)
	}
	if err := cache.Close(); err != nil { // waits for the background write
		t.Fatal(err)
	}
	var keys []string
	if err := store.Scan(kv.NSSDKAuthReplay, func(key string, _ []byte) bool {
		keys = append(keys, key)
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if want := sdkReplayRecordKey(later+60_000, hashReplayKey("a")); len(keys) != 1 || keys[0] != want {
		t.Fatalf("records left = %v, want only %s", keys, want)
	}
	reopened, err := NewPebbleReplayCache(store, ReplayCacheConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := reopened.StoreOnce("a", later+60_000, later); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay after reopen = %v, want %v", err, ErrReplay)
	}
}
