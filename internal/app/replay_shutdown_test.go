package app

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/sdkauth"
)

// slowStore delays every write until the test lets it go.
type slowStore struct {
	kv.Store
	release chan struct{}
}

func (s *slowStore) WriteBatch(ops ...kv.WriteOp) error {
	<-s.release
	return s.Store.WriteBatch(ops...)
}

// App.Stop must write the nonces still waiting for the disk before it closes the store, so that the
// next process refuses their replay.
func TestStopWritesPendingReplayNonces(t *testing.T) {
	const now = int64(1_790_000_000_000)
	dir := t.TempDir()
	log := slog.New(slog.DiscardHandler)
	pebble, err := kv.NewPebble(dir, log)
	if err != nil {
		t.Fatal(err)
	}
	store := &slowStore{Store: pebble, release: make(chan struct{})}
	metrics := opsmetrics.New()
	cache, err := sdkauth.NewPebbleReplayCache(store, sdkauth.ReplayCacheConfig{OnPersistError: replayPersistErrorReporter(log, metrics)})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"a", "b"} {
		if err := cache.StoreOnce(key, now+60_000, now); err != nil {
			t.Fatal(err)
		}
	}
	a := &App{log: log, kv: store, replayCache: cache}
	stopped := make(chan error, 1)
	go func() { stopped <- a.Stop(context.Background()) }()
	close(store.release)
	if err := <-stopped; err != nil {
		t.Fatal(err)
	}
	if n := metrics.Snapshot().Counters[opsmetrics.CounterReplayCache]["nonces_not_persisted"]; n != 0 {
		t.Fatalf("%d nonces were not written", n)
	}

	reopened, err := kv.NewPebble(dir, log)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	restarted, err := sdkauth.NewPebbleReplayCache(reopened, sdkauth.ReplayCacheConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = restarted.Close() }()
	for _, key := range []string{"a", "b"} {
		if err := restarted.StoreOnce(key, now+60_000, now); !errors.Is(err, sdkauth.ErrReplay) {
			t.Fatalf("nonce %q after a regular restart = %v, want %v", key, err, sdkauth.ErrReplay)
		}
	}
}

func TestReplayPersistErrorIsCounted(t *testing.T) {
	metrics := opsmetrics.New()
	report := replayPersistErrorReporter(slog.New(slog.DiscardHandler), metrics)
	report(2, errors.New("disk full"))
	report(3, errors.New("disk full"))
	if n := metrics.Snapshot().Counters[opsmetrics.CounterReplayCache]["nonces_not_persisted"]; n != 5 {
		t.Fatalf("counted %d, want 5", n)
	}
}
