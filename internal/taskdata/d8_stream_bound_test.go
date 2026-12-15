package taskdata

import (
	"context"
	"errors"
	"testing"

	"github.com/TrueOpen/nexus/internal/mmr"
	"github.com/TrueOpen/nexus/internal/nodecontract"
)

// An open output stream reserves the per-stream OUTPUT bound, not the object bound: with a spool
// that holds one object of MaxBlobBytes, several streams fit at once when their bound is smaller,
// and a stream that would write past its bound is refused.
func TestOutputStreamReservesItsOwnBound(t *testing.T) {
	cfg := streamStoreConfig()
	cfg.SpoolReservationBytes = cfg.MaxBlobBytes + 8 // one object, or one stream at the old bound
	cfg.MaxOutputStreamBytes = 16
	store, _, _ := newTestStore(t, cfg)
	first, _, err := store.OpenOutputStream(context.Background(), streamKey(testTaskID), "worker-1", testStreamConfig())
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	second, _, err := store.OpenOutputStream(context.Background(), streamKey(testOtherTaskID), "worker-1", testStreamConfig())
	if err != nil {
		t.Fatalf("a second stream did not fit under its own bound: %v", err)
	}
	defer second.Close()

	acc, _ := mmr.New(nodecontract.DomainOutputMMRV1)
	if _, err := first.Append(context.Background(), chunkFor(acc, 0, "0123456789abcdef")); err != nil {
		t.Fatalf("a chunk up to the bound was refused: %v", err)
	}
	if _, err := first.Append(context.Background(), chunkFor(acc, 1, "x")); !errors.Is(err, ErrCapacity) {
		t.Fatalf("a chunk past the stream bound = %v, want ErrCapacity", err)
	}
}

// Zero (or a value above MaxBlobBytes) keeps the object bound, as before the setting existed.
func TestOutputStreamBoundDefaultsToTheObjectBound(t *testing.T) {
	for _, v := range []uint64{0, 1 << 40} {
		cfg := streamStoreConfig()
		cfg.MaxOutputStreamBytes = v
		if got := cfg.outputStreamLimit(); got != cfg.MaxBlobBytes {
			t.Fatalf("MaxOutputStreamBytes %d: limit %d, want MaxBlobBytes %d", v, got, cfg.MaxBlobBytes)
		}
	}
}
