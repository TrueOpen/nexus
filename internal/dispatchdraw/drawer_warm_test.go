package dispatchdraw

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
)

// The pool of a new epoch is built before its first order, for profiles in use only, and the order
// drawn from it is the one a cold Drawer draws.
func TestWarmPoolsBuildsTheNextEpochsPool(t *testing.T) {
	ctx := context.Background()
	next, late := vectorEpoch, vectorEpoch
	next.Number, next.SnapshotID = vectorEpoch.Number+1, fill32(0x77)
	late.Number, late.SnapshotID = next.Number+warmEpochs+1, fill32(0x78)
	key := testKey(5)
	build := func() *Drawer {
		keys, err := NewVRFKeys([]ed25519.PrivateKey{key}, registryFor(map[uint64]ed25519.PrivateKey{1: key, next.Number: key}))
		if err != nil {
			t.Fatal(err)
		}
		d, err := NewDrawer(vectorChainID, &fakeEpochs{byHeight: map[uint64]Epoch{105: vectorEpoch, 205: next, 905: late}}, keys,
			NewPoolCache(vectorChainID, vectorPoolSource()))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := build()
	if err := d.WarmPools(ctx, 205); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.CachedPool(next, vectorProfile); ok {
		t.Fatal("a pool was built for a profile no order used")
	}
	if _, err := d.Draw(ctx, fill32(0x5a), 7, 105, vectorProfile, 64); err != nil {
		t.Fatal(err)
	}
	if err := d.WarmPools(ctx, 205); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.CachedPool(next, vectorProfile); !ok {
		t.Fatal("the next epoch's pool was not built")
	}
	warm, err := d.Draw(ctx, fill32(0x5a), 8, 205, vectorProfile, 64)
	if err != nil {
		t.Fatal(err)
	}
	cold, err := build().Draw(ctx, fill32(0x5a), 8, 205, vectorProfile, 64)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(warm.Drawn, cold.Drawn) || warm.VRF.Output != cold.VRF.Output || warm.Epoch != cold.Epoch {
		t.Fatal("a pool built ahead changed the draw")
	}
	if err := d.WarmPools(ctx, 905); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.CachedPool(late, vectorProfile); ok || len(d.used) != 0 {
		t.Fatal("a profile without recent orders is still built ahead")
	}
	if err := d.WarmPools(ctx, 1); err != nil {
		t.Fatalf("with no profile in use the epoch is not read: %v", err)
	}
}

// heldPoolSource holds every member read of its first build until release is closed.
type heldPoolSource struct {
	*fakePoolSource
	held     atomic.Int32
	most     atomic.Int32
	release  chan struct{}
	holding  atomic.Bool
	entered  chan struct{}
	enterOne sync.Once
}

func (s *heldPoolSource) SnapshotMember(ctx context.Context, id [32]byte, operator string, profile Profile) (*hubv1.CandidatePoolSnapshotMemberViewV1, error) {
	if s.holding.Load() {
		if n := s.held.Add(1); n > s.most.Load() {
			s.most.Store(n)
		}
		s.enterOne.Do(func() { close(s.entered) })
		<-s.release
		s.held.Add(-1)
	}
	return s.fakePoolSource.SnapshotMember(ctx, id, operator, profile)
}

// An order that comes while its pool is being built ahead does not wait for that build, and the
// build, ending later, keeps the pool the order used. It reads few members at a time.
func TestAnOrderDoesNotWaitForAPoolBuiltAhead(t *testing.T) {
	src := &heldPoolSource{fakePoolSource: vectorPoolSource(), release: make(chan struct{}), entered: make(chan struct{})}
	src.holding.Store(true)
	pools := NewPoolCache(vectorChainID, src)
	ahead := make(chan error, 1)
	go func() { ahead <- pools.BuildAhead(context.Background(), vectorEpoch, vectorProfile) }()
	<-src.entered
	src.holding.Store(false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	used, err := pools.Pool(ctx, vectorEpoch, vectorProfile)
	if err != nil {
		t.Fatalf("the order waited for the build ahead of it: %v", err)
	}
	close(src.release)
	if err := <-ahead; err != nil {
		t.Fatal(err)
	}
	if kept, ok := pools.Cached(vectorEpoch, vectorProfile); !ok || kept != used {
		t.Fatal("the build ahead replaced the pool in use")
	}
	if most := src.most.Load(); most > aheadReadConcurrency {
		t.Fatalf("%d member reads at once, want at most %d", most, aheadReadConcurrency)
	}
}

// A build ahead that fails leaves nothing behind: the order builds the pool itself.
func TestAFailedBuildAheadLeavesTheOrderItsOwn(t *testing.T) {
	src := vectorPoolSource()
	src.err = errors.New("node away")
	pools := NewPoolCache(vectorChainID, src)
	if err := pools.BuildAhead(context.Background(), vectorEpoch, vectorProfile); err == nil {
		t.Fatal("the build ahead did not fail")
	}
	src.err = nil
	pool, err := pools.Pool(context.Background(), vectorEpoch, vectorProfile)
	if err != nil {
		t.Fatal(err)
	}
	if want := vectorPool(t); !reflect.DeepEqual(pool.Members, want.Members) {
		t.Fatalf("members = %v, want %v", pool.Members, want.Members)
	}
}

// An epoch that cannot be resolved ahead is read again by the first order, which would otherwise be
// answered with the kept failure for epochMissTTL. A snapshot that is published but not in effect
// yet is not used.
func TestEpochAheadKeepsNoFailure(t *testing.T) {
	seed, snap := fill32(0x07), fill32(0xa7)
	chain := &epochChain{
		length: 100, beacons: map[uint64]string{700: hex.EncodeToString(seed[:])}, currentErr: errors.New("node away"),
		current: &hubv1.CandidatePoolSnapshotViewV1{Epoch: 7, SnapshotId: snap[:], EffectiveHeight: 700,
			Status: hubv1.CandidatePoolSnapshotStatus_CANDIDATE_POOL_SNAPSHOT_STATUS_READY},
	}
	epochs := NewChainEpochs(chain, nil)
	if _, err := epochs.EpochAhead(context.Background(), 700); err == nil {
		t.Fatal("resolved without the pool")
	}
	chain.currentErr = nil
	if _, err := epochs.EpochAhead(context.Background(), 700); !errors.Is(err, ErrDispatchNotReady) {
		t.Fatalf("a snapshot not in effect: %v", err)
	}
	chain.current.Status = hubv1.CandidatePoolSnapshotStatus_CANDIDATE_POOL_SNAPSHOT_STATUS_ACTIVE
	ep, err := epochs.EpochOf(context.Background(), 700)
	if err != nil || ep.SnapshotID != snap {
		t.Fatalf("EpochOf after a failure ahead = %+v, %v", ep, err)
	}
	reads := len(chain.beaconAsk)
	if again, err := epochs.EpochAhead(context.Background(), 750); err != nil || again != ep || len(chain.beaconAsk) != reads {
		t.Fatalf("EpochAhead of a known epoch = %+v, %v after %d reads", again, err, len(chain.beaconAsk)-reads)
	}
}
