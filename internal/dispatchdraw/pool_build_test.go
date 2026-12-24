package dispatchdraw

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
)

// slowPool answers member reads after a random short delay, so concurrent ones finish out of order,
// and fails or panics for the operators named. It counts the reads in flight.
type slowPool struct {
	*fakePoolSource
	fail     map[string]error
	panics   map[string]bool
	inflight atomic.Int64
	peak     atomic.Int64
}

func (s *slowPool) SnapshotMember(ctx context.Context, snapshotID [32]byte, operator string, profile Profile) (*hubv1.CandidatePoolSnapshotMemberViewV1, error) {
	n := s.inflight.Add(1)
	defer s.inflight.Add(-1)
	for peak := s.peak.Load(); n > peak && !s.peak.CompareAndSwap(peak, n); peak = s.peak.Load() {
	}
	time.Sleep(rand.N(300 * time.Microsecond))
	if s.panics[operator] {
		panic("bad member")
	}
	if err := s.fail[operator]; err != nil {
		return nil, err
	}
	return s.fakePoolSource.SnapshotMember(ctx, snapshotID, operator, profile)
}

// bigPool is a snapshot of n members of varied weight, every fifth one without support.
func bigPool(n int) *slowPool {
	src := &fakePoolSource{}
	for i := range n {
		slot := uint32(2*i + 1)
		src.members = append(src.members, poolMember{slot: slot, version: 1, operator: fmt.Sprintf("trueopen1member%03d", i),
			views: map[Profile]*hubv1.CandidatePoolSnapshotMemberViewV1{
				vectorProfile: eligibleView(slot, 1, uint64(1+i*37%11), i%5 != 4),
			}})
	}
	return &slowPool{fakePoolSource: src, fail: map[string]error{}, panics: map[string]bool{}}
}

// The draw depends on the pool's order, so a pool read concurrently must equal the one read member
// by member, and so must every order drawn from it.
func TestConcurrentBuildEqualsSerialBuild(t *testing.T) {
	ctx := context.Background()
	for _, n := range []int{0, 1, 7, 8, 9, 40, 100} {
		src := bigPool(n)
		serial, err := buildPool(ctx, src, vectorEpoch, vectorProfile, 1)
		if err != nil {
			t.Fatal(err)
		}
		if peak := src.peak.Load(); peak > 1 {
			t.Fatalf("serial build had %d reads in flight", peak)
		}
		for round := range 5 {
			got, err := BuildPool(ctx, vectorChainID, src, vectorEpoch, vectorProfile)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, serial) {
				t.Fatalf("%d members, round %d: concurrent pool differs from the serial one", n, round)
			}
			for draw := uint64(0); n > 0 && draw < 50; draw++ {
				r := sha256.Sum256(binary.BigEndian.AppendUint64(nil, draw))
				want, err := serial.Draw(vectorChainID, r, 64)
				if err != nil {
					t.Fatal(err)
				}
				have, err := got.Draw(vectorChainID, r, 64)
				if err != nil {
					t.Fatal(err)
				}
				if fmt.Sprintf("%#v", have) != fmt.Sprintf("%#v", want) {
					t.Fatalf("%d members, draw %d: concurrent order %v, serial %v", n, draw, have, want)
				}
			}
		}
		if peak := src.peak.Load(); peak > poolReadConcurrency || n >= 40 && peak < 2 {
			t.Fatalf("%d members: %d reads in flight at most, want 2..%d", n, peak, poolReadConcurrency)
		}
	}
}

// Whichever read fails first in time, the error is the one a member-by-member build meets.
func TestConcurrentBuildReportsTheSerialError(t *testing.T) {
	ctx := context.Background()
	for round := range 30 {
		src := bigPool(40)
		for _, i := range []int{11, 12, 15, 30} {
			op := src.members[i].operator
			src.fail[op] = fmt.Errorf("read %s failed", op)
		}
		if round%2 == 1 { // a malformed view before the first failed read is met first
			src.members[9].views[vectorProfile].WeightInputs = nil
		}
		_, want := buildPool(ctx, src, vectorEpoch, vectorProfile, 1)
		_, got := BuildPool(ctx, vectorChainID, src, vectorEpoch, vectorProfile)
		if want == nil || got == nil || got.Error() != want.Error() {
			t.Fatalf("round %d: concurrent error %v, serial %v", round, got, want)
		}
	}
	src := bigPool(20)
	src.panics[src.members[3].operator] = true
	if _, err := BuildPool(ctx, vectorChainID, src, vectorEpoch, vectorProfile); err == nil || !strings.Contains(err.Error(), "bad member") {
		t.Fatalf("panicking read = %v, want an error", err)
	}
}

// gatedPool blocks the member list until released, to hold a build open.
type gatedPool struct {
	*fakePoolSource
	entered chan struct{}
	release chan struct{}
}

func (g *gatedPool) SnapshotMembers(ctx context.Context, snapshotID [32]byte) ([]*hubv1.CandidatePoolMemberViewV1, error) {
	g.entered <- struct{}{}
	select {
	case <-g.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return g.fakePoolSource.SnapshotMembers(ctx, snapshotID)
}

func newGatedPool() *gatedPool {
	return &gatedPool{fakePoolSource: vectorPoolSource(), entered: make(chan struct{}, 16), release: make(chan struct{})}
}

func TestPoolCacheMergesConcurrentBuilds(t *testing.T) {
	src := newGatedPool()
	cache := NewPoolCache(vectorChainID, src)
	firstCtx, cancelFirst := context.WithCancel(context.Background())
	firstErr := make(chan error, 1)
	go func() {
		_, err := cache.Pool(firstCtx, vectorEpoch, vectorProfile)
		firstErr <- err
	}()
	<-src.entered

	const waiters = 10
	pools := make([]*Pool, waiters)
	errs := make([]error, waiters)
	var wg sync.WaitGroup
	for i := range waiters {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pools[i], errs[i] = cache.Pool(context.Background(), vectorEpoch, vectorProfile)
		}()
	}
	// The caller that started the build leaves; the others still get the pool.
	cancelFirst()
	if err := <-firstErr; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller = %v", err)
	}
	close(src.release)
	wg.Wait()
	for i := range waiters {
		if errs[i] != nil || pools[i] == nil || pools[i] != pools[0] {
			t.Fatalf("waiter %d: %p, %v; want the shared pool %p", i, pools[i], errs[i], pools[0])
		}
	}
	if src.listCalls != 1 || src.memberCalls != 3 {
		t.Fatalf("chain reads = %d lists, %d members; want 1, 3", src.listCalls, src.memberCalls)
	}
	if held, ok := cache.Cached(vectorEpoch, vectorProfile); !ok || held != pools[0] {
		t.Fatal("the built pool is not cached")
	}
}

func TestPoolCacheDoesNotKeepAFailedBuild(t *testing.T) {
	src := vectorPoolSource()
	src.err = errors.New("node offline")
	cache := NewPoolCache(vectorChainID, src)
	if _, err := cache.Pool(context.Background(), vectorEpoch, vectorProfile); err == nil || !strings.Contains(err.Error(), "node offline") {
		t.Fatalf("failed build = %v", err)
	}
	src.mu.Lock()
	src.err = nil
	src.mu.Unlock()
	if pool, err := cache.Pool(context.Background(), vectorEpoch, vectorProfile); err != nil || len(pool.Members) != 3 {
		t.Fatalf("after recovery: %v, %v", pool, err)
	}
	if len(cache.builds) != 0 {
		t.Fatalf("%d builds left behind", len(cache.builds))
	}
}
