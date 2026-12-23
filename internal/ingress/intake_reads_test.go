package ingress

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/inflight"
	"github.com/TrueOpen/nexus/internal/registeredkey"
	"github.com/TrueOpen/nexus/internal/sdkauth"
)

// pairedReads is a chain whose height read and session read each finish only once the other has
// begun: a request that makes them one after the other does not get past the first.
type pairedReads struct {
	*countingUserChain
	t               *testing.T
	state           registeredkey.State
	height, session chan struct{}
	once            [2]sync.Once
}

func (p *pairedReads) wait(other chan struct{}, what string) {
	select {
	case <-other:
	case <-time.After(5 * time.Second):
		p.t.Errorf("the %s read did not start beside the other", what)
	}
}

func (p *pairedReads) CurrentHeight(ctx context.Context) (uint64, error) {
	p.once[0].Do(func() { close(p.height) })
	p.wait(p.session, "session")
	return p.countingUserChain.CurrentHeight(ctx)
}

func (p *pairedReads) read(context.Context, string) (registeredkey.State, error) {
	p.once[1].Do(func() { close(p.session) })
	p.wait(p.height, "height")
	return p.state, nil
}

// The session's state is read beside the height, once, and kept as of the head seen before.
func TestOpenTaskHeaderReadsHeightAndSessionTogether(t *testing.T) {
	h := newRegisteredKeyHeader(t)
	p := &pairedReads{countingUserChain: h.chain, t: t, state: h.keys.state, height: make(chan struct{}), session: make(chan struct{})}
	reads := make(chan struct{}, 8)
	cache, err := registeredkey.NewCache(registeredkey.CacheConfig{Read: func(ctx context.Context, id string) (registeredkey.State, error) {
		reads <- struct{}{}
		return p.read(ctx, id)
	}})
	if err != nil {
		t.Fatal(err)
	}
	h.svc.auth.Chain, h.svc.auth.SessionKeys, h.svc.auth.Head = p, cache, func() uint64 { return 999 }
	_, _, admission, err := h.svc.validateOpenTaskHeader(context.Background(), h.header)
	if err != nil {
		t.Fatal(err)
	}
	if len(reads) != 1 || h.chain.heightReads != 1 {
		t.Fatalf("%d session reads and %d height reads, want one each", len(reads), h.chain.heightReads)
	}
	if got := admission.recentHeight(); got != 1000 {
		t.Fatalf("judged height = %d, want 1000", got)
	}
	admission.heightAt = time.Now().Add(-maxJudgedHeightAge - time.Millisecond)
	if got := admission.recentHeight(); got != 0 {
		t.Fatalf("an old height is still used: %d", got)
	}
}

// A read that failed is not kept: the next check reads the state again.
func TestOpenTaskHeaderReadsAgainAfterAFailedRead(t *testing.T) {
	h := newRegisteredKeyHeader(t)
	state, calls := h.keys.state, 0
	cache, err := registeredkey.NewCache(registeredkey.CacheConfig{Read: func(context.Context, string) (registeredkey.State, error) {
		if calls++; calls == 1 {
			return registeredkey.State{}, context.DeadlineExceeded
		}
		return state, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	h.svc.auth.SessionKeys, h.svc.auth.Head = cache, func() uint64 { return 999 }
	if _, err := cache.Lookup(context.Background(), h.file.SDKRequest.Message["sessionId"], 999); err == nil {
		t.Fatal("the first read did not fail")
	}
	if err := h.validate(); err != nil {
		t.Fatal(err)
	}
}

// Without a head seen yet nothing is read ahead.
func TestNoSessionReadAheadWithoutAHead(t *testing.T) {
	h := newRegisteredKeyHeader(t)
	h.svc.auth.Head = func() uint64 { return 0 }
	if err := h.validate(); err != nil {
		t.Fatal(err)
	}
	if len(h.keys.heights) != 2 {
		t.Fatalf("lookups at %v, want two", h.keys.heights)
	}
}

// The state read beside the height can be older than the height. It only identifies the signer's
// key: whether the session takes the order is judged on the precheck's own state. With the older
// state still showing an open session with room, a session closed since, without the funds or past
// the order's sequence is refused with its usual code and nothing is reserved.
func TestOldSessionStateBesideTheHeightAdmitsNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*chaincli.SessionState)
		want error
	}{
		"closed":            {func(s *chaincli.SessionState) { s.Closed = true }, inflight.ErrSessionClosing},
		"no balance":        {func(s *chaincli.SessionState) { s.Balance = "1" }, inflight.ErrSessionBalanceInsufficient},
		"sequence consumed": {func(s *chaincli.SessionState) { s.NextExpectedSequence = 8 }, inflight.ErrOrderSequenceConflict},
		"key replaced":      {func(s *chaincli.SessionState) { s.Key = make([]byte, 20) }, sdkauth.ErrInvalidSignature},
		"cap spent":         {func(s *chaincli.SessionState) { s.Spent = "1150000" }, sdkauth.ErrSessionKeySpendCapExceeded},
		"unchanged":         {func(*chaincli.SessionState) {}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRegisteredKeyHeader(t)
			h.withinLifetime(t)
			key := *h.keys.state.Key
			state := chaincli.SessionState{
				Owner: h.file.Account.Bech32, Key: key[:], ExpiryHeight: 1100, SetHeight: 980, SpendCap: "1150000", Spent: "1000000",
				NextExpectedSequence: 7, Balance: "100000000", FrozenTotal: "0", BoundBuilder: "trueopen1builder", BoundChangeHeight: 1,
			}
			tc.edit(&state)
			p, ledger := newPrechecker(t, state)
			old := h.keys.state
			cache, err := registeredkey.NewCache(registeredkey.CacheConfig{Read: func(context.Context, string) (registeredkey.State, error) { return old, nil }})
			if err != nil {
				t.Fatal(err)
			}
			h.svc.auth.Precheck, h.svc.auth.SessionKeys, h.svc.auth.Head = p, cache, func() uint64 { return 999 }
			err = h.validate()
			if tc.want == nil && err != nil || !errors.Is(err, tc.want) {
				t.Fatalf("OpenTask header = %v, want %v", err, tc.want)
			}
			if _, reserved := ledger.Get(h.header.GetSessionId()[2:], 7); reserved != (tc.want == nil) {
				t.Fatalf("reserved = %t", reserved)
			}
		})
	}
}
