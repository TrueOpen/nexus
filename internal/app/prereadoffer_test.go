package app

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/dispatcher"
	"github.com/TrueOpen/nexus/internal/handraise"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/workerquota"
)

// The answers one chain read of the offer checks can give.
const (
	answerPass = iota
	answerRefuse
	answerFail
)

const prereadPrefix = "true"

// offerChain answers the chain reads of the checks before an offer and counts them. It is read
// from several goroutines, like the chain client.
type offerChain struct {
	chaincli.Client
	key                              chaincli.ServiceKeyState
	rotation, bond, floors, k, quota int // answerPass, answerRefuse, answerFail
	delay                            func(read string) time.Duration

	mu    sync.Mutex
	reads map[string]int
	ended atomic.Int64 // reads that ended with their context
}

var errChain = errors.New("chain read failed")

func (c *offerChain) read(ctx context.Context, name string, answer int) error {
	c.mu.Lock()
	c.reads[name]++
	c.mu.Unlock()
	if c.delay != nil {
		if d := c.delay(name); d > 0 {
			select {
			case <-time.After(d):
			case <-ctx.Done():
				c.ended.Add(1)
				return ctx.Err()
			}
		}
	}
	if answer == answerFail {
		return errChain
	}
	return nil
}

func (c *offerChain) count() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]int{}
	for k, v := range c.reads {
		out[k] = v
	}
	return out
}

func (c *offerChain) QueryCurrentServiceKey(ctx context.Context, _, _ string) (chaincli.ServiceKeyState, error) {
	c.mu.Lock()
	rotation := c.rotation
	c.mu.Unlock()
	if err := c.read(ctx, "key", rotation); err != nil {
		return chaincli.ServiceKeyState{}, err
	}
	state := c.key
	if rotation == answerRefuse {
		state.PendingRotation = &chaincli.PendingServiceKeyRotation{EffectiveHeight: 10}
	}
	return state, nil
}

func (c *offerChain) QueryWorkerBondFloors(ctx context.Context) (chaincli.WorkerBondFloors, error) {
	return chaincli.WorkerBondFloors{2: 1000}, c.read(ctx, "floors", c.floors)
}

func (c *offerChain) QueryWorkerBondOrderValueMultiple(ctx context.Context) (uint32, error) {
	k := uint32(1)
	if c.k == answerRefuse {
		k = 1_000_000
	}
	return k, c.read(ctx, "multiple", c.k)
}

func (c *offerChain) QueryProfile(ctx context.Context, model string, version uint32) (chaincli.ProfileState, error) {
	return chaincli.ProfileState{ModelID: model, ProfileVersion: version, ResourceTier: 2}, c.read(ctx, "profile", answerPass)
}

func (c *offerChain) QueryServiceBond(ctx context.Context, operator string) (*hubv1.ServiceBondState, error) {
	if err := c.read(ctx, "bond", c.bond); err != nil {
		return nil, err
	}
	bond := uint64(5000)
	if c.bond == answerRefuse {
		bond = 1
	}
	return &hubv1.ServiceBondState{OperatorAddress: operator, ActiveBond: bond}, nil
}

func (c *offerChain) QueryWorkerQuota(ctx context.Context, _ string) (chaincli.WorkerQuota, error) {
	if err := c.read(ctx, "quota", c.quota); err != nil {
		return chaincli.WorkerQuota{}, err
	}
	return chaincli.WorkerQuota{Quota: 100, Remaining: 100, Enforced: true, DispatchPaused: c.quota == answerRefuse}, nil
}

// offerChecks are the checks before an offer with the production caches over one chain.
type offerChecks struct {
	chain    *offerChain
	keys     handraise.ChainServiceKeys
	cache    *servicekey.Cache
	od       *orderDispatch
	quota    dispatcher.Quota
	floor    dispatcher.BondFloor
	multiple dispatcher.BondMultiple
	preread  func(context.Context, dispatcher.OfferReads) (context.Context, func())
	operator string
}

func newOfferChecks(t *testing.T) *offerChecks {
	t.Helper()
	seed := make([]byte, 32)
	seed[31] = 5
	key, err := signer.NewFromHex(hex.EncodeToString(seed), prereadPrefix)
	if err != nil {
		t.Fatal(err)
	}
	c := &offerChecks{operator: "worker"}
	c.chain = &offerChain{reads: map[string]int{}, key: chaincli.ServiceKeyState{ParticipantType: servicekey.ParticipantCortex,
		OperatorAddress: c.operator, ServiceAddress: key.Address(), ServicePubKey: hex.EncodeToString(key.PubKeyCompressed()),
		AuthorizationNonce: 1, Status: servicekey.StatusActive}}
	c.cache = servicekey.NewCache(c.chain, time.Hour)
	c.keys = handraise.ChainServiceKeys{Resolver: c.cache, AddressPrefix: prereadPrefix}
	c.od = &orderDispatch{}
	deps := orderDispatchDeps{Config: config.DispatchConfig{WorkerQuotaRefreshMs: 3_600_000}, HubChain: c.chain, Keys: c.keys}
	c.quota, _, c.floor = workerQuota(deps, c.od)
	c.multiple = workerBondMultiple(deps, c.od)
	c.preread = prereadOffer(c.od, c.cache)
	return c
}

// expire makes every cached answer stale, keeping it as the older answer a failed read falls back
// to.
func (c *offerChecks) expire() {
	c.cache.InvalidateAll()
	c.od.bondRules.refresh = 0
	f := c.od.bondRules
	f.mu.Lock()
	f.floorsAt.at, f.multipleAt.at = time.Unix(1, 0), time.Unix(1, 0)
	for k, b := range f.bonds {
		b.at.at = time.Unix(1, 0)
		f.bonds[k] = b
	}
	f.mu.Unlock()
}

// decide asks the checks in the order the dispatcher does (issue and quotaSkip) and names the one
// that refused, with whether the quota was known.
func (c *offerChecks) decide(ahead bool) string {
	ctx, end := context.Background(), func() {}
	model := []byte{0xaa}
	if ahead {
		ctx, end = c.preread(ctx, dispatcher.OfferReads{Operator: c.operator, ModelID: model, ProfileVersion: 1})
	}
	defer end()
	if effective, err := c.keys.CortexRotation(ctx, c.operator); err != nil {
		return "key unreadable: " + err.Error()
	} else if effective != 0 {
		return "rotation pending"
	}
	if below, known, bond, floor := c.floor.BelowFloor(ctx, c.operator, model, 1); !known || below {
		return fmt.Sprintf("floor known=%v bond=%d floor=%d", known, bond, floor)
	}
	if below, known, bond, required := c.multiple.BelowMultiple(ctx, c.operator, 50); !known || below {
		return fmt.Sprintf("multiple known=%v bond=%d required=%d", known, bond, required)
	}
	dec := c.quota.Admit(ctx, c.operator, "order", 50, time.Minute)
	return fmt.Sprintf("quota ok=%v known=%v reason=%q", dec.OK, dec.Known, dec.Reason)
}

// Every combination of a passing, refusing and failing answer of each read, with each read slow in
// turn, decides as the reads made one after the other, on a first order and on a later one whose
// cached answers have aged. An admitted order makes no read more than before; a refused one starts
// each read at most once.
func TestReadsAheadDecideAsTheSerialReads(t *testing.T) {
	names := []string{"key", "floors", "multiple", "bond", "quota"}
	// "" slows nothing; "*" slows every read by its own random time.
	slowed := append([]string{"", "*"}, names...)
	combinations := 0
	for warm := range 2 {
		for code := range 3 * 3 * 3 * 3 * 3 {
			answers := [5]int{}
			for i, n := 0, code; i < 5; i, n = i+1, n/3 {
				answers[i] = n % 3
			}
			run := func(ahead bool, slow string) (string, map[string]int) {
				c := newOfferChecks(t)
				if warm == 1 {
					// An earlier order that passed left its answers in the caches.
					if got := c.decide(false); got != `quota ok=true known=true reason=""` {
						t.Fatalf("the earlier order: %s", got)
					}
					c.quota.Release("order")
					c.expire()
					c.chain.reads = map[string]int{}
				}
				c.chain.rotation, c.chain.floors, c.chain.k, c.chain.bond, c.chain.quota = answers[0], answers[1], answers[2], answers[3], answers[4]
				if slow == "*" {
					c.chain.delay = func(string) time.Duration { return time.Duration(rand.Intn(300)) * time.Microsecond }
				} else if slow != "" {
					c.chain.delay = func(read string) time.Duration {
						if read == slow {
							return 500 * time.Microsecond
						}
						return 0
					}
				}
				got := c.decide(ahead)
				return got, c.chain.count()
			}
			want, serial := run(false, "")
			for _, slow := range slowed {
				combinations++
				got, reads := run(true, slow)
				if got != want {
					t.Fatalf("warm %d answers %v slow %q: %s, serial %s", warm, answers, slow, got, want)
				}
				for name, n := range reads {
					limit := serial[name]
					if want != `quota ok=true known=true reason=""` && limit == 0 {
						limit = 1 // started, then not needed: the member was refused first
					}
					if n > limit {
						t.Fatalf("warm %d answers %v slow %q: %s read %d times, serial %d", warm, answers, slow, name, n, serial[name])
					}
				}
			}
		}
	}
	t.Logf("%d combinations", combinations)
}

// The reads run together: an order waits for the slowest, not for their sum.
func TestReadsAheadRunTogether(t *testing.T) {
	c := newOfferChecks(t)
	c.decide(false)
	c.quota.Release("order")
	c.expire()
	c.od.Quota = workerquota.New(quotaSource{c.chain}, workerquota.Options{})
	c.quota = c.od.Quota
	c.chain.reads = map[string]int{}
	var waiting sync.WaitGroup
	waiting.Add(5)
	c.chain.delay = func(string) time.Duration {
		waiting.Done()
		waiting.Wait() // answers once all five reads are under way
		return 0
	}
	done := make(chan string, 1)
	go func() { done <- c.decide(true) }()
	select {
	case got := <-done:
		if got != `quota ok=true known=true reason=""` {
			t.Fatal(got)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("the reads did not run together: %v", c.chain.count())
	}
	for name, n := range c.chain.count() {
		if n != 1 {
			t.Fatalf("%s read %d times, want once", name, n)
		}
	}
}

// A member refused by its key ends the reads the later checks would have used.
func TestRefusalEndsTheOtherReads(t *testing.T) {
	c := newOfferChecks(t)
	c.chain.rotation = answerRefuse
	c.chain.delay = func(read string) time.Duration {
		if read == "key" {
			return 0
		}
		return time.Minute
	}
	if got := c.decide(true); got != "rotation pending" {
		t.Fatal(got)
	}
	reads := c.chain.count()
	want := int64(reads["floors"] + reads["multiple"] + reads["bond"] + reads["quota"])
	for i := 0; c.chain.ended.Load() < want; i++ {
		if i > 5000 {
			t.Fatalf("%d of %d reads ended after the refusal", c.chain.ended.Load(), want)
		}
		time.Sleep(time.Millisecond)
		reads = c.chain.count()
		want = int64(reads["floors"] + reads["multiple"] + reads["bond"] + reads["quota"])
	}
}

// A key event that arrives while the key is read ahead makes that answer stale: the check reads
// the key again, as it would have after the event.
func TestKeyEventDuringTheReadAheadIsNotMissed(t *testing.T) {
	c := newOfferChecks(t)
	ctx, end := c.preread(context.Background(), dispatcher.OfferReads{Operator: c.operator, ModelID: []byte{0xaa}, ProfileVersion: 1})
	defer end()
	for i := 0; c.chain.count()["key"] == 0; i++ {
		if i > 5000 {
			t.Fatal("the key was not read ahead")
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(5 * time.Millisecond) // the answer without a rotation is in
	c.chain.mu.Lock()
	c.chain.rotation = answerRefuse
	c.chain.mu.Unlock()
	c.cache.Invalidate(c.operator)
	if effective, err := c.keys.CortexRotation(ctx, c.operator); err != nil || effective != 10 {
		t.Fatalf("rotation after the event = %d, %v; want 10", effective, err)
	}
}

// Both bond rules read one bond row per order.
func TestBondRulesShareTheBondRow(t *testing.T) {
	for _, ahead := range []bool{false, true} {
		c := newOfferChecks(t)
		c.decide(ahead)
		if n := c.chain.count()["bond"]; n != 1 {
			t.Fatalf("ahead %v: the bond row was read %d times, want once", ahead, n)
		}
	}
}
