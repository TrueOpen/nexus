package dispatcher

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
)

// reserve and wait are the calls of an order without a class, as the tests written before
// classes make them.
func (g *offerGate) reserve(operator, key string, now time.Time) (offerKey, bool, gateWait) {
	return g.reserveClass(operator, key, ClassP3, now)
}

func (g *offerGate) wait(operator, key string, now time.Time) (bool, gateWait) {
	return g.waitClass(operator, key, ClassP3, now)
}

func testPriority() config.ChannelPriorityConfig {
	return config.ChannelPriorityConfig{Enabled: true, P0MaxShareBps: 8000, P2MinShareBps: 1000, P3MinShareBps: 1000}
}

func newPriorityGate(limit int, maxWait time.Duration, c config.ChannelPriorityConfig) (*offerGate, *opsmetrics.Registry) {
	m := opsmetrics.New()
	g := newOfferGate(limit, maxWait)
	g.policy = newClassPolicy(c, m)
	return g, m
}

// Without priorities the gate answers every call as the gate before them did, whatever class the
// orders have; with priorities and orders of one class it does too.
func TestGateWithoutPriorityBehavesAsBefore(t *testing.T) {
	for _, tc := range []struct {
		name     string
		priority bool
		class    func(*rand.Rand) OrderClass
	}{
		{"off, any class", false, func(r *rand.Rand) OrderClass { return OrderClass(r.IntN(int(numClasses))) }},
		{"on, one class", true, func(*rand.Rand) OrderClass { return ClassP3 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for seed := range uint64(300) {
				r := rand.New(rand.NewPCG(seed, 7))
				limit, maxWait := r.IntN(4), time.Duration(r.IntN(3))*200*time.Millisecond
				got, want := newOfferGate(limit, maxWait), newArrivalGate(limit, maxWait)
				if tc.priority {
					got.policy = newClassPolicy(testPriority(), nil)
				}
				now := time.Unix(1000, 0)
				type held struct {
					op     string
					r      offerKey
					ticket [32]byte
				}
				var reserved, sent []held
				same := func(step int, call string, a, b any) {
					t.Helper()
					if !reflect.DeepEqual(a, b) {
						t.Fatalf("seed %d step %d %s: got %+v, before %+v", seed, step, call, a, b)
					}
				}
				for step := range 400 {
					now = now.Add(time.Duration(r.IntN(60)) * time.Millisecond)
					op, key := fmt.Sprintf("w%d", r.IntN(2)), fmt.Sprintf("o%d", r.IntN(12))
					switch r.IntN(9) {
					case 0, 1:
						aw, a := got.waitClass(op, key, tc.class(r), now)
						bw, b := want.wait(op, key, now)
						if tc.priority {
							a.kick = nil // the extra kicks of a policy; with one class they repeat the release's
						}
						same(step, "wait", []any{aw, a}, []any{bw, b})
						same(step, "waitedOut", got.waitedOut(a, now), want.waitedOut(b, now))
					case 2, 3:
						ak, aok, a := got.reserveClass(op, key, tc.class(r), now)
						bk, bok, b := want.reserve(op, key, now)
						if tc.priority {
							a.kick = nil
						}
						same(step, "reserve", []any{ak, aok, a}, []any{bk, bok, b})
						if aok {
							reserved = append(reserved, held{op: op, r: ak})
						}
					case 4:
						if len(reserved) > 0 {
							h := reserved[0]
							reserved = reserved[1:]
							h.ticket = [32]byte{byte(step), byte(step >> 8), 1}
							deadline := now.Add(time.Duration(r.IntN(500)) * time.Millisecond)
							got.commit(h.op, h.r, h.ticket, deadline)
							want.commit(h.op, h.r, h.ticket, deadline)
							sent = append(sent, h)
						}
					case 5:
						if len(reserved) > 0 {
							h := reserved[0]
							reserved = reserved[1:]
							same(step, "cancel", got.cancel(h.op, h.r, now), want.cancel(h.op, h.r, now))
						}
					case 6:
						if len(sent) > 0 {
							h := sent[0]
							sent = sent[1:]
							same(step, "release", got.release(h.op, h.ticket, now), want.release(h.op, h.ticket, now))
						}
					case 7:
						same(step, "leave", got.leave(op, key, now), want.leave(op, key, now))
					case 8:
						// Workers are visited in map order: compare the kicks as a set.
						a, b := got.forget(key, now), want.forget(key, now)
						slices.Sort(a)
						slices.Sort(b)
						same(step, "forget", a, b)
					}
					aw, as := got.mustWait(op, key, now)
					bw, bs := want.mustWait(op, key, now)
					same(step, "mustWait", []any{aw, as}, []any{bw, bs})
					for _, op := range []string{"w0", "w1"} {
						same(step, "queued", got.queued(op), want.queued(op))
						same(step, "outstanding", got.outstanding(op, now), want.outstanding(op, now))
					}
				}
			}
		})
	}
}

// serve answers the offer out and gives the place to the order the gate kicks, n times, keeping
// depth waiters of each class of flood waiting, and returns the classes served in order.
func serve(t *testing.T, g *offerGate, n, depth int, flood ...OrderClass) []OrderClass {
	t.Helper()
	now := time.Unix(1000, 0)
	class := map[string]OrderClass{}
	waiting := map[OrderClass]int{}
	next := 0
	fill := func() {
		for _, c := range flood {
			for waiting[c] < depth {
				next++
				key := fmt.Sprintf("o%d", next)
				class[key] = c
				if wait, _ := g.waitClass("w", key, c, now); !wait {
					t.Fatalf("%s %s did not wait at a full gate", c, key)
				}
				waiting[c]++
			}
		}
	}
	r, ok := reserveOK(g, "w", "head", now)
	if !ok {
		t.Fatal("empty gate refused")
	}
	var served []OrderClass
	for i := range n {
		fill()
		now = now.Add(time.Millisecond)
		kicked := g.cancel("w", r, now)
		if len(kicked) != 1 {
			t.Fatalf("place %d: kicked %v, want one order", i, kicked)
		}
		c := class[kicked[0]]
		if r, ok, _ = g.reserveClass("w", kicked[0], c, now); !ok {
			t.Fatalf("place %d: the kicked order %s was not let through", i, kicked[0])
		}
		waiting[c]--
		served = append(served, c)
	}
	return served
}

func count(served []OrderClass) (n [numClasses]int) {
	for _, c := range served {
		n[c]++
	}
	return n
}

// With every class waiting all the time, each gets its share, and no waiting class is left out for
// longer than its share allows.
func TestPrioritySharesUnderFullLoad(t *testing.T) {
	const places = 10_000
	for _, tc := range []struct {
		name  string
		cfg   func(*config.ChannelPriorityConfig)
		flood []OrderClass
		want  [numClasses]int // P3, P2, P1, P0
	}{
		{"all classes", nil, []OrderClass{ClassP0, ClassP1, ClassP2, ClassP3}, [numClasses]int{1000, 1000, 0, 8000}},
		{"P1 has a share of its own", func(c *config.ChannelPriorityConfig) { c.P1MinShareBps = 500 },
			[]OrderClass{ClassP0, ClassP1, ClassP2, ClassP3}, [numClasses]int{1000, 1000, 500, 7500}},
		{"P0 against P3 alone", nil, []OrderClass{ClassP0, ClassP3}, [numClasses]int{2000, 0, 0, 8000}},
		{"P0 without a cap", func(c *config.ChannelPriorityConfig) { c.P0MaxShareBps = 10_000 },
			[]OrderClass{ClassP0, ClassP3}, [numClasses]int{1000, 0, 0, 9000}},
		{"no P0", nil, []OrderClass{ClassP1, ClassP2, ClassP3}, [numClasses]int{1000, 1000, 8000, 0}},
		{"P2 against P3", nil, []OrderClass{ClassP2, ClassP3}, [numClasses]int{1000, 9000, 0, 0}},
		{"P0 alone", nil, []OrderClass{ClassP0}, [numClasses]int{0, 0, 0, places}},
		{"P3 alone", nil, []OrderClass{ClassP3}, [numClasses]int{places, 0, 0, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testPriority()
			if tc.cfg != nil {
				tc.cfg(&cfg)
			}
			g, _ := newPriorityGate(1, time.Hour, cfg)
			served := serve(t, g, places, 3, tc.flood...)
			got := count(served)
			for c := range got {
				if d := got[c] - tc.want[c]; d < -3 || d > 3 {
					t.Fatalf("places by class P3..P0 = %v, want %v", got, tc.want)
				}
			}
			if slices.Contains(tc.flood, ClassP3) {
				gap := 0
				for i, c := range served {
					if gap++; c == ClassP3 {
						gap = 0
					}
					if gap > 12 {
						t.Fatalf("P3 got nothing for %d places in a row (at %d)", gap, i)
					}
				}
			}
		})
	}
}

// The highest class goes first, arrival order holds within a class, and the overtaken orders, the
// waits and the queue lengths are counted.
func TestPriorityOrderAndMetrics(t *testing.T) {
	g, m := newPriorityGate(1, time.Hour, testPriority())
	now := time.Unix(1000, 0)
	r, _ := reserveOK(g, "w", "head", now)
	class := map[string]OrderClass{"c1": ClassP3, "c2": ClassP3, "b1": ClassP2, "a1": ClassP1, "z1": ClassP0, "z2": ClassP0}
	for _, key := range []string{"c1", "c2", "b1", "a1", "z1", "z2"} {
		g.waitClass("w", key, class[key], now)
	}
	if got := m.Snapshot().Gauges[opsmetrics.GaugeOfferQueueLength]; !reflect.DeepEqual(got, map[string]int64{"p0": 2, "p1": 1, "p2": 1, "p3": 2}) {
		t.Fatalf("queue lengths = %v", got)
	}
	now = now.Add(100 * time.Millisecond)
	var order []string
	for range class {
		kicked := g.cancel("w", r, now)
		if len(kicked) != 1 {
			t.Fatalf("kicked %v", kicked)
		}
		order = append(order, kicked[0])
		r, _, _ = g.reserveClass("w", kicked[0], class[kicked[0]], now)
	}
	if want := []string{"z1", "z2", "a1", "b1", "c1", "c2"}; !slices.Equal(order, want) {
		t.Fatalf("order = %v, want %v", order, want)
	}
	s := m.Snapshot()
	if got := s.Gauges[opsmetrics.GaugeOfferQueueLength]; !reflect.DeepEqual(got, map[string]int64{"p0": 0, "p1": 0, "p2": 0, "p3": 0}) {
		t.Fatalf("queue lengths at the end = %v", got)
	}
	// c1, c2 are passed by z1, z2, a1 and b1; b1 by z1, z2 and a1; a1 by z1 and z2.
	if got := s.Counters[opsmetrics.CounterOfferQueueOvertaken]; !reflect.DeepEqual(got, map[string]uint64{"p3": 8, "p2": 3, "p1": 2}) {
		t.Fatalf("overtaken = %v", got)
	}
	if got := s.Stages[opsmetrics.StageOfferQueueWait+"_p0"]; got.Count != 2 || got.MaxMs != 100 {
		t.Fatalf("p0 waits = %+v", got)
	}
	if len(g.waiting) != 0 || len(g.shares) != 0 {
		t.Fatalf("an empty queue keeps state: %v %v", g.waiting, g.shares)
	}
}

// Whatever order the kicked orders run in, a free place always has a kicked order to take it: none
// is left free with orders waiting and nobody told.
func TestPriorityNeverLeavesAFreePlaceUnclaimed(t *testing.T) {
	for seed := range uint64(500) {
		r := rand.New(rand.NewPCG(seed, 11))
		limit := 1 + r.IntN(3)
		g, m := newPriorityGate(limit, time.Hour, testPriority())
		now := time.Unix(1000, 0)
		class := map[string]OrderClass{}
		kicked := map[string]bool{}
		waiting := map[string]bool{}
		var out []offerKey
		add := func(keys []string) {
			for _, k := range keys {
				kicked[k] = true
			}
		}
		for step := range 400 {
			now = now.Add(time.Millisecond)
			switch r.IntN(4) {
			case 0, 1:
				key := fmt.Sprintf("o%d", step)
				class[key] = OrderClass(r.IntN(int(numClasses)))
				kicked[key] = true // a new order runs by itself
			case 2:
				if len(out) > 0 {
					add(g.cancel("w", out[0], now))
					out = out[1:]
				}
			case 3:
				for key := range waiting {
					delete(waiting, key)
					delete(kicked, key)
					add(g.leave("w", key, now))
					break
				}
			}
			for r.IntN(3) != 0 && len(kicked) > 0 {
				keys := make([]string, 0, len(kicked))
				for k := range kicked {
					keys = append(keys, k)
				}
				slices.Sort(keys)
				key := keys[r.IntN(len(keys))]
				delete(kicked, key)
				k, ok, w := g.reserveClass("w", key, class[key], now)
				add(w.kick)
				if ok {
					delete(waiting, key)
					out = append(out, k)
				} else {
					waiting[key] = true
				}
			}
			if len(out) > limit {
				t.Fatalf("seed %d: %d offers out, limit %d", seed, len(out), limit)
			}
			if free := limit - len(out); free > 0 && len(waiting) > 0 && len(kicked) == 0 {
				t.Fatalf("seed %d step %d: %d places free, %d orders wait and none was kicked", seed, step, free, len(waiting))
			}
			var total int64
			for _, n := range m.Snapshot().Gauges[opsmetrics.GaugeOfferQueueLength] {
				total += n
			}
			if total != int64(len(g.queued("w"))) {
				t.Fatalf("seed %d: queue length %d, queued %v", seed, total, g.queued("w"))
			}
		}
	}
}

// Many orders of every class at two Workers at once, on real goroutines (run with -race): the
// bound holds, every order is served, and P3 is served while the P0 flood lasts.
func TestPriorityConcurrentFullLoad(t *testing.T) {
	const perClass, limit = 150, 2
	g, m := newPriorityGate(limit, time.Hour, testPriority())
	wake := map[string]chan struct{}{}
	for c := range numClasses {
		for i := range perClass {
			wake[fmt.Sprintf("%s-%d", c, i)] = make(chan struct{}, 1)
		}
	}
	kick := func(keys []string) {
		for _, k := range keys {
			select {
			case wake[k] <- struct{}{}:
			default:
			}
		}
	}
	var mu sync.Mutex
	var served []OrderClass
	out := map[string]int{}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for c := range numClasses {
		for i := range perClass {
			wg.Add(1)
			go func() {
				defer wg.Done()
				key, op := fmt.Sprintf("%s-%d", c, i), fmt.Sprintf("w%d", i%2)
				<-start
				for {
					wait, w := g.waitClass(op, key, c, time.Now())
					kick(w.kick)
					if !wait {
						r, ok, w := g.reserveClass(op, key, c, time.Now())
						kick(w.kick)
						if ok {
							mu.Lock()
							out[op]++
							if out[op] > limit {
								t.Errorf("%d offers out to %s", out[op], op)
							}
							served = append(served, c)
							mu.Unlock()
							time.Sleep(200 * time.Microsecond)
							mu.Lock()
							out[op]--
							mu.Unlock()
							kick(g.cancel(op, r, time.Now()))
							return
						}
					}
					select {
					case <-wake[key]:
					case <-time.After(20 * time.Second):
						t.Errorf("%s was never let through", key)
						return
					}
				}
			}()
		}
	}
	close(start)
	wg.Wait()
	if n := count(served); n != [numClasses]int{perClass, perClass, perClass, perClass} {
		t.Fatalf("served by class = %v", n)
	}
	last := 0
	for i, c := range served {
		if c == ClassP0 {
			last = i
		}
	}
	if n := count(served[:last])[ClassP3]; n == 0 {
		t.Fatal("no P3 order was served before the last P0 order")
	}
	for class, n := range m.Snapshot().Gauges[opsmetrics.GaugeOfferQueueLength] {
		if n != 0 {
			t.Fatalf("queue length of %s = %d at the end", class, n)
		}
	}
}

// classByInput names an order's class by its input size, which the tests set.
type classByInput struct {
	mu    sync.Mutex
	calls int
}

func (c *classByInput) OrderClass(o *taskv1.TaskOrderV3) OrderClass {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	return OrderClass(o.GetInputSizeBytes())
}

func (e *env) dispatchClass(session string, c OrderClass) {
	e.t.Helper()
	e.orderTerms = func(o *taskv1.TaskOrderV3) { o.InputSizeBytes = uint64(c) }
	e.dispatch(e.order(session, 0, 1))
}

func newPriorityEnv(t *testing.T, c config.ChannelPriorityConfig) (*env, *queuedBackground, *classByInput, *opsmetrics.Registry) {
	t.Helper()
	e, q := newGatedEnv(t, 1)
	src, m := &classByInput{}, opsmetrics.New()
	e.d.cfg.Classes, e.d.cfg.Dispatch.ChannelPriority, e.d.cfg.Metrics = src, c, m
	e.d.offers.policy = newClassPolicy(c, m)
	return e, q, src, m
}

// walkOrder accepts every offer in turn and returns the sessions in the order they were offered.
func (e *env) walkOrder(q *queuedBackground, n int) []string {
	e.t.Helper()
	var got []string
	for range n {
		_, ticket, hash := e.lastOffer()
		got = append(got, fmt.Sprintf("%x", ticket.GetSessionId()[:1]))
		m, from := e.acceptMsg(ticket, hash)
		if err := e.d.HandleDispatchAccept(context.Background(), from, m); err != nil {
			e.t.Fatalf("accept: %v", err)
		}
		e.d.onBlock() // kicks every parked order: only the one whose turn it is may go
		q.drain()
	}
	return got
}

// The walk offers a P0 order that arrived last first, and with priorities off keeps the arrival
// order, asks nobody for a class and publishes no new statistic.
func TestWalkOffersByPriorityOnlyWhenEnabled(t *testing.T) {
	classes := []OrderClass{ClassP3, ClassP3, ClassP2, ClassP1, ClassP0}
	run := func(c config.ChannelPriorityConfig) ([]string, *classByInput, *opsmetrics.Registry) {
		e, q, src, m := newPriorityEnv(t, c)
		for i, class := range classes {
			e.dispatchClass(e.session(byte(0xa0+i), 0), class)
			q.drain()
		}
		return e.walkOrder(q, len(classes)), src, m
	}
	got, _, m := run(testPriority())
	if want := []string{"a0", "a4", "a3", "a2", "a1"}; !slices.Equal(got, want) {
		t.Fatalf("offers with priorities = %v, want %v", got, want)
	}
	if n := m.Snapshot().Counters[opsmetrics.CounterOfferQueueOvertaken]["p3"]; n != 3 {
		t.Fatalf("overtaken P3 = %d, want 3", n)
	}
	off := testPriority()
	off.Enabled = false
	got, src, m := run(off)
	if want := []string{"a0", "a1", "a2", "a3", "a4"}; !slices.Equal(got, want) {
		t.Fatalf("offers without priorities = %v, want arrival order %v", got, want)
	}
	if src.calls != 0 {
		t.Fatalf("the class source was asked %d times with priorities off", src.calls)
	}
	raw, err := json.Marshal(m.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "offer_queue") || strings.Contains(string(raw), "gauges") {
		t.Fatalf("priorities off published new statistics: %s", raw)
	}
}

// Without a source of tiers every order is in the standard queue: the arrival order holds.
func TestPriorityWithoutASourceKeepsArrivalOrder(t *testing.T) {
	e, q, _, _ := newPriorityEnv(t, testPriority())
	e.d.cfg.Classes = nil
	for i, class := range []OrderClass{ClassP3, ClassP2, ClassP0} {
		e.dispatchClass(e.session(byte(0xa0+i), 0), class)
		q.drain()
	}
	if got, want := e.walkOrder(q, 3), []string{"a0", "a1", "a2"}; !slices.Equal(got, want) {
		t.Fatalf("offers = %v, want %v", got, want)
	}
}

// An answer that is no class counts as the standard queue.
func TestUnknownClassIsStandard(t *testing.T) {
	e, _, _, _ := newPriorityEnv(t, testPriority())
	signed := &taskv1.SignedOrderV2{Order: &taskv1.TaskOrderV3{InputSizeBytes: 9}}
	if c := e.d.orderClass(signed); c != ClassP3 {
		t.Fatalf("class = %v, want p3", c)
	}
}

// A P0 order that fails while it waits leaves the queue at once: the orders behind it go on.
func TestFailedPriorityOrderDoesNotHoldTheQueue(t *testing.T) {
	e, q, _, m := newPriorityEnv(t, testPriority())
	e.dispatchClass(e.session(0xa0, 0), ClassP3)
	high := e.session(0xa1, 0)
	e.dispatchClass(high, ClassP0)
	e.dispatchClass(e.session(0xa2, 0), ClassP3)
	q.drain()
	e.d.Suspend(context.Background(), high, 0, errors.New("record refused"))
	q.drain()
	if n := m.Snapshot().Gauges[opsmetrics.GaugeOfferQueueLength]["p0"]; n != 0 {
		t.Fatalf("the failed order still waits (p0 length %d)", n)
	}
	if got, want := e.walkOrder(q, 2), []string{"a0", "a2"}; !slices.Equal(got, want) {
		t.Fatalf("offers = %v, want %v", got, want)
	}
}

// An order that waits out the bound is counted for its class and passed on as before.
func TestPriorityWaitedOutIsCounted(t *testing.T) {
	e, q, _, m := newPriorityEnv(t, testPriority())
	e.d.offers.maxWait = 100 * time.Millisecond
	e.dispatchClass(e.session(0xa0, 0), ClassP0)
	e.dispatchClass(e.session(0xa1, 0), ClassP3)
	q.drain()
	e.clock.advance(100 * time.Millisecond)
	q.drain()
	if n := m.Snapshot().Counters[opsmetrics.CounterOfferQueueWaitedOut]["p3"]; n != 1 {
		t.Fatalf("waited out p3 = %d, want 1", n)
	}
	if n := len(e.streams.offers()); n != 2 {
		t.Fatalf("offers = %d, want the order offered to the next member", n)
	}
}

// The class survives a restart: it is asked again for the orders resumed.
func TestRestartAsksForTheClassAgain(t *testing.T) {
	e, q, _, _ := newPriorityEnv(t, testPriority())
	e.dispatchClass(e.session(0xa0, 0), ClassP3)
	waiting := e.session(0xa1, 0)
	e.dispatchClass(waiting, ClassP1)
	q.drain()
	e.open(e.store)
	e.d.cfg.Background = func(func()) {}
	e.d.cfg.Classes, e.d.cfg.Dispatch.ChannelPriority = &classByInput{}, testPriority()
	if err := e.d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if o := e.d.get(stateKey(waiting, 0)); o == nil || o.class != ClassP1 {
		t.Fatalf("resumed order = %+v, want class p1", o)
	}
}
