package dispatcher

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/chaincli"
)

// offeredAfter runs the clock in steps of 10 ms, with a block every 500 ms, until an offer of the
// session's order went out or the order failed, and returns how long that took and the Worker
// offered ("" when it failed).
func (e *env) offeredAfter(q *queuedBackground, session string) (time.Duration, string) {
	e.t.Helper()
	const step = 10 * time.Millisecond
	for waited := time.Duration(0); waited <= 10*time.Second; waited += step {
		q.drain()
		o := e.d.get(stateKey(session, 0))
		o.mu.Lock()
		pending, failed := o.st.pending(), o.st.Phase == phaseFailed
		o.mu.Unlock()
		if pending != nil {
			return waited, pending.Operator
		}
		if failed {
			return waited, ""
		}
		e.clock.advance(step)
		if (waited+step)%(500*time.Millisecond) == 0 {
			e.d.onBlock()
		}
	}
	e.t.Fatal("the order was neither offered nor failed")
	return 0, ""
}

// A Worker fills up while orders wait for it: the next root shows no free slot, so the waiting
// order fails NO_CAPACITY at the next block. Once the Worker has a slot again, a new order is
// offered to it at once. Before the fix the failed order kept its place in the queue: the new order
// waited dispatch.max_offer_gate_wait_ms (3 s) for the idle Worker and failed NO_CAPACITY.
func TestOrderFailedWhileItsWorkerFilledUpHoldsBackNoOther(t *testing.T) {
	e, q := newGatedEnv(t, 1)
	e.handraises.setRoot(0xd2, 1, op7)
	out, waiting, next := e.session(0xa0, 0), e.session(0xa1, 0), e.session(0xa2, 0)
	e.dispatch(e.order(out, 0, 1))
	e.dispatch(e.order(waiting, 0, 1))
	q.drain()
	if got := e.d.offers.queued(op7); !slices.Equal(got, []string{stateKey(waiting, 0)}) {
		t.Fatalf("queue = %v, want the second order", got)
	}
	e.handraises.setRoot(0xd3, 0, op7)
	e.d.onBlock()
	q.drain()
	if failed := e.observer.snapshot().failed; len(failed) != 1 {
		t.Fatalf("failed orders = %v, want the waiting one", failed)
	}
	e.accept()
	q.drain()

	e.handraises.setRoot(0xd4, 1, op7) // a slot is free again
	e.dispatch(e.order(next, 0, 1))
	waited, op := e.offeredAfter(q, next)
	t.Logf("the next order waited %v, offered to %q", waited, op)
	if waited != 0 || op != op7 {
		t.Fatalf("the next order waited %v for an idle Worker (offered to %q), want none", waited, op)
	}
}

// An order suspended while it waits (the record of an earlier order of its session was refused)
// leaves the queue: the one behind it gets the Worker's next place, not a lower ranked Worker after
// the wait bound.
func TestOrderSuspendedAtTheGateHoldsBackNoOther(t *testing.T) {
	e, q := newGatedEnv(t, 1)
	out, suspended, behind := e.session(0xa0, 0), e.session(0xa1, 0), e.session(0xa2, 0)
	for _, s := range []string{out, suspended, behind} {
		e.dispatch(e.order(s, 0, 1))
	}
	q.drain()
	first, _, _ := e.lastOffer()
	e.d.Suspend(context.Background(), suspended, 0, errors.New("record refused"))
	q.drain()
	if n := len(e.streams.offers()); n != 1 {
		t.Fatalf("offers = %d while the first is unanswered, want 1", n)
	}
	e.accept()
	waited, op := e.offeredAfter(q, behind)
	t.Logf("the order behind waited %v after the answer, offered to %q (first choice %q)", waited, op, first)
	if waited != 0 || op != first {
		t.Fatalf("the order behind waited %v and went to %s, want %s at once", waited, op, first)
	}
}

// A Worker fills up while an order waits for it and others have room: the next root leaves the
// Worker out, so the order moves to another one. Once the first Worker has a slot again, a new
// order is offered to it at once. Before the fix the moved order kept its place in the first
// Worker's queue: the new order waited 3 s for the idle Worker and went to a lower ranked one.
func TestOrderMovedToAnotherWorkerHoldsBackNoOther(t *testing.T) {
	e, q := newGatedEnv(t, 1)
	out, moved, next := e.session(0xa0, 0), e.session(0xa1, 0), e.session(0xa2, 0)
	e.dispatch(e.order(out, 0, 1))
	e.dispatch(e.order(moved, 0, 1))
	q.drain()
	if got := e.d.offers.queued(op7); !slices.Equal(got, []string{stateKey(moved, 0)}) {
		t.Fatalf("queue = %v, want the second order", got)
	}
	e.handraises.setRoot(0xd3, 2, op1, op3)
	e.d.onBlock()
	q.drain()
	if op, _, _ := e.lastOffer(); op == op7 {
		t.Fatalf("the waiting order was not offered to another Worker (last offer to %s)", op)
	}
	// Both orders are accepted: the moved one lives on at its new Worker.
	if !e.answer(moved, true) || !e.answer(out, true) {
		t.Fatal("no ticket out to accept")
	}
	q.drain()

	e.handraises.setRoot(0xd4, 2, op1, op3, op7)
	e.dispatch(e.order(next, 0, 1))
	waited, op := e.offeredAfter(q, next)
	t.Logf("the next order waited %v, offered to %q (first choice %q)", waited, op, op7)
	if waited != 0 || op != op7 {
		t.Fatalf("the next order waited %v and went to %s, want %s at once", waited, op, op7)
	}
}

// answer accepts or rejects the ticket out of the session's order; false without one.
func (e *env) answer(session string, accept bool) bool {
	e.t.Helper()
	o := e.d.get(stateKey(session, 0))
	if o == nil {
		return false
	}
	o.mu.Lock()
	a := o.st.pending()
	var hash []byte
	if a != nil {
		hash = slices.Clone(a.Hash)
	}
	o.mu.Unlock()
	if hash == nil {
		return false
	}
	for _, m := range e.streams.offers() {
		ticket := m.frame.GetOffer().GetTicket()
		if fmt.Sprintf("%x", ticket.GetSessionId()) != session || m.operator != a.Operator || ticket.GetAcceptDeadlineMs() != a.DeadlineMs {
			continue
		}
		var err error
		if accept {
			msg, from := e.acceptMsg(ticket, [32]byte(hash))
			err = e.d.HandleDispatchAccept(context.Background(), from, msg)
		} else {
			msg, from := e.rejectMsg(ticket, [32]byte(hash))
			err = e.d.HandleDispatchReject(context.Background(), from, msg)
		}
		if err != nil {
			e.t.Fatalf("answer: %v", err)
		}
		return true
	}
	e.t.Fatalf("no offer of session %s", session)
	return false
}

// checkGatePlaces fails unless every place in the queues is that of an order still waiting for that
// very Worker: dispatching, parked, without a ticket out, with that Worker as its next candidate,
// and in no other queue.
func (e *env) checkGatePlaces(when string) {
	e.t.Helper()
	at := map[string]string{}
	for _, op := range []string{op1, op3, op7} {
		for _, key := range e.d.offers.queued(op) {
			if other, ok := at[key]; ok {
				e.t.Fatalf("%s: order %s has a place at %s and at %s", when, key, other, op)
			}
			at[key] = op
			o := e.d.get(key)
			if o == nil {
				e.t.Fatalf("%s: a forgotten order %s has a place at %s", when, key, op)
			}
			o.mu.Lock()
			phase, parked, pending := o.st.Phase, o.parked, o.st.pending()
			var next string
			if o.draw != nil && o.roster != nil {
				if cand, ok := nextUntried(o.draw, o.roster, o.st.Cursor, o.st); ok {
					next = cand.Member.OperatorAddress
				}
			}
			o.mu.Unlock()
			if phase != phaseDispatching || !parked || pending != nil || next != op {
				e.t.Fatalf("%s: order %s has a place at %s but does not wait for it (phase %v, parked %v, ticket out %v, next %q)",
					when, key, op, phase, parked, pending != nil, next)
			}
		}
	}
}

// Whatever takes an order away from a Worker it waits for, its place in that Worker's queue goes
// with it, and the order behind it is offered as soon as the Worker is free.
func TestOrderLeavingAWorkerLeavesItsQueue(t *testing.T) {
	for name, leave := range map[string]func(e *env, session string){
		"suspended": func(e *env, s string) {
			e.d.Suspend(context.Background(), s, 0, errors.New("record refused"))
		},
		"bound to another Builder": func(e *env, s string) {
			e.d.onBound(context.Background(), s, op1, testBound+1)
		},
		"waited out the bound": func(e *env, _ string) {
			// Shorter than the accept window of the offer out, so only the bound ends the wait.
			e.d.offers.maxWait = 50 * time.Millisecond
			e.clock.advance(50 * time.Millisecond)
			e.d.onBlock()
		},
		"Worker disconnected": func(e *env, _ string) {
			e.streams.mu.Lock()
			e.streams.disconnected[op7] = true
			e.streams.mu.Unlock()
			e.d.onBlock()
		},
		"Worker full, others free": func(e *env, _ string) {
			e.handraises.setRoot(0xe1, 2, op1, op3)
			e.d.onBlock()
		},
		"every Worker full": func(e *env, _ string) {
			e.handraises.setRoot(0xe1, 0, op1, op3, op7)
			e.d.onBlock()
		},
		"drain": func(e *env, _ string) {
			e.draining.Store(true)
			e.d.onBlock()
		},
		"service key revoked": func(e *env, _ string) {
			e.revokeBuilder(true, 0)
			e.d.onBlock()
		},
		"record deadline passed": func(e *env, _ string) {
			e.sessions.ObserveHeight(testDeadline)
			e.d.onBlock()
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, q := newGatedEnv(t, 1)
			out, waiting := e.session(0xa0, 0), e.session(0xa1, 0)
			e.dispatch(e.order(out, 0, 1))
			e.dispatch(e.order(waiting, 0, 1))
			q.drain()
			key := stateKey(waiting, 0)
			if got := e.d.offers.queued(op7); !slices.Equal(got, []string{key}) {
				t.Fatalf("queue = %v, want the second order", got)
			}
			leave(e, waiting)
			q.drain()
			if got := e.d.offers.queued(op7); slices.Contains(got, key) {
				t.Fatalf("the order left %s but keeps its place there", op7)
			}
			e.checkGatePlaces(name)
		})
	}
}

// Random runs of orders, answers, timeouts, roots, disconnects, blocks, suspensions and binding
// changes: after every event each place in a queue is that of an order waiting for that Worker.
func TestGateQueuesHoldOnlyWaitingOrders(t *testing.T) {
	t.Run("arrival order", func(t *testing.T) { runGateQueues(t, false) })
	t.Run("priorities, any class", func(t *testing.T) { runGateQueues(t, true) })
}

func runGateQueues(t *testing.T, priority bool) {
	var queued, moved int
	for seed := range uint64(15) {
		r := rand.New(rand.NewPCG(seed, 23))
		e, q := newGatedEnv(t, 1+r.IntN(2))
		if priority {
			e.d.offers.policy = newClassPolicy(testPriority(), nil)
			e.d.cfg.Classes = &classByInput{}
		}
		e.d.offers.maxWait = time.Duration(200+r.IntN(1500)) * time.Millisecond
		ops := []string{op1, op3, op7}
		var sessions []string
		bound := map[string]uint64{}
		was := map[string]string{}
		root := byte(0)
		for step := range 200 {
			event := ""
			pick := func() string {
				if len(sessions) == 0 {
					return ""
				}
				return sessions[len(sessions)-1-r.IntN(min(len(sessions), 8))]
			}
			switch n := r.IntN(20); {
			case n < 6 && len(sessions) < 200:
				event = "new order"
				s := e.session(byte(len(sessions)+1), 0)
				sessions = append(sessions, s)
				bound[s] = testBound
				if priority {
					e.dispatchClass(s, OrderClass(r.IntN(int(numClasses))))
				} else {
					e.dispatch(e.order(s, 0, 1))
				}
			case n < 11:
				event = "answer"
				if s := pick(); s != "" {
					e.answer(s, r.IntN(3) > 0)
				}
			case n < 14:
				event = "clock"
				e.clock.advance(time.Duration(r.IntN(400)) * time.Millisecond)
			case n < 16:
				event = "root"
				var free []string
				for _, op := range ops {
					if r.IntN(3) > 0 {
						free = append(free, op)
					}
				}
				root++
				e.handraises.setRoot(root, 2, free...)
			case n == 16:
				event = "disconnect"
				e.streams.mu.Lock()
				op := ops[r.IntN(3)]
				e.streams.disconnected[op] = !e.streams.disconnected[op]
				e.streams.mu.Unlock()
			case n == 17:
				event = "suspend"
				if s := pick(); s != "" {
					e.d.Suspend(context.Background(), s, 0, errors.New("record refused"))
				}
			case n == 18:
				event = "bound again"
				if s := pick(); s != "" {
					bound[s]++
					e.chain.update(s, func(c *chaincli.SessionState) { c.BoundChangeHeight = bound[s] })
					e.d.onBound(context.Background(), s, e.builder, bound[s])
				}
			default:
				event = "bound elsewhere"
				if s := pick(); s != "" && r.IntN(3) == 0 {
					e.d.onBound(context.Background(), s, op1, bound[s]+1)
				}
			}
			q.drain()
			e.checkGatePlaces(fmt.Sprintf("seed %d step %d (%s)", seed, step, event))
			e.d.onBlock()
			q.drain()
			e.checkGatePlaces(fmt.Sprintf("seed %d step %d (block after %s)", seed, step, event))
			now := map[string]string{}
			for _, op := range ops {
				for _, key := range e.d.offers.queued(op) {
					queued++
					now[key] = op
					if before, ok := was[key]; ok && before != op {
						moved++
					}
				}
			}
			was = now
		}
	}
	if queued < 100 || moved == 0 {
		t.Fatalf("the runs queued %d orders and moved %d between queues: they test nothing", queued, moved)
	}
	t.Logf("places seen %d, moves between queues %d", queued, moved)
}
