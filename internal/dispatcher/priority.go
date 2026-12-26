package dispatcher

import (
	"time"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
)

// Channel priority (dispatch.channel_priority).
//
// Orders wait inside this Builder for a Worker in one place only, the offer gate (offerGate), so
// the class of an order decides one thing: which of the orders waiting for the same Worker gets
// the next place. The drawn Worker order, the offers already out, the accept windows and the wait
// bound do not depend on it. Within a class, orders keep their arrival order.
//
// The highest waiting class goes first, with two corrections counted over the places given while
// several classes wait: a class with a minimum share gets at least that share, and P0 gets at most
// its maximum share while any other class waits.

// OrderClass is the dispatch queue of an order, from the stake tier of the channel its payer is
// bound to. The zero value is the standard queue; a larger value goes first.
type OrderClass uint8

const (
	// ClassP3 is the standard queue: no channel, or the part above a channel's daily quota.
	ClassP3 OrderClass = iota
	// ClassP2 is the queue of tier 1 channels.
	ClassP2
	// ClassP1 is the queue of tier 2 channels.
	ClassP1
	// ClassP0 is the queue of tier 3 channels.
	ClassP0
	numClasses
)

// String is the class's metrics label.
func (c OrderClass) String() string {
	return [...]string{"p3", "p2", "p1", "p0"}[min(c, ClassP0)]
}

// OrderClasses names the class of an order. It is asked once each time an order is taken (a retry
// and a restart ask again), only while dispatch.channel_priority is enabled, and must answer from
// memory, without I/O or blocking.
type OrderClasses interface {
	OrderClass(order *taskv1.TaskOrderV3) OrderClass
}

// orderClass is the class of a signed order: ClassP3 while priorities are off, without a source,
// or for an answer that is no class.
func (d *Dispatcher) orderClass(signed *taskv1.SignedOrderV2) OrderClass {
	if !d.cfg.Dispatch.ChannelPriority.Enabled || d.cfg.Classes == nil {
		return ClassP3
	}
	if c := d.cfg.Classes.OrderClass(signed.GetOrder()); c < numClasses {
		return c
	}
	return ClassP3
}

// fullShare is one whole place in the share counters, which count in basis points.
const fullShare = 10_000

// classPolicy decides between the classes waiting for one Worker. Nil: arrival order alone.
type classPolicy struct {
	// minShare is the least share of the places a waiting class gets, 0 for none.
	minShare [numClasses]uint32
	// p0MaxShare is the most P0 gets while another class waits.
	p0MaxShare uint32
	metrics    *opsmetrics.Registry
}

func newClassPolicy(c config.ChannelPriorityConfig, metrics *opsmetrics.Registry) *classPolicy {
	if !c.Enabled {
		return nil
	}
	p := &classPolicy{p0MaxShare: c.P0MaxShare(), metrics: metrics}
	p.minShare[ClassP1], p.minShare[ClassP2], p.minShare[ClassP3] = c.P1MinShareBps, c.P2MinShareBps, c.P3MinShare()
	return p
}

// classShares counts what the classes waiting for one Worker are owed.
type classShares struct {
	// owed is, per class, the part of its minimum share it was not given yet.
	owed [numClasses]uint32
	// others is the same for all classes below P0 together, against P0's maximum share; negative
	// once their minimum shares gave them more than that.
	others int32
}

// next is the class whose first waiter gets the next place; waiting must hold at least one class.
func (p *classPolicy) next(s classShares, waiting [numClasses]bool) OrderClass {
	due, found := ClassP3, false
	for c := ClassP3; c < ClassP0; c++ {
		if waiting[c] && s.owed[c] >= fullShare && (!found || s.owed[c] >= s.owed[due]) {
			due, found = c, true
		}
	}
	if found {
		return due
	}
	if waiting[ClassP0] && s.others < fullShare {
		return ClassP0
	}
	for c := ClassP1; ; c-- {
		if waiting[c] {
			return c
		}
		if c == ClassP3 {
			return ClassP0
		}
	}
}

// given counts one place given to class c while the classes of waiting (c among them) waited.
// What a class is owed is bounded, so a class held up for long cannot take a long run afterwards.
func (p *classPolicy) given(s *classShares, c OrderClass, waiting [numClasses]bool) {
	below := false
	for k := ClassP3; k < ClassP0; k++ {
		if !waiting[k] {
			continue
		}
		below = true
		s.owed[k] = min(s.owed[k]+p.minShare[k], 2*fullShare)
	}
	s.owed[c] -= min(s.owed[c], fullShare)
	if below && waiting[ClassP0] {
		s.others += fullShare - int32(p.p0MaxShare)
		if c != ClassP0 {
			s.others -= fullShare
		}
		s.others = max(min(s.others, 2*fullShare), -2*fullShare)
	}
}

// picks returns the positions of the waiters of queue (in arrival order) that get the next n
// places, in the order they get them.
func (p *classPolicy) picks(s classShares, queue []gateWaiter, n int) []int {
	n = min(n, len(queue))
	if n <= 0 {
		return nil
	}
	out := make([]int, 0, n)
	if p == nil {
		for i := range n {
			out = append(out, i)
		}
		return out
	}
	var byClass [numClasses][]int
	for i, w := range queue {
		byClass[w.class] = append(byClass[w.class], i)
	}
	for range n {
		var waiting [numClasses]bool
		for c := range byClass {
			waiting[c] = len(byClass[c]) > 0
		}
		c := p.next(s, waiting)
		p.given(&s, c, waiting)
		out = append(out, byClass[c][0])
		byClass[c] = byClass[c][1:]
	}
	return out
}

// waitingClasses is the set of classes that have a waiter in queue.
func waitingClasses(queue []gateWaiter) (waiting [numClasses]bool) {
	for _, w := range queue {
		waiting[w.class] = true
	}
	return waiting
}

// observePlace records a place given to the waiter at pos of queue, one of picks: its wait, and
// every order that came before it and still has to wait as overtaken.
func (p *classPolicy) observePlace(queue []gateWaiter, picks []int, pos int, now time.Time) {
	p.metrics.ObserveStage(opsmetrics.StageOfferQueueWait+"_"+queue[pos].class.String(), max(now.Sub(queue[pos].since), 0))
	next := map[int]bool{}
	for _, i := range picks {
		next[i] = true
	}
	for i := range pos {
		if !next[i] {
			p.metrics.Inc(opsmetrics.CounterOfferQueueOvertaken, queue[i].class.String())
		}
	}
}
