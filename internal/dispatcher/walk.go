package dispatcher

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
	"github.com/TrueOpen/nexus/internal/handraise"
	"github.com/TrueOpen/nexus/internal/inflight"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

const (
	outcomeAccepted = taskv1.DispatchAttemptOutcomeV1_DISPATCH_ATTEMPT_OUTCOME_V1_ACCEPTED
	outcomeRejected = taskv1.DispatchAttemptOutcomeV1_DISPATCH_ATTEMPT_OUTCOME_V1_REJECTED
	outcomeTimeout  = taskv1.DispatchAttemptOutcomeV1_DISPATCH_ATTEMPT_OUTCOME_V1_TIMEOUT
	outcomeVoided   = taskv1.DispatchAttemptOutcomeV1_DISPATCH_ATTEMPT_OUTCOME_V1_VOIDED
)

// recordLeadBlocks is how far ahead of its record deadline an order must be accepted. With
// 0.5 s blocks the path from an accept at observed head h to an included record is:
//   - the observed head can lag the chain by a block or two (one height poll plus the RPC);
//   - the Recorder packs on the next new-block event, about one more block;
//   - the record transaction needs one to two blocks to be included, since the next block's
//     proposal is often already being built when it reaches the mempool.
//
// That lands the record at about h+5; one more block covers a resend after a sequence mismatch.
//
// The cost is a shorter candidate walk: an order checked at ingress is fresh
// (earliest_submit_height >= head - order_freshness_margin_blocks) and its order_expire_height is
// not before its record deadline, so with the chain default record_deadline_blocks of 20 its
// deadline D is at least head+17 and it never starts inside head < D < head+6; only takeover
// orders, which skip the freshness check, can. What the larger lead costs is the walk window,
// which shrinks from about 15-19 blocks to 11-15. The same lead applies when another Builder
// registers a takeover of the session: this Builder's in-flight orders then have their deadline
// lowered to the activation height (registration height + record_deadline_blocks, see
// liveRecordDeadline), so they must be accepted at least recordLeadBlocks before it, a window of
// about 14 blocks instead of 18.
const recordLeadBlocks = 6

// poolWarmTimeout bounds one run of warmPools.
const poolWarmTimeout = 30 * time.Second

// TooLateToRecord reports whether an entry accepted with the chain head at head can no longer be
// recorded by deadline. No ticket is issued and no accept taken then: a late record is charged to
// the Builder.
func TooLateToRecord(head, deadline uint64) bool { return head+recordLeadBlocks > deadline }

// liveRecordDeadline is the last height the order can be recorded at: its recordDeadline (never
// past order_expire_height) and,
// while another Builder's takeover of its session is registered, the takeover's activation
// height (records of that block are admitted before EndBlock moves the binding; a later record
// is refused and its Worker claims compensation).
// A session state that cannot be read leaves the recordDeadline. Caller holds o.mu.
func (d *Dispatcher) liveRecordDeadline(ctx context.Context, o *order) (uint64, bool) {
	entry, ok := d.cfg.Ledger.Get(o.st.SessionID, o.st.Sequence)
	if !ok {
		return 0, false
	}
	deadline := d.recordDeadline(o, entry)
	if s, _, err := d.cfg.Sessions.Lookup(ctx, o.st.SessionID); err == nil && s.Found {
		if t := s.PendingTakeover; t != nil && t.CandidateBuilder != d.cfg.Builder && t.ActivationHeight > 0 {
			deadline = min(deadline, t.ActivationHeight)
		}
	}
	return deadline, true
}

// done is what a step leaves for after the order's lock is released.
type done struct {
	// accepted and failed name an order that left DISPATCHING; the observer and the Recorder are
	// told and the parked orders of the session go on.
	accepted *Bundle
	worker   string
	ticket   [32]byte
	failed   error
	session  string
	sequence uint64
	taskID   string
	// readHead asks for a chain head read: the order waits for its earliest_submit_height.
	readHead bool
}

// advance runs one step of an order and acts on its outcome.
func (d *Dispatcher) advance(ctx context.Context, key string) {
	o := d.get(key)
	if o == nil {
		return
	}
	o.mu.Lock()
	out := d.step(ctx, o)
	o.mu.Unlock()
	d.finish(ctx, out)
}

// finish tells the observer and the Recorder about an order that left DISPATCHING. It runs with
// no order locked. The winner of an accepted order is already in the attempt book.
func (d *Dispatcher) finish(ctx context.Context, out done) {
	if out.readHead {
		d.readHeadLater()
	}
	switch {
	case out.accepted != nil:
		d.cfg.Observer.DispatchAccepted(out.session, out.taskID, out.ticket, out.worker)
		if err := d.cfg.Recorder.Record(ctx, out.accepted); err != nil {
			d.log.Error("dispatch entry not handed to the recorder", "session_id", out.session, "order_sequence", out.sequence, "err", err)
		}
	case out.failed != nil:
		d.cfg.Observer.DispatchFailed(out.session, out.taskID, out.failed)
	default:
		return
	}
	d.kickParked(out.session)
}

// finishLater runs finish off the caller's goroutine. The accept handler uses it so the stream
// acknowledges the accept and reads the Worker's next frame, its input request, without waiting
// for the observer's and the Recorder's writes. A crash before they ran loses nothing the restart
// does not rebuild: recover hands every accepted order to the Recorder again, and the observer's
// DISPATCH_ACCEPTED event was never kept across a crash between the accept and its write.
func (d *Dispatcher) finishLater(out done) {
	d.mu.Lock()
	if d.stopped {
		d.mu.Unlock()
		d.finish(context.Background(), out)
		return
	}
	d.wg.Add(1)
	d.mu.Unlock()
	run := func() {
		defer d.wg.Done()
		d.finish(context.Background(), out)
	}
	if d.cfg.Background != nil {
		d.cfg.Background(run)
		return
	}
	go run()
}

// accepted hands an accepted order's winner to the attempt book.
func (d *Dispatcher) accepted(b *Bundle) {
	w := attempt.Winner{
		SessionID: b.SessionID, Sequence: b.Sequence, User: b.Entry.GetSignedOrder().GetOrder().GetUserAddress(),
		Ticket: b.Entry.GetWinnerTicket(), Accept: b.Entry.GetAccept(),
	}
	d.book(w)
}

// book hands w to the attempt book. A failure other than a task recorded with another ticket is
// retried on the next block: until the book holds the winner its Worker cannot stream.
func (d *Dispatcher) book(w attempt.Winner) {
	taskID := hex.EncodeToString(w.Ticket.GetTaskId())
	err := d.cfg.Attempts.Accepted(w)
	d.unbookedMu.Lock()
	defer d.unbookedMu.Unlock()
	switch {
	case err == nil, errors.Is(err, attempt.ErrRecordedWithAnotherTicket):
		if err != nil {
			d.log.Warn("accepted winner not booked: the task is recorded with another ticket", "session_id", w.SessionID, "order_sequence", w.Sequence, "err", err)
		}
		if cur, ok := d.unbooked[taskID]; ok && proto.Equal(cur.Ticket, w.Ticket) {
			delete(d.unbooked, taskID)
		}
	default:
		d.log.Error("accepted winner not given to the attempt book; retried on the next block", "session_id", w.SessionID, "order_sequence", w.Sequence, "err", err)
		if d.unbooked == nil {
			d.unbooked = map[string]attempt.Winner{}
		}
		d.unbooked[taskID] = w
	}
}

// retryUnbooked hands the attempt book the winners it could not take before.
func (d *Dispatcher) retryUnbooked() {
	d.unbookedMu.Lock()
	winners := make([]attempt.Winner, 0, len(d.unbooked))
	for _, w := range d.unbooked {
		winners = append(winners, w)
	}
	d.unbookedMu.Unlock()
	for _, w := range winners {
		d.book(w)
	}
}

// kickParked lets the parked orders of a session try again: an earlier order of it was decided.
func (d *Dispatcher) kickParked(sessionID string) {
	for _, o := range d.sessionOrders(sessionID) {
		o.mu.Lock()
		parked := o.parked
		o.mu.Unlock()
		if parked {
			d.kick(o.key())
		}
	}
}

// SessionRefreshed lets the parked orders of a session try again: the session state they may wait
// for was read. It takes the orders' locks, so it must not run under one.
func (d *Dispatcher) SessionRefreshed(sessionID string) { d.kickParked(sessionID) }

// onBlock lets every parked order try again at a new head.
func (d *Dispatcher) onBlock() {
	d.retryUnbooked()
	d.warmPools()
	for _, o := range d.allOrders() {
		o.mu.Lock()
		parked := o.parked
		o.mu.Unlock()
		if parked {
			d.kick(o.key())
		}
	}
}

// warmPools builds the pools the next block's orders may need, in the background and one run at a
// time. A failure leaves them to the first order that needs them.
func (d *Dispatcher) warmPools() {
	w, ok := d.cfg.Drawer.(poolWarmer)
	if !ok || !d.warming.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer d.warming.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), poolWarmTimeout)
		defer cancel()
		if err := w.WarmPools(ctx, d.cfg.Sessions.Head()+1); err != nil && !errors.Is(err, dispatchdraw.ErrDispatchNotReady) {
			d.log.Debug("dispatch pools not built ahead", "err", err)
		}
	}()
}

// kickESHWaiters lets the orders parked for their earliest_submit_height try again: a head read
// raised the head.
func (d *Dispatcher) kickESHWaiters() {
	for _, o := range d.allOrders() {
		o.mu.Lock()
		waits := o.parked && !o.eshWaitSince.IsZero()
		o.mu.Unlock()
		if waits {
			d.kick(o.key())
		}
	}
}

// HandleChainEvent follows the head and the bindings of the sessions this Builder dispatches for.
// The caller feeds it every chain event.
func (d *Dispatcher) HandleChainEvent(ev chaincli.ChainEvent) {
	if ev.Type == chaincli.EventNewBlock {
		d.onBlock()
		return
	}
	if t, ok := ev.Typed.(chaincli.SessionBuilderBound); ok {
		d.onBound(context.Background(), t.SessionID, t.NewBuilder, t.BoundChangeHeight)
	}
}

// step issues the order's next ticket, if it may: no ticket is out, the order still dispatches,
// its record deadline is ahead, this Builder does not drain (unless the order is a takeover's)
// and its key may sign for the order: while its rotation is pending, only an order below the
// effective height (one at or above it waits for the cutover); while it is revoked, none (the
// order fails as no capacity, a takeover's too, since no ticket can be signed for it). It walks past members
// that cannot be reached until one is offered or the order fails. A pending Builder keeps signing
// roots below the effective height with its current key, so a round opened during the wait binds
// a fresh root. Caller holds o.mu.
func (d *Dispatcher) step(ctx context.Context, o *order) done {
	st := o.st
	o.parked = false
	for {
		if st.Phase != phaseDispatching || st.pending() != nil {
			return done{}
		}
		if deadline, ok := d.liveRecordDeadline(ctx, o); ok && TooLateToRecord(d.cfg.Sessions.Head(), deadline) {
			return d.fail(o, fmt.Errorf("%w: deadline %d", ErrRecordDeadline, deadline))
		}
		if d.draining() && !d.takeoverOrder(o) {
			return d.fail(o, fmt.Errorf("%w: %w", dispatchdraw.ErrNoCapacity, ErrDraining))
		}
		var rotation *handraise.RotationPendingError
		if err := d.cfg.Keys.CheckBuilderKey(ctx); err != nil && !(errors.As(err, &rotation) && o.signed.GetOrder().GetEarliestSubmitHeight() < rotation.EffectiveHeight) {
			switch {
			case errors.Is(err, servicekey.ErrRevoked):
				return d.fail(o, fmt.Errorf("%w: %w", dispatchdraw.ErrNoCapacity, err))
			case errors.Is(err, handraise.ErrBuilderRotationPending):
				d.log.Info("no ticket issued: the order waits for this Builder's service key cutover", "session_id", st.SessionID, "order_sequence", st.Sequence, "err", err)
			case errors.Is(err, ErrCompensationUnread):
				d.log.Warn("no ticket issued: this Builder's compensation account is not read yet", "session_id", st.SessionID, "order_sequence", st.Sequence, "err", err)
			case errors.Is(err, ErrCompensationBelowMin):
				d.log.Warn("no ticket issued: this Builder's compensation account is below its minimum", "session_id", st.SessionID, "order_sequence", st.Sequence, "err", err)
			default:
				d.log.Warn("no ticket issued: Builder service key not confirmed", "session_id", st.SessionID, "order_sequence", st.Sequence, "err", err)
			}
			o.parked = true
			return done{}
		}
		if o.draw == nil || st.NewRound || o.roster == nil || !roundStored(o) {
			ready, out := d.openRound(ctx, o)
			if !ready {
				return out
			}
		}
		params := d.params.Load()
		if st.Skips > params.MaxSkips {
			return d.fail(o, d.walkExhausted(ctx, st, skipsExhausted(st.Skips, params.MaxSkips, st.skipSummary())))
		}
		cand, ok := nextUntried(o.draw, o.roster, st.Cursor, st)
		if !ok {
			if st.stakeless() && st.Pass < 3 {
				st.Pass++
				st.Cursor = 0
				st.NewRound = true
				o.roster, o.rosterRoot = nil, nil
				continue
			}
			members := uint64(len(o.draw.Members))
			d.cfg.Metrics.Add(opsmetrics.CounterSkips, opsmetrics.SkipNotInRoster, members-min(uint64(st.Cursor), members))
			return d.fail(o, d.walkExhausted(ctx, st, membersExhausted(uint64(st.Cursor), members, st.skipSummary())))
		}
		notInRoster := uint64(cand.Rank - min(cand.Rank, st.Cursor))
		offered, err := d.issue(ctx, o, cand)
		if err == nil {
			// Counted once, when the walk moves past them; an order put back (the offer gate, a
			// failed issue) tries the same candidate again (D9 round-01 #11).
			d.cfg.Metrics.Add(opsmetrics.CounterSkips, opsmetrics.SkipNotInRoster, notInRoster)
		}
		if errors.Is(err, errOfferDeferred) {
			// Kicked when the Worker answers an offer out (offerGate); parked, so a new block
			// tries again too.
			o.parked = true
			return done{}
		}
		if err != nil {
			d.log.Error("ticket not issued", "session_id", st.SessionID, "order_sequence", st.Sequence, "err", err)
			o.parked = true
			return done{}
		}
		if offered {
			return done{}
		}
	}
}

// takeoverOrder reports whether o is the order of a takeover that took effect: the takeover was
// on chain before a drain could stop it, so its order is walked through a drain. Caller holds
// o.mu.
func (d *Dispatcher) takeoverOrder(o *order) bool {
	entry, ok := d.cfg.Ledger.Get(o.st.SessionID, o.st.Sequence)
	return ok && entry.Takeover && entry.TaskHash == o.st.TaskHash
}

// roundStored reports whether the round in use already holds a ticket. Until it does, its roster
// is not bound yet: the next attempt opens it again from the then latest root (and, for round 0,
// decides stickiness again). Caller holds o.mu.
func roundStored(o *order) bool {
	rounds := o.st.Rounds
	return len(rounds) > 0 && rounds[len(rounds)-1].Number == o.rosterRound
}

// openRound prepares the round the next ticket belongs to. After a restart it is the stored last
// round. Otherwise the order is drawn when it has no draw yet (round 0, which also decides
// stickiness) and a new round binds the latest signed root. It returns false when the order must
// wait (it is then parked) or failed. Caller holds o.mu.
func (d *Dispatcher) openRound(ctx context.Context, o *order) (bool, done) {
	st := o.st
	if o.draw != nil && !st.NewRound && len(st.Rounds) > 0 && o.roster == nil {
		last := st.Rounds[len(st.Rounds)-1]
		var msg taskv1.DispatchRosterV1
		if err := proto.Unmarshal(last.Roster, &msg); err != nil {
			return false, d.fail(o, fmt.Errorf("stored roster of round %d: %w", last.Number, err))
		}
		roster, err := dispatchdraw.RestoreRoster(d.cfg.ChainID, [32]byte(last.RootDigest), &msg)
		if err != nil {
			return false, d.fail(o, err)
		}
		o.roster, o.rosterRound, o.rosterPass = roster, last.Number, last.Pass
		o.rosterRoot = nil
		if root, ok, err := d.cfg.Handraises.RootByDigest(roster.RootDigest); err == nil && ok {
			o.rosterRoot = root
		}
		return true, done{}
	}
	signedOrder := o.signed.GetOrder()
	esh := signedOrder.GetEarliestSubmitHeight()
	head := d.cfg.Sessions.Head()
	// The precheck admits an order whose earliest_submit_height is at most one block above the
	// head, and it is dispatched at once: its record lands at earliest_submit_height at the
	// earliest anyway. A round never opens earlier, so a root that can prove an omission (at least
	// two blocks below earliest_submit_height) was signed before the round opened. The cached head
	// follows the chain's height events, which may trail the chain by a poll interval: the order
	// parks and asks for a head read, made once its lock is released (readHeadLater); a read that
	// raises the head tries it again before the next event.
	if head+1 < esh {
		if o.eshWaitSince.IsZero() {
			o.eshWaitSince = d.clock.Now()
			d.log.Debug("order waits for its earliest_submit_height", "session_id", st.SessionID, "order_sequence", st.Sequence,
				"earliest_submit_height", esh, "head", head)
		}
		o.parked = true
		return false, done{readHead: true}
	}
	if !o.eshWaitSince.IsZero() {
		d.log.Info("order waited for its earliest_submit_height", "session_id", st.SessionID, "order_sequence", st.Sequence,
			"earliest_submit_height", esh, "head", head, "wait_ms", d.clock.Now().Sub(o.eshWaitSince).Milliseconds())
		o.eshWaitSince = time.Time{}
	}
	if !o.waited && !o.takenAt.IsZero() {
		waited := d.clock.Now().Sub(o.takenAt)
		d.cfg.Metrics.ObserveStage(opsmetrics.StageWaitESH, waited)
		o.timing.Add("wait_for_esh", waited)
	}
	o.waited = true
	sessionAt := time.Now()
	session, _, err := d.cfg.Sessions.Lookup(ctx, st.SessionID)
	o.timing.Since("session_read", sessionAt)
	if err != nil || !session.Found {
		d.log.Warn("order waits: session state unreadable", "session_id", st.SessionID, "err", err)
		o.parked = true
		return false, done{}
	}
	if session.BoundBuilder != d.cfg.Builder {
		return false, d.fail(o, fmt.Errorf("%w: bound to %s", ErrBoundElsewhere, session.BoundBuilder))
	}
	params := d.params.Load()
	profile := dispatchdraw.Profile{ModelID: [32]byte(signedOrder.GetModelId()), Version: signedOrder.GetProfileVersion()}
	drawStart := d.clock.Now()
	draw, err := d.cfg.Drawer.Draw(ctx, [32]byte(signedOrder.GetSessionId()), st.Sequence, esh, profile, params.MaxDrawAttempts)
	drawTook := d.clock.Now().Sub(drawStart)
	d.cfg.Metrics.ObserveStage(opsmetrics.StageDraw, drawTook)
	o.timing.Add("draw", drawTook)
	rosterAt := time.Now()
	defer func() { o.timing.Since("roster", rosterAt) }()
	if errors.Is(err, dispatchdraw.ErrNoCapacity) {
		return false, d.fail(o, err)
	}
	if err != nil {
		d.log.Warn("order waits: draw failed", "session_id", st.SessionID, "order_sequence", st.Sequence, "err", err)
		o.parked = true
		return false, done{}
	}
	// bound_change_height only grows; a binding event may have been seen before the session read.
	bound := max(st.BoundChangeHeight, session.BoundChangeHeight)
	if stored, ok := roundsBinding(st); ok && stored != bound && !st.NewRound {
		// The session read shows a binding change before its event (which onBound then skips, the
		// order holding its height already): the generation ends here as onBound would end it,
		// stored with its evidence before the restart below drops its rounds.
		if err := d.endGeneration(ctx, o, bound); err != nil {
			d.log.Error("order waits: tickets of the ended binding generation not written", "session_id", st.SessionID, "order_sequence", st.Sequence, "err", err)
			o.parked = true
			return false, done{}
		}
		d.log.Info("binding changed before its event; tickets voided, rounds restart", "session_id", st.SessionID, "order_sequence", st.Sequence, "bound_change_height", bound)
	}
	// A new epoch, or a binding generation other than the stored rounds' (a takeover took effect,
	// also one back to this Builder), restarts the order: its order, roster, rounds and counts
	// start from scratch under the same VRF output. The earlier generation's evidence was stored
	// when it ended (the order failed, or the binding change voided its tickets). Stickiness is
	// decided against the roster round 0 binds. Until round 0 holds a ticket (a first ticket not
	// issued, or a restart with the draw stored but no round) it is decided again.
	fresh := o.draw == nil || st.Epoch == nil || st.Epoch.Number != draw.Epoch.Number || len(st.Rounds) == 0
	if stored, ok := roundsBinding(st); !ok || stored != bound {
		fresh = true
	}
	var stickyDec stickyDecision
	if fresh {
		if d.cfg.Dispatch.EnableNonblockingSticky {
			stickyDec = d.resolveSticky(o, session)
		} else {
			sticky, wait := d.stickySnapshot(o, session)
			if wait {
				if o.earlierWaitSince.IsZero() {
					o.earlierWaitSince = d.clock.Now()
				}
				o.parked = true
				return false, done{}
			}
			if !o.earlierWaitSince.IsZero() {
				o.timing.Add("wait_for_earlier_order", d.clock.Now().Sub(o.earlierWaitSince))
				o.earlierWaitSince = time.Time{}
			}
			stickyDec = stickyDecision{deterministic: sticky}
		}
	}
	root, _ := d.cfg.Handraises.LatestRoot()
	if root != nil && root.Root.GetServiceAuthorizationNonce() != d.cfg.Signer.Key().Nonce {
		// A cutover just made another key current; the registry signs the same leaves again
		// under it, and a root of the retired key cannot prove an order at or above the cutover.
		d.log.Info("order waits: the latest handraise root is not signed by the current service key yet",
			"session_id", st.SessionID, "order_sequence", st.Sequence, "root_nonce", root.Root.GetServiceAuthorizationNonce())
		o.parked = true
		return false, done{}
	}
	if !draw.Epoch.StakelessAdmission {
		roster, err := dispatchdraw.BuildRoster(d.cfg.ChainID, [32]byte(mustHex(st.TaskID)), root, draw.Pool, head, params.MaxRosterBytes)
		if err != nil {
			return false, d.fail(o, err)
		}
		if fresh {
			var ord *dispatchdraw.Order
			var prefs []string
			if d.cfg.Dispatch.EnablePrefixAffinity {
				prefs = d.affinityPreferences(ctx, o, draw.Pool, roster)
			}
			if stickyDec.preferredOp != "" {
				prefs = append(prefs, stickyDec.preferredOp)
			}
			stickySnap := stickyDec.deterministic
			prefs, stickySnap, hasBillingOrder := d.applyBillingPriorityPreferences(o, draw, roster, prefs, stickySnap, params.Sticky, esh)
			if d.cfg.Dispatch.EnablePrefixAffinity || stickyDec.preferredOp != "" || hasBillingOrder {
				ord, err = dispatchdraw.NewOrderWithPreferences(draw.Drawn, nil, roster, stickySnap, params.Sticky, esh, st.Sequence, prefs)
			} else {
				ord, err = dispatchdraw.NewOrder(draw.Drawn, roster, stickySnap, params.Sticky, esh, st.Sequence)
			}
			if err != nil {
				return false, d.fail(o, err)
			}
			anchor, run := ord.Sticky(0)
			st.Epoch = &epochState{
				Number: draw.Epoch.Number, ReferenceHeight: draw.Epoch.ReferenceHeight, SnapshotID: append([]byte(nil), draw.Epoch.SnapshotID[:]...),
				VRFOutput: append([]byte(nil), draw.VRF.Output[:]...), VRFProof: append([]byte(nil), draw.VRF.Proof...),
				WeightRuleVersion: draw.Epoch.WeightRuleVersion, StakelessAdmission: false,
			}
			st.Members, st.BondedCount = ord.Members, uint32(len(ord.Members))
			st.StickyApplied, st.StickyRank, st.StickyAnchor, st.StickyRun = ord.StickyApplied, 0, anchor, run
			st.Pass, st.Cursor, st.Skips, st.Rounds = 0, 0, 0, nil
			o.draw = ord
		}
		o.roster, o.rosterRound, o.rosterPass, o.rosterRoot = roster, nextRound(st), 0, root
		st.BoundChangeHeight, st.NewRound = bound, false
		return true, done{}
	}

	// Stakeless admission: build full availability roster once for stickiness, then open the first
	// non-empty pass roster from st.Pass..3 (1 = bonded with quota left, 2 = bonded with quota
	// exhausted, 3 = unbonded).
	if fresh {
		allRoster, err := dispatchdraw.BuildRoster(d.cfg.ChainID, [32]byte(mustHex(st.TaskID)), root, draw.Pool, head, params.MaxRosterBytes)
		if err != nil {
			return false, d.fail(o, err)
		}
		var ord *dispatchdraw.Order
		var prefs []string
		if d.cfg.Dispatch.EnablePrefixAffinity {
			prefs = d.affinityPreferences(ctx, o, draw.Pool, allRoster)
		}
		if stickyDec.preferredOp != "" {
			prefs = append(prefs, stickyDec.preferredOp)
		}
		stickySnap := stickyDec.deterministic
		prefs, stickySnap, hasBillingOrder := d.applyBillingPriorityPreferences(o, draw, allRoster, prefs, stickySnap, params.Sticky, esh)
		if d.cfg.Dispatch.EnablePrefixAffinity || stickyDec.preferredOp != "" || hasBillingOrder {
			ord, err = dispatchdraw.NewOrderWithPreferences(draw.Drawn, draw.Pool, allRoster, stickySnap, params.Sticky, esh, st.Sequence, prefs)
		} else {
			ord, err = dispatchdraw.NewOrderForPool(draw.Drawn, draw.Pool, allRoster, stickySnap, params.Sticky, esh, st.Sequence)
		}
		if err != nil {
			return false, d.fail(o, err)
		}
		anchor, run := ord.Sticky(ord.StickyRank)
		st.Epoch = &epochState{
			Number: draw.Epoch.Number, ReferenceHeight: draw.Epoch.ReferenceHeight, SnapshotID: append([]byte(nil), draw.Epoch.SnapshotID[:]...),
			VRFOutput: append([]byte(nil), draw.VRF.Output[:]...), VRFProof: append([]byte(nil), draw.VRF.Proof...),
			WeightRuleVersion: draw.Epoch.WeightRuleVersion, StakelessAdmission: true,
		}
		st.Members, st.BondedCount = ord.Members, uint32(draw.Pool.BondedCount())
		st.StickyApplied, st.StickyRank, st.StickyAnchor, st.StickyRun = ord.StickyApplied, ord.StickyRank, anchor, run
		st.Pass, st.Cursor, st.Skips, st.Rounds = 1, 0, 0, nil
		o.draw = ord
	}
	orderVal, orderValKnown := d.exactOrderValue(ctx, signedOrder)
	quotaVal := orderVal
	if d.cfg.Estimator != nil {
		quotaVal, _ = d.exactEstimatedOrderValue(ctx, signedOrder)
	}
	rankByOp := make(map[string]uint32, len(o.draw.Members))
	for i, m := range o.draw.Members {
		rankByOp[m.OperatorAddress] = uint32(i)
	}
	startPass := st.Pass
	if startPass == 0 {
		startPass = 1
	}
	var lastErr error
	for pass := startPass; pass <= 3; pass++ {
		cursor := st.Cursor
		if pass != st.Pass {
			cursor = 0
		}
		roster, err := dispatchdraw.BuildRosterFiltered(d.cfg.ChainID, [32]byte(mustHex(st.TaskID)), root, draw.Pool, head, params.MaxRosterBytes,
			func(m dispatch.RosterMember) bool {
				if _, ok := rankByOp[m.OperatorAddress]; !ok {
					return false
				}
				staked := draw.Pool.IsStaked(m.OperatorAddress)
				switch pass {
				case 1:
					if !staked {
						return false
					}
					if !orderValKnown {
						return true
					}
					if d.cfg.Liability != nil && !d.cfg.Liability.CanTakeOrder(ctx, m.OperatorAddress, true, orderVal) {
						return false
					}
					return !d.quotaExhausted(ctx, o, m.OperatorAddress, quotaVal)
				case 2:
					if !staked || !orderValKnown {
						return false
					}
					if d.cfg.Liability != nil && !d.cfg.Liability.CanTakeOrder(ctx, m.OperatorAddress, true, orderVal) {
						return false
					}
					return d.quotaExhausted(ctx, o, m.OperatorAddress, quotaVal)
				case 3:
					if staked {
						return false
					}
					if d.cfg.Liability != nil && !d.cfg.Liability.CanTakeOrder(ctx, m.OperatorAddress, false, orderVal) {
						return false
					}
					return true
				default:
					return false
				}
			},
		)
		if err != nil {
			if !errors.Is(err, dispatchdraw.ErrNoCapacity) {
				return false, d.fail(o, err)
			}
			lastErr = err
			continue
		}
		if _, ok := nextUntried(o.draw, roster, cursor, st); !ok {
			lastErr = fmt.Errorf("%w: no remaining candidates in pass %d", dispatchdraw.ErrNoCapacity, pass)
			continue
		}
		st.Pass, st.Cursor = pass, cursor
		o.roster, o.rosterRound, o.rosterPass, o.rosterRoot = roster, nextRound(st), pass, root
		st.BoundChangeHeight, st.NewRound = bound, false
		return true, done{}
	}
	if lastErr == nil {
		lastErr = dispatchdraw.ErrNoCapacity
	}
	return false, d.fail(o, lastErr)
}

// nextUntried finds the first candidate in roster at or after cursor whose rank has not yet been
// attempted in an earlier round or pass, keeping previously tried members present in the round's
// DispatchRosterV1.
func nextUntried(draw *dispatchdraw.Order, roster *dispatchdraw.Roster, cursor uint32, st *orderState) (dispatchdraw.Candidate, bool) {
	for {
		cand, ok := draw.Next(roster, cursor)
		if !ok {
			return dispatchdraw.Candidate{}, false
		}
		if !st.triedRank(cand.Rank) {
			return cand, true
		}
		cursor = cand.Rank + 1
	}
}

// headRefreshTimeout bounds one chain head read of readHeadLater.
const headRefreshTimeout = time.Second

// readHeadLater reads the chain head off the caller's goroutine for the orders waiting for their
// earliest_submit_height, and tries them again when the read raised the head. It runs with no
// order locked, so a slow chain holds up no block event and no decided order kicking them; one
// read at most is under way, and the session cache spaces the reads of all orders
// (inflight.HeadRefreshInterval). An order parked while a read is under way is tried again when
// that read raised the head, or at the next block event.
func (d *Dispatcher) readHeadLater() {
	r, ok := d.cfg.Sessions.(headRefresher)
	if !ok || !d.headReading.CompareAndSwap(false, true) {
		return
	}
	d.mu.Lock()
	if d.stopped {
		d.mu.Unlock()
		d.headReading.Store(false)
		return
	}
	d.wg.Add(1)
	d.mu.Unlock()
	run := func() {
		defer d.wg.Done()
		before := d.cfg.Sessions.Head()
		ctx, cancel := context.WithTimeout(context.Background(), headRefreshTimeout)
		head, err := r.RefreshHead(ctx)
		cancel()
		d.headReading.Store(false)
		if err != nil {
			d.log.Debug("chain head not read for the orders waiting for their earliest_submit_height", "err", err)
		}
		if head > before {
			d.kickESHWaiters()
		}
	}
	if d.cfg.Background != nil {
		d.cfg.Background(run)
		return
	}
	go run()
}

// roundsBinding is the bound_change_height the stored rounds' tickets commit: every round of an
// order belongs to one binding generation. False without a stored ticket, or one that does not
// decode.
func roundsBinding(st *orderState) (uint64, bool) {
	for _, r := range st.Rounds {
		for _, a := range r.Attempts {
			var ticket taskv1.DispatchTicketV1
			if proto.Unmarshal(a.Ticket, &ticket) != nil {
				return 0, false
			}
			return ticket.GetBoundChangeHeight(), true
		}
	}
	return 0, false
}

func nextRound(st *orderState) uint32 {
	if len(st.Rounds) == 0 {
		return 0
	}
	return st.Rounds[len(st.Rounds)-1].Number + 1
}

// cortexPending reports whether operator's pending key rotation takes effect at or below esh: its
// answer, signed with its current key, no longer proves an order recorded after its cutover, and
// the next key cannot sign before it. An unreadable key counts as pending, so no ticket goes to a
// Worker whose answer may not verify.
func (d *Dispatcher) cortexPending(ctx context.Context, operator string, esh uint64) bool {
	effective, err := d.cfg.Keys.CortexRotation(ctx, operator)
	if err != nil {
		d.log.Warn("Cortex key unreadable; its ticket times out unsent", "operator", operator, "err", err)
		return true
	}
	return effective != 0 && esh >= effective
}

// issue signs the ticket of cand, stores it and offers it. A member that cannot be reached now
// (no stream, or its key rotation takes effect at or below the order's earliest_submit_height)
// still gets its ticket, which times out at once: every roster member ranked before the winner
// must have an attempt. A rotation pending when the round's root was signed already kept the
// member out of the roster (a not-admitted leaf); this covers one registered since. It reports
// whether a ticket went out. Caller holds o.mu.
//
// The accept window is the candidate's: accept_deadline_ms is stamped after everything that does
// not need it (the reachability check with its chain read of the Cortex key, the round's roster),
// so only signing the ticket, storing the order's state with it and handing the offer to the
// stream come out of the window; the ticket times out at that deadline. The order's evidence goes
// to the group sync after the offer.
func (d *Dispatcher) issue(ctx context.Context, o *order, cand dispatchdraw.Candidate) (bool, error) {
	st := o.st
	issueAt := time.Now()
	operator := cand.Member.OperatorAddress
	rtt, measured := d.cfg.Streams.RTT(operator)
	rttMs := uint64(rtt / time.Millisecond)
	timeoutMs := d.cfg.Dispatch.AcceptTimeoutWaitMs(rttMs, measured)
	tierRTT := rttMs
	if !measured {
		tierRTT = ^uint64(0)
	}
	tier, _ := d.cfg.Dispatch.AcceptTimeoutTier(tierRTT)
	skip := ""
	var reservation offerKey
	reserved := false
	now := d.clock.Now()
	if o.waitsAt != "" && o.waitsAt != operator {
		// The order waited for another Worker and the walk moved on without offering to it (it left
		// the roster, or the rounds restarted): its place there would hold back the orders behind it.
		d.kickAll(d.offers.leave(o.waitsAt, o.key(), now))
	}
	o.waitsAt = ""
	switch {
	case d.billingPaused(o, operator):
		skip = opsmetrics.SkipWorkerPaused
	case d.v1Paused(o, operator):
		skip = SkipV1EnvPaused
	case !d.cfg.Streams.Connected(operator):
		skip = opsmetrics.SkipUnreachable
	}
	if skip == "" {
		// The offer gate (dispatch.max_offers_out_per_worker): an order that has to wait for this
		// candidate's offers out is put back, in arrival order, before the chain reads and the
		// quota a candidate costs, so a kick that does not let it through is cheap (D9 round-01
		// #11). One that waited dispatch.max_offer_gate_wait_ms passes the candidate over like an
		// unsent ticket and the walk goes on, or fails NO_CAPACITY (#2).
		if wait, w := d.offers.wait(operator, o.key(), now); wait {
			if !d.offers.waitedOut(w, now) {
				o.waitsAt = operator
				d.armGateWake(o, w, now)
				return false, errOfferDeferred
			}
			skip = opsmetrics.SkipOfferGateWait
		}
	}
	readCtx, endReads := ctx, func() {}
	if skip == "" && d.cfg.Preread != nil {
		// The chain reads of the checks below start together; the checks still run in their order,
		// so what refuses a member first, and how an unreadable answer counts, stays the same. A
		// refusal ends the reads the remaining checks would have used.
		order := o.signed.GetOrder()
		readCtx, endReads = d.cfg.Preread(ctx, OfferReads{Operator: operator, ModelID: order.GetModelId(),
			ProfileVersion: order.GetProfileVersion(), Stakeless: st.stakeless()})
	}
	defer endReads()
	switch {
	case skip != "":
	case d.cortexPending(readCtx, operator, o.signed.GetOrder().GetEarliestSubmitHeight()):
		skip = opsmetrics.SkipRotationPending
	default:
		// Last, so a member that is skipped anyway holds no quota. The hold covers the accept
		// window; an accept extends it until the entry is recorded.
		skip = d.quotaSkip(readCtx, o, operator, time.Duration(timeoutMs)*time.Millisecond+quotaOfferMargin)
		if skip != "" {
			break
		}
		// The Worker already has dispatch.max_offers_out_per_worker offers of this Builder to
		// answer: the order waits (parked) until one of them is answered or times out, and its
		// ticket is stamped then, so its accept window is not spent queued behind the others. The
		// quota held for this offer goes back meanwhile.
		r, ok, w := d.offers.reserve(operator, o.key(), now)
		if !ok {
			d.quotaRelease(st)
			o.waitsAt = operator
			d.armGateWake(o, w, now)
			return false, errOfferDeferred
		}
		reservation, reserved = r, true
	}
	endReads()
	if skip != "" {
		// Passed over for any reason: the order no longer waits for this candidate's gate.
		d.kickAll(d.offers.leave(operator, o.key(), now))
	}
	reachable := skip == ""
	sent := false
	defer func() {
		// A reservation whose offer did not go out is given back.
		if reserved && !sent {
			d.kickAll(d.offers.cancel(operator, reservation, d.clock.Now()))
		}
	}()
	var newRound *roundState
	if len(st.Rounds) == 0 || st.Rounds[len(st.Rounds)-1].Number != o.rosterRound {
		rosterRaw, err := marshal(o.roster.Msg)
		if err != nil {
			return false, err
		}
		newRound = &roundState{Number: o.rosterRound, Pass: o.rosterPass, EarliestSubmitHeight: o.signed.GetOrder().GetEarliestSubmitHeight(),
			RootDigest: append([]byte(nil), o.roster.RootDigest[:]...), Roster: rosterRaw}
	}
	var inlineInput []byte
	if reachable {
		// Loaded before stamping accept_deadline_ms so reading the local input store does not
		// consume any of the candidate's accept window.
		inlineInput = d.inlineOfferPayload(ctx, o, operator)
	}
	// The inline bytes are reserved in the stream hub's backlog bounds until the offer is stored
	// there; every way out before that gives the reservation back.
	releaseInline := func() {
		if hub, ok := d.cfg.Streams.(InlineStreams); ok && len(inlineInput) > 0 {
			hub.ReleaseInline(operator, len(inlineInput))
		}
		inlineInput = nil
	}
	now = d.clock.Now()
	deadlineMs := uint64(now.UnixMilli()) + timeoutMs
	ticket := d.ticket(o, cand, deadlineMs)
	raw, hash, err := signTicket(d.cfg.Signer.Key(), ticket)
	if err != nil {
		releaseInline()
		return false, err
	}
	if len(inlineInput) > 0 {
		// The offer must still fit the one frame bound of the stream with the stream's nonce and
		// cursor around it; an order too large for that goes without inline input.
		size := proto.Size(&nexusv1.DispatchOfferV1{Ticket: ticket, SignedOrder: o.signed, InlineInput: inlineInput})
		if size+inlineFrameOverhead > dispatch.MaxMessageBytes {
			releaseInline()
		}
	}
	prev := cloneState(st)
	if newRound != nil {
		st.Rounds = append(st.Rounds, *newRound)
	}
	round := &st.Rounds[len(st.Rounds)-1]
	currentHandraise, _ := d.cfg.Handraises.Current(operator)
	var hadFree bool
	var slotIssued, slotNonce uint64
	if reachable {
		hadFree, slotIssued, slotNonce = d.slots.tryDispatch(operator, currentHandraise, hash, time.UnixMilli(int64(deadlineMs)), now)
	}
	a := attemptState{
		Ticket: raw, Hash: append([]byte(nil), hash[:]...), Rank: cand.Rank, Operator: operator,
		DeadlineMs: deadlineMs, Tier: tier, WaitMs: uint32(timeoutMs),
		HadFreeSlot: &hadFree, SlotIssued: slotIssued, SlotNonce: slotNonce, Sent: reachable,
		InlineInput: len(inlineInput) > 0,
	}
	if !reachable {
		a.Outcome = outcomeTimeout
		a.Skip = skip
		st.Skips++
	}
	round.Attempts = append(round.Attempts, a)
	st.Cursor = cand.Rank + 1
	// The ticket of a reachable member is stored without waiting for the disk: the stream hub
	// stores the offer with a synced write before the offer can leave the process, which makes
	// the ticket durable first (kv.WriteDeferred). A crash before that loses a ticket nobody saw,
	// and the restart offers the candidate a new one. A ticket timed out unsent goes to the group
	// sync at once, so it is stored synced.
	save := saveState
	if reachable {
		save = saveStateDeferred
	}
	o.timing.Since("offer_prepare", issueAt)
	storeAt := time.Now()
	err = save(d.cfg.Store, st)
	o.timing.Since("ticket_store", storeAt)
	if err != nil {
		if reachable {
			d.slots.settle(operator, hash[:], false)
		}
		releaseInline()
		*st = *prev
		return false, err
	}
	d.indexTicket(o, hash)
	o.ticketAt = now
	if !reachable {
		d.syncOrder(st)
		d.cfg.Metrics.Inc(opsmetrics.CounterSkips, skip)
		d.cfg.Metrics.WorkerOutcome(operator, tier, opsmetrics.OutcomeUnsent)
		message := "dispatch member unreachable; ticket timed out unsent"
		if skip != opsmetrics.SkipUnreachable {
			// The member is connected: a rule kept the order from it, which reason names.
			message = "dispatch member not offered the order; ticket timed out unsent"
		}
		d.log.Info(message, "session_id", st.SessionID, "order_sequence", st.Sequence, "rank", cand.Rank, "operator", operator, "reason", skip)
		return false, nil
	}
	offer := &nexusv1.DispatchOfferV1{Ticket: ticket, SignedOrder: o.signed, InlineInput: inlineInput}
	frames := []*nexusv1.DispatchStreamFrameV1{{Message: &nexusv1.DispatchStreamFrameV1_Offer{Offer: offer}}}
	if notice := rootNotice(o, operator); notice != nil {
		frames = append([]*nexusv1.DispatchStreamFrameV1{notice}, frames...)
	}
	sendAt := time.Now()
	err = d.cfg.Streams.SendBatch(ctx, operator, frames)
	o.timing.Since("offer_send", sendAt)
	if err != nil {
		d.log.Info("dispatch offer not sent; ticket timed out", "session_id", st.SessionID, "order_sequence", st.Sequence, "operator", operator, "err", err)
		a := &round.Attempts[len(round.Attempts)-1]
		a.Sent = false
		releaseInline()
		d.slots.settle(operator, a.Hash, false)
		d.timeoutLocked(o, a, false)
		return false, nil
	}
	if reserved {
		sent = true
		d.offers.commit(operator, reservation, hash, time.UnixMilli(int64(deadlineMs)))
	}
	o.offers++
	// The ticket times out at its deadline, not a full window after the offer was queued.
	now = d.clock.Now()
	d.armTimer(o, hash, time.UnixMilli(int64(deadlineMs)).Sub(now))
	if d.log.Enabled(ctx, slog.LevelDebug) {
		// Hot-path timing: when the offer was handed to the stream, and how much of its window
		// was already gone (signing, the synced store of the stream message, waiting for the
		// operator's send lock).
		d.log.Debug("dispatch offer queued", "session_id", st.SessionID, "order_sequence", st.Sequence, "task_id", st.TaskID,
			"operator", operator, "inline", len(inlineInput) > 0, "left_ms", int64(deadlineMs)-now.UnixMilli())
	}
	d.syncOrder(st)
	return true, nil
}

// armGateWake kicks the order when its wait at an offer gate reaches the bound, so it is passed
// over then even with no answer or block to kick it. Armed once per wait. Caller holds o.mu.
func (d *Dispatcher) armGateWake(o *order, w gateWait, now time.Time) {
	if !w.queued || d.offers.maxWait <= 0 {
		return
	}
	key := o.key()
	d.clock.AfterFunc(max(w.since.Add(d.offers.maxWait).Sub(now), 0), func() { d.kick(key) })
}

// inlineFrameOverhead is the room kept in a stream frame around an inline offer: the frame's
// 32-byte nonce, its cursor and the field tags and lengths.
const inlineFrameOverhead = 128

// inlineOfferPayload is the order's input to send inline in operator's offer, or nil when the
// Worker reads it after its accept as before. The input goes inline only when every condition
// holds:
//   - dispatch.inline_input_max_bytes is set (0, the default, sends none);
//   - the order's input is text (TEXT_GENERATION or CHAT): image, video, speech and multimodal
//     inputs keep the offer-stage and post-accept reads;
//   - operator's stream declared it decodes inline_input (a Cortex built before the field
//     refuses, in its strict decoder, every offer that carries it) and the input is within what it
//     declared, this Builder's bound and the protocol ceiling;
//   - the stream hub's inline backlog bounds have room (ReserveInline).
//
// The input is read from the store and verified for each offer that carries it, before the
// ticket's accept deadline is stamped; the order keeps no copy, so the inline input this process
// holds is what the stream hub holds, which is bounded in bytes. A non-nil result holds a hub
// reservation of its length. Caller holds o.mu.
func (d *Dispatcher) inlineOfferPayload(ctx context.Context, o *order, operator string) []byte {
	limit := d.cfg.Dispatch.InlineInputMaxBytes
	hub, ok := d.cfg.Streams.(InlineStreams)
	order := o.signed.GetOrder()
	size := order.GetInputSizeBytes()
	if limit == 0 || !ok || d.cfg.Inputs == nil || size == 0 || size > limit || size > dispatch.MaxInlineInputBytes ||
		!dispatch.InlineInputTaskType(uint32(order.GetTaskType())) {
		return nil
	}
	if declared := hub.InlineInputMax(operator); size > declared {
		return nil
	}
	if !hub.ReserveInline(operator, int(size)) {
		d.log.Info("inline offer input withheld: the stream's inline backlog is full; the Worker reads the input after its accept",
			"session_id", o.st.SessionID, "order_sequence", o.st.Sequence, "operator", operator, "input_size_bytes", size)
		return nil
	}
	input := d.loadInlineInput(ctx, o, size)
	if input == nil {
		hub.ReleaseInline(operator, int(size))
	}
	return input
}

// PreparedInputs is the optional side of the dispatcher's input source that opens an INPUT
// OpenTask has prepared (synced, hash-checked) but not marked READY yet.
type PreparedInputs interface {
	OpenPreparedInput(ctx context.Context, sessionID, taskID, taskHash string, inputHash []byte) (io.ReadCloser, uint64, error)
}

// loadInlineInput reads the order's input of size bytes and checks it against the order's
// input_hash; nil when it cannot be read or does not match. Caller holds o.mu.
func (d *Dispatcher) loadInlineInput(ctx context.Context, o *order, size uint64) []byte {
	rc, stored, err := d.cfg.Inputs.OpenInput(ctx, o.st.SessionID, o.st.TaskID, o.st.TaskHash)
	if err != nil {
		// OpenTask hands the order over before it marks the input READY, so the first offer of a
		// fast walk can run ahead of the INPUT index (not found); the prepared bytes are already
		// on disk under the order's full key. What is read either way is checked against the
		// order's input_hash below.
		if prepared, ok := d.cfg.Inputs.(PreparedInputs); ok {
			if prc, pstored, perr := prepared.OpenPreparedInput(ctx, o.st.SessionID, o.st.TaskID, o.st.TaskHash, o.signed.GetOrder().GetInputHash()); perr == nil {
				rc, stored, err = prc, pstored, nil
			}
		}
	}
	if err != nil {
		d.log.Warn("inline dispatch input open failed; falling back to post-accept input fetch",
			"session_id", o.st.SessionID, "order_sequence", o.st.Sequence, "err", err)
		return nil
	}
	defer rc.Close()
	if stored != size {
		return nil
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(rc, buf); err != nil {
		d.log.Warn("inline dispatch input read failed; falling back to post-accept input fetch",
			"session_id", o.st.SessionID, "order_sequence", o.st.Sequence, "err", err)
		return nil
	}
	if err := dispatch.VerifyInlineOfferInput(buf, size, o.signed.GetOrder().GetInputHash()); err != nil {
		d.log.Warn("inline dispatch input verification failed; falling back to post-accept input fetch",
			"session_id", o.st.SessionID, "order_sequence", o.st.Sequence, "err", err)
		return nil
	}
	return buf
}

// rootNotice is the handraise root notice of the root the round's roster was built from, with
// operator's own inclusion proof, or nil when this run does not hold that root or operator has no
// leaf in it.
//
// A Cortex drops a ticket whose handraise_root_digest names a root it does not hold. The root loop
// publishes a new root as the latest one before it has pushed its notice to every stream, so a
// round opened in between binds a root the target has not been sent yet, and the offer could
// reach the target ahead of the root's notice. Sending the notice in the offer's own batch, ahead
// of it, delivers the root first whatever the root loop's progress; a Cortex that already holds
// the root takes the copy as a replay.
func rootNotice(o *order, operator string) *nexusv1.DispatchStreamFrameV1 {
	if o.rosterRoot == nil || o.roster == nil || o.rosterRoot.Digest != o.roster.RootDigest {
		return nil
	}
	notice, ok := o.rosterRoot.Notice(operator)
	if !ok {
		return nil
	}
	return &nexusv1.DispatchStreamFrameV1{Message: &nexusv1.DispatchStreamFrameV1_HandraiseRoot{HandraiseRoot: notice}}
}

// ticket is the unsigned DispatchTicketV1 of cand. Every field but rank, target, deadline and the
// sticky commitments is shared by all tickets of the order in its epoch and round.
func (d *Dispatcher) ticket(o *order, cand dispatchdraw.Candidate, deadlineMs uint64) *taskv1.DispatchTicketV1 {
	st, signedOrder := o.st, o.signed.GetOrder()
	return &taskv1.DispatchTicketV1{
		SchemaVersion:           schemaVersion,
		ChainId:                 d.cfg.ChainID,
		TaskId:                  mustHex(st.TaskID),
		TaskHash:                mustHex(st.TaskHash),
		SessionId:               append([]byte(nil), signedOrder.GetSessionId()...),
		OrderSequence:           st.Sequence,
		BuilderAddress:          d.cfg.Builder,
		ReferenceHeight:         st.Epoch.ReferenceHeight,
		CandidatePoolSnapshotId: append([]byte(nil), st.Epoch.SnapshotID...),
		VrfEpoch:                st.Epoch.Number,
		VrfOutput:               append([]byte(nil), st.Epoch.VRFOutput...),
		VrfProof:                append([]byte(nil), st.Epoch.VRFProof...),
		RandomnessScheme:        taskv1.DispatchRandomnessSchemeV1_DISPATCH_RANDOMNESS_SCHEME_V1_BUILDER_VRF,
		RosterHash:              append([]byte(nil), o.roster.Hash[:]...),
		HandraiseRootDigest:     append([]byte(nil), o.roster.RootDigest[:]...),
		DispatchRound:           o.rosterRound,
		Rank:                    cand.Rank,
		Target:                  memberRef(st.Epoch.SnapshotID, cand.Member),
		AcceptDeadlineMs:        deadlineMs,
		InputHash:               append([]byte(nil), signedOrder.GetInputHash()...),
		BoundChangeHeight:       st.BoundChangeHeight,
		StickyAnchorSequence:    cand.StickyAnchorSequence,
		StickyRunCount:          cand.StickyRunCount,
	}
}

// UplinkBacklogs is the optional side of the stream hub that reports frames received from an
// operator and not yet handled.
type UplinkBacklogs interface {
	UplinkBacklog(operator string) int64
}

// acceptTimerGraceMs is how long past an accept deadline the ticket timer waits while the
// Worker's stream still holds unhandled frames, and acceptTimerRecheck how often it looks. An
// accept handled within the grace is still judged by when it arrived (HandleDispatchAccept).
const (
	acceptTimerGraceMs = 200
	acceptTimerRecheck = 5 * time.Millisecond
)

func (d *Dispatcher) armTimer(o *order, hash [32]byte, after time.Duration) {
	if o.timer != nil {
		o.timer.Stop()
	}
	key := o.key()
	o.timer = d.clock.AfterFunc(max(after, 0), func() { d.onTimeout(key, hash) })
}

// onTimeout ends a ticket still out at its accept deadline and walks on.
func (d *Dispatcher) onTimeout(key string, hash [32]byte) {
	d.mu.Lock()
	stopped := d.stopped
	d.mu.Unlock()
	o := d.get(key)
	if o == nil || stopped {
		return
	}
	o.mu.Lock()
	a := o.st.pending()
	if a == nil || string(a.Hash) != string(hash[:]) {
		o.mu.Unlock()
		return
	}
	if now := uint64(d.clock.Now().UnixMilli()); now < a.DeadlineMs {
		d.armTimer(o, hash, time.Duration(a.DeadlineMs-now)*time.Millisecond)
		o.mu.Unlock()
		return
	} else if b, ok := d.cfg.Streams.(UplinkBacklogs); ok && now < a.DeadlineMs+acceptTimerGraceMs && b.UplinkBacklog(a.Operator) > 0 {
		// The Worker's stream still has frames received and not yet handled: its accept may be
		// among them, having arrived in time. Look again shortly; HandleDispatchAccept judges it by
		// its arrival time. The grace only delays the ticket's timeout, never accepts a late answer.
		d.armTimer(o, hash, acceptTimerRecheck)
		o.mu.Unlock()
		return
	}
	d.log.Info("dispatch ticket timed out", append([]any{"session_id", o.st.SessionID, "order_sequence", o.st.Sequence,
		"operator", a.Operator}, d.answerTiming(o, a, true)...)...)
	d.timeoutLocked(o, a, true)
	out := d.step(context.Background(), o)
	o.mu.Unlock()
	d.finish(context.Background(), out)
}

// timeoutLocked marks a ticket TIMEOUT. A ticket the Worker received counts in its reject-rate
// denominator as not rejected; one that was never sent is an unreachable skip. Caller holds o.mu.
func (d *Dispatcher) timeoutLocked(o *order, a *attemptState, received bool) {
	a.Outcome = outcomeTimeout
	o.st.Skips++
	if err := d.save(o.st); err != nil {
		d.log.Error("ticket timeout not written", "session_id", o.st.SessionID, "order_sequence", o.st.Sequence, "err", err)
	}
	if received {
		d.slots.settle(a.Operator, a.Hash, false)
		d.releaseOffer(a.Operator, a.Hash)
		d.cfg.Metrics.Inc(opsmetrics.CounterSkips, opsmetrics.SkipTimeout)
		d.recordOutcome(o, a, opsmetrics.OutcomeTimeout)
		return
	}
	d.cfg.Metrics.Inc(opsmetrics.CounterSkips, opsmetrics.SkipUnreachable)
	d.cfg.Metrics.WorkerOutcome(a.Operator, a.Tier, opsmetrics.OutcomeUnsent)
}

// answerTiming is the timing of an answer to a ticket (or of its timeout) for the log, so the
// accept windows can be sized from what Workers actually take: left_ms is how much of the
// ticket's accept window was left (negative once past its deadline), and rtt_ms the Worker's
// measured RTT now. For the ticket out (current), answer_ms is how long after its issue the
// answer came and window_ms the window it was given; both are left out when the issue time is
// not known, for a ticket issued before a restart. Caller holds o.mu.
func (d *Dispatcher) answerTiming(o *order, a *attemptState, current bool) []any {
	now := d.clock.Now()
	attrs := []any{"rank", a.Rank, "tier", a.Tier, "left_ms", int64(a.DeadlineMs) - now.UnixMilli()}
	if current && !o.ticketAt.IsZero() {
		attrs = append(attrs, "answer_ms", now.Sub(o.ticketAt).Milliseconds(), "window_ms", int64(a.DeadlineMs)-o.ticketAt.UnixMilli())
	}
	if rtt, ok := d.cfg.Streams.RTT(a.Operator); ok {
		attrs = append(attrs, "rtt_ms", rtt.Milliseconds())
	}
	return attrs
}

// recordOutcome feeds the Worker's reject rate and its statistics with a ticket it received:
// every such ticket counts, and only a signed reject while it advertised a free slot
// (OutcomeRejected) is a reject. Under weight rule 2, local reject-rate suspension is disabled
// because on-chain performance counters drive weight and hard-blocking.
func (d *Dispatcher) recordOutcome(o *order, a *attemptState, outcome opsmetrics.Outcome) {
	d.cfg.Metrics.WorkerOutcome(a.Operator, a.Tier, outcome)
	if o != nil && o.st.weightRule2() {
		return
	}
	if err := d.cfg.Handraises.RecordOutcome(a.Operator, d.cfg.Sessions.Head(), outcome == opsmetrics.OutcomeRejected); err != nil {
		d.log.Warn("reject-rate outcome not recorded", "operator", a.Operator, "err", err)
	}
}

// recordReject feeds one reject of operator into its reject rate, on the order's weight rule: an
// input refusal another Worker's accept did not corroborate.
func (d *Dispatcher) recordReject(o *order, operator string) {
	d.cfg.Metrics.Inc(opsmetrics.CounterInputRefusalsCharged, "uncorroborated")
	if o != nil && o.st.weightRule2() {
		return
	}
	if err := d.cfg.Handraises.RecordOutcome(operator, d.cfg.Sessions.Head(), true); err != nil {
		d.log.Warn("reject-rate outcome not recorded", "operator", operator, "err", err)
	}
}

// orderLeft counts a dispatch attempt of an order that ended, accepted or failed, with the tickets
// it took so far: a retry of a failed sequence (an SDK resend) is counted again, with its earlier
// tickets.
func (d *Dispatcher) orderLeft(st *orderState, outcome string) {
	if d.cfg.Metrics == nil {
		return
	}
	tickets := 0
	for _, r := range st.Rounds {
		tickets += len(r.Attempts)
	}
	label := strconv.Itoa(tickets)
	if tickets > 9 {
		label = "10+"
	}
	d.cfg.Metrics.Inc(opsmetrics.CounterTicketsPerOrder, label)
	d.cfg.Metrics.Inc(opsmetrics.CounterOrders, outcome)
}

// walkExhausted is the NO_CAPACITY error of an order whose walk passed max_skips or its last
// member: an *dispatchdraw.EpochExhaustedError naming the next epoch's first height, or a plain
// ErrNoCapacity when the order holds no epoch.
func (d *Dispatcher) walkExhausted(ctx context.Context, st *orderState, reason string) error {
	if st.Epoch == nil {
		return fmt.Errorf("%w: %s", dispatchdraw.ErrNoCapacity, reason)
	}
	return d.epochExhausted(ctx, st.SessionID, st.Sequence, st.Epoch.Number, reason)
}

// fail ends the order without a winner. The sequence is not used; its ledger entry fails, so a
// resend is a retry. Caller holds o.mu.
func (d *Dispatcher) fail(o *order, reason error) done {
	st := o.st
	d.releasePendingOffer(o)
	// An order that fails while it waits at an offer gate leaves the queue at once: left there it
	// would hold back the orders behind it, with the Worker idle, until it is pruned.
	d.kickAll(d.offers.forget(o.key(), d.clock.Now()))
	o.waitsAt = ""
	if o.timer != nil {
		o.timer.Stop()
	}
	st.Phase, st.FailReason = phaseFailed, reason.Error()
	o.parked = false
	// Held input refusals count only against an order another Worker accepted; one that fails,
	// at the refusal limit or otherwise, charges none of them.
	st.takeHeldRefusers()
	d.quotaRelease(st)
	if err := d.saveWithEvidence(st); err != nil {
		d.log.Error("failed dispatch not written", "session_id", st.SessionID, "order_sequence", st.Sequence, "err", err)
	}
	if err := d.cfg.Ledger.MarkFailed(st.SessionID, st.Sequence); err != nil && !errors.Is(err, inflight.ErrUnknownOrder) {
		d.log.Error("failed dispatch not written to the ledger", "session_id", st.SessionID, "order_sequence", st.Sequence, "err", err)
	}
	d.orderLeft(st, "failed")
	d.log.Info("dispatch failed", "session_id", st.SessionID, "order_sequence", st.Sequence, "reason", reason)
	return done{failed: reason, session: st.SessionID, sequence: st.Sequence, taskID: st.TaskID}
}

// onBound applies a binding change of a session. Bound to another Builder, its orders fail; bound
// here at a new bound_change_height, the tickets of the current round, out or accepted but not
// recorded, are VOIDED and stored as the evidence of the generation that ended, and the order
// restarts from round 0 committing the new height.
func (d *Dispatcher) onBound(ctx context.Context, sessionID, builder string, boundChangeHeight uint64) {
	for _, o := range d.sessionOrders(sessionID) {
		o.mu.Lock()
		st := o.st
		// bound_change_height only grows: an event of this Builder at or below the order's height is
		// a replay or out of order, and voids nothing.
		if st.Phase == phaseFailed || builder == d.cfg.Builder && st.BoundChangeHeight >= boundChangeHeight {
			o.mu.Unlock()
			continue
		}
		if builder == d.cfg.Builder && len(st.Rounds) == 0 && st.Phase == phaseDispatching {
			// No ticket yet: nothing to void, but the first ticket must commit the new height even
			// if the session state read lags behind this event.
			st.BoundChangeHeight = max(st.BoundChangeHeight, boundChangeHeight)
			if err := saveState(d.cfg.Store, st); err != nil {
				d.log.Error("binding change not written", "session_id", st.SessionID, "order_sequence", st.Sequence, "err", err)
			}
			o.mu.Unlock()
			continue
		}
		var out done
		out.session, out.sequence, out.taskID = st.SessionID, st.Sequence, st.TaskID
		if builder != d.cfg.Builder {
			d.voidGeneration(ctx, o)
			failed := d.fail(o, fmt.Errorf("%w: bound to %s", ErrBoundElsewhere, builder))
			out.failed = failed.failed
		} else {
			if err := d.endGeneration(ctx, o, boundChangeHeight); err != nil {
				d.log.Error("voided tickets not written", "session_id", st.SessionID, "order_sequence", st.Sequence, "err", err)
			}
			d.log.Info("binding changed; tickets voided, rounds restart", "session_id", st.SessionID, "order_sequence", st.Sequence, "bound_change_height", boundChangeHeight)
			stepOut := d.step(ctx, o)
			out.accepted, out.failed, out.readHead = stepOut.accepted, stepOut.failed, stepOut.readHead
		}
		o.mu.Unlock()
		d.finish(ctx, out)
	}
}

// voidGeneration voids the undecided tickets of the order's binding generation: the ticket out,
// and an accepted, unrecorded winner, which is withdrawn from the Recorder and the attempt book.
// Caller holds o.mu.
func (d *Dispatcher) voidGeneration(ctx context.Context, o *order) {
	st := o.st
	d.quotaRelease(st)
	if a := st.pending(); a != nil {
		d.releasePendingOffer(o)
		a.Outcome = outcomeVoided
		if o.timer != nil {
			o.timer.Stop()
		}
	}
	if w := st.winner(); w != nil && st.Phase == phaseAccepted {
		// Withdrawn before anything of the new state is written: after a crash in between the
		// Recorder must not still send an entry the stored state no longer stands behind.
		d.cfg.Recorder.Withdraw(ctx, st.SessionID, st.Sequence, [32]byte(w.Hash))
		d.cfg.Attempts.Voided(st.TaskID, [32]byte(w.Hash))
		w.Outcome = outcomeVoided
		st.Phase, st.Accept, st.AcceptDigest, st.Record = phaseDispatching, nil, nil, nil
		if err := d.cfg.Ledger.MarkDispatching(st.SessionID, st.Sequence); err != nil {
			d.log.Error("voided accept not written to the ledger", "session_id", st.SessionID, "order_sequence", st.Sequence, "err", err)
		}
	}
}

// endGeneration ends the order's binding generation at a new bound_change_height of this
// Builder: its undecided tickets are voided and it is stored, and handed to the group sync, as
// evidence (with a record without a winner) together with the new height, so the restart from
// round 0 that follows loses none of its tickets. The new height is taken now, not only when the
// order restarts: the next step (and one after a restart) judges the record deadline with it.
// Caller holds o.mu.
func (d *Dispatcher) endGeneration(ctx context.Context, o *order, boundChangeHeight uint64) error {
	d.voidGeneration(ctx, o)
	st := o.st
	st.NewRound, st.BoundChangeHeight = true, max(st.BoundChangeHeight, boundChangeHeight)
	return d.saveWithEvidence(st)
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}
