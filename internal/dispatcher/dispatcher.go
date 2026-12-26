// Package dispatcher is the direct dispatch state machine of a Builder.
//
// For every order the in-flight precheck admitted (its earliest_submit_height at most one block
// above the local chain head), the dispatcher at once draws the order's complete Worker order with
// the Builder VRF, builds the first round's roster from the latest signed handraise root and decides
// session stickiness once. It then walks the order: for each member of the round's roster, in rank
// order, it signs one DispatchTicketV1 and offers it with the signed order on that Cortex's
// dispatch stream, one ticket at a time. A verified reject or the ticket's accept deadline moves
// to the next member; the first valid accept ends the walk. The accepted order's DispatchRecordV1
// is signed and the dispatch entry handed to the Recorder.
//
// Rejects and timeouts count against max_skips; past it the order fails as NO_CAPACITY without
// using its sequence. A retry of a failed sequence in the same epoch is a new round that binds the
// latest root and continues the order where it stopped; one whose earlier attempts already used up
// the order's members or max_skips is refused before its input is stored, naming the first height
// of the next epoch, from which a re-signed retry is drawn afresh. A change of the session's
// bound_change_height voids the tickets of the current round, accepted or not, and starts a new
// round. While this Builder's own service key rotation is pending no ticket is issued.
//
// Every ticket is persisted as the exact signed bytes before it is offered, with the round, cursor,
// skip count, the rejects and the accept received, so a restart resumes an order without signing
// different bytes for a ticket that may be out.
package dispatcher

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
	"github.com/TrueOpen/nexus/internal/dispatchevidence"
	"github.com/TrueOpen/nexus/internal/dispatchstream"
	"github.com/TrueOpen/nexus/internal/handraise"
	"github.com/TrueOpen/nexus/internal/inflight"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/stagetiming"
	"github.com/TrueOpen/nexus/internal/types"
	"github.com/TrueOpen/nexus/internal/workerquota"
)

var (
	// ErrDispatchUnavailable refuses new orders on a Builder that cannot run them to the end: no
	// direct dispatch configured.
	ErrDispatchUnavailable = errors.New("NEXUS_INGRESS_DISPATCH_UNAVAILABLE")
	// ErrNotReserved refuses an order the in-flight precheck did not reserve for dispatch.
	ErrNotReserved = errors.New("order is not reserved for dispatch")
	// ErrTicketClosed refuses an accept that came after its ticket's accept deadline, or for a
	// ticket that is no longer out (answered, timed out or voided). It is not recorded and gives
	// the Worker no claim.
	ErrTicketClosed = errors.New("DISPATCH_TICKET_CLOSED")
	// ErrUnknownTicket refuses an answer to a ticket this Builder does not hold.
	ErrUnknownTicket = errors.New("unknown dispatch ticket")
	// ErrAnswerInvalid refuses an answer whose task, order version or member is not its ticket's.
	ErrAnswerInvalid = errors.New("dispatch answer does not match its ticket")
	// ErrInputRefused refuses an input request that does not name the accept this Builder holds.
	ErrInputRefused = errors.New("dispatch input request refused")
	// ErrInputRefusedByWorkers fails an order whose input the Workers of
	// dispatch.input_refusal_limit distinct operators read at the offer stage and refused
	// INVALID_TICKET: their input rules and this Builder's disagree, so no Worker would serve it.
	// Nothing reaches the chain and nothing is charged.
	ErrInputRefusedByWorkers = errors.New("order input refused by the Workers that read it")
	// ErrRecordDeadline fails an order that could not be dispatched before its record deadline.
	ErrRecordDeadline = errors.New("record deadline passed before a Worker accepted")
	// ErrBoundElsewhere fails the orders of a session the chain bound to another Builder.
	ErrBoundElsewhere = errors.New("NEXUS_INGRESS_SESSION_BOUND_ELSEWHERE")
	// ErrRecordRejected fails the orders of a session from a sequence whose dispatch entry the
	// chain refused or did not record by its deadline: none of them can be recorded before it.
	ErrRecordRejected = errors.New("RECORD_REJECTED")
	// ErrCompensationBelowMin is the Keys gate while this Builder's compensation account is below
	// builder_compensation_account_min_balance: the chain refuses every record it sends, so no new
	// order is taken and no ticket issued.
	ErrCompensationBelowMin = errors.New("builder compensation account below its minimum balance")
	// ErrDraining refuses new orders and tickets while this Builder drains before a service key
	// rotation; it comes wrapped in dispatchdraw.ErrNoCapacity, like a pending rotation.
	ErrDraining = errors.New("Builder is draining: no new work is taken")
	// ErrCompensationUnread is the Keys gate until this Builder's compensation account was read
	// once: no ticket is issued on an account that may be below the minimum.
	ErrCompensationUnread = errors.New("builder compensation account not read yet")
)

// Params are the chain parameters the walk reads.
type Params struct {
	// MaxSkips bounds the REJECTED plus TIMEOUT attempts of a recordable order (max_skips).
	MaxSkips uint32
	Sticky   dispatchdraw.StickyParams
	// MaxRosterBytes is max_dispatch_roster_bytes.
	MaxRosterBytes uint64
	// MaxDrawAttempts is max_weighted_draw_attempts_per_selection.
	MaxDrawAttempts uint32
}

// ParamsFromChain takes the walk's params from task params dispatch and weights.
func ParamsFromChain(dispatch *taskv1.DispatchParamsV1, weights *taskv1.CandidateWeightParamsV1) (Params, error) {
	p := Params{
		MaxSkips:        dispatch.GetMaxSkips(),
		Sticky:          dispatchdraw.StickyParams{MaxOrders: dispatch.GetStickyMaxOrders(), WindowBlocks: dispatch.GetStickyWindowBlocks()},
		MaxRosterBytes:  dispatch.GetMaxDispatchRosterBytes(),
		MaxDrawAttempts: weights.GetMaxWeightedDrawAttemptsPerSelection(),
	}
	if p.MaxRosterBytes == 0 || p.MaxDrawAttempts == 0 {
		return Params{}, fmt.Errorf("dispatch params: max_dispatch_roster_bytes %d and max_weighted_draw_attempts_per_selection %d must be set",
			p.MaxRosterBytes, p.MaxDrawAttempts)
	}
	return p, nil
}

// Streams is the Cortex stream hub the dispatcher offers tickets and input through.
type Streams interface {
	// Send stores the message with a synced write of the dispatcher's store before it returns and
	// before the message can leave the process; the ticket of an offer relies on it.
	Send(ctx context.Context, operator string, frame *nexusv1.DispatchStreamFrameV1) error
	// SendBatch is Send for several messages, in order, stored in one synced write.
	SendBatch(ctx context.Context, operator string, frames []*nexusv1.DispatchStreamFrameV1) error
	Connected(operator string) bool
	RTT(operator string) (time.Duration, bool)
}

// InlineStreams is the part of the stream hub that negotiates inline offer input
// (dispatchstream.Hub implements it). A Streams without it never gets inline input.
type InlineStreams interface {
	// InlineInputMax is the largest DispatchOfferV1.inline_input operator's current stream
	// declared it decodes; 0 when it declared none (a Cortex built before the field).
	InlineInputMax(operator string) uint64
	// ReserveInline reserves n bytes of the operator's and the hub's inline backlog bounds for an
	// offer about to be sent; false sends the offer without inline input. SendBatch takes the
	// reservation over; ReleaseInline gives back one that was not sent.
	ReserveInline(operator string, n int) bool
	ReleaseInline(operator string, n int)
}

var _ InlineStreams = (*dispatchstream.Hub)(nil)

// Quota is the Worker quota ledger (workerquota.Ledger).
type Quota interface {
	// Admit decides whether the order may be offered to operator and, if so, holds value for it.
	Admit(ctx context.Context, operator, orderKey string, value uint64, hold time.Duration) workerquota.Decision
	Extend(orderKey string, hold time.Duration)
	Release(orderKey string)
	Settle(orderKey string)
}

// BondFloor answers whether a Worker's effective bond is below the chain's Worker bond floor of a
// Profile's resource tier. known is false when the chain could not be read: the member then gets
// no ticket (the rules fail closed).
type BondFloor interface {
	BelowFloor(ctx context.Context, operator string, modelID []byte, profileVersion uint32) (below, known bool, bond, floor uint64)
}

// BondMultiple answers the chain's worker_bond_order_value_multiple rule: a Worker takes an order
// only while its bond in force is at least the multiple times the order's value. A multiple of 0
// is no rule (known, not below). known is false when the chain could not be read: the member then
// gets no ticket (the rules fail closed).
type BondMultiple interface {
	BelowMultiple(ctx context.Context, operator string, orderValue uint64) (below, known bool, bond, required uint64)
}

// LiabilityFilter checks pre-dispatch on-chain liability availability under stakeless admission:
// bonded candidates must have available_bond >= max(min_task_liability, ceil(order_value *
// task_liability_order_coverage_bps / 10000)); unbonded candidates must have
// active_task_liability_count < unstaked_inflight_cap. Unknown/unreadable chain state returns true
// so transient query failures never stall dispatch.
type LiabilityFilter interface {
	CanTakeOrder(ctx context.Context, operator string, staked bool, orderValue uint64) bool
}

// Pricing reads PricingProfile.verify_ratio_bps of a Profile version.
type Pricing interface {
	VerifyRatioBps(ctx context.Context, modelID []byte, profileVersion uint32) (uint32, error)
}

// TokenEstimator estimates reasonable output token counts for in-memory Worker quota pre-reservation
// and records actual output token completions for adaptive rolling estimation.
type TokenEstimator interface {
	EstimateOutputTokens(modelID string, profileVersion uint32, taskType sharedv1.TaskType, maxOutputTokens uint64) uint64
	ObserveCompletion(modelID string, profileVersion uint32, taskType sharedv1.TaskType, actualTokens uint64)
}

// BillingDemoter queries per-(model, worker) V1 C6 §3.3 billing-anomaly priority tiers
// (10000 = 1.0x normal, 5000 = 0.5x mild demotion, 1000 = 0.1x heavy demotion, 0 / paused = 0.0x paused).
// Consulted only when Config.Dispatch.BillingDemotion.Enabled is true and BillingDemoter is non-nil.
type BillingDemoter interface {
	WorkerBillingPriority(modelID, worker string, height uint64) (multiplierBps uint32, paused bool)
}

// Handraises is the standing handraise registry.
type Handraises interface {
	LatestRoot() (*handraise.IssuedRoot, bool)
	// RootByDigest returns an issued root by its handraise_root_digest: the root a stored round
	// bound, to send with that round's tickets after a restart.
	RootByDigest(digest [32]byte) (*handraise.IssuedRoot, bool, error)
	Current(operator string) (*taskv1.StandingHandraiseV1, bool)
	RecordOutcome(operator string, height uint64, rejected bool) error
}

// Drawer draws an order's randomness and complete pool order (dispatchdraw.Drawer).
type Drawer interface {
	// EpochOf resolves the epoch of an order's earliest_submit_height; an epoch that cannot
	// dispatch yet fails with a *dispatchdraw.NotReadyError.
	EpochOf(ctx context.Context, earliestSubmitHeight uint64) (dispatchdraw.Epoch, error)
	// Ready reports whether orders of ep can be dispatched with this Builder's VRF key: a
	// *dispatchdraw.NotReadyError while the key is pending, dispatchdraw.ErrNoVRFKey or
	// dispatchdraw.ErrVRFKeyMismatch without a usable key, any other error a failed chain read.
	Ready(ctx context.Context, ep dispatchdraw.Epoch) error
	Draw(ctx context.Context, sessionID [32]byte, sequence, earliestSubmitHeight uint64, profile dispatchdraw.Profile, maxAttempts uint32) (*dispatchdraw.Draw, error)
	// CachedPool returns the dispatch pool of profile at ep when an earlier draw already read it,
	// without reading the chain.
	CachedPool(ep dispatchdraw.Epoch, profile dispatchdraw.Profile) (*dispatchdraw.Pool, bool)
	// StartHeight returns the first height of epoch.
	StartHeight(ctx context.Context, epoch uint64) (uint64, error)
}

// poolWarmer is a Drawer that can build the pools of an epoch ahead of its orders
// (dispatchdraw.Drawer).
type poolWarmer interface {
	WarmPools(ctx context.Context, height uint64) error
}

// Sessions reads session states and the head (inflight.SessionCache).
type Sessions interface {
	Lookup(ctx context.Context, sessionID string) (inflight.Session, uint64, error)
	Head() uint64
}

// headRefresher is a Sessions that can read the chain head on demand (inflight.SessionCache).
type headRefresher interface {
	RefreshHead(ctx context.Context) (uint64, error)
}

// Keys reads service key bindings from the chain and gates ticket issuance.
type Keys interface {
	// CheckBuilderKey fails with a *handraise.RotationPendingError while this Builder's own
	// replacement key is pending, with a *servicekey.RevokedError while its current key is
	// revoked, with ErrCompensationBelowMin while its compensation account is below the minimum,
	// and fails when its current key cannot be confirmed.
	CheckBuilderKey(ctx context.Context) error
	// CortexRotation returns the effective height of operator's pending CORTEX key replacement,
	// 0 when none is pending.
	CortexRotation(ctx context.Context, operator string) (uint64, error)
}

// OfferReads names the candidate whose checks before an offer read the chain.
type OfferReads struct {
	Operator       string
	ModelID        []byte
	ProfileVersion uint32
	// Stakeless orders are not checked against the bond floor.
	Stakeless bool
}

// Inputs opens the stored INPUT of an order version.
type Inputs interface {
	OpenInput(ctx context.Context, sessionID, taskID, taskHash string) (io.ReadCloser, uint64, error)
}

// Observer is told what happened to the orders it handed over; the coordinator implements it.
type Observer interface {
	DispatchAccepted(sessionID, taskID string, ticketHash [32]byte, worker string)
	DispatchFailed(sessionID, taskID string, reason error)
}

// Bundle is the dispatch entry of an accepted order: the signed order, the signed record, the
// winner ticket and the Worker's accept, all as the exact bytes signed.
type Bundle struct {
	SessionID string
	Sequence  uint64
	TaskID    string
	// Deadline is the last height the entry can be recorded at; DeadlineBlocks the
	// record_deadline_blocks the session froze, with which the Recorder moves it on a binding change.
	Deadline       uint64
	DeadlineBlocks uint64
	Entry          *taskv1.DispatchEntryV1
	// InputTokens is the user's signed input token count for the order (wire bytes), sent with the
	// record when the user supplied one.
	InputTokens []byte
}

// Recorder records accepted orders on chain.
//
// Record and Withdraw of one winner ticket may arrive in either order: an accept hands its entry
// to Record after the order's lock is released, so a binding change in between can Withdraw the
// ticket first. Withdraw is called with the order's lock held, so an implementation must not wait
// on the dispatcher inside it. An implementation keys both by the winner's dispatch_ticket_hash and must not
// record an entry whose ticket was already withdrawn.
type Recorder interface {
	// Record queues the entry for the next MsgRecordDispatch. It may be called again with the same
	// bytes after a restart and must treat that as the same entry.
	Record(ctx context.Context, b *Bundle) error
	// Withdraw drops a queued entry whose winner ticket was voided before it was recorded, or
	// marks the ticket so a later Record of it is dropped.
	Withdraw(ctx context.Context, sessionID string, sequence uint64, ticketHash [32]byte)
}

// Attempts follows the winner of each accepted order until the chain decides its record
// (attempt.Book): the output data plane trusts it before the chain knows the task.
type Attempts interface {
	// Accepted makes the winner its task's current attempt. It may be called again with the same
	// winner after a restart.
	Accepted(w attempt.Winner) error
	// Voided drops the attempt of a winner ticket a binding change voided; it may come before the
	// Accepted of that ticket.
	Voided(taskID string, ticketHash [32]byte)
}

// Timer is a pending clock callback.
type Timer interface{ Stop() bool }

// Clock is the Builder's local clock; accept deadlines are absolute times on it.
type Clock interface {
	Now() time.Time
	AfterFunc(d time.Duration, f func()) Timer
}

type systemClock struct{}

func (systemClock) Now() time.Time                            { return time.Now() }
func (systemClock) AfterFunc(d time.Duration, f func()) Timer { return time.AfterFunc(d, f) }

// Config wires a Dispatcher.
type Config struct {
	ChainID string
	// Builder is this Builder's operator address.
	Builder string
	// Dispatch holds the accept timeouts by RTT tier.
	Dispatch config.DispatchConfig
	// InputChunkBytes bounds the input bytes of one DispatchInputResponseV1.
	InputChunkBytes uint64
	// Signer is the Builder service key that signs tickets, records and input responses; tickets
	// and records carry its authorization nonce.
	Signer     servicekey.Signer
	Store      kv.Store
	Ledger     *inflight.Ledger
	Sessions   Sessions
	Streams    Streams
	Handraises Handraises
	Drawer     Drawer
	Keys       Keys
	Inputs     Inputs
	Recorder   Recorder
	Observer   Observer
	Attempts   Attempts
	// Evidence keeps every order's evidence once it is accepted, failed or recorded; nil keeps
	// none (claims on its tickets then cannot be rebutted).
	Evidence Evidence
	// Sync hands every stored change of an order to the other members of its Task Builders group;
	// nil syncs nothing.
	Sync OrderSync
	// Quota is the Worker quota ledger: a member the chain paused, or whose remaining order quota
	// of the settlement period does not cover the order, gets a ticket that times out unsent,
	// like an unreachable member. nil checks nothing (the behaviour before Worker quotas).
	Quota Quota
	// Pricing gives a Profile's verify ratio for the order value the quota is charged with; nil,
	// or a failed read, charges the largest value the order can have.
	Pricing Pricing
	// BondFloor reads the chain's Worker bond floor: a member whose effective bond is below the
	// floor of the order's Profile resource tier gets a ticket that times out unsent, since the
	// chain would refuse the dispatch record. Not enforced under stakeless admission. nil checks nothing.
	BondFloor BondFloor
	// BondMultiple reads the chain's worker_bond_order_value_multiple: a member whose bond in force
	// is below the multiple times the order's value gets a ticket that times out unsent, since the
	// chain would refuse the dispatch record. It applies under either admission mode and uses the
	// order's exact value (Pricing), else the largest value the chain can derive. nil checks
	// nothing.
	BondMultiple BondMultiple
	// Preread, when set, starts together the chain reads that the checks of a candidate (its key
	// rotation, bond rules and quota) need. The checks run with the returned context, which hands
	// them the answers; the returned function ends the reads nobody waits for. nil: each check
	// reads when it is its turn.
	Preread func(ctx context.Context, r OfferReads) (context.Context, func())
	// Liability filters candidates before offering tickets under stakeless admission based on live
	// ServiceBond available bond (bonded) or CortexNode in-flight duty count (unbonded). nil checks nothing.
	Liability LiabilityFilter
	// Estimator, when set, sizes in-memory Worker quota pre-reservations by reasonable estimated
	// output tokens instead of full max_output_tokens, and reconciles on completion.
	Estimator TokenEstimator
	// BillingDemoter optionally applies C6 §3.3 off-chain Worker billing-anomaly priority demotion
	// and dispatch pause when Dispatch.BillingDemotion.Enabled is true; nil or disabled does nothing.
	BillingDemoter BillingDemoter
	// Classes names the dispatch queue of each order (dispatch.channel_priority); nil puts every
	// order in the standard queue. No implementation reads the chain's channel stakes yet.
	Classes OrderClasses
	// Metrics takes the stage timings, skips and Worker outcomes of the walk; nil keeps none.
	Metrics *opsmetrics.Registry
	// Draining reports the operator's drain: no new order is taken and no ticket issued,
	// so an order that needs its next ticket fails as NO_CAPACITY; tickets out still win, and the
	// order of a takeover (registered on chain before the drain) is walked as usual. nil never
	// drains.
	Draining func() bool
	// Clock is nil for the system clock.
	Clock Clock
	// AffinitySalt optionally pins the 256-bit HMAC salt K_nexus for prefix cache affinity routing
	// (e.g. deterministic unit tests); when all-zero, a fresh cryptographic salt is generated.
	AffinitySalt [32]byte
	// Background runs order work off the caller's goroutine; nil runs it on a new goroutine.
	Background func(func())
	Log        *slog.Logger
}

// Dispatcher walks the orders this Builder dispatches.
type Dispatcher struct {
	cfg    Config
	log    *slog.Logger
	clock  Clock
	params atomic.Pointer[Params]
	slots  slotBook
	// warming is set while a run of warmPools is under way.
	warming atomic.Bool
	// v1Pause is the V1 (model, environment class) dispatch pause gate (v1_pause.go); nil: none.
	v1Pause v1PauseSlot
	// offers bounds the offers out to one Worker at a time (dispatch.max_offers_out_per_worker).
	offers *offerGate

	affinityMu      sync.Mutex
	affinitySalt    [32]byte
	affinityRouters map[dispatchdraw.Profile]*profileAffinityRouter

	quotaTasksMu   sync.Mutex
	quotaTasks     map[string]*trackedQuotaTask
	quotaTaskOrder *list.List

	mu      sync.Mutex
	stopped bool
	orders  map[string]*order // stateKey -> order
	byTask  map[string]*order // task_id -> order
	tickets map[string]*order // dispatch_ticket_hash -> order
	wg      sync.WaitGroup

	// unbooked holds the winners the attempt book could not take, by task; each block retries them.
	unbookedMu sync.Mutex
	unbooked   map[string]attempt.Winner

	// headReading is set while readHeadLater's chain head read is under way.
	headReading atomic.Bool
}

// order is one order's state with what is rebuilt from it in memory. Locks: an order's mutex may
// be held while taking the mutex of an order of the same session with a lower sequence, never the
// other way round; Dispatcher.mu is taken last.
type order struct {
	mu     sync.Mutex
	st     *orderState
	signed *taskv1.SignedOrderV2
	// draw is the complete order once drawn; roster the round's roster in use and rosterRound its
	// number (stored with the round once its first ticket is issued). rosterRoot is the issued
	// root the roster was built from, when this run holds it: every ticket of the round goes out
	// with that root's notice ahead of it (rootNotice).
	draw        *dispatchdraw.Order
	roster      *dispatchdraw.Roster
	rosterRoot  *handraise.IssuedRoot
	rosterRound uint32
	rosterPass  uint32
	timer       Timer
	// class is the order's queue at the offer gate, set each time the order is taken.
	class OrderClass
	// waitsAt is the operator at whose offer gate the order waits, "" while it waits at none: an
	// order holds a place in one queue at most.
	waitsAt string
	// parked is set while the order waits for the chain: an earlier order of the session, a
	// readable chain (its epoch included), or the end of this Builder's key rotation.
	parked bool
	// takenAt is when this run took the order (zero for an order resumed after a restart) and
	// waited whether the wait for its first round was timed; ticketAt is when the ticket out
	// was issued. They only feed the stage timings.
	takenAt  time.Time
	waited   bool
	ticketAt time.Time
	// timing sums where the order's time went from being taken to its accept, refusals and earlier
	// offers included; nil for an order resumed after a restart. offers counts the offers sent and
	// refusals are the reject reasons it got, in order. They only feed the "dispatch accepted" line.
	timing   *stagetiming.Recorder
	offers   int
	refusals []string
	// eshWaitSince is when the order started waiting for the head to reach its
	// earliest_submit_height minus one (zero while it does not wait).
	eshWaitSince   time.Time
	affinityAnchor *orderAffinityAnchor
	// lateRevoked holds the tickets whose late accept was answered with a DispatchRevokeV1.
	lateRevoked map[string]bool
}

func (o *order) key() string { return stateKey(o.st.SessionID, o.st.Sequence) }

// New builds a Dispatcher. Start resumes the orders a previous run left.
func New(cfg Config, params Params) (*Dispatcher, error) {
	switch {
	case cfg.ChainID == "" || cfg.Builder == "" || cfg.Signer == nil || cfg.Store == nil || cfg.Ledger == nil:
		return nil, fmt.Errorf("dispatcher needs the chain id, Builder address, service signer, store and ledger")
	case cfg.Sessions == nil || cfg.Streams == nil || cfg.Handraises == nil || cfg.Drawer == nil || cfg.Keys == nil || cfg.Inputs == nil:
		return nil, fmt.Errorf("dispatcher needs the sessions, streams, handraises, drawer, keys and inputs")
	case cfg.Recorder == nil || cfg.Observer == nil || cfg.Attempts == nil:
		return nil, fmt.Errorf("dispatcher needs a recorder, an observer and the attempt book")
	case (cfg.Dispatch.AcceptTimeoutMarginMs == 0 && len(cfg.Dispatch.AcceptTimeoutMsByRTTTier) == 0) || cfg.InputChunkBytes == 0:
		return nil, fmt.Errorf("dispatcher needs accept timeout settings and an input chunk size")
	}
	d := &Dispatcher{
		cfg: cfg, log: cfg.Log, clock: cfg.Clock,
		orders: map[string]*order{}, byTask: map[string]*order{}, tickets: map[string]*order{},
	}
	if d.log == nil {
		d.log = slog.New(slog.DiscardHandler)
	}
	if d.clock == nil {
		d.clock = systemClock{}
	}
	d.slots.used = map[string]slotUse{}
	if obs, ok := cfg.Handraises.(interface {
		Observe(func(string, *taskv1.StandingHandraiseV1, time.Time))
	}); ok {
		obs.Observe(d.observeHandraise)
	}
	d.offers = newOfferGate(cfg.Dispatch.OffersOutPerWorker(), cfg.Dispatch.OfferGateWait())
	d.offers.policy = newClassPolicy(cfg.Dispatch.ChannelPriority, cfg.Metrics)
	if d.offers.policy != nil && cfg.Classes == nil {
		d.log.Warn("dispatch.channel_priority is enabled without a source of channel tiers; every order is in the standard queue")
	}
	d.quotaTasks = map[string]*trackedQuotaTask{}
	d.quotaTaskOrder = list.New()
	if err := d.initAffinity(); err != nil {
		return nil, err
	}
	d.SetParams(params)
	return d, nil
}

func (d *Dispatcher) draining() bool { return d.cfg.Draining != nil && d.cfg.Draining() }

// SetParams replaces the walk's params after a params change on chain.
func (d *Dispatcher) SetParams(p Params) { d.params.Store(&p) }

// Start resumes the orders a previous run left (see recover) and hands the accepted ones to the
// Recorder again.
func (d *Dispatcher) Start(ctx context.Context) error {
	return d.recover(ctx)
}

// Stop stops issuing tickets and waits for running order work. Stored state stays.
func (d *Dispatcher) Stop(context.Context) error {
	d.mu.Lock()
	d.stopped = true
	orders := make([]*order, 0, len(d.orders))
	for _, o := range d.orders {
		orders = append(orders, o)
	}
	d.mu.Unlock()
	for _, o := range orders {
		o.mu.Lock()
		if o.timer != nil {
			o.timer.Stop()
		}
		o.mu.Unlock()
	}
	d.wg.Wait()
	return nil
}

// observeHandraise switches operator's slot book to h as it arrives (D9 round-02): the tickets
// unanswered at receivedAt, its point in the operator's stream, are the ones h may not count.
func (d *Dispatcher) observeHandraise(operator string, h *taskv1.StandingHandraiseV1, receivedAt time.Time) {
	d.slots.observe(operator, h, receivedAt, d.clock.Now())
}

// errOfferDeferred is issue's answer for an order whose candidate already has
// dispatch.max_offers_out_per_worker offers out: no ticket was stamped, and the order waits.
var errOfferDeferred = errors.New("the Worker has the most offers out it is given; the order waits for one of them to be answered")

// releaseOffer ends the count of the offer ticket to operator in the offer gate and kicks the
// orders that waited for it.
func (d *Dispatcher) releaseOffer(operator string, ticket []byte) {
	if len(ticket) != 32 {
		return
	}
	d.kickAll(d.offers.release(operator, [32]byte(ticket), d.clock.Now()))
}

// releasePendingOffer ends the gate's count of the order's ticket out, when it has one that was
// sent: the ticket ends without an answer (voided, or the order failed). Caller holds o.mu.
func (d *Dispatcher) releasePendingOffer(o *order) {
	if a := o.st.pending(); a != nil && a.Sent {
		d.releaseOffer(a.Operator, a.Hash)
	}
}

// kickAll kicks each order of keys.
func (d *Dispatcher) kickAll(keys []string) {
	for _, key := range keys {
		d.kick(key)
	}
}

// kick runs one step of the order in the background.
func (d *Dispatcher) kick(key string) {
	d.mu.Lock()
	if d.stopped {
		d.mu.Unlock()
		return
	}
	d.wg.Add(1)
	d.mu.Unlock()
	run := func() {
		defer d.wg.Done()
		d.advance(context.Background(), key)
	}
	if d.cfg.Background != nil {
		d.cfg.Background(run)
		return
	}
	go run()
}

// allOrders returns the orders this Dispatcher holds.
func (d *Dispatcher) allOrders() []*order {
	d.mu.Lock()
	defer d.mu.Unlock()
	orders := make([]*order, 0, len(d.orders))
	for _, o := range d.orders {
		orders = append(orders, o)
	}
	return orders
}

func (d *Dispatcher) get(key string) *order {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.orders[key]
}

func (d *Dispatcher) register(o *order) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.orders[o.key()] = o
	d.byTask[o.st.TaskID] = o
	for _, r := range o.st.Rounds {
		for _, a := range r.Attempts {
			d.tickets[string(a.Hash)] = o
		}
	}
	d.trackQuotaTask(o)
}

func (d *Dispatcher) indexTicket(o *order, hash [32]byte) {
	d.mu.Lock()
	d.tickets[string(hash[:])] = o
	d.mu.Unlock()
}

func (d *Dispatcher) forget(o *order) {
	d.kickAll(d.offers.forget(o.key(), d.clock.Now()))
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.orders[o.key()] == o {
		delete(d.orders, o.key())
	}
	if d.byTask[o.st.TaskID] == o {
		delete(d.byTask, o.st.TaskID)
	}
	for _, r := range o.st.Rounds {
		for _, a := range r.Attempts {
			if d.tickets[string(a.Hash)] == o {
				delete(d.tickets, string(a.Hash))
			}
		}
	}
}

// sessionOrders lists the orders of one session.
func (d *Dispatcher) sessionOrders(sessionID string) []*order {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []*order
	for _, o := range d.orders {
		if o.st.SessionID == sessionID {
			out = append(out, o)
		}
	}
	return out
}

// Dispatch takes over an order the in-flight precheck reserved (or a retry of a failed one): it
// stores the order's dispatch state, commits the ledger reservation and starts walking it in the
// background. Nothing is offered before both are written, so an order whose commit was lost by a
// crash has no ticket out and is dropped on restart. The state does not wait for the disk: the
// commit right after it is a synced write and makes it durable first (kv.WriteDeferred). A crash
// before the commit loses the state with the reservation, as if the order never arrived, or
// keeps an uncommitted pair, which the restart drops; a state lost under an entry already
// committed (nothing reserved anew) leaves no ticket out either, since every ticket is stored with
// a synced write before it is offered, and the restart marks such an entry failed.
func (d *Dispatcher) Dispatch(ctx context.Context, o types.Order) error {
	var signed taskv1.SignedOrderV2
	if err := proto.Unmarshal(o.SignedOrder, &signed); err != nil || signed.GetOrder() == nil {
		return fmt.Errorf("dispatch order: signed order does not decode")
	}
	entry, ok := d.cfg.Ledger.Get(o.SessionID, o.OrderSequence)
	if !ok || entry.TaskHash != o.TaskHash || entry.State != inflight.StateDispatching {
		return fmt.Errorf("%w: session %s sequence %d", ErrNotReserved, o.SessionID, o.OrderSequence)
	}
	windows := d.sessionWindows(ctx, o.SessionID)
	key := stateKey(o.SessionID, o.OrderSequence)
	existing := d.get(key)
	if existing != nil {
		existing.mu.Lock()
		switch {
		case existing.st.Phase != phaseFailed && existing.st.TaskHash == o.TaskHash:
			existing.mu.Unlock()
			return nil
		case existing.st.Phase != phaseFailed:
			existing.mu.Unlock()
			return fmt.Errorf("%w: sequence %d is being dispatched with task_hash %s", inflight.ErrOrderReplacementUnsupported, o.OrderSequence, existing.st.TaskHash)
		}
		prev := cloneState(existing.st)
		st := existing.st
		if st.TaskHash != o.TaskHash {
			// Another order on the sequence (another input, possibly another user of a pooled
			// session): the refusals of the earlier input say nothing about this one.
			st.InputRefusals, st.InputRefusers, st.HeldRefusers = 0, nil, nil
		}
		st.TaskID, st.TaskHash, st.SignedOrder = o.TaskID, o.TaskHash, o.SignedOrder
		st.InputTokens = o.InputTokensAttestation
		st.Phase, st.FailReason, st.NewRound = phaseDispatching, "", true
		st.Accept, st.AcceptDigest, st.Record = nil, nil, nil
		st.Windows = windows
		if err := saveStateDeferred(d.cfg.Store, st); err != nil {
			existing.st = prev
			existing.mu.Unlock()
			return err
		}
		existing.signed, existing.roster, existing.class = &signed, nil, d.orderClass(&signed)
		existing.takenAt, existing.waited = d.clock.Now(), false
		existing.timing, existing.offers, existing.refusals = stagetiming.New(), 0, nil
		existing.mu.Unlock()
		d.mu.Lock()
		d.byTask[o.TaskID] = existing
		d.mu.Unlock()
		d.trackQuotaTask(existing)
	} else {
		st := &orderState{
			SessionID: o.SessionID, Sequence: o.OrderSequence, TaskID: o.TaskID, TaskHash: o.TaskHash,
			SignedOrder: o.SignedOrder, InputTokens: o.InputTokensAttestation, Phase: phaseDispatching, Windows: windows,
		}
		if err := saveStateDeferred(d.cfg.Store, st); err != nil {
			return err
		}
		existing = &order{st: st, signed: &signed, class: d.orderClass(&signed), takenAt: d.clock.Now(), timing: stagetiming.New()}
		d.register(existing)
	}
	if err := d.cfg.Ledger.Commit(&inflight.Reservation{SessionID: o.SessionID, Sequence: o.OrderSequence, TaskHash: o.TaskHash}); err != nil {
		existing.mu.Lock()
		existing.st.Phase, existing.st.FailReason = phaseFailed, err.Error()
		if saveErr := saveState(d.cfg.Store, existing.st); saveErr != nil {
			d.log.Error("dispatch state of an uncommitted order not written", "session_id", o.SessionID, "order_sequence", o.OrderSequence, "err", saveErr)
		}
		existing.mu.Unlock()
		return fmt.Errorf("commit in-flight order: %w", err)
	}
	d.kick(key)
	return nil
}

// sessionWindows are the evidence windows of the params the session froze, from the session state
// the precheck just read; nil, with a warning, when it cannot be read: the evidence follows the
// current params alone until a later read (fillWindows) succeeds.
func (d *Dispatcher) sessionWindows(ctx context.Context, sessionID string) *dispatchevidence.Params {
	s, _, err := d.cfg.Sessions.Lookup(ctx, sessionID)
	if err != nil || !s.Found || s.FrozenDispatch == nil {
		d.log.Warn("session's frozen params not read; the order's evidence follows the current windows", "session_id", sessionID, "err", err)
		return nil
	}
	w := dispatchevidence.ParamsFromChain(s.FrozenDispatch)
	return &w
}

// Probe refuses, before the input of a new order is stored, an order no Worker can take now: this
// Builder drains or its compensation account is below the minimum (it takes no new order; the
// session moves by takeover), its own service key rotation is registered and not active yet
// (inflight.BuilderKeyRotatingError naming the effective height: a pending Builder takes no new
// order at all, so its old key signs no material of an order at or above that height and the user
// goes to another Builder), the order's epoch cannot dispatch yet (dispatchdraw.ErrDispatchNotReady:
// the user retries this Builder later, so it is checked before any NO_CAPACITY answer), this
// Builder's current service key is revoked (revokedKey), its Builder VRF key cannot prove the
// order's epoch (vrfKeyNotReady), the order retries a failed sequence whose earlier attempts in
// the same epoch and binding generation used up its members or max_skips (exhaustedRetry), the
// latest handraise root holds no admitted, unexpired handraise with a free slot for the order's
// profile, or, when an earlier order of the epoch already read the order's pool, no such
// handraise is a pool member's (the roster would be empty). The pool is not read for Probe:
// building it reads every snapshot member from the chain. The walk decides the rest.
func (d *Dispatcher) Probe(ctx context.Context, o types.Order) error {
	if d.draining() {
		return fmt.Errorf("%w: %w", dispatchdraw.ErrNoCapacity, ErrDraining)
	}
	var signed taskv1.SignedOrderV2
	if err := proto.Unmarshal(o.SignedOrder, &signed); err != nil {
		return fmt.Errorf("probe order: signed order does not decode")
	}
	esh := signed.GetOrder().GetEarliestSubmitHeight()
	var rotation *handraise.RotationPendingError
	var revoked *servicekey.RevokedError
	switch err := d.cfg.Keys.CheckBuilderKey(ctx); {
	case err == nil:
	case errors.As(err, &rotation):
		return &inflight.BuilderKeyRotatingError{EffectiveHeight: rotation.EffectiveHeight}
	case errors.As(err, &revoked):
	case errors.Is(err, ErrCompensationBelowMin):
		return fmt.Errorf("%w: %v", dispatchdraw.ErrNoCapacity, err)
	default:
		return fmt.Errorf("%w: %v", inflight.ErrUnavailable, err)
	}
	epoch, err := d.cfg.Drawer.EpochOf(ctx, esh)
	if err != nil {
		if errors.Is(err, dispatchdraw.ErrDispatchNotReady) {
			return err
		}
		return fmt.Errorf("%w: epoch of the order: %v", inflight.ErrUnavailable, err)
	}
	if revoked != nil {
		return revokedKey(epoch.Number, revoked)
	}
	if err := d.cfg.Drawer.Ready(ctx, epoch); err != nil {
		return vrfKeyNotReady(err)
	}
	if err := d.exhaustedRetry(ctx, o, epoch); err != nil {
		return err
	}
	root, ok := d.cfg.Handraises.LatestRoot()
	if !ok {
		return fmt.Errorf("%w: no handraise root yet", dispatchdraw.ErrNoCapacity)
	}
	head := d.cfg.Sessions.Head()
	if err := probeRoot(root, signed.GetOrder(), head); err != nil {
		return err
	}
	model := signed.GetOrder().GetModelId()
	if len(model) != 32 {
		return nil
	}
	if pool, ok := d.cfg.Drawer.CachedPool(epoch, dispatchdraw.Profile{ModelID: [32]byte(model), Version: signed.GetOrder().GetProfileVersion()}); ok {
		return dispatchdraw.CheckRoster(root, pool, head)
	}
	return nil
}

// exhaustedRetry is Probe's answer to a retry of a failed sequence that is certain to fail at
// once: a retry in the epoch and binding generation of the earlier attempts continues their
// cursor and skip count, so once the cursor passed the order's last member, or the skips
// max_skips, no member is left before the next epoch draws the order afresh
// (*dispatchdraw.EpochExhaustedError naming that epoch's first height). A retry in another epoch,
// of a session bound elsewhere (a takeover) or since bound again, or whose session cannot be
// read, is left to the walk.
func (d *Dispatcher) exhaustedRetry(ctx context.Context, o types.Order, epoch dispatchdraw.Epoch) error {
	prev := d.get(stateKey(o.SessionID, o.OrderSequence))
	if prev == nil {
		return nil
	}
	prev.mu.Lock()
	st := prev.st
	failed := st.Phase == phaseFailed && st.Epoch != nil && st.Epoch.Number == epoch.Number
	binding, stored := roundsBinding(st)
	bound, members, cursor, skips := st.BoundChangeHeight, uint64(len(st.Members)), uint64(st.Cursor), st.Skips
	stakeless, pass := st.stakeless(), st.Pass
	summary := st.skipSummary()
	prev.mu.Unlock()
	if !failed || !stored {
		return nil
	}
	session, _, err := d.cfg.Sessions.Lookup(ctx, o.SessionID)
	if err != nil || !session.Found || session.BoundBuilder != d.cfg.Builder || max(bound, session.BoundChangeHeight) != binding {
		return nil
	}
	switch maxSkips := d.params.Load().MaxSkips; {
	case skips > maxSkips:
		return d.epochExhausted(ctx, o.SessionID, o.OrderSequence, epoch.Number, skipsExhausted(skips, maxSkips, summary))
	case cursor >= members && (!stakeless || pass >= 3):
		return d.epochExhausted(ctx, o.SessionID, o.OrderSequence, epoch.Number, membersExhausted(cursor, members, summary))
	default:
		return nil
	}
}

// skipsExhausted is the reason of a sequence whose attempts in the epoch took more than
// max_skips skips.
func skipsExhausted(skips, maxSkips uint32, summary string) string {
	return fmt.Sprintf("the attempts of the sequence took %d skips, past max_skips %d (%s)", skips, maxSkips, summary)
}

// membersExhausted is the reason of a sequence whose attempts in the epoch passed the order's last
// member.
func membersExhausted(cursor, members uint64, summary string) string {
	return fmt.Sprintf("no member of the order is left after rank %d of %d (%s)", cursor, members, summary)
}

// epochExhausted is the NO_CAPACITY error of an order sequence that cannot dispatch again in
// epoch, with reason (skipsExhausted or membersExhausted). Its RetryHeight is the next epoch's
// first height when readable. Probe's answer to such a retry and the walk's own failure share it,
// so both name the same reason and height.
func (d *Dispatcher) epochExhausted(ctx context.Context, sessionID string, sequence, epoch uint64, reason string) *dispatchdraw.EpochExhaustedError {
	exhausted := &dispatchdraw.EpochExhaustedError{Epoch: epoch, Reason: reason}
	if next, err := d.cfg.Drawer.StartHeight(ctx, epoch+1); err == nil {
		exhausted.RetryHeight = next
	} else {
		d.log.Warn("first height of the next epoch unreadable; the NO_CAPACITY answer names no dispatchable height",
			"session_id", sessionID, "order_sequence", sequence, "err", err)
	}
	return exhausted
}

// probeRoot accepts an order the root holds an admitted handraise for that serves its profile, has
// a free slot and is unexpired at head. Otherwise the NO_CAPACITY answer counts the root's leaves
// passing each of these conditions in turn, so the first count of zero names the missing one.
func probeRoot(root *handraise.IssuedRoot, o *taskv1.TaskOrderV3, head uint64) error {
	var admitted, serving, free int
	for _, leaf := range root.Leaves {
		h := leaf.GetHandraise()
		if !leaf.GetAdmitted() {
			continue
		}
		admitted++
		if !servesOrder(h, o) {
			continue
		}
		serving++
		if h.GetFreeSlotCount() == 0 {
			continue
		}
		free++
		if h.GetExpiryHeight() >= head {
			return nil
		}
	}
	return fmt.Errorf("%w: no admitted handraise for model %x profile %d: root %d has %d leaves, %d admitted, "+
		"%d serving the profile, %d of those with a free slot, 0 of those unexpired at head %d",
		dispatchdraw.ErrNoCapacity, o.GetModelId(), o.GetProfileVersion(), root.Root.GetRootHeight(),
		len(root.Leaves), admitted, serving, free, head)
}

// revokedKey is Probe's answer while this Builder's current service key is revoked: the key
// signs nothing new, so no order is taken. With a replacement registered the order is
// DISPATCH_NOT_READY until the replacement's effective height, from which the ring signs with it;
// without one it is NO_CAPACITY, as during a drain, and the user goes to another Builder.
func revokedKey(epoch uint64, revoked *servicekey.RevokedError) error {
	if revoked.NextEffectiveHeight == 0 {
		return fmt.Errorf("%w: %w", dispatchdraw.ErrNoCapacity, revoked)
	}
	return &dispatchdraw.NotReadyError{Epoch: epoch, DispatchableHeight: revoked.NextEffectiveHeight,
		Reason: "this Builder's service key is revoked and its replacement becomes current first"}
}

// vrfKeyNotReady is Probe's answer while this Builder's VRF key cannot prove the order's epoch: an
// accepted order would only wait in the walk until its record deadline. While the key is pending
// the order is DISPATCH_NOT_READY until the height the key becomes active; without a key, or
// without a local key the chain registered, it is NO_CAPACITY and the user goes to another
// Builder. A key that could not be read leaves the order unavailable.
func vrfKeyNotReady(err error) error {
	switch {
	case errors.Is(err, dispatchdraw.ErrDispatchNotReady):
		return err
	case errors.Is(err, dispatchdraw.ErrNoVRFKey), errors.Is(err, dispatchdraw.ErrVRFKeyMismatch):
		return fmt.Errorf("%w: %v", dispatchdraw.ErrNoCapacity, err)
	default:
		return fmt.Errorf("%w: builder VRF key: %v", inflight.ErrUnavailable, err)
	}
}

func servesOrder(h *taskv1.StandingHandraiseV1, o *taskv1.TaskOrderV3) bool {
	for _, p := range h.GetProfiles() {
		if p.GetProfileVersion() == o.GetProfileVersion() && string(p.GetModelId()) == string(o.GetModelId()) {
			return true
		}
	}
	return false
}

// Recorded forgets an order whose dispatch entry the chain admitted at height. Its evidence is
// marked recorded in the same write that deletes its dispatch state.
func (d *Dispatcher) Recorded(sessionID string, sequence, height uint64) error {
	o := d.get(stateKey(sessionID, sequence))
	if o == nil {
		return nil
	}
	o.mu.Lock()
	if o.timer != nil {
		o.timer.Stop()
	}
	err := d.putEvidence(o.st, height, deleteStateOp(sessionID, sequence), func() error {
		return deleteState(d.cfg.Store, sessionID, sequence)
	})
	o.mu.Unlock()
	if err != nil {
		return fmt.Errorf("delete dispatch state: %w", err)
	}
	d.quotaSettle(sessionID, sequence)
	d.forget(o)
	d.kickParked(sessionID)
	return nil
}

// RecordRejected marks an accepted order whose dispatch entry the chain refused: its winner ticket
// is VOIDED and the order failed, so a resend of the sequence is a new round that continues it.
// The ledger's suspension is the Recorder's.
func (d *Dispatcher) RecordRejected(sessionID string, sequence uint64, reason error) error {
	o := d.get(stateKey(sessionID, sequence))
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return d.rejectAcceptedLocked(o, reason)
}

// rejectAcceptedLocked fails an accepted order with its winner ticket VOIDED. Caller holds o.mu.
func (d *Dispatcher) rejectAcceptedLocked(o *order, reason error) error {
	if o.st.Phase != phaseAccepted {
		return nil
	}
	if w := o.st.winner(); w != nil {
		w.Outcome = outcomeVoided
	}
	o.st.Phase, o.st.FailReason = phaseFailed, reason.Error()
	o.st.Accept, o.st.AcceptDigest, o.st.Record = nil, nil, nil
	d.quotaRelease(o.st)
	return d.saveWithEvidence(o.st)
}

// Suspend fails every order of the session from sequence from on, after the record of from was
// refused or missed its deadline: the chain cannot admit a later order before it. An accepted
// order is failed as RecordRejected does; a dispatching one stops walking, its ticket still out
// VOIDED, and the observer is told reason. The ledger's suspension is the Recorder's.
func (d *Dispatcher) Suspend(ctx context.Context, sessionID string, from uint64, reason error) {
	for _, o := range d.sessionOrders(sessionID) {
		var out done
		o.mu.Lock()
		switch st := o.st; {
		case st.Sequence < from || st.Phase == phaseFailed:
		case st.Phase == phaseAccepted:
			if err := d.rejectAcceptedLocked(o, reason); err != nil {
				d.log.Error("suspended order not written", "session_id", st.SessionID, "order_sequence", st.Sequence, "err", err)
			}
		default:
			if a := st.pending(); a != nil {
				d.releasePendingOffer(o)
				a.Outcome = outcomeVoided
			}
			out = d.fail(o, reason)
		}
		o.mu.Unlock()
		d.finish(ctx, out)
	}
}

// RecordDeadline returns the last height the order of (session, sequence) can be recorded at: the
// in-flight ledger's deadline moved by the binding as the Recorder moves it.
func (d *Dispatcher) RecordDeadline(sessionID string, sequence uint64) (uint64, bool) {
	e, ok := d.cfg.Ledger.Get(sessionID, sequence)
	if !ok {
		return 0, false
	}
	o := d.get(stateKey(sessionID, sequence))
	if o == nil {
		return e.Deadline, true
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return d.recordDeadline(o, e), true
}

// EffectiveRecordDeadline is the last height an entry can be recorded at:
// max(earliest_submit_height, bound_change_height) + record_deadline_blocks, the blocks the
// session froze, never earlier than the deadline handed over (stored), and never past orderExpire,
// the order's order_expire_height (the last height the Keeper admits it at; zero bounds nothing).
// The Recorder and the dispatcher both decide with it, so an entry one of them still takes the
// other does not give up on.
func EffectiveRecordDeadline(stored, earliestSubmit, boundChange, deadlineBlocks, orderExpire uint64) uint64 {
	deadline := max(stored, max(earliestSubmit, boundChange)+deadlineBlocks)
	if orderExpire != 0 {
		deadline = min(deadline, orderExpire)
	}
	return deadline
}

// recordDeadline is the order's EffectiveRecordDeadline from its ledger entry e: its
// bound_change_height is the current round's, the one its winner ticket commits. Caller holds o.mu.
func (d *Dispatcher) recordDeadline(o *order, e inflight.Entry) uint64 {
	return EffectiveRecordDeadline(e.Deadline, o.signed.GetOrder().GetEarliestSubmitHeight(), o.st.BoundChangeHeight,
		e.DeadlineBlocks, o.signed.GetOrder().GetOrderExpireHeight())
}

func cloneState(s *orderState) *orderState {
	out := *s
	out.Members = append(s.Members[:0:0], s.Members...)
	out.InputRefusers = append(s.InputRefusers[:0:0], s.InputRefusers...)
	out.HeldRefusers = append(s.HeldRefusers[:0:0], s.HeldRefusers...)
	out.Rounds = make([]roundState, len(s.Rounds))
	for i, r := range s.Rounds {
		out.Rounds[i] = r
		out.Rounds[i].Attempts = append(r.Attempts[:0:0], r.Attempts...)
	}
	return &out
}
