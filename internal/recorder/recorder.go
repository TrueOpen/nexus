// Package recorder records the dispatch entries of a Builder's accepted orders on chain.
//
// At a configurable batch timer (200 ms by default, or immediately once waiting entries reach the
// entry/byte cap, and on graceful Stop) the Recorder packs waiting entries into
// MsgRecordDispatch transactions signed by the Builder service key, entries sorted by (session_id,
// order_sequence) and split by max_dispatch_entries_per_record and max_dispatch_record_bytes (and
// any configured local batch caps).
// Each entry is stored in the record outbox as the exact bytes handed over, and each signed
// transaction before it is broadcast; after a restart a stored transaction is broadcast again as
// stored. An entry that has to go out again (its transaction was refused as a whole or can no
// longer land) is sent with the same entry bytes in a new transaction; the chain answers an entry
// it already admitted with its first result.
//
// Records keep going while this Builder's own key rotation is pending (the dispatcher takes no
// new order then); only a compensation account known to be below its minimum, or a refusal of
// the submitter itself, stops them.
//
// An entry is resolved only by its result in an executed transaction, a dispatch_recorded event of
// its winner ticket, or its record deadline passing (then the dispatch record query decides).
// Admitted, the order leaves the in-flight ledger and the dispatcher, its task is reconciled and
// the winner gets a RECORDED notice. Refused SEQUENCE_NOT_NEXT, the entry is held and sent again
// once the session's next expected sequence reached it. Otherwise refused, or late, the order and every later entry of its
// session fail as RECORD_REJECTED with REJECTED notices, the session is suspended from its
// sequence and the dispatcher fails its later orders: none of them can be recorded before it. The
// Workers of those orders claim compensation themselves; package dispatchresponse rebuts the
// claims the dispatch evidence shows are not owed.
package recorder

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/dispatcher"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/lograte"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

// Params are the task params dispatch values the Recorder applies.
type Params struct {
	// MaxEntries is max_dispatch_entries_per_record.
	MaxEntries uint32
	// MaxBytes is max_dispatch_record_bytes, the encoded size of one MsgRecordDispatch.
	MaxBytes uint64
	// MinCompensation is builder_compensation_account_min_balance.
	MinCompensation *big.Int
	// ForwardInputTokens says the chain's input token rule is on (task params
	// verification.input_token_tolerance is not zero): only then is a user's input token
	// attestation sent with its entry. With the rule off the chain ignores every attestation, and
	// a chain without the rule may not know the field, in which case its transaction decoder
	// refuses the whole record transaction. ParamsFromChain leaves it false.
	ForwardInputTokens bool
}

// ParamsFromChain takes the Recorder's params from task params dispatch.
func ParamsFromChain(d *taskv1.DispatchParamsV1) (Params, error) {
	p := Params{
		MaxEntries: d.GetMaxDispatchEntriesPerRecord(), MaxBytes: d.GetMaxDispatchRecordBytes(), MinCompensation: new(big.Int),
	}
	if p.MaxEntries == 0 || p.MaxBytes == 0 {
		return Params{}, fmt.Errorf("dispatch params: max_dispatch_entries_per_record %d and max_dispatch_record_bytes %d must be set", p.MaxEntries, p.MaxBytes)
	}
	if units := d.GetBuilderCompensationAccountMinBalance().GetAtomicUnits(); units != "" {
		if _, ok := p.MinCompensation.SetString(units, 10); !ok || p.MinCompensation.Sign() < 0 {
			return Params{}, fmt.Errorf("dispatch params: builder_compensation_account_min_balance %q is not an amount", units)
		}
	}
	return p, nil
}

// Chain is what the Recorder reads from the task chain.
type Chain interface {
	QueryTx(ctx context.Context, txHash []byte) (chaincli.TxResult, error)
	QueryDispatchRecordByOrder(ctx context.Context, sessionID string, orderSequence uint64) (*taskv1.DispatchRecordState, error)
	// QuerySession reads a session; its next expected sequence releases held entries.
	QuerySession(ctx context.Context, sessionID string) (chaincli.SessionState, error)
}

// Submitter sends record transactions from the Builder service account
// (coordinator.RecordSubmitter).
type Submitter interface {
	SubmitRecordDispatch(ctx context.Context, msg *taskv1.MsgRecordDispatch, gasLimit uint64, persist func(raw []byte) error) (chaincli.TxResult, error)
	BroadcastTx(ctx context.Context, raw []byte) (chaincli.TxResult, error)
}

// Ledger is the in-flight ledger (inflight.Ledger).
type Ledger interface {
	MarkRecorded(sessionID string, seq uint64) error
	Suspend(sessionID string, from uint64) error
}

// sessionSequenceChecker is optionally implemented by Ledger (*inflight.Ledger) so pack holds back
// higher-sequence entries of a session while an earlier sequence of that session is still actively
// dispatching or accepted and not yet submitted to the chain.
type sessionSequenceChecker interface {
	UnrecordedBefore(sessionID string, seq uint64) []uint64
}

// SessionSequences optionally supplies a session's cached on-chain next_expected_sequence
// (*inflight.SessionCache) so same-session hold-back releases immediately once the chain's
// expected sequence has already advanced past an earlier local entry.
type SessionSequences interface {
	CachedNextExpectedSequence(sessionID string) (uint64, bool)
}

// Orders is the dispatcher.
type Orders interface {
	// Recorded forgets an order whose dispatch entry the chain admitted at height.
	Recorded(sessionID string, sequence, height uint64) error
	// Suspend fails the session's orders from sequence from on.
	Suspend(ctx context.Context, sessionID string, from uint64, reason error)
}

// Tasks is told the outcome of each entry; the coordinator implements it.
type Tasks interface {
	DispatchRecorded(sessionID, taskID string, height uint64)
	RecordRejected(sessionID, taskID string, ticket [32]byte, code taskv1.DispatchRejectCodeV1)
}

// Attempts is told the record outcome of each winner ticket (attempt.Book).
type Attempts interface {
	Recorded(taskID string, ticketHash [32]byte)
	Rejected(taskID string, ticketHash [32]byte)
}

// Streams sends the record notices to the winners' dispatch streams.
type Streams interface {
	Send(ctx context.Context, operator string, frame *nexusv1.DispatchStreamFrameV1) error
}

// RecordedEvidence marks dispatch evidence recorded (dispatchevidence.Store).
type RecordedEvidence interface {
	MarkRecorded(ticketHash []byte, height uint64) error
}

// Config wires a Recorder.
type Config struct {
	ChainID string
	// Builder is this Builder's operator address; an event of its service key resumes records a
	// fatal refusal stopped.
	Builder string
	// Signer is the Builder service key: it signs the record transactions as their
	// submitter_address and the record notices, under its authorization nonce.
	Signer   servicekey.Signer
	Store    kv.Store
	Ledger   Ledger
	Sessions SessionSequences
	Chain    Chain
	Tx       Submitter
	Tasks    Tasks
	Attempts Attempts
	Streams  Streams
	// Gate holds the compensation account: no record is sent while it is below the minimum.
	Gate *Gate
	// Evidence, when set, is told about an entry the chain admitted after its ticket was withdrawn:
	// the dispatcher no longer holds it, but challenges on the recorded order may come.
	Evidence RecordedEvidence
	// GasBase, GasPerEntry and GasPerByte give a record transaction its gas limit: GasBase plus
	// GasPerEntry for each entry plus GasPerByte for each encoded byte of the message, times the
	// gas factor, at most GasMax (0: no cap).
	GasBase, GasPerEntry, GasPerByte, GasMax uint64
	// BatchInterval is how often waiting entries are packed and broadcast without waiting for a
	// new-block event; <= 0 uses DefaultBatchInterval (200 ms).
	BatchInterval time.Duration
	// BatchMaxEntries and BatchMaxBytes optionally cap one MsgRecordDispatch below the chain's
	// max_dispatch_entries_per_record and max_dispatch_record_bytes (0 uses the chain limits) and
	// trigger an immediate flush as soon as waiting entries reach the effective cap.
	BatchMaxEntries uint32
	BatchMaxBytes   uint64
	// IdleFlush sends an entry handed over while the Recorder is idle at once, without waiting
	// for the next BatchInterval tick: idle is no batch sent, and nothing left waiting at a tick,
	// for a whole BatchInterval. The timer restarts with that flush, so entries that follow it
	// are still batched and at most one timed batch goes out per BatchInterval, as without it.
	IdleFlush bool
	// Metrics takes the record stage timings and outcomes; nil keeps none.
	Metrics *opsmetrics.Registry
	Log     *slog.Logger
}

const (
	// DefaultBatchInterval is the proactive batch packing interval when Config.BatchInterval <= 0.
	DefaultBatchInterval = 200 * time.Millisecond
	// MaxSameSessionHoldBlocks caps how many blocks pack holds back a higher-sequence entry waiting
	// for an earlier unready local sequence of the same session before broadcasting anyway, ensuring
	// a stuck local entry can never drag later entries past their RecordDeadline.
	MaxSameSessionHoldBlocks = uint64(3)
	// defaultStopFlushTimeout bounds the final flush on Stop when the caller's context has no deadline.
	defaultStopFlushTimeout = 5 * time.Second
	// packWarnInterval spaces repeated pack warnings while records are stopped or below minimum balance.
	packWarnInterval = 10 * time.Second
)

// Recorder records accepted dispatch entries; it implements dispatcher.Recorder.
type Recorder struct {
	cfg    Config
	log    *slog.Logger
	params atomic.Pointer[Params]
	orders Orders

	mu           sync.Mutex
	entries      map[string]*entry    // object id -> unresolved entry
	txs          map[string]*txRecord // tx hash -> transaction
	tooLarge     map[string]bool      // entries already reported as too large to send
	waitingCount uint32               // O(1) count of waiting entries eligible to wake pack
	waitingBytes uint64               // O(1) approximate bytes of waiting entries eligible to wake pack
	admittedNext map[string]uint64    // session id -> highest resolved recorded sequence + 1
	// outOfGas holds the entries a record transaction of their own ran out of gas with at the
	// highest gas: like one too large, such an entry is not sent again and is rejected as late at
	// its deadline (a restart, with a higher gas setting, tries it again).
	outOfGas map[string]bool
	// withdrawn holds the winner tickets withdrawn before their Record, with the head then.
	withdrawn map[string]uint64
	// sizing is what deterministic transaction failures did to the batch size and gas.
	sizing sizing
	// takeovers hears the results of takeover entries.
	takeovers Takeovers
	// queuedAt and sentAt are when an entry of this run was handed over and first broadcast, for
	// the stage timings.
	queuedAt map[string]time.Time
	sentAt   map[string]time.Time

	stopWarn     lograte.Limiter
	belowMinWarn lograte.Limiter

	latest   atomic.Uint64
	started  atomic.Bool
	packMu   sync.Mutex
	wake     chan struct{}
	packWake chan struct{}
	idleWake chan struct{}
	stop     chan struct{}
	wg       sync.WaitGroup
}

var _ dispatcher.Recorder = (*Recorder)(nil)

// New builds a Recorder over the stored outbox. SetOrders must be called before Start.
func New(cfg Config, params Params) (*Recorder, error) {
	switch {
	case cfg.ChainID == "" || cfg.Builder == "" || cfg.Signer == nil || cfg.Store == nil || cfg.Ledger == nil:
		return nil, fmt.Errorf("recorder needs the chain id, Builder address, service signer, store and ledger")
	case cfg.GasBase == 0 || cfg.GasPerEntry == 0:
		return nil, fmt.Errorf("recorder needs the record gas base and per-entry gas")
	case cfg.Chain == nil || cfg.Tx == nil || cfg.Tasks == nil || cfg.Attempts == nil || cfg.Streams == nil || cfg.Gate == nil:
		return nil, fmt.Errorf("recorder needs the chain, submitter, tasks, attempt book, streams and gate")
	}
	entries, txs, err := loadOutbox(cfg.Store)
	if err != nil {
		return nil, err
	}
	r := &Recorder{
		cfg: cfg, log: cfg.Log, entries: entries, txs: txs, tooLarge: map[string]bool{}, outOfGas: map[string]bool{}, withdrawn: map[string]uint64{},
		admittedNext: map[string]uint64{}, queuedAt: map[string]time.Time{}, sentAt: map[string]time.Time{},
		stopWarn:     lograte.Limiter{Every: packWarnInterval},
		belowMinWarn: lograte.Limiter{Every: packWarnInterval},
		wake:         make(chan struct{}, 1), packWake: make(chan struct{}, 1), idleWake: make(chan struct{}, 1), stop: make(chan struct{}),
	}
	if r.log == nil {
		r.log = slog.New(slog.DiscardHandler)
	}
	for _, e := range r.entries {
		r.syncWaitingLocked(e)
	}
	r.SetParams(params)
	return r, nil
}

// SetOrders wires the dispatcher, which is built with the Recorder.
func (r *Recorder) SetOrders(o Orders) { r.orders = o }

// SetParams replaces the params after a params change on chain and clears any cached oversize
// marks so entries previously larger than max_dispatch_record_bytes are retried automatically when
// governance raises the limit.
func (r *Recorder) SetParams(p Params) {
	if p.MinCompensation == nil {
		p.MinCompensation = new(big.Int)
	}
	r.params.Store(&p)
	r.cfg.Gate.SetMinBalance(p.MinCompensation)
	r.mu.Lock()
	if len(r.tooLarge) > 0 {
		clear(r.tooLarge)
		for _, e := range r.entries {
			r.syncWaitingLocked(e)
		}
		if r.started.Load() {
			select {
			case r.packWake <- struct{}{}:
			default:
			}
		} else {
			r.maybeWakePackLocked()
		}
	}
	r.mu.Unlock()
}

func (r *Recorder) batchInterval() time.Duration {
	if r.cfg.BatchInterval > 0 {
		return r.cfg.BatchInterval
	}
	return DefaultBatchInterval
}

// ObserveHeight raises the Recorder's observed chain height without triggering block-only work;
// used to seed the initial head at startup before the first EventNewBlock arrives.
func (r *Recorder) ObserveHeight(height uint64) {
	if height == 0 {
		return
	}
	for {
		latest := r.latest.Load()
		if height <= latest || r.latest.CompareAndSwap(latest, height) {
			return
		}
	}
}

// Start runs the proactive batch timer loop and follows the blocks HandleChainEvent reports.
func (r *Recorder) Start(context.Context) error {
	if r.orders == nil {
		return fmt.Errorf("recorder started without the dispatcher")
	}
	r.started.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	interval := r.batchInterval()
	r.wg.Add(2)
	go func() {
		defer r.wg.Done()
		<-r.stop
		cancel()
	}()
	go func() {
		defer r.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		// Flush any entries already waiting in the outbox at startup without waiting for the first tick.
		r.pack(ctx, r.latest.Load())
		// lastBusy is when a pack last had entries to look at (zero: not since the startup flush);
		// only this goroutine reads it.
		var lastBusy time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.wake:
				r.onBlock(ctx, r.latest.Load())
			case <-r.packWake:
				lastBusy = time.Now()
				r.pack(ctx, r.latest.Load())
			case <-r.idleWake:
				// Config.IdleFlush: an entry arrived. Idle for a whole interval, it goes out now
				// and the timer starts over; otherwise the tick due within the interval takes it.
				if now := time.Now(); now.Sub(lastBusy) >= interval {
					lastBusy = now
					ticker.Reset(interval)
					r.pack(ctx, r.latest.Load())
				}
			case <-ticker.C:
				if r.hasWaiting() {
					lastBusy = time.Now()
				}
				r.pack(ctx, r.latest.Load())
			}
		}
	}()
	return nil
}

// Stop ends the background timer/block loop and performs one final graceful flush of any waiting
// entries before returning. Stored entries and transactions stay in the outbox.
func (r *Recorder) Stop(ctx context.Context) error {
	wasStarted := r.started.CompareAndSwap(true, false)
	select {
	case <-r.stop:
	default:
		close(r.stop)
	}
	r.wg.Wait()
	if wasStarted {
		flushCtx := ctx
		if flushCtx == nil {
			flushCtx = context.Background()
		}
		if flushCtx.Err() == nil {
			if _, hasDeadline := flushCtx.Deadline(); !hasDeadline {
				var cancel context.CancelFunc
				flushCtx, cancel = context.WithTimeout(flushCtx, defaultStopFlushTimeout)
				defer cancel()
			}
			r.pack(flushCtx, r.latest.Load())
		}
	}
	return nil
}

// Record implements dispatcher.Recorder: the entry is stored and goes out at the next block. The
// same entry bytes again are the same entry.
func (r *Recorder) Record(_ context.Context, b *dispatcher.Bundle) error {
	id, err := chaincli.DispatchEntryObjectID(r.cfg.ChainID, b.Entry)
	if err != nil {
		return fmt.Errorf("dispatch entry key: %w", err)
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(&taskv1.DispatchRecordEntryV1{
		Entry: &taskv1.DispatchRecordEntryV1_Dispatch{Dispatch: b.Entry},
	})
	if err != nil {
		return fmt.Errorf("encode dispatch entry: %w", err)
	}
	e := &entry{
		ObjectID: hex.EncodeToString(id[:]), SessionID: b.SessionID, Sequence: b.Sequence, TaskID: b.TaskID,
		TicketHash:  append([]byte(nil), b.Entry.GetRecord().GetDispatchTicketHash()...),
		TicketNonce: b.Entry.GetWinnerTicket().GetServiceAuthorizationNonce(),
		Worker:      b.Entry.GetAccept().GetMember().GetOperatorAddress(), Deadline: b.Deadline, Entry: raw,
		EarliestSubmit: b.Entry.GetSignedOrder().GetOrder().GetEarliestSubmitHeight(),
		BoundChange:    b.Entry.GetWinnerTicket().GetBoundChangeHeight(),
		DeadlineBlocks: b.DeadlineBlocks,
		OrderExpire:    b.Entry.GetSignedOrder().GetOrder().GetOrderExpireHeight(),
		InputTokens:    append([]byte(nil), b.InputTokens...),
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.withdrawn[string(e.TicketHash)]; ok {
		delete(r.withdrawn, string(e.TicketHash))
		r.log.Info("dispatch entry of a withdrawn ticket dropped", "session_id", e.SessionID, "order_sequence", e.Sequence)
		return nil
	}
	if _, ok := r.entries[e.ObjectID]; ok {
		return nil
	}
	op, err := putOp(entryKey(e.ObjectID), e)
	if err == nil {
		err = r.cfg.Store.WriteBatch(op)
	}
	if err != nil {
		return fmt.Errorf("store dispatch entry: %w", err)
	}
	r.entries[e.ObjectID] = e
	r.queuedAt[e.ObjectID] = time.Now()
	r.syncWaitingLocked(e)
	r.maybeWakePackLocked()
	r.wakeIdleLocked()
	return nil
}

// wakeIdleLocked tells the batch loop that an entry was handed over, for Config.IdleFlush; the
// loop decides whether the Recorder was idle. Caller holds r.mu.
func (r *Recorder) wakeIdleLocked() {
	if !r.cfg.IdleFlush || !r.started.Load() {
		return
	}
	select {
	case r.idleWake <- struct{}{}:
	default:
	}
}

// hasWaiting reports whether an entry waits to be packed (the count maybeWakePackLocked uses).
func (r *Recorder) hasWaiting() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.waitingCount > 0
}

func entryApproxBytes(e *entry) uint64 {
	return uint64(len(e.Entry)) + uint64(len(e.InputTokens)) + 8
}

func (r *Recorder) isWaitingForWakeLocked(e *entry) bool {
	return e.Tx == "" && !e.packing && !e.Withdrawn && !e.Held && !r.outOfGas[e.ObjectID] && !r.tooLarge[e.ObjectID]
}

// syncWaitingLocked maintains the O(1) waitingCount and waitingBytes counters for maybeWakePackLocked.
// Caller holds r.mu.
func (r *Recorder) syncWaitingLocked(e *entry) {
	if e == nil {
		return
	}
	want := r.entries[e.ObjectID] == e && r.isWaitingForWakeLocked(e)
	if want == e.countedWaiting {
		return
	}
	b := entryApproxBytes(e)
	if want {
		r.waitingCount++
		r.waitingBytes += b
		e.countedWaiting = true
		return
	}
	if r.waitingCount > 0 {
		r.waitingCount--
	}
	if r.waitingBytes >= b {
		r.waitingBytes -= b
	} else {
		r.waitingBytes = 0
	}
	e.countedWaiting = false
}

// maybeWakePackLocked signals the background loop in O(1) when waiting entries reach the effective
// entry count or byte size cap, without waiting for the next timer tick. Caller holds r.mu.
func (r *Recorder) maybeWakePackLocked() {
	if !r.started.Load() {
		return
	}
	params := r.params.Load()
	if params == nil {
		return
	}
	maxEntries := params.MaxEntries
	if r.cfg.BatchMaxEntries > 0 && r.cfg.BatchMaxEntries < maxEntries {
		maxEntries = r.cfg.BatchMaxEntries
	}
	if r.sizing.maxEntries != 0 && r.sizing.maxEntries < maxEntries {
		maxEntries = r.sizing.maxEntries
	}
	maxBytes := params.MaxBytes
	if r.cfg.BatchMaxBytes > 0 && r.cfg.BatchMaxBytes < maxBytes {
		maxBytes = r.cfg.BatchMaxBytes
	}
	if (maxEntries > 0 && r.waitingCount >= maxEntries) || (maxBytes > 0 && r.waitingBytes >= maxBytes) {
		select {
		case r.packWake <- struct{}{}:
		default:
		}
	}
}

// Withdraw implements dispatcher.Recorder: an entry not sent yet is dropped; a sent one, or one a
// transaction being signed carries, is marked
// so that its refusal changes nothing. A Withdraw that comes before the Record of its ticket
// drops that Record.
func (r *Recorder) Withdraw(_ context.Context, _ string, _ uint64, ticketHash [32]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.entries {
		if e.Takeover || string(e.TicketHash) != string(ticketHash[:]) {
			continue
		}
		var ops []kv.WriteOp
		if e.Tx == "" && !e.packing {
			r.removeLocked(e, &ops)
		} else {
			e.Withdrawn = true
			r.syncWaitingLocked(e)
			ops = append(ops, r.entryOp(e))
		}
		r.writeLocked(ops)
		return
	}
	r.withdrawn[string(ticketHash[:])] = r.latest.Load()
}

// OutboxState counts the record outbox.
type OutboxState struct {
	// Entries are the entries the chain has not resolved, takeover entries included; Waiting
	// those not carried by a transaction yet (they go out with the next block's record).
	Entries int `json:"entries"`
	Waiting int `json:"waiting"`
	// Takeovers are the takeover entries among Entries; Transactions the record transactions
	// followed on chain.
	Takeovers    int `json:"takeovers"`
	Transactions int `json:"transactions"`
}

// Outbox counts the record outbox.
func (r *Recorder) Outbox() OutboxState {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := OutboxState{Entries: len(r.entries), Transactions: len(r.txs)}
	for _, e := range r.entries {
		if e.Tx == "" {
			s.Waiting++
		}
		if e.Takeover {
			s.Takeovers++
		}
	}
	return s
}

// HandleChainEvent follows the head, the dispatch_recorded events of the sessions this Builder
// dispatches for and the events that move its compensation account. The caller feeds it every
// task chain event.
func (r *Recorder) HandleChainEvent(ev chaincli.ChainEvent) {
	r.cfg.Gate.HandleChainEvent(ev)
	r.resumeOnKeyEvent(ev)
	if ev.Type == chaincli.EventNewBlock && ev.Height > 0 {
		for {
			latest := r.latest.Load()
			if uint64(ev.Height) <= latest || r.latest.CompareAndSwap(latest, uint64(ev.Height)) {
				break
			}
		}
		select {
		case r.wake <- struct{}{}:
		default:
		}
		return
	}
	t, ok := ev.Typed.(chaincli.DispatchRecorded)
	if !ok {
		return
	}
	var fx effects
	r.mu.Lock()
	var ops []kv.WriteOp
	for _, e := range r.entries {
		if !e.Takeover && e.SessionID == t.SessionID && e.Sequence == t.OrderSequence && string(e.TicketHash) == string(t.TicketHash) {
			// The transaction carrying the entry executed: its result may never be read once
			// every entry it carries is resolved, so the sizing comes back here too.
			if e.Tx != "" {
				r.succeededLocked(e.Tx)
			}
			r.recordLocked(e, uint64(ev.Height), &ops, &fx)
		}
	}
	r.writeLocked(ops)
	r.mu.Unlock()
	fx.run(context.Background())
}

// onBlock checks the transactions out, resolves the entries past their deadline, reads the
// compensation account when due, releases the held entries whose sequence is next and sends the
// waiting entries.
func (r *Recorder) onBlock(ctx context.Context, height uint64) {
	r.pruneWithdrawn(height)
	r.checkTxs(ctx, height)
	r.expire(ctx, height)
	r.cfg.Gate.onBlock(ctx, height)
	r.release(ctx)
	r.pack(ctx, height)
}

// withdrawnKeepBlocks is how long a ticket withdrawn before its Record is remembered; the Record
// follows the accept at once, so this only bounds the memory of tickets never handed over.
const withdrawnKeepBlocks = 100

func (r *Recorder) pruneWithdrawn(height uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for ticket, at := range r.withdrawn {
		if at+withdrawnKeepBlocks < height {
			delete(r.withdrawn, ticket)
		}
	}
	if len(r.admittedNext) > 0 {
		active := make(map[string]bool, len(r.entries))
		for _, e := range r.entries {
			active[e.SessionID] = true
		}
		for sid := range r.admittedNext {
			if !active[sid] {
				delete(r.admittedNext, sid)
			}
		}
	}
}

// deadlineLocked is the last height e can be recorded at: max(earliest_submit_height,
// bound_change_height) + the record_deadline_blocks its session froze, never earlier than the
// deadline handed over and never past order_expire_height. The dispatcher decides with the same
// formula. A takeover entry has only the deadline handed over.
func (r *Recorder) deadlineLocked(e *entry) uint64 {
	if e.Takeover {
		return e.Deadline
	}
	return dispatcher.EffectiveRecordDeadline(e.Deadline, e.EarliestSubmit, e.BoundChange, e.DeadlineBlocks, e.OrderExpire)
}

func (r *Recorder) entryOp(e *entry) kv.WriteOp {
	op, err := putOp(entryKey(e.ObjectID), e)
	if err != nil {
		r.log.Error("record outbox entry not encoded", "session_id", e.SessionID, "order_sequence", e.Sequence, "err", err)
	}
	return op
}

func (r *Recorder) removeLocked(e *entry, ops *[]kv.WriteOp) {
	delete(r.entries, e.ObjectID)
	delete(r.queuedAt, e.ObjectID)
	delete(r.sentAt, e.ObjectID)
	delete(r.outOfGas, e.ObjectID)
	delete(r.tooLarge, e.ObjectID)
	r.syncWaitingLocked(e)
	*ops = append(*ops, deleteOp(entryKey(e.ObjectID)))
}

// writeLocked applies outbox writes whose memory change is already made. A failed write is
// logged: the entry comes back after a restart and the chain answers it again.
func (r *Recorder) writeLocked(ops []kv.WriteOp) {
	var valid []kv.WriteOp
	for _, op := range ops {
		if op.Key != "" {
			valid = append(valid, op)
		}
	}
	if len(valid) == 0 {
		return
	}
	if err := r.cfg.Store.WriteBatch(valid...); err != nil {
		r.log.Error("record outbox not written", "err", err)
	}
}

// effects are what resolving entries sets off; they run with no Recorder lock held.
type effects []func(context.Context)

func (fx *effects) add(f func(context.Context)) { *fx = append(*fx, f) }

func (fx effects) run(ctx context.Context) {
	for _, f := range fx {
		f(ctx)
	}
}

// notify sends the winner of e its record notice. The notice is a hint: the Worker checks the
// chain after the deadline, so a winner without a stream misses nothing it relies on.
func (r *Recorder) notify(ctx context.Context, e *entry, status taskv1.DispatchRecordStatusV1, code taskv1.DispatchRejectCodeV1, height uint64) {
	n := &nexusv1.RecordResultNoticeV1{DispatchTicketHash: e.TicketHash, Status: status, RejectCode: code, RecordedHeight: height}
	if _, _, err := dispatcher.SignRecordResultNotice(r.cfg.Signer.Key(), e.TicketNonce, n); err != nil {
		r.log.Error("record notice not signed", "session_id", e.SessionID, "order_sequence", e.Sequence, "err", err)
		return
	}
	frame := &nexusv1.DispatchStreamFrameV1{Message: &nexusv1.DispatchStreamFrameV1_RecordResult{RecordResult: n}}
	if err := r.cfg.Streams.Send(ctx, e.Worker, frame); err != nil {
		r.log.Info("record notice not sent", "worker", e.Worker, "session_id", e.SessionID, "order_sequence", e.Sequence, "status", status, "err", err)
	}
}

func isNotFound(err error) bool { return errors.Is(err, chaincli.ErrNotFound) }
