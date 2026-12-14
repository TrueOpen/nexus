// Package v1receipt is package A of the V1 off-chain wiring (dev/V1_OFFCHAIN_WIRING_PLAN.md): the
// Task Builder's V1 receipt and billing exit.
//
//   - Every V1 receipt this Builder holds goes on chain in a MsgBatchSubmitInferReceipts, with the
//     Builder's billing check of it (the D5 outcome mapped by C6, or PENDING + RULE_UNCOVERED with
//     the receipt's own quantity when there is none). The queue is a Pebble outbox: a receipt
//     queued is never lost, and one the chain took is never sent again (a done marker), across
//     crashes.
//   - Batches: an idle outbox sends at once; while a batch is on its way the next waits at most
//     batch_interval_ms (200) for company. A receipt near its deadline goes at once. A batch stays
//     within the chain's item and byte limits and the gas cap; it is simulated first (outside the
//     account sequence lock), an entry the chain would refuse is corrected to the fallback or taken
//     out, and a batch refused as a whole is split in two until the culprit is alone.
//   - A V1 receipt on chain without this Builder's billing check (the Worker's slow channel, or a
//     settlement held for a missing check) is an attestation debt, followed until the chain shows a
//     Task Builder check (MsgAttestSlowReceipts). Three triggers open one: the FSM's reconciliation,
//     the chain's EventInferReceiptAccepted, and a REJECTED batch entry whose receipt is on chain;
//     each debt is re-read from TaskBillingAttestation every block until settled.
//   - C6 write-back: EventTaskAuditConcluded takes back a counted billing anomaly on PASS.
//   - Dispatch pauses: EventModelEnvDispatchPaused/Resumed feed the dispatcher's pause gate.
package v1receipt

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/billingcheck"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
)

// Config is the effective v1.receipts section.
type Config struct {
	BatchInterval    time.Duration
	OutcomeWait      time.Duration
	SecondaryGrace   uint64
	DeadlineMargin   uint64
	MaxItems         uint32
	MaxBytes         uint64
	MaxGas           uint64
	ResultWaitBlocks uint64
	AlertFractionBps uint64
	// Tick is the loop's pace (0: 25ms); HeightPoll how often the chain height is read (0: 400ms);
	// ParamsRefresh how often the task parameters are read (0: 1 min).
	Tick          time.Duration
	HeightPoll    time.Duration
	ParamsRefresh time.Duration
}

func (c Config) withDefaults() Config {
	if c.BatchInterval <= 0 {
		c.BatchInterval = 200 * time.Millisecond
	}
	if c.OutcomeWait <= 0 {
		c.OutcomeWait = 1500 * time.Millisecond
	}
	if c.SecondaryGrace == 0 {
		c.SecondaryGrace = 3
	}
	if c.DeadlineMargin < 3 {
		c.DeadlineMargin = 3
	}
	if c.MaxGas == 0 {
		c.MaxGas = 10_000_000
	}
	if c.ResultWaitBlocks == 0 {
		c.ResultWaitBlocks = 6
	}
	if c.AlertFractionBps == 0 {
		c.AlertFractionBps = 1000
	}
	if c.Tick <= 0 {
		c.Tick = 25 * time.Millisecond
	}
	if c.HeightPoll <= 0 {
		c.HeightPoll = 400 * time.Millisecond
	}
	if c.ParamsRefresh <= 0 {
		c.ParamsRefresh = time.Minute
	}
	return c
}

// Outcomes is the D5 billing check (billingcheck.Service).
type Outcomes interface {
	Enabled() bool
	LookupSessionTaskOutcome(sessionID, taskID string) (billingcheck.TaskBillingOutcome, bool)
}

// Coord is what the outbox asks of the coordinator.
type Coord interface {
	V1Mode(ctx context.Context, taskID string) (bool, error)
	V1SelectedTaskBuilder(ctx context.Context, taskID string) error
	V1RequestTaskReconcile(taskID, reason string)
	V1TaskModel(taskID string) (string, bool)
	V1DispatchedHere(taskID string) bool
	SessionForTask(ctx context.Context, taskID string) (string, error)
}

// Retractor is the C6 anomaly tracker (billingcheck.AnomalyTracker).
type Retractor interface {
	OnAuditConcluded(modelID, worker, taskID string, conclusion taskv1.AuditConclusionV1, billingMismatchConfirmed bool, height uint64) billingcheck.WorkerBillingStatus
}

// Deps are the outbox's collaborators.
type Deps struct {
	Log    *slog.Logger
	Store  kv.Store
	Chain  Chain
	Submit coordinator.V1ReceiptSubmitter
	// Outcomes may be nil (billing check off): every text receipt then takes the fallback.
	Outcomes Outcomes
	// Force is the coordinator's forced-audit source (probe orders); nil forces nothing.
	Force func(taskID string) bool
	// Ops is the operator's budgeted forced audit; nil when off.
	Ops   *OpsForce
	Coord Coord
	// Tracker may be nil (billing demotion off).
	Tracker Retractor
	Pauses  *PauseSet
	Metrics *opsmetrics.Registry
	// EventLag is the V1 event bus lag (v1events.Bus.Lag); nil skips the lag alert.
	EventLag func() (uint64, bool)
	// Envs reads the chain's environment class of a (Worker, model) and its current dispatch
	// pauses (CHAINFIX1 queries); nil keeps the configured classes and the event-fed pauses only.
	Envs EnvSource
}

// Metric names (opsmetrics counter "v1_receipts", one label each).
const (
	CounterV1Receipts = "v1_receipts"
	StageV1ReceiptOn  = "v1_receipt_queued_to_chain"
)

// Service is the outbox.
type Service struct {
	cfg Config
	d   Deps
	log *slog.Logger

	mu       sync.Mutex
	models   taskModels
	receipts map[string]*receiptRecord
	debts    map[string]*debtRecord

	height   atomic.Uint64
	params   atomic.Pointer[taskv1.TaskParamsV1]
	heightAt time.Time
	paramsAt time.Time
	followAt time.Time
	// receiptFollowAt paces the receipt loop's block result reads (followAt the debt loop's).
	receiptFollowAt time.Time
	debtsAt         uint64
	opsAt           time.Time
	pruneAt         time.Time
	statsAt         time.Time
	lastSend        time.Time
	lastAttst       time.Time

	wake     chan struct{}
	debtWake chan struct{}
	notes    chan coordinator.V1ReceiptOnChain
	jobs     chan func(ctx context.Context)
	lagAt    time.Time
	// foreignDropAt rate-limits the full-backlog alert (s.mu).
	foreignDropAt time.Time
	// pauseSyncAt is when the pauses were last read from the chain (debt loop).
	pauseSyncAt time.Time

	statsMu sync.Mutex
	stats   Stats
	margins []int64 // last receipt inclusion margins to their due height (blocks), a ring

	cancel context.CancelFunc
	done   chan struct{}
	wg     sync.WaitGroup
}

// Stats summarises the outbox (diagnostics and the integration report).
type Stats struct {
	Queued, Applied, Noop, Rejected, Dropped           uint64
	Batches, BatchEntries, MaxBatch, TxFailed, Splits  uint64
	SimRefusedEntries, FieldsCorrected                 uint64
	AttestDebtsOpened, AttestApplied, AttestNoop       uint64
	AttestRejected, AttestBatches, DebtsSettled        uint64
	DebtsOverdueWindow, DebtsOverdueHold, HoldsExpired uint64
	Retractions, Pauses, Resumes                       uint64
	Fallbacks, D5Fields, FixedUnitFields               uint64
	OpsForced                                          uint64
	ResultMisses, ModeEscalations, EventLagAlerts      uint64
	JobsDropped, TxFailAlerts                          uint64
	// ForeignDebtsDropped: receipts of other Builders' orders not followed, the backup backlog
	// being full; AttestRefusalAlerts: alerts for attestations refused maxDebtRejections times.
	ForeignDebtsDropped, AttestRefusalAlerts uint64
	Outbox, Debts                            int
	MarginP1Blocks, MarginMinBlocks          int64
	// Account sequence lock (audit round 1 #7), from the submitter: dispatch records that had to
	// wait for it, and the V1 receipt sends that yielded to queued records.
	RecordLockWaits, RecordLockWaitMs, V1LockYields, V1LockYieldMs uint64
}

// LockStatser is the shared submitter's sequence lock accounting (coordinator.SeqLockStats).
type LockStatser interface {
	SeqLockStats() coordinator.SeqLockStats
}

// New returns the outbox; Start loads its state and starts it.
func New(cfg Config, d Deps) *Service {
	log := d.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Service{cfg: cfg.withDefaults(), d: d, log: log.With("component", "v1receipt"),
		receipts: make(map[string]*receiptRecord), debts: make(map[string]*debtRecord),
		wake: make(chan struct{}, 1), debtWake: make(chan struct{}, 1), notes: make(chan coordinator.V1ReceiptOnChain, 8192),
		jobs: make(chan func(context.Context), 8192)}
}

var _ coordinator.V1ReceiptSink = (*Service)(nil)

// Start loads the outbox, the debts, the pauses and the operator state, and starts the loop. Every
// receipt and debt loaded is compared with the chain before it is sent again.
func (s *Service) Start(ctx context.Context) error {
	receipts, err := loadAll[receiptRecord](s.d.Store, NSOutbox)
	if err != nil {
		return err
	}
	debts, err := loadAll[debtRecord](s.d.Store, NSAttestDebt)
	if err != nil {
		return err
	}
	if s.d.Pauses != nil {
		if err := s.d.Pauses.load(s.d.Store); err != nil {
			return err
		}
	}
	if err := s.d.Ops.load(s.d.Store); err != nil {
		return err
	}
	s.mu.Lock()
	for k, r := range receipts {
		if _, ok := s.receipts[k]; ok {
			continue // already taken from the store by an early EnqueueReceipt
		}
		r.Recovered = true
		s.receipts[k] = r
	}
	for k, d := range debts {
		if _, ok := s.debts[k]; !ok {
			s.debts[k] = d
		}
	}
	s.mu.Unlock()
	if len(receipts)+len(debts) > 0 {
		s.log.Info("V1 outbox recovered", "receipts", len(receipts), "attest_debts", len(debts))
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	s.cancel, s.done = cancel, make(chan struct{})
	// Three loops (audit round 1 #6): receipts (their deadlines must never wait for anything else),
	// attestation debts, and the event jobs; each does its own chain reads.
	s.wg.Add(3)
	go func() { defer s.wg.Done(); s.runReceipts(runCtx) }()
	go func() { defer s.wg.Done(); s.runDebts(runCtx) }()
	go func() { defer s.wg.Done(); s.runJobs(runCtx) }()
	go func() { s.wg.Wait(); close(s.done) }()
	return nil
}

// Stop ends the loop.
func (s *Service) Stop(ctx context.Context) error {
	if s.cancel == nil {
		return nil
	}
	s.cancel()
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Service) inc(label string) {
	if s.d.Metrics != nil {
		s.d.Metrics.Inc(CounterV1Receipts, label)
	}
}

func (s *Service) bump(f func(*Stats)) {
	s.statsMu.Lock()
	f(&s.stats)
	s.statsMu.Unlock()
}

// Stats returns a snapshot.
func (s *Service) Stats() Stats {
	s.mu.Lock()
	outbox, debts := len(s.receipts), len(s.debts)
	s.mu.Unlock()
	s.statsMu.Lock()
	defer s.statsMu.Unlock()
	st := s.stats
	st.Outbox, st.Debts = outbox, debts
	if ls, ok := s.d.Submit.(LockStatser); ok {
		l := ls.SeqLockStats()
		st.RecordLockWaits, st.RecordLockWaitMs, st.V1LockYields, st.V1LockYieldMs = l.RecordWaits, l.RecordWaitMs, l.V1Yields, l.V1YieldMs
	}
	if n := len(s.margins); n > 0 {
		sorted := append([]int64(nil), s.margins...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		st.MarginMinBlocks = sorted[0]
		st.MarginP1Blocks = sorted[(n-1)/100]
	}
	return st
}

// ---- Entry points ----

// EnqueueReceipt implements coordinator.V1ReceiptSink: the receipt is in Pebble before it returns.
func (s *Service) EnqueueReceipt(item coordinator.V1ReceiptItem) error {
	if item.Receipt == nil || item.TaskID == "" {
		return errors.New("v1receipt: receipt and task id are required")
	}
	raw, err := proto.Marshal(item.Receipt)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.receipts[item.TaskID]; ok {
		return nil
	}
	// The coordinator can recover its tasks before this module started (audit round 1 #10): a
	// stored record is taken as it is (its hash, fields and forced-audit flag), never overwritten.
	if raw, found, err := s.d.Store.GetWithError(NSOutbox, item.TaskID); err != nil {
		return err
	} else if found {
		var stored receiptRecord
		if err := json.Unmarshal(raw, &stored); err == nil {
			stored.Recovered = true
			s.receipts[item.TaskID] = &stored
			return nil
		}
	}
	if _, done, err := s.d.Store.GetWithError(NSDone, item.TaskID); err != nil {
		return err
	} else if done {
		return nil
	}
	rec := &receiptRecord{
		TaskID: item.TaskID, SessionID: item.SessionID, Worker: item.Worker, ModelID: item.ModelID,
		TaskType: item.TaskType, MaxOutputTokens: item.MaxOutputTokens, Receipt: raw,
		Units: item.Receipt.GetGeneratedTokenCount(), InferDeadline: item.InferDeadlineHeight,
		Expiry: item.Receipt.GetExpiryHeight(), Primary: item.Primary, EnqueuedMS: time.Now().UnixMilli(),
		receipt: item.Receipt,
	}
	if !item.Primary {
		base := item.ObservedHeight
		if base == 0 {
			base = s.height.Load()
		}
		rec.NotBefore = base + s.cfg.SecondaryGrace
	}
	op, err := putJSON(NSOutbox, item.TaskID, rec)
	if err != nil {
		return err
	}
	if err := s.d.Store.WriteBatch(op); err != nil {
		return err
	}
	s.receipts[item.TaskID] = rec
	s.models.put(item.TaskID, item.ModelID)
	s.bump(func(st *Stats) { st.Queued++ })
	s.inc("queued")
	s.poke()
	return nil
}

// NoteReceiptOnChain implements coordinator.V1ReceiptSink.
func (s *Service) NoteReceiptOnChain(note coordinator.V1ReceiptOnChain) {
	select {
	case s.notes <- note:
		s.poke()
	default:
		s.log.Warn("V1 receipt-on-chain note dropped: queue full (the chain event and the debt scan still cover it)",
			"task_id", note.TaskID)
	}
}

// ---- Loops ----

func (s *Service) pokeDebts() {
	select {
	case s.debtWake <- struct{}{}:
	default:
	}
}

// runReceipts reads the height and the parameters, follows the receipt batches and sends receipts.
func (s *Service) runReceipts(ctx context.Context) {
	tick := time.NewTicker(s.cfg.Tick)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-tick.C:
		}
		s.stepReceipts(ctx)
	}
}

// runDebts takes the FSM notes and works the attestation debts once per block.
func (s *Service) runDebts(ctx context.Context) {
	tick := time.NewTicker(s.cfg.Tick)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.debtWake:
		case <-tick.C:
		}
		s.drainNotes()
		s.watchEventLag()
		if now := time.Now(); now.Sub(s.pauseSyncAt) >= pauseResync {
			s.pauseSyncAt = now
			s.syncPausesFromChain(ctx)
		}
		h := s.height.Load()
		if h == 0 || s.params.Load() == nil {
			continue
		}
		now := time.Now()
		if now.Sub(s.followAt) >= s.cfg.HeightPoll/2 {
			s.followAt = now
			s.followDebtResults(ctx, h)
		}
		if h != s.debtsAt {
			s.debtsAt = h
			s.processDebts(ctx, h, now)
		}
		s.resolveEnvClasses(ctx)
	}
}

// runJobs runs what the event handlers hand over (reconcile requests).
func (s *Service) runJobs(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case f := <-s.jobs:
			jctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			f(jctx)
			cancel()
		}
	}
}

// do hands f to the jobs loop. A full queue drops it with an alert (audit round 1 #15); nothing
// that keeps money right goes through here: the C6 write-back runs inline in its handler.
func (s *Service) do(f func(ctx context.Context)) {
	select {
	case s.jobs <- f:
	default:
		s.bump(func(st *Stats) { st.JobsDropped++ })
		s.inc("job_dropped")
		s.log.Warn("V1 outbox job queue full; job dropped", "alert", "v1_job_dropped")
	}
}

func (s *Service) drainNotes() {
	for {
		select {
		case n := <-s.notes:
			s.openDebt(n.TaskID, n.SessionID, n.Worker, n.ModelID, n.TaskType, n.Primary, n.Height, "fsm", n.Primary)
		default:
			return
		}
	}
}

// watchEventLag alerts while the V1 event bus is further behind than pause_propagation_grace_blocks
// (audit round 1 #8): a dispatch pause the bus has not delivered yet lets orders through that the
// chain refuses after H_cut + grace. One block of lag is the bus's polling granularity, not a fault,
// and a chain with V1 off has no pauses: neither alerts (real chain, transition period: grace 0 and a
// steady 1-block lag alerted every minute).
func (s *Service) watchEventLag() {
	if s.d.EventLag == nil {
		return
	}
	if on, known := s.ChainV1Now(); !known || !on {
		return
	}
	lag, known := s.d.EventLag()
	grace := s.params.Load().GetVerification().GetPausePropagationGraceBlocks()
	if !known || lag <= grace+1 {
		return
	}
	s.bump(func(st *Stats) { st.EventLagAlerts++ })
	if now := time.Now(); now.Sub(s.lagAt) >= time.Minute {
		s.lagAt = now
		s.log.Error("V1 event bus is further behind than the dispatch pause grace: a pause may not be applied in time",
			"alert", "v1_events_lag_over_pause_grace", "lag_blocks", lag, "grace_blocks", grace)
	}
}

func (s *Service) stepReceipts(ctx context.Context) {
	now := time.Now()
	if now.Sub(s.heightAt) >= s.cfg.HeightPoll {
		s.heightAt = now
		qctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		if h, err := s.d.Chain.LatestHeight(qctx); err == nil && h > s.height.Load() {
			s.height.Store(h)
			s.pokeDebts()
		}
		cancel()
	}
	if s.params.Load() == nil || now.Sub(s.paramsAt) >= s.cfg.ParamsRefresh {
		s.paramsAt = now
		qctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		if p, err := s.d.Chain.Params(qctx); err == nil {
			s.params.Store(p)
			if s.d.Pauses != nil {
				s.d.Pauses.SetGrace(p.GetVerification().GetPausePropagationGraceBlocks())
			}
		} else if s.params.Load() == nil {
			s.log.Warn("task parameters unreadable; the outbox waits", "err", err)
		}
		cancel()
	}
	h := s.height.Load()
	if h == 0 || s.params.Load() == nil {
		return
	}
	if now.Sub(s.receiptFollowAt) >= s.cfg.HeightPoll/2 {
		s.receiptFollowAt = now
		s.followReceiptResults(ctx, h)
	}
	s.sendReceipts(ctx, h, now)
	if s.d.Ops != nil && now.Sub(s.opsAt) >= time.Duration(s.d.Ops.cfg.RequestPoll())*time.Second {
		s.opsAt = now
		s.d.Ops.readRequests(s.d.Store, h)
	}
	if now.Sub(s.pruneAt) >= 5*time.Minute {
		s.pruneAt = now
		s.pruneDone(h)
	}
	if now.Sub(s.statsAt) >= time.Minute {
		s.statsAt = now
		s.logStats()
	}
}

func (s *Service) logStats() {
	st := s.Stats()
	if st.Queued+st.AttestDebtsOpened+st.Retractions+st.Pauses+st.ModeEscalations == 0 {
		return
	}
	s.log.Info("V1 outbox", "outbox", st.Outbox, "attest_debts", st.Debts, "queued", st.Queued, "applied", st.Applied,
		"noop", st.Noop, "rejected", st.Rejected, "dropped", st.Dropped, "batches", st.Batches, "max_batch", st.MaxBatch,
		"tx_failed", st.TxFailed, "splits", st.Splits, "result_misses", st.ResultMisses, "attest_debts_opened", st.AttestDebtsOpened,
		"attest_applied", st.AttestApplied, "attest_noop", st.AttestNoop, "debts_settled", st.DebtsSettled,
		"holds_expired", st.HoldsExpired, "fallbacks", st.Fallbacks, "d5_fields", st.D5Fields,
		"fixed_unit_fields", st.FixedUnitFields, "ops_forced", st.OpsForced, "retractions", st.Retractions,
		"pauses", st.Pauses, "resumes", st.Resumes, "mode_escalations", st.ModeEscalations,
		"event_lag_alerts", st.EventLagAlerts, "jobs_dropped", st.JobsDropped,
		"foreign_debts_dropped", st.ForeignDebtsDropped, "attest_refusal_alerts", st.AttestRefusalAlerts,
		"margin_p1_blocks", st.MarginP1Blocks, "margin_min_blocks", st.MarginMinBlocks,
		"record_lock_waits", st.RecordLockWaits, "record_lock_wait_ms", st.RecordLockWaitMs,
		"v1_lock_yields", st.V1LockYields, "v1_lock_yield_ms", st.V1LockYieldMs)
}

func (s *Service) pruneDone(h uint64) {
	if h <= doneRetentionBlocks {
		return
	}
	var ops []kv.WriteOp
	_ = s.d.Store.Scan(NSDone, func(key string, val []byte) bool {
		var at uint64
		for _, c := range val {
			if c < '0' || c > '9' {
				break
			}
			at = at*10 + uint64(c-'0')
		}
		if at+doneRetentionBlocks < h {
			ops = append(ops, del(NSDone, key))
		}
		return len(ops) < 4096
	})
	if len(ops) > 0 {
		_ = s.d.Store.WriteBatch(ops...)
	}
}

func (s *Service) taskPeriod(h uint64) uint64 {
	p := s.params.Load().GetVerification().GetBatchSettlementPeriodBlocks()
	if p == 0 {
		return 0
	}
	return h / p
}

// forced decides once whether a task's billing check carries ops_force_audit: a probe order or
// another registered source (coordinator ForceAuditSet), else the operator's budgeted request.
func (s *Service) forced(taskID, worker string, h uint64) (bool, []kv.WriteOp) {
	if s.d.Force != nil && s.d.Force(taskID) {
		return true, nil
	}
	ok, op, has := s.d.Ops.Take(taskID, worker, s.taskPeriod(h))
	var ops []kv.WriteOp
	if has {
		ops = append(ops, op)
	}
	if ok {
		s.bump(func(st *Stats) { st.OpsForced++ })
	}
	return ok, ops
}

func hexID(raw []byte) string { return hex.EncodeToString(raw) }

// ChainV1Now reports whether the chain's current task parameters run the V1 protocol (known false
// until the parameters were read once).
func (s *Service) ChainV1Now() (on, known bool) {
	p := s.params.Load()
	if p == nil {
		return false, false
	}
	return coordinator.V1ModeOfParams(p), true
}

// EscalateUnknownMode implements coordinator.V1ReceiptSink (audit round 1 #3): a receipt whose
// task's V1 mode still cannot be read goes to the outbox once it is within the deadline margin
// (plus a few blocks to land) of min(infer deadline - self-rescue margin, expiry), when the chain
// runs V1 now. For a pre-V1 task the batch entry is only REJECTED: it takes no quota.
func (s *Service) EscalateUnknownMode(inferDeadline, expiry, height uint64) bool {
	on, known := s.ChainV1Now()
	if !known || !on || height == 0 {
		return false
	}
	r := receiptRecord{InferDeadline: inferDeadline, Expiry: expiry}
	due := r.due(s.params.Load().GetDeadlines().GetSelfRescueMarginBlocks())
	if height+s.cfg.DeadlineMargin+5 < due {
		return false
	}
	s.bump(func(st *Stats) { st.ModeEscalations++ })
	s.inc("mode_escalated")
	return true
}
