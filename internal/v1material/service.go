// Package v1material is the Task Builder side of package B of the V1
// off-chain wiring (dev/V1_OFFCHAIN_WIRING_PLAN.md, 包 B nexus 第 1–2 条):
//
//   - the recheck trigger: on EventV1DataUnavailableReported with reason
//     BUILDER_UNAVAILABLE and this Task Builder as the holder_builder, the
//     report is queued (in Pebble, with the event bus cursor), the locked
//     material is rechecked (auditmat.Service.Recheck) and the ruling goes on
//     chain as MsgResolveMaterialDispute through the shared signed submitter;
//   - the events that keep the material plane's panel cache current
//     (auditmat.ChainPanel made by NewEventPanel);
//   - the serve ledger: how this Task Builder answered each Verifier's
//     download requests, which Verifiers received the whole locked object
//     through its download proxy, and when it was down or stalled. A report is
//     ruled false only when the reporter received the whole locked object
//     before it reported and this Task Builder neither failed nor refused it
//     nor was down in between (LEAD_DECISIONS 第 1 条); otherwise an intact
//     object is ruled infrastructure. Reports made without a whole download
//     are counted per Verifier for governance review.
//
// One report is one ruling (the chain closes the reporter's open report when
// it accepts a ruling and refuses a second one). The queue (NSDispute) is
// written by the bus only; the loop keeps its own state per report
// (NSDisputeState) and never rewrites the bus's records. A report is given up
// only once the query node is at or past the report's height and the chain
// keeps refusing it (with back-off; a ruling against anyone keeps being refused
// falls back to infrastructure), or when the task left the state a ruling
// needs (concluded, material re-requested, another holder). The chain counts a
// BUILDER_UNAVAILABLE report still unruled builder_silent_outage_threshold_blocks
// after it was made against the holder; a ruling still missing at half that is
// alerted.
package v1material

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/auditmat"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/v1events"
)

// Event names package B follows on the V1 event bus.
const (
	EventDataUnavailableReported = "task.v1.EventV1DataUnavailableReported"
	EventMaterialDisputeResolved = "task.v1.EventV1MaterialDisputeResolved"
	EventTaskAuditConcluded      = "task.v1.EventTaskAuditConcluded"
	EventPanelAssigned           = "task.v1.EventV1PanelAssigned"
	EventPanelBackupActivated    = "task.v1.EventV1PanelBackupActivated"
	EventReferenceArbRequested   = "task.v1.EventV1ReferenceArbRequested"
	EventPanelConcluded          = "task.v1.EventV1PanelConcluded"
	EventVerifierFault           = "task.v1.EventV1VerifierFault"
	EventMaterialLocked          = "task.v1.EventV1MaterialLocked"
)

// Pebble namespaces of package B (nexus).
const (
	// NSDispute holds the BUILDER_UNAVAILABLE reports this Task Builder must
	// rule on (disputeRecord); key = task hex|reporter|stage. Written by the
	// event bus handlers only.
	NSDispute kv.Namespace = "v1material/dispute"
	// NSDisputeState is the loop's state of one report (disputeState); key =
	// the NSDispute key|report height. Written by the loop only.
	NSDisputeState kv.Namespace = "v1material/dispute_state"
	// NSServe holds how this Task Builder answered a Verifier's download
	// requests (serveRecord); key = task hex|verifier.
	NSServe kv.Namespace = "v1material/serve"
	// NSAlive holds the last height this process was known alive ("alive")
	// and the intervals it was down or stalled ("gaps").
	NSAlive kv.Namespace = "v1material/alive"
	// NSNoDownload counts, per Verifier operator, its BUILDER_UNAVAILABLE
	// reports on material this Task Builder holds made without a whole
	// download of it (noDownloadRecord); key = the operator address.
	NSNoDownload kv.Namespace = "v1material/report_without_download"
)

// CounterV1Material is the opsmetrics counter of this package; labels:
// queued, ruled_infra, ruled_false_report, ruled_corrupt, ruled_expired,
// guarded (a false-report ruling turned into an infrastructure one by the
// serve ledger), fallback_infra (a ruling the chain kept refusing turned into
// an infrastructure one), resolved, dropped, late, send_error, refused,
// delivered (the proxy sent a whole object), report_never_asked,
// report_without_full_download, ledger_write_error, stall.
const CounterV1Material = "v1_material"

// Defaults and bounds.
const (
	DefaultResendAfterBlocks = 6
	DefaultPeriod            = time.Second
	// DefaultRecheckTimeout bounds one recheck as a whole; its steps (facts,
	// key, object) have their own deadlines in auditmat.
	DefaultRecheckTimeout = 10 * time.Minute
	// DefaultSilentThreshold is builder_silent_outage_threshold_blocks'
	// recommended value, used when the parameter cannot be read.
	DefaultSilentThreshold = 40
	// DefaultParallelTasks bounds the tasks rechecked at once.
	DefaultParallelTasks = 4
	// verdictTTLBlocks: a recheck of one (task, locked material) is reused
	// for every reporter for this many blocks.
	verdictTTLBlocks = 10
	// maxNonInfraRefusals: a ruling against someone refused this many times
	// falls back to an infrastructure ruling.
	maxNonInfraRefusals = 3
	// maxRefusals: an infrastructure ruling refused this many times is given
	// up (alerted); the report then runs out its chain windows.
	maxRefusals   = 8
	maxBackoff    = 64
	aliveEvery    = 3
	maxGaps       = 64
	stallBlocks   = 5
	stallPeriod   = time.Second
	stallTimeout  = 2 * time.Second
	recheckReport = "the report is not proven false: "
	// serveRetentionBlocks drops records of tasks whose conclusion was never
	// seen (above max_audit_lifecycle_blocks' recommended 195000).
	serveRetentionBlocks = 250_000
	gcEveryBlocks        = 1000
)

// Chain is what the service reads from the chain (the query node).
type Chain interface {
	LatestHeight(ctx context.Context) (uint64, error)
	// AuditMaterial is task.v1.Query/V1AuditMaterial; an unknown task wraps
	// auditmat.ErrNotFound.
	AuditMaterial(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error)
	// SilentThresholdBlocks is builder_silent_outage_threshold_blocks of the
	// current task parameters; 0 when unknown.
	SilentThresholdBlocks(ctx context.Context) uint64
}

// Rechecker rules on the locked material (auditmat.Service).
type Rechecker interface {
	Recheck(ctx context.Context, taskID []byte) (auditmat.Ruling, error)
}

// Tx sends the ruling with the Task Builder's account signer (the shared
// signed submitter, so the account sequence is not raced).
type Tx interface {
	Address() string
	// SimulateDispute dry-runs the ruling; an error means the simulation could
	// not run (the ruling is then sent anyway: the chain refuses a duplicate).
	SimulateDispute(ctx context.Context, msg *taskv1.MsgResolveMaterialDispute) (chaincli.SimResult, error)
	SendDispute(ctx context.Context, msg *taskv1.MsgResolveMaterialDispute) error
}

// Panel is the material plane's panel cache (auditmat.ChainPanel).
type Panel interface {
	Assigned(taskID []byte, primaries []string)
	Invalidate(taskID []byte)
	Forget(taskID []byte)
}

// Config of the service.
type Config struct {
	// Self is this Task Builder's operator address (MaterialLockState.holder_builder).
	Self string
	// ResendAfterBlocks is how long a sent ruling waits for its event before
	// it is checked and sent again.
	ResendAfterBlocks uint64
	Period            time.Duration
	RecheckTimeout    time.Duration
	ParallelTasks     int
}

// Deps of the service.
type Deps struct {
	Log     *slog.Logger
	Store   kv.Store
	Chain   Chain
	Recheck Rechecker
	Tx      Tx
	// Panel may be nil (no cache to keep current).
	Panel   Panel
	Metrics *opsmetrics.Registry
}

// Stats are the service counters (tests, the operator summary).
type Stats struct {
	Queued, Sent, Resolved, Dropped, Guarded, Late, SendErrors, Refused, FallbackInfra uint64
	// ReportsNeverAsked / ReportsWithoutFullDownload count the reports whose
	// reporter never asked for the material, or asked but did not receive
	// all of it before reporting (one per report).
	ReportsNeverAsked, ReportsWithoutFullDownload uint64
	LedgerWriteErrors, Stalls                     uint64
	Rulings                                       map[string]uint64
	Pending                                       int
}

// Service is the recheck trigger and the serve ledger.
type Service struct {
	cfg Config
	d   Deps

	// storeMu orders the read-modify-writes of the records this service's
	// own goroutines write (serve ledger, loop state, counts).
	storeMu sync.Mutex

	mu    sync.Mutex
	stats Stats
	// tasks indexes the tasks with local records, so that a conclusion of
	// any other task costs nothing (round-01 M4).
	tasks map[string]bool
	// verdicts caches a recheck per (task, locked height).
	verdicts map[string]verdict
	// ledgerFailAt is the last height a serve ledger write failed at
	// (ledgerFailUnknown when the height was unknown) (round-01 D1-g).
	ledgerFailAt      uint64
	ledgerFailUnknown bool
	aliveAt           uint64
	aliveSeen         bool
	gcAt              uint64
	cancel            context.CancelFunc
	done              chan struct{}
	wake              chan struct{}
}

type verdict struct {
	ruling auditmat.Ruling
	at     uint64
}

// New builds the service.
func New(cfg Config, d Deps) *Service {
	if cfg.ResendAfterBlocks == 0 {
		cfg.ResendAfterBlocks = DefaultResendAfterBlocks
	}
	if cfg.Period <= 0 {
		cfg.Period = DefaultPeriod
	}
	if cfg.RecheckTimeout <= 0 {
		cfg.RecheckTimeout = DefaultRecheckTimeout
	}
	if cfg.ParallelTasks <= 0 {
		cfg.ParallelTasks = DefaultParallelTasks
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	s := &Service{cfg: cfg, d: d, wake: make(chan struct{}, 1), stats: Stats{Rulings: map[string]uint64{}},
		tasks: map[string]bool{}, verdicts: map[string]verdict{}}
	s.loadIndex()
	return s
}

// disputeRecord is one queued BUILDER_UNAVAILABLE report (bus-written).
type disputeRecord struct {
	TaskID       string `json:"task_id"`
	Reporter     string `json:"reporter"`
	Stage        int32  `json:"stage"`
	ReportHeight uint64 `json:"report_height"`
	// LockedHeight is MaterialLockState.locked_height of the material the
	// report is about.
	LockedHeight uint64 `json:"locked_height"`
	// ResolvedHeight is the height of a ruling on the reporter seen after the
	// report (EventV1MaterialDisputeResolved); the loop then confirms with a
	// simulation that the report is closed (round-01 M3: the event does not
	// name the stage).
	ResolvedHeight uint64 `json:"resolved_height,omitempty"`
}

// disputeState is the loop's state of one report (loop-written).
type disputeState struct {
	NextHeight uint64 `json:"next_height,omitempty"`
	Attempts   uint32 `json:"attempts,omitempty"`
	// SentHeight / Outcome are the last ruling sent (written before the
	// broadcast).
	SentHeight  uint64 `json:"sent_height,omitempty"`
	Outcome     int32  `json:"outcome,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	AlertedLate bool   `json:"alerted_late,omitempty"`
	// Refusals counts the simulations the chain refused at a height at or
	// past the report's; Failures the failed rechecks (both back off).
	Refusals          uint32 `json:"refusals,omitempty"`
	Failures          uint32 `json:"failures,omitempty"`
	NoDownloadCounted bool   `json:"no_download_counted,omitempty"`
	Dropped           bool   `json:"dropped,omitempty"`
	DropWhy           string `json:"drop_why,omitempty"`
}

func disputeKey(taskHex, reporter string, stage int32) string {
	return fmt.Sprintf("%s|%s|%d", taskHex, reporter, stage)
}

func stateKey(key string, rec disputeRecord) string {
	return fmt.Sprintf("%s|%d", key, rec.ReportHeight)
}

// serveRecord is how this Task Builder answered one Verifier on one task.
type serveRecord struct {
	// LastAttemptHeight is the last authenticated download request, whatever
	// its answer.
	LastAttemptHeight uint64 `json:"last_attempt_height,omitempty"`
	LastIssuedHeight  uint64 `json:"last_issued_height,omitempty"`
	LastFaultHeight   uint64 `json:"last_fault_height,omitempty"`
	FaultWhy          string `json:"fault_why,omitempty"`
	// LastRefusedHeight: this Task Builder refused the Verifier from its view
	// of the chain (no seat, not locked, not the holder); its view may have
	// been behind (round-01 D1-d).
	LastRefusedHeight uint64 `json:"last_refused_height,omitempty"`
	RefusedWhy        string `json:"refused_why,omitempty"`
	// LastCancelHeight: the Verifier went away before the answer.
	LastCancelHeight uint64 `json:"last_cancel_height,omitempty"`
	// LastOverQuotaHeight: the Verifier was refused for holding its whole
	// download quota (its own doing).
	LastOverQuotaHeight uint64 `json:"last_over_quota_height,omitempty"`
	// UnknownHeight: an outcome was observed while the chain height was
	// unknown; it is then held against no one but this Task Builder
	// (round-01 D1-b).
	UnknownHeight bool `json:"unknown_height,omitempty"`
	// Deliveries are the heights the proxy wrote a whole locked object to
	// the Verifier, by bundle hash (hex); the earliest per bundle is kept.
	Deliveries map[string]uint64 `json:"deliveries,omitempty"`
}

// noDownloadRecord counts one Verifier's reports made without a whole download.
type noDownloadRecord struct {
	NeverAsked     uint64 `json:"never_asked"`
	NoFullDownload uint64 `json:"no_full_download"`
	LastTask       string `json:"last_task"`
	LastHeight     uint64 `json:"last_height"`
}

// gap is a height interval this process was down or stalled: alive at From,
// running again at To.
type gap struct {
	From uint64 `json:"from"`
	To   uint64 `json:"to"`
}

// Register puts the handlers on the bus. Every handler returns at once; the
// report queue is written with the bus cursor, so a report is queued exactly
// once across a crash.
func (s *Service) Register(bus *v1events.Bus) error {
	for name, h := range map[string]v1events.Handler{
		EventDataUnavailableReported: s.onReported,
		EventMaterialDisputeResolved: s.onResolved,
		EventTaskAuditConcluded:      s.onConcluded,
		EventPanelAssigned:           s.onAssigned,
		EventPanelBackupActivated:    s.onPanelChange,
		EventReferenceArbRequested:   s.onPanelChange,
		EventPanelConcluded:          s.onPanelChange,
		EventVerifierFault:           s.onPanelChange,
		EventMaterialLocked:          s.onPanelChange,
	} {
		if err := bus.Register(name, h); err != nil {
			return fmt.Errorf("register %s: %w", name, err)
		}
	}
	return nil
}

func (s *Service) inc(label string) {
	if s.d.Metrics != nil {
		s.d.Metrics.Inc(CounterV1Material, label)
	}
}

func (s *Service) count(f func(*Stats)) {
	s.mu.Lock()
	f(&s.stats)
	s.mu.Unlock()
}

func (s *Service) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func taskOfKey(key string) string {
	if i := strings.IndexByte(key, '|'); i > 0 {
		return key[:i]
	}
	return key
}

// loadIndex builds the task index from the stored records.
func (s *Service) loadIndex() {
	for _, ns := range []kv.Namespace{NSDispute, NSServe} {
		_ = s.d.Store.Scan(ns, func(key string, _ []byte) bool {
			s.tasks[taskOfKey(key)] = true
			return true
		})
	}
}

func (s *Service) indexTask(th string) {
	s.mu.Lock()
	s.tasks[th] = true
	s.mu.Unlock()
}

// onReported queues a BUILDER_UNAVAILABLE report this Task Builder holds the
// material of.
func (s *Service) onReported(_ context.Context, ev v1events.Event) ([]kv.WriteOp, error) {
	m, ok := ev.Msg.(*taskv1.EventV1DataUnavailableReported)
	if !ok {
		s.d.Log.Warn("EventV1DataUnavailableReported undecodable; skipped", "err", ev.DecodeErr)
		return nil, nil
	}
	if s.d.Panel != nil {
		// WORKER_EVIDENCE_INVALID hands the task to the reference group.
		s.d.Panel.Invalidate(m.GetTaskId())
	}
	if m.GetReason() != taskv1.DataUnavailableReasonV1_DATA_UNAVAILABLE_REASON_V1_BUILDER_UNAVAILABLE ||
		m.GetHolderBuilder() == "" || m.GetHolderBuilder() != s.cfg.Self || len(m.GetTaskId()) != 32 {
		return nil, nil
	}
	th := hex.EncodeToString(m.GetTaskId())
	height := m.GetHeight()
	if height == 0 {
		height = ev.Position.Height
	}
	rec := disputeRecord{TaskID: th, Reporter: m.GetReporter(), Stage: int32(m.GetStage()), ReportHeight: height,
		LockedHeight: m.GetMaterialLockedHeight()}
	key := disputeKey(th, rec.Reporter, rec.Stage)
	if raw, found, err := s.d.Store.GetWithError(NSDispute, key); err != nil {
		return nil, err // transient: the bus retries this event
	} else if found {
		var old disputeRecord
		if json.Unmarshal(raw, &old) == nil && old.ReportHeight == rec.ReportHeight && old.LockedHeight == rec.LockedHeight {
			return nil, nil // a replay of the same event
		}
	}
	val, err := json.Marshal(rec)
	if err != nil {
		return nil, nil
	}
	s.indexTask(th)
	s.count(func(st *Stats) { st.Queued++ })
	s.inc("queued")
	s.d.Log.Info("material report on a bundle this Task Builder holds; rechecking", "task", th, "reporter", rec.Reporter,
		"stage", m.GetStage().String(), "report_height", height, "material_locked_height", rec.LockedHeight)
	s.poke()
	return []kv.WriteOp{{NS: NSDispute, Key: key, Val: val}}, nil
}

// onResolved marks the reporter's queued reports made before the ruling. It
// deletes nothing: the event does not say which stage's report it closed, so
// the loop confirms each with a simulation (round-01 M3).
func (s *Service) onResolved(_ context.Context, ev v1events.Event) ([]kv.WriteOp, error) {
	m, ok := ev.Msg.(*taskv1.EventV1MaterialDisputeResolved)
	if !ok {
		s.d.Log.Warn("EventV1MaterialDisputeResolved undecodable; skipped", "err", ev.DecodeErr)
		return nil, nil
	}
	if s.d.Panel != nil {
		// A false-report ruling wakes a substitute; an infrastructure one
		// excuses the panel.
		s.d.Panel.Invalidate(m.GetTaskId())
	}
	th := hex.EncodeToString(m.GetTaskId())
	s.mu.Lock()
	known := s.tasks[th]
	s.mu.Unlock()
	if !known {
		return nil, nil
	}
	recs, err := s.disputes(th + "|" + m.GetReporterVerifier() + "|")
	if err != nil {
		return nil, err
	}
	var ops []kv.WriteOp
	for key, rec := range recs {
		if rec.ReportHeight > ev.Position.Height || rec.ResolvedHeight != 0 {
			continue
		}
		rec.ResolvedHeight = ev.Position.Height
		val, _ := json.Marshal(rec)
		ops = append(ops, kv.WriteOp{NS: NSDispute, Key: key, Val: val})
		s.d.Log.Info("material ruling accepted on chain", "task", th, "reporter", rec.Reporter, "outcome", m.GetOutcome().String(),
			"report_height", rec.ReportHeight, "ruled_height", ev.Position.Height, "blocks", ev.Position.Height-rec.ReportHeight)
		s.count(func(st *Stats) { st.Resolved++ })
		s.inc("resolved")
	}
	if len(ops) > 0 {
		s.poke()
	}
	return ops, nil
}

// onConcluded drops everything kept for a concluded task; a task without
// local records costs one map lookup (round-01 M4).
func (s *Service) onConcluded(_ context.Context, ev v1events.Event) ([]kv.WriteOp, error) {
	m, ok := ev.Msg.(*taskv1.EventTaskAuditConcluded)
	if !ok {
		return nil, nil
	}
	if s.d.Panel != nil {
		s.d.Panel.Forget(m.GetTaskId())
	}
	th := hex.EncodeToString(m.GetTaskId())
	s.mu.Lock()
	known := s.tasks[th]
	delete(s.tasks, th)
	delete(s.verdicts, th)
	s.mu.Unlock()
	if !known {
		return nil, nil
	}
	var ops []kv.WriteOp
	for _, ns := range []kv.Namespace{NSDispute, NSDisputeState, NSServe} {
		err := s.d.Store.Scan(ns, func(key string, val []byte) bool {
			if !strings.HasPrefix(key, th+"|") {
				return true
			}
			if ns == NSDispute {
				var rec disputeRecord
				if json.Unmarshal(val, &rec) == nil && rec.ResolvedHeight == 0 {
					s.d.Log.Warn("audit concluded with a material report this Task Builder never saw ruled on chain", "task", th,
						"reporter", rec.Reporter, "report_height", rec.ReportHeight, "concluded_height", ev.Position.Height)
				}
			}
			ops = append(ops, kv.WriteOp{NS: ns, Key: key, Delete: true})
			return true
		})
		if err != nil {
			return nil, err
		}
	}
	return ops, nil
}

func (s *Service) onAssigned(_ context.Context, ev v1events.Event) ([]kv.WriteOp, error) {
	m, ok := ev.Msg.(*taskv1.EventV1PanelAssigned)
	if ok && s.d.Panel != nil {
		if len(m.GetPrimaryVerifiers()) > 0 {
			s.d.Panel.Assigned(m.GetTaskId(), m.GetPrimaryVerifiers())
		} else {
			s.d.Panel.Invalidate(m.GetTaskId())
		}
	}
	return nil, nil
}

// onPanelChange invalidates the panel cache of the event's task.
func (s *Service) onPanelChange(_ context.Context, ev v1events.Event) ([]kv.WriteOp, error) {
	if s.d.Panel == nil || ev.Msg == nil {
		return nil, nil
	}
	if t, ok := ev.Msg.(interface{ GetTaskId() []byte }); ok {
		s.d.Panel.Invalidate(t.GetTaskId())
	}
	return nil, nil
}

// disputes returns the queued records whose key starts with prefix.
func (s *Service) disputes(prefix string) (map[string]disputeRecord, error) {
	out := map[string]disputeRecord{}
	err := s.d.Store.Scan(NSDispute, func(key string, val []byte) bool {
		if !strings.HasPrefix(key, prefix) {
			return true
		}
		var rec disputeRecord
		if err := json.Unmarshal(val, &rec); err != nil {
			s.d.Log.Warn("unreadable material report record skipped", "key", key)
			return true
		}
		out[key] = rec
		return true
	})
	return out, err
}

func (s *Service) loadState(key string, rec disputeRecord) disputeState {
	var st disputeState
	if raw, found, err := s.d.Store.GetWithError(NSDisputeState, stateKey(key, rec)); err == nil && found {
		_ = json.Unmarshal(raw, &st)
	}
	return st
}

func (s *Service) saveState(key string, rec disputeRecord, st disputeState) {
	val, _ := json.Marshal(st)
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	if err := s.d.Store.Set(NSDisputeState, stateKey(key, rec), val); err != nil {
		s.d.Log.Warn("material report state not written", "key", key, "error", err)
	}
}

// ---- serve ledger -----------------------------------------------------------

// ObserveServe implements auditmat.ServeObserver.
func (s *Service) ObserveServe(taskID []byte, verifier string, height uint64, outcome auditmat.ServeOutcome, why string) {
	s.updateServe(taskID, verifier, height, func(rec *serveRecord) {
		if height == 0 {
			rec.UnknownHeight = true
		}
		rec.LastAttemptHeight = max(rec.LastAttemptHeight, height)
		switch outcome {
		case auditmat.ServeIssued:
			rec.LastIssuedHeight = max(rec.LastIssuedHeight, height)
		case auditmat.ServeFault:
			rec.LastFaultHeight, rec.FaultWhy = max(rec.LastFaultHeight, height), truncate(why, 200)
			s.d.Log.Warn("a Verifier's download failed on this Task Builder's side; a report of it is not ruled false",
				"task", hex.EncodeToString(taskID), "verifier", verifier, "height", height, "why", rec.FaultWhy)
		case auditmat.ServeRefused:
			rec.LastRefusedHeight, rec.RefusedWhy = max(rec.LastRefusedHeight, height), truncate(why, 200)
		case auditmat.ServeCancelled:
			rec.LastCancelHeight = max(rec.LastCancelHeight, height)
		case auditmat.ServeOverQuota:
			// The Verifier's own refusal (round-02 N1): no excuse.
			rec.LastOverQuotaHeight = max(rec.LastOverQuotaHeight, height)
		}
	})
}

// ObserveDelivered implements auditmat.ServeObserver. A delivery at an
// unknown height proves nothing and is not kept.
func (s *Service) ObserveDelivered(taskID []byte, verifier string, height uint64, bundleHash []byte, size uint64) {
	if height == 0 {
		s.d.Log.Warn("a whole delivery at an unknown chain height is not recorded", "task", hex.EncodeToString(taskID), "verifier", verifier)
		return
	}
	bundle := hex.EncodeToString(bundleHash)
	s.updateServe(taskID, verifier, height, func(rec *serveRecord) {
		if rec.Deliveries == nil {
			rec.Deliveries = map[string]uint64{}
		}
		if h, ok := rec.Deliveries[bundle]; !ok || height < h {
			rec.Deliveries[bundle] = height
		}
	})
	s.inc("delivered")
	s.d.Log.Info("a Verifier received the whole locked object through the download proxy", "task", hex.EncodeToString(taskID),
		"verifier", verifier, "height", height, "bytes", size)
}

func (s *Service) updateServe(taskID []byte, verifier string, height uint64, change func(*serveRecord)) {
	if len(taskID) != 32 || verifier == "" {
		return
	}
	th := hex.EncodeToString(taskID)
	key := serveKey(th, verifier)
	s.indexTask(th)
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	var rec serveRecord
	raw, found, err := s.d.Store.GetWithError(NSServe, key)
	if err == nil && found {
		err = json.Unmarshal(raw, &rec)
	}
	if err == nil {
		change(&rec)
		var val []byte
		if val, err = json.Marshal(rec); err == nil {
			err = s.d.Store.Set(NSServe, key, val)
		}
	}
	if err != nil {
		// D1-g: a ledger that may miss an outcome rules no report false.
		s.mu.Lock()
		s.stats.LedgerWriteErrors++
		if height == 0 {
			s.ledgerFailUnknown = true
		}
		s.ledgerFailAt = max(s.ledgerFailAt, height)
		s.mu.Unlock()
		s.inc("ledger_write_error")
		s.d.Log.Error("serve ledger write failed; no report is ruled false until the audits open now conclude", "task", th,
			"verifier", verifier, "error", err)
	}
}

func serveKey(taskHex, verifier string) string { return taskHex + "|" + verifier }

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// ---- loop -------------------------------------------------------------------

// Start runs the loop and the stall watch.
func (s *Service) Start(context.Context) error {
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel, s.done = cancel, make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.watchAlive(ctx)
	}()
	go func() {
		defer wg.Done()
		t := time.NewTicker(s.cfg.Period)
		defer t.Stop()
		for {
			s.Tick(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-s.wake:
			}
		}
	}()
	go func() { wg.Wait(); close(s.done) }()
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

// Stats returns a copy of the counters.
func (s *Service) Stats() Stats {
	s.mu.Lock()
	out := s.stats
	out.Rulings = make(map[string]uint64, len(s.stats.Rulings))
	for k, v := range s.stats.Rulings {
		out.Rulings[k] = v
	}
	s.mu.Unlock()
	if recs, err := s.disputes(""); err == nil {
		for key, rec := range recs {
			if !s.loadState(key, rec).Dropped {
				out.Pending++
			}
		}
	}
	return out
}

type job struct {
	key string
	rec disputeRecord
	st  disputeState
}

// Tick looks at every queued report that is due: the tasks in parallel (at
// most ParallelTasks), the reports of one task in turn (they share the
// recheck).
func (s *Service) Tick(ctx context.Context) {
	head, err := s.d.Chain.LatestHeight(ctx)
	if err != nil || head == 0 {
		return
	}
	s.noteAlive(head)
	s.gc(head)
	recs, err := s.disputes("")
	if err != nil || len(recs) == 0 {
		return
	}
	threshold := s.d.Chain.SilentThresholdBlocks(ctx)
	if threshold == 0 {
		threshold = DefaultSilentThreshold
	}
	byTask := map[string][]job{}
	for key, rec := range recs {
		st := s.loadState(key, rec)
		if st.Dropped {
			continue
		}
		if !st.AlertedLate && head > rec.ReportHeight+threshold/2 {
			st.AlertedLate = true
			s.d.Log.Warn("material report still unruled on chain at half the silent threshold", "alert", "v1_material_ruling_late",
				"task", rec.TaskID, "reporter", rec.Reporter, "report_height", rec.ReportHeight, "height", head,
				"threshold_blocks", threshold, "attempts", st.Attempts, "last_error", st.LastError)
			s.count(func(x *Stats) { x.Late++ })
			s.inc("late")
			s.saveState(key, rec, st)
		}
		// A ruling seen on chain after the one this loop sent: confirm now.
		due := st.NextHeight <= head || (rec.ResolvedHeight != 0 && rec.ResolvedHeight >= st.SentHeight)
		if due {
			byTask[rec.TaskID] = append(byTask[rec.TaskID], job{key, rec, st})
		}
	}
	tasks := make([]string, 0, len(byTask))
	for th, jobs := range byTask {
		sort.Slice(jobs, func(i, j int) bool {
			if jobs[i].rec.ReportHeight != jobs[j].rec.ReportHeight {
				return jobs[i].rec.ReportHeight < jobs[j].rec.ReportHeight
			}
			return jobs[i].key < jobs[j].key
		})
		tasks = append(tasks, th)
	}
	sort.Slice(tasks, func(i, j int) bool {
		return byTask[tasks[i]][0].rec.ReportHeight < byTask[tasks[j]][0].rec.ReportHeight
	})
	sem := make(chan struct{}, s.cfg.ParallelTasks)
	var wg sync.WaitGroup
	for _, th := range tasks {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(jobs []job) {
			defer func() { <-sem; wg.Done() }()
			for _, j := range jobs {
				if ctx.Err() != nil {
					return
				}
				s.process(ctx, head, j.key, j.rec, j.st)
			}
		}(byTask[th])
	}
	wg.Wait()
}

func backoff(n uint32) uint64 {
	if n >= 6 {
		return maxBackoff
	}
	return min(uint64(1)<<n, maxBackoff)
}

func (s *Service) drop(key string, rec disputeRecord, st disputeState, why string) {
	st.Dropped, st.DropWhy = true, truncate(why, 300)
	s.saveState(key, rec, st)
	s.d.Log.Info("material report closed in this Task Builder's queue", "task", rec.TaskID, "reporter", rec.Reporter,
		"report_height", rec.ReportHeight, "why", why)
	s.count(func(x *Stats) { x.Dropped++ })
	s.inc("dropped")
}

func (s *Service) retry(key string, rec disputeRecord, st disputeState, head, after uint64, why string) {
	st.NextHeight, st.LastError = head+after, truncate(why, 300)
	s.d.Log.Warn("material report not ruled yet; retrying", "task", rec.TaskID, "reporter", rec.Reporter, "report_height", rec.ReportHeight,
		"retry_height", st.NextHeight, "why", st.LastError)
	s.saveState(key, rec, st)
}

// staleReason reports why the chain no longer takes a ruling on rec from this
// Task Builder ("" when it may).
func staleReason(view *taskv1.V1AuditMaterialViewV1, rec disputeRecord, self string) string {
	switch {
	case view == nil || !view.GetAuditKnown():
		return "the chain has no audit of the task"
	case view.GetConclusion() != taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED:
		return "the audit concluded"
	case !view.GetMaterialKnown():
		return "the chain has no material row"
	}
	lock := view.GetMaterial()
	switch {
	case lock.GetPhase() != taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED:
		return "the material is no longer locked (re-upload requested, expired or closed): the report is void"
	case lock.GetLockedHeight() != rec.LockedHeight:
		return "another material was locked since the report: the report is void"
	case lock.GetHolderBuilder() != self:
		return "another Task Builder holds the locked material"
	}
	return ""
}

func outcomeLabel(o taskv1.MaterialDisputeOutcomeV1) string {
	switch o {
	case taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_INFRA_OUTAGE_EXTEND:
		return "ruled_infra"
	case taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT:
		return "ruled_false_report"
	case taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_CORRUPT_REUPLOAD:
		return "ruled_corrupt"
	case taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_SECOND_CORRUPT_EXPIRED:
		return "ruled_expired"
	}
	return "ruled_other"
}

func isInfra(r auditmat.Ruling) bool {
	return r.Outcome == taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_INFRA_OUTAGE_EXTEND
}

func infraOf(r auditmat.Ruling, reason string) auditmat.Ruling {
	return auditmat.Ruling{
		Outcome:            taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_INFRA_OUTAGE_EXTEND,
		ObservedBundleHash: bytes.Clone(r.ObservedBundleHash),
		UsableKey:          r.UsableKey,
		Reason:             reason,
	}
}

// cachedRecheck rechecks the locked material once per (task, locked height)
// for verdictTTLBlocks blocks; every reporter of it shares the verdict
// (round-01 M2).
func (s *Service) cachedRecheck(ctx context.Context, head uint64, taskID []byte, rec disputeRecord) (auditmat.Ruling, error) {
	vk := fmt.Sprintf("%s|%d", rec.TaskID, rec.LockedHeight)
	s.mu.Lock()
	v, ok := s.verdicts[vk]
	s.mu.Unlock()
	if ok && head < v.at+verdictTTLBlocks {
		return v.ruling, nil
	}
	rctx, cancel := context.WithTimeout(ctx, s.cfg.RecheckTimeout)
	r, err := s.d.Recheck.Recheck(rctx, taskID)
	cancel()
	if err != nil {
		return r, err
	}
	s.mu.Lock()
	s.verdicts[vk] = verdict{ruling: r, at: head}
	if len(s.verdicts) > 4096 {
		s.verdicts = map[string]verdict{vk: {ruling: r, at: head}}
	}
	s.mu.Unlock()
	return r, nil
}

func (s *Service) forgetVerdict(rec disputeRecord) {
	s.mu.Lock()
	delete(s.verdicts, fmt.Sprintf("%s|%d", rec.TaskID, rec.LockedHeight))
	s.mu.Unlock()
}

// process rechecks one report and sends the ruling.
func (s *Service) process(ctx context.Context, head uint64, key string, rec disputeRecord, st disputeState) {
	taskID, err := hex.DecodeString(rec.TaskID)
	if err != nil || len(taskID) != 32 {
		s.drop(key, rec, st, "bad task id")
		return
	}
	// M1: the query node must have applied the report's block before any of
	// its answers may close the report. The latest block it reports may not
	// be applied yet (round-02 N5): wait for one more.
	if head <= rec.ReportHeight {
		st.NextHeight = rec.ReportHeight + 1
		s.saveState(key, rec, st)
		return
	}
	view, err := s.d.Chain.AuditMaterial(ctx, taskID)
	if errors.Is(err, auditmat.ErrNotFound) {
		s.drop(key, rec, st, "the chain does not know the task")
		return
	}
	if err != nil {
		s.retry(key, rec, st, head, 1, "chain view: "+err.Error())
		return
	}
	if why := staleReason(view, rec, s.cfg.Self); why != "" {
		s.drop(key, rec, st, why)
		return
	}
	s.countNoDownload(&st, rec, view.GetMaterial().GetBundleHash())
	ruling, err := s.cachedRecheck(ctx, head, taskID, rec)
	if err != nil {
		st.Failures++
		s.retry(key, rec, st, head, backoff(st.Failures), "recheck: "+err.Error())
		return
	}
	if !isInfra(ruling) && st.Refusals >= maxNonInfraRefusals {
		s.count(func(x *Stats) { x.FallbackInfra++ })
		s.inc("fallback_infra")
		s.d.Log.Warn("the chain kept refusing a ruling against someone; ruling infrastructure instead", "task", rec.TaskID,
			"reporter", rec.Reporter, "outcome", ruling.Outcome.String(), "refusals", st.Refusals)
		ruling = infraOf(ruling, "the chain kept refusing "+ruling.Outcome.String())
	}
	ruling = s.guard(rec, view.GetMaterial().GetBundleHash(), ruling)
	msg := ruling.ToMsg(taskID, rec.Reporter, s.d.Tx.Address())
	sim, simErr := s.d.Tx.SimulateDispute(ctx, msg)
	if simErr == nil && !sim.OK {
		st.Refusals++
		s.forgetVerdict(rec)
		s.count(func(x *Stats) { x.Refused++ })
		s.inc("refused")
		switch {
		case rec.ResolvedHeight != 0:
			s.drop(key, rec, st, "a ruling on the reporter was accepted on chain and the chain takes no other")
		case isInfra(ruling) && st.Refusals >= maxRefusals:
			s.d.Log.Error("the chain refuses every ruling on this report; giving up (the report runs out its chain windows)",
				"alert", "v1_material_ruling_refused", "task", rec.TaskID, "reporter", rec.Reporter, "refusal", sim.Error)
			s.drop(key, rec, st, "the chain refuses every ruling: "+truncate(sim.Error, 200))
		default:
			s.retry(key, rec, st, head, backoff(st.Refusals), "the chain refuses the ruling: "+sim.Error)
		}
		return
	}
	st.SentHeight, st.Outcome, st.Attempts = head, int32(ruling.Outcome), st.Attempts+1
	st.NextHeight, st.LastError = head+s.cfg.ResendAfterBlocks, ""
	s.saveState(key, rec, st) // before the broadcast: a restart waits for the event before it sends again
	if err := s.d.Tx.SendDispute(ctx, msg); err != nil {
		s.count(func(x *Stats) { x.SendErrors++ })
		s.inc("send_error")
		// The chain refuses a second ruling of one report, so a resend after
		// an uncertain broadcast is safe.
		s.retry(key, rec, st, head, 2, "send: "+err.Error())
		return
	}
	label := outcomeLabel(ruling.Outcome)
	s.count(func(x *Stats) { x.Sent++; x.Rulings[label]++ })
	s.inc(label)
	s.d.Log.Info("material ruling sent", "task", rec.TaskID, "reporter", rec.Reporter, "outcome", ruling.Outcome.String(),
		"failed_check_item", ruling.FailedCheckItem, "reason", ruling.Reason, "report_height", rec.ReportHeight, "height", head,
		"attempt", st.Attempts)
}

// guard turns a false-report ruling into an infrastructure one unless the
// report is proven false (notProvenFalse).
func (s *Service) guard(rec disputeRecord, lockedBundle []byte, r auditmat.Ruling) auditmat.Ruling {
	if r.Outcome != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT {
		return r
	}
	why := s.notProvenFalse(rec, lockedBundle)
	if why == "" {
		return r
	}
	s.count(func(x *Stats) { x.Guarded++ })
	s.inc("guarded")
	s.d.Log.Warn("the material is intact but the report is not proven false; ruling infrastructure",
		"task", rec.TaskID, "reporter", rec.Reporter, "why", why)
	return infraOf(r, recheckReport+why)
}

func (s *Service) serveRecord(rec disputeRecord) (serveRecord, error) {
	var sr serveRecord
	raw, found, err := s.d.Store.GetWithError(NSServe, serveKey(rec.TaskID, rec.Reporter))
	if err != nil || !found {
		return sr, err
	}
	return sr, json.Unmarshal(raw, &sr)
}

// notProvenFalse returns why the report cannot be ruled false ("" when it
// can): the reporter must have received the whole locked bundle through the
// proxy between the lock and the report (LEAD_DECISIONS 第 1 条), and in that
// interval this Task Builder must not have failed (D1-b) or refused (D1-d) it,
// been down or stalled (D1-c), or failed to write its ledger (D1-g).
func (s *Service) notProvenFalse(rec disputeRecord, lockedBundle []byte) string {
	s.mu.Lock()
	ledgerFailAt, ledgerFailUnknown := s.ledgerFailAt, s.ledgerFailUnknown
	s.mu.Unlock()
	if ledgerFailUnknown || (ledgerFailAt != 0 && ledgerFailAt >= rec.LockedHeight) {
		return "the serve ledger failed a write while this material was locked"
	}
	sr, err := s.serveRecord(rec)
	if err != nil {
		return "the serve ledger could not be read: " + err.Error()
	}
	if sr.UnknownHeight {
		return "an answer to the reporter was recorded at an unknown chain height"
	}
	if sr.LastFaultHeight != 0 && sr.LastFaultHeight >= rec.LockedHeight {
		return fmt.Sprintf("its download at height %d failed here: %s", sr.LastFaultHeight, sr.FaultWhy)
	}
	if sr.LastRefusedHeight != 0 && sr.LastRefusedHeight >= rec.LockedHeight {
		return fmt.Sprintf("this Task Builder refused it at height %d (%s); its view of the chain may have been behind", sr.LastRefusedHeight, sr.RefusedWhy)
	}
	gaps, err := s.gaps()
	if err != nil {
		return "the down intervals could not be read: " + err.Error()
	}
	for _, g := range gaps {
		if g.To >= rec.LockedHeight && g.From <= rec.ReportHeight {
			return fmt.Sprintf("this Task Builder was down or stalled between heights %d and %d", g.From, g.To)
		}
	}
	if h, ok := sr.Deliveries[hex.EncodeToString(lockedBundle)]; !ok || h < rec.LockedHeight || h > rec.ReportHeight {
		return "this Task Builder did not see the reporter receive the whole locked object before the report"
	}
	return ""
}

// countNoDownload counts, once per report, a report made without a whole
// download of the locked bundle: never asked, or asked (cancelled, partial,
// refused) without receiving all of it (LEAD_DECISIONS 第 1 条, round-01
// D1-e: an off-chain indicator for governance review).
func (s *Service) countNoDownload(st *disputeState, rec disputeRecord, lockedBundle []byte) {
	if st.NoDownloadCounted {
		return
	}
	sr, err := s.serveRecord(rec)
	if err != nil {
		return
	}
	if h, ok := sr.Deliveries[hex.EncodeToString(lockedBundle)]; ok && h >= rec.LockedHeight && h <= rec.ReportHeight {
		return
	}
	st.NoDownloadCounted = true
	never := sr.LastAttemptHeight < rec.LockedHeight
	s.storeMu.Lock()
	var nd noDownloadRecord
	if raw, found, err := s.d.Store.GetWithError(NSNoDownload, rec.Reporter); err == nil && found {
		_ = json.Unmarshal(raw, &nd)
	}
	label := "report_without_full_download"
	if never {
		nd.NeverAsked++
		label = "report_never_asked"
	} else {
		nd.NoFullDownload++
	}
	nd.LastTask, nd.LastHeight = rec.TaskID, rec.ReportHeight
	val, _ := json.Marshal(nd)
	if err := s.d.Store.Set(NSNoDownload, rec.Reporter, val); err != nil {
		s.d.Log.Warn("report-without-download count not written", "error", err)
	}
	s.storeMu.Unlock()
	s.count(func(x *Stats) {
		if never {
			x.ReportsNeverAsked++
		} else {
			x.ReportsWithoutFullDownload++
		}
	})
	s.inc(label)
	s.d.Log.Warn("a Verifier reported the material unavailable without a whole download of it", "alert", "v1_material_"+label,
		"task", rec.TaskID, "reporter", rec.Reporter, "report_height", rec.ReportHeight, "material_locked_height", rec.LockedHeight,
		"never_asked", never, "reporter_never_asked", nd.NeverAsked, "reporter_without_full_download", nd.NoFullDownload)
}

// ReportsWithoutDownload returns, per Verifier operator, its counts of
// reports made without a whole download (never asked, asked without
// receiving all of it).
func (s *Service) ReportsWithoutDownload() map[string][2]uint64 {
	out := map[string][2]uint64{}
	_ = s.d.Store.Scan(NSNoDownload, func(key string, val []byte) bool {
		var nd noDownloadRecord
		if json.Unmarshal(val, &nd) == nil {
			out[key] = [2]uint64{nd.NeverAsked, nd.NoFullDownload}
		}
		return true
	})
	return out
}

// ---- down and stall intervals ----------------------------------------------

func (s *Service) gaps() ([]gap, error) {
	raw, found, err := s.d.Store.GetWithError(NSAlive, "gaps")
	if err != nil || !found {
		return nil, err
	}
	var out []gap
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) addGap(g gap, why string) {
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	gaps, _ := s.gaps()
	gaps = append(gaps, g)
	if len(gaps) > maxGaps {
		gaps = gaps[len(gaps)-maxGaps:]
	}
	val, _ := json.Marshal(gaps)
	if err := s.d.Store.Set(NSAlive, "gaps", val); err != nil {
		s.d.Log.Warn("down interval not recorded", "error", err)
		s.mu.Lock()
		s.ledgerFailAt = max(s.ledgerFailAt, g.To)
		s.mu.Unlock()
	}
	s.d.Log.Warn("this Task Builder was "+why+"; material reports from that interval are never ruled false", "from", g.From, "to", g.To)
}

// noteAlive keeps the last height this process ran at; the first time it runs
// after a start it records the interval the process was down.
func (s *Service) noteAlive(head uint64) {
	s.mu.Lock()
	first, last := !s.aliveSeen, s.aliveAt
	if !first && head < last+aliveEvery {
		s.mu.Unlock()
		return
	}
	s.aliveSeen, s.aliveAt = true, head
	s.mu.Unlock()
	if first {
		if raw, found, err := s.d.Store.GetWithError(NSAlive, "alive"); err == nil && found {
			var prev uint64
			if json.Unmarshal(raw, &prev) == nil && prev != 0 && head > prev+aliveEvery {
				s.addGap(gap{From: prev, To: head}, "down")
			}
		}
	}
	val, _ := json.Marshal(head)
	s.storeMu.Lock()
	err := s.d.Store.Set(NSAlive, "alive", val)
	s.storeMu.Unlock()
	if err != nil {
		s.d.Log.Warn("alive height not recorded", "error", err)
	}
}

// watchAlive reads the chain height every second on its own goroutine (not
// held up by rechecks) and records a stall: the height moved more than
// stallBlocks between two readings, so this process (or its node) was frozen
// meanwhile (round-01 D1-c: a pause without a restart).
func (s *Service) watchAlive(ctx context.Context) {
	t := time.NewTicker(stallPeriod)
	defer t.Stop()
	var prev uint64
	for {
		rctx, cancel := context.WithTimeout(ctx, stallTimeout)
		h, err := s.d.Chain.LatestHeight(rctx)
		cancel()
		if err == nil && h != 0 {
			s.observeHeight(prev, h)
			prev = h
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// observeHeight records a stall between two height readings.
func (s *Service) observeHeight(prev, h uint64) {
	if prev != 0 && h > prev+stallBlocks {
		s.count(func(x *Stats) { x.Stalls++ })
		s.inc("stall")
		s.addGap(gap{From: prev, To: h}, "stalled")
	}
}

// gc drops records of tasks whose conclusion was never seen, and old intervals.
func (s *Service) gc(head uint64) {
	s.mu.Lock()
	due := head >= s.gcAt+gcEveryBlocks
	if due {
		s.gcAt = head
	}
	s.mu.Unlock()
	if !due || head <= serveRetentionBlocks {
		return
	}
	floor := head - serveRetentionBlocks
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	var stale []string
	_ = s.d.Store.Scan(NSServe, func(key string, val []byte) bool {
		var rec serveRecord
		if json.Unmarshal(val, &rec) != nil || rec.LastAttemptHeight < floor {
			stale = append(stale, key)
		}
		return true
	})
	for _, key := range stale {
		_ = s.d.Store.Delete(NSServe, key)
	}
	var staleStates []string
	_ = s.d.Store.Scan(NSDisputeState, func(key string, val []byte) bool {
		i := strings.LastIndexByte(key, '|')
		var h uint64
		if i < 0 || json.Unmarshal([]byte(key[i+1:]), &h) != nil || h < floor {
			staleStates = append(staleStates, key)
		}
		return true
	})
	for _, key := range staleStates {
		_ = s.d.Store.Delete(NSDisputeState, key)
	}
	if gaps, err := s.gaps(); err == nil && len(gaps) > 0 {
		kept := gaps[:0]
		for _, g := range gaps {
			if g.To >= floor {
				kept = append(kept, g)
			}
		}
		val, _ := json.Marshal(kept)
		_ = s.d.Store.Set(NSAlive, "gaps", val)
	}
}
