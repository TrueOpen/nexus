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
//     through its download proxy, and when it was down. A report is ruled
//     false only when the reporter received the whole object before it
//     reported, and this Task Builder neither failed it nor was down in
//     between (LEAD_DECISIONS 第 1 条); otherwise an intact object is ruled
//     infrastructure. A report from a Verifier that never asked for the
//     material is counted per Verifier for governance review.
//
// One report is one ruling (the chain closes the reporter's open report when
// it accepts a ruling, and refuses a second one). A queued report is dropped
// when the chain accepted the ruling (EventV1MaterialDisputeResolved), when
// the chain no longer has it open (the simulation says so), or when the task
// left the state a ruling needs (concluded, material re-requested, another
// holder). The ruling is sent soon after the report: the chain counts a
// BUILDER_UNAVAILABLE report still unruled builder_silent_outage_threshold_blocks
// after it was made against the holder (package B audit round 2 N1); a ruling
// still missing at half that is alerted.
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
	// rule on (disputeRecord); key = task hex|reporter|stage.
	NSDispute kv.Namespace = "v1material/dispute"
	// NSServe holds how this Task Builder answered a Verifier's download
	// requests (serveRecord); key = task hex|verifier.
	NSServe kv.Namespace = "v1material/serve"
	// NSAlive holds the last height this process was known alive ("alive")
	// and the down intervals found at startup ("gaps").
	NSAlive kv.Namespace = "v1material/alive"
	// NSNoDownload counts, per Verifier operator, its BUILDER_UNAVAILABLE
	// reports on material this Task Builder holds that it never asked to
	// download (noDownloadRecord); key = the operator address.
	NSNoDownload kv.Namespace = "v1material/report_without_download"
)

// CounterV1Material is the opsmetrics counter of this package; labels:
// queued, ruled_infra, ruled_false_report, ruled_corrupt, ruled_expired,
// guarded (a false-report ruling turned into an infrastructure one by the
// serve ledger), resolved, dropped, late, send_error, delivered (the proxy
// sent a whole object), report_without_download.
const CounterV1Material = "v1_material"

// Defaults.
const (
	DefaultResendAfterBlocks = 6
	DefaultPeriod            = time.Second
	DefaultRecheckTimeout    = 90 * time.Second
	// DefaultSilentThreshold is builder_silent_outage_threshold_blocks'
	// recommended value, used when the parameter cannot be read.
	DefaultSilentThreshold = 40
	aliveEveryBlocks       = 3
	maxGaps                = 64
	// serveRetentionBlocks drops serve records of tasks whose conclusion was
	// never seen (above max_audit_lifecycle_blocks' recommended 195000).
	serveRetentionBlocks = 250_000
	gcEveryBlocks        = 1000
)

// Chain is what the service reads from the chain.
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
	Queued, Sent, Resolved, Dropped, Guarded, Late, SendErrors uint64
	// ReportsWithoutDownload counts the reports whose reporter never asked
	// for the material (one per report).
	ReportsWithoutDownload uint64
	Rulings                map[string]uint64
	Pending                int
}

// Service is the recheck trigger and the serve ledger.
type Service struct {
	cfg Config
	d   Deps

	// storeMu orders this service's own read-modify-writes of its records
	// (the loop and the serve observer); the bus commits its ops separately.
	storeMu sync.Mutex

	mu        sync.Mutex
	stats     Stats
	aliveSeen bool
	aliveAt   uint64
	gcAt      uint64
	cancel    context.CancelFunc
	done      chan struct{}
	wake      chan struct{}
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
	if d.Log == nil {
		d.Log = slog.Default()
	}
	return &Service{cfg: cfg, d: d, wake: make(chan struct{}, 1), stats: Stats{Rulings: map[string]uint64{}}}
}

// disputeRecord is one queued BUILDER_UNAVAILABLE report.
type disputeRecord struct {
	TaskID       string `json:"task_id"`
	Reporter     string `json:"reporter"`
	Stage        int32  `json:"stage"`
	ReportHeight uint64 `json:"report_height"`
	// LockedHeight is MaterialLockState.locked_height of the material the
	// report is about.
	LockedHeight uint64 `json:"locked_height"`
	// NextHeight is the first height the record is looked at again.
	NextHeight uint64 `json:"next_height,omitempty"`
	Attempts   uint32 `json:"attempts,omitempty"`
	// SentHeight / Outcome are the last ruling sent (written before the
	// broadcast).
	SentHeight  uint64 `json:"sent_height,omitempty"`
	Outcome     int32  `json:"outcome,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	AlertedLate bool   `json:"alerted_late,omitempty"`
	// NoDownloadCounted: this report was counted in NSNoDownload.
	NoDownloadCounted bool `json:"no_download_counted,omitempty"`
}

func disputeKey(taskHex, reporter string, stage int32) string {
	return fmt.Sprintf("%s|%s|%d", taskHex, reporter, stage)
}

// serveRecord is how this Task Builder answered one Verifier on one task.
type serveRecord struct {
	// LastAttemptHeight is the last authenticated download request, whatever
	// its answer.
	LastAttemptHeight uint64 `json:"last_attempt_height,omitempty"`
	// LastIssuedHeight is the last request answered with an address.
	LastIssuedHeight uint64 `json:"last_issued_height,omitempty"`
	LastFaultHeight  uint64 `json:"last_fault_height,omitempty"`
	FaultWhy         string `json:"fault_why,omitempty"`
	// Deliveries are the heights the proxy wrote a whole locked object to
	// the Verifier, by bundle hash (hex); the earliest per bundle is kept.
	Deliveries map[string]uint64 `json:"deliveries,omitempty"`
}

// noDownloadRecord is one Verifier's count of reports without a download.
type noDownloadRecord struct {
	Count      uint64 `json:"count"`
	LastTask   string `json:"last_task"`
	LastHeight uint64 `json:"last_height"`
}

func serveKey(taskHex, verifier string) string { return taskHex + "|" + verifier }

// gap is a height interval this process was not running: alive at From,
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

func (s *Service) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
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
	s.mu.Lock()
	s.stats.Queued++
	s.mu.Unlock()
	s.inc("queued")
	s.d.Log.Info("material report on a bundle this Task Builder holds; rechecking", "task", th, "reporter", rec.Reporter,
		"stage", m.GetStage().String(), "report_height", height, "material_locked_height", rec.LockedHeight)
	s.poke()
	return []kv.WriteOp{{NS: NSDispute, Key: key, Val: val}}, nil
}

// onResolved drops the reporter's queued reports the ruling answered.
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
	recs, err := s.disputes(th + "|" + m.GetReporterVerifier() + "|")
	if err != nil {
		return nil, err
	}
	var ops []kv.WriteOp
	for key, rec := range recs {
		if rec.ReportHeight > ev.Position.Height {
			continue // a newer report, made after this ruling
		}
		ops = append(ops, kv.WriteOp{NS: NSDispute, Key: key, Delete: true})
		latency := ev.Position.Height - rec.ReportHeight
		s.d.Log.Info("material ruling accepted on chain", "task", th, "reporter", rec.Reporter, "outcome", m.GetOutcome().String(),
			"report_height", rec.ReportHeight, "ruled_height", ev.Position.Height, "blocks", latency)
		s.mu.Lock()
		s.stats.Resolved++
		s.mu.Unlock()
		s.inc("resolved")
	}
	return ops, nil
}

// onConcluded drops everything kept for a concluded task.
func (s *Service) onConcluded(_ context.Context, ev v1events.Event) ([]kv.WriteOp, error) {
	m, ok := ev.Msg.(*taskv1.EventTaskAuditConcluded)
	if !ok {
		return nil, nil
	}
	if s.d.Panel != nil {
		s.d.Panel.Forget(m.GetTaskId())
	}
	th := hex.EncodeToString(m.GetTaskId())
	var ops []kv.WriteOp
	recs, err := s.disputes(th + "|")
	if err != nil {
		return nil, err
	}
	for key, rec := range recs {
		s.d.Log.Warn("audit concluded with a material report this Task Builder never saw ruled on chain", "task", th, "reporter", rec.Reporter,
			"report_height", rec.ReportHeight, "concluded_height", ev.Position.Height, "last_error", rec.LastError)
		ops = append(ops, kv.WriteOp{NS: NSDispute, Key: key, Delete: true})
	}
	err = s.d.Store.Scan(NSServe, func(key string, _ []byte) bool {
		if strings.HasPrefix(key, th+"|") {
			ops = append(ops, kv.WriteOp{NS: NSServe, Key: key, Delete: true})
		}
		return true
	})
	return ops, err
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
	var bad []string
	err := s.d.Store.Scan(NSDispute, func(key string, val []byte) bool {
		if !strings.HasPrefix(key, prefix) {
			return true
		}
		var rec disputeRecord
		if err := json.Unmarshal(val, &rec); err != nil {
			bad = append(bad, key)
			return true
		}
		out[key] = rec
		return true
	})
	for _, key := range bad {
		s.d.Log.Warn("unreadable material report record dropped", "key", key)
		_ = s.d.Store.Delete(NSDispute, key)
	}
	return out, err
}

// ObserveServe implements auditmat.ServeObserver.
func (s *Service) ObserveServe(taskID []byte, verifier string, height uint64, outcome auditmat.ServeOutcome, why string) {
	s.updateServe(taskID, verifier, func(rec *serveRecord) {
		rec.LastAttemptHeight = max(rec.LastAttemptHeight, height)
		switch outcome {
		case auditmat.ServeIssued:
			rec.LastIssuedHeight = max(rec.LastIssuedHeight, height)
		case auditmat.ServeFault:
			rec.LastFaultHeight, rec.FaultWhy = max(rec.LastFaultHeight, height), truncate(why, 200)
			s.d.Log.Warn("a Verifier's download failed on this Task Builder's side; a report of it is not ruled false",
				"task", hex.EncodeToString(taskID), "verifier", verifier, "height", height, "why", rec.FaultWhy)
		}
	})
}

// ObserveDelivered implements auditmat.ServeObserver.
func (s *Service) ObserveDelivered(taskID []byte, verifier string, height uint64, bundleHash []byte, size uint64) {
	bundle := hex.EncodeToString(bundleHash)
	s.updateServe(taskID, verifier, func(rec *serveRecord) {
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

func (s *Service) updateServe(taskID []byte, verifier string, change func(*serveRecord)) {
	if len(taskID) != 32 || verifier == "" {
		return
	}
	key := serveKey(hex.EncodeToString(taskID), verifier)
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	var rec serveRecord
	if raw, found, err := s.d.Store.GetWithError(NSServe, key); err == nil && found {
		_ = json.Unmarshal(raw, &rec)
	}
	change(&rec)
	val, _ := json.Marshal(rec)
	if err := s.d.Store.Set(NSServe, key, val); err != nil {
		s.d.Log.Warn("serve ledger write failed", "error", err)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// Start runs the loop.
func (s *Service) Start(context.Context) error {
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel, s.done = cancel, make(chan struct{})
	go func() {
		defer close(s.done)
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
	defer s.mu.Unlock()
	out := s.stats
	out.Rulings = make(map[string]uint64, len(s.stats.Rulings))
	for k, v := range s.stats.Rulings {
		out.Rulings[k] = v
	}
	if recs, err := s.disputes(""); err == nil {
		out.Pending = len(recs)
	}
	return out
}

// Tick looks at every queued report that is due.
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
	keys := make([]string, 0, len(recs))
	for k := range recs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := recs[keys[i]], recs[keys[j]]
		if a.ReportHeight != b.ReportHeight {
			return a.ReportHeight < b.ReportHeight
		}
		return keys[i] < keys[j]
	})
	threshold := s.d.Chain.SilentThresholdBlocks(ctx)
	if threshold == 0 {
		threshold = DefaultSilentThreshold
	}
	for _, key := range keys {
		if ctx.Err() != nil {
			return
		}
		rec := recs[key]
		if !rec.AlertedLate && head > rec.ReportHeight+threshold/2 {
			rec.AlertedLate = true
			s.d.Log.Warn("material report still unruled on chain at half the silent threshold", "alert", "v1_material_ruling_late",
				"task", rec.TaskID, "reporter", rec.Reporter, "report_height", rec.ReportHeight, "height", head,
				"threshold_blocks", threshold, "attempts", rec.Attempts, "last_error", rec.LastError)
			s.mu.Lock()
			s.stats.Late++
			s.mu.Unlock()
			s.inc("late")
			s.update(key, rec)
		}
		if rec.NextHeight > head {
			continue
		}
		s.process(ctx, head, key, rec)
	}
}

// update writes rec back if the queue still holds the same report (the bus
// may have dropped it, or a newer report replaced it, meanwhile).
func (s *Service) update(key string, rec disputeRecord) {
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	raw, found, err := s.d.Store.GetWithError(NSDispute, key)
	if err != nil || !found {
		return
	}
	var cur disputeRecord
	if json.Unmarshal(raw, &cur) != nil || cur.ReportHeight != rec.ReportHeight || cur.LockedHeight != rec.LockedHeight {
		return
	}
	val, _ := json.Marshal(rec)
	if err := s.d.Store.Set(NSDispute, key, val); err != nil {
		s.d.Log.Warn("material report record not updated", "key", key, "error", err)
	}
}

func (s *Service) drop(key string, rec disputeRecord, why string) {
	s.storeMu.Lock()
	raw, found, err := s.d.Store.GetWithError(NSDispute, key)
	if err == nil && found {
		var cur disputeRecord
		if json.Unmarshal(raw, &cur) != nil || cur.ReportHeight == rec.ReportHeight {
			_ = s.d.Store.Delete(NSDispute, key)
		}
	}
	s.storeMu.Unlock()
	s.d.Log.Info("material report dropped from the queue", "task", rec.TaskID, "reporter", rec.Reporter, "report_height", rec.ReportHeight, "why", why)
	s.mu.Lock()
	s.stats.Dropped++
	s.mu.Unlock()
	s.inc("dropped")
}

func (s *Service) retry(key string, rec disputeRecord, head, after uint64, why string) {
	rec.NextHeight, rec.LastError = head+after, truncate(why, 300)
	s.d.Log.Warn("material report not ruled yet; retrying", "task", rec.TaskID, "reporter", rec.Reporter, "report_height", rec.ReportHeight,
		"retry_height", rec.NextHeight, "why", rec.LastError)
	s.update(key, rec)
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

// closedOnChain reports whether a simulated refusal means the chain will
// never take this ruling (the report is closed or void, the material or the
// audit moved on, or this Task Builder is not the holder).
func closedOnChain(refusal string) bool {
	for _, s := range []string{
		"no open BUILDER_UNAVAILABLE report",
		"no locked material is under verification",
		"is not a sampled V1 audit without a conclusion",
		"only the Task Builder holding the locked material",
		"names no holding Task Builder",
		"task is unknown",
	} {
		if strings.Contains(refusal, s) {
			return true
		}
	}
	return false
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

// process rechecks one report and sends the ruling.
func (s *Service) process(ctx context.Context, head uint64, key string, rec disputeRecord) {
	taskID, err := hex.DecodeString(rec.TaskID)
	if err != nil || len(taskID) != 32 {
		s.drop(key, rec, "bad task id")
		return
	}
	view, err := s.d.Chain.AuditMaterial(ctx, taskID)
	if errors.Is(err, auditmat.ErrNotFound) {
		s.drop(key, rec, "the chain does not know the task")
		return
	}
	if err != nil {
		s.retry(key, rec, head, 1, "chain view: "+err.Error())
		return
	}
	if why := staleReason(view, rec, s.cfg.Self); why != "" {
		s.drop(key, rec, why)
		return
	}
	rctx, cancel := context.WithTimeout(ctx, s.cfg.RecheckTimeout)
	ruling, err := s.d.Recheck.Recheck(rctx, taskID)
	cancel()
	if err != nil {
		s.retry(key, rec, head, 1, "recheck: "+err.Error())
		return
	}
	s.countNoDownload(key, &rec)
	ruling = s.guard(rec, view.GetMaterial().GetBundleHash(), ruling)
	msg := ruling.ToMsg(taskID, rec.Reporter, s.d.Tx.Address())
	sim, simErr := s.d.Tx.SimulateDispute(ctx, msg)
	if simErr == nil && !sim.OK {
		if closedOnChain(sim.Error) {
			s.drop(key, rec, "the chain takes no ruling on it: "+truncate(sim.Error, 200))
			return
		}
		s.retry(key, rec, head, 1, "the chain refuses the ruling: "+sim.Error)
		return
	}
	rec.SentHeight, rec.Outcome, rec.Attempts = head, int32(ruling.Outcome), rec.Attempts+1
	rec.NextHeight, rec.LastError = head+s.cfg.ResendAfterBlocks, ""
	s.update(key, rec) // before the broadcast: a restart waits for the event before it sends again
	if err := s.d.Tx.SendDispute(ctx, msg); err != nil {
		s.mu.Lock()
		s.stats.SendErrors++
		s.mu.Unlock()
		s.inc("send_error")
		// The chain refuses a second ruling of one report, so a resend after
		// an uncertain broadcast is safe.
		s.retry(key, rec, head, 2, "send: "+err.Error())
		return
	}
	label := outcomeLabel(ruling.Outcome)
	s.mu.Lock()
	s.stats.Sent++
	s.stats.Rulings[label]++
	s.mu.Unlock()
	s.inc(label)
	s.d.Log.Info("material ruling sent", "task", rec.TaskID, "reporter", rec.Reporter, "outcome", ruling.Outcome.String(),
		"failed_check_item", ruling.FailedCheckItem, "reason", ruling.Reason, "report_height", rec.ReportHeight, "height", head,
		"attempt", rec.Attempts)
}

// guard turns a false-report ruling into an infrastructure one unless this
// Task Builder saw the reporter receive the whole locked object (the bundle
// the chain locked) through its download proxy between the lock and the
// report, and neither failed the reporter nor was down in that interval
// (LEAD_DECISIONS 第 1 条: never rule an honest reporter false).
func (s *Service) guard(rec disputeRecord, lockedBundle []byte, r auditmat.Ruling) auditmat.Ruling {
	if r.Outcome != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT {
		return r
	}
	why := s.notProvenFalse(rec, lockedBundle)
	if why == "" {
		return r
	}
	s.mu.Lock()
	s.stats.Guarded++
	s.mu.Unlock()
	s.inc("guarded")
	s.d.Log.Warn("the material is intact but the report is not proven false; ruling infrastructure",
		"task", rec.TaskID, "reporter", rec.Reporter, "why", why)
	return auditmat.Ruling{
		Outcome:            taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_INFRA_OUTAGE_EXTEND,
		ObservedBundleHash: bytes.Clone(r.ObservedBundleHash),
		UsableKey:          r.UsableKey,
		Reason:             "the report is not proven false: " + why,
	}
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
// can).
func (s *Service) notProvenFalse(rec disputeRecord, lockedBundle []byte) string {
	sr, err := s.serveRecord(rec)
	if err != nil {
		return "the serve ledger could not be read: " + err.Error()
	}
	if sr.LastFaultHeight != 0 && sr.LastFaultHeight >= rec.LockedHeight {
		return fmt.Sprintf("its download at height %d failed here: %s", sr.LastFaultHeight, sr.FaultWhy)
	}
	gaps, err := s.gaps()
	if err != nil {
		return "the down intervals could not be read: " + err.Error()
	}
	for _, g := range gaps {
		if g.To >= rec.LockedHeight && g.From <= rec.ReportHeight {
			return fmt.Sprintf("this Task Builder was down between heights %d and %d", g.From, g.To)
		}
	}
	h, ok := sr.Deliveries[hex.EncodeToString(lockedBundle)]
	if !ok || h < rec.LockedHeight || h > rec.ReportHeight {
		return "this Task Builder did not see the reporter receive the whole locked object before the report"
	}
	return ""
}

// countNoDownload counts a report whose reporter never asked this Task
// Builder for the material it reports unavailable (LEAD_DECISIONS 第 1 条:
// an off-chain indicator for governance review).
func (s *Service) countNoDownload(key string, rec *disputeRecord) {
	if rec.NoDownloadCounted {
		return
	}
	sr, err := s.serveRecord(*rec)
	if err != nil || sr.LastAttemptHeight >= rec.LockedHeight && sr.LastAttemptHeight != 0 {
		return
	}
	rec.NoDownloadCounted = true
	s.storeMu.Lock()
	var nd noDownloadRecord
	if raw, found, err := s.d.Store.GetWithError(NSNoDownload, rec.Reporter); err == nil && found {
		_ = json.Unmarshal(raw, &nd)
	}
	nd.Count++
	nd.LastTask, nd.LastHeight = rec.TaskID, rec.ReportHeight
	val, _ := json.Marshal(nd)
	if err := s.d.Store.Set(NSNoDownload, rec.Reporter, val); err != nil {
		s.d.Log.Warn("report-without-download count not written", "error", err)
	}
	s.storeMu.Unlock()
	s.mu.Lock()
	s.stats.ReportsWithoutDownload++
	s.mu.Unlock()
	s.inc("report_without_download")
	s.d.Log.Warn("a Verifier reported the material unavailable without ever asking for it", "alert", "v1_material_report_without_download",
		"task", rec.TaskID, "reporter", rec.Reporter, "report_height", rec.ReportHeight, "material_locked_height", rec.LockedHeight,
		"reporter_total", nd.Count)
	s.update(key, *rec)
}

// ReportsWithoutDownload returns, per Verifier operator, how many of its
// reports never asked for the material (diagnostics).
func (s *Service) ReportsWithoutDownload() map[string]uint64 {
	out := map[string]uint64{}
	_ = s.d.Store.Scan(NSNoDownload, func(key string, val []byte) bool {
		var nd noDownloadRecord
		if json.Unmarshal(val, &nd) == nil {
			out[key] = nd.Count
		}
		return true
	})
	return out
}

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

// noteAlive keeps the last height this process ran at; on the first tick
// after a start it records the interval it was down (C4 §3.1: a Verifier
// that met a stopped Task Builder reported honestly).
func (s *Service) noteAlive(head uint64) {
	s.mu.Lock()
	first, last := !s.aliveSeen, s.aliveAt
	if !first && head < last+aliveEveryBlocks {
		s.mu.Unlock()
		return
	}
	s.aliveSeen, s.aliveAt = true, head
	s.mu.Unlock()
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	if first {
		if raw, found, err := s.d.Store.GetWithError(NSAlive, "alive"); err == nil && found {
			var prev uint64
			if json.Unmarshal(raw, &prev) == nil && prev != 0 && head > prev+aliveEveryBlocks {
				gaps, _ := s.gaps()
				gaps = append(gaps, gap{From: prev, To: head})
				if len(gaps) > maxGaps {
					gaps = gaps[len(gaps)-maxGaps:]
				}
				val, _ := json.Marshal(gaps)
				if err := s.d.Store.Set(NSAlive, "gaps", val); err != nil {
					s.d.Log.Warn("down interval not recorded", "error", err)
				}
				s.d.Log.Info("this Task Builder was down; material reports from that interval are never ruled false", "from", prev, "to", head)
			}
		}
	}
	val, _ := json.Marshal(head)
	if err := s.d.Store.Set(NSAlive, "alive", val); err != nil {
		s.d.Log.Warn("alive height not recorded", "error", err)
	}
}

// gc drops serve records of tasks whose conclusion was never seen, and down
// intervals older than any audit.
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
		if json.Unmarshal(val, &rec) != nil || max(rec.LastAttemptHeight, rec.LastFaultHeight) < floor {
			stale = append(stale, key)
		}
		return true
	})
	for _, key := range stale {
		_ = s.d.Store.Delete(NSServe, key)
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
