package v1material

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/auditmat"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/v1events"
)

const (
	self     = "trueopen1holder"
	other    = "trueopen1otherbuilder"
	reporter = "trueopen1verifier"
)

var (
	taskA   = bytes.Repeat([]byte{0xa1}, 32)
	bundleA = bytes.Repeat([]byte{0xb1}, 32)
)

type fakeChain struct {
	mu        sync.Mutex
	head      uint64
	views     map[string]*taskv1.V1AuditMaterialViewV1
	viewErr   error
	threshold uint64
}

func (c *fakeChain) LatestHeight(context.Context) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.head, nil
}

func (c *fakeChain) AuditMaterial(_ context.Context, id []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.viewErr != nil {
		return nil, c.viewErr
	}
	v, ok := c.views[hex.EncodeToString(id)]
	if !ok {
		return nil, fmt.Errorf("%w: task", auditmat.ErrNotFound)
	}
	return v, nil
}

func (c *fakeChain) SilentThresholdBlocks(context.Context) uint64 { return c.threshold }

type fakeRecheck struct {
	calls  int
	ruling auditmat.Ruling
	err    error
}

func (r *fakeRecheck) Recheck(context.Context, []byte) (auditmat.Ruling, error) {
	r.calls++
	return r.ruling, r.err
}

type fakeTx struct {
	sent    []*taskv1.MsgResolveMaterialDispute
	sims    int
	simErr  error
	refusal string
	sendErr error
	// open tracks the chain's open reports by task|reporter: a ruling closes one.
	open map[string]bool
}

func (t *fakeTx) Address() string { return "trueopen1holderservice" }

func (t *fakeTx) SimulateDispute(_ context.Context, m *taskv1.MsgResolveMaterialDispute) (chaincli.SimResult, error) {
	t.sims++
	if t.simErr != nil {
		return chaincli.SimResult{}, t.simErr
	}
	if t.refusal != "" {
		return chaincli.SimResult{Error: t.refusal}, nil
	}
	if t.open != nil && !t.open[hex.EncodeToString(m.GetTaskId())+"|"+m.GetReporterVerifier()] {
		return chaincli.SimResult{Error: "invalid material dispute: reporter_verifier has no open BUILDER_UNAVAILABLE report in the task's current stage on the locked material"}, nil
	}
	return chaincli.SimResult{OK: true, GasEstimate: 100000}, nil
}

func (t *fakeTx) SendDispute(_ context.Context, m *taskv1.MsgResolveMaterialDispute) error {
	if t.sendErr != nil {
		return t.sendErr
	}
	t.sent = append(t.sent, m)
	if t.open != nil {
		delete(t.open, hex.EncodeToString(m.GetTaskId())+"|"+m.GetReporterVerifier())
	}
	return nil
}

type fakePanel struct {
	assigned, invalidated, forgotten []string
}

func (p *fakePanel) Assigned(id []byte, _ []string) {
	p.assigned = append(p.assigned, hex.EncodeToString(id))
}
func (p *fakePanel) Invalidate(id []byte) {
	p.invalidated = append(p.invalidated, hex.EncodeToString(id))
}
func (p *fakePanel) Forget(id []byte) { p.forgotten = append(p.forgotten, hex.EncodeToString(id)) }

type rig struct {
	store kv.Store
	chain *fakeChain
	rc    *fakeRecheck
	tx    *fakeTx
	panel *fakePanel
	svc   *Service
}

func lockedView(task []byte, lockedHeight uint64, holder string) *taskv1.V1AuditMaterialViewV1 {
	return &taskv1.V1AuditMaterialViewV1{TaskId: task, AuditKnown: true, Sampled: true, MaterialKnown: true,
		Material: &taskv1.MaterialLockState{Phase: taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, LockedHeight: lockedHeight,
			BundleHash: bundleA, HolderBuilder: holder}}
}

func falseReport() auditmat.Ruling {
	return auditmat.Ruling{Outcome: taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT,
		ObservedBundleHash: bundleA, Reason: "intact"}
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{store: kv.NewMemStore(), chain: &fakeChain{head: 120, threshold: 40,
		views: map[string]*taskv1.V1AuditMaterialViewV1{hex.EncodeToString(taskA): lockedView(taskA, 110, self)}},
		rc: &fakeRecheck{ruling: falseReport()}, tx: &fakeTx{open: map[string]bool{}}, panel: &fakePanel{}}
	r.restart()
	return r
}

// restart builds a new service on the same store (a process restart).
func (r *rig) restart() {
	r.svc = New(Config{Self: self}, Deps{Store: r.store, Chain: r.chain, Recheck: r.rc, Tx: r.tx, Panel: r.panel})
}

// deliver runs a handler the way the bus does: its ops are committed after it returns.
func (r *rig) deliver(t *testing.T, h v1events.Handler, height uint64, msg any) {
	t.Helper()
	ev := v1events.Event{Position: v1events.Position{Height: height}}
	switch m := msg.(type) {
	case *taskv1.EventV1DataUnavailableReported:
		ev.Name, ev.Msg = EventDataUnavailableReported, m
	case *taskv1.EventV1MaterialDisputeResolved:
		ev.Name, ev.Msg = EventMaterialDisputeResolved, m
	case *taskv1.EventTaskAuditConcluded:
		ev.Name, ev.Msg = EventTaskAuditConcluded, m
	case *taskv1.EventV1PanelAssigned:
		ev.Name, ev.Msg = EventPanelAssigned, m
	case *taskv1.EventV1PanelBackupActivated:
		ev.Name, ev.Msg = EventPanelBackupActivated, m
	default:
		t.Fatalf("unexpected %T", msg)
	}
	ops, err := h(context.Background(), ev)
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) > 0 {
		if err := r.store.WriteBatch(ops...); err != nil {
			t.Fatal(err)
		}
	}
}

func (r *rig) report(t *testing.T, height uint64, who, holder string, reason taskv1.DataUnavailableReasonV1, locked uint64) {
	t.Helper()
	if reason == taskv1.DataUnavailableReasonV1_DATA_UNAVAILABLE_REASON_V1_BUILDER_UNAVAILABLE && holder == self {
		r.tx.open[hex.EncodeToString(taskA)+"|"+who] = true
	}
	r.deliver(t, r.svc.onReported, height, &taskv1.EventV1DataUnavailableReported{TaskId: taskA, Reporter: who, Reason: reason,
		Height: height, Stage: taskv1.V1DataUnavailableStageV1_V1_DATA_UNAVAILABLE_STAGE_V1_PANEL, HolderBuilder: holder, MaterialLockedHeight: locked})
}

func (r *rig) tickAt(head uint64) {
	r.chain.mu.Lock()
	r.chain.head = head
	r.chain.mu.Unlock()
	r.svc.Tick(context.Background())
}

func builderUnavailable() taskv1.DataUnavailableReasonV1 {
	return taskv1.DataUnavailableReasonV1_DATA_UNAVAILABLE_REASON_V1_BUILDER_UNAVAILABLE
}

// The holder rechecks a BUILDER_UNAVAILABLE report on the material it holds
// and sends one ruling for the reporter; the accepted ruling's event clears the
// queue. A sent ruling is not sent again while its event is awaited.
func TestAReportOnHeldMaterialIsRuledOnce(t *testing.T) {
	r := newRig(t)
	r.report(t, 120, reporter, self, builderUnavailable(), 110)
	if st := r.svc.Stats(); st.Queued != 1 || st.Pending != 1 {
		t.Fatalf("stats %+v", st)
	}
	r.tickAt(121)
	if len(r.tx.sent) != 1 || r.rc.calls != 1 {
		t.Fatalf("sent %d rulings after %d rechecks", len(r.tx.sent), r.rc.calls)
	}
	m := r.tx.sent[0]
	if !bytes.Equal(m.GetTaskId(), taskA) || m.GetReporterVerifier() != reporter || m.GetSubmitterAddress() != "trueopen1holderservice" ||
		m.GetOutcome() != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT ||
		!bytes.Equal(m.GetObservedBundleHash(), bundleA) {
		t.Fatalf("ruling %v", m)
	}
	for h := uint64(121); h < 121+DefaultResendAfterBlocks; h++ {
		r.tickAt(h)
	}
	if len(r.tx.sent) != 1 || r.rc.calls != 1 {
		t.Fatalf("resent while the event is awaited: %d", len(r.tx.sent))
	}
	r.deliver(t, r.svc.onResolved, 123, &taskv1.EventV1MaterialDisputeResolved{TaskId: taskA, ReporterVerifier: reporter,
		Outcome: m.GetOutcome()})
	if st := r.svc.Stats(); st.Pending != 0 || st.Resolved != 1 || st.Rulings["ruled_false_report"] != 1 {
		t.Fatalf("stats %+v", st)
	}
	r.tickAt(140)
	if len(r.tx.sent) != 1 {
		t.Fatal("ruled again after the chain accepted the ruling")
	}
}

// Reports on material another Task Builder holds, reports without a holder,
// and WORKER_EVIDENCE_INVALID reports are not queued (the last goes to the
// reference group, and the panel cache is invalidated for it).
func TestOnlyBuilderUnavailableReportsOnHeldMaterialAreQueued(t *testing.T) {
	r := newRig(t)
	r.report(t, 120, reporter, other, builderUnavailable(), 110)
	r.report(t, 120, reporter, "", builderUnavailable(), 110)
	r.report(t, 120, reporter, self, taskv1.DataUnavailableReasonV1_DATA_UNAVAILABLE_REASON_V1_WORKER_EVIDENCE_INVALID, 110)
	r.tickAt(125)
	if st := r.svc.Stats(); st.Queued != 0 || st.Pending != 0 || len(r.tx.sent) != 0 {
		t.Fatalf("stats %+v sent %d", st, len(r.tx.sent))
	}
	if len(r.panel.invalidated) != 3 {
		t.Fatalf("panel invalidations %v", r.panel.invalidated)
	}
}

// The bus may deliver an event again after a crash (it re-runs the handler
// when the process died before the cursor was committed): the same report is
// queued once.
func TestAReplayedReportIsQueuedOnce(t *testing.T) {
	r := newRig(t)
	r.report(t, 120, reporter, self, builderUnavailable(), 110)
	ops, err := r.svc.onReported(context.Background(), v1events.Event{Name: EventDataUnavailableReported, Position: v1events.Position{Height: 120},
		Msg: &taskv1.EventV1DataUnavailableReported{TaskId: taskA, Reporter: reporter, Reason: builderUnavailable(), Height: 120,
			Stage: taskv1.V1DataUnavailableStageV1_V1_DATA_UNAVAILABLE_STAGE_V1_PANEL, HolderBuilder: self, MaterialLockedHeight: 110}})
	if err != nil || len(ops) != 0 {
		t.Fatalf("replay queued again: %v %v", ops, err)
	}
	// Two reporters are two rulings.
	r.report(t, 121, "trueopen1verifier2", self, builderUnavailable(), 110)
	r.tickAt(122)
	if len(r.tx.sent) != 2 || r.tx.sent[0].GetReporterVerifier() == r.tx.sent[1].GetReporterVerifier() {
		t.Fatalf("rulings %v", r.tx.sent)
	}
}

// A crash after the ruling was sent: the restarted process waits for the
// event, then finds the report closed on chain and drops it without a second
// ruling. A crash before the send (the record says sent, the chain still has
// the report open) sends it after the wait.
func TestARestartNeverRulesTwice(t *testing.T) {
	r := newRig(t)
	r.report(t, 120, reporter, self, builderUnavailable(), 110)
	r.tickAt(121)
	if len(r.tx.sent) != 1 {
		t.Fatalf("sent %d", len(r.tx.sent))
	}
	// The process dies before the ruling's event reached the bus.
	r.restart()
	r.tickAt(122)
	if len(r.tx.sent) != 1 {
		t.Fatal("ruled again before the resend wait")
	}
	r.tickAt(121 + DefaultResendAfterBlocks)
	if len(r.tx.sent) != 1 {
		t.Fatal("ruled twice after a restart")
	}
	if st := r.svc.Stats(); st.Pending != 0 || st.Dropped != 1 {
		t.Fatalf("stats %+v", st)
	}

	// Died between writing "sent" and the broadcast: the report is still open.
	r2 := newRig(t)
	r2.report(t, 120, reporter, self, builderUnavailable(), 110)
	r2.tx.sendErr = errors.New("killed")
	r2.tickAt(121)
	r2.tx.sendErr = nil
	r2.restart()
	r2.tickAt(122)
	if len(r2.tx.sent) != 0 {
		t.Fatal("sent before the retry height")
	}
	r2.tickAt(123)
	if len(r2.tx.sent) != 1 {
		t.Fatalf("not sent after the restart: %d", len(r2.tx.sent))
	}
}

// A report the chain will never take a ruling on is dropped: the audit
// concluded, the material was re-requested or replaced, another Task Builder
// holds it, the task is unknown, or the simulation says the report is closed.
func TestReportsTheChainNoLongerTakesAreDropped(t *testing.T) {
	cases := map[string]func(r *rig){
		"concluded": func(r *rig) {
			r.chain.views[hex.EncodeToString(taskA)].Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS
		},
		"re-upload requested": func(r *rig) {
			r.chain.views[hex.EncodeToString(taskA)].Material.Phase = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_REUPLOAD
		},
		"another material": func(r *rig) { r.chain.views[hex.EncodeToString(taskA)].Material.LockedHeight = 115 },
		"another holder":   func(r *rig) { r.chain.views[hex.EncodeToString(taskA)].Material.HolderBuilder = other },
		"unknown task":     func(r *rig) { delete(r.chain.views, hex.EncodeToString(taskA)) },
		"closed on chain":  func(r *rig) { r.tx.open = map[string]bool{} },
	}
	for name, mutate := range cases {
		r := newRig(t)
		r.report(t, 120, reporter, self, builderUnavailable(), 110)
		mutate(r)
		r.tickAt(121)
		if st := r.svc.Stats(); len(r.tx.sent) != 0 || st.Pending != 0 || st.Dropped != 1 {
			t.Fatalf("%s: sent %d stats %+v", name, len(r.tx.sent), st)
		}
	}
}

// A refusal that may pass later (a transient chain state), a failed recheck,
// a failed chain read and a failed broadcast keep the report and retry it.
func TestTransientFailuresAreRetried(t *testing.T) {
	r := newRig(t)
	r.report(t, 120, reporter, self, builderUnavailable(), 110)
	r.tx.refusal = "a re-upload ruling needs cause B"
	r.tickAt(121)
	r.tx.refusal = ""
	r.chain.viewErr = errors.New("unavailable")
	r.tickAt(122)
	r.chain.viewErr = nil
	r.rc.err = errors.New("s3 timeout")
	r.tickAt(123)
	r.rc.err = nil
	r.tx.sendErr = errors.New("broadcast")
	r.tickAt(124)
	if st := r.svc.Stats(); len(r.tx.sent) != 0 || st.Pending != 1 || st.SendErrors != 1 {
		t.Fatalf("sent %d stats %+v", len(r.tx.sent), st)
	}
	r.tx.sendErr = nil
	r.tickAt(126)
	if len(r.tx.sent) != 1 {
		t.Fatalf("not sent once the failures cleared: %d", len(r.tx.sent))
	}
}

// A report still unruled at half the silent threshold is alerted once.
func TestALateRulingIsAlertedOnce(t *testing.T) {
	r := newRig(t)
	r.report(t, 120, reporter, self, builderUnavailable(), 110)
	r.rc.err = errors.New("s3 down")
	for h := uint64(121); h <= 150; h++ {
		r.tickAt(h)
	}
	if st := r.svc.Stats(); st.Late != 1 {
		t.Fatalf("late alerts %d", st.Late)
	}
}

// Never rule an honest reporter false (宁可漏罚，不误罚): when this Task
// Builder failed the reporter's own download on the current material, the
// intact material is ruled infrastructure; a failure on an older material, or
// another Verifier's failure, does not change a false-report ruling.
func TestAFalseReportIsRuledInfraWhenThisBuilderFailedTheReporter(t *testing.T) {
	r := newRig(t)
	r.svc.ObserveServe(taskA, reporter, 100, false, "older material") // before the lock at 110
	r.svc.ObserveServe(taskA, "trueopen1someoneelse", 115, false, "presign failed")
	r.svc.ObserveServe(taskA, reporter, 112, true, "")
	r.report(t, 120, reporter, self, builderUnavailable(), 110)
	r.tickAt(121)
	if len(r.tx.sent) != 1 || r.tx.sent[0].GetOutcome() != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT {
		t.Fatalf("ruling %v", r.tx.sent)
	}

	r2 := newRig(t)
	r2.svc.ObserveServe(taskA, reporter, 112, true, "")
	r2.svc.ObserveServe(taskA, reporter, 115, false, "audit key: fetch key from the Worker: timeout")
	r2.report(t, 120, reporter, self, builderUnavailable(), 110)
	r2.tickAt(121)
	if len(r2.tx.sent) != 1 {
		t.Fatalf("sent %d", len(r2.tx.sent))
	}
	m := r2.tx.sent[0]
	if m.GetOutcome() != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_INFRA_OUTAGE_EXTEND || m.GetFailedCheckItem() != 0 ||
		!bytes.Equal(m.GetObservedBundleHash(), bundleA) || len(m.GetUsedKeyFingerprint()) != 0 {
		t.Fatalf("guarded ruling %v", m)
	}
	if st := r2.svc.Stats(); st.Guarded != 1 {
		t.Fatalf("stats %+v", st)
	}
	// A ruling against the Worker (corrupt) or an infrastructure ruling is
	// never touched by the ledger.
	r3 := newRig(t)
	r3.rc.ruling = auditmat.Ruling{Outcome: taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_CORRUPT_REUPLOAD,
		ObservedBundleHash: bundleA, FailedCheckItem: 3, UsedKeyFingerprint: bytes.Repeat([]byte{1}, 32)}
	r3.svc.ObserveServe(taskA, reporter, 115, false, "x")
	r3.report(t, 120, reporter, self, builderUnavailable(), 110)
	r3.tickAt(121)
	if len(r3.tx.sent) != 1 || r3.tx.sent[0].GetFailedCheckItem() != 3 {
		t.Fatalf("corrupt ruling changed: %v", r3.tx.sent)
	}
}

// A Task Builder that was down between the lock and the report may have
// failed the reporter: the intact material is ruled infrastructure unless the
// reporter was served after the process came back.
func TestADownIntervalGuardsAFalseReport(t *testing.T) {
	r := newRig(t)
	r.tickAt(100) // alive at 100
	r.restart()   // down until 130
	r.tickAt(130)
	r.report(t, 135, reporter, self, builderUnavailable(), 110)
	r.tickAt(136)
	if len(r.tx.sent) != 1 || r.tx.sent[0].GetOutcome() != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_INFRA_OUTAGE_EXTEND {
		t.Fatalf("ruling %v", r.tx.sent)
	}
	// Served after the restart: the report is false.
	r.svc.ObserveServe(taskA, "trueopen1verifier2", 131, true, "")
	r.report(t, 140, "trueopen1verifier2", self, builderUnavailable(), 110)
	r.tickAt(141)
	if len(r.tx.sent) != 2 || r.tx.sent[1].GetOutcome() != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT {
		t.Fatalf("ruling %v", r.tx.sent)
	}
	// A down interval before the lock does not matter.
	r2 := newRig(t)
	r2.tickAt(50)
	r2.restart()
	r2.tickAt(80)
	r2.report(t, 120, reporter, self, builderUnavailable(), 110)
	r2.tickAt(121)
	if len(r2.tx.sent) != 1 || r2.tx.sent[0].GetOutcome() != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT {
		t.Fatalf("ruling %v", r2.tx.sent)
	}
}

// The audit's conclusion drops the task's queue and serve ledger and forgets
// its panel; the panel events keep the cache current.
func TestTheConclusionClearsTheTaskAndPanelEventsReachTheCache(t *testing.T) {
	r := newRig(t)
	r.rc.err = errors.New("down")
	r.svc.ObserveServe(taskA, reporter, 115, true, "")
	r.report(t, 120, reporter, self, builderUnavailable(), 110)
	r.tickAt(121)
	r.deliver(t, r.svc.onAssigned, 100, &taskv1.EventV1PanelAssigned{TaskId: taskA, PrimaryVerifiers: []string{"a", "b", "c"}})
	r.deliver(t, r.svc.onPanelChange, 101, &taskv1.EventV1PanelBackupActivated{TaskId: taskA, Verifier: "d"})
	r.deliver(t, r.svc.onConcluded, 130, &taskv1.EventTaskAuditConcluded{TaskId: taskA})
	if st := r.svc.Stats(); st.Pending != 0 {
		t.Fatalf("stats %+v", st)
	}
	n := 0
	_ = r.store.Scan(NSServe, func(string, []byte) bool { n++; return true })
	if n != 0 {
		t.Fatalf("%d serve records left", n)
	}
	th := hex.EncodeToString(taskA)
	if len(r.panel.assigned) != 1 || r.panel.assigned[0] != th || len(r.panel.forgotten) != 1 ||
		!strings.Contains(strings.Join(r.panel.invalidated, ","), th) {
		t.Fatalf("panel %+v", r.panel)
	}
}

// A ruling accepted on chain clears only the reporter's reports made before
// it; a newer report of the same reporter (after a re-upload) stays queued.
func TestAResolvedEventClearsOnlyEarlierReports(t *testing.T) {
	r := newRig(t)
	r.rc.err = errors.New("hold")
	r.report(t, 130, reporter, self, builderUnavailable(), 125)
	r.deliver(t, r.svc.onResolved, 128, &taskv1.EventV1MaterialDisputeResolved{TaskId: taskA, ReporterVerifier: reporter})
	if st := r.svc.Stats(); st.Pending != 1 {
		t.Fatalf("a later report was cleared by an earlier ruling: %+v", st)
	}
}
