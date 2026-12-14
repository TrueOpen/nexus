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
	mu     sync.Mutex
	calls  int
	ruling auditmat.Ruling
	err    error
}

func (r *fakeRecheck) Recheck(context.Context, []byte) (auditmat.Ruling, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	return r.ruling, r.err
}

type fakeTx struct {
	mu      sync.Mutex
	sent    []*taskv1.MsgResolveMaterialDispute
	simmed  []*taskv1.MsgResolveMaterialDispute
	simErr  error
	refusal string
	sendErr error
	// open counts the chain's open reports by task|reporter (one per stage):
	// a ruling closes one.
	open map[string]int
}

func (t *fakeTx) Address() string { return "trueopen1holderservice" }

func (t *fakeTx) SimulateDispute(_ context.Context, m *taskv1.MsgResolveMaterialDispute) (chaincli.SimResult, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.simmed = append(t.simmed, m)
	if t.simErr != nil {
		return chaincli.SimResult{}, t.simErr
	}
	if t.refusal != "" {
		return chaincli.SimResult{Error: t.refusal}, nil
	}
	if t.open[hex.EncodeToString(m.GetTaskId())+"|"+m.GetReporterVerifier()] <= 0 {
		return chaincli.SimResult{Error: "invalid material dispute: reporter_verifier has no open BUILDER_UNAVAILABLE report"}, nil
	}
	return chaincli.SimResult{OK: true, GasEstimate: 100000}, nil
}

func (t *fakeTx) SendDispute(_ context.Context, m *taskv1.MsgResolveMaterialDispute) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sendErr != nil {
		return t.sendErr
	}
	t.sent = append(t.sent, m)
	t.open[hex.EncodeToString(m.GetTaskId())+"|"+m.GetReporterVerifier()]--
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
		rc: &fakeRecheck{ruling: falseReport()}, tx: &fakeTx{open: map[string]int{}}, panel: &fakePanel{}}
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
	r.reportStage(t, height, who, holder, reason, locked, taskv1.V1DataUnavailableStageV1_V1_DATA_UNAVAILABLE_STAGE_V1_PANEL)
}

func (r *rig) reportStage(t *testing.T, height uint64, who, holder string, reason taskv1.DataUnavailableReasonV1, locked uint64,
	stage taskv1.V1DataUnavailableStageV1) {
	t.Helper()
	if reason == taskv1.DataUnavailableReasonV1_DATA_UNAVAILABLE_REASON_V1_BUILDER_UNAVAILABLE && holder == self {
		r.tx.open[hex.EncodeToString(taskA)+"|"+who]++
	}
	r.deliver(t, r.svc.onReported, height, &taskv1.EventV1DataUnavailableReported{TaskId: taskA, Reporter: who, Reason: reason,
		Height: height, Stage: stage, HolderBuilder: holder, MaterialLockedHeight: locked})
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
	r.svc.ObserveDelivered(taskA, reporter, 115, bundleA, 1000)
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
	if st := r.svc.Stats(); st.Resolved != 1 || st.Rulings["ruled_false_report"] != 1 {
		t.Fatalf("stats %+v", st)
	}
	// The event marks the report; the loop confirms on chain that it is closed.
	r.tickAt(124)
	if st := r.svc.Stats(); len(r.tx.sent) != 1 || st.Pending != 0 || st.Dropped != 1 {
		t.Fatalf("after the event: sent %d stats %+v", len(r.tx.sent), st)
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
	if len(r.tx.sent) != 1 || r.svc.Stats().Refused != 1 {
		t.Fatalf("ruled twice after a restart (or not checked): %d %+v", len(r.tx.sent), r.svc.Stats())
	}
	// The ruling's event reaches the bus after the restart: confirmed, closed.
	r.deliver(t, r.svc.onResolved, 122, &taskv1.EventV1MaterialDisputeResolved{TaskId: taskA, ReporterVerifier: reporter})
	r.tickAt(128)
	if st := r.svc.Stats(); len(r.tx.sent) != 1 || st.Pending != 0 || st.Dropped != 1 {
		t.Fatalf("sent %d stats %+v", len(r.tx.sent), st)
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
// holds it, the task is unknown.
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
	r.tickAt(121) // refused: back off 2
	r.tx.refusal = ""
	r.chain.viewErr = errors.New("unavailable")
	r.tickAt(123) // retry next block
	r.chain.viewErr = nil
	r.rc.err = errors.New("s3 timeout")
	r.tickAt(124) // back off 2
	r.rc.err = nil
	r.tx.sendErr = errors.New("broadcast")
	r.tickAt(126) // retry in 2
	if st := r.svc.Stats(); len(r.tx.sent) != 0 || st.Pending != 1 || st.SendErrors != 1 || st.Refused != 1 {
		t.Fatalf("sent %d stats %+v", len(r.tx.sent), st)
	}
	r.tx.sendErr = nil
	r.tickAt(128)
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

// LEAD_DECISIONS 第 1 条: an intact object makes a report false only when this
// Task Builder saw the reporter receive the whole locked bundle through its
// proxy between the lock and the report. Without that (no download, only an
// address issued, another bundle, a delivery outside the interval) or when
// this Task Builder failed the reporter, the ruling is infrastructure. A
// failure on an older material or another Verifier's failure does not count.
func TestAReportIsFalseOnlyAfterAnObservedWholeDelivery(t *testing.T) {
	infra := taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_INFRA_OUTAGE_EXTEND
	falseReport := taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT
	issued, fault := auditmat.ServeIssued, auditmat.ServeFault
	cases := []struct {
		name string
		prep func(r *rig)
		want taskv1.MaterialDisputeOutcomeV1
	}{
		{"delivered whole before the report", func(r *rig) {
			r.svc.ObserveServe(taskA, reporter, 100, fault, "older material") // before the lock at 110
			r.svc.ObserveServe(taskA, "trueopen1someoneelse", 115, fault, "presign failed")
			r.svc.ObserveServe(taskA, reporter, 112, issued, "")
			r.svc.ObserveDelivered(taskA, reporter, 112, bundleA, 1000)
		}, falseReport},
		// D1-a: the entry (public address, TLS, proxy) unreachable: no record.
		{"D1-a never reached this Task Builder", func(*rig) {}, infra},
		// D1-f: the Verifier's own side of the download failed (an address
		// issued, the bytes never all written).
		{"D1-f address issued, never fully received", func(r *rig) { r.svc.ObserveServe(taskA, reporter, 112, issued, "") }, infra},
		// D1-b: an outcome recorded while the chain height was unknown.
		{"D1-b fault at an unknown height", func(r *rig) {
			r.svc.ObserveDelivered(taskA, reporter, 112, bundleA, 1000)
			r.svc.ObserveServe(taskA, reporter, 0, fault, "chain view unavailable")
		}, infra},
		{"D1-b delivery at an unknown height proves nothing", func(r *rig) { r.svc.ObserveDelivered(taskA, reporter, 0, bundleA, 1000) }, infra},
		// D1-c: stalled (frozen without a restart) between the lock and the report.
		{"D1-c stalled", func(r *rig) {
			r.svc.ObserveDelivered(taskA, reporter, 112, bundleA, 1000)
			r.svc.observeHeight(113, 119)
		}, infra},
		{"a short pause is no stall", func(r *rig) {
			r.svc.ObserveDelivered(taskA, reporter, 112, bundleA, 1000)
			r.svc.observeHeight(113, 113+stallBlocks)
		}, falseReport},
		// D1-d: this Task Builder refused the reporter after the lock (its
		// node may have been behind).
		{"D1-d refused after the lock", func(r *rig) {
			r.svc.ObserveDelivered(taskA, reporter, 112, bundleA, 1000)
			r.svc.ObserveServe(taskA, reporter, 114, auditmat.ServeRefused, "material not locked")
		}, infra},
		{"a refusal before the lock does not count", func(r *rig) {
			r.svc.ObserveServe(taskA, reporter, 108, auditmat.ServeRefused, "not a seat")
			r.svc.ObserveDelivered(taskA, reporter, 112, bundleA, 1000)
		}, falseReport},
		// D1-e: the Verifier cancelled its own request and never received
		// the object: not proven false (and counted).
		{"D1-e cancelled by the Verifier", func(r *rig) { r.svc.ObserveServe(taskA, reporter, 112, auditmat.ServeCancelled, "") }, infra},
		// round-02 N1: the Verifier's own quota refusal excuses nothing.
		{"an over-quota refusal after a whole delivery does not excuse", func(r *rig) {
			r.svc.ObserveDelivered(taskA, reporter, 112, bundleA, 1000)
			r.svc.ObserveServe(taskA, reporter, 114, auditmat.ServeOverQuota, "quota")
		}, falseReport},
		{"a cancelled request after a whole delivery does not excuse", func(r *rig) {
			r.svc.ObserveDelivered(taskA, reporter, 112, bundleA, 1000)
			r.svc.ObserveServe(taskA, reporter, 114, auditmat.ServeCancelled, "")
		}, falseReport},
		{"another bundle delivered", func(r *rig) { r.svc.ObserveDelivered(taskA, reporter, 112, bytes.Repeat([]byte{9}, 32), 1000) }, infra},
		{"delivered after the report", func(r *rig) { r.svc.ObserveDelivered(taskA, reporter, 121, bundleA, 1000) }, infra},
		{"delivered before the lock", func(r *rig) { r.svc.ObserveDelivered(taskA, reporter, 105, bundleA, 1000) }, infra},
		{"delivered, then failed here", func(r *rig) {
			r.svc.ObserveDelivered(taskA, reporter, 112, bundleA, 1000)
			r.svc.ObserveServe(taskA, reporter, 115, fault, "audit key: fetch key from the Worker: timeout")
		}, infra},
	}
	for _, tc := range cases {
		r := newRig(t)
		tc.prep(r)
		r.report(t, 120, reporter, self, builderUnavailable(), 110)
		r.tickAt(121)
		if len(r.tx.sent) != 1 || r.tx.sent[0].GetOutcome() != tc.want {
			t.Fatalf("%s: ruling %v", tc.name, r.tx.sent)
		}
		if m := r.tx.sent[0]; tc.want == infra && (m.GetFailedCheckItem() != 0 || !bytes.Equal(m.GetObservedBundleHash(), bundleA) ||
			len(m.GetUsedKeyFingerprint()) != 0 || r.svc.Stats().Guarded != 1) {
			t.Fatalf("%s: guarded ruling %v stats %+v", tc.name, m, r.svc.Stats())
		}
	}
	// A ruling against the Worker (corrupt) is never touched by the ledger.
	r3 := newRig(t)
	r3.rc.ruling = auditmat.Ruling{Outcome: taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_CORRUPT_REUPLOAD,
		ObservedBundleHash: bundleA, FailedCheckItem: 3, UsedKeyFingerprint: bytes.Repeat([]byte{1}, 32)}
	r3.svc.ObserveServe(taskA, reporter, 115, fault, "x")
	r3.report(t, 120, reporter, self, builderUnavailable(), 110)
	r3.tickAt(121)
	if len(r3.tx.sent) != 1 || r3.tx.sent[0].GetFailedCheckItem() != 3 {
		t.Fatalf("corrupt ruling changed: %v", r3.tx.sent)
	}
}

// LEAD_DECISIONS 第 1 条 (round-01 D1-e): a report made without a whole
// download is counted once per report, per Verifier: never asked, or asked
// (refused, cancelled, partial) without receiving all of it.
func TestAReportWithoutADownloadIsCounted(t *testing.T) {
	r := newRig(t)
	r.svc.ObserveServe(taskA, "trueopen1tried", 112, auditmat.ServeRefused, "not a seat")
	r.report(t, 120, reporter, self, builderUnavailable(), 110)
	r.report(t, 120, "trueopen1tried", self, builderUnavailable(), 110)
	r.rc.err = errors.New("hold") // the record is looked at twice before it is ruled
	r.tickAt(121)
	r.rc.err = nil
	r.tickAt(122)
	if st := r.svc.Stats(); st.ReportsNeverAsked != 1 || st.ReportsWithoutFullDownload != 1 {
		t.Fatalf("stats %+v", st)
	}
	if got := r.svc.ReportsWithoutDownload(); got[reporter] != [2]uint64{1, 0} || got["trueopen1tried"] != [2]uint64{0, 1} {
		t.Fatalf("per Verifier %v", got)
	}
	r.restart() // persisted
	if got := r.svc.ReportsWithoutDownload(); got[reporter] != [2]uint64{1, 0} {
		t.Fatalf("after a restart %v", got)
	}
}

// D1-g: a serve ledger write that failed while the material was locked rules
// no report false (the ledger may miss a fault or a refusal).
func TestALedgerWriteFailureRulesNoReportFalse(t *testing.T) {
	r := newRig(t)
	r.svc.ObserveDelivered(taskA, reporter, 112, bundleA, 1000)
	fs := &failingStore{Store: r.store, fail: NSServe}
	r.svc.d.Store = fs
	r.svc.ObserveServe(taskA, reporter, 113, auditmat.ServeFault, "presign failed") // lost
	fs.fail = ""
	r.report(t, 120, reporter, self, builderUnavailable(), 110)
	r.tickAt(121)
	if len(r.tx.sent) != 1 || r.tx.sent[0].GetOutcome() != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_INFRA_OUTAGE_EXTEND ||
		r.svc.Stats().LedgerWriteErrors != 1 {
		t.Fatalf("ruling %v stats %+v", r.tx.sent, r.svc.Stats())
	}
}

type failingStore struct {
	kv.Store
	fail  kv.Namespace
	scans int
}

func (f *failingStore) Set(ns kv.Namespace, key string, val []byte) error {
	if ns == f.fail {
		return errors.New("disk full")
	}
	return f.Store.Set(ns, key, val)
}

func (f *failingStore) Scan(ns kv.Namespace, fn func(string, []byte) bool) error {
	f.scans++
	return f.Store.Scan(ns, fn)
}

// round-01 M1: nothing the query node says closes a report before it has the
// report's block; then the report is ruled.
func TestNothingClosesAReportBeforeTheQueryNodeHasItsBlock(t *testing.T) {
	r := newRig(t)
	r.report(t, 130, reporter, self, builderUnavailable(), 125) // the query node still shows the old lock
	r.tickAt(127)
	if st := r.svc.Stats(); st.Dropped != 0 || st.Pending != 1 || len(r.tx.simmed) != 0 {
		t.Fatalf("closed from a node behind the report: %+v", st)
	}
	r.chain.views[hex.EncodeToString(taskA)] = lockedView(taskA, 125, self)
	r.tickAt(130) // the latest block may not be applied yet (round-02 N5)
	if len(r.tx.simmed) != 0 {
		t.Fatal("simulated at the report's own height")
	}
	r.tickAt(131)
	if len(r.tx.sent) != 1 {
		t.Fatalf("not ruled once the node has the block: %d", len(r.tx.sent))
	}
}

// round-01 M2: one recheck serves every reporter of one material; a refused
// ruling backs off exponentially; a ruling against someone refused
// maxNonInfraRefusals times falls back to infrastructure; an infrastructure
// ruling refused maxRefusals times is given up.
func TestRechecksAreSharedAndRefusalsBackOff(t *testing.T) {
	r := newRig(t)
	r.report(t, 120, reporter, self, builderUnavailable(), 110)
	r.report(t, 120, "trueopen1verifier2", self, builderUnavailable(), 110)
	r.report(t, 120, "trueopen1verifier3", self, builderUnavailable(), 110)
	r.tickAt(121)
	if r.rc.calls != 1 || len(r.tx.sent) != 3 {
		t.Fatalf("%d rechecks, %d rulings for three reporters", r.rc.calls, len(r.tx.sent))
	}

	r2 := newRig(t)
	r2.rc.ruling = auditmat.Ruling{Outcome: taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_CORRUPT_REUPLOAD,
		ObservedBundleHash: bundleA, FailedCheckItem: 2, UsedKeyFingerprint: bytes.Repeat([]byte{1}, 32)}
	r2.tx.refusal = "submitter is not a Task Builder of the task"
	r2.report(t, 120, reporter, self, builderUnavailable(), 110)
	for h := uint64(121); h <= 600; h++ {
		r2.tickAt(h)
	}
	st := r2.svc.Stats()
	if len(r2.tx.simmed) != maxRefusals || st.Dropped != 1 || st.FallbackInfra == 0 || len(r2.tx.sent) != 0 {
		t.Fatalf("%d simulations over 480 blocks, stats %+v", len(r2.tx.simmed), st)
	}
	infra := taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_INFRA_OUTAGE_EXTEND
	for i, m := range r2.tx.simmed {
		if (i < maxNonInfraRefusals) == (m.GetOutcome() == infra) {
			t.Fatalf("simulation %d: %v", i, m.GetOutcome())
		}
	}
}

// round-01 M3: a ruling event closes one of the reporter's reports; the
// reporter's other open report (another stage) is still ruled, and the closed
// one is dropped after the chain confirms it.
func TestARulingEventClosesOnlyTheReportTheChainClosed(t *testing.T) {
	r := newRig(t)
	r.rc.err = errors.New("hold")
	r.reportStage(t, 120, reporter, self, builderUnavailable(), 110, taskv1.V1DataUnavailableStageV1_V1_DATA_UNAVAILABLE_STAGE_V1_PANEL)
	r.reportStage(t, 120, reporter, self, builderUnavailable(), 110, taskv1.V1DataUnavailableStageV1_V1_DATA_UNAVAILABLE_STAGE_V1_REFERENCE)
	r.tickAt(121)
	// One of the two was ruled (by a previous process): one stays open.
	r.tx.open[hex.EncodeToString(taskA)+"|"+reporter]--
	r.deliver(t, r.svc.onResolved, 121, &taskv1.EventV1MaterialDisputeResolved{TaskId: taskA, ReporterVerifier: reporter})
	r.rc.err = nil
	r.tickAt(123)
	if st := r.svc.Stats(); len(r.tx.sent) != 1 || st.Dropped != 1 || st.Pending != 1 {
		t.Fatalf("sent %d stats %+v", len(r.tx.sent), st)
	}
	// The ruling just sent is confirmed closed at its resend height.
	r.tickAt(123 + DefaultResendAfterBlocks)
	if st := r.svc.Stats(); len(r.tx.sent) != 1 || st.Dropped != 2 || st.Pending != 0 {
		t.Fatalf("sent %d stats %+v", len(r.tx.sent), st)
	}
}

// round-01 M4: the conclusion of a task without local records reads nothing.
func TestAConclusionOfAnUnknownTaskScansNothing(t *testing.T) {
	r := newRig(t)
	fs := &failingStore{Store: r.store}
	r.svc.d.Store = fs
	other := bytes.Repeat([]byte{0xcc}, 32)
	ops, err := r.svc.onConcluded(context.Background(), v1events.Event{Msg: &taskv1.EventTaskAuditConcluded{TaskId: other}})
	if err != nil || len(ops) != 0 || fs.scans != 0 {
		t.Fatalf("ops %v err %v scans %d", ops, err, fs.scans)
	}
	r.svc.ObserveServe(taskA, reporter, 112, auditmat.ServeIssued, "")
	ops, _ = r.svc.onConcluded(context.Background(), v1events.Event{Msg: &taskv1.EventTaskAuditConcluded{TaskId: taskA}})
	if len(ops) != 1 {
		t.Fatalf("known task: %d ops", len(ops))
	}
	// The index survives a restart.
	r.svc.ObserveServe(taskA, reporter, 112, auditmat.ServeIssued, "")
	r.restart()
	if ops, _ := r.svc.onConcluded(context.Background(), v1events.Event{Msg: &taskv1.EventTaskAuditConcluded{TaskId: taskA}}); len(ops) != 1 {
		t.Fatalf("after a restart: %d ops", len(ops))
	}
}

// A Task Builder that was down between the lock and the report may have
// failed the reporter: the intact material is ruled infrastructure, even if
// the reporter received the object before or after; a down interval before
// the lock does not matter.
func TestADownIntervalGuardsAFalseReport(t *testing.T) {
	falseReport := taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT
	r := newRig(t)
	r.tickAt(100) // alive at 100
	r.restart()   // down until 130
	r.tickAt(130)
	r.svc.ObserveDelivered(taskA, reporter, 131, bundleA, 1000)
	r.report(t, 135, reporter, self, builderUnavailable(), 110)
	r.tickAt(136)
	if len(r.tx.sent) != 1 || r.tx.sent[0].GetOutcome() != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_INFRA_OUTAGE_EXTEND {
		t.Fatalf("ruling %v", r.tx.sent)
	}
	r2 := newRig(t)
	r2.tickAt(50)
	r2.restart()
	r2.tickAt(80)
	r2.svc.ObserveDelivered(taskA, reporter, 115, bundleA, 1000)
	r2.report(t, 120, reporter, self, builderUnavailable(), 110)
	r2.tickAt(121)
	if len(r2.tx.sent) != 1 || r2.tx.sent[0].GetOutcome() != falseReport {
		t.Fatalf("ruling %v", r2.tx.sent)
	}
}

// The audit's conclusion drops the task's queue and serve ledger and forgets
// its panel; the panel events keep the cache current.
func TestTheConclusionClearsTheTaskAndPanelEventsReachTheCache(t *testing.T) {
	r := newRig(t)
	r.rc.err = errors.New("down")
	r.svc.ObserveServe(taskA, reporter, 115, auditmat.ServeIssued, "")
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
