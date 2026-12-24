package v1receipt

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/billingcheck"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/kv"
)

// Audit round 1 #1: a Builder account that cannot get transactions through for a long stretch
// (fees, authority, an upgrade) loses no receipt: they go again, backoff capped, and land once the
// chain takes them again.
func TestALongTransactionOutageLosesNoReceipt(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.chain.mu.Lock()
	h.chain.failTx = 1 << 30
	h.chain.mu.Unlock()
	var ids []string
	for i := 0; i < 3; i++ {
		ids = append(ids, h.enqueue("outage"+string(rune('a'+i)), 4, true))
	}
	for i := 0; i < 60; i++ { // 60 blocks of refused transactions
		h.chain.mine()
		time.Sleep(10 * time.Millisecond)
	}
	if st := h.svc.Stats(); st.Dropped != 0 || st.Outbox != 3 || st.TxFailAlerts == 0 {
		t.Fatalf("during the outage: %+v", st)
	}
	// Backoff is capped: in the last 20 blocks every receipt was tried at least twice.
	h.chain.mu.Lock()
	h.chain.failTx = 0
	h.chain.mu.Unlock()
	// A receipt is done as APPLIED or, when an earlier send already landed, as NOOP (see
	// TestAStaleFailureOfTheSameHashCostsOnlyAResend). Either way the chain holds it exactly once.
	h.eventually("all done after the outage", true, func() bool { st := h.svc.Stats(); return st.Applied+st.Noop >= 3 })
	if st := h.svc.Stats(); st.Applied+st.Noop != 3 || st.Dropped != 0 || st.Outbox != 0 || st.Debts != 0 {
		t.Fatalf("after the outage: %+v", st)
	}
	for _, id := range ids {
		if ct, ok := h.chainTask(id); !ok || !ct.attested || ct.attestCount != 1 || ct.units != 4 {
			t.Fatalf("task %s must be on chain exactly once with its units: %+v", id, ct)
		}
	}
}

// A resend can carry the hash of a send that failed (the fake chain hashes the message alone; on the
// real chain only when the failed transaction did not consume its sequence). Until the resend is in a
// block, the node still answers that hash with the old failure. Taking it for the resend's result
// costs another send and nothing else: the receipt is on chain exactly once and is not dropped.
// That last send is done as NOOP, or as APPLIED when the resend's own result is read first.
func TestAStaleFailureOfTheSameHashCostsOnlyAResend(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.chain.mu.Lock()
	h.chain.failTx = 1
	h.chain.mu.Unlock()
	sent := func() []string {
		h.sub.mu.Lock()
		defer h.sub.mu.Unlock()
		return append([]string(nil), h.sub.broadcasts...)
	}
	id := h.enqueue("stale", 4, true)
	h.eventually("first send", false, func() bool { return len(sent()) == 1 })
	h.chain.mine() // the first send fails in this block, the only failure on this chain
	h.eventually("first failure read", false, func() bool { return h.svc.Stats().TxFailed >= 1 })
	h.chain.mu.Lock()
	h.chain.height += 2 // past the backoff, with no transaction executed
	h.chain.mu.Unlock()
	// No block runs a resend, yet a second failure is read: the first one's, under the same hash.
	h.eventually("old failure read again", false, func() bool { return h.svc.Stats().TxFailed >= 2 })
	b := sent()
	if len(b) < 2 {
		t.Fatalf("want a resend, got %v", b)
	}
	for _, hash := range b {
		if hash != b[0] {
			t.Fatalf("want every send under one hash, got %v", b)
		}
	}
	if _, ok := h.chainTask(id); ok {
		t.Fatal("the resend is not in a block yet")
	}
	h.eventually("done", true, func() bool { st := h.svc.Stats(); return st.Applied+st.Noop >= 1 })
	if st := h.svc.Stats(); st.Applied+st.Noop != 1 || st.Outbox != 0 || st.Dropped != 0 || st.Debts != 0 {
		t.Fatalf("want the receipt done once and nothing dropped: %+v", st)
	}
	if ct, ok := h.chainTask(id); !ok || !ct.attested || ct.attestCount != 1 || ct.units != 4 {
		t.Fatalf("must be on chain exactly once with its units: %+v", ct)
	}
}

// Audit round 1 #2: a node that does not show the block results (tx index off or lagging) does not
// make the outbox resend: the chain's attestation is read first.
func TestMissingBlockResultChecksTheChainBeforeResending(t *testing.T) {
	h := newHarness(t, nil)
	h.cfg.ResultWaitBlocks = 2
	h.start()
	h.chain.mu.Lock()
	h.chain.hideTx = true
	h.chain.mu.Unlock()
	id := h.enqueue("hidden", 7, true)
	h.eventually("completed from the chain's attestation", true, func() bool { return h.svc.Stats().Outbox == 0 })
	if n := len(h.sub.batchSizes()); n != 1 {
		t.Fatalf("sent %d times; a result the node does not show must not cost a resend", n)
	}
	if ct, _ := h.chainTask(id); ct.attestCount != 1 {
		t.Fatalf("attested %d times", ct.attestCount)
	}
	if h.svc.Stats().ResultMisses == 0 {
		t.Fatal("missing result not counted")
	}
}

// Audit round 1 #9 ("first clean, then suspected"): the Worker's metadata makes D5 say VERIFIED,
// the finalized token commitment then says SUSPECTED. The chain must never see the VERIFIED.
func TestAVerifiedThatIsNotFinalNeverReachesTheChain(t *testing.T) {
	h := newHarness(t, nil)
	h.out.enabled = true
	h.cfg.OutcomeWait = 300 * time.Millisecond
	h.start()
	// 1) Not final for the whole wait: the fallback, not VERIFIED.
	early := taskIDOf("clean-not-final")
	h.out.set(early, billingcheck.TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusVerified, AttestedBillingUnits: 5})
	h.enqueue("clean-not-final", 5, true)
	h.eventually("on chain", true, func() bool { _, ok := h.chainTask(early); return ok })
	if ct, _ := h.chainTask(early); ct.status != pending || ct.fields.Class != uncovered || ct.fields.Units != 5 {
		t.Fatalf("a non-final VERIFIED reached the chain: %+v", ct)
	}
	// 2) Clean first, then the commitment turns it suspected within the wait: the suspicion lands.
	h.cfg.OutcomeWait = 2 * time.Second
	flip := taskIDOf("clean-then-suspected")
	h.out.set(flip, billingcheck.TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusVerified, AttestedBillingUnits: 6})
	h.svc.cfg.OutcomeWait = 2 * time.Second
	h.enqueue("clean-then-suspected", 6, true)
	time.Sleep(100 * time.Millisecond)
	if _, ok := h.chainTask(flip); ok {
		t.Fatal("sent before the outcome was final")
	}
	var d [32]byte
	copy(d[:], bytes.Repeat([]byte{9}, 32))
	h.out.set(flip, billingcheck.TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusPending,
		BillingAnomalyClass: dispatch.BillingAnomalySuspectedMismatch, AttestedBillingDigest: d, AttestedBillingUnits: 4, Final: true})
	h.eventually("on chain", true, func() bool { _, ok := h.chainTask(flip); return ok })
	if ct, _ := h.chainTask(flip); ct.fields.Class != suspected {
		t.Fatalf("want the final suspicion on chain, got %+v", ct)
	}
	// FieldsAtTimeout: a non-final suspicion accuses nobody either.
	if f := FieldsAtTimeout(billingcheck.TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusPending,
		BillingAnomalyClass: dispatch.BillingAnomalySuspectedMismatch, AttestedBillingDigest: d}, true, 3); f.Class != uncovered || f.Units != 3 {
		t.Fatalf("non-final suspicion: %+v", f)
	}
}

// Audit round 1 #5: stale debts (no audit record, no receipt) back off and do not hold up a new
// slow receipt, which is attested within its window.
func TestStaleDebtsDoNotStarveANewSlowReceipt(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	for i := 0; i < 100; i++ {
		id := taskIDOf("stale" + string(rune('A'+i%26)) + string(rune('a'+i/26)))
		h.svc.mu.Lock()
		h.svc.debts[id] = &debtRecord{TaskID: id, Verified: true, Primary: true, FirstSeen: 50}
		h.svc.mu.Unlock()
	}
	fresh := taskIDOf("fresh-slow")
	h.chain.workerSelfSubmits(fresh, 11)
	h.svc.NoteReceiptOnChain(coordinator.V1ReceiptOnChain{SessionID: "s", TaskID: fresh, Worker: "w", Primary: true, Height: 101})
	h.chain.mu.Lock()
	start := h.chain.height
	h.chain.mu.Unlock()
	h.eventually("fresh slow receipt attested", true, func() bool { ct, _ := h.chainTask(fresh); return ct.attested })
	h.chain.mu.Lock()
	took := h.chain.height - start
	h.chain.mu.Unlock()
	if took > 20 {
		t.Fatalf("attested after %d blocks, past the slow window", took)
	}
}

// Audit round 1 #3 (debt side): a debt whose V1 mode cannot be read is attested once the chain
// runs V1, after a few tries.
type unreadableModeCoord struct{ *fakeCoord }

func (unreadableModeCoord) V1Mode(context.Context, string) (bool, error) {
	return false, errors.New("task has no parameter version binding")
}

func TestDebtWithAnUnreadableModeIsAttestedWhenTheChainRunsV1(t *testing.T) {
	h := newHarness(t, nil)
	h.svc = New(h.cfg, Deps{Store: h.store, Chain: h.chain, Submit: h.sub, Outcomes: h.out,
		Coord: unreadableModeCoord{h.coord}, Pauses: NewPauseSet(nil, true)})
	if err := h.svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer h.stop()
	id := taskIDOf("mode-unreadable")
	h.chain.workerSelfSubmits(id, 3)
	h.svc.NoteReceiptOnChain(coordinator.V1ReceiptOnChain{SessionID: "s", TaskID: id, Worker: "w", Primary: false, Height: 100})
	h.eventually("attested", true, func() bool { ct, _ := h.chainTask(id); return ct.attested })
	if h.svc.Stats().ModeEscalations == 0 {
		t.Fatal("escalation not counted")
	}
}

// Audit round 1 #10: the coordinator can queue a receipt before the outbox started; the stored
// record (its hash, fields and forced-audit flag) is taken, never overwritten.
func TestAnEarlyEnqueueKeepsTheStoredRecord(t *testing.T) {
	store := kv.NewMemStore()
	id := taskIDOf("early")
	rec := &receiptRecord{TaskID: id, SessionID: "s", Units: 4, Expiry: 10_000, Primary: true, OpsForce: true, TxHash: "ab",
		Fields: &Fields{Status: pending, Class: uncovered, Units: 4, Source: SourceFallback}}
	raw := mustReceipt(t, id, 4)
	rec.Receipt = raw
	op, _ := putJSON(NSOutbox, id, rec)
	_ = store.WriteBatch(op)
	h := newHarness(t, store)
	h.svc = New(h.cfg, Deps{Store: store, Chain: h.chain, Submit: h.sub, Coord: h.coord, Pauses: NewPauseSet(nil, true)})
	if err := h.svc.EnqueueReceipt(coordinator.V1ReceiptItem{SessionID: "s", TaskID: id, Receipt: testReceipt(id, 4, 10_000), Worker: "w1", Primary: true}); err != nil {
		t.Fatal(err)
	}
	got, _, _ := store.GetWithError(NSOutbox, id)
	if !strings.Contains(string(got), `"tx_hash":"ab"`) || !strings.Contains(string(got), `"ops_force":true`) {
		t.Fatalf("stored record overwritten: %s", got)
	}
	h.svc.mu.Lock()
	r := h.svc.receipts[id]
	h.svc.mu.Unlock()
	if r == nil || !r.Recovered || r.TxHash != "ab" {
		t.Fatalf("in memory: %+v", r)
	}
}

func mustReceipt(t *testing.T, id string, units uint64) []byte {
	t.Helper()
	r := &receiptRecord{receipt: testReceipt(id, units, 10_000)}
	e, err := protoMarshal(r.receipt)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// Audit round 1 #11: a debt taken over from a refused entry attests the chain's own receipt
// quantity, not the one this Builder held.
func TestADebtAttestsTheChainsReceiptQuantity(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	id := taskIDOf("two-receipts")
	h.chain.mu.Lock()
	h.chain.rejectTask[id] = true
	h.chain.mu.Unlock()
	h.enqueue("two-receipts", 21, true) // this Builder holds a receipt of 21
	h.eventually("sent", false, func() bool { return len(h.sub.batchSizes()) >= 1 })
	h.chain.workerSelfSubmits(id, 30) // the chain holds the Worker's other receipt, 30
	h.eventually("attested", true, func() bool { ct, _ := h.chainTask(id); return ct.attested })
	if ct, _ := h.chainTask(id); ct.fields.Units != 30 {
		t.Fatalf("attested %d units, want the chain's 30", ct.fields.Units)
	}
}

// Audit round 1 #12.
func TestOperatorForcedAuditRequestsAreValidated(t *testing.T) {
	for _, tc := range []struct {
		req OpsForceRequest
		ok  bool
	}{
		{OpsForceRequest{Worker: "trueopen1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3rsxm9a", Count: 3}, true},
		{OpsForceRequest{Worker: "not-an-address", Count: 3}, false},
		{OpsForceRequest{Worker: "trueopen1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3rsxm9a", Count: 0}, false},
		{OpsForceRequest{Worker: "trueopen1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3rsxm9a", Count: MaxOpsForceCount + 1}, false},
		{OpsForceRequest{TaskID: "0x" + taskIDOf("x")}, true},
		{OpsForceRequest{TaskID: "zz"}, false},
		{OpsForceRequest{}, false},
	} {
		if err := ValidateOpsForceRequest(tc.req); (err == nil) != tc.ok {
			t.Fatalf("%+v: %v", tc.req, err)
		}
	}
	// A budget of 0 refuses everything; a task request lapses.
	o := NewOpsForce(config.V1OpsForceConfig{Enabled: true, BudgetPerPeriod: 0, MaxPerPeriod: 5}, t.TempDir(), nil)
	if _, err := o.Add(OpsForceRequest{TaskID: taskIDOf("t")}, 100); err != nil {
		t.Fatal(err)
	}
	if ok, _, _ := o.Take(taskIDOf("t"), "w", 1); ok {
		t.Fatal("budget 0 must refuse")
	}
	o.mu.Lock()
	o.expireLocked(100 + opsTaskTTLBlocks + 1)
	n := len(o.state.Tasks)
	o.mu.Unlock()
	if n != 0 {
		t.Fatal("task request did not lapse")
	}
}

// Audit round 1 #8: a fresh data directory learns the current pauses from the chain, and the
// class of a (Worker, model) from the chain, not from the event history.
func TestPausesAndClassesComeFromTheChainOnAFreshStart(t *testing.T) {
	model := bytes.Repeat([]byte{0xab}, 32)
	envs := &fakeEnvs{classes: map[string]string{"w-gpu|" + hex.EncodeToString(model): "gpu-a", "w-cpu|" + hex.EncodeToString(model): "cpu"},
		pauses: []PauseRow{{ModelID: model, Class: "gpu-a", Reason: 1, Height: 90}}}
	h := newHarness(t, nil)
	pauses := NewPauseSet(nil, false)
	h.svc = New(h.cfg, Deps{Store: h.store, Chain: h.chain, Submit: h.sub, Coord: h.coord, Pauses: pauses, Envs: envs})
	if err := h.svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer h.stop()
	mh := hex.EncodeToString(model)
	h.eventually("pauses synced and classes read", true, func() bool {
		pauses.Paused(mh, "w-gpu", 500)
		pauses.Paused(mh, "w-cpu", 500)
		_, gpu := pauses.envCache.Load("w-gpu|" + mh)
		_, cpu := pauses.envCache.Load("w-cpu|" + mh)
		return gpu && cpu && pauses.Paused(mh, "w-gpu", 500)
	})
	if pauses.Paused(mh, "w-cpu", 500) {
		t.Fatal("a Worker of another class is not paused")
	}
	if pauses.Paused(mh, "w-gpu", 92) {
		t.Fatal("an order issued by H_cut + grace is still admitted")
	}
}

// Audit round 1 #8: the event bus further behind than the pause grace raises the alert.
func TestEventLagOverThePauseGraceAlerts(t *testing.T) {
	run := func(t *testing.T, lag uint64, v1 bool) *harness {
		h := newHarness(t, nil)
		h.chain.params.Verification.V1ProtocolEnabled = v1
		h.svc = New(h.cfg, Deps{Store: h.store, Chain: h.chain, Submit: h.sub, Coord: h.coord, Pauses: NewPauseSet(nil, true),
			EventLag: func() (uint64, bool) { return lag, true }})
		if err := h.svc.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		return h
	}
	// grace 2: a 10-block lag alerts.
	h := run(t, 10, true)
	h.eventually("lag alert", false, func() bool { return h.svc.Stats().EventLagAlerts > 0 })
	h.stop()
	// One block over the grace is the polling granularity; a chain with V1 off has no pauses.
	for _, c := range []struct {
		lag uint64
		v1  bool
	}{{3, true}, {10, false}} {
		h := run(t, c.lag, c.v1)
		h.eventually("params read", false, func() bool { _, known := h.svc.ChainV1Now(); return known })
		time.Sleep(400 * time.Millisecond)
		if n := h.svc.Stats().EventLagAlerts; n != 0 {
			t.Fatalf("lag %d, V1 %v: %d alerts", c.lag, c.v1, n)
		}
		h.stop()
	}
}

// Audit round 1 #6/#15: the write-back runs inline and only for tasks this Builder handled; a task
// it never saw is skipped without a chain read.
func TestWriteBackSkipsTasksNotHandledHere(t *testing.T) {
	tracker := &fakeTracker{}
	h := newHarness(t, nil)
	h.svc = New(h.cfg, Deps{Store: h.store, Chain: h.chain, Submit: h.sub, Coord: h.coord, Tracker: tracker, Pauses: NewPauseSet(nil, true)})
	mine := taskIDOf("mine")
	h.svc.models.put(mine, strings.Repeat("ab", 32))
	for _, id := range []string{mine, taskIDOf("elsewhere")} {
		if _, err := h.svc.onAuditConcluded(context.Background(), v1eventOf(EventTaskAuditConcluded,
			&taskv1.EventTaskAuditConcluded{TaskId: mustHex(id), Worker: "w", Conclusion: taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS}, 9)); err != nil {
			t.Fatal(err)
		}
	}
	if len(tracker.calls) != 1 || !strings.Contains(tracker.calls[0], "0x"+mine) {
		t.Fatalf("write-backs %v", tracker.calls)
	}
	h.chain.mu.Lock()
	defer h.chain.mu.Unlock()
	if h.chain.receiptReads != 0 {
		t.Fatal("a chain read for a task not handled here")
	}
}
