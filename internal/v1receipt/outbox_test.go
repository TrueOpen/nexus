package v1receipt

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/billingcheck"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/kv"
)

var (
	pending      = taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING
	verified     = taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_VERIFIED
	uncheckedSlw = taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_UNCHECKED_SLOW
	uncovered    = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED
	suspected    = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH
)

// ---- Fields ----

func TestFieldsFallBackToPendingRuleUncoveredWithTheReceiptUnits(t *testing.T) {
	// No outcome at all: PENDING + RULE_UNCOVERED, the receipt's own quantity, no digest — never
	// the slow channel (plan section 0 item 3) and never 0 (C6 round 3 new 1).
	f := FieldsFromOutcome(billingcheck.TaskBillingOutcome{}, false, 42)
	if f.Status != pending || f.Class != uncovered || f.Units != 42 || len(f.Digest) != 0 || f.Source != SourceFallback {
		t.Fatalf("no outcome: %+v", f)
	}
	if err := ValidateFields(f, 42); err != nil {
		t.Fatal(err)
	}
	// A RULE_UNCOVERED record whose own count is 0 (speech without a reported duration) still
	// attests the receipt's number.
	f = FieldsFromOutcome(billingcheck.TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusPending,
		BillingAnomalyClass: dispatch.BillingAnomalyRuleUncovered, AttestedBillingUnits: 0}, true, 30_000)
	if f.Status != pending || f.Class != uncovered || f.Units != 30_000 {
		t.Fatalf("uncovered record: %+v", f)
	}
	// An outcome that fits no rule (SUSPECTED without its digest) is not invented: fallback.
	f = FieldsFromOutcome(billingcheck.TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusPending,
		BillingAnomalyClass: dispatch.BillingAnomalySuspectedMismatch}, true, 7)
	if f.Source != SourceFallback || f.Units != 7 {
		t.Fatalf("unmappable: %+v", f)
	}
}

func TestFieldsVerifiedOnlyForTheCheckedNumber(t *testing.T) {
	o := billingcheck.TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusVerified, AttestedBillingUnits: 18_000}
	if f := FieldsFromOutcome(o, true, 18_000); f.Status != verified || f.Units != 18_000 || f.Class != 0 {
		t.Fatalf("equal: %+v", f)
	}
	// Speech: the Worker's milliseconds equal what was scanned → VERIFIED with the receipt's ms.
	if f := FieldsFromOutcome(o, true, 18_001); f.Status != pending || f.Class != uncovered || f.Units != 18_001 {
		t.Fatalf("receipt differs from the checked number must not be vouched for: %+v", f)
	}
	digest := bytes.Repeat([]byte{7}, 32)
	var d [32]byte
	copy(d[:], digest)
	s := FieldsFromOutcome(billingcheck.TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusPending,
		BillingAnomalyClass: dispatch.BillingAnomalySuspectedMismatch, AttestedBillingDigest: d, AttestedBillingUnits: 40}, true, 50)
	if s.Status != pending || s.Class != suspected || !bytes.Equal(s.Digest, digest) {
		t.Fatalf("suspected: %+v", s)
	}
	if err := ValidateFields(s, 50); err != nil {
		t.Fatal(err)
	}
}

func TestValidateFieldsMirrorsTheChainRule(t *testing.T) {
	nz := bytes.Repeat([]byte{1}, 32)
	for _, tc := range []struct {
		name string
		f    Fields
		ok   bool
	}{
		{"verified ok", Fields{Status: verified, Units: 5}, true},
		{"verified zero digest ok", Fields{Status: verified, Units: 5, Digest: make([]byte, 32)}, true},
		{"verified other units", Fields{Status: verified, Units: 4}, false},
		{"verified with class", Fields{Status: verified, Units: 5, Class: uncovered}, false},
		{"verified with digest", Fields{Status: verified, Units: 5, Digest: nz}, false},
		{"uncovered ok", Fields{Status: pending, Units: 9, Class: uncovered}, true},
		{"uncovered with digest", Fields{Status: pending, Units: 9, Class: uncovered, Digest: nz}, false},
		{"suspected ok", Fields{Status: pending, Class: suspected, Digest: nz}, true},
		{"suspected zero digest", Fields{Status: pending, Class: suspected, Digest: make([]byte, 32)}, false},
		{"suspected short digest", Fields{Status: pending, Class: suspected, Digest: nz[:31]}, false},
		{"pending without class", Fields{Status: pending}, false},
		{"unchecked slow", Fields{Status: uncheckedSlw}, false},
		{"unspecified", Fields{}, false},
	} {
		if err := ValidateFields(tc.f, 5); (err == nil) != tc.ok {
			t.Fatalf("%s: err = %v", tc.name, err)
		}
	}
}

// ---- Outbox ----

func TestEveryV1ReceiptGoesThroughTheBatchAndBatchesUnderLoad(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	// Idle outbox: the first receipt goes at once, alone.
	first := h.enqueue("r0", 10, true)
	h.eventually("first batch", false, func() bool { return len(h.sub.batchSizes()) == 1 })
	// While it is on its way, the next ones wait for company.
	var ids []string
	for i := 1; i <= 8; i++ {
		ids = append(ids, h.enqueue("r"+string(rune('0'+i)), uint64(10+i), true))
	}
	h.eventually("all on chain", true, func() bool {
		for _, id := range append(ids, first) {
			if _, ok := h.chainTask(id); !ok {
				return false
			}
		}
		return true
	})
	sizes := h.sub.batchSizes()
	if sizes[0] != 1 {
		t.Fatalf("idle outbox must send at once: %v", sizes)
	}
	multi := false
	for _, n := range sizes[1:] {
		multi = multi || n > 1
	}
	if !multi {
		t.Fatalf("receipts queued while a batch was on its way must share a batch: %v", sizes)
	}
	for _, id := range append(ids, first) {
		ct, _ := h.chainTask(id)
		if !ct.fromBuilder || ct.status == uncheckedSlw || !ct.attested {
			t.Fatalf("task %s: %+v (every V1 receipt goes in with the Builder's check)", id, ct)
		}
		// Billing check off: PENDING + RULE_UNCOVERED with the receipt's quantity.
		if ct.status != pending || ct.fields.Class != uncovered || ct.fields.Units != ct.units {
			t.Fatalf("task %s fields %+v units %d", id, ct.fields, ct.units)
		}
	}
	h.eventually("outbox empty", true, func() bool { return h.svc.Stats().Outbox == 0 })
	st := h.svc.Stats()
	if st.Applied != 9 || st.Dropped != 0 || st.Fallbacks != 9 {
		t.Fatalf("stats %+v", st)
	}
}

func TestBatchRespectsTheChainItemLimit(t *testing.T) {
	h := newHarness(t, nil)
	h.chain.params.Batch.MaxBatchReceiptItems = 3
	h.cfg.BatchInterval = 150 * time.Millisecond
	h.start()
	// Hold the first broadcast so the rest accumulate.
	h.enqueue("a0", 1, true)
	h.eventually("first", false, func() bool { return len(h.sub.batchSizes()) == 1 })
	for i := 0; i < 7; i++ {
		h.enqueue("b"+string(rune('0'+i)), 1, true)
	}
	h.eventually("all sent", true, func() bool { return h.svc.Stats().Outbox == 0 })
	for _, n := range h.sub.batchSizes() {
		if n > 3 {
			t.Fatalf("batch of %d over the chain's limit 3: %v", n, h.sub.batchSizes())
		}
	}
}

func TestD5OutcomeFillsTheFieldsAndTheWaitIsBounded(t *testing.T) {
	h := newHarness(t, nil)
	h.out.enabled = true
	h.cfg.OutcomeWait = 400 * time.Millisecond
	h.start()
	ver := taskIDOf("verified")
	h.out.set(ver, billingcheck.TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusVerified, AttestedBillingUnits: 12, Final: true})
	h.enqueue("verified", 12, true)
	start := time.Now()
	slow := h.enqueue("no-outcome", 33, true)
	h.eventually("both on chain", true, func() bool {
		_, a := h.chainTask(ver)
		_, b := h.chainTask(slow)
		return a && b
	})
	if ct, _ := h.chainTask(ver); ct.status != verified || ct.fields.Units != 12 {
		t.Fatalf("verified: %+v", ct)
	}
	ct, _ := h.chainTask(slow)
	if ct.status != pending || ct.fields.Class != uncovered || ct.fields.Units != 33 {
		t.Fatalf("outcome never came: %+v", ct)
	}
	if time.Since(start) < 350*time.Millisecond {
		t.Fatalf("the fallback must wait for the outcome first")
	}
	if time.Since(start) > 4*time.Second {
		t.Fatalf("the outcome wait must be bounded")
	}
}

func TestDiffusionReceiptOfAnImageOrderIsVerifiedWithItsWorkUnits(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	id := taskIDOf("image")
	h.chain.tasks[id] = TaskFacts{TaskType: sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION}
	r := testReceipt(id, 420, 10_000)
	r.RequiredEvidenceCommitments = []*taskv1.EvidenceCommitmentV1{{EvidenceKind: sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING}}
	// External path: no task type known locally, the outbox reads it from the chain.
	if err := h.svc.EnqueueReceipt(coordinator.V1ReceiptItem{SessionID: "s", TaskID: id, Receipt: r, Worker: "w", Primary: true}); err != nil {
		t.Fatal(err)
	}
	h.eventually("image on chain", true, func() bool { _, ok := h.chainTask(id); return ok })
	if ct, _ := h.chainTask(id); ct.status != verified || ct.fields.Units != 420 || !ct.fromBuilder {
		t.Fatalf("image: %+v", ct)
	}
	// A TTS receipt (diffusion schema, milliseconds) is not fixed units: without the audio check it
	// is the fallback.
	tts := taskIDOf("tts")
	h.chain.tasks[tts] = TaskFacts{TaskType: sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION}
	r2 := testReceipt(tts, 3_250, 10_000)
	r2.RequiredEvidenceCommitments = r.RequiredEvidenceCommitments
	if err := h.svc.EnqueueReceipt(coordinator.V1ReceiptItem{SessionID: "s", TaskID: tts, Receipt: r2, Worker: "w", Primary: true}); err != nil {
		t.Fatal(err)
	}
	h.eventually("tts on chain", true, func() bool { _, ok := h.chainTask(tts); return ok })
	if ct, _ := h.chainTask(tts); ct.status != pending || ct.fields.Units != 3_250 {
		t.Fatalf("tts without audio check: %+v", ct)
	}
}

func TestSpeechMillisecondsVerifiedWhenTheAudioCheckMatches(t *testing.T) {
	h := newHarness(t, nil)
	h.out.enabled = true
	h.start()
	tts := taskIDOf("tts-ok")
	h.chain.tasks[tts] = TaskFacts{TaskType: sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION}
	h.out.set(tts, billingcheck.TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusVerified, AttestedBillingUnits: 3_250, Final: true})
	r := testReceipt(tts, 3_250, 10_000)
	r.RequiredEvidenceCommitments = []*taskv1.EvidenceCommitmentV1{{EvidenceKind: sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING}}
	if err := h.svc.EnqueueReceipt(coordinator.V1ReceiptItem{SessionID: "s", TaskID: tts, Receipt: r, Worker: "w", Primary: true,
		TaskType: sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION}); err != nil {
		t.Fatal(err)
	}
	h.eventually("on chain", true, func() bool { _, ok := h.chainTask(tts); return ok })
	if ct, _ := h.chainTask(tts); ct.status != verified || ct.fields.Units != 3_250 {
		t.Fatalf("tts ms: %+v", ct)
	}
}

func TestAReceiptNearItsDeadlineIsNotHeldForTheOutcome(t *testing.T) {
	h := newHarness(t, nil)
	h.out.enabled = true
	h.cfg.OutcomeWait = 10 * time.Second
	h.start()
	id := taskIDOf("urgent")
	// Infer deadline 110, self-rescue margin 5: due 105; height 100 + margin 3 is not yet
	// urgent... move the chain to 102 so it is.
	h.chain.mu.Lock()
	h.chain.height = 102
	h.chain.mu.Unlock()
	if err := h.svc.EnqueueReceipt(coordinator.V1ReceiptItem{SessionID: "s", TaskID: id, Receipt: testReceipt(id, 5, 10_000),
		Worker: "w", InferDeadlineHeight: 110, Primary: true}); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	h.eventually("sent", false, func() bool { return len(h.sub.batchSizes()) == 1 })
	if time.Since(start) > 2*time.Second {
		t.Fatal("an urgent receipt waited for the D5 outcome")
	}
}

func TestAnEntryTheChainRefusesIsCorrectedAndTheRestGoOn(t *testing.T) {
	h := newHarness(t, nil)
	h.out.enabled = true
	h.cfg.OutcomeWait = time.Millisecond
	h.sub.simRefuseVerified[taskIDOf("bad")] = true // the chain refuses this entry's VERIFIED by name
	h.start()
	// Hold the outbox busy so the next ones batch together.
	h.enqueue("lead", 1, true)
	h.eventually("lead", false, func() bool { return len(h.sub.batchSizes()) == 1 })
	bad := taskIDOf("bad")
	// The chain refuses this entry's VERIFIED by name (simRefuseVerified): it is corrected to the
	// fallback and the rest of the batch goes on.
	h.out.set(bad, billingcheck.TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusVerified, AttestedBillingUnits: 9, Final: true})
	ids := []string{h.enqueue("good1", 3, true), h.enqueue("bad", 9, true), h.enqueue("good2", 4, true)}
	h.eventually("all three on chain", true, func() bool {
		for _, id := range ids {
			if _, ok := h.chainTask(id); !ok {
				return false
			}
		}
		return true
	})
	ct, _ := h.chainTask(bad)
	if ct.status != pending || ct.fields.Class != uncovered || ct.fields.Units != 9 {
		t.Fatalf("the refused entry must go with the fallback: %+v", ct)
	}
}

func TestABatchRefusedAsAWholeIsSplitUntilTheCulpritIsAlone(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.enqueue("lead", 1, true)
	h.eventually("lead", false, func() bool { return len(h.sub.batchSizes()) == 1 })
	culprit := taskIDOf("c3")
	h.sub.simRefuseUnnamed[culprit] = true
	var ids []string
	for i := 0; i < 6; i++ {
		ids = append(ids, h.enqueue("c"+string(rune('0'+i)), 2, true))
	}
	h.eventually("all on chain", true, func() bool {
		for _, id := range ids {
			if _, ok := h.chainTask(id); !ok {
				return false
			}
		}
		return true
	})
	if h.svc.Stats().Splits == 0 {
		t.Fatal("expected the batch to be split")
	}
}

func TestBatchOverTheGasCapIsSplit(t *testing.T) {
	h := newHarness(t, nil)
	h.cfg.MaxGas = 300_000
	h.sub.gasPerEntry = 100_000 // 3 entries -> 390k+ with margin
	h.start()
	h.enqueue("lead", 1, true)
	h.eventually("lead", false, func() bool { return len(h.sub.batchSizes()) == 1 })
	for i := 0; i < 6; i++ {
		h.enqueue("g"+string(rune('0'+i)), 1, true)
	}
	h.eventually("sent", true, func() bool { return h.svc.Stats().Outbox == 0 })
	for _, n := range h.sub.batchSizes() {
		if n > 2 {
			t.Fatalf("batch of %d over the gas cap: %v", n, h.sub.batchSizes())
		}
	}
}

func TestWholeTransactionFailureIsolatesItsEntries(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	h.enqueue("lead", 1, true)
	h.eventually("lead", false, func() bool { return len(h.sub.batchSizes()) == 1 })
	h.chain.mu.Lock()
	h.chain.failTx = 1
	h.chain.mu.Unlock()
	h.chain.mine() // the lead batch fails as a whole
	h.eventually("lead retried alone and applied", true, func() bool { return h.svc.Stats().Applied == 1 })
	if h.svc.Stats().TxFailed == 0 {
		t.Fatal("tx failure not seen")
	}
}

func TestRejectedEntryWithTheWorkersReceiptOnChainBecomesAnAttestationDebt(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	id := taskIDOf("self-rescued")
	h.chain.mu.Lock()
	h.chain.rejectTask[id] = true
	h.chain.mu.Unlock()
	h.enqueue("self-rescued", 21, true)
	h.eventually("broadcast", false, func() bool { return len(h.sub.batchSizes()) == 1 })
	// The Worker self-rescued meanwhile: the chain holds its receipt, unchecked.
	h.chain.workerSelfSubmits(id, 21)
	h.chain.mine()
	h.eventually("attested via MsgAttestSlowReceipts", true, func() bool {
		ct, _ := h.chainTask(id)
		return ct.attested
	})
	ct, _ := h.chainTask(id)
	if ct.fields.Units != 21 || ct.status != pending {
		t.Fatalf("attestation: %+v", ct)
	}
	st := h.svc.Stats()
	if st.AttestApplied != 1 || st.Debts != 0 {
		t.Fatalf("stats %+v", st)
	}
}

func TestRejectedEntryIsKeptUntilTheChainMustRefuseIt(t *testing.T) {
	// Audit round 1 #1: an entry the chain refuses is not given up after a few tries; it goes
	// again (backoff capped at 8 blocks) until its infer deadline, and only then, with no receipt
	// on chain, is it given up.
	h := newHarness(t, nil)
	h.start()
	id := taskIDOf("refused")
	h.chain.mu.Lock()
	h.chain.rejectTask[id] = true
	start := h.chain.height
	h.chain.mu.Unlock()
	deadline := start + 30
	if err := h.svc.EnqueueReceipt(coordinator.V1ReceiptItem{SessionID: "s", TaskID: id, Receipt: testReceipt(id, 2, 10_000),
		Worker: "w1", InferDeadlineHeight: deadline, Primary: true}); err != nil {
		t.Fatal(err)
	}
	h.eventually("dropped at the deadline", true, func() bool { return h.svc.Stats().Dropped == 1 })
	h.chain.mu.Lock()
	at := h.chain.height
	h.chain.mu.Unlock()
	if at < deadline {
		t.Fatalf("given up at height %d before the infer deadline %d", at, deadline)
	}
	if n := len(h.sub.batchSizes()); n <= 3 {
		t.Fatalf("sent only %d times before the deadline", n)
	}
}

func TestSlowChannelReceiptIsAttestedFromTheFSMNote(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	id := taskIDOf("slow")
	h.chain.workerSelfSubmits(id, 17)
	h.svc.NoteReceiptOnChain(coordinator.V1ReceiptOnChain{SessionID: "s", TaskID: id, Worker: "w", Primary: true, Height: 100})
	h.eventually("attested", true, func() bool { ct, _ := h.chainTask(id); return ct.attested })
	ct, _ := h.chainTask(id)
	if ct.status != pending || ct.fields.Units != 17 || ct.fields.Class != uncovered {
		t.Fatalf("%+v", ct)
	}
	// A second note after it is done opens nothing.
	h.svc.NoteReceiptOnChain(coordinator.V1ReceiptOnChain{SessionID: "s", TaskID: id, Worker: "w", Primary: true})
	time.Sleep(50 * time.Millisecond)
	if st := h.svc.Stats(); st.AttestDebtsOpened != 1 {
		t.Fatalf("stats %+v", st)
	}
}

func TestSecondaryBuilderWaitsItsGraceAndLeavesAnAttestedTaskAlone(t *testing.T) {
	h := newHarness(t, nil)
	h.cfg.SecondaryGrace = 3
	h.start()
	h.eventually("height known", false, func() bool { return h.svc.height.Load() == 100 })
	// The primary Builder already put the receipt on chain with its check.
	done := taskIDOf("primary-did-it")
	h.chain.mu.Lock()
	h.chain.receipts[done] = &chainTask{units: 5, status: verified, attested: true}
	h.chain.mu.Unlock()
	h.enqueue("primary-did-it", 5, false)
	// Nobody did it: the secondary submits after its grace.
	mine := h.enqueue("primary-dead", 6, false)
	time.Sleep(100 * time.Millisecond)
	if len(h.sub.batchSizes()) != 0 {
		t.Fatal("a secondary sent within its grace")
	}
	h.eventually("secondary submits", true, func() bool { _, ok := h.chainTask(mine); return ok })
	ct, _ := h.chainTask(done)
	if ct.attestCount != 0 && ct.fields.Units != 0 {
		t.Fatalf("an attested task was sent again: %+v", ct)
	}
	h.eventually("done", true, func() bool { return h.svc.Stats().Outbox == 0 })
	if st := h.svc.Stats(); st.Noop != 1 || st.Applied != 1 {
		t.Fatalf("stats %+v", st)
	}
}

// TestRestartNeitherLosesNorRepeatsAReceipt kills the outbox at three points: after the receipt is
// queued, after the batch hash is stored but before the broadcast, and after the broadcast. On
// restart each receipt reaches the chain exactly once with its check, and none is sent again once
// the chain holds it.
func TestRestartNeitherLosesNorRepeatsAReceipt(t *testing.T) {
	dir := t.TempDir()
	open := func() kv.Store {
		st, err := kv.NewPebble(filepath.Join(dir, "db"), nil)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	store := open()
	h := newHarness(t, store)
	chain, sub := h.chain, h.sub
	// 1) Queued, never sent (outbox stopped at once).
	h.cfg.Tick = time.Hour
	h.cfg.HeightPoll = time.Hour
	h.start()
	queuedOnly := h.enqueue("queued-only", 3, true)
	h.stop()
	// 2) Hash stored, broadcast lost with the process.
	h.cfg.Tick, h.cfg.HeightPoll = 5*time.Millisecond, 5*time.Millisecond
	sub.stopAfterPersist = true
	h.start()
	h.eventually("hash stored", false, func() bool {
		h.svc.mu.Lock()
		defer h.svc.mu.Unlock()
		r := h.svc.receipts[queuedOnly]
		return r != nil && r.TxHash != ""
	})
	h.stop()
	sub.stopAfterPersist = false
	// 3) A second receipt broadcast and included, but the process dies before reading the result.
	h.start()
	included := h.enqueue("included", 4, true)
	h.eventually("both broadcast", false, func() bool { return len(sub.batchSizes()) >= 1 })
	h.stop()
	chain.mine()
	_ = store.Close()

	store = open()
	defer store.Close()
	h2 := &harness{t: t, store: store, chain: chain, sub: sub, coord: h.coord, out: h.out, cfg: h.cfg}
	h2.start()
	h2.eventually("both on chain, outbox empty", true, func() bool {
		_, a := h2.chainTask(queuedOnly)
		_, b := h2.chainTask(included)
		return a && b && h2.svc.Stats().Outbox == 0
	})
	for _, id := range []string{queuedOnly, included} {
		ct, _ := h2.chainTask(id)
		if ct.attestCount != 1 {
			t.Fatalf("task %s attested %d times", id, ct.attestCount)
		}
	}
	// A late trigger (the FSM re-queues after the restart) sends nothing: the done marker.
	sent := len(sub.batchSizes())
	if err := h2.svc.EnqueueReceipt(coordinator.V1ReceiptItem{SessionID: "s", TaskID: included, Receipt: testReceipt(included, 4, 10_000), Worker: "w1", Primary: true}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if len(sub.batchSizes()) != sent {
		t.Fatal("a receipt the chain took was sent again")
	}
}

// ---- Events ----

func TestPauseEventsGateTheDispatchAfterHcutPlusGrace(t *testing.T) {
	p := NewPauseSet(func(op string) (string, bool) {
		if op == "known" {
			return "gpu-a", true
		}
		return "", false
	}, true)
	p.SetGrace(2)
	model := bytes.Repeat([]byte{0xab}, 32)
	mh := strings.Repeat("ab", 32)
	if p.Paused(mh, "known", 1000) {
		t.Fatal("paused before any event")
	}
	op, changed := p.apply(model, "gpu-a", 1, 100, true)
	if !changed || op.NS != NSPause {
		t.Fatal("pause not recorded")
	}
	if p.Paused(mh, "known", 102) {
		t.Fatal("an order issued by H_cut + grace is still admitted by the chain")
	}
	if !p.Paused(mh, "known", 103) {
		t.Fatal("an order issued after H_cut + grace must not be dispatched")
	}
	if !p.Paused(mh, "unknown-env", 103) {
		t.Fatal("a Worker of unknown class is held back while the model has a paused class")
	}
	if p.Paused(strings.Repeat("cd", 32), "known", 500) {
		t.Fatal("another model is not paused")
	}
	if _, changed := p.apply(model, "gpu-a", 1, 100, true); changed {
		t.Fatal("a repeated pause must be idempotent")
	}
	if _, changed := p.apply(model, "gpu-a", 1, 200, false); !changed {
		t.Fatal("resume not recorded")
	}
	if p.Paused(mh, "known", 1000) {
		t.Fatal("resumed")
	}
	// Restart: persisted rows come back.
	store := kv.NewMemStore()
	op, _ = p.apply(model, "gpu-b", 2, 300, true)
	_ = store.WriteBatch(op)
	p2 := NewPauseSet(nil, true)
	if err := p2.load(store); err != nil {
		t.Fatal(err)
	}
	p2.SetGrace(2)
	if !p2.Paused(mh, "x", 400) {
		t.Fatal("pause lost across a restart")
	}
}

type fakeTracker struct {
	calls []string
}

func (f *fakeTracker) OnAuditConcluded(model, worker, task string, c taskv1.AuditConclusionV1, mismatch bool, h uint64) billingcheck.WorkerBillingStatus {
	f.calls = append(f.calls, model+"|"+worker+"|"+task+"|"+c.String())
	return billingcheck.WorkerBillingStatus{}
}

func TestAuditConclusionWritesBackTheAnomalyCount(t *testing.T) {
	tracker := billingcheck.NewAnomalyTracker(billingcheck.AnomalyTrackerConfig{Enabled: true})
	h := newHarness(t, nil)
	h.svc = New(h.cfg, Deps{Store: h.store, Chain: h.chain, Submit: h.sub, Coord: h.coord, Tracker: tracker, Pauses: NewPauseSet(nil, true)})
	if err := h.svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer h.stop()
	model := strings.Repeat("ab", 32)
	task := taskIDOf("suspected")
	h.coord.models[task] = model
	// The D5 feed counted a suspected mismatch for this task (0x spelling, as the feeder does).
	tracker.RecordOrder(billingcheck.OrderBillingSample{TaskID: "0x" + task, Worker: "w1", ModelID: model, Height: 100,
		AnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH})
	before := tracker.Status(model, "w1", 100)
	ev := v1eventOf(EventTaskAuditConcluded, &taskv1.EventTaskAuditConcluded{TaskId: mustHex(task), Worker: "w1",
		Conclusion: taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS}, 120)
	if _, err := h.svc.onAuditConcluded(context.Background(), ev); err != nil {
		t.Fatal(err)
	}
	h.eventually("write-back", false, func() bool { return h.svc.Stats().Retractions == 1 })
	after := tracker.Status(model, "w1", 120)
	if before.AnomalyCount == 0 || after.AnomalyCount != 0 {
		t.Fatalf("PASS must take the anomaly back: before %+v after %+v", before, after)
	}
	h.eventually("reconcile requested", false, func() bool {
		h.coord.mu.Lock()
		defer h.coord.mu.Unlock()
		return len(h.coord.reconciles) > 0 && h.coord.reconciles[0] == task
	})
}

func TestHoldExpiryClosesTheDebtWithAnAlert(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	id := taskIDOf("held")
	h.svc.mu.Lock()
	h.svc.debts[id] = &debtRecord{TaskID: id, NotBefore: 1 << 60}
	h.svc.mu.Unlock()
	ops, err := h.svc.onHoldExpired(context.Background(), v1eventOf(EventBillingHoldExpiredRefunded,
		&taskv1.EventBillingHoldExpiredRefunded{TaskId: mustHex(id), Worker: "w"}, 300))
	if err != nil || len(ops) != 1 || !ops[0].Delete {
		t.Fatalf("ops %v err %v", ops, err)
	}
	if st := h.svc.Stats(); st.HoldsExpired != 1 || st.Debts != 0 {
		t.Fatalf("stats %+v", st)
	}
}

func TestEventReceiptAcceptedOpensADebtCheckedForMembership(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	own, other := taskIDOf("own"), taskIDOf("other")
	// A task this Builder holds no order of: a debt checked for membership first; not selected, it
	// is closed without any attestation.
	h.coord.mu.Lock()
	h.coord.selected = false
	h.coord.mu.Unlock()
	ops, _ := h.svc.onReceiptAccepted(context.Background(), v1eventOf(EventInferReceiptAccepted,
		&taskv1.EventInferReceiptAccepted{TaskId: mustHex(other), Worker: "w"}, 101))
	if len(ops) != 1 {
		t.Fatalf("other Builder's task: ops %v", ops)
	}
	h.eventually("closed as not selected", true, func() bool { return h.svc.Stats().Debts == 0 })
	if ct, _ := h.chainTask(other); ct.attested {
		t.Fatal("a Builder not selected attested")
	}
	h.coord.mu.Lock()
	h.coord.selected = true
	h.coord.sessions[own] = "s"
	h.coord.mu.Unlock()
	ops, _ = h.svc.onReceiptAccepted(context.Background(), v1eventOf(EventInferReceiptAccepted,
		&taskv1.EventInferReceiptAccepted{TaskId: mustHex(own), Worker: "w"}, 101))
	if len(ops) != 1 {
		t.Fatalf("own task: ops %v", ops)
	}
	// Its receipt is the Worker's slow one: the debt goes to MsgAttestSlowReceipts.
	h.chain.workerSelfSubmits(own, 9)
	h.eventually("attested", true, func() bool { ct, _ := h.chainTask(own); return ct.attested })
}

// ---- Operator forced audit ----

func TestOperatorForcedAuditStaysWithinThePeriodBudget(t *testing.T) {
	o := NewOpsForce(config.V1OpsForceConfig{Enabled: true, BudgetPerPeriod: 250, CostPerAudit: 100}, t.TempDir(), nil)
	if _, err := o.Add(OpsForceRequest{Worker: testWorkerAddr, Count: 5}, 1); err != nil {
		t.Fatal(err)
	}
	var forced int
	for i := 0; i < 5; i++ {
		if ok, _, _ := o.Take(taskIDOf("t"+string(rune('0'+i))), testWorkerAddr, 7); ok {
			forced++
		}
	}
	if forced != 2 {
		t.Fatalf("budget 250 at 100 each forces 2, got %d", forced)
	}
	// A new period renews the budget; the remaining requests go on.
	if ok, _, _ := o.Take(taskIDOf("next"), testWorkerAddr, 8); !ok {
		t.Fatal("new period")
	}
	if ok, _, _ := o.Take(taskIDOf("x"), "other", 8); ok {
		t.Fatal("no request for this Worker")
	}
}

const testWorkerAddr = "trueopen1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3rsxm9a"
