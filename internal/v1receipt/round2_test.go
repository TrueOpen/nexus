package v1receipt

import (
	"context"
	"encoding/json"
	"testing"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/billingcheck"
	"github.com/TrueOpen/wire/dispatch"
)

// Audit round 2 N1: under CHAINFIX1 a batch entry whose billing fields break the chain's rule is
// REJECTED inside a batch that goes through (no simulation names it). The entry goes again at
// once with the fallback, which the chain takes.
func TestAPerEntryRejectionOfACheckIsResentAsTheFallback(t *testing.T) {
	h := newHarness(t, nil)
	h.out.enabled = true
	h.start()
	id := taskIDOf("checked")
	h.chain.mu.Lock()
	h.chain.rejectChecked[id] = true
	h.chain.mu.Unlock()
	h.out.set(id, billingcheck.TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusVerified, AttestedBillingUnits: 12, Final: true})
	h.enqueue("checked", 12, true)
	h.eventually("on chain with the fallback", true, func() bool { _, ok := h.chainTask(id); return ok })
	ct, _ := h.chainTask(id)
	if ct.status != pending || ct.fields.Class != uncovered || ct.fields.Units != 12 {
		t.Fatalf("chain holds %+v, want the fallback for 12", ct)
	}
	if st := h.svc.Stats(); st.Rejected == 0 || st.FieldsCorrected == 0 {
		t.Fatalf("stats %+v", st)
	}
}

// Audit round 2 N1, the attestation debt: a refused attestation that carried a check is sent again
// with the fallback.
func TestAPerItemRejectionOfACheckedAttestationIsResentAsTheFallback(t *testing.T) {
	h := newHarness(t, nil)
	h.out.enabled = true
	h.start()
	id := taskIDOf("slow-checked")
	h.coord.mu.Lock()
	h.coord.sessions[id] = "s"
	h.coord.mu.Unlock()
	h.chain.mu.Lock()
	h.chain.rejectChecked[id] = true
	h.chain.mu.Unlock()
	h.chain.workerSelfSubmits(id, 9)
	h.out.set(id, billingcheck.TaskBillingOutcome{BillingStatus: dispatch.BillingCheckStatusVerified, AttestedBillingUnits: 9, Final: true})
	if _, err := h.svc.onReceiptAccepted(context.Background(), v1eventOf(EventInferReceiptAccepted,
		&taskv1.EventInferReceiptAccepted{TaskId: mustHex(id), Worker: "w"}, 101)); err != nil {
		t.Fatal(err)
	}
	h.eventually("attested with the fallback", true, func() bool { ct, _ := h.chainTask(id); return ct.attested })
	ct, _ := h.chainTask(id)
	if ct.fields.Status != pending || ct.fields.Class != uncovered || ct.fields.Units != 9 {
		t.Fatalf("attested %+v, want the fallback for 9", ct.fields)
	}
}

// Audit round 2 N5: an attestation the chain keeps refusing is never closed for it; past
// maxDebtRejections it is retried every longDebtBackoff blocks.
func TestARefusedAttestationIsNeverGivenUp(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	id := taskIDOf("refused")
	h.coord.mu.Lock()
	h.coord.sessions[id] = "s"
	h.coord.mu.Unlock()
	h.chain.mu.Lock()
	h.chain.rejectAttest[id] = true
	h.chain.mu.Unlock()
	h.chain.workerSelfSubmits(id, 5)
	if _, err := h.svc.onReceiptAccepted(context.Background(), v1eventOf(EventInferReceiptAccepted,
		&taskv1.EventInferReceiptAccepted{TaskId: mustHex(id), Worker: "w"}, 101)); err != nil {
		t.Fatal(err)
	}
	// The debt goroutine owns the record; read what it persisted.
	stored := func() *debtRecord {
		raw, ok, err := h.store.GetWithError(NSAttestDebt, id)
		if err != nil || !ok {
			return nil
		}
		var d debtRecord
		if json.Unmarshal(raw, &d) != nil {
			return nil
		}
		return &d
	}
	h.eventually("refused maxDebtRejections times", true, func() bool {
		d := stored()
		return d != nil && d.Rejections >= maxDebtRejections
	})
	height := h.height()
	d := stored()
	if d == nil || d.NotBefore+5 < height+longDebtBackoff {
		t.Fatalf("debt not on the long backoff: %+v at height %d", d, height)
	}
	if st := h.svc.Stats(); st.Debts != 1 || st.AttestRefusalAlerts == 0 {
		t.Fatalf("stats %+v", st)
	}
}

// Audit round 2 N2: receipts of other Builders' orders have their own queue and quota, wait a
// grace, and close on one attestation read without a membership read; an own slow receipt is
// attested in its window even under a flood of them; their backlog is capped.
func TestForeignDebtsNeverDelayAnOwnSlowReceipt(t *testing.T) {
	h := newHarness(t, nil)
	h.start()
	ctx := context.Background()
	for i := 0; i < 300; i++ {
		id := taskIDOf("foreign" + string(rune('a'+i%26)) + string(rune('a'+i/26)))
		h.chain.mu.Lock()
		h.chain.receipts[id] = &chainTask{units: 3, status: verified, attested: true, fromBuilder: true}
		h.chain.mu.Unlock()
		if _, err := h.svc.onReceiptAccepted(ctx, v1eventOf(EventInferReceiptAccepted,
			&taskv1.EventInferReceiptAccepted{TaskId: mustHex(id), Worker: "w"}, h.height())); err != nil {
			t.Fatal(err)
		}
	}
	own := taskIDOf("own-slow")
	h.coord.mu.Lock()
	h.coord.sessions[own] = "s"
	h.coord.dispatched[own] = true // dispatched here: no secondary grace
	h.coord.mu.Unlock()
	h.chain.workerSelfSubmits(own, 7)
	start := h.height()
	if _, err := h.svc.onReceiptAccepted(ctx, v1eventOf(EventInferReceiptAccepted,
		&taskv1.EventInferReceiptAccepted{TaskId: mustHex(own), Worker: "w"}, start)); err != nil {
		t.Fatal(err)
	}
	h.eventually("own slow receipt attested", true, func() bool { ct, _ := h.chainTask(own); return ct.attested })
	if waited := h.height() - start; waited > 5 {
		t.Fatalf("own slow receipt attested after %d blocks", waited)
	}
	h.eventually("foreign debts closed", true, func() bool { return h.svc.Stats().Debts == 0 })
	h.coord.mu.Lock()
	reads := h.coord.selectReads
	h.coord.mu.Unlock()
	if reads > 1 {
		t.Fatalf("%d membership reads for receipts that came attested", reads)
	}

	// The backlog cap.
	h.svc.mu.Lock()
	for i := 0; i < maxForeignDebts; i++ {
		h.svc.debts[taskIDOf("cap"+string(rune(i)))] = &debtRecord{TaskID: "x", NotBefore: ^uint64(0)}
	}
	h.svc.mu.Unlock()
	if ops := h.svc.openDebt(taskIDOf("one-too-many"), "", "w", "", 0, false, 1, "event", false); ops != nil {
		t.Fatal("a foreign debt over the cap was opened")
	}
	if h.svc.Stats().ForeignDebtsDropped != 1 {
		t.Fatalf("stats %+v", h.svc.Stats())
	}
	h.svc.mu.Lock()
	for k, d := range h.svc.debts {
		if d.TaskID == "x" {
			delete(h.svc.debts, k)
		}
	}
	h.svc.mu.Unlock()
}

func (h *harness) height() uint64 {
	h.chain.mu.Lock()
	defer h.chain.mu.Unlock()
	return h.chain.height
}
