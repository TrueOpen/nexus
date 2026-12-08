package dispatcher

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

// readAndRefuse makes the Worker the ticket out is for read the input at the offer stage, then
// refuse it INVALID_TICKET: an input refusal.
func (e *env) readAndRefuse() string {
	e.t.Helper()
	_, ticket, hash := e.lastOffer()
	if err := e.offerRead(ticket, hash, ""); err != nil {
		e.t.Fatalf("offer-stage read = %v", err)
	}
	return e.rejectInvalid()
}

// An INVALID_TICKET from a Worker that read nothing of the input is not an input refusal: it
// counts in the reject rate like any other reject (audit3 #5, no free cherry-picking).
func TestInvalidTicketWithoutAReadCountsAsAReject(t *testing.T) {
	e := offerInputEnv(t, 1<<20, 2)
	e.dispatch(e.order(e.session(0xaa, 0), 0, 1))
	if op := e.rejectInvalid(); op != op7 {
		t.Fatalf("refuser %s", op7)
	}
	if got := e.handraises.outcomeCalls(); !reflect.DeepEqual(got, []outcomeCall{{op7, true}}) {
		t.Fatalf("reject-rate outcomes = %v, want op7's reject", got)
	}
}

// An input refusal is held on the order. Another Worker accepting the order shows the input was
// serviceable: the refuser's operator then gets one reject, and the stored state keeps nothing
// held. The held refusal survives a restart.
func TestUncorroboratedInputRefusalCountsWhenTheOrderIsAccepted(t *testing.T) {
	e := offerInputEnv(t, 1<<20, 2)
	s := e.session(0xaa, 0)
	o := e.order(s, 0, 1)
	e.dispatch(o)
	if op := e.readAndRefuse(); op != op7 {
		t.Fatalf("refuser %s", op)
	}
	if got := e.handraises.outcomeCalls(); len(got) != 0 {
		t.Fatalf("a held input refusal fed the reject rate at once: %v", got)
	}
	_, st := e.phaseOf(s, 0)
	if want := []inputRefuser{{Operator: op7, Held: true}}; !reflect.DeepEqual(st.InputRefusers, want) {
		t.Fatalf("stored refusers = %+v, want %+v", st.InputRefusers, want)
	}

	if err := e.d.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	e.open(e.store)
	e.d.cfg.Dispatch.OfferInputMaxBytes, e.d.cfg.Dispatch.InputRefusalLimit = 1<<20, 2
	if err := e.d.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	if op, _ := e.accept(); op != op1 {
		t.Fatalf("winner %s, want op1", op)
	}
	if got := e.handraises.outcomeCalls(); !reflect.DeepEqual(got, []outcomeCall{{op1, false}, {op7, true}}) {
		t.Fatalf("reject-rate outcomes = %v, want op1's accept and op7's charged refusal", got)
	}
	_, st = e.phaseOf(s, 0)
	if want := []inputRefuser{{Operator: op7}}; !reflect.DeepEqual(st.InputRefusers, want) {
		t.Fatalf("stored refusers after the accept = %+v, want op7 released", st.InputRefusers)
	}
}

// An order that ends without a winner for another reason charges no held refusal; nor does one
// the refusal limit ends (the refusals corroborate each other: TestOrderFailsWhenWorkersRefuseItsInput).
func TestHeldInputRefusalIsDroppedWhenTheOrderFails(t *testing.T) {
	e := offerInputEnv(t, 1<<20, 2)
	s := e.session(0xaa, 0)
	e.dispatch(e.order(s, 0, 1))
	e.readAndRefuse() // op7, held
	e.reject()        // op1
	e.reject()        // op3: the walk ends
	if failed := e.observer.snapshot().failed; len(failed) != 1 || errors.Is(failed[0], ErrInputRefusedByWorkers) {
		t.Fatalf("failures = %v, want one walk end", failed)
	}
	for _, c := range e.handraises.outcomeCalls() {
		if c.operator == op7 {
			t.Fatalf("the held refusal of a failed order was charged: %v", e.handraises.outcomeCalls())
		}
	}
	_, st := e.phaseOf(s, 0)
	if want := []inputRefuser{{Operator: op7}}; !reflect.DeepEqual(st.InputRefusers, want) {
		t.Fatalf("stored refusers = %+v, want op7 released", st.InputRefusers)
	}
}

// The tally counts distinct operators: one operator refusing again (another identity, another
// round) adds nothing. Refusals stored before operators were kept still count.
func TestInputRefusalTallyCountsDistinctOperators(t *testing.T) {
	var st orderState
	for i, c := range []struct {
		operator string
		want     uint32
	}{{op7, 1}, {op7, 1}, {op1, 2}, {op7, 2}} {
		if got := st.addInputRefusal(c.operator); got != c.want {
			t.Fatalf("refusal %d by %s: tally %d, want %d", i, c.operator, got, c.want)
		}
	}
	if held := st.takeHeldRefusers(); !reflect.DeepEqual(held, []string{op7, op1}) {
		t.Fatalf("held = %v", held)
	}
	if held := st.takeHeldRefusers(); len(held) != 0 {
		t.Fatalf("held twice: %v", held)
	}
	legacy := orderState{InputRefusals: 1}
	if got := legacy.addInputRefusal(op3); got != 2 {
		t.Fatalf("with one stored refusal: tally %d, want 2", got)
	}
}
