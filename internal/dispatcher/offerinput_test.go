package dispatcher

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/dispatchstream"
	"github.com/TrueOpen/nexus/internal/inflight"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/types"
)

// offerInputEnv is a metered env whose orders are image orders of an 11-byte input, with
// offer-stage reads served up to limit bytes and orders failing after refusals INVALID_TICKET
// refusals of Workers that read the input.
func offerInputEnv(t *testing.T, limit uint64, refusals uint32) *env {
	t.Helper()
	e := newEnv(t)
	e.metrics = opsmetrics.New()
	e.orderTerms = func(o *taskv1.TaskOrderV3) {
		o.TaskType = sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION
		o.InputSizeBytes = 11
	}
	e.open(e.store)
	e.d.cfg.Dispatch.OfferInputMaxBytes = limit
	e.d.cfg.Dispatch.InputRefusalLimit = refusals
	return e
}

// offerRead sends an offer-stage read (dispatch_accept_digest of 32 zero bytes) of the ticket out
// as its target, or as operator when set.
func (e *env) offerRead(ticket *taskv1.DispatchTicketV1, hash [32]byte, operator string) error {
	if operator == "" {
		operator = ticket.GetTarget().GetOperatorAddress()
	}
	request := &nexusv1InputRequest{ticket: ticket, hash: hash}
	return e.d.HandleDispatchInputRequest(context.Background(), dispatchstream.Origin{Operator: operator}, request.msg(make([]byte, 32)))
}

// rejectInvalid answers the ticket out with a signed INVALID_TICKET reject.
func (e *env) rejectInvalid() string {
	e.t.Helper()
	e.rejectReason = taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_INVALID_TICKET
	defer func() { e.rejectReason = 0 }()
	return e.reject()
}

// The Worker a ticket of an image order is out to reads the order's input before it answers: the
// chunks are the signed DispatchInputResponseV1 of the accepted path. Nobody else, no other order,
// nothing above the limit, nothing past the accept deadline and no more than maxOfferInputReads
// reads are served.
func TestOfferStageInputRead(t *testing.T) {
	e := offerInputEnv(t, 1<<20, 2)
	s := e.session(0xaa, 0)
	e.dispatch(e.order(s, 0, 1))
	operator, ticket, hash := e.lastOffer()
	if err := e.offerRead(ticket, hash, op1); !errors.Is(err, ErrInputRefused) {
		t.Fatalf("offer-stage read by another Worker = %v", err)
	}
	if n := len(e.streams.inputResponses()); n != 0 {
		t.Fatalf("%d chunks sent to a Worker the ticket is not out to", n)
	}
	if err := e.offerRead(ticket, hash, ""); err != nil {
		t.Fatalf("offer-stage read = %v", err)
	}
	var got []byte
	for i, c := range e.streams.inputResponses() {
		digest := digestOf(t, inputResponseName, c)
		if err := dispatch.VerifyDigestSignature(e.signer.PubKeyCompressed(), digest[:], c.GetBuilderServiceSignature()); err != nil {
			t.Fatalf("chunk %d signature: %v", i, err)
		}
		if !bytes.Equal(c.GetDispatchTicketHash(), hash[:]) || !bytes.Equal(c.GetInputHash(), ticket.GetInputHash()) || c.GetInputSizeBytes() != 11 {
			t.Fatalf("chunk %d = %v", i, c)
		}
		got = append(got, c.GetInput()...)
	}
	if string(got) != "hello world" {
		t.Fatalf("input = %q", got)
	}
	for i := 1; i < maxOfferInputReads; i++ {
		if err := e.offerRead(ticket, hash, ""); err != nil {
			t.Fatalf("read %d = %v", i+1, err)
		}
	}
	if err := e.offerRead(ticket, hash, ""); !errors.Is(err, ErrInputRefused) {
		t.Fatalf("read past maxOfferInputReads = %v", err)
	}
	// The Worker that read the input can still accept, and the accepted path serves it again.
	if op, _ := e.accept(); op != operator {
		t.Fatalf("winner %s, want %s", op, operator)
	}
	if err := e.offerRead(ticket, hash, ""); !errors.Is(err, ErrInputRefused) {
		t.Fatalf("offer-stage read after the accept = %v", err)
	}
}

func TestOfferStageInputReadRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		limit uint64
		edit  func(*taskv1.TaskOrderV3)
		late  bool
	}{
		"reads off":      {limit: 0},
		"input too big":  {limit: 10},
		"not diffusion":  {limit: 1 << 20, edit: func(o *taskv1.TaskOrderV3) { o.TaskType = sharedv1.TaskType_TASK_TYPE_UNSPECIFIED }},
		"after deadline": {limit: 1 << 20, late: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := offerInputEnv(t, c.limit, 2)
			if c.edit != nil {
				base := e.orderTerms
				e.orderTerms = func(o *taskv1.TaskOrderV3) { base(o); c.edit(o) }
			}
			s := e.session(0xaa, 0)
			e.dispatch(e.order(s, 0, 1))
			_, ticket, hash := e.lastOffer()
			if c.late {
				e.clock.mu.Lock()
				e.clock.now = time.UnixMilli(int64(ticket.GetAcceptDeadlineMs()))
				e.clock.mu.Unlock()
			}
			if err := e.offerRead(ticket, hash, ""); !errors.Is(err, ErrInputRefused) {
				t.Fatalf("offer-stage read = %v, want refused", err)
			}
			if n := len(e.streams.inputResponses()); n != 0 {
				t.Fatalf("%d chunks sent", n)
			}
		})
	}
}

// The Builder's input rules and the Workers' disagree: the Builder took an input that every
// Worker refuses. Each Worker reads it at the offer stage and refuses INVALID_TICKET; at the
// second such refusal (a second distinct operator) the order fails at once with
// ErrInputRefusedByWorkers, nothing goes to the Recorder (no record, no charge), the ledger entry
// fails so the sequence can be sent again, and neither Worker's reject rate is fed: the refusals
// corroborate each other.
func TestOrderFailsWhenWorkersRefuseItsInput(t *testing.T) {
	e := offerInputEnv(t, 1<<20, 2)
	s := e.session(0xaa, 0)
	o := e.order(s, 0, 1)
	e.dispatch(o)
	var refusers []string
	for i := 0; i < 2; i++ {
		_, ticket, hash := e.lastOffer()
		if err := e.offerRead(ticket, hash, ""); err != nil {
			t.Fatalf("read %d = %v", i, err)
		}
		refusers = append(refusers, e.rejectInvalid())
	}
	if want := []string{op7, op1}; refusers[0] != want[0] || refusers[1] != want[1] {
		t.Fatalf("refusers = %v, want %v", refusers, want)
	}
	if n := len(e.streams.offers()); n != 2 {
		t.Fatalf("%d offers, want the walk to stop after the second refusal", n)
	}
	failed := e.observer.snapshot().failed
	if len(failed) != 1 || !errors.Is(failed[0], ErrInputRefusedByWorkers) {
		t.Fatalf("failures = %v, want one ErrInputRefusedByWorkers", failed)
	}
	if n := len(e.recorder.recorded()); n != 0 {
		t.Fatalf("%d bundles recorded", n)
	}
	if e.ledgerState(o) != inflight.StateFailed {
		t.Fatalf("ledger = %v, want failed", e.ledgerState(o))
	}
	for _, c := range e.handraises.outcomeCalls() {
		t.Fatalf("an INVALID_TICKET reject fed the reject rate: %+v", c)
	}
	snap := e.metrics.Snapshot()
	for _, op := range refusers {
		if w := snap.Workers[op]; w.RejectedInvalidTicket != 1 || w.Received != 0 || w.Rejected != 0 {
			t.Fatalf("outcomes of %s = %+v, want one INVALID_TICKET reject outside the rates", op, w)
		}
	}
}

// Only a refusal after a read counts toward the limit: an INVALID_TICKET reject without one says
// nothing about the input, and the walk goes on past it. A limit of 0 never ends the order.
func TestInputRefusalsCountOnlyAfterARead(t *testing.T) {
	e := offerInputEnv(t, 1<<20, 2)
	s := e.session(0xaa, 0)
	e.dispatch(e.order(s, 0, 1))
	e.rejectInvalid() // op7, no read
	_, ticket, hash := e.lastOffer()
	if err := e.offerRead(ticket, hash, ""); err != nil {
		t.Fatal(err)
	}
	e.rejectInvalid() // op1, after a read
	if op, _, _ := e.lastOffer(); op != op3 {
		t.Fatalf("third offer to %s, want op3", op)
	}
	if failed := e.observer.snapshot().failed; len(failed) != 0 {
		t.Fatalf("failures = %v", failed)
	}
	if op, _ := e.accept(); op != op3 {
		t.Fatalf("winner %s", op)
	}

	e = offerInputEnv(t, 1<<20, 0)
	s = e.session(0xaa, 0)
	e.dispatch(e.order(s, 0, 1))
	for i := 0; i < 2; i++ {
		_, ticket, hash := e.lastOffer()
		if err := e.offerRead(ticket, hash, ""); err != nil {
			t.Fatal(err)
		}
		e.rejectInvalid()
	}
	if op, _, _ := e.lastOffer(); op != op3 {
		t.Fatalf("with no limit the walk goes on to op3, offered to %s", op)
	}
}

// refuseAfterRead has the Worker the ticket out is offered to read the input and refuse it
// INVALID_TICKET; it returns that Worker.
func (e *env) refuseAfterRead() string {
	e.t.Helper()
	_, ticket, hash := e.lastOffer()
	if err := e.offerRead(ticket, hash, ""); err != nil {
		e.t.Fatalf("read: %v", err)
	}
	return e.rejectInvalid()
}

// exhaustWithOneRefusal walks order o past its three members in testEpoch: the first refuses its
// input after a read, the other two reject it NO_CAPACITY. The order fails NO_CAPACITY (one
// refusal is under the limit of 2) and the drawer moves to the next epoch, where a retry of the
// sequence is drawn afresh.
func (e *env) exhaustWithOneRefusal(o types.Order) string {
	e.t.Helper()
	e.dispatch(o)
	refuser := e.refuseAfterRead()
	e.reject()
	e.reject()
	if e.ledgerState(o) != inflight.StateFailed {
		e.t.Fatal("not failed")
	}
	for _, err := range e.observer.snapshot().failed {
		if errors.Is(err, ErrInputRefusedByWorkers) {
			e.t.Fatalf("one refusal ended the order: %v", err)
		}
	}
	e.drawer.mu.Lock()
	e.drawer.epoch = nextEpoch
	e.drawer.mu.Unlock()
	return refuser
}

// The refusal count belongs to one signed order. A failed sequence sent again with another
// task_hash (another input; with a pooled session, possibly another user's order) starts from
// zero: one refusal of the new input does not end it because the earlier input was refused too.
// Devnet 2026-12-08: a Builder at the limit of 2 with one Worker ended the second, different input
// of a sequence after a single refusal of it.
func TestInputRefusalsRestartForAnotherOrderOnTheSequence(t *testing.T) {
	e := offerInputEnv(t, 1<<20, 2)
	s := e.session(0xaa, 0)
	e.exhaustWithOneRefusal(e.order(s, 0, 1))
	e.dispatch(e.order(s, 0, 2))
	e.refuseAfterRead()
	for _, err := range e.observer.snapshot().failed {
		if errors.Is(err, ErrInputRefusedByWorkers) {
			t.Fatalf("the refusal of the earlier input counted for the new one: %v", err)
		}
	}
	if n := len(e.streams.offers()); n != 5 {
		t.Fatalf("%d offers, want the walk of the new order to go on after its first refusal", n)
	}
}

// The limit counts Workers, not refusals: the same Worker refusing the same order again (the
// retry's walk in a later epoch) is still one Worker. A second Worker's refusal ends the order.
func TestInputRefusalsCountDistinctWorkers(t *testing.T) {
	e := offerInputEnv(t, 1<<20, 2)
	s := e.session(0xaa, 0)
	first := e.exhaustWithOneRefusal(e.order(s, 0, 1))
	e.dispatch(e.order(s, 0, 1)) // the same order re-sent (re-reserved) in the next epoch
	again := e.refuseAfterRead()
	if again != first {
		t.Skipf("the retry was offered to %s first, not the earlier refuser %s", again, first)
	}
	for _, err := range e.observer.snapshot().failed {
		if errors.Is(err, ErrInputRefusedByWorkers) {
			t.Fatalf("the same Worker counted twice: %v", err)
		}
	}
	other := e.refuseAfterRead()
	if other == first {
		t.Fatalf("offered to %s twice in one walk", other)
	}
	var refused int
	for _, err := range e.observer.snapshot().failed {
		if errors.Is(err, ErrInputRefusedByWorkers) {
			refused++
		}
	}
	if refused != 1 {
		t.Fatalf("a second Worker's refusal should end the order; failures = %v", e.observer.snapshot().failed)
	}
}
