package dispatcher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/dispatchstream"
	"github.com/TrueOpen/nexus/internal/types"
)

type countingInputs struct {
	base  fakeInputs
	opens atomic.Int64
}

func (c *countingInputs) OpenInput(ctx context.Context, sessionID, taskID, taskHash string) (io.ReadCloser, uint64, error) {
	c.opens.Add(1)
	return c.base.OpenInput(ctx, sessionID, taskID, taskHash)
}

// inlineOrder builds an order of taskType whose input is payload.
func inlineOrder(t *testing.T, e *env, sessionID string, seq uint64, version byte, taskType sharedv1.TaskType, payload []byte) types.Order {
	t.Helper()
	sum := sha256.Sum256(payload)
	prev := e.orderTerms
	e.orderTerms = func(o *taskv1.TaskOrderV3) {
		if prev != nil {
			prev(o)
		}
		o.TaskType = taskType
		o.InputHash = append([]byte(nil), sum[:]...)
		o.InputSizeBytes = uint64(len(payload))
	}
	defer func() { e.orderTerms = prev }()

	ord := e.order(sessionID, seq, version)
	e.inputs.data[ord.TaskHash] = append([]byte(nil), payload...)
	return ord
}

// inlineEnv is an env whose Builder sends inline input up to the recommended bound and whose
// Cortex streams of declared operators declared that bound.
func inlineEnv(t *testing.T, declared ...string) *env {
	t.Helper()
	e := newEnv(t)
	e.d.cfg.Dispatch.InlineInputMaxBytes = config.RecommendedInlineInputMaxBytes
	e.streams.inlineMax = map[string]uint64{}
	for _, operator := range declared {
		e.streams.inlineMax[operator] = dispatch.RecommendedInlineInputMaxBytes
	}
	return e
}

// offerFieldNumbers lists the top-level field numbers of the offer as it is encoded for the stream.
func offerFieldNumbers(t *testing.T, offer *nexusv1.DispatchOfferV1) []protowire.Number {
	t.Helper()
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(offer)
	if err != nil {
		t.Fatal(err)
	}
	var numbers []protowire.Number
	for len(raw) > 0 {
		number, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			t.Fatal("bad offer encoding")
		}
		raw = raw[n:]
		n = protowire.ConsumeFieldValue(number, typ, raw)
		if n < 0 {
			t.Fatal("bad offer encoding")
		}
		raw = raw[n:]
		numbers = append(numbers, number)
	}
	return numbers
}

// The code default sends no inline input, whatever the Cortex declared.
func TestInlineDispatchIsOffByDefault(t *testing.T) {
	if config.DefaultInlineInputMaxBytes != 0 {
		t.Fatalf("DefaultInlineInputMaxBytes = %d, want 0", config.DefaultInlineInputMaxBytes)
	}
	e := newEnv(t)
	if e.d.cfg.Dispatch.InlineInputMaxBytes != 0 {
		t.Fatalf("the default dispatch config sends inline input up to %d bytes", e.d.cfg.Dispatch.InlineInputMaxBytes)
	}
	e.streams.inlineMax = map[string]uint64{op7: dispatch.RecommendedInlineInputMaxBytes}
	s := e.session(0x10, 0)
	e.dispatch(inlineOrder(t, e, s, 0, 1, sharedv1.TaskType_TASK_TYPE_CHAT, []byte(`{"messages":[]}`)))
	offers := e.streams.offers()
	if len(offers) != 1 || len(offers[0].frame.GetOffer().GetInlineInput()) != 0 {
		t.Fatalf("offer with the default config = %+v, want no inline_input", offers)
	}
}

// A Cortex that declared nothing (one built before the field) gets the offer of every release:
// fields 1 and 2 only, which its strict decoder takes. With the switch on, a Cortex that declared
// the capability gets the input inline and needs no input request.
func TestInlineDispatchOnlyToACortexThatDeclaredIt(t *testing.T) {
	payload := []byte(`{"model":"qwen3.5","messages":[{"role":"user","content":"inline handshake"}]}`)

	t.Run("undeclared Cortex: the pre-inline offer bytes", func(t *testing.T) {
		e := inlineEnv(t) // the switch is on, nobody declared
		s := e.session(0x11, 0)
		e.dispatch(inlineOrder(t, e, s, 0, 1, sharedv1.TaskType_TASK_TYPE_CHAT, payload))
		offers := e.streams.offers()
		if len(offers) != 1 || offers[0].operator != op7 {
			t.Fatalf("offers = %v", operatorsOf(offers))
		}
		offer := offers[0].frame.GetOffer()
		if len(offer.GetInlineInput()) != 0 {
			t.Fatalf("an undeclared Cortex was sent %d inline bytes", len(offer.GetInlineInput()))
		}
		if got := offerFieldNumbers(t, offer); len(got) != 2 || got[0] != 1 || got[1] != 2 {
			t.Fatalf("offer fields to an undeclared Cortex = %v, want [1 2]", got)
		}
		if e.streams.reserved != 0 {
			t.Fatalf("%d inline bytes reserved for an undeclared Cortex", e.streams.reserved)
		}
		// It reads the input after its accept, as before.
		op, ticket, hash := e.lastOffer()
		acc, from := e.acceptMsg(ticket, hash)
		if err := e.d.HandleDispatchAccept(context.Background(), from, acc); err != nil {
			t.Fatalf("accept: %v", err)
		}
		req := (&nexusv1InputRequest{ticket: ticket, hash: hash}).msg(from.Digest[:])
		if err := e.d.HandleDispatchInputRequest(context.Background(), dispatchstream.Origin{Operator: op}, req); err != nil {
			t.Fatalf("post-accept input request: %v", err)
		}
		var assembled []byte
		for _, chunk := range e.streams.inputResponses() {
			assembled = append(assembled, chunk.GetInput()...)
		}
		if !bytes.Equal(assembled, payload) {
			t.Fatalf("post-accept input = %q", assembled)
		}
	})

	t.Run("declared Cortex: input inline", func(t *testing.T) {
		e := inlineEnv(t, op7)
		s := e.session(0x12, 0)
		e.dispatch(inlineOrder(t, e, s, 0, 1, sharedv1.TaskType_TASK_TYPE_CHAT, payload))
		offers := e.streams.offers()
		if len(offers) != 1 || !bytes.Equal(offers[0].frame.GetOffer().GetInlineInput(), payload) {
			t.Fatalf("offer to a declared Cortex carries %d inline bytes, want %d", len(offers[0].frame.GetOffer().GetInlineInput()), len(payload))
		}
		if got := offerFieldNumbers(t, offers[0].frame.GetOffer()); len(got) != 3 || got[2] != 3 {
			t.Fatalf("inline offer fields = %v, want [1 2 3]", got)
		}
		if e.streams.reserved != len(payload) || e.streams.released != 0 {
			t.Fatalf("reserved %d released %d, want %d and 0", e.streams.reserved, e.streams.released, len(payload))
		}
		if winner, _ := e.accept(); winner != op7 {
			t.Fatalf("winner = %s", winner)
		}
		if n := len(e.streams.inputResponses()); n != 0 {
			t.Fatalf("%d input responses on the inline path", n)
		}
	})
}

// Only text inputs within every bound go inline; anything else is offered as before.
func TestInlineDispatchTextOnlyAndBounds(t *testing.T) {
	text := []byte(`{"messages":[{"role":"user","content":"hi"}]}`)
	for name, tc := range map[string]struct {
		taskType sharedv1.TaskType
		payload  []byte
		setup    func(*env)
		inline   bool
	}{
		"chat":            {taskType: sharedv1.TaskType_TASK_TYPE_CHAT, payload: text, inline: true},
		"text generation": {taskType: sharedv1.TaskType_TASK_TYPE_TEXT_GENERATION, payload: text, inline: true},
		"image":           {taskType: sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, payload: text},
		"video":           {taskType: sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION, payload: text},
		"speech":          {taskType: sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION, payload: text},
		"transcription":   {taskType: sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION, payload: text},
		"multimodal":      {taskType: sharedv1.TaskType_TASK_TYPE_MULTIMODAL, payload: text},
		"unspecified":     {taskType: sharedv1.TaskType_TASK_TYPE_UNSPECIFIED, payload: text},
		"exactly the Builder bound": {taskType: sharedv1.TaskType_TASK_TYPE_CHAT,
			payload: bytes.Repeat([]byte("x"), config.RecommendedInlineInputMaxBytes), inline: true},
		"one byte above the Builder bound": {taskType: sharedv1.TaskType_TASK_TYPE_CHAT,
			payload: bytes.Repeat([]byte("x"), config.RecommendedInlineInputMaxBytes+1)},
		"above what the Cortex declared": {taskType: sharedv1.TaskType_TASK_TYPE_CHAT, payload: bytes.Repeat([]byte("x"), 4097),
			setup: func(e *env) { e.streams.inlineMax[op7] = 4096 }},
		"exactly what the Cortex declared": {taskType: sharedv1.TaskType_TASK_TYPE_CHAT, payload: bytes.Repeat([]byte("x"), 4096),
			setup: func(e *env) { e.streams.inlineMax[op7] = 4096 }, inline: true},
		"backlog full": {taskType: sharedv1.TaskType_TASK_TYPE_CHAT, payload: text,
			setup: func(e *env) { e.streams.reserveDeny = true }},
	} {
		t.Run(name, func(t *testing.T) {
			e := inlineEnv(t, op7)
			if tc.setup != nil {
				tc.setup(e)
			}
			s := e.session(0x20, 0)
			e.dispatch(inlineOrder(t, e, s, 0, 1, tc.taskType, tc.payload))
			offers := e.streams.offers()
			if len(offers) != 1 {
				t.Fatalf("offers = %d", len(offers))
			}
			got := offers[0].frame.GetOffer().GetInlineInput()
			if tc.inline && !bytes.Equal(got, tc.payload) {
				t.Fatalf("inline_input is %d bytes, want the %d-byte input", len(got), len(tc.payload))
			}
			if !tc.inline && len(got) != 0 {
				t.Fatalf("inline_input is %d bytes, want none", len(got))
			}
			if !tc.inline && e.streams.reserved != e.streams.released {
				t.Fatalf("reserved %d, released %d: a reservation outlived an offer without inline input", e.streams.reserved, e.streams.released)
			}
		})
	}
}

// An offer the stream refuses gives its inline reservation back.
func TestInlineDispatchReleasesTheReservationOfAnUnsentOffer(t *testing.T) {
	e := inlineEnv(t, op7, op1)
	e.streams.sendErr = errors.New("stream store failed")
	s := e.session(0x21, 0)
	payload := []byte(`{"messages":[{"role":"user","content":"unsent"}]}`)
	e.dispatch(inlineOrder(t, e, s, 0, 1, sharedv1.TaskType_TASK_TYPE_CHAT, payload))
	if e.streams.reserved == 0 || e.streams.reserved != e.streams.released {
		t.Fatalf("reserved %d, released %d, want every reservation of an unsent offer released", e.streams.reserved, e.streams.released)
	}
}

// The 300 ms accept window and the failover to the next candidate are unchanged. A Worker whose
// accept of an inline ticket comes after the ticket timed out is answered with a signed
// DispatchRevokeV1 of that ticket, so it stops computing an order offered elsewhere; a late accept
// of a ticket without inline input is answered with nothing, as before.
func TestInlineDispatchFailoverAndLateAcceptRevoke(t *testing.T) {
	e := inlineEnv(t, op7, op1)
	inputs := &countingInputs{base: e.inputs}
	e.d.cfg.Inputs = inputs
	e.d.cfg.Dispatch.AcceptTimeoutMarginMs = 0
	e.d.cfg.Dispatch.AcceptTimeoutMsByRTTTier = []config.RTTTierConfig{
		{MaxRTTMs: 50, AcceptTimeoutMs: 300},
		{MaxRTTMs: 150, AcceptTimeoutMs: 600},
	}
	e.streams.rtt[op7] = 10 * time.Millisecond
	e.streams.rtt[op1] = 12 * time.Millisecond

	s := e.session(0x22, 0)
	payload := []byte(`{"messages":[{"role":"user","content":"300ms failover inline test"}]}`)
	e.dispatch(inlineOrder(t, e, s, 0, 1, sharedv1.TaskType_TASK_TYPE_CHAT, payload))
	offers := e.streams.offers()
	if len(offers) != 1 || offers[0].operator != op7 || !bytes.Equal(offers[0].frame.GetOffer().GetInlineInput(), payload) {
		t.Fatalf("first offer = %+v, want an inline offer to %s", operatorsOf(offers), op7)
	}
	firstTicket := offers[0].frame.GetOffer().GetTicket()
	_, _, firstHash := e.lastOffer()

	// The first candidate does not answer within 300 ms: the second is offered the same input,
	// read from the store again (the order keeps no copy of it).
	e.clock.advance(301 * time.Millisecond)
	offers = e.streams.offers()
	if len(offers) != 2 || offers[1].operator != op1 || !bytes.Equal(offers[1].frame.GetOffer().GetInlineInput(), payload) {
		t.Fatalf("after 301 ms offers = %v, want an inline offer to %s", operatorsOf(offers), op1)
	}
	if opens := inputs.opens.Load(); opens != 2 {
		t.Fatalf("the input was opened %d times across the failover, want once per inline offer (2)", opens)
	}
	if n := len(e.streams.revokes()); n != 0 {
		t.Fatalf("%d revokes before any late accept", n)
	}

	// The first candidate's accept arrives late: DISPATCH_TICKET_CLOSED, and a revoke of its ticket.
	lateAcc, lateFrom := e.acceptMsg(firstTicket, firstHash)
	if err := e.d.HandleDispatchAccept(context.Background(), lateFrom, lateAcc); !errors.Is(err, ErrTicketClosed) {
		t.Fatalf("late accept = %v, want ErrTicketClosed", err)
	}
	revokes := e.streams.revokes()
	if len(revokes) != 1 || revokes[0].operator != op7 {
		t.Fatalf("revokes after the late accept = %+v, want one to %s", revokes, op7)
	}
	rv := revokes[0].frame.GetRevoke()
	if !bytes.Equal(rv.GetDispatchTicketHash(), firstHash[:]) || !bytes.Equal(rv.GetTaskId(), firstTicket.GetTaskId()) ||
		rv.GetReason() != nexusv1.DispatchRevokeReasonV1_DISPATCH_REVOKE_REASON_V1_RBF ||
		rv.GetServiceAuthorizationNonce() != testBuilderNonce || len(rv.GetBuilderServiceSignature()) != dispatch.SignatureSize {
		t.Fatalf("revoke = %+v", rv)
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(rv)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatch.ValidateMessage("nexus.v1.DispatchRevokeV1", raw); err != nil {
		t.Fatalf("revoke does not pass the strict decoder: %v", err)
	}
	// The same late accept again is not answered twice.
	if err := e.d.HandleDispatchAccept(context.Background(), lateFrom, lateAcc); !errors.Is(err, ErrTicketClosed) {
		t.Fatalf("repeated late accept = %v", err)
	}
	if n := len(e.streams.revokes()); n != 1 {
		t.Fatalf("%d revokes after a repeated late accept, want 1", n)
	}

	// The second candidate answers in time and wins; its accept is never revoked.
	if winner, _ := e.accept(); winner != op1 {
		t.Fatalf("winner = %s, want %s", winner, op1)
	}
	if n := len(e.streams.revokes()); n != 1 {
		t.Fatalf("%d revokes after the winner's accept, want 1", n)
	}
	attempts := e.onlyBundle().Entry.GetRecord().GetRounds()[0].GetAttempts()
	if len(attempts) != 2 ||
		attempts[0].GetOutcome() != taskv1.DispatchAttemptOutcomeV1_DISPATCH_ATTEMPT_OUTCOME_V1_TIMEOUT ||
		attempts[0].GetTimeoutTierOrZero() != 300 ||
		attempts[1].GetOutcome() != taskv1.DispatchAttemptOutcomeV1_DISPATCH_ATTEMPT_OUTCOME_V1_ACCEPTED {
		t.Fatalf("recorded attempts = %+v", attempts)
	}
}

// An accept that comes past the deadline before the timer fired is revoked the same way when its
// offer carried the input, and answered with nothing when it did not.
func TestLateAcceptBeforeTheTimerRevokesOnlyInlineTickets(t *testing.T) {
	for name, inline := range map[string]bool{"inline offer": true, "offer without inline input": false} {
		t.Run(name, func(t *testing.T) {
			e := inlineEnv(t)
			if inline {
				e.streams.inlineMax[op7] = dispatch.RecommendedInlineInputMaxBytes
			}
			s := e.session(0x23, 0)
			e.dispatch(inlineOrder(t, e, s, 0, 1, sharedv1.TaskType_TASK_TYPE_CHAT, []byte(`{"messages":[]}`)))
			_, ticket, hash := e.lastOffer()
			e.clock.mu.Lock()
			e.clock.now = e.clock.now.Add(time.Hour) // past any accept window; no timer fired
			e.clock.mu.Unlock()
			acc, from := e.acceptMsg(ticket, hash)
			if err := e.d.HandleDispatchAccept(context.Background(), from, acc); !errors.Is(err, ErrTicketClosed) {
				t.Fatalf("accept past the deadline = %v", err)
			}
			want := 0
			if inline {
				want = 1
			}
			revokes := e.streams.revokes()
			if len(revokes) != want {
				t.Fatalf("%d revokes, want %d", len(revokes), want)
			}
			if inline && (revokes[0].operator != op7 || !bytes.Equal(revokes[0].frame.GetRevoke().GetDispatchTicketHash(), hash[:])) {
				t.Fatalf("revoke = %+v", revokes[0])
			}
		})
	}
}
