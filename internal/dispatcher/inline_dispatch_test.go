package dispatcher

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/dispatchstream"
	"github.com/TrueOpen/nexus/internal/types"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

type countingMediaInputs struct {
	base      fakeInputs
	mediaType string
	opens     atomic.Int64
}

func (c *countingMediaInputs) OpenInput(ctx context.Context, sessionID, taskID, taskHash string) (io.ReadCloser, uint64, error) {
	c.opens.Add(1)
	return c.base.OpenInput(ctx, sessionID, taskID, taskHash)
}

func (c *countingMediaInputs) InputMediaType(_ context.Context, _, _, _ string) string {
	return c.mediaType
}

func inlineOrderWithPayload(t *testing.T, e *env, sessionID string, seq uint64, version byte, payload []byte) types.Order {
	t.Helper()
	sum := sha256.Sum256(payload)
	prev := e.orderTerms
	e.orderTerms = func(o *taskv1.TaskOrderV3) {
		if prev != nil {
			prev(o)
		}
		o.InputHash = append([]byte(nil), sum[:]...)
		o.InputSizeBytes = uint64(len(payload))
	}
	defer func() { e.orderTerms = prev }()

	ord := e.order(sessionID, seq, version)
	e.inputs.data[ord.TaskHash] = append([]byte(nil), payload...)
	return ord
}

func TestInlineDispatchSmallInput1RTT(t *testing.T) {
	e := newEnv(t)
	inputs := &countingMediaInputs{base: e.inputs, mediaType: "application/json"}
	e.d.cfg.Inputs = inputs
	e.d.cfg.Dispatch.InlineInputMaxBytes = config.DefaultInlineInputMaxBytes // 8 MiB

	s := e.session(0x11, 0)
	payload := []byte(`{"model":"qwen3.5","messages":[{"role":"user","content":"1-RTT inline handshake"}]}`)
	ord := inlineOrderWithPayload(t, e, s, 0, 1, payload)

	e.dispatch(ord)
	offers := e.streams.offers()
	if len(offers) != 1 {
		t.Fatalf("offers = %d, want 1", len(offers))
	}
	gotOffer := offers[0].frame.GetOffer()
	if !bytes.Equal(gotOffer.GetInlineInput(), payload) {
		t.Fatalf("inline_input len = %d, want exact %d-byte payload", len(gotOffer.GetInlineInput()), len(payload))
	}
	if gotOffer.GetInlineInputMediaType() != "application/json" {
		t.Fatalf("inline_input_media_type = %q, want application/json", gotOffer.GetInlineInputMediaType())
	}

	// Worker verifies ticket + input_hash locally and immediately sends DispatchAcceptV1 (1-RTT, zero input requests).
	winner, _ := e.accept()
	if winner != op7 {
		t.Fatalf("winner = %s, want %s", winner, op7)
	}
	if n := len(e.streams.inputResponses()); n != 0 {
		t.Fatalf("input responses sent = %d, want 0 on 1-RTT inline path", n)
	}
	bundle := e.onlyBundle()
	if bundle.Entry.GetRecord() == nil || len(bundle.Entry.GetRecord().GetRounds()) != 1 {
		t.Fatalf("recorded bundle = %+v", bundle)
	}
}

func TestInlineDispatch300msTimeoutFailoverToSecondCandidate(t *testing.T) {
	e := newEnv(t)
	inputs := &countingMediaInputs{base: e.inputs, mediaType: "application/json"}
	e.d.cfg.Inputs = inputs
	e.d.cfg.Dispatch.InlineInputMaxBytes = config.DefaultInlineInputMaxBytes
	e.d.cfg.Dispatch.AcceptTimeoutMarginMs = 0
	e.d.cfg.Dispatch.AcceptTimeoutMsByRTTTier = []config.RTTTierConfig{
		{MaxRTTMs: 50, AcceptTimeoutMs: 300},
		{MaxRTTMs: 150, AcceptTimeoutMs: 600},
	}
	e.streams.rtt[op7] = 10 * time.Millisecond
	e.streams.rtt[op1] = 12 * time.Millisecond

	s := e.session(0x22, 0)
	payload := []byte(`{"messages":[{"role":"user","content":"300ms failover inline test"}]}`)
	ord := inlineOrderWithPayload(t, e, s, 0, 1, payload)

	e.dispatch(ord)
	offers := e.streams.offers()
	if len(offers) != 1 || offers[0].operator != op7 || !bytes.Equal(offers[0].frame.GetOffer().GetInlineInput(), payload) {
		t.Fatalf("first offer = %+v, want inline offer to %s", offers, op7)
	}
	firstTicket, firstHash := offers[0].frame.GetOffer().GetTicket(), [32]byte{}
	_, _, firstHash = e.lastOffer()

	// Candidate 1 does not answer within 300ms -> immediate failover to Candidate 2 with cached inline input.
	e.clock.advance(301 * time.Millisecond)

	offers = e.streams.offers()
	if len(offers) != 2 || offers[1].operator != op1 {
		t.Fatalf("after 301ms offers = %v, want failover to %s", operatorsOf(offers), op1)
	}
	if !bytes.Equal(offers[1].frame.GetOffer().GetInlineInput(), payload) {
		t.Fatal("failover offer to second candidate missing inline_input")
	}
	if opens := inputs.opens.Load(); opens != 1 {
		t.Fatalf("Inputs.OpenInput called %d times across failover, want 1 (cached in memory)", opens)
	}

	// Late accept from timed-out Candidate 1 is rejected as DISPATCH_TICKET_CLOSED.
	lateAcc, lateFrom := e.acceptMsg(firstTicket, firstHash)
	if err := e.d.HandleDispatchAccept(context.Background(), lateFrom, lateAcc); err == nil {
		t.Fatal("late accept from timed-out first candidate must be rejected")
	}

	// Candidate 2 answers within 300ms -> wins in 1-RTT on the healthy card.
	winner, _ := e.accept()
	if winner != op1 {
		t.Fatalf("winner = %s, want %s", winner, op1)
	}
	rec := e.onlyBundle().Entry.GetRecord()
	attempts := rec.GetRounds()[0].GetAttempts()
	if len(attempts) != 2 ||
		attempts[0].GetOutcome() != taskv1.DispatchAttemptOutcomeV1_DISPATCH_ATTEMPT_OUTCOME_V1_TIMEOUT ||
		attempts[0].GetTimeoutTierOrZero() != 300 ||
		attempts[1].GetOutcome() != taskv1.DispatchAttemptOutcomeV1_DISPATCH_ATTEMPT_OUTCOME_V1_ACCEPTED {
		t.Fatalf("recorded attempts = %+v", attempts)
	}
}

func TestInlineDispatchBoundary8MBAndLargeInputFallback(t *testing.T) {
	t.Run("exact 8 MiB boundary uses inline path", func(t *testing.T) {
		e := newEnv(t)
		e.d.cfg.Dispatch.InlineInputMaxBytes = config.DefaultInlineInputMaxBytes // 8 * 1024 * 1024
		s := e.session(0x33, 0)
		exact8MB := bytes.Repeat([]byte("x"), int(config.DefaultInlineInputMaxBytes))
		ord := inlineOrderWithPayload(t, e, s, 0, 1, exact8MB)

		e.dispatch(ord)
		offers := e.streams.offers()
		if len(offers) != 1 || len(offers[0].frame.GetOffer().GetInlineInput()) != len(exact8MB) {
			t.Fatalf("8 MiB boundary offer inline_input len = %d, want %d",
				len(offers[0].frame.GetOffer().GetInlineInput()), len(exact8MB))
		}
		e.accept()
	})

	t.Run("above 8 MiB falls back to 3-RTT post-accept input fetch", func(t *testing.T) {
		e := newEnv(t)
		e.d.cfg.Dispatch.InlineInputMaxBytes = config.DefaultInlineInputMaxBytes // 8 * 1024 * 1024
		e.d.cfg.InputChunkBytes = 512 << 10                                      // 512 KiB chunks (<= 1 MiB signed message cap)
		s := e.session(0x34, 0)
		over8MB := bytes.Repeat([]byte("y"), int(config.DefaultInlineInputMaxBytes)+1)
		ord := inlineOrderWithPayload(t, e, s, 0, 1, over8MB)

		e.dispatch(ord)
		offers := e.streams.offers()
		if len(offers) != 1 {
			t.Fatalf("offers = %d, want 1", len(offers))
		}
		if got := len(offers[0].frame.GetOffer().GetInlineInput()); got != 0 {
			t.Fatalf("over-8MiB offer carried %d inline bytes, want 0 (fallback)", got)
		}

		// Legacy 3-RTT flow: Offer -> Accept -> DispatchInputRequestV1 -> DispatchInputResponseV1 chunks.
		op, ticket, hash := e.lastOffer()
		acc, accOrigin := e.acceptMsg(ticket, hash)
		if err := e.d.HandleDispatchAccept(context.Background(), accOrigin, acc); err != nil {
			t.Fatalf("accept: %v", err)
		}
		req := (&nexusv1InputRequest{ticket: ticket, hash: hash}).msg(accOrigin.Digest[:])
		if err := e.d.HandleDispatchInputRequest(context.Background(), dispatchstream.Origin{Operator: op}, req); err != nil {
			t.Fatalf("HandleDispatchInputRequest fallback: %v", err)
		}
		var assembled []byte
		for _, chunk := range e.streams.inputResponses() {
			assembled = append(assembled, chunk.GetInput()...)
		}
		if !bytes.Equal(assembled, over8MB) {
			t.Fatalf("assembled fallback input len = %d, want %d", len(assembled), len(over8MB))
		}
	})

	t.Run("legacy worker ignoring inline_input can still request input post-accept", func(t *testing.T) {
		e := newEnv(t)
		e.d.cfg.Dispatch.InlineInputMaxBytes = config.DefaultInlineInputMaxBytes
		s := e.session(0x35, 0)
		payload := []byte("legacy worker backward compatibility payload")
		ord := inlineOrderWithPayload(t, e, s, 0, 1, payload)

		e.dispatch(ord)
		op, ticket, hash := e.lastOffer()
		if len(e.streams.offers()[0].frame.GetOffer().GetInlineInput()) == 0 {
			t.Fatal("expected inline_input on offer")
		}
		acc, accOrigin := e.acceptMsg(ticket, hash)
		if err := e.d.HandleDispatchAccept(context.Background(), accOrigin, acc); err != nil {
			t.Fatalf("accept: %v", err)
		}
		req := (&nexusv1InputRequest{ticket: ticket, hash: hash}).msg(accOrigin.Digest[:])
		if err := e.d.HandleDispatchInputRequest(context.Background(), dispatchstream.Origin{Operator: op}, req); err != nil {
			t.Fatalf("legacy post-accept input request failed: %v", err)
		}
		var assembled []byte
		for _, chunk := range e.streams.inputResponses() {
			assembled = append(assembled, chunk.GetInput()...)
		}
		if !bytes.Equal(assembled, payload) {
			t.Fatalf("legacy fallback input = %q, want %q", assembled, payload)
		}
	})
}
