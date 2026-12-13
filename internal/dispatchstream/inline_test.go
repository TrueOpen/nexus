package dispatchstream

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/internal/kv"
)

// inlineOffer is an offer carrying n bytes of inline input whose ticket's accept deadline is
// deadlineMs.
func inlineOffer(label string, n int, deadlineMs uint64) *nexusv1.DispatchStreamFrameV1 {
	f := offer(label)
	f.GetOffer().InlineInput = bytes.Repeat([]byte("p"), n)
	f.GetOffer().Ticket.AcceptDeadlineMs = deadlineMs
	return f
}

func (h *harness) nowMs() uint64 { return uint64(h.clock.Now().UnixMilli()) }

func (h *harness) wantInline(operator string, held, total int) {
	h.t.Helper()
	gotHeld, gotTotal := h.hub.InlineBacklog(operator)
	if gotHeld != held || gotTotal != total {
		h.t.Fatalf("inline backlog of %s = %d (total %d), want %d (total %d)", operator, gotHeld, gotTotal, held, total)
	}
}

func storedBytes(h *harness, operator string) int {
	n := 0
	_ = h.store.Scan(kv.NSStreamSession, func(key string, val []byte) bool {
		if bytes.HasPrefix([]byte(key), []byte(outKeyPrefix+operator+"|")) {
			n += len(val)
		}
		return true
	})
	return n
}

// A stream carries the inline bound its Cortex declared when it opened it; a Cortex that declared
// nothing, or has no stream, gets no inline input.
func TestInlineCapabilityIsPerStream(t *testing.T) {
	h := newHarness(t)
	if got := h.hub.InlineInputMax(cortexA); got != 0 {
		t.Fatalf("InlineInputMax without a stream = %d", got)
	}
	if h.hub.ReserveInline(cortexA, 1) {
		t.Fatal("inline input reserved for a Cortex without a stream")
	}
	s1 := h.connect(cortexA, "1") // declares nothing: a Cortex built before the field
	if got := h.hub.InlineInputMax(cortexA); got != 0 {
		t.Fatalf("InlineInputMax of an undeclared stream = %d", got)
	}
	if h.hub.ReserveInline(cortexA, 1) {
		t.Fatal("inline input reserved for an undeclared stream")
	}
	s1.stream.close()
	s1.wait(t)
	h.waitConn(cortexA, false)

	h.inlineMax = 4096
	h.connect(cortexA, "2")
	if got := h.hub.InlineInputMax(cortexA); got != 4096 {
		t.Fatalf("InlineInputMax = %d, want the declared 4096", got)
	}
	if h.hub.ReserveInline(cortexA, 4097) {
		t.Fatal("more inline input reserved than the Cortex declared")
	}
	if !h.hub.ReserveInline(cortexA, 4096) {
		t.Fatal("the declared bound was refused")
	}
	h.wantInline(cortexA, 4096, 4096)
	h.hub.ReleaseInline(cortexA, 4096)
	h.wantInline(cortexA, 0, 0)
	// The reconnect of a Cortex that no longer declares it (a downgrade) takes the bound away.
	h.inlineMax = 0
	h.connect(cortexA, "3")
	if got := h.hub.InlineInputMax(cortexA); got != 0 {
		t.Fatalf("InlineInputMax after a reconnect without the declaration = %d", got)
	}
}

// The inline input held for one Cortex, and for all, is bounded in bytes: a Cortex that does not
// acknowledge its offers gets later ones without inline input, and what it acknowledges frees room.
func TestInlineBacklogIsBoundedInBytes(t *testing.T) {
	h := newHarness(t)
	h.hub.cfg.MaxPendingInlineBytes = 3000
	h.hub.cfg.MaxPendingInlineBytesTotal = 5000
	h.inlineMax = 4096
	sA := h.connect(cortexA, "a")
	h.connect(cortexB, "b")
	deadline := h.nowMs() + 60_000

	send := func(operator, label string, n int) bool {
		t.Helper()
		if !h.hub.ReserveInline(operator, n) {
			return false
		}
		if err := h.hub.Send(context.Background(), operator, inlineOffer(label, n, deadline)); err != nil {
			t.Fatalf("send %s: %v", label, err)
		}
		return true
	}
	if !send(cortexA, "a1", 1000) || !send(cortexA, "a2", 2000) {
		t.Fatal("offers within the bound were refused")
	}
	h.wantInline(cortexA, 3000, 3000)
	if send(cortexA, "a3", 1) {
		t.Fatal("an offer above the per-Cortex bound kept its inline input")
	}
	// The total bound holds across Cortex nodes: 3000 are held, 2000 are left.
	if send(cortexB, "b1", 2001) {
		t.Fatal("an offer above the total bound kept its inline input")
	}
	if !send(cortexB, "b1", 2000) {
		t.Fatal("an offer within the total bound was refused")
	}
	h.wantInline(cortexB, 2000, 5000)
	// A reservation that is not sent is given back.
	h.hub.ReleaseInline(cortexB, 2000) // nothing reserved any more: the offer was sent
	h.wantInline(cortexB, 2000, 5000)

	// What cortexA acknowledges is released.
	first := sA.stream.nextBusiness(t)
	sA.ack(first.GetCursor())
	waitPending(t, h, cortexA, 1)
	h.wantInline(cortexA, 2000, 4000)
	if !send(cortexA, "a4", 1000) {
		t.Fatal("the room an acknowledgement freed was refused")
	}
	h.wantInline(cortexA, 3000, 5000)
}

// An inline offer whose accept deadline passed is dropped from the retention, memory and store,
// without waiting for an acknowledgement that may never come; a live one stays.
func TestExpiredInlineOffersAreDropped(t *testing.T) {
	h := newHarness(t)
	h.inlineMax = 262144
	h.connect(cortexA, "a")
	now := h.nowMs()
	for _, o := range []struct {
		label    string
		n        int
		deadline uint64
	}{{"soon", 100_000, now + 300}, {"later", 50_000, now + 60_000}} {
		if !h.hub.ReserveInline(cortexA, o.n) {
			t.Fatalf("reserve %s refused", o.label)
		}
		if err := h.hub.Send(context.Background(), cortexA, inlineOffer(o.label, o.n, o.deadline)); err != nil {
			t.Fatal(err)
		}
	}
	mustSend(t, h, cortexA, "plain") // an offer without inline input is never dropped by the sweep
	h.wantInline(cortexA, 150_000, 150_000)
	if got := storedBytes(h, cortexA); got < 150_000 {
		t.Fatalf("stored %d bytes, want the two inline offers", got)
	}

	h.clock.advance(301 * time.Millisecond)
	h.hub.mu.Lock()
	h.hub.dropExpiredInlineLocked()
	h.hub.mu.Unlock()
	h.wantInline(cortexA, 50_000, 50_000)
	waitPending(t, h, cortexA, 2)
	if got := storedBytes(h, cortexA); got >= 100_000 {
		t.Fatalf("stored %d bytes after the expiry, want the expired offer's input gone", got)
	}
	// The sweep also runs on every reservation, so a full backlog of expired offers frees itself.
	h.clock.advance(time.Minute)
	if !h.hub.ReserveInline(cortexA, 262144) {
		t.Fatal("reservation refused although every held offer expired")
	}
	h.wantInline(cortexA, 262144, 262144)
	h.hub.ReleaseInline(cortexA, 262144)
	h.wantInline(cortexA, 0, 0)
	waitPending(t, h, cortexA, 1)
}

// The inline input of offers left by the previous run is counted when the hub loads them.
func TestInlineBacklogIsCountedAfterARestart(t *testing.T) {
	store, keys := kv.NewMemStore(), newTestKeys()
	h1 := newHarnessOn(t, store, keys)
	h1.inlineMax = 262144
	h1.connect(cortexA, "a")
	if !h1.hub.ReserveInline(cortexA, 70_000) {
		t.Fatal("reserve refused")
	}
	if err := h1.hub.Send(context.Background(), cortexA, inlineOffer("kept", 70_000, h1.nowMs()+60_000)); err != nil {
		t.Fatal(err)
	}
	h2 := newHarnessOn(t, store, keys)
	h2.wantInline(cortexA, 70_000, 70_000)
}

// An unacknowledged inline offer is not replayed to a stream that did not declare it decodes
// inline input (the Cortex came back with it off, or as a release before the field): the replay
// would end the stream in the Cortex's strict decoder. An offer without inline input still is.
func TestInlineOfferIsNotReplayedToAnUndeclaredStream(t *testing.T) {
	h := newHarness(t)
	h.inlineMax = 262144
	s1 := h.connect(cortexA, "1")
	if !h.hub.ReserveInline(cortexA, 1000) {
		t.Fatal("reserve refused")
	}
	if err := h.hub.Send(context.Background(), cortexA, inlineOffer("inline", 1000, h.nowMs()+60_000)); err != nil {
		t.Fatal(err)
	}
	mustSend(t, h, cortexA, "plain")
	s1.stream.nextBusiness(t)
	s1.stream.nextBusiness(t)
	s1.stream.close()
	s1.wait(t)
	h.waitConn(cortexA, false)
	h.wantInline(cortexA, 1000, 1000)

	h.inlineMax = 0
	s2 := h.connect(cortexA, "2")
	f := s2.stream.nextBusiness(t)
	if len(f.GetOffer().GetInlineInput()) != 0 || offerLabelOf(t, f) != "plain" {
		t.Fatalf("replayed to an undeclared stream: %q with %d inline bytes, want only the plain offer", offerLabelOf(t, f), len(f.GetOffer().GetInlineInput()))
	}
	s2.stream.quiet(t)
	h.wantInline(cortexA, 0, 0)
	waitPending(t, h, cortexA, 1)
}

// The declaration is checked again when the offer is queued. A Cortex that rebinds, between the
// reservation and the send, with a stream that declared nothing (a release before the field) is
// not sent the inline offer on the new stream and the offer is not kept for a later replay: the
// send fails with ErrInlineUndeclared, the rest of the batch is delivered, and the reservation is
// the caller's to give back. The same holds when the Cortex has no stream by then.
func TestInlineOfferIsNotQueuedToAStreamThatReboundUndeclared(t *testing.T) {
	h := newHarness(t)
	h.inlineMax = 262144
	s1 := h.connect(cortexA, "1")
	if !h.hub.ReserveInline(cortexA, 1000) {
		t.Fatal("reserve refused")
	}
	// The Cortex rebinds as a release before the field: no declaration.
	h.inlineMax = 0
	s2 := h.connect(cortexA, "2")
	s1.wait(t)

	err := h.hub.SendBatch(context.Background(), cortexA, []*nexusv1.DispatchStreamFrameV1{offer("root-stand-in"), inlineOffer("inline", 1000, h.nowMs()+60_000)})
	if !errors.Is(err, ErrInlineUndeclared) {
		t.Fatalf("SendBatch after the rebind = %v, want ErrInlineUndeclared", err)
	}
	// The message without inline input of the same batch is delivered; the inline offer is not.
	if f := s2.stream.nextBusiness(t); offerLabelOf(t, f) != "root-stand-in" || len(f.GetOffer().GetInlineInput()) != 0 {
		t.Fatalf("frame on the undeclared stream = %q with %d inline bytes", offerLabelOf(t, f), len(f.GetOffer().GetInlineInput()))
	}
	s2.stream.quiet(t)
	waitPending(t, h, cortexA, 1) // memory and store: only the message without inline input
	if got := storedBytes(h, cortexA); got >= 1000 {
		t.Fatalf("%d bytes stored for the Cortex, want the inline offer gone", got)
	}
	// The reservation is still the caller's; nothing else is held.
	h.wantInline(cortexA, 1000, 1000)
	h.hub.ReleaseInline(cortexA, 1000)
	h.wantInline(cortexA, 0, 0)

	// A stream that declared less than the offer carries is treated the same.
	h.inlineMax = 262144
	h.connect(cortexA, "3")
	if !h.hub.ReserveInline(cortexA, 5000) {
		t.Fatal("reserve refused")
	}
	h.inlineMax = 4096
	s4 := h.connect(cortexA, "4")
	if err := h.hub.Send(context.Background(), cortexA, inlineOffer("too-large", 5000, h.nowMs()+60_000)); !errors.Is(err, ErrInlineUndeclared) {
		t.Fatalf("Send of 5000 inline bytes to a stream that declared 4096 = %v", err)
	}
	h.hub.ReleaseInline(cortexA, 5000)
	// One within the new declaration goes through.
	if !h.hub.ReserveInline(cortexA, 4096) {
		t.Fatal("reserve within the new declaration refused")
	}
	if err := h.hub.Send(context.Background(), cortexA, inlineOffer("fits", 4096, h.nowMs()+60_000)); err != nil {
		t.Fatal(err)
	}
	for {
		f := s4.stream.nextBusiness(t)
		if offerLabelOf(t, f) == "fits" {
			if len(f.GetOffer().GetInlineInput()) != 4096 {
				t.Fatalf("inline bytes delivered = %d", len(f.GetOffer().GetInlineInput()))
			}
			break
		}
		if len(f.GetOffer().GetInlineInput()) != 0 {
			t.Fatalf("undeclared inline offer %q reached the stream", offerLabelOf(t, f))
		}
	}
	h.wantInline(cortexA, 4096, 4096)
}
