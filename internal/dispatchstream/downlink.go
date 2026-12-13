package dispatchstream

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/internal/kv"
)

const outKeyPrefix = "out|"

// pendingMessage is one Builder-signed downlink message the Cortex has not acknowledged. raw is the
// marshalled frame with only the message set, produced once when the message was first sent;
// cursor is its number on the operator's current stream (0 before it is assigned one); retained is
// the Verifier broadcast it carries, if any, which counts as given to the Cortex once acknowledged.
//
// inline is the length of the inline_input an offer carries (0 for anything else) and expiresMs
// that offer's accept_deadline_ms: once it passed, the offer is dropped from the retention
// (dropExpiredInlineLocked) instead of keeping the order's input for a Cortex that does not ack.
type pendingMessage struct {
	seq       uint64
	raw       []byte
	cursor    uint64
	retained  *retainedMessage
	inline    int
	expiresMs uint64
}

// inlineOf is the inline_input length and the accept deadline of the offer frame carries; zeros
// for any other frame and for an offer without inline input.
func inlineOf(frame *nexusv1.DispatchStreamFrameV1) (int, uint64) {
	offer := frame.GetOffer()
	if offer == nil || len(offer.GetInlineInput()) == 0 {
		return 0, 0
	}
	return len(offer.GetInlineInput()), offer.GetTicket().GetAcceptDeadlineMs()
}

// InlineInputMax is the largest inline_input operator's current stream declared it takes; 0 when
// operator has no stream or its Cortex declared none.
// UplinkBacklog is how many frames operator's current stream has received and not yet handled
// (0 without a stream). The dispatcher's ticket timer looks at it: an accept may already be here,
// queued behind other frames.
func (h *Hub) UplinkBacklog(operator string) int64 {
	h.mu.Lock()
	s, ok := h.sessions[operator]
	h.mu.Unlock()
	if !ok {
		return 0
	}
	return s.backlog.Load()
}

func (h *Hub) InlineInputMax(operator string) uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s, ok := h.sessions[operator]; ok {
		return s.inlineMax
	}
	return 0
}

// ReserveInline reserves n bytes of inline offer input for an offer about to be sent to operator
// and reports whether it may carry them: operator's stream declared at least n, and neither its
// own bound nor the total one is exceeded (Config.MaxPendingInlineBytes,
// MaxPendingInlineBytesTotal). Expired inline offers are dropped first. The reservation becomes
// the offer's when SendBatch stores it; a caller that does not send the offer, or whose SendBatch
// failed, gives it back with ReleaseInline. SendBatch checks the declaration again when it queues
// the offer (ErrInlineUndeclared): the stream may change between the two calls.
func (h *Hub) ReserveInline(operator string, n int) bool {
	if n <= 0 {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.sessions[operator]
	if !ok || uint64(n) > s.inlineMax {
		return false
	}
	h.dropExpiredInlineLocked()
	if h.inlineHeld[operator]+n > h.cfg.MaxPendingInlineBytes || h.inlineTotal+n > h.cfg.MaxPendingInlineBytesTotal {
		return false
	}
	h.inlineReserved[operator] += n
	h.addInlineLocked(operator, n)
	return true
}

// ReleaseInline gives back up to n bytes operator has reserved and not sent.
func (h *Hub) ReleaseInline(operator string, n int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n = min(n, h.inlineReserved[operator])
	if n <= 0 {
		return
	}
	h.inlineReserved[operator] -= n
	if h.inlineReserved[operator] == 0 {
		delete(h.inlineReserved, operator)
	}
	h.addInlineLocked(operator, -n)
}

// InlineBacklog is the inline offer input held now: for operator and in total.
func (h *Hub) InlineBacklog(operator string) (held, total int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.inlineHeld[operator], h.inlineTotal
}

// addInlineLocked moves operator's held inline bytes by n. Caller holds h.mu.
func (h *Hub) addInlineLocked(operator string, n int) {
	h.inlineHeld[operator] += n
	h.inlineTotal += n
	if h.inlineHeld[operator] <= 0 {
		h.inlineTotal -= h.inlineHeld[operator]
		delete(h.inlineHeld, operator)
	}
}

// holdInlineLocked counts the inline input of a message entering the retention, taking it out of
// the operator's reservation first; forgetInlineLocked releases the bytes of messages that leave
// it. Caller holds h.mu.
func (h *Hub) holdInlineLocked(operator string, m *pendingMessage) {
	if m.inline == 0 {
		return
	}
	reserved := min(m.inline, h.inlineReserved[operator])
	if reserved > 0 {
		h.inlineReserved[operator] -= reserved
		if h.inlineReserved[operator] == 0 {
			delete(h.inlineReserved, operator)
		}
	}
	h.addInlineLocked(operator, m.inline-reserved)
}

func (h *Hub) forgetInlineLocked(operator string, gone ...*pendingMessage) {
	for _, m := range gone {
		if m.inline != 0 {
			h.addInlineLocked(operator, -m.inline)
		}
	}
}

// dropExpiredInlineLocked drops, for every Cortex, the unacknowledged offers that carry inline
// input and whose accept deadline passed: the ticket is closed, a reconnecting Cortex would not be
// sent it again (the replay filter), and until now only its acknowledgement released the order's
// input. The deletion does not wait for the disk; a crash that loses it leaves offers the replay
// filter drops. Caller holds h.mu.
func (h *Hub) dropExpiredInlineLocked() {
	if h.inlineTotal == 0 {
		return
	}
	nowMs := uint64(h.now().UnixMilli())
	for operator, held := range h.inlineHeld {
		if held <= h.inlineReserved[operator] {
			continue
		}
		var keep []*pendingMessage
		var release []kv.WriteOp
		var gone []*pendingMessage
		for _, m := range h.pending[operator] {
			if m.inline != 0 && nowMs > m.expiresMs {
				release = append(release, kv.WriteOp{NS: kv.NSStreamSession, Key: outKey(operator, m.seq), Delete: true})
				gone = append(gone, m)
				continue
			}
			keep = append(keep, m)
		}
		if len(gone) == 0 {
			continue
		}
		if err := kv.WriteDeferred(h.store, release...); err != nil {
			h.log.Warn("expired inline offers not dropped from the dispatch stream retention", "operator", operator, "err", err)
			continue
		}
		h.pending[operator] = keep
		h.forgetInlineLocked(operator, gone...)
	}
}

func outKey(operator string, seq uint64) string {
	return fmt.Sprintf("%s%s|%020d", outKeyPrefix, operator, seq)
}

// loadPending reads the unacknowledged downlink messages of the previous run.
func (h *Hub) loadPending() error {
	var bad []string
	err := h.store.Scan(kv.NSStreamSession, func(key string, val []byte) bool {
		rest, ok := strings.CutPrefix(key, outKeyPrefix)
		if !ok {
			return true
		}
		operator, seqText, ok := strings.Cut(rest, "|")
		seq, err := strconv.ParseUint(seqText, 10, 64)
		if !ok || err != nil || operator == "" {
			bad = append(bad, key)
			return true
		}
		m := &pendingMessage{seq: seq, raw: append([]byte(nil), val...)}
		frame := &nexusv1.DispatchStreamFrameV1{}
		if proto.Unmarshal(m.raw, frame) == nil {
			m.inline, m.expiresMs = inlineOf(frame)
		}
		h.pending[operator] = append(h.pending[operator], m)
		h.holdInlineLocked(operator, m)
		if seq >= h.nextSeq[operator] {
			h.nextSeq[operator] = seq + 1
		}
		return true
	})
	if err != nil {
		return fmt.Errorf("load dispatch stream state: %w", err)
	}
	for _, key := range bad {
		h.log.Warn("dropping malformed dispatch stream entry", "key", key)
		if err := h.store.Delete(kv.NSStreamSession, key); err != nil {
			return fmt.Errorf("drop malformed dispatch stream entry: %w", err)
		}
	}
	return nil
}

// downlinkKind names a message the Builder may send, or "" for any other frame content.
func downlinkKind(frame *nexusv1.DispatchStreamFrameV1) string {
	switch frame.GetMessage().(type) {
	case *nexusv1.DispatchStreamFrameV1_HandraiseRoot:
		return "handraise_root"
	case *nexusv1.DispatchStreamFrameV1_Offer:
		return "offer"
	case *nexusv1.DispatchStreamFrameV1_InputResponse:
		return "input_response"
	case *nexusv1.DispatchStreamFrameV1_Revoke:
		return "revoke"
	case *nexusv1.DispatchStreamFrameV1_RecordResult:
		return "record_result"
	case *nexusv1.DispatchStreamFrameV1_OpenVerify:
		return "open_verify"
	case *nexusv1.DispatchStreamFrameV1_VerifierAssignment:
		return "verifier_assignment"
	default:
		return ""
	}
}

// encodeDownlink marshals the business message of frame once; these bytes are what every later
// send and resend carries. The stream layer owns stream_nonce and cursor.
func encodeDownlink(frame *nexusv1.DispatchStreamFrameV1) ([]byte, error) {
	if downlinkKind(frame) == "" {
		return nil, fmt.Errorf("frame does not carry a Builder downlink message")
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(
		&nexusv1.DispatchStreamFrameV1{Message: frame.GetMessage()})
	if err != nil {
		return nil, fmt.Errorf("encode downlink message: %w", err)
	}
	return raw, nil
}

// Send queues one Builder-signed message to operator's stream. It returns once the message is
// stored and queued, not when it is delivered; ErrNotConnected when operator has no stream.
func (h *Hub) Send(ctx context.Context, operator string, frame *nexusv1.DispatchStreamFrameV1) error {
	return h.SendBatch(ctx, operator, []*nexusv1.DispatchStreamFrameV1{frame})
}

// SendBatch queues Builder-signed messages to operator's stream, in order. They are stored in one
// synced write before any is queued, so none can leave the process before all are durable. It
// returns once they are stored and queued; ErrNotConnected when operator has no stream.
//
// The store runs without the hub's lock, which every stream's sender, every ack and every other
// Cortex's messages need: only the operator's own batches wait for each other. A stream that
// binds or ends meanwhile is handled as for a message stored just before: the messages are queued
// to the operator's stream bound once they are stored, or kept for its next one.
func (h *Hub) SendBatch(_ context.Context, operator string, frames []*nexusv1.DispatchStreamFrameV1) error {
	if len(frames) == 0 {
		return nil
	}
	raws := make([][]byte, len(frames))
	for i, frame := range frames {
		raw, err := encodeDownlink(frame)
		if err != nil {
			return err
		}
		raws[i] = raw
	}
	h.mu.Lock()
	if _, ok := h.sessions[operator]; !ok {
		h.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrNotConnected, operator)
	}
	lock := h.sendMu[operator]
	if lock == nil {
		lock = &sync.Mutex{}
		h.sendMu[operator] = lock
	}
	h.mu.Unlock()
	lock.Lock()
	defer lock.Unlock()

	h.mu.Lock()
	first := h.nextSeq[operator]
	h.nextSeq[operator] = first + uint64(len(raws))
	ops := make([]kv.WriteOp, 0, len(raws))
	messages := make([]*pendingMessage, len(raws))
	for i, raw := range raws {
		messages[i] = &pendingMessage{seq: first + uint64(i), raw: raw}
		messages[i].inline, messages[i].expiresMs = inlineOf(frames[i])
		ops = append(ops, kv.WriteOp{NS: kv.NSStreamSession, Key: outKey(operator, messages[i].seq), Val: raw})
	}
	// The oldest messages beyond the retention are dropped in the same write.
	dropped := map[uint64]bool{}
	pending := h.pending[operator]
	for i := 0; len(pending)-i+len(raws) > h.cfg.MaxPending && i < len(pending); i++ {
		dropped[pending[i].seq] = true
		ops = append(ops, kv.WriteOp{NS: kv.NSStreamSession, Key: outKey(operator, pending[i].seq), Delete: true})
	}
	h.mu.Unlock()

	if err := h.store.WriteBatch(ops...); err != nil {
		return fmt.Errorf("store dispatch stream message: %w", err)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if len(dropped) > 0 {
		h.log.Warn("dispatch stream retention full; dropping the oldest unacknowledged messages",
			"operator", operator, "dropped", len(dropped))
		kept := h.pending[operator][:0:0]
		for _, m := range h.pending[operator] {
			if !dropped[m.seq] {
				kept = append(kept, m)
			} else {
				h.forgetInlineLocked(operator, m)
			}
		}
		h.pending[operator] = kept
	}
	// The declaration ReserveInline checked is checked again here, against the stream the
	// messages are about to be queued to: the store above ran without the hub's lock, and the
	// Cortex may have rebound meanwhile with a stream that declared less, or nothing (a release
	// before the field, whose strict decoder ends the stream on such an offer). An inline offer
	// the current stream did not declare is neither queued nor kept for replay; the rest of the
	// batch goes on, and the caller gets ErrInlineUndeclared and still holds its reservation.
	s, bound := h.sessions[operator]
	keep := messages[:0:0]
	var undeclared []kv.WriteOp
	for _, m := range messages {
		if m.inline != 0 && (!bound || uint64(m.inline) > s.inlineMax) {
			undeclared = append(undeclared, kv.WriteOp{NS: kv.NSStreamSession, Key: outKey(operator, m.seq), Delete: true})
			continue
		}
		keep = append(keep, m)
	}
	if len(undeclared) > 0 {
		if err := kv.WriteDeferred(h.store, undeclared...); err != nil {
			h.log.Warn("undeclared inline offers not removed from the dispatch stream store; the replay drops them", "operator", operator, "err", err)
		}
	}
	if len(keep) > 0 {
		h.pending[operator] = insertBySeq(h.pending[operator], keep)
		for _, m := range keep {
			h.holdInlineLocked(operator, m)
		}
		if bound {
			for _, m := range keep {
				if err := s.queueLocked(m); err != nil {
					return err
				}
			}
		}
	}
	if len(undeclared) > 0 {
		return fmt.Errorf("%w: %s", ErrInlineUndeclared, operator)
	}
	return nil
}

// insertBySeq adds messages, in seq order, to pending, kept in seq order: a message stored under
// the hub's lock (a broadcast) may have taken a later seq and joined pending meanwhile.
func insertBySeq(pending, messages []*pendingMessage) []*pendingMessage {
	at := len(pending)
	for at > 0 && pending[at-1].seq > messages[0].seq {
		at--
	}
	out := make([]*pendingMessage, 0, len(pending)+len(messages))
	out = append(out, pending[:at]...)
	out = append(out, messages...)
	return append(out, pending[at:]...)
}

// SendAll queues one Builder-signed message to every connected stream and returns how many it
// reached; ErrNotConnected when there is none.
func (h *Hub) SendAll(_ context.Context, frame *nexusv1.DispatchStreamFrameV1) (int, error) {
	raw, err := encodeDownlink(frame)
	if err != nil {
		return 0, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.sessions) == 0 {
		return 0, ErrNotConnected
	}
	sent := 0
	for _, s := range h.sessions {
		if err := h.enqueueLocked(s, raw); err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}

// enqueueLocked stores raw as the next unacknowledged message of the session's Cortex, numbers it
// on the current stream and wakes the sender. Caller holds h.mu.
func (h *Hub) enqueueLocked(s *session, raw []byte) error {
	_, err := h.enqueueMessageLocked(s, raw)
	return err
}

// enqueueMessageLocked is enqueueLocked returning the queued message. Caller holds h.mu.
func (h *Hub) enqueueMessageLocked(s *session, raw []byte) (*pendingMessage, error) {
	operator := s.operator
	seq := h.nextSeq[operator]
	ops := []kv.WriteOp{{NS: kv.NSStreamSession, Key: outKey(operator, seq), Val: raw}}
	pending := h.pending[operator]
	dropped := 0
	for len(pending)-dropped >= h.cfg.MaxPending {
		ops = append(ops, kv.WriteOp{NS: kv.NSStreamSession, Key: outKey(operator, pending[dropped].seq), Delete: true})
		dropped++
	}
	if err := h.store.WriteBatch(ops...); err != nil {
		return nil, fmt.Errorf("store dispatch stream message: %w", err)
	}
	if dropped > 0 {
		h.log.Warn("dispatch stream retention full; dropping the oldest unacknowledged messages",
			"operator", operator, "dropped", dropped)
		h.forgetInlineLocked(operator, pending[:dropped]...)
		pending = pending[dropped:]
	}
	h.nextSeq[operator] = seq + 1
	m := &pendingMessage{seq: seq, raw: raw}
	h.pending[operator] = append(pending, m)
	return m, s.queueLocked(m)
}

// replayLocked renumbers every unacknowledged message of the session's Cortex on the new stream,
// dropping those the replay filter no longer wants and the inline offers the new stream did not
// declare it decodes, then queues the retained Verifier broadcasts
// this Cortex has not been given. Caller holds h.mu.
func (h *Hub) replayLocked(s *session) error {
	operator := s.operator
	var keep, gone []*pendingMessage
	var drop []kv.WriteOp
	for _, m := range h.pending[operator] {
		if m.inline != 0 && uint64(m.inline) > s.inlineMax {
			// The new stream did not declare inline input this large (the Cortex was restarted
			// with it off, or as a release before the field): replaying the offer would end the
			// stream in its strict decoder. The ticket times out like one never delivered.
			drop = append(drop, kv.WriteOp{NS: kv.NSStreamSession, Key: outKey(operator, m.seq), Delete: true})
			gone = append(gone, m)
			continue
		}
		if h.replayFilter != nil {
			frame := &nexusv1.DispatchStreamFrameV1{}
			if err := proto.Unmarshal(m.raw, frame); err != nil || !h.replayFilter(operator, frame) {
				drop = append(drop, kv.WriteOp{NS: kv.NSStreamSession, Key: outKey(operator, m.seq), Delete: true})
				gone = append(gone, m)
				continue
			}
		}
		keep = append(keep, m)
	}
	if len(drop) > 0 {
		if err := h.store.WriteBatch(drop...); err != nil {
			return fmt.Errorf("%w: drop expired dispatch stream messages: %v", ErrTransient, err)
		}
	}
	h.pending[operator] = keep
	h.forgetInlineLocked(operator, gone...)
	for _, m := range keep {
		if err := s.queueLocked(m); err != nil {
			return err
		}
	}
	for _, r := range h.retained {
		if err := h.giveRetainedLocked(s, r); err != nil {
			return fmt.Errorf("%w: %v", ErrTransient, err)
		}
	}
	return nil
}

// giveRetainedLocked queues the retained broadcast r to the session's Cortex unless the Cortex
// acknowledged it already or it is still waiting in the retention. Caller holds h.mu.
func (h *Hub) giveRetainedLocked(s *session, r *retainedMessage) error {
	if r.delivered[s.operator] {
		return nil
	}
	for _, m := range h.pending[s.operator] {
		if m.retained == r {
			return nil
		}
	}
	m, err := h.enqueueMessageLocked(s, r.raw)
	if m != nil {
		m.retained = r
	}
	return err
}

// ackLocked releases every message the Cortex acknowledged on stream s. Caller holds h.mu.
//
// The release does not wait for the disk (kv.WriteDeferred). A crash that loses it sends those
// messages again, byte for byte, on the Cortex's next stream, which a Cortex already gets for an
// ack in flight at a crash; nothing else reads them.
func (h *Hub) ackLocked(s *session, acked uint64) error {
	operator := s.operator
	var keep, gone []*pendingMessage
	var release []kv.WriteOp
	for _, m := range h.pending[operator] {
		if m.cursor != 0 && m.cursor <= acked {
			release = append(release, kv.WriteOp{NS: kv.NSStreamSession, Key: outKey(operator, m.seq), Delete: true})
			gone = append(gone, m)
			continue
		}
		keep = append(keep, m)
	}
	if len(release) == 0 {
		return nil
	}
	if err := kv.WriteDeferred(h.store, release...); err != nil {
		return fmt.Errorf("%w: release acknowledged dispatch stream messages: %v", ErrTransient, err)
	}
	h.forgetInlineLocked(operator, gone...)
	for _, m := range h.pending[operator] {
		if m.retained != nil && m.cursor != 0 && m.cursor <= acked {
			m.retained.delivered[operator] = true
		}
	}
	h.pending[operator] = keep
	return nil
}

// retainKey identifies one Verifier broadcast: its kind, task and verify round.
type retainKey struct {
	kind        string
	taskID      string
	verifyRound uint32
}

// retainedMessage is one retained Verifier broadcast; delivered holds the Cortex operators that
// acknowledged it.
type retainedMessage struct {
	raw       []byte
	delivered map[string]bool
}

// Broadcast implements the coordinator's CortexLink for OpenVerifyV1 and VerifierAssignmentNotifyV1:
// the message goes to every connected stream and is kept, as the bytes signed once, for every
// stream that connects later until Retire. With no stream connected it is only kept. A
// VerifierAssignmentNotifyV1 retires the OpenVerifyV1 of the same task and round, whose handraise
// window it closes.
//
// Keeping the latest signed bytes is preferred over failing sends with no stream: a Cortex that
// connects after the single send would miss the message either way, and the task FSM has no timer
// to retry a failed send.
func (h *Hub) Broadcast(_ context.Context, frame *nexusv1.DispatchStreamFrameV1) error {
	var key retainKey
	switch m := frame.GetMessage().(type) {
	case *nexusv1.DispatchStreamFrameV1_OpenVerify:
		key = retainKey{"open_verify", string(m.OpenVerify.GetTaskId()), m.OpenVerify.GetVerifyRound()}
	case *nexusv1.DispatchStreamFrameV1_VerifierAssignment:
		key = retainKey{"verifier_assignment", string(m.VerifierAssignment.GetTaskId()), m.VerifierAssignment.GetVerifyRound()}
	default:
		return fmt.Errorf("broadcast carries only OpenVerifyV1 or VerifierAssignmentNotifyV1")
	}
	raw, err := encodeDownlink(frame)
	if err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if key.kind == "verifier_assignment" {
		delete(h.retained, retainKey{"open_verify", key.taskID, key.verifyRound})
	}
	r, ok := h.retained[key]
	if !ok || !bytes.Equal(r.raw, raw) {
		r = &retainedMessage{raw: raw, delivered: make(map[string]bool)}
		h.retained[key] = r
	}
	for _, s := range h.sessions {
		if err := h.giveRetainedLocked(s, r); err != nil {
			return err
		}
	}
	return nil
}

// Retire stops giving the Verifier broadcasts of (task_id, verify_round) to streams that connect
// later; the task has left that round.
func (h *Hub) Retire(taskID []byte, verifyRound uint32) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.retained, retainKey{"open_verify", string(taskID), verifyRound})
	delete(h.retained, retainKey{"verifier_assignment", string(taskID), verifyRound})
}
