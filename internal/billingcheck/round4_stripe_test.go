package billingcheck

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"
)

// holdStripe blocks tk's frame stripe: a frame of another task on the same stripe (different
// shard) is queued while that task's shard lock is held, so the stripe goroutine waits on it and
// tk's frames pile up. It returns the blocking task and the release.
func (f *textFixture) holdStripe(tk string) (blockerSession, blockerTask string, ch chan frameEvent, release func()) {
	f.t.Helper()
	target := normalizeID(tk)
	for i := 1; ; i++ {
		cand := fmt.Sprintf("%064x", i)
		if idx := shardIndexForTask(cand); idx != shardIndexForTask(target) && idx%numFrameStripes == shardIndexForTask(target)%numFrameStripes {
			blockerTask = cand
			break
		}
	}
	blockerSession = strings.Repeat("ee", 32)
	sh := f.svc.shardFor(blockerTask)
	sh.mu.Lock()
	ch = f.svc.frameStripeFor(target)
	f.svc.ObserveOutputChunk(blockerSession, blockerTask, 0, []byte("x"))
	deadline := time.Now().Add(3 * time.Second)
	for len(ch) > 0 {
		if time.Now().After(deadline) {
			sh.mu.Unlock()
			f.t.Fatal("stripe goroutine did not take the blocking frame")
		}
		time.Sleep(time.Millisecond)
	}
	return blockerSession, blockerTask, ch, sh.mu.Unlock
}

// Round 4 (TOKSPEC 4): a frame dropped on a full stripe makes the task rule uncovered with its own
// reason, and neither a seq-0 frame still queued behind the drop nor a later full seq-0 replay
// clears it. Before the fix the queued seq-0 frame cleared the mark and the truncated stream was
// compared against the Worker's full token ids.
func TestDroppedFramesStayRuleUncoveredAfterSeqZero(t *testing.T) {
	for _, replay := range []bool{false, true} {
		f := newTextFixture(t, nil)
		s, tk := f.task(0x70)
		_, _, ch, release := f.holdStripe(tk)
		var sent strings.Builder
		seq := uint64(0)
		for len(ch) < cap(ch) {
			f.svc.ObserveOutputChunk(s, tk, seq, []byte("ab"))
			sent.WriteString("ab")
			seq++
		}
		tail := strings.Repeat("z", 300)
		f.svc.ObserveOutputChunk(s, tk, seq, []byte(tail)) // the stripe is full: dropped
		sent.WriteString(tail)
		release()
		if replay {
			deadline := time.Now().Add(5 * time.Second)
			for len(ch) > 0 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			full := sent.String()
			f.svc.ObserveOutputChunk(s, tk, 0, []byte(full[:4000]))
			f.svc.ObserveOutputChunk(s, tk, 1, []byte(full[4000:]))
		}
		f.svc.ObserveOutputFin(s, tk)
		if code := f.postMeta(s, tk, 50, byteIDs(sent.String()), nil); code != http.StatusOK {
			t.Fatalf("replay=%v: worker-meta answered %d", replay, code)
		}
		rec := f.await(s, tk, nil)
		if rec.BillingAnomalyClass != dispatch.BillingAnomalyRuleUncovered || rec.Reason != ReasonOutputStreamFramesDropped ||
			rec.AttestedBillingDigest != ([32]byte{}) {
			t.Fatalf("replay=%v: dropped frame: %+v", replay, rec)
		}
	}
}

// Round 4 (TOKSPEC 4): a Fin that finds its stripe full is delivered behind the task's queued
// frames, so the honest task still verifies. Before the fix it was handled ahead of them, the
// queued seq-0 frame cleared it, and the task never got a record.
func TestFinBehindFullStripeStillVerifies(t *testing.T) {
	f := newTextFixture(t, nil)
	s, tk := f.task(0x74)
	bs, bt, ch, release := f.holdStripe(tk)
	const text = "an honest answer"
	f.svc.ObserveOutputChunk(s, tk, 0, []byte(text))
	for i := uint64(1); len(ch) < cap(ch); i++ {
		f.svc.ObserveOutputChunk(bs, bt, i, []byte("x"))
	}
	f.svc.ObserveOutputFin(s, tk) // the stripe is full
	release()
	if code := f.postMeta(s, tk, 50, byteIDs(text), nil); code != http.StatusOK {
		t.Fatalf("worker-meta answered %d", code)
	}
	if rec := f.await(s, tk, nil); rec.BillingStatus != dispatch.BillingCheckStatusVerified {
		t.Fatalf("Fin behind a full stripe: %+v", rec)
	}
}
