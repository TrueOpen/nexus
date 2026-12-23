package handraise

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

func (e *env) judgeHeld() {
	e.t.Helper()
	if err := e.reg.acceptDue(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) currentNonce(c cortex) uint64 {
	h, ok := e.reg.Current(c.operator())
	if !ok {
		return 0
	}
	return h.GetHandraiseNonce()
}

// A handraise ahead of a lagging chain node is in no root while held, and is taken once the height
// is within the tolerance.
func TestHeldHandraiseAcceptedWhenTheChainCatchesUp(t *testing.T) {
	e := newEnv(t)
	c := e.addCortex(0x11, 4)
	arrived := e.clock.Now()
	var seen time.Time
	e.reg.Observe(func(_ string, _ *taskv1.StandingHandraiseV1, receivedAt time.Time) { seen = receivedAt })
	wantCode(t, e.accept(c, e.handraise(c, 108, 1)), ErrAhead)
	e.clock.advance(3 * time.Second)
	e.height.set(104)
	e.judgeHeld()
	if root := e.issue(); root != nil {
		t.Fatalf("a held handraise is in the root: %v", root.Leaves)
	}
	e.height.set(105)
	e.judgeHeld()
	if e.currentNonce(c) != 1 || !seen.Equal(arrived) {
		t.Fatalf("current nonce %d, observed as received at %v, want 1 at %v", e.currentNonce(c), seen, arrived)
	}
	if root := e.mustIssue(); len(root.Leaves) != 1 {
		t.Fatalf("%d leaves, want 1", len(root.Leaves))
	}
	// Its TTL runs from its arrival.
	e.clock.advance(4 * time.Second)
	if e.currentNonce(c) != 0 {
		t.Fatal("holding a handraise extended its TTL")
	}
}

// Under a steady lag a Cortex that re-signs all the time still gets handraises through: each comes
// due in turn, and the newest due one wins.
func TestHeldHandraisesComeDueInTurn(t *testing.T) {
	e := newEnv(t)
	c := e.addCortex(0x11, 4)
	for i := uint64(0); i < 12; i++ {
		wantCode(t, e.accept(c, e.handraise(c, 105+i, i+1)), ErrAhead)
		e.clock.advance(100 * time.Millisecond)
	}
	if n := len(e.reg.ahead[c.operator()]); n != maxAheadPerOperator {
		t.Fatalf("%d held, want %d", n, maxAheadPerOperator)
	}
	e.height.set(104)
	e.judgeHeld()
	if got := e.currentNonce(c); got != 3 {
		t.Fatalf("current nonce %d, want 3, the newest due", got)
	}
	e.height.set(113)
	e.judgeHeld()
	if got := e.currentNonce(c); got != 12 {
		t.Fatalf("current nonce %d, want 12, the newest received", got)
	}
	if len(e.reg.ahead) != 0 {
		t.Fatal("handraises still held")
	}
}

// Holding relaxes no check: replay, key, eligibility and expiry are judged when it comes due.
func TestHeldHandraiseIsCheckedWhenDue(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(e *env, c cortex)
		want   uint64
	}{
		"newer one accepted meanwhile": {func(e *env, c cortex) { e.height.set(110); e.mustAccept(c, e.handraise(c, 110, 9)) }, 9},
		"no longer eligible":           {func(e *env, c cortex) { e.pool.mu.Lock(); e.pool.members[c.operator()] = false; e.pool.mu.Unlock() }, 0},
		"key replaced":                 {func(e *env, c cortex) { e.keys.mu.Lock(); e.keys.cortex[c.operator()].nonce++; e.keys.mu.Unlock() }, 0},
		"past its TTL":                 {func(e *env, _ cortex) { e.clock.advance(7 * time.Second) }, 0},
		"past its expiry height":       {func(e *env, _ cortex) { e.height.set(159) }, 0},
		"stream ended":                 {func(e *env, c cortex) { e.reg.Withdraw(c.operator()) }, 0},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			c := e.addCortex(0x11, 4)
			wantCode(t, e.accept(c, e.handraise(c, 108, 1)), ErrAhead)
			tc.change(e, c)
			if h, _ := e.height.LatestHeight(context.Background()); h < 108 {
				e.height.set(108)
			}
			e.judgeHeld()
			if got := e.currentNonce(c); got != tc.want {
				t.Fatalf("current nonce %d, want %d", got, tc.want)
			}
			if len(e.reg.ahead) != 0 {
				t.Fatal("still held")
			}
		})
	}
}

// A handraise that was valid when it arrived and no longer is when it comes due leaves no
// INVALID_HANDRAISE leaf: the wait is this Builder's. It is judged once. One refused on arrival still
// leaves its leaf.
func TestHeldHandraiseRefusedLeavesNoTrace(t *testing.T) {
	for name, change := range map[string]func(e *env, c cortex){
		"key replaced":      func(e *env, c cortex) { e.keys.mu.Lock(); e.keys.cortex[c.operator()].nonce++; e.keys.mu.Unlock() },
		"not eligible":      func(e *env, c cortex) { e.pool.mu.Lock(); e.pool.members[c.operator()] = false; e.pool.mu.Unlock() },
		"support withdrawn": func(e *env, c cortex) { e.pool.mu.Lock(); e.pool.support[c.operator()] = nil; e.pool.mu.Unlock() },
		"binding malformed": func(e *env, _ cortex) {
			e.keys.mu.Lock()
			e.keys.err = fmt.Errorf("%w: %w", chaincli.ErrMalformedBinding, servicekey.ErrUnavailable)
			e.keys.mu.Unlock()
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			c := e.addCortex(0x11, 4)
			wantCode(t, e.accept(c, e.handraise(c, 108, 1)), ErrAhead)
			change(e, c)
			e.height.set(108)
			e.judgeHeld()
			if len(e.reg.ahead) != 0 {
				t.Fatal("still held after it was refused: it would be judged and logged again every interval")
			}
			if root := e.issue(); root != nil {
				t.Fatalf("a held handraise refused when due left leaves: %v", root.Leaves)
			}
			if err := e.accept(c, e.handraise(c, 108, 2)); err == nil || errors.Is(err, ErrAhead) {
				t.Fatalf("err = %v, want a refusal on arrival", err)
			}
			root := e.mustIssue()
			if len(root.Leaves) != 1 || root.Leaves[0].GetAdmitted() {
				t.Fatalf("a handraise refused on arrival left leaves %v, want one not admitted", root.Leaves)
			}
		})
	}
}

// A stream that ends while its held handraise is being judged leaves nothing current.
func TestHeldHandraiseDroppedWhileJudged(t *testing.T) {
	e := newEnv(t)
	c := e.addCortex(0x11, 4)
	wantCode(t, e.accept(c, e.handraise(c, 108, 1)), ErrAhead)
	got := e.reg.ahead[c.operator()][0]
	e.height.set(108)
	e.reg.Withdraw(c.operator())
	if err := e.reg.accept(context.Background(), c.operator(), got, true); !errors.Is(err, errNoLongerHeld) {
		t.Fatalf("err = %v, want errNoLongerHeld", err)
	}
	if e.currentNonce(c) != 0 {
		t.Fatal("a handraise of an ended stream became current")
	}
}

// A handraise far ahead is not held, and a failed chain read keeps a held one for the next try.
func TestHeldHandraiseBounds(t *testing.T) {
	e := newEnv(t)
	c := e.addCortex(0x11, 4)
	wantCode(t, e.accept(c, e.handraise(c, 100+3+maxAheadBlocks+1, 1)), ErrAhead)
	if len(e.reg.ahead) != 0 {
		t.Fatal("held a handraise far ahead of the chain")
	}
	wantCode(t, e.accept(c, e.handraise(c, 108, 1)), ErrAhead)
	e.height.set(108)
	e.pool.err = errors.New("chain down")
	if err := e.reg.acceptDue(context.Background()); !errors.Is(err, ErrChainUnavailable) {
		t.Fatalf("err = %v, want ErrChainUnavailable", err)
	}
	e.pool.err = nil
	e.judgeHeld()
	if e.currentNonce(c) != 1 {
		t.Fatal("not accepted after the chain read recovered")
	}
}
