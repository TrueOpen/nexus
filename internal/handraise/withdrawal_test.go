package handraise

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// withdrawal returns c's withdrawal: a handraise with no profiles and no free slot, signed with
// its current key.
func (e *env) withdrawal(c cortex, issued, nonce uint64) *taskv1.StandingHandraiseV1 {
	e.t.Helper()
	h := e.handraise(c, issued, nonce)
	h.Profiles, h.FreeSlotCount = nil, 0
	return signHandraise(e.t, c.key, h)
}

// A withdrawal takes the operator out: it is not current, the next root has no leaf for it, the
// handraise it withdrew cannot come back, and the Cortex's next offer is taken at once.
func TestAcceptWithdrawalTakesTheOperatorOut(t *testing.T) {
	e := newEnv(t)
	c := e.addCortex(0x11, 4)
	offer := e.handraise(c, 100, 1)
	e.mustAccept(c, offer)
	e.mustIssue()

	e.clock.advance(time.Second)
	w := e.withdrawal(c, 100, 2)
	e.mustAccept(c, w)
	if _, ok := e.reg.Current(c.operator()); ok {
		t.Fatal("the withdrawn operator still has a current handraise")
	}
	if n := e.reg.Standing(); n != 0 {
		t.Fatalf("Standing = %d after the withdrawal, want 0", n)
	}
	if root := e.issue(); root != nil && len(root.Leaves) != 0 {
		t.Fatalf("root after the withdrawal has leaves: %v", root.Leaves)
	}
	last, ok := e.reg.LastStanding(c.operator())
	if !ok || last.FreeSlotCount != 0 || len(last.Profiles) != 0 || !last.ReceivedAt.Equal(e.clock.Now()) {
		t.Fatalf("LastStanding = %+v, %v; want the withdrawal", last, ok)
	}

	// The stream replaying the withdrawal is a resend; the withdrawn offer is a replay.
	e.mustAccept(c, proto.Clone(w).(*taskv1.StandingHandraiseV1))
	wantCode(t, e.accept(c, offer), ErrInvalid)

	// Coming back is a fresh offer, not a re-sign held to the minimum change interval.
	e.clock.advance(time.Millisecond)
	back := e.handraise(c, 100, 3)
	e.mustAccept(c, back)
	if got, ok := e.reg.Current(c.operator()); !ok || !proto.Equal(got, back) {
		t.Fatalf("current = %v, want the offer after the withdrawal", got)
	}
	if leaf := leafOf(t, e.mustIssue(), c.operator()); !proto.Equal(leaf.GetHandraise(), back) || !leaf.GetAdmitted() {
		t.Fatalf("leaf = %v, want the offer after the withdrawal, admitted", leaf)
	}
	// Once current again, the old withdrawal is just a replay.
	e.clock.advance(time.Second)
	wantCode(t, e.accept(c, w), ErrInvalid)
}

// A withdrawal is a re-sign like any other: it must be newer than the current handraise and
// outside half the minimum change interval, or it is refused and the current handraise stays.
func TestAcceptWithdrawalKeepsTheOrderAndTheReSignRate(t *testing.T) {
	e := newEnv(t)
	c := e.addCortex(0x11, 4)
	current := e.handraise(c, 100, 5)
	e.mustAccept(c, current)

	e.clock.advance(50 * time.Millisecond) // under half of handraise_min_change_interval_ms
	wantCode(t, e.accept(c, e.withdrawal(c, 100, 6)), ErrInvalid)
	e.clock.advance(time.Second)
	wantCode(t, e.accept(c, e.withdrawal(c, 100, 4)), ErrInvalid) // older than the current one
	if got, ok := e.reg.Current(c.operator()); !ok || !proto.Equal(got, current) {
		t.Fatal("a refused withdrawal replaced the current handraise")
	}
	if root := e.mustIssue(); len(root.Leaves) != 1 || !leafOf(t, root, c.operator()).GetAdmitted() {
		t.Fatalf("refused withdrawals changed the root: %v", root.Leaves)
	}
	e.mustAccept(c, e.withdrawal(c, 100, 6))
	if _, ok := e.reg.Current(c.operator()); ok {
		t.Fatal("the withdrawal outside the gap was not taken")
	}
}

// A withdrawal that does not verify under the operator's current CORTEX key is refused and traced
// like any invalid handraise; the current handraise stays.
func TestAcceptWithdrawalNeedsTheCurrentKey(t *testing.T) {
	e := newEnv(t)
	c := e.addCortex(0x11, 4)
	current := e.handraise(c, 100, 1)
	e.mustAccept(c, current)
	e.clock.advance(time.Second)

	forged := signHandraise(t, newSigner(t, 0x77), e.withdrawal(c, 100, 2))
	wantCode(t, e.accept(c, forged), ErrInvalid)
	stale := e.withdrawal(c, 100, 3)
	stale.ServiceAuthorizationNonce = c.nonce + 1
	wantCode(t, e.accept(c, signHandraise(t, c.key, stale)), ErrInvalid)

	if got, ok := e.reg.Current(c.operator()); !ok || !proto.Equal(got, current) {
		t.Fatal("an invalid withdrawal replaced the current handraise")
	}
	root := e.mustIssue()
	if len(root.Leaves) != 2 || !leafOf(t, root, c.operator()).GetAdmitted() {
		t.Fatalf("leaves = %v, want the current handraise and one invalid trace", root.Leaves)
	}
}

// Losing eligibility is a reason to withdraw, so a withdrawal is not checked for it: an operator
// that left the candidate pool still takes its offer back.
func TestAcceptWithdrawalOfAnOperatorNoLongerEligible(t *testing.T) {
	e := newEnv(t)
	c := e.addCortex(0x11, 4)
	e.mustAccept(c, e.handraise(c, 100, 1))
	e.pool.mu.Lock()
	e.pool.members[c.operator()] = false
	e.pool.support[c.operator()] = nil
	e.pool.mu.Unlock()

	e.clock.advance(time.Second)
	wantCode(t, e.accept(c, e.handraise(c, 100, 2)), ErrNotEligible)
	e.clock.advance(time.Second)
	e.mustAccept(c, e.withdrawal(c, 100, 3))
	if _, ok := e.reg.Current(c.operator()); ok {
		t.Fatal("the ineligible operator's offer is still current after its withdrawal")
	}
}

// Only a withdrawal has no profiles: a handraise without profiles that offers free slots is
// malformed.
func TestAcceptRefusesFreeSlotsWithoutProfiles(t *testing.T) {
	e := newEnv(t)
	c := e.addCortex(0x11, 4)
	current := e.handraise(c, 100, 1)
	e.mustAccept(c, current)
	e.clock.advance(time.Second)
	h := e.withdrawal(c, 100, 2)
	h.FreeSlotCount = 1
	wantCode(t, e.accept(c, signHandraise(t, c.key, h)), ErrInvalid)
	if got, _ := e.reg.Current(c.operator()); !proto.Equal(got, current) {
		t.Fatal("a malformed handraise replaced the current one")
	}
}

// The withdrawal survives a restart: the withdrawn handraise is not recovered as current and
// cannot be replayed.
func TestWithdrawalSurvivesRestart(t *testing.T) {
	e := newEnv(t)
	c := e.addCortex(0x11, 4)
	offer := e.handraise(c, 100, 1)
	e.mustAccept(c, offer)
	e.clock.advance(time.Second)
	e.mustAccept(c, e.withdrawal(c, 100, 2))

	e.reg = e.open()
	if _, ok := e.reg.Current(c.operator()); ok {
		t.Fatal("the withdrawn handraise came back on restart")
	}
	wantCode(t, e.accept(c, offer), ErrInvalid)
	e.mustAccept(c, e.handraise(c, 100, 3))
}

// Observers see the withdrawal, so the dispatcher's slot book stops counting the withdrawn offer's
// free slots from its arrival.
func TestWithdrawalIsObserved(t *testing.T) {
	e := newEnv(t)
	c := e.addCortex(0x11, 4)
	var seen []*taskv1.StandingHandraiseV1
	e.reg.Observe(func(operator string, h *taskv1.StandingHandraiseV1, _ time.Time) {
		if operator == c.operator() {
			seen = append(seen, h)
		}
	})
	e.mustAccept(c, e.handraise(c, 100, 1))
	e.clock.advance(time.Second)
	w := e.withdrawal(c, 100, 2)
	e.mustAccept(c, w)
	if len(seen) != 2 || !proto.Equal(seen[1], w) {
		t.Fatalf("observed %d handraises, want the offer then the withdrawal", len(seen))
	}
}
