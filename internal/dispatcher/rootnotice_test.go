package dispatcher

import (
	"bytes"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/nexus/internal/handraise"
)

// rootBeforeOffer checks that the frame sent to operator right before its latest offer is the
// notice of root with operator's own, valid inclusion proof, and that the offer's ticket binds
// that root.
func rootBeforeOffer(t *testing.T, e *env, operator string, root *handraise.IssuedRoot) {
	t.Helper()
	e.streams.mu.Lock()
	var mine []sent
	for _, m := range e.streams.sent {
		if m.operator == operator {
			mine = append(mine, m)
		}
	}
	e.streams.mu.Unlock()
	last := -1
	for i, m := range mine {
		if m.frame.GetOffer() != nil {
			last = i
		}
	}
	if last < 1 {
		t.Fatalf("no frame ahead of the offer to %s (%d frames)", operator, len(mine))
	}
	ticket := mine[last].frame.GetOffer().GetTicket()
	if !bytes.Equal(ticket.GetHandraiseRootDigest(), root.Digest[:]) {
		t.Fatalf("ticket binds root %x, want %x", ticket.GetHandraiseRootDigest(), root.Digest)
	}
	notice := mine[last-1].frame.GetHandraiseRoot()
	if notice == nil {
		t.Fatalf("the frame ahead of the offer to %s is not a handraise root notice: %v", operator, mine[last-1].frame)
	}
	if !proto.Equal(notice.GetRoot(), root.Root) {
		t.Fatalf("notice carries root %v, want the ticket's %v", notice.GetRoot(), root.Root)
	}
	proof := notice.GetProof()
	if got := proof.GetLeaf().GetHandraise().GetMember().GetOperatorAddress(); got != operator {
		t.Fatalf("notice proves the leaf of %s, want %s", got, operator)
	}
	leaf, err := handraise.LeafDigest(proof.GetLeaf())
	if err != nil {
		t.Fatal(err)
	}
	var want [][32]byte
	for _, l := range root.Leaves {
		d, err := handraise.LeafDigest(l)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, d)
	}
	siblings := make([][32]byte, len(proof.GetSiblings()))
	for i, s := range proof.GetSiblings() {
		siblings[i] = [32]byte(s)
	}
	if !dispatch.VerifyHandraiseProof(dispatch.HandraiseRoot(want), leaf, proof.GetLeafIndex(), uint32(len(root.Leaves)), siblings) {
		t.Fatal("the notice's inclusion proof does not verify")
	}
}

// The root loop publishes a new root as the latest one before it has pushed the root's notice to
// every stream. A round opened in that gap binds a root its target has not been sent, and the
// target drops the offer ("ticket references a handraise root this node does not hold"). Here no
// root loop pushes anything: the offer itself must bring its root, ahead of it, in one batch.
func TestOfferCarriesTheNoticeOfItsRoot(t *testing.T) {
	e := newEnv(t)
	s := e.session(0xaa, 0)
	o := e.order(s, 0, 1)
	e.dispatch(o)

	root, _ := e.handraises.LatestRoot()
	op, _, _ := e.lastOffer()
	if op != op7 {
		t.Fatalf("first offer went to %s", op)
	}
	rootBeforeOffer(t, e, op7, root)
}

// Every ticket of a round binds the round's root, not the latest one: after a newer root, the
// next ticket of the same round still brings the root it binds.
func TestLaterTicketsOfARoundBringTheRoundsRoot(t *testing.T) {
	e := newEnv(t)
	s := e.session(0xaa, 0)
	o := e.order(s, 0, 1)
	e.dispatch(o)
	round, _ := e.handraises.LatestRoot()

	e.handraises.setRoot(0xd2, 2, op1, op3, op7) // a newer root, issued while the round is open
	e.reject()                                   // op7: the walk goes on in the same round
	if op, _, _ := e.lastOffer(); op != op1 {
		t.Fatalf("second offer went to %s", op)
	}
	if latest, _ := e.handraises.LatestRoot(); latest.Digest == round.Digest {
		t.Fatal("the newer root did not replace the latest one")
	}
	rootBeforeOffer(t, e, op1, round)
}

// A round restored after a restart takes its root from the registry by digest, so the tickets it
// still issues bring that root as well.
func TestRestoredRoundBringsItsRoot(t *testing.T) {
	e := newEnv(t)
	s := e.session(0xaa, 0)
	o := e.order(s, 0, 1)
	e.dispatch(o)
	root, _ := e.handraises.LatestRoot()
	e.reject() // op7
	e.clock.advance(200 * time.Millisecond)

	e.restart()
	e.clock.advance(300 * time.Millisecond) // op1's ticket, resumed, times out
	if op, _, _ := e.lastOffer(); op != op3 {
		t.Fatalf("after the resumed timeout the offer went to %s", op)
	}
	rootBeforeOffer(t, e, op3, root)
}
