package coordinator

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/dispatchstream"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/types"
)

type fakePanels struct {
	mu    sync.Mutex
	panel chaincli.AnchorPanel
	err   error
	reads int
}

func (p *fakePanels) QueryAnchorPanel(context.Context, string) (chaincli.AnchorPanel, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reads++
	return p.panel, p.err
}

func (p *fakePanels) readCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reads
}

func (p *fakePanels) set(panel chaincli.AnchorPanel, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.panel, p.err = panel, err
}

type fakeWindows struct {
	mu     sync.Mutex
	byRnd  map[uint32]chaincli.VerifierWindow
	rounds []uint32
}

func (w *fakeWindows) QueryVerifierCandidateWindow(_ context.Context, _ string, round uint32) (chaincli.VerifierWindow, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.rounds = append(w.rounds, round)
	window, ok := w.byRnd[round]
	if !ok {
		return chaincli.VerifierWindow{}, chaincli.ErrNotFound
	}
	return window, nil
}

// panelFixture is an anchor-only task whose zero-Verifier round 1 the chain has closed.
type panelFixture struct {
	*verifierProposalFixture
	panels  *fakePanels
	windows *fakeWindows
	openVer openVerifyCounter
}

func newPanelFixture(t *testing.T, name string) *panelFixture {
	t.Helper()
	fx := newVerifierProposalFixture(t, name)
	p := &panelFixture{verifierProposalFixture: fx, panels: &fakePanels{}, windows: &fakeWindows{byRnd: map[uint32]chaincli.VerifierWindow{}},
		openVer: openVerifyCounter{link: fx.link}}
	fx.c.panels = p.panels
	fx.c.verifierWindows = p.windows
	p.windows.byRnd[1] = anchorOnlyWindow
	fx.fsm.setVerifierWindow(anchorOnlyWindow)
	fx.setHeight(150)
	fx.chainAcceptsReceipt(t, 150)
	return p
}

// reconcile applies the chain's view of the task: SETTLING with an empty round 1.
func (p *panelFixture) reconcile(height int64) {
	p.setHeight(uint64(height))
	p.c.applyAuthoritativeTask(p.fsm, p.anchorOnlySettling(160), height)
}

func (p *panelFixture) deliverRound(t *testing.T, candidate string, round uint32) {
	t.Helper()
	hr := testVerifierHandraise(p.session, p.task, candidate, p.output, p.receipt)
	hr.VerifyRound = round
	if err := p.c.HandleVerifierHandraise(context.Background(), candidate, hr); err != nil {
		t.Fatalf("HandleVerifierHandraise(%s): %v", candidate, err)
	}
}

func panelWindow(open uint64) chaincli.VerifierWindow {
	return chaincli.VerifierWindow{WindowRandomnessHeight: open + 5, GeneratedHeight: open + 6,
		BuilderProposalCloseHeight: open + 100, HandraiseCloseHeight: open + 130, Ready: true}
}

func collecting(round, kind uint32, prior ...string) chaincli.AnchorPanel {
	return chaincli.AnchorPanel{AuditMode: chaincli.AnchorAuditModePanel, Round: round, Kind: kind, OpenHeight: 170,
		Collecting: true, PriorMembers: prior}
}

// A panel round the chain opened gets OPEN_VERIFY with the panel round as verify round, and the
// hand-raises that name that round are proposed.
func TestPanelRoundCollectsAndProposesHandraises(t *testing.T) {
	p := newPanelFixture(t, "panel-initial")
	p.panels.set(collecting(2, panelKindInitial), nil)
	p.windows.byRnd[2] = panelWindow(170)
	p.reconcile(180)

	sent := p.link.openVerifies()
	if len(sent) != 1 || sent[0].GetVerifyRound() != 2 || sent[0].GetWorkerOperatorAddress() != p.fsm.winner {
		t.Fatalf("OPEN_VERIFY for the panel round = %+v, want one with verify_round 2", sent)
	}
	p.reconcile(181)
	if n := p.openVer.count(); n != 1 {
		t.Fatalf("OPEN_VERIFY is sent once per round, got %d", n)
	}

	for _, name := range []string{"panel-v1", "panel-v2"} {
		p.deliverRound(t, testOperator(name), 2)
	}
	if n := len(p.proposed()); n != 0 {
		t.Fatalf("two hand-raises wait for a third or for the next reconciliation, got %d proposals", n)
	}
	p.deliverRound(t, testOperator("panel-v3"), 2)
	got := p.proposed()
	if len(got) != 1 || len(got[0].VerifierHandraises) != 3 {
		t.Fatalf("proposals = %d, want one with three hand-raises", len(got))
	}
	for _, hr := range got[0].VerifierHandraises {
		if hr.GetVerifyRound() != 2 {
			t.Fatalf("proposed hand-raise carries verify_round %d, want the panel round 2", hr.GetVerifyRound())
		}
	}
	// A later hand-raise is proposed alone, at the next reconciliation.
	p.deliverRound(t, testOperator("panel-v4"), 2)
	p.reconcile(182)
	got = p.proposed()
	if len(got) != 2 || len(got[1].VerifierHandraises) != 1 {
		t.Fatalf("a proposal carries only new hand-raises, got %d proposals", len(got))
	}
	assertState(t, p.c, p.session, p.task, types.Verifying)
}

// The Worker of the task, members of earlier panels and hand-raises for another round are never
// proposed.
func TestPanelRoundDropsWorkerPriorMembersAndOtherRounds(t *testing.T) {
	p := newPanelFixture(t, "panel-barred")
	prior := testOperator("panel-old")
	p.panels.set(collecting(3, panelKindChallenge, prior), nil)
	p.windows.byRnd[3] = panelWindow(170)
	p.reconcile(180)

	p.deliverRound(t, p.fsm.winner, 3)                 // the Worker
	p.deliverRound(t, prior, 3)                        // sat on round 2
	p.deliverRound(t, testOperator("panel-wrong"), 2)  // an earlier round
	p.deliverRound(t, testOperator("panel-legacy"), 1) // round 1 of an anchor-only task
	p.reconcile(181)
	if n := len(p.proposed()); n != 0 {
		t.Fatalf("barred or misnumbered hand-raises were proposed: %d", n)
	}
	p.deliverRound(t, testOperator("panel-ok"), 3)
	p.reconcile(182)
	got := proposalOperators(t, p.proposed())
	if len(got) != 1 || got[0] != testOperator("panel-ok") {
		t.Fatalf("proposed %v, want only the eligible candidate", got)
	}
}

// AnchorPanelRoundKindV1 as the chain produces it: the panel round and the round after a late
// submission are INITIAL (they differ by attempt), the challenge round is REAUDIT. RETRY is on the
// wire and never produced: a panel round without a decision ends the audit.
const (
	panelKindInitial   = 1
	panelKindChallenge = 3
)

// The rounds of an audit are the panel round, at most one round after a late submission and at
// most one challenge round. Each is a new round with a new number: the old round's messages are
// retired and OPEN_VERIFY goes out again for the new one.
func TestPanelLateAndChallengeRoundsAreNewRounds(t *testing.T) {
	p := newPanelFixture(t, "panel-rounds")
	p.panels.set(collecting(2, panelKindInitial), nil)
	p.windows.byRnd[2] = panelWindow(170)
	p.reconcile(180)
	p.deliverRound(t, testOperator("panel-a"), 2)

	// Round 2 is drawn: nothing more to collect for it.
	p.panels.set(chaincli.AnchorPanel{AuditMode: chaincli.AnchorAuditModePanel, Round: 2, Kind: panelKindInitial}, nil)
	p.reconcile(200)
	if got := p.link.retiredRounds(); len(got) != 1 {
		t.Fatalf("retired rounds = %v, want round 2 of the task", got)
	}
	p.deliverRound(t, testOperator("panel-late"), 2)
	// A stale read that still shows round 2 collecting must not reopen it.
	p.panels.set(collecting(2, panelKindInitial), nil)
	p.reconcile(201)
	if n := p.openVer.count(); n != 1 {
		t.Fatalf("a retired round was reopened: %d OPEN_VERIFY", n)
	}

	// The round after a late submission is round 3; a challenge round after it is round 4.
	for i, next := range []struct{ round, kind uint32 }{{3, panelKindInitial}, {4, panelKindChallenge}} {
		p.panels.set(collecting(next.round, next.kind, testOperator("panel-a")), nil)
		p.windows.byRnd[next.round] = panelWindow(300 + uint64(i)*100)
		p.reconcile(310 + int64(i)*100)
		sent := p.link.openVerifies()
		if last := sent[len(sent)-1]; len(sent) != 2+i || last.GetVerifyRound() != next.round {
			t.Fatalf("round %d: %d OPEN_VERIFY, last verify_round %d", next.round, len(sent), last.GetVerifyRound())
		}
		p.deliverRound(t, testOperator("panel-b"), next.round)
		p.reconcile(311 + int64(i)*100)
		proposals := p.proposed()
		if last := proposals[len(proposals)-1]; len(last.VerifierHandraises) != 1 || last.VerifierHandraises[0].GetVerifyRound() != next.round {
			t.Fatalf("round %d: the hand-raise of the round was not proposed: %+v", next.round, last)
		}
		p.panels.set(chaincli.AnchorPanel{AuditMode: chaincli.AnchorAuditModePanel, Round: next.round}, nil)
		p.reconcile(350 + int64(i)*100)
	}
}

// A panel round that ends without a decision ends the audit: the chain opens no further round and
// this Builder sends nothing more for the task's audit.
func TestPanelRoundWithoutDecisionIsNotFollowedByAnotherRound(t *testing.T) {
	p := newPanelFixture(t, "panel-no-retry")
	p.panels.set(collecting(2, panelKindInitial), nil)
	p.windows.byRnd[2] = panelWindow(170)
	p.reconcile(180)
	members := []string{testOperator("panel-m1"), testOperator("panel-m2"), testOperator("panel-m3")}
	closed := chaincli.AnchorPanel{AuditMode: chaincli.AnchorAuditModePanel, Round: 2, Kind: panelKindInitial,
		Rounds: []chaincli.AnchorPanelRound{{Round: 2, Kind: panelKindInitial, AssignmentHeight: 190, VoteDeadlineHeight: 260,
			ClosedHeight: 262, Members: members}}}
	p.panels.set(closed, nil)
	for h := int64(263); h < 270; h++ {
		p.reconcile(h)
	}
	if n := p.openVer.count(); n != 1 {
		t.Fatalf("OPEN_VERIFY after a round without a decision: %d sent, want only the panel round's", n)
	}
	for _, round := range p.windows.rounds {
		if round > 2 {
			t.Fatalf("a Verifier window of round %d was read; no round follows a panel round without a decision", round)
		}
	}
}

// A Builder stops proposing once its proposal window of the round has closed.
func TestPanelRoundStopsAtTheProposalClose(t *testing.T) {
	p := newPanelFixture(t, "panel-close")
	p.panels.set(collecting(2, panelKindInitial), nil)
	p.windows.byRnd[2] = panelWindow(170) // closes for Builders at 270
	p.reconcile(180)
	p.deliverRound(t, testOperator("panel-a"), 2)
	p.reconcile(270) // would execute at 271
	if n := len(p.proposed()); n != 0 {
		t.Fatalf("proposed after the Builder proposal close: %d", n)
	}
}

// Without panel mode nothing changes for an anchor-only task: no OPEN_VERIFY, no proposal.
func TestAnchorOnlyTaskWithoutPanelModeIsUntouched(t *testing.T) {
	for name, panel := range map[string]struct {
		p   chaincli.AnchorPanel
		err error
	}{
		"validator-vote":  {p: chaincli.AnchorPanel{AuditMode: 1}},
		"not-sampled":     {err: chaincli.ErrNotFound},
		"old-chain":       {err: chaincli.ErrAnchorPanelUnsupported},
		"panel-no-round":  {p: chaincli.AnchorPanel{AuditMode: chaincli.AnchorAuditModePanel}},
		"round-1-is-zero": {p: chaincli.AnchorPanel{AuditMode: chaincli.AnchorAuditModePanel, Round: 1, Collecting: true}},
	} {
		p := newPanelFixture(t, "panel-off-"+name)
		p.panels.set(panel.p, panel.err)
		p.reconcile(180)
		p.deliverRound(t, testOperator("panel-x"), 2)
		p.reconcile(181)
		if p.openVer.count() != 0 || len(p.proposed()) != 0 {
			t.Fatalf("%s: OPEN_VERIFY %d, proposals %d; want none", name, p.openVer.count(), len(p.proposed()))
		}
	}
}

// A chain that does not serve the query is not asked at every reconciliation, and is asked again
// after panelUnsupportedRetryEvery: a chain upgraded under a running Builder gets its panel rounds
// served without a restart.
func TestUnsupportedPanelQueryIsAskedAgainAfterAnInterval(t *testing.T) {
	p := newPanelFixture(t, "panel-off-retry")
	now := time.Unix(1_800_000_000, 0)
	p.c.now = func() time.Time { return now }
	p.panels.set(chaincli.AnchorPanel{}, chaincli.ErrAnchorPanelUnsupported)
	for h := int64(180); h < 185; h++ {
		p.reconcile(h)
	}
	if n := p.panels.readCount(); n != 1 {
		t.Fatalf("an unsupported query was repeated at once: %d reads", n)
	}
	now = now.Add(panelUnsupportedRetryEvery - time.Second)
	p.reconcile(185)
	if n := p.panels.readCount(); n != 1 {
		t.Fatalf("an unsupported query was repeated before the interval: %d reads", n)
	}
	// Still unsupported after the interval: one more read, then quiet for another interval.
	now = now.Add(time.Second)
	p.reconcile(186)
	p.reconcile(187)
	if n := p.panels.readCount(); n != 2 {
		t.Fatalf("reads after the interval on a chain still without the query = %d, want 2", n)
	}
	// The chain is upgraded: the next read after the interval finds the open round.
	p.panels.set(collecting(2, panelKindInitial), nil)
	p.windows.byRnd[2] = panelWindow(170)
	now = now.Add(panelUnsupportedRetryEvery)
	p.reconcile(188)
	if n := p.openVer.count(); n != 1 {
		t.Fatalf("OPEN_VERIFY after the chain began serving the query = %d, want the panel round's", n)
	}
}

// An ordinary (logprob) task never reads the panel state and its round 1 runs as before, with the
// panel querier present.
func TestLogprobRoundIsUntouchedByPanelSupport(t *testing.T) {
	fx := newVerifierProposalFixture(t, "panel-legacy")
	panels := &fakePanels{panel: collecting(2, panelKindInitial)}
	fx.c.panels = panels
	openVerify := openVerifyCounter{link: fx.link}
	fx.setHeight(150)
	fx.chainAcceptsReceipt(t, 150)
	for _, name := range []string{"v1", "v2", "v3"} {
		fx.deliver(testOperator(name))
	}
	sent := fx.link.openVerifies()
	if openVerify.count() != 1 || sent[0].GetVerifyRound() != 1 {
		t.Fatalf("round 1 OPEN_VERIFY = %d (verify_round %d), want one for round 1", openVerify.count(), sent[0].GetVerifyRound())
	}
	got := fx.proposed()
	if len(proposalOperators(t, got)) != 3 {
		t.Fatalf("round 1 proposals = %+v, want the three hand-raises", got)
	}
	for _, hr := range got[0].VerifierHandraises {
		if hr.GetVerifyRound() != 1 {
			t.Fatalf("round 1 hand-raise proposed with verify_round %d", hr.GetVerifyRound())
		}
	}
	// A hand-raise naming a panel round is dropped by an ordinary task.
	hr := testVerifierHandraise(fx.session, fx.task, testOperator("v4"), fx.output, fx.receipt)
	hr.VerifyRound = 2
	if err := fx.c.HandleVerifierHandraise(context.Background(), testOperator("v4"), hr); err != nil {
		t.Fatal(err)
	}
	fx.fsm.onInferReceiptAccepted()
	if n := len(proposalOperators(t, fx.proposed())); n != 3 {
		t.Fatalf("a round 2 hand-raise entered a logprob task's proposals: %d", n)
	}
	if panels.reads != 0 {
		t.Fatalf("the panel state of a logprob task was read %d times", panels.reads)
	}
}

// noCortexKeys is the Cortex key lookup of a dispatch stream hub no stream binds to.
type noCortexKeys struct{}

func (noCortexKeys) CurrentCortexKey(context.Context, string) (dispatchstream.CortexKey, error) {
	return dispatchstream.CortexKey{}, errors.New("no Cortex key in this test")
}

func (noCortexKeys) ProofOptions(context.Context, *uint64, *uint64) dispatch.ProofKeyOptions {
	return dispatch.ProofKeyOptions{}
}

// A task that leaves Verifying while a panel round is open here takes that round's OPEN_VERIFY
// with it, however it leaves: the dispatch stream hub keeps nothing of the task for streams that
// connect later.
func TestTaskLeavingVerifyingRetiresItsPanelRound(t *testing.T) {
	for name, leave := range map[string]func(t *testing.T, p *panelFixture){
		"closed": func(t *testing.T, p *panelFixture) {
			if !p.fsm.closeGone(300) {
				t.Fatal("task did not close")
			}
		},
		"failed": func(_ *testing.T, p *panelFixture) {
			p.c.applyAuthoritativeTask(p.fsm, chaincli.OnChainTask{SessionID: p.session, TaskID: p.task, State: types.Failed}, 300)
		},
		"settled": func(_ *testing.T, p *panelFixture) {
			settled := p.anchorOnlySettling(160)
			settled.State = types.Settled
			p.c.applyAuthoritativeTask(p.fsm, settled, 300)
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := newPanelFixture(t, "panel-leave-"+name)
			hub, err := dispatchstream.New(nil, dispatchstream.Config{}, noCortexKeys{}, kv.NewMemStore())
			if err != nil {
				t.Fatalf("dispatch stream hub: %v", err)
			}
			p.c.cortex = hub
			p.panels.set(collecting(2, panelKindInitial), nil)
			p.windows.byRnd[2] = panelWindow(170)
			p.reconcile(180)
			if n := hub.Backlog().Broadcasts; n != 1 {
				t.Fatalf("retained broadcasts with the panel round open = %d, want its OPEN_VERIFY", n)
			}
			leave(t, p)
			if n := hub.Backlog().Broadcasts; n != 0 {
				t.Fatalf("retained broadcasts after the task left Verifying = %d, want none", n)
			}
		})
	}
}
