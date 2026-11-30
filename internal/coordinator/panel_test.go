package coordinator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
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
	tasks []string // the task of every read, in order
	// byTask overrides panel for the tasks it names.
	byTask map[string]chaincli.AnchorPanel
	// gate, when set, holds every read back until it is closed; the read answers with the row
	// as it was when the read arrived. entered is signalled when a read starts waiting.
	gate    chan struct{}
	entered chan struct{}
}

func (p *fakePanels) QueryAnchorPanel(_ context.Context, taskID string) (chaincli.AnchorPanel, error) {
	p.mu.Lock()
	p.reads++
	p.tasks = append(p.tasks, taskID)
	panel, err, gate, entered := p.panel, p.err, p.gate, p.entered
	if override, ok := p.byTask[taskID]; ok {
		panel, err = override, nil
	}
	p.mu.Unlock()
	if gate != nil {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-gate
	}
	return panel, err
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
	// err is returned for a round without a window; ErrNotFound when nil.
	err error
}

func (w *fakeWindows) set(round uint32, window chaincli.VerifierWindow) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.byRnd[round] = window
}

func (w *fakeWindows) QueryVerifierCandidateWindow(_ context.Context, _ string, round uint32) (chaincli.VerifierWindow, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.rounds = append(w.rounds, round)
	window, ok := w.byRnd[round]
	if !ok {
		if w.err != nil {
			return chaincli.VerifierWindow{}, w.err
		}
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

// deliverBlock gives the coordinator a new block as the chain event loop does and waits for the
// audit row reads the block started.
func deliverBlock(t *testing.T, c *Coordinator, height int64) {
	t.Helper()
	c.onNewBlock(height)
	deadline := time.Now().Add(5 * time.Second)
	for c.panelPolling.Load() {
		if time.Now().After(deadline) {
			t.Fatal("the panel poll of the block did not finish")
		}
		time.Sleep(time.Millisecond)
	}
}

func (p *panelFixture) block(t *testing.T, height int64) {
	t.Helper()
	deliverBlock(t, p.c, height)
}

func (w *fakeWindows) readCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.rounds)
}

// awaitingProof is the audit row of a task selected for a panel audit whose Worker has not had its
// proof recorded: the proof, accepted up to until, opens the panel round.
func awaitingProof(until uint64) chaincli.AnchorPanel {
	return chaincli.AnchorPanel{AuditMode: chaincli.AnchorAuditModePanel, RoundExpected: true, RoundExpectedUntil: until}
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

// The chain announces nothing when the Worker's proof opens the panel round. A Builder that knows
// the round is expected reads the audit row at every block, sends OPEN_VERIFY in the block the
// round opens, and proposes at the heights the window allows, with no reconciliation in between:
// a window of two blocks is enough.
func TestPanelRoundOpenedBetweenReconciliationsIsProposedInAShortWindow(t *testing.T) {
	p := newPanelFixture(t, "panel-prompt")
	p.panels.set(awaitingProof(900), nil)
	p.reconcile(181)
	p.block(t, 182)
	if n := p.openVer.count(); n != 0 {
		t.Fatalf("OPEN_VERIFY before a round is open: %d", n)
	}

	// The proof is recorded in block 183: window randomness at 184, proposals accepted in 185 and 186.
	open := collecting(2, panelKindInitial)
	open.OpenHeight = 183
	p.panels.set(open, nil)
	p.windows.byRnd[2] = chaincli.VerifierWindow{WindowRandomnessHeight: 184, BuilderProposalCloseHeight: 186, HandraiseCloseHeight: 186}
	p.block(t, 183)
	sent := p.link.openVerifies()
	if len(sent) != 1 || sent[0].GetVerifyRound() != 2 {
		t.Fatalf("OPEN_VERIFY in the block the round opened = %+v, want one with verify_round 2", sent)
	}
	for _, name := range []string{"prompt-v1", "prompt-v2"} {
		p.deliverRound(t, testOperator(name), 2)
	}
	if n := p.attempts(); n != 0 {
		t.Fatalf("proposed %d times before the window randomness height; the chain would refuse", n)
	}
	audits, windows := p.panels.readCount(), p.windows.readCount()

	p.block(t, 184) // a proposal sent now executes at 185
	got := p.proposed()
	if len(got) != 1 || len(got[0].VerifierHandraises) != 2 {
		t.Fatalf("proposals at the first height of the window = %+v, want one with the two hand-raises", got)
	}
	p.deliverRound(t, testOperator("prompt-v3"), 2)
	p.block(t, 185) // executes at 186, the last height
	got = p.proposed()
	if len(got) != 2 || len(got[1].VerifierHandraises) != 1 {
		t.Fatalf("a hand-raise that arrived inside the window was not proposed at the next height: %d proposals", len(got))
	}
	p.block(t, 186)
	p.deliverRound(t, testOperator("prompt-v4"), 2) // would execute at 187
	if n := p.attempts(); n != 2 {
		t.Fatalf("proposed after the window closed: %d attempts", n)
	}
	// Once the round and its window heights are known nothing more is read per block.
	if a, w := p.panels.readCount(), p.windows.readCount(); a != audits || w != windows {
		t.Fatalf("chain reads while proposing by height: %d audit rows, %d windows", a-audits, w-windows)
	}
}

// Only a task whose audit row says the Worker can still open a panel round is read at every
// block, and only until the chain stops accepting the Worker's proof.
func TestPanelPollReadsOnlyTasksWithAnExpectedRound(t *testing.T) {
	for name, row := range map[string]struct {
		p   chaincli.AnchorPanel
		err error
	}{
		"validator-vote": {p: chaincli.AnchorPanel{AuditMode: 1}},
		"not-selected":   {p: chaincli.AnchorPanel{AuditMode: chaincli.AnchorAuditModePanel}},
		"no-audit-row":   {err: chaincli.ErrNotFound},
		"old-chain":      {err: chaincli.ErrAnchorPanelUnsupported},
		"round-decided": {p: chaincli.AnchorPanel{AuditMode: chaincli.AnchorAuditModePanel, Round: 2, Kind: panelKindInitial,
			Rounds: []chaincli.AnchorPanelRound{{Round: 2, AssignmentHeight: 170, VoteDeadlineHeight: 175, ClosedHeight: 176,
				Members: []string{testOperator("m1"), testOperator("m2"), testOperator("m3")}}}}},
	} {
		p := newPanelFixture(t, "panel-poll-off-"+name)
		p.panels.set(row.p, row.err)
		p.reconcile(181)
		before := p.panels.readCount()
		for h := int64(182); h < 190; h++ {
			p.block(t, h)
		}
		if n := p.panels.readCount() - before; n != 0 {
			t.Fatalf("%s: %d audit row reads at new blocks, want none", name, n)
		}
	}

	// A logprob task is never read.
	fx := newVerifierProposalFixture(t, "panel-poll-logprob")
	panels := &fakePanels{panel: awaitingProof(900)}
	fx.c.panels = panels
	fx.setHeight(150)
	fx.chainAcceptsReceipt(t, 150)
	for h := int64(151); h < 160; h++ {
		deliverBlock(t, fx.c, h)
	}
	if n := panels.readCount(); n != 0 {
		t.Fatalf("the audit row of a logprob task was read %d times", n)
	}

	// The Worker's proof is accepted up to 184. The row is read at every block up to the block
	// after it, in which the chain records what the missed deadline leads to, and not after.
	p := newPanelFixture(t, "panel-poll-until")
	p.panels.set(awaitingProof(184), nil)
	p.reconcile(181)
	before := p.panels.readCount()
	for h := int64(182); h < 190; h++ {
		p.block(t, h)
	}
	if n := p.panels.readCount() - before; n != 4 {
		t.Fatalf("audit row reads at blocks 182..189 with the proof deadline at 184 = %d, want 4 (182..185)", n)
	}
}

// At most panelPollsPerBlock audit rows are read at one block, the least recently read first, so
// the reads of a block stay bounded however many tasks wait for their Worker's proof.
func TestPanelPollIsBoundedPerBlock(t *testing.T) {
	p := newPanelFixture(t, "panel-poll-cap")
	p.panels.set(awaitingProof(0), nil)
	const waiting = panelPollsPerBlock + 3
	p.c.mu.Lock()
	for i := 0; i < waiting; i++ {
		task := testTaskID(fmt.Sprintf("panel-poll-cap-%d", i))
		p.c.tasks[taskKey("sess-cap", task)] = &taskFSM{log: p.fsm.log, sessionID: "sess-cap", taskID: task,
			state: types.Verifying, anchorOnlyRound: true, panelExpect: true}
	}
	p.c.mu.Unlock()
	atHeight := func(height uint64) {
		p.c.chainStateMu.Lock()
		p.c.chainState.LastObservedHeight = height
		p.c.chainStateMu.Unlock()
	}

	atHeight(182)
	p.c.pollPanelRounds()
	if n := p.panels.readCount(); n != panelPollsPerBlock {
		t.Fatalf("audit rows read at one block = %d, want %d", n, panelPollsPerBlock)
	}
	atHeight(183)
	p.c.pollPanelRounds()
	seen := map[string]bool{}
	for _, task := range p.panels.tasks {
		seen[task] = true
	}
	if len(p.panels.tasks) != 2*panelPollsPerBlock || len(seen) != waiting {
		t.Fatalf("after two blocks: %d reads over %d tasks, want %d reads over all %d tasks",
			len(p.panels.tasks), len(seen), 2*panelPollsPerBlock, waiting)
	}
}

// A proposal the chain refuses is tried again at later heights, further apart each time, and once
// more for the last height of the window.
func TestRefusedPanelProposalIsRetriedByHeight(t *testing.T) {
	p := newPanelFixture(t, "panel-retry")
	p.panels.set(collecting(2, panelKindInitial), nil)
	p.windows.byRnd[2] = chaincli.VerifierWindow{WindowRandomnessHeight: 184, BuilderProposalCloseHeight: 205, HandraiseCloseHeight: 205}
	p.reconcile(181)
	p.deliverRound(t, testOperator("retry-v1"), 2)
	p.setSubmitErr(errors.New("verifier handraise window is unavailable"))
	tried := map[int64]bool{}
	for h := int64(182); h < 204; h++ {
		before := p.attempts()
		p.block(t, h)
		if p.attempts() != before {
			tried[h] = true
		}
	}
	for _, h := range []int64{184, 185, 187, 191, 199} {
		if !tried[h] {
			t.Fatalf("no attempt at height %d; attempts at %v", h, tried)
		}
	}
	if len(tried) != 5 {
		t.Fatalf("attempts at %v, want only 184, 185, 187, 191 and 199", tried)
	}
	// 204 is the last height a proposal can be sent at (it executes at 205): tried whatever the pause.
	p.setSubmitErr(nil)
	p.block(t, 204)
	if got := p.proposed(); len(got) != 1 || len(got[0].VerifierHandraises) != 1 {
		t.Fatalf("the hand-raise was not proposed for the last height of the window: %+v", got)
	}
}

// A failed read of the audit row is an outage a Builder's operator has to see: the panel round of
// the task cannot be served without it. It is warned about, once a minute however many tasks and
// blocks repeat it.
func TestFailedPanelReadIsWarnedOncePerMinute(t *testing.T) {
	p := newPanelFixture(t, "panel-read-warn")
	var logs bytes.Buffer
	p.c.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	now := time.Unix(1_800_000_000, 0)
	p.c.now = func() time.Time { return now }
	p.panels.set(chaincli.AnchorPanel{}, errors.New("node unavailable"))
	for h := int64(181); h < 186; h++ {
		p.reconcile(h)
	}
	if n := strings.Count(logs.String(), "anchor panel query failed"); n != 1 {
		t.Fatalf("warnings for five failed reads within a minute = %d, want 1\n%s", n, logs.String())
	}
	now = now.Add(panelQueryWarnEvery)
	p.reconcile(186)
	if n := strings.Count(logs.String(), "anchor panel query failed"); n != 2 || !strings.Contains(logs.String(), "suppressed=4") {
		t.Fatalf("warnings after a minute = %d, want a second one that counts the four held back\n%s", n, logs.String())
	}
}

// A drawn round can end for unavailable material at a height the audit row does not tell (the
// reveal deadline counts from the last commit), with no event on the task stream; the Worker's
// late submission then opens one more round. The row is read at every block while such a round is
// open, so the late round gets its OPEN_VERIFY in the block it opens, with no reconciliation in
// between.
func TestLateRoundAfterUnavailableMaterialIsNoticedInTheBlockItOpens(t *testing.T) {
	p := newPanelFixture(t, "panel-late-round")
	members := panelMembers("panel-late-round")
	voting := drawnPanel(drawnRound(2, panelKindInitial, 170, members...))
	voting.LateRoundMayFollow = true
	p.panels.set(voting, nil)
	p.reconcile(181)
	p.block(t, 182)

	// Block 183: the round closes for unavailable material and the audit waits for a late submission.
	unavailable := voting.Rounds[0]
	unavailable.ClosedHeight = 183
	awaiting := drawnPanel(unavailable)
	awaiting.RoundExpected, awaiting.RoundExpectedUntil = true, 400
	p.panels.set(awaiting, nil)
	p.block(t, 183)
	p.block(t, 184)
	if n := p.openVer.count(); n != 0 {
		t.Fatalf("OPEN_VERIFY before the late round is open: %d", n)
	}

	// Block 185: the Worker's late proof opens round 3.
	late := collecting(3, panelKindInitial, members...)
	late.OpenHeight = 185
	late.Rounds = []chaincli.AnchorPanelRound{unavailable, {Round: 3, Kind: panelKindInitial, Attempt: 1}}
	p.panels.set(late, nil)
	p.windows.byRnd[3] = chaincli.VerifierWindow{WindowRandomnessHeight: 186, BuilderProposalCloseHeight: 188, HandraiseCloseHeight: 188}
	p.block(t, 185)
	sent := p.link.openVerifies()
	if len(sent) != 1 || sent[0].GetVerifyRound() != 3 {
		t.Fatalf("OPEN_VERIFY in the block the late round opened = %+v, want one with verify_round 3", sent)
	}
	p.deliverRound(t, members[0], 3) // sat on round 2: not proposed again
	p.deliverRound(t, testOperator("late-v1"), 3)
	p.block(t, 186)
	if got := proposalOperators(t, p.proposed()); len(got) != 1 || got[0] != testOperator("late-v1") {
		t.Fatalf("proposed for the late round = %v, want the one new candidate", got)
	}

	// Nothing follows the late round that way: while it votes the row is not read per block.
	drawnLate := drawnPanel(unavailable, chaincli.AnchorPanelRound{Round: 3, Kind: panelKindInitial, Attempt: 1, AssignmentHeight: 190,
		VoteDeadlineHeight: 250, Members: panelMembers("panel-late-round-3")})
	p.panels.set(drawnLate, nil)
	p.reconcile(191)
	before := p.panels.readCount()
	for h := int64(192); h < 199; h++ {
		p.block(t, h)
	}
	if n := p.panels.readCount() - before; n != 0 {
		t.Fatalf("audit row reads at new blocks while the late round votes = %d, want none", n)
	}
}

// No proposal is sent before the round's window is read: the chain would refuse it, and the read
// that succeeds proposes at once.
func TestPanelProposalWaitsForTheWindowRead(t *testing.T) {
	p := newPanelFixture(t, "panel-window-first")
	p.panels.set(collecting(2, panelKindInitial), nil)
	p.reconcile(181) // the window read fails: the fake has no window for round 2
	for _, name := range []string{"wf-v1", "wf-v2", "wf-v3"} {
		p.deliverRound(t, testOperator(name), 2)
	}
	p.block(t, 182)
	p.block(t, 183)
	if n := p.attempts(); n != 0 {
		t.Fatalf("proposed %d times before the window was read", n)
	}
	p.windows.mu.Lock()
	p.windows.byRnd[2] = panelWindow(170)
	p.windows.mu.Unlock()
	p.block(t, 184)
	if got := p.proposed(); len(got) != 1 || len(got[0].VerifierHandraises) != 3 {
		t.Fatalf("proposals at the block the window was read = %+v, want one with the three hand-raises", got)
	}
}

// At the last height a proposal can still be included from, a hand-raise is proposed when it
// arrives: the next block would be too late for it.
func TestPanelHandraiseAtTheLastHeightIsProposedOnArrival(t *testing.T) {
	p := newPanelFixture(t, "panel-last-height")
	p.panels.set(collecting(2, panelKindInitial), nil)
	p.windows.byRnd[2] = chaincli.VerifierWindow{WindowRandomnessHeight: 184, BuilderProposalCloseHeight: 187, HandraiseCloseHeight: 187, GeneratedHeight: 184, Ready: true}
	p.reconcile(181)
	p.block(t, 185)
	p.deliverRound(t, testOperator("last-v1"), 2)
	if n := p.attempts(); n != 0 {
		t.Fatalf("a single hand-raise with a height to spare was proposed on arrival: %d attempts", n)
	}
	p.block(t, 186) // proposes last-v1; a proposal sent from now on executes at 187, the last height
	p.deliverRound(t, testOperator("last-v2"), 2)
	got := p.proposed()
	if len(got) != 2 || len(got[1].VerifierHandraises) != 1 {
		t.Fatalf("a hand-raise that arrived at the last height was not proposed at once: %d proposals", len(got))
	}
}

// A window the chain has not generated yet is the normal state of a round just opened, not a
// failed read: only a real failure of the window query is warned about.
func TestWindowNotGeneratedYetIsNotWarnedAbout(t *testing.T) {
	p := newPanelFixture(t, "panel-window-warn")
	var logs bytes.Buffer
	p.c.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	p.windows.err = chaincli.ErrVerifierWindowNotReady
	p.panels.set(collecting(2, panelKindInitial), nil)
	p.reconcile(181)
	p.reconcile(182)
	if strings.Contains(logs.String(), "window query failed") {
		t.Fatalf("a window that is not generated yet was warned about:\n%s", logs.String())
	}
	p.windows.mu.Lock()
	p.windows.err = errors.New("node unavailable")
	p.windows.mu.Unlock()
	p.reconcile(183)
	if n := strings.Count(logs.String(), "window query failed"); n != 1 {
		t.Fatalf("warnings for a failed window query = %d, want 1\n%s", n, logs.String())
	}
}

// The chain answers the window query only once the window is generated, a block or more after the
// round opens, so the block after a round is found has to read it again whatever else is due:
// with more tasks waiting than one block reads, a round whose window or OPEN_VERIFY is missing
// goes first and outside that bound.
func TestPanelPollReadsAnOpenRoundWithoutItsWindowFirst(t *testing.T) {
	p := newPanelFixture(t, "panel-poll-urgent")
	p.windows.err = chaincli.ErrVerifierWindowNotReady
	p.panels.set(awaitingProof(0), nil)
	p.reconcile(181)
	const waiting = 2*panelPollsPerBlock + 1
	p.c.mu.Lock()
	for i := 0; i < waiting; i++ {
		task := testTaskID(fmt.Sprintf("panel-poll-urgent-%d", i))
		p.c.tasks[taskKey("sess-urgent", task)] = &taskFSM{log: p.fsm.log, sessionID: "sess-urgent", taskID: task,
			state: types.Verifying, anchorOnlyRound: true, panelExpect: true}
	}
	p.c.mu.Unlock()
	block := func(height uint64) {
		p.c.chainStateMu.Lock()
		p.c.chainState.LastObservedHeight = height
		p.c.chainStateMu.Unlock()
		p.setHeight(height)
		p.c.pollPanelRounds()
	}

	// The Worker's proof opens round 2; the poll that reaches the task finds it.
	open := collecting(2, panelKindInitial)
	p.panels.mu.Lock()
	p.panels.byTask = map[string]chaincli.AnchorPanel{p.task: open}
	p.panels.mu.Unlock()
	height := uint64(182)
	for ; p.openVer.count() == 0; height++ {
		if height > 190 {
			t.Fatal("the round was not found")
		}
		block(height)
	}
	for _, name := range []string{"urgent-v1", "urgent-v2", "urgent-v3"} {
		p.deliverRound(t, testOperator(name), 2)
	}
	if n := p.attempts(); n != 0 {
		t.Fatalf("proposed %d times before the window was read", n)
	}

	// Next block: the window is generated. The task was read last of all, and more than a
	// block's worth of other tasks wait longer.
	p.windows.set(2, chaincli.VerifierWindow{WindowRandomnessHeight: height - 1, GeneratedHeight: height - 1,
		BuilderProposalCloseHeight: height + 1, HandraiseCloseHeight: height + 1, Ready: true})
	before := p.panels.readCount()
	block(height)
	if got := p.proposed(); len(got) != 1 || len(got[0].VerifierHandraises) != 3 {
		t.Fatalf("proposals in the block after the round was found = %+v, want one with the three hand-raises", got)
	}
	if n := p.panels.readCount() - before; n != panelPollsPerBlock+1 {
		t.Fatalf("audit rows read = %d, want the open round and %d waiting tasks", n, panelPollsPerBlock)
	}
}

// A block that arrives while the reads of the block before it are still running is not dropped:
// the rows are read once more when those reads end, so what that block changed is seen without
// waiting for a further block.
func TestPanelPollRunsAgainForABlockThatArrivedDuringOne(t *testing.T) {
	p := newPanelFixture(t, "panel-poll-again")
	p.panels.set(awaitingProof(900), nil)
	p.reconcile(181)
	gate, entered := make(chan struct{}), make(chan struct{}, 1)
	p.panels.mu.Lock()
	p.panels.gate, p.panels.entered = gate, entered
	p.panels.mu.Unlock()

	p.c.onNewBlock(182)
	select {
	case <-entered: // the read of block 182 is on its way and will answer "no round yet"
	case <-time.After(5 * time.Second):
		t.Fatal("the audit row was not read at block 182")
	}
	// Block 183 opens the round while that read is still out.
	open := collecting(2, panelKindInitial)
	open.OpenHeight = 183
	p.panels.set(open, nil)
	p.windows.err = chaincli.ErrVerifierWindowNotReady
	p.c.onNewBlock(183)
	p.panels.mu.Lock()
	p.panels.gate = nil
	p.panels.mu.Unlock()
	close(gate)

	deadline := time.Now().Add(5 * time.Second)
	for p.openVer.count() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the round opened in block 183 got no OPEN_VERIFY without a further block")
		}
		time.Sleep(time.Millisecond)
	}
}

// Every Builder of the group receives the same hand-raises. The Builder whose proposal comes after
// another's is refused for adding no member: those hand-raises are on chain, so it takes them as
// proposed and does not try them again, and still proposes a hand-raise that arrives later.
func TestPanelProposalThatAddsNoMemberIsNotRetried(t *testing.T) {
	p := newPanelFixture(t, "panel-no-new-member")
	p.panels.set(collecting(2, panelKindInitial), nil)
	p.windows.byRnd[2] = chaincli.VerifierWindow{WindowRandomnessHeight: 182, GeneratedHeight: 182,
		BuilderProposalCloseHeight: 400, HandraiseCloseHeight: 400, Ready: true}
	p.reconcile(182)
	for _, name := range []string{"dup-v1", "dup-v2"} {
		p.deliverRound(t, testOperator(name), 2)
	}
	p.fake.mu.Lock()
	p.fake.verifierHandraisesErr = errors.New("the chain refuses the proposal and every handraise in it")
	p.fake.verifierNoNewMember = true
	p.fake.mu.Unlock()
	for h := int64(183); h < 215; h++ {
		p.block(t, h)
	}
	p.reconcile(215)
	if n := p.attempts(); n != 1 {
		t.Fatalf("a proposal refused for adding no member was tried %d times, want once", n)
	}

	p.fake.mu.Lock()
	p.fake.verifierHandraisesErr, p.fake.verifierNoNewMember = nil, false
	p.fake.mu.Unlock()
	p.deliverRound(t, testOperator("dup-v3"), 2)
	p.block(t, 216)
	got := proposalOperators(t, p.proposed())
	if len(got) != 1 || got[0] != testOperator("dup-v3") {
		t.Fatalf("proposed %v, want only the hand-raise that arrived after the refusal", got)
	}
}
