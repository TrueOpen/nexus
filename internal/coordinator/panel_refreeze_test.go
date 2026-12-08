package coordinator

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/TrueOpen/nexus/internal/chaincli"
)

// The first panel round (kind INITIAL, attempt 0) is not closed when it cannot form a panel: the
// chain freezes a new window for the same verify round while the round stays open and undrawn
// (node devnet v0.6.9). These tests follow such a round.

// firstPanelRound is the audit row of the open first panel round, listed as attempt 0.
func firstPanelRound() chaincli.AnchorPanel {
	open := collecting(2, panelKindInitial)
	open.Rounds = []chaincli.AnchorPanelRound{{Round: 2, Kind: panelKindInitial, Attempt: 0}}
	return open
}

func shortWindow(randomness uint64) chaincli.VerifierWindow {
	return chaincli.VerifierWindow{WindowRandomnessHeight: randomness, GeneratedHeight: randomness + 1,
		BuilderProposalCloseHeight: randomness + 6, HandraiseCloseHeight: randomness + 8, Ready: true}
}

func (w *fakeWindows) drop(round uint32) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.byRnd, round)
}

func captureWarnings(p *panelFixture) *bytes.Buffer {
	var logs bytes.Buffer
	p.c.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	return &logs
}

// Shape (a): too few eligible operators, so the round is open with no window at all for a while;
// the window is read at every block until it appears, without a warning, and the hand-raises
// collected meanwhile are proposed in it.
func TestFirstPanelRoundWithoutAWindowYetIsReadUntilOneIsFrozen(t *testing.T) {
	p := newPanelFixture(t, "panel-refreeze-a")
	logs := captureWarnings(p)
	p.panels.set(firstPanelRound(), nil)
	p.reconcile(181)
	if n := p.openVer.count(); n != 1 {
		t.Fatalf("OPEN_VERIFY when the round opens = %d, want 1", n)
	}
	for _, name := range []string{"ra-v1", "ra-v2", "ra-v3"} {
		p.deliverRound(t, testOperator(name), 2)
	}
	reads := p.windows.readCount()
	for h := int64(182); h < 190; h++ {
		p.block(t, h)
	}
	if got := p.windows.readCount() - reads; got != 8 {
		t.Fatalf("window reads while the round has none = %d, want one per block (8)", got)
	}
	if n := p.attempts(); n != 0 {
		t.Fatalf("proposed %d times without a window", n)
	}
	p.windows.set(2, shortWindow(190))
	p.block(t, 190)
	if got := p.proposed(); len(got) != 1 || len(got[0].VerifierHandraises) != 3 {
		t.Fatalf("proposals once the window is frozen = %+v, want one with the three hand-raises", got)
	}
	if n := p.openVer.count(); n != 1 {
		t.Fatalf("OPEN_VERIFY sent again for the round's first window: %d", n)
	}
	if strings.Contains(logs.String(), "window query failed") {
		t.Fatalf("a first panel round without a window was warned about:\n%s", logs.String())
	}
}

// Shape (b): a window formed, too few hand-raises, the chain drops it at its selection height and
// one hand-raise window later freezes a new one for the same round. The Builder keeps reading the
// window after the old one's hand-raise close while the round is collecting, and when the new
// window appears it starts over: OPEN_VERIFY again (the old one retired from the Cortex link
// first), and the hand-raises of the new window are proposed in it.
func TestFirstPanelRoundFollowsARefrozenWindow(t *testing.T) {
	p := newPanelFixture(t, "panel-refreeze-b")
	logs := captureWarnings(p)
	p.panels.set(firstPanelRound(), nil)
	p.windows.set(2, shortWindow(184)) // proposals up to 190, hand-raise close 192
	p.reconcile(181)
	for _, name := range []string{"rb-v1", "rb-v2"} {
		p.deliverRound(t, testOperator(name), 2)
	}
	for h := int64(182); h <= 192; h++ {
		p.block(t, h)
	}
	if got := p.proposed(); len(got) != 1 || len(got[0].VerifierHandraises) != 2 {
		t.Fatalf("proposals in the first window = %+v, want one with the two hand-raises", got)
	}
	reads := p.windows.readCount()

	// The draw failed: the chain dropped the window; for a while there is none.
	p.windows.drop(2)
	for h := int64(193); h < 200; h++ {
		p.block(t, h)
	}
	if got := p.windows.readCount() - reads; got != 7 {
		t.Fatalf("window reads after the hand-raise close while the round collects = %d, want one per block (7)", got)
	}
	if n := p.openVer.count(); n != 1 {
		t.Fatalf("OPEN_VERIFY before a new window = %d, want 1", n)
	}

	// The new window of the same round.
	p.windows.set(2, shortWindow(800))
	p.block(t, 200)
	if n := p.openVer.count(); n != 2 {
		t.Fatalf("OPEN_VERIFY for the new window = %d sent in all, want 2", n)
	}
	if sent := p.link.openVerifies(); sent[1].GetVerifyRound() != 2 {
		t.Fatalf("OPEN_VERIFY for the new window carries verify_round %d, want 2", sent[1].GetVerifyRound())
	}
	if got := p.link.retiredRounds(); len(got) != 1 || !strings.HasSuffix(got[0], "/2") {
		t.Fatalf("retired before the new OPEN_VERIFY = %v, want round 2 once", got)
	}
	// The Cortex nodes hand-raise again, plus a third; all go into the new window once it is
	// generated (not before its window randomness height, the chain would refuse).
	for _, name := range []string{"rb-v1", "rb-v2", "rb-v3"} {
		p.deliverRound(t, testOperator(name), 2)
	}
	reads = p.windows.readCount()
	p.block(t, 201)
	if n := len(p.proposed()); n != 1 {
		t.Fatalf("proposed before the new window is generated: %d proposals", n)
	}
	p.block(t, 800)
	got := p.proposed()
	if len(got) != 2 || len(got[1].VerifierHandraises) != 3 {
		t.Fatalf("proposals = %d, want a second one with the three hand-raises of the new window", len(got))
	}
	// Known again and not past its hand-raise close: no more window reads per block.
	p.block(t, 801)
	p.block(t, 802)
	if n := p.windows.readCount() - reads; n != 0 {
		t.Fatalf("window reads inside the new window = %d", n)
	}
	if strings.Contains(logs.String(), "window query failed") {
		t.Fatalf("the dropped window was warned about:\n%s", logs.String())
	}
}

// A read past the hand-raise close that finds the same window (the draw is pending at its
// selection height) changes nothing; a drawn round ends the reads.
func TestFirstPanelRoundSameWindowIsNotRestarted(t *testing.T) {
	p := newPanelFixture(t, "panel-refreeze-same")
	p.panels.set(firstPanelRound(), nil)
	p.windows.set(2, shortWindow(184))
	p.reconcile(181)
	p.deliverRound(t, testOperator("rs-v1"), 2)
	for h := int64(182); h <= 196; h++ {
		p.block(t, h)
	}
	if n := p.openVer.count(); n != 1 {
		t.Fatalf("OPEN_VERIFY again for the same window: %d", n)
	}
	if got := p.proposed(); len(got) != 1 {
		t.Fatalf("proposals = %d, want the one in the window", len(got))
	}
	if got := p.link.retiredRounds(); len(got) != 0 {
		t.Fatalf("retired %v for the same window", got)
	}
	// Drawn: the round leaves the hand-raise stage and is read no more.
	p.panels.set(chaincli.AnchorPanel{AuditMode: chaincli.AnchorAuditModePanel, Round: 2, Kind: panelKindInitial}, nil)
	p.reconcile(197)
	reads := p.windows.readCount()
	for h := int64(198); h < 202; h++ {
		p.block(t, h)
	}
	if n := p.windows.readCount() - reads; n != 0 {
		t.Fatalf("window reads after the draw = %d", n)
	}
}

// Every other round keeps the existing behaviour: the round after a late submission (attempt 1)
// and the challenge round are not read again after their window's hand-raise close, and a new
// window height read for them does not restart them.
func TestOtherPanelRoundsAreNotFollowedPastTheirWindow(t *testing.T) {
	for name, open := range map[string]chaincli.AnchorPanel{
		"late round": func() chaincli.AnchorPanel {
			r := collecting(3, panelKindInitial)
			r.Rounds = []chaincli.AnchorPanelRound{{Round: 2, Kind: panelKindInitial, ClosedHeight: 170}, {Round: 3, Kind: panelKindInitial, Attempt: 1}}
			return r
		}(),
		"late round, row without its entry": func() chaincli.AnchorPanel {
			r := collecting(3, panelKindInitial)
			r.Rounds = []chaincli.AnchorPanelRound{{Round: 2, Kind: panelKindInitial, ClosedHeight: 170}}
			return r
		}(),
		"challenge round": collecting(3, panelKindChallenge),
	} {
		t.Run(name, func(t *testing.T) {
			p := newPanelFixture(t, "panel-refreeze-other-"+strings.ReplaceAll(name, " ", "-"))
			p.panels.set(open, nil)
			p.windows.set(3, shortWindow(184))
			p.reconcile(181)
			for h := int64(182); h <= 192; h++ {
				p.block(t, h)
			}
			reads := p.windows.readCount()
			p.windows.set(3, shortWindow(800))
			for h := int64(193); h < 200; h++ {
				p.block(t, h)
			}
			p.reconcile(200)
			if n := p.windows.readCount() - reads; n != 0 {
				t.Fatalf("window reads past the hand-raise close = %d, want none", n)
			}
			if n := p.openVer.count(); n != 1 {
				t.Fatalf("OPEN_VERIFY = %d, want 1", n)
			}
		})
	}
}
