package chaincli

import (
	"errors"
	"testing"

	"connectrpc.com/connect"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// The audit row is reduced to the latest round (for hand-raises) and to every round's drawn
// members and deadline (for the commit and result relay).
func TestAnchorPanelOfListsEveryRound(t *testing.T) {
	audit := &taskv1.AnchorAuditState{
		AuditMode: AnchorAuditModePanel, PanelRound: 4,
		PanelRounds: []*taskv1.AnchorPanelRoundState{
			{PanelRound: 2, Kind: taskv1.AnchorPanelRoundKindV1_ANCHOR_PANEL_ROUND_KIND_V1_INITIAL, OpenHeight: 100,
				AssignmentHeight: 110, VoteDeadlineHeight: 170, ClosedHeight: 172, Members: []string{"a", "b", "c"}},
			{PanelRound: 3, Kind: taskv1.AnchorPanelRoundKindV1_ANCHOR_PANEL_ROUND_KIND_V1_INITIAL, Attempt: 1,
				AssignmentHeight: 300, VoteDeadlineHeight: 360, ClosedHeight: 361, Members: []string{"d", "e", "f"}},
			{PanelRound: 4, Kind: taskv1.AnchorPanelRoundKindV1_ANCHOR_PANEL_ROUND_KIND_V1_REAUDIT, OpenHeight: 500},
		},
	}
	panel := anchorPanelOf(audit)
	if panel.Round != 4 || !panel.Collecting || len(panel.PriorMembers) != 6 || len(panel.Rounds) != 3 {
		t.Fatalf("panel = %+v", panel)
	}
	late := panel.Rounds[1]
	if late.Round != 3 || late.Attempt != 1 || !late.Drawn() || !late.Member("e") || late.Member("a") || late.Member("") ||
		late.VoteDeadlineHeight != 360 {
		t.Fatalf("late round = %+v", late)
	}
	if open := panel.Rounds[2]; open.Drawn() || open.Member("d") {
		t.Fatalf("a round that is not drawn has no members: %+v", open)
	}
	if other := anchorPanelOf(&taskv1.AnchorAuditState{AuditMode: 1, PanelRound: 2, PanelRounds: audit.GetPanelRounds()}); len(other.Rounds) != 0 {
		t.Fatalf("an audit that is not decided by a panel has no panel rounds: %+v", other)
	}
}

// The chain's commit and result queries answer rounds 1 and 2; their refusal of a later round is
// told apart from an outage.
func TestVerifyRoundQueryError(t *testing.T) {
	refused := connect.NewError(connect.CodeInvalidArgument, errors.New("verify_round must be 1 or 2"))
	if err := verifyRoundQueryError("verify commit", 3, refused); !errors.Is(err, ErrVerifyRoundNotServed) {
		t.Fatalf("round 3: %v", err)
	}
	if err := verifyRoundQueryError("verify commit", 2, refused); errors.Is(err, ErrVerifyRoundNotServed) || errors.Is(err, ErrNotFound) {
		t.Fatalf("round 2: %v", err)
	}
	missing := connect.NewError(connect.CodeNotFound, errors.New("not found"))
	if err := verifyRoundQueryError("result receipt", 3, missing); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a missing row of round 3: %v", err)
	}
}
