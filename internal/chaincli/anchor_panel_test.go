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

// A panel round the chain does not announce is expected while the Worker's proof, or its one late
// submission, can still open it.
func TestAnchorPanelOfTellsWhenTheWorkerCanStillOpenARound(t *testing.T) {
	closed := &taskv1.AnchorPanelRoundState{PanelRound: 2, OpenHeight: 100, AssignmentHeight: 110, ClosedHeight: 172, Members: []string{"a", "b", "c"}}
	late := &taskv1.AnchorPanelRoundState{PanelRound: 3, Attempt: 1, OpenHeight: 300, ClosedHeight: 361}
	awaiting := taskv1.AnchorLateStateV1_ANCHOR_LATE_STATE_V1_AWAITING_LATE
	for name, tc := range map[string]struct {
		audit    *taskv1.AnchorAuditState
		expected bool
		until    uint64
	}{
		"selected, proof not recorded": {&taskv1.AnchorAuditState{AuditMode: AnchorAuditModePanel, Selected: true, ProofDeadlineHeight: 900}, true, 900},
		"not selected":                 {&taskv1.AnchorAuditState{AuditMode: AnchorAuditModePanel, ProofDeadlineHeight: 900}, false, 0},
		"validator vote":               {&taskv1.AnchorAuditState{AuditMode: 1, Selected: true, ProofDeadlineHeight: 900}, false, 0},
		"final":                        {&taskv1.AnchorAuditState{AuditMode: AnchorAuditModePanel, Selected: true, ProofDeadlineHeight: 900, ResultHeight: 950}, false, 0},
		"round open": {&taskv1.AnchorAuditState{AuditMode: AnchorAuditModePanel, Selected: true, ProofDeadlineHeight: 900, PanelRound: 2,
			PanelRounds: []*taskv1.AnchorPanelRoundState{{PanelRound: 2, OpenHeight: 100}}}, false, 0},
		"round decided": {&taskv1.AnchorAuditState{AuditMode: AnchorAuditModePanel, Selected: true, ProofDeadlineHeight: 900, PanelRound: 2,
			PanelRounds: []*taskv1.AnchorPanelRoundState{closed}}, false, 0},
		"timeout before any round": {&taskv1.AnchorAuditState{AuditMode: AnchorAuditModePanel, Selected: true, ProofDeadlineHeight: 900,
			LateState: awaiting, LateDeadlineHeight: 1500}, true, 1500},
		"timeout after the panel round": {&taskv1.AnchorAuditState{AuditMode: AnchorAuditModePanel, Selected: true, ProofDeadlineHeight: 900, PanelRound: 2,
			PanelRounds: []*taskv1.AnchorPanelRoundState{closed}, LateState: awaiting, LateDeadlineHeight: 1500}, true, 1500},
		"late round used": {&taskv1.AnchorAuditState{AuditMode: AnchorAuditModePanel, Selected: true, ProofDeadlineHeight: 900, PanelRound: 3,
			PanelRounds: []*taskv1.AnchorPanelRoundState{closed, late}, LateState: awaiting, LateDeadlineHeight: 1500}, false, 1500},
		"late submitted": {&taskv1.AnchorAuditState{AuditMode: AnchorAuditModePanel, Selected: true, ProofDeadlineHeight: 900, PanelRound: 3,
			PanelRounds: []*taskv1.AnchorPanelRoundState{closed, late},
			LateState:   taskv1.AnchorLateStateV1_ANCHOR_LATE_STATE_V1_LATE_SUBMITTED, LateDeadlineHeight: 1500}, false, 0},
	} {
		panel := anchorPanelOf(tc.audit)
		if panel.RoundExpected != tc.expected || (tc.expected && panel.RoundExpectedUntil != tc.until) {
			t.Errorf("%s: expected %v until %d, want %v until %d", name, panel.RoundExpected, panel.RoundExpectedUntil, tc.expected, tc.until)
		}
	}
}

// While the panel round or its hand-raise stage is open and the Worker's one late submission is
// unused, the round may end for unavailable material and a late round may follow it. Nothing can
// follow the late round or the challenge round that way.
func TestAnchorPanelOfTellsWhenALateRoundMayFollow(t *testing.T) {
	initial, reaudit := taskv1.AnchorPanelRoundKindV1_ANCHOR_PANEL_ROUND_KIND_V1_INITIAL, taskv1.AnchorPanelRoundKindV1_ANCHOR_PANEL_ROUND_KIND_V1_REAUDIT
	closed := &taskv1.AnchorPanelRoundState{PanelRound: 2, Kind: initial, OpenHeight: 100, AssignmentHeight: 110, ClosedHeight: 172, Members: []string{"a", "b", "c"}}
	audit := func(selected bool, result uint64, rounds ...*taskv1.AnchorPanelRoundState) *taskv1.AnchorAuditState {
		return &taskv1.AnchorAuditState{AuditMode: AnchorAuditModePanel, Selected: selected, ResultHeight: result,
			PanelRound: rounds[len(rounds)-1].GetPanelRound(), PanelRounds: rounds}
	}
	for name, tc := range map[string]struct {
		audit *taskv1.AnchorAuditState
		want  bool
	}{
		"panel round voting": {audit(true, 0, &taskv1.AnchorPanelRoundState{PanelRound: 2, Kind: initial, OpenHeight: 100, AssignmentHeight: 110,
			VoteDeadlineHeight: 170, Members: []string{"a", "b", "c"}}), true},
		"panel round collecting": {audit(true, 0, &taskv1.AnchorPanelRoundState{PanelRound: 2, Kind: initial, OpenHeight: 100}), true},
		"panel round closed":     {audit(true, 0, closed), false},
		"final":                  {audit(true, 180, &taskv1.AnchorPanelRoundState{PanelRound: 2, Kind: initial, OpenHeight: 100, AssignmentHeight: 110}), false},
		"late round voting": {audit(true, 0, closed, &taskv1.AnchorPanelRoundState{PanelRound: 3, Kind: initial, Attempt: 1, OpenHeight: 300,
			AssignmentHeight: 310, Members: []string{"d", "e", "f"}}), false},
		"challenge round voting": {audit(true, 0, closed, &taskv1.AnchorPanelRoundState{PanelRound: 3, Kind: reaudit, OpenHeight: 300,
			AssignmentHeight: 310, Members: []string{"d", "e", "f"}}), false},
	} {
		panel := anchorPanelOf(tc.audit)
		if panel.LateRoundMayFollow != tc.want {
			t.Errorf("%s: LateRoundMayFollow = %v, want %v", name, panel.LateRoundMayFollow, tc.want)
		}
		if panel.RoundExpected && panel.LateRoundMayFollow {
			t.Errorf("%s: a round cannot be both expected now and only possible after the open one", name)
		}
	}
}

// The chain's commit and result queries refuse a round above 2 that is not a panel round recorded
// in the task's audit row; that refusal is told apart from an outage.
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

// A window the chain has not generated yet is told apart from a missing window and from an outage.
func TestVerifierWindowQueryError(t *testing.T) {
	early := connect.NewError(connect.CodeFailedPrecondition, errors.New("verifier candidate window is not materialized"))
	if err := verifierWindowQueryError(early); !errors.Is(err, ErrVerifierWindowNotReady) || errors.Is(err, ErrNotFound) {
		t.Fatalf("not generated yet: %v", err)
	}
	missing := connect.NewError(connect.CodeNotFound, errors.New("not found"))
	if err := verifierWindowQueryError(missing); !errors.Is(err, ErrNotFound) || errors.Is(err, ErrVerifierWindowNotReady) {
		t.Fatalf("missing: %v", err)
	}
	down := connect.NewError(connect.CodeUnavailable, errors.New("connection refused"))
	if err := verifierWindowQueryError(down); errors.Is(err, ErrNotFound) || errors.Is(err, ErrVerifierWindowNotReady) {
		t.Fatalf("outage: %v", err)
	}
}
