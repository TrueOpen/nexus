package chaincli

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"connectrpc.com/connect"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/nodecontract"
)

// AnchorAuditModePanel is VerificationParamsV1.anchor_audit_mode 2: a selected anchor audit is
// decided by a panel of Verifiers drawn through the ordinary Verifier window.
const AnchorAuditModePanel = 2

// AnchorPanel is what a Builder needs from a task's anchor audit row to collect hand-raises for a
// Verifier panel: whether the task is audited by a panel at all, and the latest panel round.
type AnchorPanel struct {
	// AuditMode is anchor_audit_mode as frozen into the task; only AnchorAuditModePanel has rounds.
	AuditMode uint32
	// Round is the latest panel round opened for the task; zero when none is. It is the verify-round
	// number a hand-raise, commit or result of that round carries: 2 for the panel round of a task
	// whose round 1 selected nobody, then the next number for the one round after a late
	// submission and for the one challenge round, in the order the chain opens them.
	Round uint32
	// Kind is AnchorPanelRoundKindV1 of that round: initial (the panel round and the late round,
	// which differ by attempt) or re-audit (the challenge round). The chain never opens a retry.
	Kind uint32
	// OpenHeight is the height the round's Verifier window was opened at.
	OpenHeight uint64
	// Collecting is true while the round is open and its members are not drawn yet: the only time
	// a hand-raise for it is of use.
	Collecting bool
	// PriorMembers are the operators drawn in earlier rounds of the task. The chain does not draw
	// them again, so a Builder does not propose them.
	PriorMembers []string
	// Rounds are all panel rounds of the task, as the audit row lists them.
	Rounds []AnchorPanelRound
	// RoundExpected is true while the Worker's own submission can still open a panel round: the
	// task is selected for the audit, the verdict is not final, no round is open, and either no
	// round was opened yet or the audit waits for the Worker's one late submission. The chain
	// puts no event on the task stream when the Worker's proof opens that round, so a Builder
	// has to read the row to see it. The challenge round is not expected in this sense: the
	// chain announces it on the task stream.
	RoundExpected bool
	// RoundExpectedUntil is the last height at which that submission is accepted: the proof
	// deadline, or the late deadline while the audit waits for a late submission. Zero when the
	// row does not bound it.
	RoundExpectedUntil uint64
	// LateRoundMayFollow is true while a round is open that can end for unavailable material and
	// be followed by the round of the Worker's one late submission: the panel round itself, not
	// the late round and not the challenge round. The chain closes such a round at a height the
	// row does not tell (the reveal deadline counts from the last commit) and puts no event on
	// the task stream when it does, so a Builder has to read the row to see the audit start
	// waiting for the late submission (RoundExpected).
	LateRoundMayFollow bool
}

// AnchorPanelRound is one panel round of a task's audit: what a Builder needs to relay the commit
// and the result of its members.
type AnchorPanelRound struct {
	Round   uint32
	Kind    uint32
	Attempt uint32
	// AssignmentHeight is the height of the draw; zero while the members are not drawn.
	AssignmentHeight uint64
	// VoteDeadlineHeight is the round's last height: no commit or result is accepted after it.
	VoteDeadlineHeight uint64
	// ClosedHeight is non-zero once the round is closed.
	ClosedHeight uint64
	// Members are the drawn Verifiers, in the chain's order; empty before the draw.
	Members []string
}

// Drawn reports whether the round's members are known.
func (r AnchorPanelRound) Drawn() bool { return r.AssignmentHeight != 0 && len(r.Members) > 0 }

// Member reports whether operator is a drawn member of the round.
func (r AnchorPanelRound) Member(operator string) bool {
	for _, member := range r.Members {
		if member == operator && operator != "" {
			return true
		}
	}
	return false
}

// AnchorPanelQuerier reads a task's panel state.
type AnchorPanelQuerier interface {
	QueryAnchorPanel(ctx context.Context, taskID string) (AnchorPanel, error)
}

// ErrAnchorPanelUnsupported is a chain that does not serve the anchor audit query.
var ErrAnchorPanelUnsupported = errors.New("the chain does not serve the anchor audit query")

// QueryAnchorPanel reads the anchor audit row of a task (task.v1.Query/AnchorAudit) and reduces it
// to its panel state. A task without an audit row returns ErrNotFound.
func (c *client) QueryAnchorPanel(ctx context.Context, taskID string) (AnchorPanel, error) {
	id, err := nodecontract.Hash32Bytes("task_id", taskID)
	if err != nil {
		return AnchorPanel{}, fmt.Errorf("query anchor panel task=%q: task_id is required and canonical", taskID)
	}
	resp, err := c.taskQuery.AnchorAudit(ctx, connect.NewRequest(&taskv1.QueryAnchorAuditRequest{TaskId: id}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeUnimplemented {
			return AnchorPanel{}, ErrAnchorPanelUnsupported
		}
		return AnchorPanel{}, applicationQueryError("anchor audit", err)
	}
	audit := resp.Msg.GetAudit()
	if audit == nil || len(audit.GetTaskId()) == 0 {
		return AnchorPanel{}, ErrNotFound
	}
	if !bytes.Equal(audit.GetTaskId(), id) {
		return AnchorPanel{}, fmt.Errorf("query anchor panel: response key does not match request")
	}
	return anchorPanelOf(audit), nil
}

func anchorPanelOf(audit *taskv1.AnchorAuditState) AnchorPanel {
	panel := AnchorPanel{AuditMode: audit.GetAuditMode(), Round: audit.GetPanelRound()}
	if panel.AuditMode != AnchorAuditModePanel {
		return AnchorPanel{AuditMode: panel.AuditMode}
	}
	panel.RoundExpected, panel.RoundExpectedUntil = anchorPanelRoundExpected(audit)
	panel.LateRoundMayFollow = anchorPanelLateRoundMayFollow(audit)
	if panel.Round == 0 {
		return panel
	}
	seen := map[string]bool{}
	for _, round := range audit.GetPanelRounds() {
		panel.Rounds = append(panel.Rounds, AnchorPanelRound{
			Round: round.GetPanelRound(), Kind: uint32(round.GetKind()), Attempt: round.GetAttempt(),
			AssignmentHeight: round.GetAssignmentHeight(), VoteDeadlineHeight: round.GetVoteDeadlineHeight(),
			ClosedHeight: round.GetClosedHeight(), Members: append([]string(nil), round.GetMembers()...),
		})
		if round.GetPanelRound() == panel.Round {
			panel.Kind = uint32(round.GetKind())
			panel.OpenHeight = round.GetOpenHeight()
			panel.Collecting = round.GetAssignmentHeight() == 0 && round.GetClosedHeight() == 0 &&
				round.GetResult() == taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_UNSPECIFIED
			continue
		}
		for _, member := range round.GetMembers() {
			if member != "" && !seen[member] {
				seen[member] = true
				panel.PriorMembers = append(panel.PriorMembers, member)
			}
		}
	}
	return panel
}

// anchorPanelRoundExpected reports whether the Worker's proof can still open a panel round of a
// panel audit, and the last height at which the chain accepts that proof (zero when unknown).
//
// The chain opens the panel round when it records the Worker's proof, which it accepts up to the
// proof deadline; an audit without a round has therefore not had its proof recorded. After a
// timeout of the Worker (a missed deadline, or a panel that could not obtain the material) the
// audit waits for one late submission until the late deadline, and the late proof opens one more
// round. A closed round with a decision is followed only by the challenge round.
func anchorPanelRoundExpected(audit *taskv1.AnchorAuditState) (bool, uint64) {
	if !audit.GetSelected() || audit.GetResultHeight() != 0 {
		return false, 0
	}
	rounds := audit.GetPanelRounds()
	lateUsed := false
	for _, round := range rounds {
		lateUsed = lateUsed || round.GetAttempt() != 0
	}
	if len(rounds) > 0 && rounds[len(rounds)-1].GetClosedHeight() == 0 {
		return false, 0 // a round is open
	}
	switch audit.GetLateState() {
	case taskv1.AnchorLateStateV1_ANCHOR_LATE_STATE_V1_AWAITING_LATE:
		return !lateUsed, audit.GetLateDeadlineHeight()
	case taskv1.AnchorLateStateV1_ANCHOR_LATE_STATE_V1_UNSPECIFIED:
		return len(rounds) == 0, audit.GetProofDeadlineHeight()
	default:
		return false, 0
	}
}

// anchorPanelLateRoundMayFollow reports whether the audit's open round can still be followed by a
// late round. A round that ends with the threshold of its members unable to obtain the Worker's
// material is the Worker's timeout, and the audit then waits for one late submission; the round
// that submission opens, and the challenge round, end the audit whatever their result.
func anchorPanelLateRoundMayFollow(audit *taskv1.AnchorAuditState) bool {
	rounds := audit.GetPanelRounds()
	if !audit.GetSelected() || audit.GetResultHeight() != 0 || len(rounds) == 0 {
		return false
	}
	for _, round := range rounds {
		if round.GetAttempt() != 0 {
			return false // the one late round was opened
		}
	}
	last := rounds[len(rounds)-1]
	return last.GetClosedHeight() == 0 && last.GetKind() != taskv1.AnchorPanelRoundKindV1_ANCHOR_PANEL_ROUND_KIND_V1_REAUDIT
}
