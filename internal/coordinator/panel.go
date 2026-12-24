package coordinator

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"time"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/types"
)

// Verifier panel rounds of an anchor audit.
//
// A task verified by the anchor audit alone owns verify round 1 with no Verifier. When the chain
// audits such a task by a Verifier panel (anchor_audit_mode 2), three Verifiers check the Worker's
// proof and vote: the logprob verification flow with Verifiers. Every panel is one more verify
// round of the task. There are at most three: the panel round (round 2), one round after a late
// submission, and one challenge round opened by MsgOpenChallengeRound, numbered in the order the
// chain opens them. The chain never re-assigns a panel by itself: a round without a decision ends
// the audit.
//
// For a panel round this Builder does what it does for round 1 of an ordinary task:
//   - hand-raise: send OPEN_VERIFY, collect VerifierHandraiseV1 and propose them, with
//     verify_round = the panel round (this file);
//   - commit and result: relay the members' VerifyCommitV1 and ResultReceiptV3 through the relay
//     of round 1 (taskFSM.relayVerifyCommit / relayVerifyResult). Only who may send differs: the
//     drawn members of that round, read from the audit row (verifyRelayPreconditionsLocked).
//
// Differences from round 1 in the hand-raise stage:
//   - the trigger is the audit row (a round that is open and not drawn yet), not the receipt.
//     The chain puts no event on the task stream when the Worker's proof opens the panel round
//     or the round after a late submission, so while the audit row says the Worker can still
//     open one (chaincli.AnchorPanel.RoundExpected) the row is read at every new block
//     (pollPanelRounds), at most panelPollsPerBlock rows a block. So it is while the panel
//     round is drawn and voting (chaincli.AnchorPanel.LateRoundMayFollow): the chain announces
//     neither that the round ended for unavailable material nor when it will, and from then on
//     the Worker's late submission can open the next round. The challenge round is
//     announced on the task stream and found by the reconciliation that event starts. Every
//     periodic reconciliation reads the row as well;
//   - once the round's window heights are read, proposals are driven by the block height
//     (onHeightPanelProposalLocked) with no further chain read: hand-raises not on chain yet
//     are proposed at every height the window allows, since only a Task Builder can put them
//     there;
//   - nothing is fetched from this Builder by a panel member (the audit material comes from the
//     Worker's store), so OPEN_VERIFY does not wait for this Builder's data-ready;
//   - the Worker of the task and the members of earlier panels of the task are never proposed;
//   - who may serve is the chain's rule (the audit capability); a Cortex without it does not
//     hand-raise, and the chain refuses one that does.
//
// The first panel round of an audit (kind INITIAL, attempt 0) is not closed when it cannot form a
// panel: while it stays open and undrawn the chain drops the failed candidate window and freezes a
// new one for the same verify round, one challenge.handraise_window_blocks later, until a formation
// deadline. Either the round is open with no window for a while (too few eligible operators; the
// window is read at every block until it appears, as for any round just opened), or a window formed
// and its draw failed (too few hand-raises, the beacon, a reservation): the chain then drops it at
// its selection height and later freezes another with new heights. For such a round this Builder
// keeps reading the window once the known one's hand-raise close has passed while the row still
// says the round is collecting (panelWindowStaleLocked), and when it finds a window with another
// window randomness height it starts the round's collection over: the hand-raises, proposals and
// exclusions of the dropped window are forgotten and OPEN_VERIFY goes out again, so the Cortex nodes
// hand-raise for the new window (followRefrozenWindowLocked).
//
// The hand-raise state is kept in memory only: after a restart the first reconciliation of the
// task finds the open round again and OPEN_VERIFY is sent again, which makes the Cortex nodes
// hand-raise again.
//
// What this Builder sees of a verdict: nothing before the reveal. A commit carries commit_hash,
// which hides the verdict behind the member's 32-byte salt; the verdict arrives only in the
// member's result, which the member sends in the reveal phase. The result is relayed as received:
// proof_verdict is not read, checked or changed here.

// panelUnsupportedRetryEvery is how long a chain that answered that it does not serve the anchor
// audit query is left alone before it is asked again. The answer is a property of the chain's
// software, which an upgrade changes under a running Builder; one read per interval finds that
// out without a read per task at every reconciliation.
const panelUnsupportedRetryEvery = 5 * time.Minute

// panelPollsPerBlock bounds the audit rows read at one new block for tasks waiting for their
// Worker's proof to open a panel round. With more such tasks than this they take turns, the least
// recently read first: the reads of a block stay bounded and the delay grows instead.
const panelPollsPerBlock = 16

// panelOpenRoundPollsPerBlock bounds, apart from panelPollsPerBlock, the tasks read at one new
// block because a round is open here whose window or OPEN_VERIFY is still missing. The chain
// serves the window only once it is generated, a block or more after the round opens, and then
// accepts proposals for as little as one block, so such a task cannot wait its turn behind the
// tasks that only watch for a round. It is in that state for the few blocks until the window is
// generated; many are at once only when the window query or the signing of OPEN_VERIFY fails for
// every round, which is what the bound is for. A task read this way costs the audit row and the
// window, so a block reads at most 2*panelOpenRoundPollsPerBlock + panelPollsPerBlock rows.
const panelOpenRoundPollsPerBlock = 32

// panelQueryWarnEvery spaces out the warning about a failed read of an audit row: with the row read
// at every block for the tasks that wait for a panel round, an outage would otherwise warn at every
// block and for every task.
const panelQueryWarnEvery = time.Minute

// panelProposalRetryMaxBlocks caps the pause, in blocks, between two attempts of the height hook
// to propose the same hand-raises after the chain refused them. The pause starts at one block and
// doubles.
const panelProposalRetryMaxBlocks = 8

// AnchorPanelQuerier is the chain read a Coordinator needs for panel rounds.
type AnchorPanelQuerier interface {
	QueryAnchorPanel(ctx context.Context, taskID string) (chaincli.AnchorPanel, error)
}

// panelRoundState is this Builder's hand-raise collection for one panel round.
type panelRoundState struct {
	round       uint32
	kind        uint32
	window      chaincli.VerifierWindow
	windowKnown bool
	published   bool
	closed      bool
	handraises  map[string]*taskv1.VerifierHandraiseV1
	proposed    map[string]bool
	excluded    map[string]struct{}
	// barred are operators this Builder does not propose: the Worker and earlier panel members.
	barred map[string]bool
	// refusals counts the proposals refused in a row; the height hook does not try again before
	// retryHeight, except for the last height of the window.
	refusals    uint
	retryHeight uint64
	// refreezable is set for the first panel round of the audit (kind INITIAL, attempt 0): the only
	// round whose window the chain freezes again when it cannot form a panel.
	refreezable bool
}

// anchorPanelKindInitial is AnchorPanelRoundKindV1 INITIAL: the panel round and the round after a
// late submission (attempt 0 and 1).
const anchorPanelKindInitial = uint32(taskv1.AnchorPanelRoundKindV1_ANCHOR_PANEL_ROUND_KIND_V1_INITIAL)

// refreezableRound reports whether the open round of p is the audit's first panel round (kind
// INITIAL, attempt 0), whose window the chain freezes again while it cannot form a panel. The
// attempt is read from the row's entry for the round; a row that lists no entry for it counts as
// attempt 0 only when it lists no earlier round either.
func refreezableRound(p chaincli.AnchorPanel) bool {
	if p.Kind != anchorPanelKindInitial {
		return false
	}
	earlier := false
	for _, r := range p.Rounds {
		if r.Round == p.Round {
			return r.Kind == anchorPanelKindInitial && r.Attempt == 0
		}
		earlier = earlier || r.Round < p.Round
	}
	return !earlier
}

// needsPanelRound reports whether reconciliation should read the task's panel state: only for a
// task the chain verifies by the anchor audit alone, while it is not terminal.
func (f *taskFSM) needsPanelRound() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.terminal && f.state == types.Verifying && f.anchorOnlyRound
}

// setPanelRound applies the chain's panel state. It returns the verify round whose messages are to
// be retired from the Cortex link (a round that is no longer collecting), or zero.
func (f *taskFSM) setPanelRound(p chaincli.AnchorPanel) (retire uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Read at every block: while the Worker's submission can open a round, up to the height the
	// chain accepts it at, and while a round is open that a late round may follow, for as long
	// as it is open (the row does not tell when it closes).
	f.panelExpect, f.panelExpectUntil = p.RoundExpected || p.LateRoundMayFollow, 0
	if p.RoundExpected {
		f.panelExpectUntil = p.RoundExpectedUntil
	}
	f.panelRounds = nil
	if p.AuditMode == chaincli.AnchorAuditModePanel && len(p.Rounds) > 0 {
		f.panelRounds = make(map[uint32]chaincli.AnchorPanelRound, len(p.Rounds))
		for _, round := range p.Rounds {
			f.panelRounds[round.Round] = round
		}
	}
	collecting := p.AuditMode == chaincli.AnchorAuditModePanel && p.Round >= 2 && p.Collecting
	if f.panel != nil && (!collecting || p.Round != f.panel.round) {
		// Rounds only go up: the round this Builder collected for is drawn, closed or replaced.
		retire = f.panel.round
		f.panelRetired = f.panel.round
		f.log.Info("panel round left the hand-raise stage", "task_id", f.taskID, "panel_round", f.panel.round,
			"handraises", len(f.panel.handraises), "proposed", len(f.panel.proposed))
		f.panel = nil
	}
	if f.panel != nil && collecting {
		f.panel.refreezable = refreezableRound(p)
	}
	if !collecting || f.panel != nil || p.Round <= f.panelRetired {
		return retire
	}
	barred := map[string]bool{}
	if f.winner != "" {
		barred[f.winner] = true
	}
	for _, member := range p.PriorMembers {
		barred[member] = true
	}
	f.panel = &panelRoundState{
		round: p.Round, kind: p.Kind, barred: barred, refreezable: refreezableRound(p),
		handraises: map[string]*taskv1.VerifierHandraiseV1{}, proposed: map[string]bool{}, excluded: map[string]struct{}{},
	}
	f.log.Info("panel round open: collecting Verifier hand-raises", "task_id", f.taskID,
		"panel_round", p.Round, "kind", p.Kind, "open_height", p.OpenHeight)
	return retire
}

// panelRelayScopeLocked decides whether verifier may have its commit or result of verify round
// round (>= 2) relayed: the round must be a drawn panel round of this task's audit and verifier one
// of its members. A round this Builder has not seen drawn is types.ErrUnavailable: the member
// learns of the draw from the chain and this Builder's read may be behind, so the member tries
// again. Caller must hold the lock.
func (f *taskFSM) panelRelayScopeLocked(round uint32, verifier string) error {
	if len(f.verifiers) > 0 {
		// A task with Verifiers on round 1: this Builder relays round 1 only.
		return fmt.Errorf("%w: verify_round must be %d", types.ErrInvalidArgument, nodecontract.SupportedVerifyRoundV1)
	}
	panel, known := f.panelRounds[round]
	switch {
	case !f.anchorOnlyRound || !known || !panel.Drawn():
		return fmt.Errorf("%w: verify round %d is not a drawn Verifier panel round of this task at this Builder's last chain read",
			types.ErrUnavailable, round)
	case !panel.Member(verifier):
		return fmt.Errorf("%w: verifier is not a member of panel round %d of this task", types.ErrUnauthorized, round)
	}
	return nil
}

// panelMemberKnown reports whether verifier is a drawn member of panel round round at this
// Builder's last chain read.
func (f *taskFSM) panelMemberKnown(round uint32, verifier string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	panel, known := f.panelRounds[round]
	return known && panel.Drawn() && panel.Member(verifier)
}

// panelResultDeadlineLocked is the last height a result of panel round round can be accepted at;
// zero when unknown. Caller must hold the lock.
func (f *taskFSM) panelResultDeadlineLocked(round uint32) uint64 {
	return f.panelRounds[round].VoteDeadlineHeight
}

// refreshPanelForRelay reads the task's panel state now when a commit or result names a panel
// round whose membership this Builder has not read yet: the draw may be newer than the last
// reconciliation.
func (c *Coordinator) refreshPanelForRelay(fsm *taskFSM, round uint32, verifier string) {
	if uint64(round) == nodecontract.SupportedVerifyRoundV1 || fsm.panelMemberKnown(round, verifier) {
		return
	}
	c.fillPanelRound(fsm)
}

// panelWindowRound is the round whose Verifier window reconciliation should read, or zero.
// refreezable tells that the chain may freeze a window of that round again, so a read that finds
// none is expected, not a failure.
func (f *taskFSM) panelWindowRound() (round uint32, refreezable bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.panel == nil {
		return 0, false
	}
	if f.panelWindowStaleLocked(f.observedHeight) {
		return f.panel.round, true
	}
	if f.panel.closed || (f.panel.windowKnown && f.panel.window.Ready) {
		return 0, false
	}
	return f.panel.round, f.panel.refreezable
}

// panelWindowStaleLocked reports whether the known window of the open round may have been replaced:
// the round is the audit's first (refreezable), the row still says it is collecting (the panel is
// dropped otherwise), and height is past the known window's hand-raise close, after which that
// window can no longer gather hand-raises. Caller must hold the lock, with a panel round open.
func (f *taskFSM) panelWindowStaleLocked(height uint64) bool {
	p := f.panel
	return p.refreezable && p.windowKnown && height > p.window.HandraiseCloseHeight
}

// setPanelWindow records the window read for the open round. It reports whether the window is a
// new one the chain froze for the round after dropping the one known here (another window
// randomness height): the round's collection then starts over (followRefrozenWindowLocked).
func (f *taskFSM) setPanelWindow(round uint32, window chaincli.VerifierWindow) (refrozen bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.panel == nil || f.panel.round != round {
		return false
	}
	p := f.panel
	refrozen = p.refreezable && p.windowKnown && window.WindowRandomnessHeight != p.window.WindowRandomnessHeight
	if refrozen {
		f.followRefrozenWindowLocked(window)
	}
	p.window, p.windowKnown = window, true
	return refrozen
}

// followRefrozenWindowLocked starts the open round's collection over for a new window of the same
// round: the hand-raises, proposals, exclusions and refusals of the dropped window are forgotten,
// the round is open for proposals again, and OPEN_VERIFY is to be sent again. Caller must hold the
// lock.
func (f *taskFSM) followRefrozenWindowLocked(window chaincli.VerifierWindow) {
	p := f.panel
	f.log.Info("panel round window frozen again: collecting Verifier hand-raises for the new window", "task_id", f.taskID,
		"panel_round", p.round, "old_window_randomness_height", p.window.WindowRandomnessHeight,
		"new_window_randomness_height", window.WindowRandomnessHeight, "dropped_handraises", len(p.handraises),
		"dropped_proposed", len(p.proposed))
	p.handraises = map[string]*taskv1.VerifierHandraiseV1{}
	p.proposed = map[string]bool{}
	p.excluded = map[string]struct{}{}
	p.refusals, p.retryHeight = 0, 0
	p.published, p.closed = false, false
}

// advancePanelRound sends OPEN_VERIFY for the open panel round (once) and proposes the hand-raises
// collected so far. Every read of the task's audit row reaches here; between reads the block
// height drives the proposals (onHeightPanelProposalLocked).
func (f *taskFSM) advancePanelRound() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.publishPanelOpenVerifyLocked()
	f.submitPanelProposalLocked()
}

// panelOpenVerifyPayloadLocked is the round's OPEN_VERIFY; nil while the accepted receipt hashes
// are not known. Caller must hold the lock.
func (f *taskFSM) panelOpenVerifyPayloadLocked() *nexusv1.OpenVerifyV1 {
	outputHash, receiptHash := f.acceptedReceiptHashesLocked()
	taskID, taskHash := f.taskIDBytes(), f.taskHashBytes()
	modelID, err := hex.DecodeString(f.modelID)
	if len(outputHash) == 0 || len(receiptHash) == 0 || f.winner == "" ||
		taskID == nil || taskHash == nil || err != nil || len(modelID) != hash32Len {
		return nil
	}
	return &nexusv1.OpenVerifyV1{
		TaskId:                taskID,
		TaskHash:              taskHash,
		ModelId:               modelID,
		ProfileVersion:        f.profileVersion,
		InferReceiptHash:      append([]byte(nil), receiptHash...),
		OutputHash:            append([]byte(nil), outputHash...),
		WorkerOperatorAddress: f.winner,
		VerifyRound:           f.panel.round,
	}
}

func (f *taskFSM) publishPanelOpenVerifyLocked() {
	if f.panel == nil || f.panel.published || f.panel.closed || f.terminal {
		return
	}
	payload := f.panelOpenVerifyPayloadLocked()
	if payload == nil {
		f.log.Debug("panel OPEN_VERIFY deferred: the accepted receipt is not known yet", "task_id", f.taskID,
			"panel_round", f.panel.round)
		return
	}
	ctx := context.Background()
	if err := f.messages.signOpenVerify(ctx, payload, f.recordHeight); err != nil {
		f.log.Warn("panel OPEN_VERIFY not sent: it cannot be signed", "task_id", f.taskID, "panel_round", f.panel.round, "err", err)
		return
	}
	frame := &nexusv1.DispatchStreamFrameV1{Message: &nexusv1.DispatchStreamFrameV1_OpenVerify{OpenVerify: payload}}
	if err := f.messages.broadcast(ctx, frame); err != nil {
		f.log.Warn("panel OPEN_VERIFY broadcast failed", "task_id", f.taskID, "panel_round", f.panel.round, "err", err)
		return
	}
	f.panel.published = true
	f.log.Info("panel OPEN_VERIFY sent", "task_id", f.taskID, "panel_round", f.panel.round)
}

// onPanelHandraiseLocked takes a hand-raise for the open panel round. Caller must hold the lock
// and has matched the task id and the round.
func (f *taskFSM) onPanelHandraiseLocked(hr *taskv1.VerifierHandraiseV1) {
	candidate := hr.GetMember().GetOperatorAddress()
	switch {
	case f.terminal || f.state != types.Verifying || f.panel.closed:
		return
	case f.panel.barred[candidate]:
		f.log.Warn("drop panel handraise from the task's Worker or a member of an earlier panel of the task",
			"task_id", f.taskID, "panel_round", f.panel.round, "candidate", candidate)
		return
	case !f.validVerifierHandraiseRound(hr, uint64(f.panel.round)):
		return
	}
	f.panel.handraises[candidate] = hr
	f.log.Info("panel handraise accepted", "task_id", f.taskID, "panel_round", f.panel.round,
		"candidate", candidate, "count", len(f.panel.handraises))
	// A full panel's worth goes out at once; fewer wait for the next height, which batches what
	// arrives within a block. At the last height there is no next one to wait for.
	if len(f.pendingPanelHandraisesLocked()) >= selectedVerifierCount || f.panelLastProposalHeightLocked() {
		f.submitPanelProposalLocked()
	}
}

// panelLastProposalHeightLocked reports whether a proposal sent now would execute at the last
// height the chain accepts one for the open panel round, or later: one sent after the next block
// is too late. Caller must hold the lock, with a panel round open.
func (f *taskFSM) panelLastProposalHeightLocked() bool {
	p := f.panel
	return p.windowKnown && f.observedHeight > 0 && f.observedHeight+1 >= p.window.BuilderProposalCloseHeight
}

func (f *taskFSM) pendingPanelHandraisesLocked() []*taskv1.VerifierHandraiseV1 {
	pending := make([]*taskv1.VerifierHandraiseV1, 0, len(f.panel.handraises))
	for operator, hr := range f.panel.handraises {
		if _, excluded := f.panel.excluded[operator]; !excluded && !f.panel.proposed[operator] {
			pending = append(pending, hr)
		}
	}
	sort.Slice(pending, func(i, j int) bool {
		return pending[i].GetMember().GetSlot() < pending[j].GetMember().GetSlot()
	})
	return pending
}

// submitPanelProposalLocked proposes the hand-raises not yet on chain. Each proposal carries only
// new ones, as for round 1. Caller must hold the lock.
func (f *taskFSM) submitPanelProposalLocked() {
	if f.panel == nil || f.panel.closed || f.terminal || f.submit == nil {
		return
	}
	pending := f.pendingPanelHandraisesLocked()
	if len(pending) == 0 {
		return
	}
	set := f.assignedSet
	if len(set) == 0 {
		set = f.builderSet
	}
	if !f.inProposalGroup(set) {
		return
	}
	if !f.panel.windowKnown {
		// The window is not read yet (the round was just found, or the read failed). Its heights
		// decide whether the chain can accept a proposal, and without them it normally refuses
		// one. The row is read at every block until the window is (panelPollDue), and the read
		// that succeeds proposes at once (fillPanelRound).
		return
	}
	if p := f.panel; f.observedHeight > 0 {
		next := f.observedHeight + 1
		switch {
		case next > p.window.BuilderProposalCloseHeight:
			p.closed = true
			f.log.Info("panel proposal window closed for this Builder", "task_id", f.taskID, "panel_round", p.round,
				"builder_proposal_close_height", p.window.BuilderProposalCloseHeight, "pending_handraises", len(pending))
			return
		case p.window.Ready && next < p.window.GeneratedHeight:
			return
		case !p.window.Ready && next <= p.window.WindowRandomnessHeight:
			return // the beacon cannot have arrived: the chain would refuse
		}
	}
	tx := chaincli.OpenVerifyTx{
		BuilderOperatorAddress: f.self, SessionID: f.sessionID, TaskID: f.taskID, WorkerOperatorAddress: f.winner,
		VerifierHandraises: pending, Submitter: submitterAddress(f.submit, f.self),
	}
	result, err := f.submit.SubmitVerifierHandraises(context.Background(), tx)
	for _, ex := range result.Excluded {
		f.panel.excluded[ex.Operator] = struct{}{}
	}
	if err != nil && result.NoNewMember {
		// The chain refused the proposal, in simulation, because none of its hand-raises adds a
		// member. The usual cause is that another Builder of the group, which gets the same
		// hand-raises, has them on chain already; the chain words it the same way when the
		// hand-raises are not applicable to this round or the union is at its cap, and then none
		// of them is on chain. Nothing was broadcast. In every case asking again gets the same
		// answer, so they are not proposed again; a hand-raise that arrives later is proposed on
		// its own.
		for _, hr := range pending {
			f.panel.proposed[hr.GetMember().GetOperatorAddress()] = true
		}
		f.panel.refusals, f.panel.retryHeight = 0, 0
		f.log.Info("the chain takes none of these panel hand-raises (recorded already, not applicable to this round, or the union is full); not proposed again", "task_id", f.taskID,
			"panel_round", f.panel.round, "handraises", len(pending), "proposed_total", len(f.panel.proposed))
		return
	}
	if err != nil {
		p := f.panel
		pause := uint64(panelProposalRetryMaxBlocks)
		if p.refusals < 3 {
			pause = 1 << p.refusals
		}
		p.refusals++
		p.retryHeight = f.observedHeight + pause
		f.log.Warn("submit panel MsgSubmitVerifierHandraises failed; will retry at a later height",
			"task_id", f.taskID, "panel_round", p.round, "handraises", len(pending), "retry_height", p.retryHeight, "err", err)
		return
	}
	f.panel.refusals, f.panel.retryHeight = 0, 0
	for _, hr := range pending {
		operator := hr.GetMember().GetOperatorAddress()
		if _, excluded := f.panel.excluded[operator]; !excluded {
			f.panel.proposed[operator] = true
		}
	}
	f.log.Info("panel MsgSubmitVerifierHandraises submitted", "task_id", f.taskID, "panel_round", f.panel.round,
		"handraises", len(pending)-len(result.Excluded), "excluded", len(result.Excluded), "proposed_total", len(f.panel.proposed))
}

// onHeightPanelProposalLocked proposes, at a new height, the hand-raises of the open panel round
// that are not on chain yet. Only a Task Builder can put a panel hand-raise on chain, so nothing is
// held back for a batch: whatever arrived since the last height goes out as one proposal, and the
// window heights read with the round decide when (submitPanelProposalLocked). No chain is read.
// After a refusal the next attempt waits (panelProposalRetryMaxBlocks), except that the last height
// a proposal can be sent at is always tried. Caller must hold the lock.
func (f *taskFSM) onHeightPanelProposalLocked() {
	p := f.panel
	if p == nil || p.closed || f.terminal || f.state != types.Verifying {
		return
	}
	if f.observedHeight < p.retryHeight && !f.panelLastProposalHeightLocked() {
		return
	}
	f.submitPanelProposalLocked()
}

// panelPollDue reports whether the task's audit row should be read at height without waiting for
// a reconciliation, and the height it was last read at for that reason. It is due while the
// Worker's proof can still open a panel round (one more block than the chain accepts the proof
// for, in which the chain records what the missed deadline leads to), while a drawn round is open
// that a late round may follow, and while a round is open here whose window heights or OPEN_VERIFY
// are still missing.
//
// openRound tells the last case apart: such a task is read before the others and under a bound of
// its own (panelOpenRoundPollsPerBlock).
func (f *taskFSM) panelPollDue(height uint64) (due, openRound bool, polled uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.terminal || f.state != types.Verifying || !f.anchorOnlyRound {
		return false, false, 0
	}
	switch {
	case f.panel != nil:
		due = !f.panel.closed && (!f.panel.windowKnown || !f.panel.published) ||
			f.panelWindowStaleLocked(max(height, f.observedHeight))
		openRound = due
	case f.panelExpect:
		due = f.panelExpectUntil == 0 || height <= f.panelExpectUntil+1
	}
	return due, openRound, f.panelPolledHeight
}

func (f *taskFSM) notePanelPolled(height uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.panelPolledHeight = height
}

func (f *taskFSM) clearPanelExpectation() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.panelExpect, f.panelExpectUntil = false, 0
}

// requestPanelPoll starts, at a new block, the audit row reads of the tasks that are due
// (panelPollDue). It runs beside the reconcile worker, not through its queue, so a long
// reconciliation does not delay it. One poll runs at a time; blocks that arrive while it reads
// make it read once more when it ends, so slow reads fold several blocks into one further poll
// and never leave the latest block unread.
func (c *Coordinator) requestPanelPoll(height uint64) {
	if c.panels == nil || c.now().UnixNano() < c.panelsUnsupportedUntil.Load() {
		return
	}
	c.mu.RLock()
	tasks := make([]*taskFSM, 0, len(c.tasks))
	for _, fsm := range c.tasks {
		tasks = append(tasks, fsm)
	}
	c.mu.RUnlock()
	wanted := false
	for _, fsm := range tasks {
		if due, _, _ := fsm.panelPollDue(height); due {
			wanted = true
			break
		}
	}
	if !wanted {
		return
	}
	if !c.panelPolling.CompareAndSwap(false, true) {
		// The reads of an earlier block are still running: have them run once more when they
		// end, for what this block changed. They may be ending right now, hence the second try.
		c.panelPollAgain.Store(true)
		if !c.panelPolling.CompareAndSwap(false, true) {
			return
		}
	}
	if !c.beginCallback() {
		c.panelPolling.Store(false)
		return
	}
	go func() {
		defer c.callbackWG.Done()
		for {
			c.panelPollAgain.Store(false)
			c.pollPanelRounds()
			c.panelPolling.Store(false)
			if !c.panelPollAgain.Load() || !c.panelPolling.CompareAndSwap(false, true) {
				return
			}
		}
	}()
}

// pollPanelRounds reads the audit row of the tasks that are due at the current height: first those
// with a round open here whose window or OPEN_VERIFY is missing, at most
// panelOpenRoundPollsPerBlock of them, then at most panelPollsPerBlock of the others; within each
// the least recently read first.
func (c *Coordinator) pollPanelRounds() {
	height, _ := c.currentChainHeight()
	c.mu.RLock()
	tasks := make([]*taskFSM, 0, len(c.tasks))
	for _, fsm := range c.tasks {
		tasks = append(tasks, fsm)
	}
	c.mu.RUnlock()
	type duePoll struct {
		fsm    *taskFSM
		polled uint64
	}
	var openRounds, waiting []duePoll
	for _, fsm := range tasks {
		switch ok, openRound, polled := fsm.panelPollDue(height); {
		case ok && openRound:
			openRounds = append(openRounds, duePoll{fsm: fsm, polled: polled})
		case ok:
			waiting = append(waiting, duePoll{fsm: fsm, polled: polled})
		}
	}
	for _, turn := range []struct {
		due   []duePoll
		limit int
	}{{openRounds, panelOpenRoundPollsPerBlock}, {waiting, panelPollsPerBlock}} {
		due := turn.due
		sort.Slice(due, func(i, j int) bool {
			if due[i].polled != due[j].polled {
				return due[i].polled < due[j].polled
			}
			return due[i].fsm.taskID < due[j].fsm.taskID
		})
		if len(due) > turn.limit {
			due = due[:turn.limit]
		}
		for _, poll := range due {
			poll.fsm.notePanelPolled(height)
			c.fillPanelRound(poll.fsm)
		}
	}
}

// fillPanelRound reads the panel state of a task verified by the anchor audit alone and drives the
// hand-raise collection of its open round. On a chain without panels it does nothing.
func (c *Coordinator) fillPanelRound(fsm *taskFSM) {
	if !fsm.needsPanelRound() {
		// Settled, failed or closed: no hand-raise is of use any more, whatever the audit row says.
		c.dropPanelRound(fsm)
		return
	}
	if c.panels == nil || c.now().UnixNano() < c.panelsUnsupportedUntil.Load() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), reconcileQueryTimeout)
	panel, err := c.panels.QueryAnchorPanel(ctx, fsm.taskID)
	cancel()
	switch {
	case errors.Is(err, chaincli.ErrAnchorPanelUnsupported):
		c.panelsUnsupportedUntil.Store(c.now().Add(panelUnsupportedRetryEvery).UnixNano())
		return
	case errors.Is(err, chaincli.ErrNotFound):
		fsm.clearPanelExpectation()
		return // no audit row, no panel
	case err != nil:
		if suppressed, ok := c.panelQueryWarn.Allow(c.now()); ok {
			c.log.Warn("anchor panel query failed; the task's Verifier panel round is not served until it answers",
				"task_id", fsm.taskID, "suppressed", suppressed, "err", err)
		}
		return
	}
	if retire := fsm.setPanelRound(panel); retire != 0 {
		c.retirePanelMessages(fsm.taskID, retire)
	}
	if round, refreezable := fsm.panelWindowRound(); round != 0 && c.verifierWindows != nil {
		ctx, cancel := context.WithTimeout(context.Background(), reconcileQueryTimeout)
		window, err := c.verifierWindows.QueryVerifierCandidateWindow(ctx, fsm.taskID, round)
		cancel()
		switch {
		case err == nil:
			if fsm.setPanelWindow(round, window) {
				// The Cortex link gives a retained OPEN_VERIFY only once per stream: retire the
				// dropped window's, so the one advancePanelRound sends reaches every node again.
				c.retirePanelMessages(fsm.taskID, round)
			}
		case errors.Is(err, chaincli.ErrVerifierWindowNotReady):
			// The round is open and its window not generated yet: read again at the next block.
		case refreezable && errors.Is(err, chaincli.ErrNotFound):
			// The first panel round has no window now: none frozen yet (too few eligible
			// operators) or the failed one dropped and the next not frozen yet. Read again.
		default:
			if suppressed, ok := c.panelWindowWarn.Allow(c.now()); ok {
				c.log.Warn("panel round window query failed; no hand-raise of the round is proposed until it answers",
					"task_id", fsm.taskID, "panel_round", round, "suppressed", suppressed, "err", err)
			}
		}
	}
	fsm.advancePanelRound()
}

// dropPanelRound ends the hand-raise collection of a task that left Verifying and returns the
// verify round whose messages are to be retired from the Cortex link, or zero when no round was
// open here.
func (f *taskFSM) dropPanelRound() (retire uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.panel == nil {
		return 0
	}
	retire = f.panel.round
	f.panelRetired = retire
	f.panel = nil
	return retire
}

// dropPanelRound retires the OPEN_VERIFY of the panel round the task was collecting for, if any.
// A round is otherwise retired only by a later read of the audit row (setPanelRound), and a task
// that is settled, failed or closed is not read again.
func (c *Coordinator) dropPanelRound(fsm *taskFSM) {
	if retire := fsm.dropPanelRound(); retire != 0 {
		c.retirePanelMessages(fsm.taskID, retire)
	}
}

func (c *Coordinator) retirePanelMessages(taskID string, round uint32) {
	raw, err := hex.DecodeString(taskID)
	if c.cortex == nil || err != nil || len(raw) != hash32Len {
		return
	}
	c.cortex.Retire(raw, round)
}

// panelHandraiseLocked routes a hand-raise to the open panel round when it names that round. It
// reports whether the hand-raise was a panel one (taken or dropped). Caller must hold the lock.
func (f *taskFSM) panelHandraiseLocked(hr *taskv1.VerifierHandraiseV1) bool {
	if f.panel == nil || hr.GetVerifyRound() != f.panel.round || !bytes.Equal(hr.GetTaskId(), f.taskIDBytes()) {
		return false
	}
	f.onPanelHandraiseLocked(hr)
	return true
}

// TaskParticipant reports whether operator works on the task (sessionID, taskID) as this Builder
// last read it: its recorded Worker, or a drawn member of one of its Verifier panel rounds. It
// reads memory only; a task this Builder does not follow is no one's.
func (c *Coordinator) TaskParticipant(sessionID, taskID, operator string) bool {
	if operator == "" {
		return false
	}
	fsm, ok := c.getFSM(sessionID, taskID)
	if !ok {
		return false
	}
	fsm.mu.Lock()
	defer fsm.mu.Unlock()
	if fsm.winner == operator {
		return true
	}
	for _, round := range fsm.panelRounds {
		if round.Drawn() && round.ClosedHeight == 0 && round.Member(operator) {
			return true
		}
	}
	return false
}
