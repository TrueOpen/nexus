package coordinator

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/types"
)

// Commit and result of a Verifier panel round go through the relay of round 1
// (OnVerifyCommit / OnVerifyResult -> relayVerifyCommit / relayVerifyResult). These tests cover
// what differs: which round and which Verifier is accepted, and a result that carries
// proof_verdict.

// drawnPanel is the audit row once the given rounds are drawn; the last one is the latest round.
func drawnPanel(rounds ...chaincli.AnchorPanelRound) chaincli.AnchorPanel {
	last := rounds[len(rounds)-1]
	panel := chaincli.AnchorPanel{AuditMode: chaincli.AnchorAuditModePanel, Round: last.Round, Kind: last.Kind, Rounds: rounds}
	for _, round := range rounds[:len(rounds)-1] {
		panel.PriorMembers = append(panel.PriorMembers, round.Members...)
	}
	return panel
}

func drawnRound(round, kind uint32, assignment uint64, members ...string) chaincli.AnchorPanelRound {
	return chaincli.AnchorPanelRound{Round: round, Kind: kind, AssignmentHeight: assignment,
		VoteDeadlineHeight: assignment + 60, Members: members}
}

func panelCommit(task, verifier string, round uint32) *taskv1.VerifyCommitV1 {
	commit := testVerifyCommit(task, verifier)
	commit.VerifyRound = round
	return commit
}

// panelResult is the result of a panel round as the Worker service builds it (contract 20.13a):
// the logprob fields carry their empty values, metric_summary is unset, and proof_verdict carries
// the verdict.
func panelResult(task, verifier string, round uint32, verdict taskv1.AnchorVerdictV1) *taskv1.ResultReceiptV3 {
	paramsDigest := sha256.Sum256([]byte("generation-params|" + task))
	salt := sha256.Sum256([]byte("salt|" + task + "|" + verifier))
	valueRoot := sha256.Sum256([]byte("value-root|" + task + "|" + verifier + "|" + verdict.String()))
	zero := make([]byte, 32)
	result := &taskv1.ResultReceiptV3{
		SchemaVersion: nodecontract.ResultReceiptSchemaVersionV3, ChainId: testChainID, TaskId: mustHex32(task),
		VerifyRound: round, VerifierOperatorAddress: verifier, ServiceAuthorizationNonce: 7,
		GenerationParamsDigest: paramsDigest[:], MetricRoot: zero, AggregateProofHash: zero,
		VerifierEvidenceBundleHash: zero, VerifierEvidenceKeyCommitment: zero,
		Salt: salt[:], VerifierValueRoot: valueRoot[:], ExpiryHeight: 1000,
		ServiceSignature: testSignatureBytes64("panel-result-signature", task, verifier),
		ProofVerdict: &taskv1.ProofVerdictResultV1{
			OpeningHash: bytes32(0x33), ProofHash: bytes32(0x44), Verdict: verdict,
		},
	}
	if verdict != taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_UNAVAILABLE {
		result.ProofVerdict.Verdicts = []*taskv1.AnchorPositionVerdictV1{{Position: 5, Verdict: verdict}}
	}
	return result
}

func bytes32(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

func panelMembers(prefix string) []string {
	return []string{testOperator(prefix + "-m1"), testOperator(prefix + "-m2"), testOperator(prefix + "-m3")}
}

// The three drawn members of the panel round have their commits and then their results relayed as
// one batch message each, verbatim; the same message again is idempotent.
func TestPanelRoundCommitAndResultAreRelayed(t *testing.T) {
	p := newPanelFixture(t, "panel-relay")
	members := panelMembers("panel-relay")
	p.panels.set(drawnPanel(drawnRound(2, panelKindInitial, 190, members...)), nil)
	p.reconcile(195)
	ctx := context.Background()

	for i, member := range members {
		commit := panelCommit(p.task, member, 2)
		ack, err := p.c.OnVerifyCommit(ctx, p.session, p.task, commit)
		if err != nil || ack.Idempotent {
			t.Fatalf("commit of member %d: ack %+v, err %v", i, ack, err)
		}
		if got := p.fake.verifyCommits; len(got) != i+1 || !proto.Equal(got[i].Commit, commit) || got[i].Submitter != testBuilderSelf {
			t.Fatalf("commit of member %d was not relayed verbatim by this Builder: %d relayed", i, len(got))
		}
		ack, err = p.c.OnVerifyCommit(ctx, p.session, p.task, proto.Clone(commit).(*taskv1.VerifyCommitV1))
		if err != nil || !ack.Idempotent || len(p.fake.verifyCommits) != i+1 {
			t.Fatalf("the same commit again: ack %+v, err %v, relayed %d", ack, err, len(p.fake.verifyCommits))
		}
	}
	// A different commit from a member that already committed is refused, as for round 1.
	changed := panelCommit(p.task, members[0], 2)
	changed.CommitHash = bytes32(0x99)
	if _, err := p.c.OnVerifyCommit(ctx, p.session, p.task, changed); !errors.Is(err, types.ErrInvalidArgument) {
		t.Fatalf("a different second commit: %v", err)
	}

	verdicts := []taskv1.AnchorVerdictV1{
		taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_PASS,
		taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_REJECT,
		taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_UNAVAILABLE,
	}
	for i, member := range members {
		result := panelResult(p.task, member, 2, verdicts[i])
		sent := proto.Clone(result).(*taskv1.ResultReceiptV3)
		ack, err := p.c.OnVerifyResult(ctx, p.session, p.task, sent)
		if err != nil || ack.Idempotent {
			t.Fatalf("result of member %d: ack %+v, err %v", i, ack, err)
		}
		got := p.fake.verifyResults
		if len(got) != i+1 || !proto.Equal(got[i].Receipt, result) || got[i].Submitter != testBuilderSelf {
			t.Fatalf("result of member %d was not relayed verbatim (proof_verdict included): %d relayed", i, len(got))
		}
		if got[i].Receipt.GetMetricSummary() != nil {
			t.Fatalf("result of member %d: a metric summary was added to a panel result", i)
		}
		ack, err = p.c.OnVerifyResult(ctx, p.session, p.task, proto.Clone(result).(*taskv1.ResultReceiptV3))
		if err != nil || !ack.Idempotent || len(p.fake.verifyResults) != i+1 {
			t.Fatalf("the same result again: ack %+v, err %v, relayed %d", ack, err, len(p.fake.verifyResults))
		}
	}
	// The panel results of an anchor-only task do not make this Builder settle or leave Verifying:
	// the audit decides, and the chain says when the task can be settled.
	assertState(t, p.c, p.session, p.task, types.Verifying)
}

// Who is refused on a panel round: an operator that is not a drawn member (the Worker, a
// stranger, a member of another round), a round the task does not have, and a result without
// proof_verdict. A round 1 result with proof_verdict is refused too.
func TestPanelRoundRelayRefusals(t *testing.T) {
	p := newPanelFixture(t, "panel-refuse")
	members := panelMembers("panel-refuse")
	p.panels.set(drawnPanel(drawnRound(2, panelKindInitial, 190, members...)), nil)
	p.reconcile(195)
	ctx := context.Background()

	for name, operator := range map[string]string{"stranger": testOperator("panel-stranger"), "worker": p.fsm.winner} {
		if _, err := p.c.OnVerifyCommit(ctx, p.session, p.task, panelCommit(p.task, operator, 2)); !errors.Is(err, types.ErrUnauthorized) {
			t.Fatalf("commit from the %s: %v, want unauthorized", name, err)
		}
		result := panelResult(p.task, operator, 2, taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_PASS)
		if _, err := p.c.OnVerifyResult(ctx, p.session, p.task, result); !errors.Is(err, types.ErrUnauthorized) {
			t.Fatalf("result from the %s: %v, want unauthorized", name, err)
		}
	}
	// A round that is not drawn at this Builder's chain read is temporary, never "for good": the
	// member may know of a draw this Builder has not read yet.
	for _, round := range []uint32{3, 4, 9} {
		_, err := p.c.OnVerifyCommit(ctx, p.session, p.task, panelCommit(p.task, members[0], round))
		if !errors.Is(err, types.ErrUnavailable) {
			t.Fatalf("commit for round %d, which the task does not have: %v, want unavailable", round, err)
		}
	}
	if _, err := p.c.OnVerifyCommit(ctx, p.session, p.task, panelCommit(p.task, members[0], 0)); !errors.Is(err, types.ErrInvalidArgument) {
		t.Fatalf("commit without a verify round: %v", err)
	}
	// Round 1 of an anchor-only task has no Verifier.
	if _, err := p.c.OnVerifyCommit(ctx, p.session, p.task, panelCommit(p.task, members[0], 1)); !errors.Is(err, types.ErrUnauthorized) {
		t.Fatalf("commit for the empty round 1: %v", err)
	}
	// A panel result must carry proof_verdict; a logprob result is not one.
	logprob := testVerifyResult(p.task, members[0], [][]byte{[]byte("v")})
	logprob.VerifyRound = 2
	if _, err := p.c.OnVerifyResult(ctx, p.session, p.task, logprob); !errors.Is(err, types.ErrInvalidArgument) {
		t.Fatalf("panel result without proof_verdict: %v", err)
	}
	if n := len(p.fake.verifyCommits) + len(p.fake.verifyResults); n != 0 {
		t.Fatalf("%d refused messages reached the chain", n)
	}
}

// A commit that arrives before this Builder's reconciliation saw the draw makes it read the audit
// row at once; nothing is refused because of the lag.
func TestPanelRoundRelayReadsTheDrawOnDemand(t *testing.T) {
	p := newPanelFixture(t, "panel-ondemand")
	members := panelMembers("panel-ondemand")
	p.panels.set(collecting(2, panelKindInitial), nil)
	p.windows.byRnd[2] = panelWindow(170)
	p.reconcile(180) // the round is open, nobody is drawn
	ctx := context.Background()

	commit := panelCommit(p.task, members[1], 2)
	if _, err := p.c.OnVerifyCommit(ctx, p.session, p.task, commit); !errors.Is(err, types.ErrUnavailable) {
		t.Fatalf("commit before the draw: %v, want unavailable", err)
	}
	// The chain draws; no reconciliation runs here before the member's commit arrives.
	p.panels.set(drawnPanel(drawnRound(2, panelKindInitial, 190, members...)), nil)
	reads := p.panels.reads
	if _, err := p.c.OnVerifyCommit(ctx, p.session, p.task, commit); err != nil {
		t.Fatalf("commit right after the draw: %v", err)
	}
	if p.panels.reads != reads+1 {
		t.Fatalf("the audit row was read %d times for the commit, want once", p.panels.reads-reads)
	}
	// A known member costs no further read.
	result := panelResult(p.task, members[1], 2, taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_PASS)
	if _, err := p.c.OnVerifyResult(ctx, p.session, p.task, result); err != nil {
		t.Fatalf("result of a known member: %v", err)
	}
	if p.panels.reads != reads+1 {
		t.Fatalf("a known member's result caused another read of the audit row")
	}
}

// The round after a late submission and the challenge round are relayed like the panel round,
// each for its own members only; a Verifier keeps separate relay state per round.
func TestPanelLateAndChallengeRoundsAreRelayed(t *testing.T) {
	p := newPanelFixture(t, "panel-rounds-relay")
	first, late, challenge := panelMembers("panel-r2"), panelMembers("panel-r3"), panelMembers("panel-r4")
	round2 := drawnRound(2, panelKindInitial, 190, first...)
	round2.ClosedHeight = 252
	round3 := drawnRound(3, panelKindInitial, 400, late...)
	round3.Attempt, round3.ClosedHeight = 1, 462
	round4 := drawnRound(4, panelKindChallenge, 600, challenge...)
	p.panels.set(drawnPanel(round2, round3, round4), nil)
	p.reconcile(605)
	ctx := context.Background()

	for round, members := range map[uint32][]string{3: late, 4: challenge} {
		for _, member := range members {
			if _, err := p.c.OnVerifyCommit(ctx, p.session, p.task, panelCommit(p.task, member, round)); err != nil {
				t.Fatalf("commit of a member of round %d: %v", round, err)
			}
			result := panelResult(p.task, member, round, taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_REJECT)
			if _, err := p.c.OnVerifyResult(ctx, p.session, p.task, result); err != nil {
				t.Fatalf("result of a member of round %d: %v", round, err)
			}
		}
	}
	if len(p.fake.verifyCommits) != 6 || len(p.fake.verifyResults) != 6 {
		t.Fatalf("relayed %d commits and %d results, want 6 and 6", len(p.fake.verifyCommits), len(p.fake.verifyResults))
	}
	// A member of round 3 is not a member of round 4.
	if _, err := p.c.OnVerifyCommit(ctx, p.session, p.task, panelCommit(p.task, late[0], 4)); !errors.Is(err, types.ErrUnauthorized) {
		t.Fatalf("a member of the late round committing on the challenge round: %v", err)
	}
	for _, tx := range p.fake.verifyResults {
		if tx.Receipt.GetProofVerdict().GetVerdict() != taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_REJECT {
			t.Fatalf("a relayed verdict was changed: %v", tx.Receipt.GetProofVerdict())
		}
	}
}

// A task with Verifiers on round 1 has no panel round here: its round 1 relay is unchanged, a
// message naming another round is refused for good, and its result must not carry proof_verdict.
func TestLogprobRelayIsUnchangedByPanelRounds(t *testing.T) {
	fx := newVerifierProposalFixture(t, "panel-logprob-relay")
	panels := &fakePanels{}
	fx.c.panels = panels
	verifiers := panelMembers("logprob")
	panels.set(drawnPanel(drawnRound(2, panelKindInitial, 190, verifiers...)), nil)
	fx.setHeight(150)
	fx.chainAcceptsReceipt(t, 150)
	fx.c.OnOpenVerifyAccepted(chaincli.OpenVerifyAccepted{
		SessionID: fx.session, TaskID: fx.task, Verifiers: verifiers,
		Deadlines: types.Deadlines{Commit: 300, WorkerReveal: 310, Reveal: 320, Verify: 330}, Height: 200,
	})
	assertState(t, fx.c, fx.session, fx.task, types.Verifying)
	ctx := context.Background()

	if _, err := fx.c.OnVerifyCommit(ctx, fx.session, fx.task, panelCommit(fx.task, verifiers[0], 2)); !errors.Is(err, types.ErrInvalidArgument) {
		t.Fatalf("round 2 commit on a logprob task: %v, want invalid argument", err)
	}
	withVerdict := panelResult(fx.task, verifiers[0], 1, taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_PASS)
	if _, err := fx.c.OnVerifyResult(ctx, fx.session, fx.task, withVerdict); !errors.Is(err, types.ErrInvalidArgument) {
		t.Fatalf("round 1 result with proof_verdict: %v, want invalid argument", err)
	}
	if panels.reads != 0 {
		t.Fatalf("the panel state of a logprob task was read %d times", panels.reads)
	}
	if _, err := fx.c.OnVerifyCommit(ctx, fx.session, fx.task, testVerifyCommit(fx.task, verifiers[0])); err != nil {
		t.Fatalf("round 1 commit: %v", err)
	}
	if _, err := fx.c.OnVerifyResult(ctx, fx.session, fx.task, testVerifyResult(fx.task, verifiers[0], [][]byte{[]byte("v")})); err != nil {
		t.Fatalf("round 1 result: %v", err)
	}
	if len(fx.fake.verifyCommits) != 1 || len(fx.fake.verifyResults) != 1 {
		t.Fatalf("round 1 relayed %d commits and %d results, want 1 and 1", len(fx.fake.verifyCommits), len(fx.fake.verifyResults))
	}
}

// What a Builder holds of a panel member's verdict before the reveal is the commit alone, and the
// commit does not determine the verdict: two members that reach different verdicts send commits of
// the same shape, and a relayed commit carries no field from which the verdict could be read.
func TestPanelCommitCarriesNoVerdict(t *testing.T) {
	p := newPanelFixture(t, "panel-blind")
	members := panelMembers("panel-blind")
	p.panels.set(drawnPanel(drawnRound(2, panelKindInitial, 190, members...)), nil)
	p.reconcile(195)
	ctx := context.Background()
	for _, member := range members {
		if _, err := p.c.OnVerifyCommit(ctx, p.session, p.task, panelCommit(p.task, member, 2)); err != nil {
			t.Fatal(err)
		}
	}
	fields := (&taskv1.VerifyCommitV1{}).ProtoReflect().Descriptor().Fields()
	for i := 0; i < fields.Len(); i++ {
		switch name := string(fields.Get(i).Name()); name {
		case "schema_version", "chain_id", "task_id", "verify_round", "verifier_operator_address",
			"service_authorization_nonce", "commit_hash", "expiry_height", "service_signature":
		default:
			t.Fatalf("VerifyCommitV1 gained field %q: check that it cannot reveal a panel verdict before the reveal", name)
		}
	}
	p.fsm.mu.Lock()
	defer p.fsm.mu.Unlock()
	if len(p.fsm.verifyResults) != 0 || len(p.fsm.pendingResults) != 0 {
		t.Fatalf("this Builder holds a result before any member revealed")
	}
	if len(p.fsm.verifyCommits) != 3 {
		t.Fatalf("stored commits = %d, want 3", len(p.fsm.verifyCommits))
	}
}

// The chain's commit and result queries answer rounds 1 and 2 only. For a later panel round a
// refused transaction is judged by its own result: a refusal for good is reported as such (the
// member then uses its own exit), not turned into an endless "try again".
func TestPanelRoundRefusalWithoutChainLookup(t *testing.T) {
	p := newPanelFixture(t, "panel-nolookup")
	late := panelMembers("panel-nolookup")
	round3 := drawnRound(3, panelKindInitial, 400, late...)
	round3.Attempt = 1
	p.panels.set(drawnPanel(drawnRound(2, panelKindInitial, 190, panelMembers("panel-nolookup-r2")...), round3), nil)
	p.reconcile(405)
	chain := newTxChainFake()
	chain.lookupErr = fmt.Errorf("query verify commit round 3: %w", chaincli.ErrVerifyRoundNotServed)
	p.fsm.mu.Lock()
	p.fsm.confirm = &txConfirm{txs: chain, state: chain, interval: 2 * time.Millisecond, wait: 40 * time.Millisecond}
	p.fsm.mu.Unlock()
	ctx := context.Background()

	// Refused in the block for a reason that never clears (the commit deadline has passed).
	chain.setResult("commit-tx", chaincli.TxResult{Code: 18, Codespace: "task", RawLog: "commit deadline has passed"})
	_, err := p.c.OnVerifyCommit(ctx, p.session, p.task, panelCommit(p.task, late[0], 3))
	if !errors.Is(err, types.ErrInvalidArgument) {
		t.Fatalf("a commit the chain refused for good: %v, want invalid argument", err)
	}
	// Executed: acknowledged without any lookup.
	chain.setResult("commit-tx", chaincli.TxResult{Code: 0})
	if _, err := p.c.OnVerifyCommit(ctx, p.session, p.task, panelCommit(p.task, late[1], 3)); err != nil {
		t.Fatalf("a commit the chain executed: %v", err)
	}
	// A temporary refusal stays temporary.
	chain.setResult("commit-tx", chaincli.TxResult{Code: 32, Codespace: "sdk", RawLog: "account sequence mismatch"})
	_, err = p.c.OnVerifyCommit(ctx, p.session, p.task, panelCommit(p.task, late[2], 3))
	if err == nil || errors.Is(err, types.ErrInvalidArgument) {
		t.Fatalf("a commit refused temporarily: %v, want a temporary error", err)
	}
}

// Relay state of a panel round survives a restart under its own key, next to round 1 state.
func TestPanelRelayKeyKeepsRoundsApart(t *testing.T) {
	const verifier = "trueopen1verifier"
	if verifyRelayKey(1, verifier) != verifier {
		t.Fatalf("round 1 must keep the Verifier address as key: persisted snapshots use it")
	}
	if verifyRelayKey(2, verifier) == verifyRelayKey(3, verifier) || verifyRelayKey(2, verifier) == verifier {
		t.Fatalf("panel rounds must not share a key with each other or with round 1")
	}
}
