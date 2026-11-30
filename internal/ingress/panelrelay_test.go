package ingress

import (
	"bytes"
	"context"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/hash32text"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/types"
)

// A Verifier panel round of an anchor audit uses the commit and result relay of round 1. The
// tests here cover the admission that differs: the verify round, and a result that carries
// proof_verdict in place of the metric summary.

// panelResultReceipt is the result of a panel round as the Worker service sends it: logprob
// fields empty, no metric summary, proof_verdict set.
func panelResultReceipt(t *testing.T, taskID []byte, round uint32, verifier, keyHex string) *taskv1.ResultReceiptV3 {
	t.Helper()
	zero := make([]byte, 32)
	receipt := &taskv1.ResultReceiptV3{
		SchemaVersion: nodecontract.ResultReceiptSchemaVersionV3, ChainId: "trueopen-localnet",
		TaskId: taskID, VerifyRound: round, VerifierOperatorAddress: verifier, ServiceAuthorizationNonce: 7,
		GenerationParamsDigest: bytes.Repeat([]byte{0xee}, 32),
		MetricRoot:             zero, AggregateProofHash: zero, VerifierEvidenceBundleHash: zero,
		VerifierEvidenceKeyCommitment: zero,
		Salt:                          bytes.Repeat([]byte{0xef}, 32),
		VerifierValueRoot:             bytes.Repeat([]byte{0xab}, 32),
		ExpiryHeight:                  900,
		ProofVerdict: &taskv1.ProofVerdictResultV1{
			OpeningHash: bytes.Repeat([]byte{0x33}, 32), ProofHash: bytes.Repeat([]byte{0x44}, 32),
			Verdict: taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_REJECT,
			Verdicts: []*taskv1.AnchorPositionVerdictV1{
				{Position: 5, Verdict: taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_PASS},
				{Position: 9, Verdict: taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_REJECT, Reason: "row 9 does not open"},
			},
		},
	}
	digest, err := nodecontract.ResultReceiptSigningDigest(receipt)
	if err != nil {
		t.Fatal(err)
	}
	receipt.ServiceSignature = mustSignDigest(t, keyHex, digest[:])
	return receipt
}

// Commits of the panel round, the round after a late submission and the challenge round reach the
// relay with their verify round, signed by the member's Cortex service key.
func TestSubmitVerifyCommitRelaysPanelRounds(t *testing.T) {
	verifier := mustSigner(t, workerKeyHex)
	for _, round := range []uint32{2, 3, 4} {
		taskID := relayTaskID("panel-commit")
		fake := &fakeHandler{verifyRelayAck: types.VerifyRelayAck{TxHash: []byte{0xcd}}}
		client := newTestClient(t, fake, relayAuth(t, verifier.Address(), alternateKeyHex, servicekey.ParticipantCortex))
		commit := validCommit(t, taskID, verifier.Address(), alternateKeyHex)
		commit.VerifyRound = round
		signCommit(t, commit, alternateKeyHex)
		resp, err := client.SubmitVerifyCommit(context.Background(), connect.NewRequest(&nexusv1.SubmitVerifyCommitRequest{Commit: commit}))
		if err != nil {
			t.Fatalf("round %d: SubmitVerifyCommit: %v", round, err)
		}
		if !resp.Msg.GetRelayAccepted() || !proto.Equal(fake.lastVerifyCommit, commit) {
			t.Fatalf("round %d: the commit was not handed to the relay verbatim: %+v", round, fake.lastVerifyCommit)
		}
		wantKey, err := nodecontract.CommitKey(commit.GetChainId(), taskID, round, verifier.Address())
		if err != nil {
			t.Fatal(err)
		}
		if resp.Msg.GetCommitKey() != hash32text.Encode(wantKey[:]) {
			t.Fatalf("round %d: commit_key = %q, want the key of that round", round, resp.Msg.GetCommitKey())
		}
	}
}

// A result with proof_verdict passes validation on a panel round and is handed to the relay byte
// for byte: the verdict, the position verdicts and their reason strings are not touched, and no
// metric summary is added.
func TestSubmitVerifyResultRelaysProofVerdict(t *testing.T) {
	verifier := mustSigner(t, workerKeyHex)
	for _, round := range []uint32{2, 3, 4} {
		taskID := relayTaskID("panel-result")
		fake := &fakeHandler{verifyRelayAck: types.VerifyRelayAck{TxHash: []byte{0xef}}}
		client := newTestClient(t, fake, relayAuth(t, verifier.Address(), alternateKeyHex, servicekey.ParticipantCortex))
		receipt := panelResultReceipt(t, taskID, round, verifier.Address(), alternateKeyHex)
		want, err := proto.MarshalOptions{Deterministic: true}.Marshal(receipt)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.SubmitVerifyResult(context.Background(), connect.NewRequest(&nexusv1.SubmitVerifyResultRequest{Receipt: receipt}))
		if err != nil {
			t.Fatalf("round %d: SubmitVerifyResult: %v", round, err)
		}
		got, err := proto.MarshalOptions{Deterministic: true}.Marshal(fake.lastVerifyResult)
		if err != nil {
			t.Fatal(err)
		}
		if !resp.Msg.GetRelayAccepted() || !bytes.Equal(got, want) {
			t.Fatalf("round %d: the result handed to the relay differs from the one the Verifier sent", round)
		}
		if fake.lastVerifyResult.GetMetricSummary() != nil {
			t.Fatalf("round %d: a metric summary was added to a panel result", round)
		}
	}
}

// Admission of results by round: a panel round needs proof_verdict, round 1 must not carry it and
// still needs its metric summary, and a round of zero is refused. A changed verdict breaks nothing
// at the signature level (the Verifier binds it through verifier_value_root, which is signed), so
// a changed verifier_value_root is what the signature check refuses.
func TestSubmitVerifyResultAdmissionByRound(t *testing.T) {
	verifier := mustSigner(t, workerKeyHex)
	taskID := relayTaskID("panel-admission")
	auth := relayAuth(t, verifier.Address(), alternateKeyHex, servicekey.ParticipantCortex)
	resign := func(r *taskv1.ResultReceiptV3) {
		r.ServiceSignature = nil
		digest, err := nodecontract.ResultReceiptSigningDigest(r)
		if err != nil {
			// A receipt whose digest cannot be derived is refused before the signature check.
			r.ServiceSignature = make([]byte, 64)
			return
		}
		r.ServiceSignature = mustSignDigest(t, alternateKeyHex, digest[:])
	}
	tests := map[string]struct {
		receipt func() *taskv1.ResultReceiptV3
		code    connect.Code
	}{
		"panel round without proof_verdict": {func() *taskv1.ResultReceiptV3 {
			r := validResultReceipt(t, taskID, verifier.Address(), alternateKeyHex)
			r.VerifyRound = 2
			resign(r)
			return r
		}, connect.CodeInvalidArgument},
		"round 1 with proof_verdict": {func() *taskv1.ResultReceiptV3 {
			r := panelResultReceipt(t, taskID, 2, verifier.Address(), alternateKeyHex)
			r.VerifyRound = 1
			resign(r)
			return r
		}, connect.CodeInvalidArgument},
		"round 1 without metric summary": {func() *taskv1.ResultReceiptV3 {
			r := validResultReceipt(t, taskID, verifier.Address(), alternateKeyHex)
			r.MetricSummary = nil
			resign(r)
			return r
		}, connect.CodeInvalidArgument},
		"round 0": {func() *taskv1.ResultReceiptV3 {
			r := panelResultReceipt(t, taskID, 2, verifier.Address(), alternateKeyHex)
			r.VerifyRound = 0
			resign(r)
			return r
		}, connect.CodeInvalidArgument},
		"value root changed after signing": {func() *taskv1.ResultReceiptV3 {
			r := panelResultReceipt(t, taskID, 2, verifier.Address(), alternateKeyHex)
			r.VerifierValueRoot = bytes.Repeat([]byte{0x01}, 32)
			return r
		}, connect.CodeUnauthenticated},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			fake := &fakeHandler{}
			client := newTestClient(t, fake, auth)
			_, err := client.SubmitVerifyResult(context.Background(), connect.NewRequest(&nexusv1.SubmitVerifyResultRequest{Receipt: tt.receipt()}))
			if connect.CodeOf(err) != tt.code {
				t.Fatalf("code = %v, err = %v; want %v", connect.CodeOf(err), err, tt.code)
			}
			if fake.lastVerifyResult != nil {
				t.Fatalf("a refused result reached the relay")
			}
		})
	}
}

// A commit without a verify round is refused; a panel round this Builder has not read as drawn
// yet is answered as unavailable, so the member tries again instead of giving the relay up.
func TestSubmitVerifyCommitPanelRoundErrors(t *testing.T) {
	verifier := mustSigner(t, workerKeyHex)
	taskID := relayTaskID("panel-commit-errors")
	auth := relayAuth(t, verifier.Address(), alternateKeyHex, servicekey.ParticipantCortex)

	zero := validCommit(t, taskID, verifier.Address(), alternateKeyHex)
	zero.VerifyRound = 0
	signCommit(t, zero, alternateKeyHex)
	client := newTestClient(t, &fakeHandler{}, auth)
	if _, err := client.SubmitVerifyCommit(context.Background(), connect.NewRequest(&nexusv1.SubmitVerifyCommitRequest{Commit: zero})); connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("round 0: code = %v, err = %v", connect.CodeOf(err), err)
	}

	commit := validCommit(t, taskID, verifier.Address(), alternateKeyHex)
	commit.VerifyRound = 2
	signCommit(t, commit, alternateKeyHex)
	for name, tt := range map[string]struct {
		err  error
		code connect.Code
	}{
		"round not drawn at this Builder yet": {types.ErrUnavailable, connect.CodeUnavailable},
		"not a member of the round":           {types.ErrUnauthorized, connect.CodePermissionDenied},
	} {
		client := newTestClient(t, &fakeHandler{verifyRelayErr: tt.err}, auth)
		_, err := client.SubmitVerifyCommit(context.Background(), connect.NewRequest(&nexusv1.SubmitVerifyCommitRequest{Commit: commit}))
		if connect.CodeOf(err) != tt.code {
			t.Fatalf("%s: code = %v, err = %v; want %v", name, connect.CodeOf(err), err, tt.code)
		}
	}
}
