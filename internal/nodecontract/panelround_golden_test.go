package nodecontract

import (
	"bytes"
	"encoding/hex"
	"testing"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// The commit and result signing digests of a Verifier panel round, against the vectors the node
// publishes for one (node test TestPanelRoundCommitAndRevealVectors): chain trueopen-test-1, task
// 32 x 0x11, verify round 2, Verifier address bytes 20 x 0x22, salt 0x01..0x20, nonce 7, expiry
// 1000. This Builder verifies a member's service signature over these digests before it relays.
func TestPanelRoundSigningDigestsGolden(t *testing.T) {
	const verifier = "trueopen1yg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zvdrad2"
	if raw, err := CanonicalOperatorAddressBytes("verifier_operator_address", verifier); err != nil || !bytes.Equal(raw, bytes.Repeat([]byte{0x22}, 20)) {
		t.Fatalf("verifier address bytes = %x, %v", raw, err)
	}
	taskID := bytes.Repeat([]byte{0x11}, 32)
	salt := make([]byte, 32)
	for i := range salt {
		salt[i] = byte(i + 1)
	}
	valueRoot := mustHexBytes(t, "0a3d9ef67e6be4b621cc3d40980f0e4d4b3ad44e91a4c1243f5d5771d4db2817")

	commit := &taskv1.VerifyCommitV1{
		SchemaVersion: VerifyCommitSchemaVersionV1, ChainId: "trueopen-test-1", TaskId: taskID, VerifyRound: 2,
		VerifierOperatorAddress: verifier, ServiceAuthorizationNonce: 7,
		CommitHash:   mustHexBytes(t, "f411fcc63d0d0f3ea0425abcddbef17e747d8670b96ebb0f8e83c691d04ecf14"),
		ExpiryHeight: 1000,
	}
	commitDigest, err := VerifyCommitSigningDigest(commit)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(commitDigest[:]); got != "6a19b647e400d75f6a132767eb11abbbbcd233a4b1bf3eecc101ded2f9c2634c" {
		t.Fatalf("panel commit signing digest = %s", got)
	}

	zero := make([]byte, 32)
	receipt := &taskv1.ResultReceiptV3{
		SchemaVersion: ResultReceiptSchemaVersionV3, ChainId: "trueopen-test-1", TaskId: taskID, VerifyRound: 2,
		VerifierOperatorAddress: verifier, ServiceAuthorizationNonce: 7,
		GenerationParamsDigest: bytes.Repeat([]byte{0x66}, 32),
		MetricRoot:             zero, AggregateProofHash: zero, VerifierEvidenceBundleHash: zero,
		VerifierEvidenceKeyCommitment: zero, Salt: salt, ExpiryHeight: 1000, VerifierValueRoot: valueRoot,
		ProofVerdict: &taskv1.ProofVerdictResultV1{
			OpeningHash: bytes.Repeat([]byte{0x33}, 32), ProofHash: bytes.Repeat([]byte{0x44}, 32),
			Verdict: taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_REJECT,
			Verdicts: []*taskv1.AnchorPositionVerdictV1{
				{Position: 5, Verdict: taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_PASS},
				{Position: 9, Verdict: taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_REJECT},
			},
		},
	}
	const want = "f7d55e59732f3a49e7f126e7585860bcc392c0296f4e27bea0c8da8e8c744d6a"
	// The Worker service leaves metric_summary unset on a panel result; an explicitly empty one
	// is the same receipt to the chain.
	for name, summary := range map[string]*taskv1.MetricSummaryV1{"unset": nil, "empty": {}} {
		receipt.MetricSummary = summary
		digest, err := ResultReceiptSigningDigest(receipt)
		if err != nil {
			t.Fatalf("%s metric summary: %v", name, err)
		}
		if got := hex.EncodeToString(digest[:]); got != want {
			t.Fatalf("panel result signing digest (%s metric summary) = %s, want %s", name, got, want)
		}
	}
	// proof_verdict is not a field of the digest: the member binds it through verifier_value_root.
	receipt.ProofVerdict.Verdict = taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_PASS
	digest, err := ResultReceiptSigningDigest(receipt)
	if err != nil || hex.EncodeToString(digest[:]) != want {
		t.Fatalf("the digest must not depend on proof_verdict directly: %x, %v", digest, err)
	}
	// A logprob result still needs its metric summary.
	receipt.ProofVerdict, receipt.MetricSummary = nil, nil
	if _, err := ResultReceiptSigningDigest(receipt); err == nil {
		t.Fatal("a result without proof_verdict and without metric summary must have no digest")
	}
}
