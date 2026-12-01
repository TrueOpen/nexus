package ingress

import (
	"bytes"
	"fmt"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// inputTokensSignatureBytes is the only signature form the chain takes for the attestation: the
// 65-byte R || S || V of the EIP-712 form.
const inputTokensSignatureBytes = 65

// inputTokensSignatureScheme is the signature scheme of that form.
const inputTokensSignatureScheme = "eip712"

// checkInputTokensAttestation checks the form of the user's signed input token count received
// beside an order and that it is bound to that order, and returns it as wire bytes to forward with
// the order's dispatch record. No attestation returns nil: the chain then applies no input token
// rule to the task. The signature itself is verified by the chain, as the order's is.
//
// An attestation whose signature is not in the one form the chain takes (65 bytes, EIP-712) is
// dropped, not refused: the chain would drop it the same way and record the task without it, so
// the order goes on with no attestation. One that would be forwarded is refused when it is not
// bound to the order or carries fields this mirror does not know.
func checkInputTokensAttestation(att *taskv1.OrderInputTokensAttestationV1, signed *taskv1.SignedOrderV2, orderDigest []byte) ([]byte, error) {
	if att == nil {
		return nil, nil
	}
	if len(att.GetUserSignature()) != inputTokensSignatureBytes || att.GetSignatureScheme() != inputTokensSignatureScheme {
		return nil, nil
	}
	switch {
	case att.GetSchemaVersion() != 1:
		return nil, fmt.Errorf("input_tokens_attestation schema_version must be 1")
	case att.GetChainId() == "" || att.GetChainId() != signed.GetOrder().GetChainId():
		return nil, fmt.Errorf("input_tokens_attestation chain_id must equal the signed order's")
	case !bytes.Equal(att.GetOrderDigest(), orderDigest):
		return nil, fmt.Errorf("input_tokens_attestation order_digest must be the digest of the signed order")
	case att.GetSignatureScheme() != signed.GetSignatureScheme() || att.GetSignatureChainId() != signed.GetSignatureChainId():
		return nil, fmt.Errorf("input_tokens_attestation must be signed with the order's scheme and signature chain id")
	}
	// Unknown fields are refused, as they are in the signed order. They would be forwarded with
	// the known ones, and the chain's transaction decoder refuses a transaction that carries
	// unknown fields: one such attestation would fail the record transaction of every order
	// packed with it. The message has no nested message, so its own unknown fields are all.
	if len(att.ProtoReflect().GetUnknown()) != 0 {
		return nil, fmt.Errorf("input_tokens_attestation carries unknown fields; SDK and nexus mirrors are out of sync")
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(att)
	if err != nil {
		return nil, fmt.Errorf("input_tokens_attestation: %v", err)
	}
	return raw, nil
}
