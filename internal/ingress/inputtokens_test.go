package ingress

import (
	"bytes"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

func TestCheckInputTokensAttestation(t *testing.T) {
	digest := bytes.Repeat([]byte{0x11}, 32)
	signed := &taskv1.SignedOrderV2{Order: &taskv1.TaskOrderV3{ChainId: "trueopen-test-1"}, SignatureScheme: "eip712", SignatureChainId: 7}
	good := func() *taskv1.OrderInputTokensAttestationV1 {
		return &taskv1.OrderInputTokensAttestationV1{
			SchemaVersion: 1, ChainId: "trueopen-test-1", OrderDigest: digest, InputTokenCount: 123,
			SignatureScheme: "eip712", UserSignature: bytes.Repeat([]byte{0x02}, 65), SignatureChainId: 7,
		}
	}
	// None supplied: nothing is forwarded and nothing is refused.
	if raw, err := checkInputTokensAttestation(nil, signed, digest); err != nil || raw != nil {
		t.Fatalf("no attestation = %x, %v", raw, err)
	}
	raw, err := checkInputTokensAttestation(good(), signed, digest)
	if err != nil {
		t.Fatal(err)
	}
	var back taskv1.OrderInputTokensAttestationV1
	if err := proto.Unmarshal(raw, &back); err != nil || !proto.Equal(&back, good()) {
		t.Fatalf("forwarded bytes do not decode to the attestation received: %v", err)
	}
	// A zero count is a statement like any other.
	zero := good()
	zero.InputTokenCount = 0
	if _, err := checkInputTokensAttestation(zero, signed, digest); err != nil {
		t.Fatalf("zero count refused: %v", err)
	}
	for name, mutate := range map[string]func(*taskv1.OrderInputTokensAttestationV1){
		"schema_version":     func(a *taskv1.OrderInputTokensAttestationV1) { a.SchemaVersion = 2 },
		"chain_id":           func(a *taskv1.OrderInputTokensAttestationV1) { a.ChainId = "trueopen-test-2" },
		"order_digest":       func(a *taskv1.OrderInputTokensAttestationV1) { a.OrderDigest = bytes.Repeat([]byte{0x12}, 32) },
		"signature chain id": func(a *taskv1.OrderInputTokensAttestationV1) { a.SignatureChainId = 8 },
	} {
		att := good()
		mutate(att)
		if _, err := checkInputTokensAttestation(att, signed, digest); err == nil || !strings.Contains(err.Error(), "input_tokens_attestation") {
			t.Errorf("%s: an attestation not bound to the order was accepted (err %v)", name, err)
		}
	}
	// The chain takes the statement only with a 65-byte signature in the EIP-712 form. Any other
	// signature form is dropped here as the chain would drop it: nothing is forwarded and the
	// order is not refused.
	for name, mutate := range map[string]func(*taskv1.OrderInputTokensAttestationV1){
		"no signature": func(a *taskv1.OrderInputTokensAttestationV1) { a.UserSignature = nil },
		"64 bytes":     func(a *taskv1.OrderInputTokensAttestationV1) { a.UserSignature = make([]byte, 64) },
		"66 bytes":     func(a *taskv1.OrderInputTokensAttestationV1) { a.UserSignature = make([]byte, 66) },
		"256 bytes":    func(a *taskv1.OrderInputTokensAttestationV1) { a.UserSignature = make([]byte, 256) },
		"not eip712":   func(a *taskv1.OrderInputTokensAttestationV1) { a.SignatureScheme = "other" },
		"dropped before the binding checks": func(a *taskv1.OrderInputTokensAttestationV1) {
			a.UserSignature, a.ChainId = make([]byte, 1), "trueopen-test-2"
		},
	} {
		att := good()
		mutate(att)
		if raw, err := checkInputTokensAttestation(att, signed, digest); err != nil || raw != nil {
			t.Errorf("%s: forwarded %d bytes, err %v; want the attestation dropped and the order kept", name, len(raw), err)
		}
	}
}

// An attestation with fields this mirror does not know is refused like a signed order with unknown
// fields: forwarded as received, the chain's transaction decoder would refuse the whole record
// transaction over them. One that is dropped anyway is not forwarded at all, so the order goes on.
func TestCheckInputTokensAttestationRefusesUnknownFields(t *testing.T) {
	digest := bytes.Repeat([]byte{0x11}, 32)
	signed := &taskv1.SignedOrderV2{Order: &taskv1.TaskOrderV3{ChainId: "trueopen-test-1"}, SignatureScheme: "eip712", SignatureChainId: 7}
	withUnknown := func() *taskv1.OrderInputTokensAttestationV1 {
		att := &taskv1.OrderInputTokensAttestationV1{
			SchemaVersion: 1, ChainId: "trueopen-test-1", OrderDigest: digest, InputTokenCount: 123,
			SignatureScheme: "eip712", UserSignature: bytes.Repeat([]byte{0x02}, 65), SignatureChainId: 7,
		}
		att.ProtoReflect().SetUnknown(protowire.AppendVarint(protowire.AppendTag(nil, 99, protowire.VarintType), 1))
		return att
	}
	raw, err := checkInputTokensAttestation(withUnknown(), signed, digest)
	if err == nil || !strings.Contains(err.Error(), "input_tokens_attestation carries unknown fields") {
		t.Fatalf("an attestation with unknown fields was forwarded as %d bytes (err %v)", len(raw), err)
	}
	dropped := withUnknown()
	dropped.UserSignature = make([]byte, 64)
	if raw, err := checkInputTokensAttestation(dropped, signed, digest); err != nil || raw != nil {
		t.Fatalf("a dropped attestation with unknown fields: forwarded %d bytes, err %v; want it dropped and the order kept", len(raw), err)
	}
}
