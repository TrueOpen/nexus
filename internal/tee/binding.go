package tee

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	// DomainBindingV1 scopes REPORT_DATA[0:32]: binding ingress TLS SPKI, service key, VRF key,
	// chain_id, and builder_operator_address.
	DomainBindingV1 = "TRUEOPEN_BUILDER_TEE_BINDING_V1"

	// DomainConfigV1 scopes REPORT_DATA[32:64] in static (cached, 0 ms hot-path) attestation mode.
	DomainConfigV1 = "TRUEOPEN_BUILDER_TEE_CONFIG_V1"

	// DomainConfigNonceV1 scopes REPORT_DATA[32:64] when a caller supplies a live 32-byte challenge nonce.
	DomainConfigNonceV1 = "TRUEOPEN_BUILDER_TEE_CONFIG_NONCE_V1"

	Secp256k1CompressedPubKeyBytes = 33
	ChallengeNonceBytes            = 32
)

// IdentityBinding holds the 5 identity parameters bound into REPORT_DATA[0:32] per HANDOFF §4.1.
type IdentityBinding struct {
	// TLSPubKeySPKI is Leaf.RawSubjectPublicKeyInfo (DER); sha256(TLSPubKeySPKI) == on-chain tls_pubkey_hash.
	TLSPubKeySPKI  []byte
	ServicePubKey  []byte // 33-byte compressed secp256k1 public key
	VRFPubKey      []byte // 32-byte Ed25519 public key
	ChainID        string
	BuilderAddress string // canonical bech32 Builder operator address
}

// Validate checks field lengths and non-emptiness before hashing.
func (b IdentityBinding) Validate() error {
	if len(b.TLSPubKeySPKI) == 0 {
		return fmt.Errorf("tee binding: empty ingress TLS SubjectPublicKeyInfo DER")
	}
	if len(b.ServicePubKey) != Secp256k1CompressedPubKeyBytes || (b.ServicePubKey[0] != 0x02 && b.ServicePubKey[0] != 0x03) {
		return fmt.Errorf("tee binding: service_pubkey must be 33-byte compressed secp256k1, got %d bytes", len(b.ServicePubKey))
	}
	if len(b.VRFPubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("tee binding: vrf_pubkey must be %d-byte Ed25519, got %d bytes", ed25519.PublicKeySize, len(b.VRFPubKey))
	}
	if strings.TrimSpace(b.ChainID) == "" {
		return fmt.Errorf("tee binding: chain_id is empty")
	}
	if strings.TrimSpace(b.BuilderAddress) == "" {
		return fmt.Errorf("tee binding: builder_address is empty")
	}
	return nil
}

// TLSPubKeyHashHex returns lowercase hex(sha256(TLSPubKeySPKI)), matching on-chain tls_pubkey_hash.
func (b IdentityBinding) TLSPubKeyHashHex() string {
	sum := sha256.Sum256(b.TLSPubKeySPKI)
	return hex.EncodeToString(sum[:])
}

// ComputeIdentityBindingHash deterministically computes REPORT_DATA[0:32]:
//
//	sha256("TRUEOPEN_BUILDER_TEE_BINDING_V1" || len32(spki) || spki || service_pub33 || vrf_pub32 || len32(chain_id) || chain_id || len32(builder_addr) || builder_addr)
//
// Length-prefixing variable-length fields prevents canonicalization ambiguity across field boundaries.
func ComputeIdentityBindingHash(b IdentityBinding) ([32]byte, error) {
	if err := b.Validate(); err != nil {
		return [32]byte{}, err
	}
	h := sha256.New()
	h.Write([]byte(DomainBindingV1))
	h.Write([]byte{0})
	writeLenPrefixed(h, b.TLSPubKeySPKI)
	h.Write(b.ServicePubKey)
	h.Write(b.VRFPubKey)
	writeLenPrefixed(h, []byte(strings.TrimSpace(b.ChainID)))
	writeLenPrefixed(h, []byte(strings.TrimSpace(b.BuilderAddress)))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// ComputeConfigBindingHash deterministically computes REPORT_DATA[32:64]:
//   - Static mode (len(nonce) == 0):
//     sha256("TRUEOPEN_BUILDER_TEE_CONFIG_V1" || 0x00 || nexus_binary_sha256[32] || len32(canonical_policy_json) || canonical_policy_json)
//   - Challenge mode (len(nonce) == 32):
//     sha256("TRUEOPEN_BUILDER_TEE_CONFIG_NONCE_V1" || 0x00 || nexus_binary_sha256[32] || len32(canonical_policy_json) || canonical_policy_json || nonce[32])
func ComputeConfigBindingHash(binarySHA256 [32]byte, canonicalPolicyJSON []byte, nonce []byte) ([32]byte, error) {
	if len(canonicalPolicyJSON) == 0 {
		return [32]byte{}, fmt.Errorf("tee config binding: canonical policy JSON is empty")
	}
	if len(nonce) != 0 && len(nonce) != ChallengeNonceBytes {
		return [32]byte{}, fmt.Errorf("tee config binding: challenge nonce must be empty or %d bytes, got %d", ChallengeNonceBytes, len(nonce))
	}
	h := sha256.New()
	if len(nonce) == 0 {
		h.Write([]byte(DomainConfigV1))
	} else {
		h.Write([]byte(DomainConfigNonceV1))
	}
	h.Write([]byte{0})
	h.Write(binarySHA256[:])
	writeLenPrefixed(h, canonicalPolicyJSON)
	if len(nonce) == ChallengeNonceBytes {
		h.Write(nonce)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

// ComputeReportData assembles the full 64-byte SEV-SNP REPORT_DATA from identity and config bindings.
func ComputeReportData(id IdentityBinding, binarySHA256 [32]byte, canonicalPolicyJSON []byte, nonce []byte) ([64]byte, error) {
	var out [64]byte
	lo, err := ComputeIdentityBindingHash(id)
	if err != nil {
		return out, err
	}
	hi, err := ComputeConfigBindingHash(binarySHA256, canonicalPolicyJSON, nonce)
	if err != nil {
		return out, err
	}
	copy(out[0:32], lo[:])
	copy(out[32:64], hi[:])
	return out, nil
}

func writeLenPrefixed(h interface{ Write([]byte) (int, error) }, data []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data)))
	_, _ = h.Write(lenBuf[:])
	_, _ = h.Write(data)
}
