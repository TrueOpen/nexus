package shieldrelay

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"

	shieldv1 "github.com/TrueOpen/nexus/gen/trueopen/shield/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/nodecontract"
)

const (
	// CircuitKindUniversalJoinSplit is SHIELD_CIRCUIT_KIND_V1_UNIVERSAL_JOIN_SPLIT = 5
	// (SHIELD_OPT_V2_SPEC Section 1): a single 2-input, 2-output, 10-public-input
	// BN254 Groth16 circuit verifying all four shielded spend messages.
	CircuitKindUniversalJoinSplit = shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_UNIVERSAL_JOIN_SPLIT
	circuitKindUniversalJoinSplit = CircuitKindUniversalJoinSplit

	UniversalJoinSplitInputCount       = uint32(2)
	UniversalJoinSplitOutputCount      = uint32(2)
	UniversalJoinSplitPublicInputCount = uint32(10)

	shieldBindingSchemaVersionV1 = uint32(1)

	domainShieldCreateSessionBindingV1  = "TRUEOPEN_SHIELD_CREATE_SESSION_BINDING_V1"
	domainShieldDepositSessionBindingV1 = "TRUEOPEN_SHIELD_DEPOSIT_SESSION_BINDING_V1"
	domainShieldMergeSplitBindingV1     = "TRUEOPEN_SHIELD_MERGE_SPLIT_BINDING_V1"
	domainShieldWithdrawBindingV1       = "TRUEOPEN_SHIELD_WITHDRAW_BINDING_V1"

	compressionMask     = 0b11 << 6
	compressedSmallest  = 0b10 << 6
	compressedLargest   = 0b11 << 6
	g1Compressed        = bn254.SizeOfG1AffineCompressed
	g2Compressed        = bn254.SizeOfG2AffineCompressed
	g1Raw               = bn254.SizeOfG1AffineUncompressed
	g2Raw               = bn254.SizeOfG2AffineUncompressed
	vkFixedPrefixLength = g1Raw + 3*g2Raw + 4
	maxVKICCount        = 1024
)

// Proof is a decoded 128-byte compressed BN254 Groth16 proof.
type Proof struct {
	A bn254.G1Affine
	B bn254.G2Affine
	C bn254.G1Affine
}

// VerifyingKey is a BN254 Groth16 verifying key with precomputed pairing elements.
type VerifyingKey struct {
	Alpha bn254.G1Affine
	Beta  bn254.G2Affine
	Gamma bn254.G2Affine
	Delta bn254.G2Affine
	IC    []bn254.G1Affine

	precomputed bool
	alphaBeta   bn254.GT
	gammaNeg    bn254.G2Affine
	deltaNeg    bn254.G2Affine
}

// ValidateCanonicalFrBytes parses a canonical 32-byte big-endian BN254 Fr scalar (< r).
func ValidateCanonicalFrBytes(field string, b []byte) (fr.Element, error) {
	var el fr.Element
	if len(b) != ShieldFieldSize {
		return el, fmt.Errorf("%s must be %d bytes, got %d", field, ShieldFieldSize, len(b))
	}
	if err := el.SetBytesCanonical(b); err != nil {
		return el, fmt.Errorf("%s is >= BN254 Fr modulus", field)
	}
	return el, nil
}

// Uint64ToFr encodes a uint64 as a BN254 fr.Element.
func Uint64ToFr(v uint64) fr.Element {
	var el fr.Element
	el.SetUint64(v)
	return el
}

// AddressToFr left-pads a 20-byte canonical account address to 32 big-endian bytes (< 2^160 < r).
func AddressToFr(addr20 []byte) (fr.Element, error) {
	var el fr.Element
	if len(addr20) != 20 {
		return el, fmt.Errorf("canonical address must be 20 bytes, got %d", len(addr20))
	}
	var buf [ShieldFieldSize]byte
	copy(buf[ShieldFieldSize-20:], addr20)
	if err := el.SetBytesCanonical(buf[:]); err != nil {
		return el, err
	}
	return el, nil
}

// CanonicalAddress20 decodes a strict canonical Bech32 address into its 20 raw bytes.
func CanonicalAddress20(field, addr string) ([]byte, error) {
	raw, err := nodecontract.CanonicalOperatorAddressBytes(field, addr)
	if err != nil {
		return nil, err
	}
	if len(raw) != 20 {
		return nil, fmt.Errorf("%s must decode to 20 bytes, got %d", field, len(raw))
	}
	return raw, nil
}

// Bytes32ToFr253 projects a 32-byte SHA-256 digest into BN254 Fr by clearing the top 3 bits.
func Bytes32ToFr253(digest []byte) (fr.Element, []byte, error) {
	var el fr.Element
	if len(digest) != ShieldFieldSize {
		return el, nil, fmt.Errorf("digest must be %d bytes, got %d", ShieldFieldSize, len(digest))
	}
	out := make([]byte, ShieldFieldSize)
	copy(out, digest)
	out[0] &= 0x1f
	if err := el.SetBytesCanonical(out); err != nil {
		return el, nil, err
	}
	return el, out, nil
}

func canonicalRepeatedBytesV1(items [][]byte) []byte {
	fields := make([][]byte, 0, len(items)+1)
	fields = append(fields, nodecontract.Uint32BE(uint32(len(items))))
	fields = append(fields, items...)
	return nodecontract.CanonicalFrameBytes(fields...)
}

// ShieldCreateSessionBindingFr computes the 253-bit Fr transcript binding scalar for MsgCreateShieldedSession.
func ShieldCreateSessionBindingFr(
	chainID string,
	circuitVersion uint32,
	relayerAddr20 []byte,
	ownerPubkey []byte,
	initialBuilder20 []byte,
	sessionKey *taskv1.SessionKeyGrantV1,
	refundOwnerBinding []byte,
	initialDeposit uint64,
	adminReserve uint64,
	relayFee uint64,
	changeCommitment []byte,
	changeEncryptedMemo []byte,
	refundEncryptedMemo []byte,
) (fr.Element, error) {
	var zero fr.Element
	if len(relayerAddr20) != 20 {
		return zero, errors.New("relayer_address must be 20 bytes")
	}
	if len(ownerPubkey) != 33 {
		return zero, errors.New("owner_pubkey must be 33 bytes")
	}
	if len(initialBuilder20) != 20 {
		return zero, errors.New("initial_builder must be 20 bytes")
	}
	if len(refundOwnerBinding) != ShieldFieldSize || len(changeCommitment) != ShieldFieldSize {
		return zero, errors.New("refund_owner_binding and change_commitment must be 32 bytes")
	}
	var (
		hasSessionKey bool
		skAddr        []byte
		skExpiry      uint64
		skSpendCap    uint64
	)
	if sessionKey != nil {
		if len(sessionKey.GetSessionKey()) != 20 {
			return zero, errors.New("session_key address must be 20 bytes")
		}
		capVal, err := parseAmountU64("session_key.spend_cap", sessionKey.GetSpendCap())
		if err != nil {
			return zero, err
		}
		hasSessionKey = true
		skAddr = sessionKey.GetSessionKey()
		skExpiry = sessionKey.GetExpiryHeight()
		skSpendCap = capVal
	}
	digest := nodecontract.CanonicalHashBytes(
		domainShieldCreateSessionBindingV1,
		nodecontract.Uint32BE(shieldBindingSchemaVersionV1),
		[]byte(chainID),
		nodecontract.Uint32BE(circuitVersion),
		relayerAddr20,
		ownerPubkey,
		initialBuilder20,
		nodecontract.BoolByte(hasSessionKey),
		skAddr,
		nodecontract.Uint64BE(skExpiry),
		nodecontract.Uint64BE(skSpendCap),
		refundOwnerBinding,
		nodecontract.Uint64BE(initialDeposit),
		nodecontract.Uint64BE(adminReserve),
		nodecontract.Uint64BE(relayFee),
		changeCommitment,
		changeEncryptedMemo,
		refundEncryptedMemo,
	)
	el, _, err := Bytes32ToFr253(digest[:])
	return el, err
}

// ShieldDepositSessionBindingFr computes the 253-bit Fr transcript binding scalar for MsgDepositShieldedSession.
func ShieldDepositSessionBindingFr(
	chainID string,
	circuitVersion uint32,
	relayerAddr20 []byte,
	sessionID []byte,
	refundOwnerBinding []byte,
	depositAmount uint64,
	relayFee uint64,
	changeCommitment []byte,
	changeEncryptedMemo []byte,
) (fr.Element, error) {
	var zero fr.Element
	if len(relayerAddr20) != 20 {
		return zero, errors.New("relayer_address must be 20 bytes")
	}
	if len(sessionID) != ShieldFieldSize || len(refundOwnerBinding) != ShieldFieldSize || len(changeCommitment) != ShieldFieldSize {
		return zero, errors.New("session_id, refund_owner_binding, and change_commitment must be 32 bytes")
	}
	digest := nodecontract.CanonicalHashBytes(
		domainShieldDepositSessionBindingV1,
		nodecontract.Uint32BE(shieldBindingSchemaVersionV1),
		[]byte(chainID),
		nodecontract.Uint32BE(circuitVersion),
		relayerAddr20,
		sessionID,
		refundOwnerBinding,
		nodecontract.Uint64BE(depositAmount),
		nodecontract.Uint64BE(relayFee),
		changeCommitment,
		changeEncryptedMemo,
	)
	el, _, err := Bytes32ToFr253(digest[:])
	return el, err
}

// ShieldMergeSplitBindingFr computes the 253-bit Fr transcript binding scalar for MsgMergeSplitShield.
func ShieldMergeSplitBindingFr(
	chainID string,
	circuitVersion uint32,
	relayerAddr20 []byte,
	outputCommitments [][]byte,
	relayFee uint64,
	encryptedMemos [][]byte,
) (fr.Element, error) {
	var zero fr.Element
	if len(relayerAddr20) != 20 {
		return zero, errors.New("relayer_address must be 20 bytes")
	}
	if len(encryptedMemos) != 0 && len(encryptedMemos) != len(outputCommitments) {
		return zero, errors.New("encrypted_memos must be empty or match output_commitments length")
	}
	for i, cm := range outputCommitments {
		if len(cm) != ShieldFieldSize {
			return zero, fmt.Errorf("output_commitments[%d] must be 32 bytes", i)
		}
	}
	digest := nodecontract.CanonicalHashBytes(
		domainShieldMergeSplitBindingV1,
		nodecontract.Uint32BE(shieldBindingSchemaVersionV1),
		[]byte(chainID),
		nodecontract.Uint32BE(circuitVersion),
		relayerAddr20,
		canonicalRepeatedBytesV1(outputCommitments),
		nodecontract.Uint64BE(relayFee),
		canonicalRepeatedBytesV1(encryptedMemos),
	)
	el, _, err := Bytes32ToFr253(digest[:])
	return el, err
}

// ShieldWithdrawBindingFr computes the 253-bit Fr transcript binding scalar for MsgWithdrawShield.
func ShieldWithdrawBindingFr(
	chainID string,
	circuitVersion uint32,
	signerAddr20 []byte,
	recipientAddr20 []byte,
	withdrawAmount uint64,
	relayFee uint64,
	changeCommitment []byte,
	changeEncryptedMemo []byte,
) (fr.Element, error) {
	var zero fr.Element
	if len(signerAddr20) != 20 || len(recipientAddr20) != 20 {
		return zero, errors.New("signer_address and recipient_address must be 20 bytes")
	}
	if len(changeCommitment) != ShieldFieldSize {
		return zero, errors.New("change_commitment must be 32 bytes")
	}
	digest := nodecontract.CanonicalHashBytes(
		domainShieldWithdrawBindingV1,
		nodecontract.Uint32BE(shieldBindingSchemaVersionV1),
		[]byte(chainID),
		nodecontract.Uint32BE(circuitVersion),
		signerAddr20,
		recipientAddr20,
		nodecontract.Uint64BE(withdrawAmount),
		nodecontract.Uint64BE(relayFee),
		changeCommitment,
		changeEncryptedMemo,
	)
	el, _, err := Bytes32ToFr253(digest[:])
	return el, err
}

func parseNullifierFrs(nullifiers [][]byte) ([]fr.Element, error) {
	out := make([]fr.Element, len(nullifiers))
	for i, nf := range nullifiers {
		el, err := ValidateCanonicalFrBytes(fmt.Sprintf("nullifiers[%d]", i), nf)
		if err != nil {
			return nil, err
		}
		out[i] = el
	}
	return out, nil
}

// BuildCreateSessionPublicInputs constructs the canonical BN254 Fr public inputs for
// MsgCreateShieldedSession under either V1 (CREATE_SESSION = 1) or V2 (UNIVERSAL_JOIN_SPLIT = 5).
func BuildCreateSessionPublicInputs(
	chainID string,
	circuitKind shieldv1.ShieldCircuitKindV1,
	msg *shieldv1.MsgCreateShieldedSession,
) ([]fr.Element, error) {
	if msg == nil {
		return nil, errors.New("msg is required")
	}
	rootFr, err := ValidateCanonicalFrBytes("merkle_root", msg.GetMerkleRoot())
	if err != nil {
		return nil, err
	}
	nfFrs, err := parseNullifierFrs(msg.GetNullifiers())
	if err != nil {
		return nil, err
	}
	changeFr, err := ValidateCanonicalFrBytes("change_commitment", msg.GetChangeCommitment())
	if err != nil {
		return nil, err
	}
	refundBindingFr, err := ValidateCanonicalFrBytes("refund_owner_binding", msg.GetRefundOwnerBinding())
	if err != nil {
		return nil, err
	}
	initialDeposit, err := parseAmountU64("initial_deposit", msg.GetInitialDeposit())
	if err != nil {
		return nil, err
	}
	adminReserve, err := parseAmountU64("admin_reserve", msg.GetAdminReserve())
	if err != nil {
		return nil, err
	}
	relayFee, err := parseAmountU64("relay_fee", msg.GetRelayFee())
	if err != nil {
		return nil, err
	}
	relayerBytes, err := CanonicalAddress20("relayer_address", msg.GetRelayerAddress())
	if err != nil {
		return nil, err
	}
	builderBytes, err := CanonicalAddress20("initial_builder", msg.GetInitialBuilder())
	if err != nil {
		return nil, err
	}
	bindingFr, err := ShieldCreateSessionBindingFr(
		chainID,
		msg.GetCircuitVersion(),
		relayerBytes,
		msg.GetOwnerPubkey(),
		builderBytes,
		msg.GetSessionKey(),
		msg.GetRefundOwnerBinding(),
		initialDeposit,
		adminReserve,
		relayFee,
		msg.GetChangeCommitment(),
		msg.GetChangeEncryptedMemo(),
		msg.GetRefundEncryptedMemo(),
	)
	if err != nil {
		return nil, err
	}

	switch circuitKind {
	case CircuitKindUniversalJoinSplit:
		if len(nfFrs) != int(UniversalJoinSplitInputCount) {
			return nil, fmt.Errorf("universal join-split requires %d nullifiers, got %d", UniversalJoinSplitInputCount, len(nfFrs))
		}
		publicOutflow, carry := bits.Add64(initialDeposit, adminReserve, 0)
		if carry != 0 {
			return nil, errors.New("initial_deposit + admin_reserve overflows uint64")
		}
		return []fr.Element{
			rootFr,
			nfFrs[0],
			nfFrs[1],
			changeFr,
			{},
			Uint64ToFr(publicOutflow),
			Uint64ToFr(relayFee),
			refundBindingFr,
			Uint64ToFr(uint64(shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_CREATE_SESSION)),
			bindingFr,
		}, nil
	case shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_CREATE_SESSION:
		out := make([]fr.Element, 0, len(nfFrs)+7)
		out = append(out, rootFr)
		out = append(out, nfFrs...)
		out = append(out,
			Uint64ToFr(initialDeposit),
			Uint64ToFr(adminReserve),
			Uint64ToFr(relayFee),
			changeFr,
			refundBindingFr,
			bindingFr,
		)
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported circuit kind %d for MsgCreateShieldedSession", circuitKind)
	}
}

// BuildDepositSessionPublicInputs constructs the canonical BN254 Fr public inputs for
// MsgDepositShieldedSession under either V1 (DEPOSIT_SESSION = 2) or V2 (UNIVERSAL_JOIN_SPLIT = 5).
func BuildDepositSessionPublicInputs(
	chainID string,
	circuitKind shieldv1.ShieldCircuitKindV1,
	msg *shieldv1.MsgDepositShieldedSession,
	refundOwnerBinding []byte,
) ([]fr.Element, error) {
	if msg == nil {
		return nil, errors.New("msg is required")
	}
	rootFr, err := ValidateCanonicalFrBytes("merkle_root", msg.GetMerkleRoot())
	if err != nil {
		return nil, err
	}
	nfFrs, err := parseNullifierFrs(msg.GetNullifiers())
	if err != nil {
		return nil, err
	}
	changeFr, err := ValidateCanonicalFrBytes("change_commitment", msg.GetChangeCommitment())
	if err != nil {
		return nil, err
	}
	refundBindingFr, err := ValidateCanonicalFrBytes("refund_owner_binding", refundOwnerBinding)
	if err != nil || isZero32(refundOwnerBinding) {
		return nil, errors.New("refund_owner_binding must be a nonzero canonical BN254 Fr scalar")
	}
	depositAmount, err := parseAmountU64("deposit_amount", msg.GetDepositAmount())
	if err != nil {
		return nil, err
	}
	relayFee, err := parseAmountU64("relay_fee", msg.GetRelayFee())
	if err != nil {
		return nil, err
	}
	relayerBytes, err := CanonicalAddress20("relayer_address", msg.GetRelayerAddress())
	if err != nil {
		return nil, err
	}
	bindingFr, err := ShieldDepositSessionBindingFr(
		chainID,
		msg.GetCircuitVersion(),
		relayerBytes,
		msg.GetSessionId(),
		refundOwnerBinding,
		depositAmount,
		relayFee,
		msg.GetChangeCommitment(),
		msg.GetChangeEncryptedMemo(),
	)
	if err != nil {
		return nil, err
	}

	switch circuitKind {
	case CircuitKindUniversalJoinSplit:
		if len(nfFrs) != int(UniversalJoinSplitInputCount) {
			return nil, fmt.Errorf("universal join-split requires %d nullifiers, got %d", UniversalJoinSplitInputCount, len(nfFrs))
		}
		return []fr.Element{
			rootFr,
			nfFrs[0],
			nfFrs[1],
			changeFr,
			{},
			Uint64ToFr(depositAmount),
			Uint64ToFr(relayFee),
			refundBindingFr,
			Uint64ToFr(uint64(shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_DEPOSIT_SESSION)),
			bindingFr,
		}, nil
	case shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_DEPOSIT_SESSION:
		out := make([]fr.Element, 0, len(nfFrs)+6)
		out = append(out, rootFr)
		out = append(out, nfFrs...)
		out = append(out,
			Uint64ToFr(depositAmount),
			Uint64ToFr(relayFee),
			changeFr,
			refundBindingFr,
			bindingFr,
		)
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported circuit kind %d for MsgDepositShieldedSession", circuitKind)
	}
}

// BuildMergeSplitPublicInputs constructs the canonical BN254 Fr public inputs for
// MsgMergeSplitShield under either V1 (MERGE_SPLIT = 3) or V2 (UNIVERSAL_JOIN_SPLIT = 5).
func BuildMergeSplitPublicInputs(
	chainID string,
	circuitKind shieldv1.ShieldCircuitKindV1,
	msg *shieldv1.MsgMergeSplitShield,
) ([]fr.Element, error) {
	if msg == nil {
		return nil, errors.New("msg is required")
	}
	rootFr, err := ValidateCanonicalFrBytes("merkle_root", msg.GetMerkleRoot())
	if err != nil {
		return nil, err
	}
	nfFrs, err := parseNullifierFrs(msg.GetNullifiers())
	if err != nil {
		return nil, err
	}
	outFrs := make([]fr.Element, len(msg.GetOutputCommitments()))
	for i, cm := range msg.GetOutputCommitments() {
		el, fErr := ValidateCanonicalFrBytes(fmt.Sprintf("output_commitments[%d]", i), cm)
		if fErr != nil {
			return nil, fErr
		}
		outFrs[i] = el
	}
	relayFee, err := parseAmountU64("relay_fee", msg.GetRelayFee())
	if err != nil {
		return nil, err
	}
	relayerBytes, err := CanonicalAddress20("relayer_address", msg.GetRelayerAddress())
	if err != nil {
		return nil, err
	}
	bindingFr, err := ShieldMergeSplitBindingFr(
		chainID,
		msg.GetCircuitVersion(),
		relayerBytes,
		msg.GetOutputCommitments(),
		relayFee,
		msg.GetEncryptedMemos(),
	)
	if err != nil {
		return nil, err
	}

	switch circuitKind {
	case CircuitKindUniversalJoinSplit:
		if len(nfFrs) != int(UniversalJoinSplitInputCount) || len(outFrs) != int(UniversalJoinSplitOutputCount) {
			return nil, fmt.Errorf("universal join-split requires %d inputs and %d outputs", UniversalJoinSplitInputCount, UniversalJoinSplitOutputCount)
		}
		return []fr.Element{
			rootFr,
			nfFrs[0],
			nfFrs[1],
			outFrs[0],
			outFrs[1],
			{},
			Uint64ToFr(relayFee),
			{},
			Uint64ToFr(uint64(shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_MERGE_SPLIT)),
			bindingFr,
		}, nil
	case shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_MERGE_SPLIT:
		out := make([]fr.Element, 0, len(nfFrs)+len(outFrs)+3)
		out = append(out, rootFr)
		out = append(out, nfFrs...)
		out = append(out, outFrs...)
		out = append(out, Uint64ToFr(relayFee), bindingFr)
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported circuit kind %d for MsgMergeSplitShield", circuitKind)
	}
}

// BuildWithdrawPublicInputs constructs the canonical BN254 Fr public inputs for
// MsgWithdrawShield under either V1 (WITHDRAW = 4) or V2 (UNIVERSAL_JOIN_SPLIT = 5).
func BuildWithdrawPublicInputs(
	chainID string,
	circuitKind shieldv1.ShieldCircuitKindV1,
	msg *shieldv1.MsgWithdrawShield,
) ([]fr.Element, error) {
	if msg == nil {
		return nil, errors.New("msg is required")
	}
	rootFr, err := ValidateCanonicalFrBytes("merkle_root", msg.GetMerkleRoot())
	if err != nil {
		return nil, err
	}
	nfFrs, err := parseNullifierFrs(msg.GetNullifiers())
	if err != nil {
		return nil, err
	}
	changeFr, err := ValidateCanonicalFrBytes("change_commitment", msg.GetChangeCommitment())
	if err != nil {
		return nil, err
	}
	withdrawAmount, err := parseAmountU64("withdraw_amount", msg.GetWithdrawAmount())
	if err != nil {
		return nil, err
	}
	relayFee, err := parseAmountU64("relay_fee", msg.GetRelayFee())
	if err != nil {
		return nil, err
	}
	signerBytes, err := CanonicalAddress20("signer_address", msg.GetSignerAddress())
	if err != nil {
		return nil, err
	}
	recipientBytes, err := CanonicalAddress20("recipient_address", msg.GetRecipientAddress())
	if err != nil {
		return nil, err
	}
	recipientFr, err := AddressToFr(recipientBytes)
	if err != nil {
		return nil, err
	}
	bindingFr, err := ShieldWithdrawBindingFr(
		chainID,
		msg.GetCircuitVersion(),
		signerBytes,
		recipientBytes,
		withdrawAmount,
		relayFee,
		msg.GetChangeCommitment(),
		msg.GetChangeEncryptedMemo(),
	)
	if err != nil {
		return nil, err
	}

	switch circuitKind {
	case CircuitKindUniversalJoinSplit:
		if len(nfFrs) != int(UniversalJoinSplitInputCount) {
			return nil, fmt.Errorf("universal join-split requires %d nullifiers, got %d", UniversalJoinSplitInputCount, len(nfFrs))
		}
		return []fr.Element{
			rootFr,
			nfFrs[0],
			nfFrs[1],
			changeFr,
			{},
			Uint64ToFr(withdrawAmount),
			Uint64ToFr(relayFee),
			recipientFr,
			Uint64ToFr(uint64(shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_WITHDRAW)),
			bindingFr,
		}, nil
	case shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_WITHDRAW:
		out := make([]fr.Element, 0, len(nfFrs)+6)
		out = append(out, rootFr)
		out = append(out, nfFrs...)
		out = append(out,
			recipientFr,
			Uint64ToFr(withdrawAmount),
			Uint64ToFr(relayFee),
			changeFr,
			bindingFr,
		)
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported circuit kind %d for MsgWithdrawShield", circuitKind)
	}
}

// ExpectedPublicInputCount returns the expected public input arity for a circuit kind.
func ExpectedPublicInputCount(kind shieldv1.ShieldCircuitKindV1, inputCount, outputCount uint32) (uint32, error) {
	if inputCount == 0 || inputCount > maxVKICCount {
		return 0, fmt.Errorf("input_count %d out of range [1,%d]", inputCount, maxVKICCount)
	}
	var expected uint64
	switch kind {
	case shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_CREATE_SESSION:
		if outputCount != 1 {
			return 0, errors.New("CREATE_SESSION circuit output_count must be 1")
		}
		expected = uint64(inputCount) + 7
	case shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_DEPOSIT_SESSION:
		if outputCount != 1 {
			return 0, errors.New("DEPOSIT_SESSION circuit output_count must be 1")
		}
		expected = uint64(inputCount) + 6
	case shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_MERGE_SPLIT:
		if outputCount == 0 || outputCount > maxVKICCount {
			return 0, fmt.Errorf("MERGE_SPLIT circuit output_count %d out of range [1,%d]", outputCount, maxVKICCount)
		}
		expected = uint64(inputCount) + uint64(outputCount) + 3
	case shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_WITHDRAW:
		if outputCount != 1 {
			return 0, errors.New("WITHDRAW circuit output_count must be 1")
		}
		expected = uint64(inputCount) + 6
	case CircuitKindUniversalJoinSplit:
		if inputCount != UniversalJoinSplitInputCount || outputCount != UniversalJoinSplitOutputCount {
			return 0, fmt.Errorf("UNIVERSAL_JOIN_SPLIT circuit requires input_count=%d and output_count=%d, got (%d,%d)",
				UniversalJoinSplitInputCount, UniversalJoinSplitOutputCount, inputCount, outputCount)
		}
		expected = uint64(UniversalJoinSplitPublicInputCount)
	default:
		return 0, fmt.Errorf("unsupported circuit kind %d", kind)
	}
	if expected >= maxVKICCount {
		return 0, fmt.Errorf("expected public_input_count %d exceeds maximum %d", expected, maxVKICCount-1)
	}
	return uint32(expected), nil
}

// ValidateCircuitArityAndVK checks circuit arity invariants and, when verifying_key
// bytes are populated, decodes and precomputes the BN254 Groth16 VerifyingKey.
func ValidateCircuitArityAndVK(rec *shieldv1.ShieldCircuitRecordV1) (*VerifyingKey, error) {
	if rec == nil {
		return nil, errors.New("nil circuit record")
	}
	expectedPub, err := ExpectedPublicInputCount(rec.GetKind(), rec.GetInputCount(), rec.GetOutputCount())
	if err != nil {
		return nil, err
	}
	if rec.GetKind() == CircuitKindUniversalJoinSplit {
		if rec.GetPublicInputCount() != UniversalJoinSplitPublicInputCount {
			return nil, fmt.Errorf("UNIVERSAL_JOIN_SPLIT circuit public_input_count must be %d, got %d",
				UniversalJoinSplitPublicInputCount, rec.GetPublicInputCount())
		}
	} else if rec.GetPublicInputCount() != 0 && rec.GetPublicInputCount() != expectedPub {
		return nil, fmt.Errorf("circuit public_input_count %d does not match expected %d", rec.GetPublicInputCount(), expectedPub)
	}

	vkBytes := rec.GetVerifyingKey()
	if len(vkBytes) == 0 {
		return nil, nil
	}
	if ps := rec.GetProofSystem(); ps != shieldv1.ShieldProofSystemV1_SHIELD_PROOF_SYSTEM_V1_UNSPECIFIED &&
		ps != shieldv1.ShieldProofSystemV1_SHIELD_PROOF_SYSTEM_V1_GROTH16_BN254 {
		return nil, fmt.Errorf("unsupported proof_system %s", ps)
	}
	if vkHash := rec.GetVerifyingKeyHash(); len(vkHash) > 0 {
		sum := sha256.Sum256(vkBytes)
		if !bytes.Equal(sum[:], vkHash) {
			return nil, errors.New("verifying_key_hash mismatch")
		}
	}
	vk, err := UnmarshalVK(vkBytes)
	if err != nil {
		return nil, err
	}
	if uint32(len(vk.IC)) != expectedPub+1 {
		return nil, fmt.Errorf("verifying key IC length %d does not match expected %d", len(vk.IC), expectedPub+1)
	}
	if err := vk.Precompute(); err != nil {
		return nil, err
	}
	return vk, nil
}

func compressedFlagOK(b byte) bool {
	flag := b & compressionMask
	return flag == compressedSmallest || flag == compressedLargest
}

func decodeCompressedG1(buf []byte) (bn254.G1Affine, error) {
	var p bn254.G1Affine
	if len(buf) != g1Compressed || !compressedFlagOK(buf[0]) {
		return p, errors.New("non-canonical compressed G1 point header")
	}
	if _, err := p.SetBytes(buf); err != nil {
		return p, fmt.Errorf("invalid compressed G1 point: %w", err)
	}
	if p.IsInfinity() || !p.IsOnCurve() {
		return p, errors.New("G1 point is infinity or off curve")
	}
	return p, nil
}

func decodeCompressedG2(buf []byte) (bn254.G2Affine, error) {
	var p bn254.G2Affine
	if len(buf) != g2Compressed || !compressedFlagOK(buf[0]) {
		return p, errors.New("non-canonical compressed G2 point header")
	}
	if _, err := p.SetBytes(buf); err != nil {
		return p, fmt.Errorf("invalid compressed G2 point: %w", err)
	}
	if p.IsInfinity() || !p.IsOnCurve() || !p.IsInSubGroup() {
		return p, errors.New("G2 point is infinity, off curve, or outside prime-order subgroup")
	}
	return p, nil
}

// DecodeProof decodes and validates a 128-byte compressed BN254 Groth16 proof.
func DecodeProof(buf []byte) (Proof, error) {
	var proof Proof
	if len(buf) != ShieldProofSize {
		return proof, fmt.Errorf("proof must be %d bytes, got %d", ShieldProofSize, len(buf))
	}
	var err error
	if proof.A, err = decodeCompressedG1(buf[:g1Compressed]); err != nil {
		return proof, fmt.Errorf("proof.A: %w", err)
	}
	if proof.B, err = decodeCompressedG2(buf[g1Compressed : g1Compressed+g2Compressed]); err != nil {
		return proof, fmt.Errorf("proof.B: %w", err)
	}
	if proof.C, err = decodeCompressedG1(buf[g1Compressed+g2Compressed:]); err != nil {
		return proof, fmt.Errorf("proof.C: %w", err)
	}
	return proof, nil
}

// EncodeProof encodes a BN254 Groth16 proof into canonical 128-byte compressed form.
func EncodeProof(proof Proof) []byte {
	out := make([]byte, 0, ShieldProofSize)
	a, b, c := proof.A.Bytes(), proof.B.Bytes(), proof.C.Bytes()
	out = append(out, a[:]...)
	out = append(out, b[:]...)
	return append(out, c[:]...)
}

// MarshalVK encodes a Groth16 verifying key in canonical uncompressed BN254 format.
func MarshalVK(vk *VerifyingKey) []byte {
	out := make([]byte, 0, vkFixedPrefixLength+len(vk.IC)*g1Raw)
	a, b, g, d := vk.Alpha.RawBytes(), vk.Beta.RawBytes(), vk.Gamma.RawBytes(), vk.Delta.RawBytes()
	out = append(out, a[:]...)
	out = append(out, b[:]...)
	out = append(out, g[:]...)
	out = append(out, d[:]...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(vk.IC)))
	for i := range vk.IC {
		p := vk.IC[i].RawBytes()
		out = append(out, p[:]...)
	}
	return out
}

// UnmarshalVK decodes and strictly validates a BN254 Groth16 verifying key.
func UnmarshalVK(buf []byte) (*VerifyingKey, error) {
	if len(buf) < vkFixedPrefixLength {
		return nil, errors.New("verifying key truncated")
	}
	vk := new(VerifyingKey)
	offset := 0
	if buf[offset]&compressionMask != 0 {
		return nil, errors.New("alpha must be uncompressed")
	}
	if n, err := vk.Alpha.SetBytes(buf[offset : offset+g1Raw]); err != nil || n != g1Raw {
		return nil, fmt.Errorf("alpha: %w", err)
	}
	if !vk.Alpha.IsOnCurve() || vk.Alpha.IsInfinity() {
		return nil, errors.New("alpha is infinity or off curve")
	}
	offset += g1Raw
	for idx, dst := range []*bn254.G2Affine{&vk.Beta, &vk.Gamma, &vk.Delta} {
		if buf[offset]&compressionMask != 0 {
			return nil, fmt.Errorf("G2[%d] must be uncompressed", idx)
		}
		if n, err := dst.SetBytes(buf[offset : offset+g2Raw]); err != nil || n != g2Raw {
			return nil, fmt.Errorf("G2[%d]: %w", idx, err)
		}
		if !dst.IsOnCurve() || !dst.IsInSubGroup() || dst.IsInfinity() {
			return nil, fmt.Errorf("G2[%d] is infinity, off curve, or outside subgroup", idx)
		}
		offset += g2Raw
	}
	countU32 := binary.BigEndian.Uint32(buf[offset : offset+4])
	offset += 4
	if countU32 == 0 || countU32 > maxVKICCount || len(buf) != offset+int(countU32)*g1Raw {
		return nil, fmt.Errorf("invalid IC count %d for total length %d", countU32, len(buf))
	}
	count := int(countU32)
	vk.IC = make([]bn254.G1Affine, count)
	for i := range vk.IC {
		if buf[offset]&compressionMask != 0 {
			return nil, fmt.Errorf("IC[%d] must be uncompressed", i)
		}
		if n, err := vk.IC[i].SetBytes(buf[offset : offset+g1Raw]); err != nil || n != g1Raw {
			return nil, fmt.Errorf("IC[%d]: %w", i, err)
		}
		if !vk.IC[i].IsOnCurve() || vk.IC[i].IsInfinity() {
			return nil, fmt.Errorf("IC[%d] is infinity or off curve", i)
		}
		offset += g1Raw
	}
	return vk, nil
}

// Precompute caches e(alpha, beta), -gamma, and -delta for faster Groth16 verification.
func (vk *VerifyingKey) Precompute() error {
	alphaBeta, err := bn254.Pair([]bn254.G1Affine{vk.Alpha}, []bn254.G2Affine{vk.Beta})
	if err != nil {
		return err
	}
	vk.alphaBeta = alphaBeta
	vk.gammaNeg.Neg(&vk.Gamma)
	vk.deltaNeg.Neg(&vk.Delta)
	vk.precomputed = true
	return nil
}

func (vk *VerifyingKey) publicInputPoint(inputs []fr.Element) (bn254.G1Affine, error) {
	var sum bn254.G1Affine
	if len(inputs)+1 != len(vk.IC) {
		return sum, fmt.Errorf("expected %d public inputs, got %d", len(vk.IC)-1, len(inputs))
	}
	if _, err := sum.MultiExp(vk.IC[1:], inputs, ecc.MultiExpConfig{NbTasks: 1}); err != nil {
		return sum, err
	}
	sum.Add(&sum, &vk.IC[0])
	return sum, nil
}

// VerifyGroth16 checks e(A, B) == e(alpha, beta) * e(vk_x, gamma) * e(C, delta).
func VerifyGroth16(vk *VerifyingKey, proof Proof, inputs []fr.Element) error {
	vkX, err := vk.publicInputPoint(inputs)
	if err != nil {
		return err
	}
	if vk.precomputed {
		result, err := bn254.Pair(
			[]bn254.G1Affine{proof.A, vkX, proof.C},
			[]bn254.G2Affine{proof.B, vk.gammaNeg, vk.deltaNeg},
		)
		if err != nil {
			return err
		}
		if !result.Equal(&vk.alphaBeta) {
			return errors.New("Groth16 pairing check failed")
		}
		return nil
	}
	var negA bn254.G1Affine
	negA.Neg(&proof.A)
	ok, err := bn254.PairingCheck(
		[]bn254.G1Affine{negA, vk.Alpha, vkX, proof.C},
		[]bn254.G2Affine{proof.B, vk.Beta, vk.Gamma, vk.Delta},
	)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("Groth16 pairing check failed")
	}
	return nil
}
