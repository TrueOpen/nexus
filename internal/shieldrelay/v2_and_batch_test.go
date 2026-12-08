package shieldrelay

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/consensys/gnark-crypto/ecc/bn254"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/cosmos/cosmos-sdk/types/bech32"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	abciv1beta1 "cosmossdk.io/api/cosmos/base/abci/v1beta1"
	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	shieldv1 "github.com/TrueOpen/nexus/gen/trueopen/shield/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
)

func mustBech32Addr(t testing.TB, fill byte) string {
	t.Helper()
	raw := bytes.Repeat([]byte{fill}, 20)
	addr, err := bech32.ConvertAndEncode("trueopen", raw)
	if err != nil {
		t.Fatalf("bech32 encode: %v", err)
	}
	return addr
}

func frFromU64Byte(tag byte, idx uint64) []byte {
	var out [32]byte
	out[1] = tag
	binary.BigEndian.PutUint64(out[24:], idx)
	return out[:]
}

// groth16Trapdoor constructs a real, subgroup-valid BN254 Groth16 VerifyingKey
// for a fixed public input count and generates genuine 128-byte compressed proofs
// that satisfy e(A, B) == e(alpha, beta) * e(vk_x, gamma) * e(C, delta) iff the
// verifier constructs the exact same publicInputs vector.
type groth16Trapdoor struct {
	alphaS fr.Element
	betaS  fr.Element
	gammaS fr.Element
	deltaS fr.Element
	icS    []fr.Element
	vk     *VerifyingKey
	vkRaw  []byte
	vkHash []byte
}

func newGroth16Trapdoor(t testing.TB, publicInputCount int) *groth16Trapdoor {
	t.Helper()
	_, _, g1Gen, g2Gen := bn254.Generators()

	scalarAt := func(v uint64) fr.Element {
		var s fr.Element
		s.SetUint64(v)
		return s
	}
	g1Mul := func(s fr.Element) bn254.G1Affine {
		bi := s.BigInt(new(big.Int))
		var p bn254.G1Affine
		p.ScalarMultiplication(&g1Gen, bi)
		return p
	}
	g2Mul := func(s fr.Element) bn254.G2Affine {
		bi := s.BigInt(new(big.Int))
		var p bn254.G2Affine
		p.ScalarMultiplication(&g2Gen, bi)
		return p
	}

	td := &groth16Trapdoor{
		alphaS: scalarAt(17),
		betaS:  scalarAt(29),
		gammaS: scalarAt(43),
		deltaS: scalarAt(61),
		icS:    make([]fr.Element, publicInputCount+1),
	}
	vk := &VerifyingKey{
		Alpha: g1Mul(td.alphaS),
		Beta:  g2Mul(td.betaS),
		Gamma: g2Mul(td.gammaS),
		Delta: g2Mul(td.deltaS),
		IC:    make([]bn254.G1Affine, publicInputCount+1),
	}
	for i := 0; i <= publicInputCount; i++ {
		td.icS[i] = scalarAt(uint64(101 + 37*i))
		vk.IC[i] = g1Mul(td.icS[i])
	}
	raw := MarshalVK(vk)
	sum := sha256.Sum256(raw)
	td.vk = vk
	td.vkRaw = raw
	td.vkHash = sum[:]
	return td
}

func (td *groth16Trapdoor) prove(t testing.TB, publicInputs []fr.Element) []byte {
	t.Helper()
	if len(publicInputs)+1 != len(td.icS) {
		t.Fatalf("publicInputs len %d != expected %d", len(publicInputs), len(td.icS)-1)
	}
	_, _, g1Gen, g2Gen := bn254.Generators()

	// vk_x_s = ic_s[0] + sum_{i=0..n-1} publicInputs[i] * ic_s[i+1]
	vkXS := td.icS[0]
	for i, x := range publicInputs {
		var term fr.Element
		term.Mul(&x, &td.icS[i+1])
		vkXS.Add(&vkXS, &term)
	}

	// Choose B = beta_s * G2 (b_s = beta_s) and a_s = 97.
	// Pairing equation: a_s * beta_s = alpha_s * beta_s + vk_x_s * gamma_s + c_s * delta_s
	// => c_s = ((a_s - alpha_s) * beta_s - vk_x_s * gamma_s) / delta_s
	var aS fr.Element
	aS.SetUint64(97)

	var lhs, rhsGamma, cS, deltaInv fr.Element
	lhs.Sub(&aS, &td.alphaS)
	lhs.Mul(&lhs, &td.betaS)
	rhsGamma.Mul(&vkXS, &td.gammaS)
	cS.Sub(&lhs, &rhsGamma)
	deltaInv.Inverse(&td.deltaS)
	cS.Mul(&cS, &deltaInv)

	var p Proof
	p.A.ScalarMultiplication(&g1Gen, aS.BigInt(new(big.Int)))
	p.B.ScalarMultiplication(&g2Gen, td.betaS.BigInt(new(big.Int)))
	p.C.ScalarMultiplication(&g1Gen, cS.BigInt(new(big.Int)))
	return EncodeProof(p)
}

type v2TestBackend struct {
	fakeBackend
	isoParams      *taskv1.IsolatedSessionParamsV1
	sessionRefunds map[string][]byte
}

func (b *v2TestBackend) QueryIsolatedSessionParams(context.Context) (*taskv1.IsolatedSessionParamsV1, error) {
	return b.isoParams, nil
}

func (b *v2TestBackend) QueryShieldedSessionRefundBinding(_ context.Context, sessionID []byte) ([]byte, error) {
	rb, ok := b.sessionRefunds[string(sessionID)]
	if !ok {
		return nil, errors.New("session not found")
	}
	return rb, nil
}

func TestUniversalJoinSplitV2AllFourRPCsAndLocalGroth16(t *testing.T) {
	const chainID = "trueopen-v2-test"
	relayer := mustBech32Addr(t, 0x21)
	recipient := mustBech32Addr(t, 0x42)
	builderAddr := mustBech32Addr(t, 0x33)

	v2Trapdoor := newGroth16Trapdoor(t, int(UniversalJoinSplitPublicInputCount))
	v1WithdrawTrapdoor := newGroth16Trapdoor(t, 7)

	base := newFakeBackend()
	base.params.ShieldDenominations = []*sharedv1.Amount{
		{AtomicUnits: "100000"},
		{AtomicUnits: "500000"},
		{AtomicUnits: "1000000"},
		{AtomicUnits: "5000000"},
		{AtomicUnits: "10000000"},
	}
	base.circuits[4] = &shieldv1.ShieldCircuitRecordV1{
		CircuitVersion:   4,
		Kind:             shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_WITHDRAW,
		ProofSystem:      shieldv1.ShieldProofSystemV1_SHIELD_PROOF_SYSTEM_V1_GROTH16_BN254,
		InputCount:       1,
		OutputCount:      1,
		PublicInputCount: 7,
		Status:           shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_ACTIVE,
		VerifyingKey:     v1WithdrawTrapdoor.vkRaw,
		VerifyingKeyHash: v1WithdrawTrapdoor.vkHash,
	}
	base.circuits[5] = &shieldv1.ShieldCircuitRecordV1{
		CircuitVersion:   5,
		Kind:             CircuitKindUniversalJoinSplit,
		ProofSystem:      shieldv1.ShieldProofSystemV1_SHIELD_PROOF_SYSTEM_V1_GROTH16_BN254,
		InputCount:       UniversalJoinSplitInputCount,
		OutputCount:      UniversalJoinSplitOutputCount,
		PublicInputCount: UniversalJoinSplitPublicInputCount,
		Status:           shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_ACTIVE,
		VerifyingKey:     v2Trapdoor.vkRaw,
		VerifyingKeyHash: v2Trapdoor.vkHash,
	}

	sessionID := frFromU64Byte(0xaa, 1)
	refundBinding := frFromU64Byte(0xbb, 2)
	backend := &v2TestBackend{
		fakeBackend: *base,
		isoParams: &taskv1.IsolatedSessionParamsV1{
			IsolatedSessionEnabled: true,
			IsolatedSessionFunderTypes: []taskv1.SessionFunderKindV1{
				taskv1.SessionFunderKindV1_SESSION_FUNDER_KIND_V1_SHIELD_POOL,
			},
			IsolatedSessionAdminReserve: &sharedv1.Amount{AtomicUnits: "50000"},
		},
		sessionRefunds: map[string][]byte{
			string(sessionID): refundBinding,
		},
	}

	now := time.Now()
	svc := New(nil, Config{
		Enabled:                  true,
		ChainID:                  chainID,
		RelayerAddress:           relayer,
		MinRelayFee:              10_000,
		MaxRelayFee:              50_000,
		SupportedCircuitVersions: []uint32{4, 5},
		GasLimit:                 800_000,
		MaxConcurrent:            16,
		RequestsPerSecond:        1000,
		Burst:                    100,
		WaitConfirm:              true,
	}, backend)
	svc.nowFn = func() time.Time { return now }

	root := bytes.Repeat([]byte{0x11}, 32)
	newRoot := bytes.Repeat([]byte{0x22}, 32)
	changeCm := frFromU64Byte(0xcc, 9)
	memo := bytes.Repeat([]byte{0x5a}, 72)

	// 1. RelayCreateShieldedSession with UNIVERSAL_JOIN_SPLIT (version = 5, 2 inputs, 10 public inputs).
	createMsg := &shieldv1.MsgCreateShieldedSession{
		RelayerAddress:      relayer,
		CircuitVersion:      5,
		MerkleRoot:          root,
		Nullifiers:          [][]byte{frFromU64Byte(0x01, 10), frFromU64Byte(0x01, 11)},
		ChangeCommitment:    changeCm,
		RefundOwnerBinding:  refundBinding,
		OwnerPubkey:         bytes.Repeat([]byte{0x02}, 33),
		OwnerProofSignature: bytes.Repeat([]byte{0x01}, 64),
		InitialDeposit:      &sharedv1.Amount{AtomicUnits: "1000000"},
		AdminReserve:        &sharedv1.Amount{AtomicUnits: "50000"},
		RelayFee:            &sharedv1.Amount{AtomicUnits: "15000"},
		InitialBuilder:      builderAddr,
		ChangeEncryptedMemo: memo,
		RefundEncryptedMemo: memo,
	}
	createInputs, err := BuildCreateSessionPublicInputs(chainID, CircuitKindUniversalJoinSplit, createMsg)
	if err != nil || len(createInputs) != 10 {
		t.Fatalf("BuildCreateSessionPublicInputs: len=%d err=%v", len(createInputs), err)
	}
	// Verify Section 2 public input layout: [root, nf0, nf1, change, 0, init+admin=1050000, fee=15000, refundBind, 1, binding]
	if !createInputs[4].IsZero() || createInputs[5] != Uint64ToFr(1_050_000) || createInputs[6] != Uint64ToFr(15_000) || createInputs[8] != Uint64ToFr(1) {
		t.Fatalf("unexpected V2 CreateSession publicInputs: %+v", createInputs)
	}
	createMsg.Proof = v2Trapdoor.prove(t, createInputs)
	leafIdx := uint64(12)
	backend.submitData = mustTxMsgData(t, "/shield.v1.MsgCreateShieldedSessionResponse", &shieldv1.MsgCreateShieldedSessionResponse{
		SessionId:       sessionID,
		OwnerAddress:    "trueopen1isolatedowner",
		ChangeLeafIndex: &leafIdx,
		NewRoot:         newRoot,
	})
	cResp, err := svc.RelayCreateShieldedSession(context.Background(), connect.NewRequest(&nexusv1.RelayCreateShieldedSessionRequest{Msg: createMsg}))
	if err != nil || cResp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
		t.Fatalf("V2 CreateShieldedSession failed: status=%v reason=%q err=%v", cResp.Msg.GetRelayStatus(), cResp.Msg.GetReason(), err)
	}

	// Tampering with bound relay_fee without re-proving MUST fail local Groth16 verification BEFORE SimulateShieldMsg!
	simBefore := backend.simCalls
	submitsBefore := backend.submits
	tamperedCreate := proto.Clone(createMsg).(*shieldv1.MsgCreateShieldedSession)
	tamperedCreate.Nullifiers = [][]byte{frFromU64Byte(0x01, 90), frFromU64Byte(0x01, 91)}
	badCreateResp, _ := svc.RelayCreateShieldedSession(context.Background(), connect.NewRequest(&nexusv1.RelayCreateShieldedSessionRequest{Msg: tamperedCreate}))
	if badCreateResp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK ||
		!strings.Contains(badCreateResp.Msg.GetReason(), "Groth16") {
		t.Fatalf("expected local Groth16 precheck rejection, got status=%v reason=%q", badCreateResp.Msg.GetRelayStatus(), badCreateResp.Msg.GetReason())
	}
	if backend.simCalls != simBefore || backend.submits != submitsBefore {
		t.Fatalf("local Groth16 failure must not hit chain Simulate or Submit: sim=%d->%d sub=%d->%d",
			simBefore, backend.simCalls, submitsBefore, backend.submits)
	}

	// 2. RelayDepositShieldedSession with UNIVERSAL_JOIN_SPLIT (action_kind = 2).
	depMsg := &shieldv1.MsgDepositShieldedSession{
		RelayerAddress:      relayer,
		CircuitVersion:      5,
		MerkleRoot:          root,
		Nullifiers:          [][]byte{frFromU64Byte(0x02, 20), frFromU64Byte(0x02, 21)},
		ChangeCommitment:    changeCm,
		SessionId:           sessionID,
		DepositAmount:       &sharedv1.Amount{AtomicUnits: "500000"},
		RelayFee:            &sharedv1.Amount{AtomicUnits: "12000"},
		ChangeEncryptedMemo: memo,
	}
	depInputs, err := BuildDepositSessionPublicInputs(chainID, CircuitKindUniversalJoinSplit, depMsg, refundBinding)
	if err != nil || len(depInputs) != 10 {
		t.Fatalf("BuildDepositSessionPublicInputs: len=%d err=%v", len(depInputs), err)
	}
	if !depInputs[4].IsZero() || depInputs[5] != Uint64ToFr(500_000) || depInputs[8] != Uint64ToFr(2) {
		t.Fatalf("unexpected V2 DepositSession publicInputs: %+v", depInputs)
	}
	depMsg.Proof = v2Trapdoor.prove(t, depInputs)
	backend.submitData = mustTxMsgData(t, "/shield.v1.MsgDepositShieldedSessionResponse", &shieldv1.MsgDepositShieldedSessionResponse{
		Balance:         &sharedv1.Amount{AtomicUnits: "1500000"},
		ChangeLeafIndex: &leafIdx,
		NewRoot:         newRoot,
	})
	dResp, err := svc.RelayDepositShieldedSession(context.Background(), connect.NewRequest(&nexusv1.RelayDepositShieldedSessionRequest{Msg: depMsg}))
	if err != nil || dResp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED ||
		dResp.Msg.GetBalance().GetAtomicUnits() != "1500000" {
		t.Fatalf("V2 DepositShieldedSession failed: status=%v reason=%q err=%v", dResp.Msg.GetRelayStatus(), dResp.Msg.GetReason(), err)
	}

	// 3. RelayMergeSplitShield with UNIVERSAL_JOIN_SPLIT (action_kind = 3, public_outflow = 0, ext_lock_fr = 0).
	out0 := frFromU64Byte(0xd0, 1)
	out1 := frFromU64Byte(0xd1, 2)
	msMsg := &shieldv1.MsgMergeSplitShield{
		RelayerAddress:    relayer,
		CircuitVersion:    5,
		MerkleRoot:        root,
		Nullifiers:        [][]byte{frFromU64Byte(0x03, 30), frFromU64Byte(0x03, 31)},
		OutputCommitments: [][]byte{out0, out1},
		RelayFee:          &sharedv1.Amount{AtomicUnits: "10000"},
		EncryptedMemos:    [][]byte{memo, memo},
	}
	msInputs, err := BuildMergeSplitPublicInputs(chainID, CircuitKindUniversalJoinSplit, msMsg)
	if err != nil || len(msInputs) != 10 {
		t.Fatalf("BuildMergeSplitPublicInputs: len=%d err=%v", len(msInputs), err)
	}
	if !msInputs[5].IsZero() || !msInputs[7].IsZero() || msInputs[8] != Uint64ToFr(3) {
		t.Fatalf("unexpected V2 MergeSplit publicInputs: %+v", msInputs)
	}
	msMsg.Proof = v2Trapdoor.prove(t, msInputs)
	backend.submitData = mustTxMsgData(t, "/shield.v1.MsgMergeSplitShieldResponse", &shieldv1.MsgMergeSplitShieldResponse{
		InsertedLeaves: []*shieldv1.ShieldInsertedLeafV1{
			{OutputSlot: 0, LeafIndex: 20, NoteCommitment: out0},
			{OutputSlot: 1, LeafIndex: 21, NoteCommitment: out1},
		},
		NewRoot: newRoot,
	})
	msResp, err := svc.RelayMergeSplitShield(context.Background(), connect.NewRequest(&nexusv1.RelayMergeSplitShieldRequest{Msg: msMsg}))
	if err != nil || msResp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED ||
		len(msResp.Msg.GetInsertedLeaves()) != 2 {
		t.Fatalf("V2 MergeSplitShield failed: status=%v reason=%q err=%v", msResp.Msg.GetRelayStatus(), msResp.Msg.GetReason(), err)
	}

	// 4. RelayWithdrawShield with UNIVERSAL_JOIN_SPLIT (action_kind = 4) AND V1 (version = 4, 7 public inputs).
	wMsgV2 := &shieldv1.MsgWithdrawShield{
		SignerAddress:    relayer,
		RecipientAddress: recipient,
		CircuitVersion:   5,
		MerkleRoot:       root,
		Nullifiers:       [][]byte{frFromU64Byte(0x04, 40), frFromU64Byte(0x04, 41)},
		ChangeCommitment: make([]byte, 32),
		WithdrawAmount:   &sharedv1.Amount{AtomicUnits: "1000000"},
		RelayFee:         &sharedv1.Amount{AtomicUnits: "20000"},
	}
	wInputsV2, err := BuildWithdrawPublicInputs(chainID, CircuitKindUniversalJoinSplit, wMsgV2)
	if err != nil || len(wInputsV2) != 10 {
		t.Fatalf("BuildWithdrawPublicInputs V2: len=%d err=%v", len(wInputsV2), err)
	}
	if !wInputsV2[4].IsZero() || wInputsV2[5] != Uint64ToFr(1_000_000) || wInputsV2[8] != Uint64ToFr(4) {
		t.Fatalf("unexpected V2 Withdraw publicInputs: %+v", wInputsV2)
	}
	wMsgV2.Proof = v2Trapdoor.prove(t, wInputsV2)
	backend.submitData = mustTxMsgData(t, "/shield.v1.MsgWithdrawShieldResponse", &shieldv1.MsgWithdrawShieldResponse{
		NewRoot: newRoot,
	})
	wRespV2, err := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{Msg: wMsgV2}))
	if err != nil || wRespV2.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
		t.Fatalf("V2 WithdrawShield failed: status=%v reason=%q err=%v", wRespV2.Msg.GetRelayStatus(), wRespV2.Msg.GetReason(), err)
	}

	// Verify V1 Withdraw publicInputs (7 elements) remains 100% untouched.
	wMsgV1 := &shieldv1.MsgWithdrawShield{
		SignerAddress:    relayer,
		RecipientAddress: recipient,
		CircuitVersion:   4,
		MerkleRoot:       root,
		Nullifiers:       [][]byte{frFromU64Byte(0x04, 50)},
		ChangeCommitment: make([]byte, 32),
		WithdrawAmount:   &sharedv1.Amount{AtomicUnits: "1000000"},
		RelayFee:         &sharedv1.Amount{AtomicUnits: "20000"},
	}
	wInputsV1, err := BuildWithdrawPublicInputs(chainID, shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_WITHDRAW, wMsgV1)
	if err != nil || len(wInputsV1) != 7 {
		t.Fatalf("BuildWithdrawPublicInputs V1: len=%d err=%v", len(wInputsV1), err)
	}
	wMsgV1.Proof = v1WithdrawTrapdoor.prove(t, wInputsV1)
	wRespV1, err := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{Msg: wMsgV1}))
	if err != nil || wRespV1.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
		t.Fatalf("V1 WithdrawShield failed: status=%v reason=%q err=%v", wRespV1.Msg.GetRelayStatus(), wRespV1.Msg.GetReason(), err)
	}

	// 5. Transition UNIVERSAL_JOIN_SPLIT (version = 5) to WITHDRAW_ONLY -> only RelayWithdrawShield is permitted!
	backend.circuits[5].Status = shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_WITHDRAW_ONLY
	now = now.Add(metadataCacheTTL + time.Second)

	createMsgWO := proto.Clone(createMsg).(*shieldv1.MsgCreateShieldedSession)
	createMsgWO.Nullifiers = [][]byte{frFromU64Byte(0x05, 60), frFromU64Byte(0x05, 61)}
	woCreate, _ := svc.RelayCreateShieldedSession(context.Background(), connect.NewRequest(&nexusv1.RelayCreateShieldedSessionRequest{Msg: createMsgWO}))
	if woCreate.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK ||
		!strings.Contains(woCreate.Msg.GetReason(), "WITHDRAW_ONLY") {
		t.Fatalf("expected WITHDRAW_ONLY rejection on CreateSession, got status=%v reason=%q", woCreate.Msg.GetRelayStatus(), woCreate.Msg.GetReason())
	}

	depMsgWO := proto.Clone(depMsg).(*shieldv1.MsgDepositShieldedSession)
	depMsgWO.Nullifiers = [][]byte{frFromU64Byte(0x05, 62), frFromU64Byte(0x05, 63)}
	woDep, _ := svc.RelayDepositShieldedSession(context.Background(), connect.NewRequest(&nexusv1.RelayDepositShieldedSessionRequest{Msg: depMsgWO}))
	if woDep.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK ||
		!strings.Contains(woDep.Msg.GetReason(), "WITHDRAW_ONLY") {
		t.Fatalf("expected WITHDRAW_ONLY rejection on DepositSession, got status=%v reason=%q", woDep.Msg.GetRelayStatus(), woDep.Msg.GetReason())
	}

	msMsgWO := proto.Clone(msMsg).(*shieldv1.MsgMergeSplitShield)
	msMsgWO.Nullifiers = [][]byte{frFromU64Byte(0x05, 64), frFromU64Byte(0x05, 65)}
	woMS, _ := svc.RelayMergeSplitShield(context.Background(), connect.NewRequest(&nexusv1.RelayMergeSplitShieldRequest{Msg: msMsgWO}))
	if woMS.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK ||
		!strings.Contains(woMS.Msg.GetReason(), "WITHDRAW_ONLY") {
		t.Fatalf("expected WITHDRAW_ONLY rejection on MergeSplit, got status=%v reason=%q", woMS.Msg.GetRelayStatus(), woMS.Msg.GetReason())
	}

	wMsgWO := proto.Clone(wMsgV2).(*shieldv1.MsgWithdrawShield)
	wMsgWO.Nullifiers = [][]byte{frFromU64Byte(0x05, 66), frFromU64Byte(0x05, 67)}
	wInputsWO, _ := BuildWithdrawPublicInputs(chainID, CircuitKindUniversalJoinSplit, wMsgWO)
	wMsgWO.Proof = v2Trapdoor.prove(t, wInputsWO)
	woWithdraw, _ := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{Msg: wMsgWO}))
	if woWithdraw.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
		t.Fatalf("expected WITHDRAW_ONLY UNIVERSAL_JOIN_SPLIT to permit RelayWithdrawShield, got status=%v reason=%q",
			woWithdraw.Msg.GetRelayStatus(), woWithdraw.Msg.GetReason())
	}
}

func TestZeroChangeDustSweepExitAndCanonicalAdminReserve(t *testing.T) {
	const relayer = "trueopen1relayer"
	base := newFakeBackend()
	base.params.ShieldDenominations = []*sharedv1.Amount{
		{AtomicUnits: "100000"},
		{AtomicUnits: "500000"},
		{AtomicUnits: "1000000"},
		{AtomicUnits: "5000000"},
		{AtomicUnits: "10000000"},
		{AtomicUnits: "50000000"},
		{AtomicUnits: "100000000"},
	}
	base.params.ShieldRelayFeeMax = &sharedv1.Amount{AtomicUnits: "100000"}
	base.circuits[5] = &shieldv1.ShieldCircuitRecordV1{
		CircuitVersion:   5,
		Kind:             CircuitKindUniversalJoinSplit,
		InputCount:       2,
		OutputCount:      2,
		PublicInputCount: 10,
		Status:           shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_ACTIVE,
	}

	backend := &v2TestBackend{
		fakeBackend: *base,
		isoParams: &taskv1.IsolatedSessionParamsV1{
			IsolatedSessionEnabled: true,
			IsolatedSessionFunderTypes: []taskv1.SessionFunderKindV1{
				taskv1.SessionFunderKindV1_SESSION_FUNDER_KIND_V1_SHIELD_POOL,
			},
			IsolatedSessionAdminReserve: &sharedv1.Amount{AtomicUnits: "50000"},
		},
	}

	svc := New(nil, Config{
		Enabled:                  true,
		RelayerAddress:           relayer,
		MinRelayFee:              10_000,
		MaxRelayFee:              50_000,
		SupportedCircuitVersions: []uint32{1, 4, 5},
		GasLimit:                 600_000,
		MaxConcurrent:            8,
		RequestsPerSecond:        1000,
		Burst:                    50,
		WaitConfirm:              true,
	}, backend)

	root := bytes.Repeat([]byte{0x11}, 32)
	proof := bytes.Repeat([]byte{0x80}, 128)
	backend.submitData = mustTxMsgData(t, "/shield.v1.MsgWithdrawShieldResponse", &shieldv1.MsgWithdrawShieldResponse{
		NewRoot: bytes.Repeat([]byte{0x22}, 32),
	})

	// 1. Overflow-safe cap helper check.
	if got := dustSweepRelayFeeCap(math.MaxUint64-10, base.params); got != math.MaxUint64 {
		t.Fatalf("dustSweepRelayFeeCap overflow should saturate to MaxUint64, got %d", got)
	}
	if got := dustSweepRelayFeeCap(100_000, base.params); got != 199_999 {
		t.Fatalf("dustSweepRelayFeeCap = %d, want 199999", got)
	}

	// 2. Zero-change dust-sweep exit allows relay_fee up to 100_000 + (100_000 - 1) = 199_999.
	for idx, fee := range []string{"145813", "199999"} {
		resp, err := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
			Msg: &shieldv1.MsgWithdrawShield{
				SignerAddress:    relayer,
				RecipientAddress: "trueopen1recipient",
				CircuitVersion:   5,
				Proof:            proof,
				MerkleRoot:       root,
				Nullifiers:       [][]byte{frFromU64Byte(0x10, uint64(idx*2+1)), frFromU64Byte(0x10, uint64(idx*2+2))},
				ChangeCommitment: make([]byte, 32), // zero change -> full exit dust sweep
				WithdrawAmount:   &sharedv1.Amount{AtomicUnits: "1000000"},
				RelayFee:         &sharedv1.Amount{AtomicUnits: fee},
			},
		}))
		if err != nil || resp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
			t.Fatalf("dust-sweep fee %s should succeed: status=%v reason=%q err=%v", fee, resp.Msg.GetRelayStatus(), resp.Msg.GetReason(), err)
		}
	}

	// 3. Zero-change withdraw exceeding 199_999 (200_000) OR below MinRelayFee (9_999) OR non-denomination withdraw_amount MUST reject.
	rejectCases := []struct {
		name           string
		withdrawAmount string
		relayFee       string
		nonzeroChange  bool
	}{
		{"above dust-sweep cap", "1000000", "200000", false},
		{"below min_relay_fee", "1000000", "9999", false},
		{"non-denomination withdraw_amount", "1145813", "15000", false},
		{"nonzero change_commitment cannot use dust-sweep fee", "1000000", "145813", true},
	}
	for i, tc := range rejectCases {
		cm := make([]byte, 32)
		if tc.nonzeroChange {
			cm = frFromU64Byte(0x77, uint64(i+1))
		}
		resp, _ := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
			Msg: &shieldv1.MsgWithdrawShield{
				SignerAddress:    relayer,
				RecipientAddress: "trueopen1recipient",
				CircuitVersion:   5,
				Proof:            proof,
				MerkleRoot:       root,
				Nullifiers:       [][]byte{frFromU64Byte(0x11, uint64(i*2+1)), frFromU64Byte(0x11, uint64(i*2+2))},
				ChangeCommitment: cm,
				WithdrawAmount:   &sharedv1.Amount{AtomicUnits: tc.withdrawAmount},
				RelayFee:         &sharedv1.Amount{AtomicUnits: tc.relayFee},
			},
		}))
		if resp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK {
			t.Fatalf("case %q: expected REJECTED_PRECHECK, got %v (reason=%q)", tc.name, resp.Msg.GetRelayStatus(), resp.Msg.GetReason())
		}
	}

	// 4. Canonical admin_reserve exact equality on RelayCreateShieldedSession.
	backend.submitData = mustTxMsgData(t, "/shield.v1.MsgCreateShieldedSessionResponse", &shieldv1.MsgCreateShieldedSessionResponse{
		SessionId:    frFromU64Byte(0x99, 1),
		OwnerAddress: "trueopen1owner",
		NewRoot:      bytes.Repeat([]byte{0x33}, 32),
	})
	for i, badReserve := range []string{"49999", "100000"} {
		resp, _ := svc.RelayCreateShieldedSession(context.Background(), connect.NewRequest(&nexusv1.RelayCreateShieldedSessionRequest{
			Msg: &shieldv1.MsgCreateShieldedSession{
				RelayerAddress:      relayer,
				CircuitVersion:      1,
				Proof:               proof,
				MerkleRoot:          root,
				Nullifiers:          [][]byte{frFromU64Byte(0x12, uint64(i+1))},
				ChangeCommitment:    make([]byte, 32),
				RefundOwnerBinding:  frFromU64Byte(0x13, 1),
				OwnerPubkey:         bytes.Repeat([]byte{0x02}, 33),
				OwnerProofSignature: bytes.Repeat([]byte{0x01}, 64),
				InitialDeposit:      &sharedv1.Amount{AtomicUnits: "1000000"},
				AdminReserve:        &sharedv1.Amount{AtomicUnits: badReserve},
				RelayFee:            &sharedv1.Amount{AtomicUnits: "20000"},
				InitialBuilder:      relayer,
			},
		}))
		if resp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK ||
			!strings.Contains(resp.Msg.GetReason(), "isolated_session_admin_reserve") {
			t.Fatalf("non-canonical admin_reserve=%s: expected REJECTED_PRECHECK, got status=%v reason=%q",
				badReserve, resp.Msg.GetRelayStatus(), resp.Msg.GetReason())
		}
	}
}

// simulatedBlockChainBackend models a realistic block-producing chain submitter:
//   - Per-account sequence mutex + 1 block confirmation latency (blockLatency) per submitted sdk.Tx;
//   - Packs N messages in SubmitShieldBatch into 1 sdk.Tx (1 sequence, 1 block wait) and produces
//     per-message MsgResponses[0..N-1] in TxMsgData;
//   - Supports injecting poisoned nullifiers that fail at Broadcast/CheckTx or DeliverTx.
type simulatedBlockChainBackend struct {
	params            *shieldv1.ShieldParamsV1
	circuits          map[uint32]*shieldv1.ShieldCircuitRecordV1
	spendable         map[string]bool
	blockLatency      time.Duration
	serialPerAccount  bool
	poisonCheckTxNf   map[string]string
	poisonDeliverTxNf map[string]string

	accountMu sync.Mutex // models 1-tx-per-block-per-account serial sequence commit when serialPerAccount is true

	txMu          sync.Mutex
	txSeq         uint64
	committedTxs  map[string]chaincli.TxResult
	batchSizes    []int
	packedFirstNf [][]byte
}

func newSimulatedBlockChainBackend(blockLatency time.Duration, serialPerAccount bool) *simulatedBlockChainBackend {
	root := bytes.Repeat([]byte{0x11}, 32)
	return &simulatedBlockChainBackend{
		params: &shieldv1.ShieldParamsV1{
			SchemaVersion: 1,
			ShieldPaused:  false,
			ShieldDenominations: []*sharedv1.Amount{
				{AtomicUnits: "100000"},
				{AtomicUnits: "1000000"},
			},
			ShieldRelayFeeMax:     &sharedv1.Amount{AtomicUnits: "100000"},
			MaxEncryptedMemoBytes: 256,
		},
		circuits: map[uint32]*shieldv1.ShieldCircuitRecordV1{
			5: {
				CircuitVersion:   5,
				Kind:             CircuitKindUniversalJoinSplit,
				InputCount:       2,
				OutputCount:      2,
				PublicInputCount: 10,
				Status:           shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_ACTIVE,
			},
		},
		spendable:         map[string]bool{string(root): true},
		blockLatency:      blockLatency,
		serialPerAccount:  serialPerAccount,
		poisonCheckTxNf:   make(map[string]string),
		poisonDeliverTxNf: make(map[string]string),
		committedTxs:      make(map[string]chaincli.TxResult),
	}
}

func (b *simulatedBlockChainBackend) QueryShieldParams(context.Context) (*shieldv1.QueryShieldParamsResponse, error) {
	return &shieldv1.QueryShieldParamsResponse{Params: b.params}, nil
}

func (b *simulatedBlockChainBackend) QueryShieldCircuit(_ context.Context, v uint32) (*shieldv1.QueryShieldCircuitResponse, error) {
	return &shieldv1.QueryShieldCircuitResponse{Circuit: b.circuits[v]}, nil
}

func (b *simulatedBlockChainBackend) QueryShieldRootHistory(_ context.Context, root []byte) (*shieldv1.QueryShieldRootHistoryResponse, error) {
	ok := b.spendable[string(root)]
	return &shieldv1.QueryShieldRootHistoryResponse{Known: ok, Spendable: ok}, nil
}

func (b *simulatedBlockChainBackend) QueryShieldNullifier(context.Context, []byte) (*shieldv1.QueryShieldNullifierResponse, error) {
	return &shieldv1.QueryShieldNullifierResponse{Spent: false}, nil
}

func (b *simulatedBlockChainBackend) SimulateShieldMsg(context.Context, string, string, proto.Message, uint64) (chaincli.SimResult, error) {
	return chaincli.SimResult{OK: true, GasEstimate: 280_000}, nil
}

func (b *simulatedBlockChainBackend) SubmitShieldMsg(ctx context.Context, kind, typeURL string, msg proto.Message, gasLimit uint64) (chaincli.TxResult, error) {
	return b.SubmitShieldBatch(ctx, []chaincli.ShieldBatchMsg{{Kind: kind, TypeURL: typeURL, Msg: msg}}, gasLimit)
}

func extractMsgTagAndNullifiers(m proto.Message) (uint64, [][]byte) {
	var nfs [][]byte
	switch typed := m.(type) {
	case *shieldv1.MsgCreateShieldedSession:
		nfs = typed.GetNullifiers()
	case *shieldv1.MsgDepositShieldedSession:
		nfs = typed.GetNullifiers()
	case *shieldv1.MsgMergeSplitShield:
		nfs = typed.GetNullifiers()
	case *shieldv1.MsgWithdrawShield:
		nfs = typed.GetNullifiers()
	}
	var tag uint64
	if len(nfs) > 0 && len(nfs[0]) == 32 {
		tag = binary.BigEndian.Uint64(nfs[0][24:])
	}
	return tag, nfs
}

func (b *simulatedBlockChainBackend) SubmitShieldBatch(ctx context.Context, msgs []chaincli.ShieldBatchMsg, _ uint64) (chaincli.TxResult, error) {
	if b.serialPerAccount {
		b.accountMu.Lock()
		defer b.accountMu.Unlock()
	}

	// CheckTx inspection: if any message in the sdk.Tx carries a CheckTx-poisoned nullifier, reject the whole tx.
	for _, item := range msgs {
		_, nfs := extractMsgTagAndNullifiers(item.Msg)
		for _, nf := range nfs {
			if reason, poisoned := b.poisonCheckTxNf[string(nf)]; poisoned {
				return chaincli.TxResult{
					Code:      18,
					Codespace: "shield",
					RawLog:    reason,
				}, errors.New(reason)
			}
		}
	}

	b.txMu.Lock()
	b.txSeq++
	seq := b.txSeq
	b.batchSizes = append(b.batchSizes, len(msgs))
	if len(msgs) > 1 {
		firstNfs := make([][]byte, len(msgs))
		for i, m := range msgs {
			_, nfs := extractMsgTagAndNullifiers(m.Msg)
			if len(nfs) > 0 {
				firstNfs[i] = bytes.Clone(nfs[0])
			}
		}
		b.packedFirstNf = append(b.packedFirstNf, flattenFirstTagBytes(firstNfs))
	}
	txHash := make([]byte, 32)
	binary.BigEndian.PutUint64(txHash[24:], seq)
	b.txMu.Unlock()

	// Build DeliverTx outcome (committed after blockLatency).
	deliverErrReason := ""
	for _, item := range msgs {
		_, nfs := extractMsgTagAndNullifiers(item.Msg)
		for _, nf := range nfs {
			if reason, poisoned := b.poisonDeliverTxNf[string(nf)]; poisoned {
				deliverErrReason = reason
				break
			}
		}
		if deliverErrReason != "" {
			break
		}
	}

	var committed chaincli.TxResult
	if deliverErrReason != "" {
		committed = chaincli.TxResult{
			TxHash:    txHash,
			Code:      19,
			Codespace: "shield",
			Height:    int64(1000 + seq),
			RawLog:    deliverErrReason,
		}
	} else {
		anys := make([]*anypb.Any, len(msgs))
		for i, item := range msgs {
			tag, _ := extractMsgTagAndNullifiers(item.Msg)
			leafIdx := 5000 + tag
			newRoot := frFromU64Byte(0xee, tag)
			var (
				respTypeURL string
				respMsg     proto.Message
			)
			switch item.Msg.(type) {
			case *shieldv1.MsgCreateShieldedSession:
				respTypeURL = "/shield.v1.MsgCreateShieldedSessionResponse"
				respMsg = &shieldv1.MsgCreateShieldedSessionResponse{
					SessionId:       frFromU64Byte(0xca, tag),
					OwnerAddress:    fmt.Sprintf("trueopen1owner%d", tag),
					ChangeLeafIndex: &leafIdx,
					NewRoot:         newRoot,
				}
			case *shieldv1.MsgDepositShieldedSession:
				respTypeURL = "/shield.v1.MsgDepositShieldedSessionResponse"
				respMsg = &shieldv1.MsgDepositShieldedSessionResponse{
					Balance:         &sharedv1.Amount{AtomicUnits: fmt.Sprintf("%d", 1_000_000+tag)},
					ChangeLeafIndex: &leafIdx,
					NewRoot:         newRoot,
				}
			case *shieldv1.MsgMergeSplitShield:
				respTypeURL = "/shield.v1.MsgMergeSplitShieldResponse"
				respMsg = &shieldv1.MsgMergeSplitShieldResponse{
					InsertedLeaves: []*shieldv1.ShieldInsertedLeafV1{
						{OutputSlot: 0, LeafIndex: leafIdx, NoteCommitment: frFromU64Byte(0xcb, tag)},
					},
					NewRoot: newRoot,
				}
			case *shieldv1.MsgWithdrawShield:
				respTypeURL = "/shield.v1.MsgWithdrawShieldResponse"
				respMsg = &shieldv1.MsgWithdrawShieldResponse{
					ChangeLeafIndex: &leafIdx,
					NewRoot:         newRoot,
				}
			}
			val, _ := proto.Marshal(respMsg)
			anys[i] = &anypb.Any{TypeUrl: respTypeURL, Value: val}
		}
		rawData, _ := proto.Marshal(&abciv1beta1.TxMsgData{MsgResponses: anys})
		committed = chaincli.TxResult{
			TxHash: txHash,
			Code:   0,
			Height: int64(1000 + seq),
			Data:   rawData,
		}
	}

	if b.serialPerAccount && b.blockLatency > 0 {
		// Models single-account 1-tx-per-block throughput ceiling (~1.25 RPS at 800ms block time).
		timer := time.NewTimer(b.blockLatency)
		select {
		case <-ctx.Done():
			timer.Stop()
			return chaincli.TxResult{}, ctx.Err()
		case <-timer.C:
		}
		b.txMu.Lock()
		b.committedTxs[string(txHash)] = committed
		b.txMu.Unlock()
		return chaincli.TxResult{TxHash: txHash, Code: 0}, nil
	}

	// Non-blocking CheckTx broadcast; block commits asynchronously after blockLatency.
	go func() {
		if b.blockLatency > 0 {
			time.Sleep(b.blockLatency)
		}
		b.txMu.Lock()
		b.committedTxs[string(txHash)] = committed
		b.txMu.Unlock()
	}()
	return chaincli.TxResult{TxHash: txHash, Code: 0}, nil
}

func (b *simulatedBlockChainBackend) QueryTx(_ context.Context, txHash []byte) (chaincli.TxResult, error) {
	b.txMu.Lock()
	res, ok := b.committedTxs[string(txHash)]
	b.txMu.Unlock()
	if !ok {
		return chaincli.TxResult{}, chaincli.ErrNotFound
	}
	return res, nil
}

func flattenFirstTagBytes(nfs [][]byte) []byte {
	out := make([]byte, len(nfs))
	for i, nf := range nfs {
		if len(nf) == 32 {
			out[i] = nf[31]
		}
	}
	return out
}

func TestBatchCoalescerShuffleNullifierCollisionAndWorkerPool(t *testing.T) {
	const relayer = "trueopen1relayer"
	root := bytes.Repeat([]byte{0x11}, 32)
	proof := bytes.Repeat([]byte{0x80}, 128)

	// 1. Mixed 16-request batch across all 4 RPCs: verify crypto/rand shuffle + exact per-caller MsgResponse demux!
	backend := newSimulatedBlockChainBackend(20*time.Millisecond, false)
	svc := New(nil, Config{
		Enabled:                  true,
		RelayerAddress:           relayer,
		MinRelayFee:              10_000,
		MaxRelayFee:              50_000,
		SupportedCircuitVersions: []uint32{5},
		GasLimit:                 600_000,
		MaxConcurrent:            32,
		RequestsPerSecond:        10_000,
		Burst:                    100,
		WaitConfirm:              true,
		BatchWindow:              80 * time.Millisecond,
		MaxBatchSize:             16,
		FixedBatchWindow:         true,
		TxWait:                   chaincli.TxWait{Interval: 5 * time.Millisecond, Timeout: 2 * time.Second},
	}, backend)
	defer svc.Close()

	const batchN = 16
	var wg sync.WaitGroup
	wg.Add(batchN)
	errs := make(chan error, batchN)

	for idx := 0; idx < batchN; idx++ {
		tag := uint64(idx + 1)
		go func(i int, tag uint64) {
			defer wg.Done()
			nf0 := frFromU64Byte(0x20, tag)
			nf1 := frFromU64Byte(0x21, tag)
			wantLeaf := 5000 + tag
			wantRoot := frFromU64Byte(0xee, tag)

			switch i % 4 {
			case 0:
				r, err := svc.RelayCreateShieldedSession(context.Background(), connect.NewRequest(&nexusv1.RelayCreateShieldedSessionRequest{
					Msg: &shieldv1.MsgCreateShieldedSession{
						RelayerAddress:      relayer,
						CircuitVersion:      5,
						Proof:               proof,
						MerkleRoot:          root,
						Nullifiers:          [][]byte{nf0, nf1},
						ChangeCommitment:    frFromU64Byte(0x30, tag),
						RefundOwnerBinding:  frFromU64Byte(0x31, tag),
						OwnerPubkey:         bytes.Repeat([]byte{0x02}, 33),
						OwnerProofSignature: bytes.Repeat([]byte{0x01}, 64),
						InitialDeposit:      &sharedv1.Amount{AtomicUnits: "1000000"},
						AdminReserve:        &sharedv1.Amount{AtomicUnits: "50000"},
						RelayFee:            &sharedv1.Amount{AtomicUnits: "10000"},
						InitialBuilder:      relayer,
					},
				}))
				if err != nil || r.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
					errs <- fmt.Errorf("caller %d CreateSession failed: %v %+v", i, err, r.Msg)
					return
				}
				if !bytes.Equal(r.Msg.GetSessionId(), frFromU64Byte(0xca, tag)) ||
					r.Msg.GetOwnerAddress() != fmt.Sprintf("trueopen1owner%d", tag) ||
					r.Msg.GetChangeLeafIndex() != wantLeaf ||
					!bytes.Equal(r.Msg.GetNewRoot(), wantRoot) {
					errs <- fmt.Errorf("caller %d CreateSession wrong demuxed response: %+v", i, r.Msg)
				}
			case 1:
				r, err := svc.RelayDepositShieldedSession(context.Background(), connect.NewRequest(&nexusv1.RelayDepositShieldedSessionRequest{
					Msg: &shieldv1.MsgDepositShieldedSession{
						RelayerAddress:   relayer,
						CircuitVersion:   5,
						Proof:            proof,
						MerkleRoot:       root,
						Nullifiers:       [][]byte{nf0, nf1},
						ChangeCommitment: frFromU64Byte(0x30, tag),
						SessionId:        frFromU64Byte(0x32, tag),
						DepositAmount:    &sharedv1.Amount{AtomicUnits: "1000000"},
						RelayFee:         &sharedv1.Amount{AtomicUnits: "10000"},
					},
				}))
				if err != nil || r.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
					errs <- fmt.Errorf("caller %d DepositSession failed: %v %+v", i, err, r.Msg)
					return
				}
				if r.Msg.GetBalance().GetAtomicUnits() != fmt.Sprintf("%d", 1_000_000+tag) ||
					r.Msg.GetChangeLeafIndex() != wantLeaf ||
					!bytes.Equal(r.Msg.GetNewRoot(), wantRoot) {
					errs <- fmt.Errorf("caller %d DepositSession wrong demuxed response: %+v", i, r.Msg)
				}
			case 2:
				r, err := svc.RelayMergeSplitShield(context.Background(), connect.NewRequest(&nexusv1.RelayMergeSplitShieldRequest{
					Msg: &shieldv1.MsgMergeSplitShield{
						RelayerAddress:    relayer,
						CircuitVersion:    5,
						Proof:             proof,
						MerkleRoot:        root,
						Nullifiers:        [][]byte{nf0, nf1},
						OutputCommitments: [][]byte{frFromU64Byte(0x33, tag), make([]byte, 32)},
						RelayFee:          &sharedv1.Amount{AtomicUnits: "10000"},
					},
				}))
				if err != nil || r.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
					errs <- fmt.Errorf("caller %d MergeSplit failed: %v %+v", i, err, r.Msg)
					return
				}
				leaves := r.Msg.GetInsertedLeaves()
				if len(leaves) != 1 || leaves[0].GetLeafIndex() != wantLeaf || !bytes.Equal(r.Msg.GetNewRoot(), wantRoot) {
					errs <- fmt.Errorf("caller %d MergeSplit wrong demuxed response: %+v", i, r.Msg)
				}
			case 3:
				r, err := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
					Msg: &shieldv1.MsgWithdrawShield{
						SignerAddress:    relayer,
						RecipientAddress: "trueopen1recipient",
						CircuitVersion:   5,
						Proof:            proof,
						MerkleRoot:       root,
						Nullifiers:       [][]byte{nf0, nf1},
						ChangeCommitment: frFromU64Byte(0x30, tag),
						WithdrawAmount:   &sharedv1.Amount{AtomicUnits: "1000000"},
						RelayFee:         &sharedv1.Amount{AtomicUnits: "10000"},
					},
				}))
				if err != nil || r.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
					errs <- fmt.Errorf("caller %d Withdraw failed: %v %+v", i, err, r.Msg)
					return
				}
				if r.Msg.GetChangeLeafIndex() != wantLeaf || !bytes.Equal(r.Msg.GetNewRoot(), wantRoot) {
					errs <- fmt.Errorf("caller %d Withdraw wrong demuxed response: %+v", i, r.Msg)
				}
			}
		}(idx, tag)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}

	if len(backend.batchSizes) != 1 || backend.batchSizes[0] != batchN {
		t.Fatalf("expected 1 single batch tx of size %d, got %v", batchN, backend.batchSizes)
	}
	// Verify crypto/rand Fisher-Yates shuffle did not leave sorted ascending [1..16] order.
	packedOrder := backend.packedFirstNf[0]
	isSorted := slices.IsSorted(packedOrder)
	if isSorted {
		t.Fatalf("expected crypto/rand Fisher-Yates permutation to shuffle packed messages, got sorted %v", packedOrder)
	}

	// 2. Direct BatchCoalescer in-batch nullifier collision prevention:
	// Two concurrent requests sharing nfDup arrive in the same 60ms batch window alongside 4 valid requests.
	coalBackend := newSimulatedBlockChainBackend(15*time.Millisecond, false)
	coalescer := NewBatchCoalescer(BatchCoalescerConfig{
		BatchWindow:      60 * time.Millisecond,
		MaxBatchSize:     16,
		PerMsgGasLimit:   600_000,
		WaitConfirm:      true,
		TxWait:           chaincli.TxWait{Interval: 5 * time.Millisecond, Timeout: 2 * time.Second},
		PrimarySubmitter: coalBackend,
	})
	defer coalescer.Close()

	var (
		committedCount atomic.Int32
		dupRejectCount atomic.Int32
		cWg            sync.WaitGroup
	)
	nfDup := frFromU64Byte(0xfe, 999)
	for i := 0; i < 6; i++ {
		cWg.Add(1)
		go func(idx int) {
			defer cWg.Done()
			nf0 := frFromU64Byte(0x40, uint64(idx+1))
			if idx < 2 {
				nf0 = nfDup // idx 0 and 1 collide on nfDup!
			}
			nf1 := frFromU64Byte(0x41, uint64(idx+1))
			out := coalescer.Submit(context.Background(), BatchRequest{
				Kind:    "MsgWithdrawShield",
				TypeURL: chaincli.TypeURLMsgWithdrawShield,
				Msg: &shieldv1.MsgWithdrawShield{
					SignerAddress:    relayer,
					RecipientAddress: "trueopen1recipient",
					CircuitVersion:   5,
					Nullifiers:       [][]byte{nf0, nf1},
				},
				Nullifiers: [][]byte{nf0, nf1},
			})
			switch out.Status {
			case nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED:
				committedCount.Add(1)
			case nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK:
				if strings.Contains(out.Reason, "duplicate nullifier in flight") {
					dupRejectCount.Add(1)
				}
			}
		}(i)
	}
	cWg.Wait()
	if committedCount.Load() != 5 || dupRejectCount.Load() != 1 {
		t.Fatalf("expected 5 COMMITTED and 1 duplicate nullifier precheck rejection, got committed=%d dupRejected=%d",
			committedCount.Load(), dupRejectCount.Load())
	}
	if len(coalBackend.batchSizes) != 1 || coalBackend.batchSizes[0] != 5 {
		t.Fatalf("duplicate nullifier must not poison batch or trigger bisection: batchSizes=%v", coalBackend.batchSizes)
	}

	// 3. Multi-Relayer Worker Pool sharding across 2 submitters (Primary + 1 AdditionalSubmitter).
	w1 := newSimulatedBlockChainBackend(20*time.Millisecond, true)
	w2 := newSimulatedBlockChainBackend(20*time.Millisecond, true)
	shardedCoalescer := NewBatchCoalescer(BatchCoalescerConfig{
		BatchWindow:          50 * time.Millisecond,
		MaxBatchSize:         8,
		PerMsgGasLimit:       600_000,
		WaitConfirm:          true,
		TxWait:               chaincli.TxWait{Interval: 5 * time.Millisecond, Timeout: 2 * time.Second},
		PrimarySubmitter:     w1,
		AdditionalSubmitters: []TxSubmitter{w2},
	})
	defer shardedCoalescer.Close()

	var sWg sync.WaitGroup
	for i := 0; i < 16; i++ {
		sWg.Add(1)
		go func(idx int) {
			defer sWg.Done()
			nf0 := frFromU64Byte(0x50, uint64(idx+1))
			nf1 := frFromU64Byte(0x51, uint64(idx+1))
			out := shardedCoalescer.Submit(context.Background(), BatchRequest{
				Kind:       "MsgWithdrawShield",
				TypeURL:    chaincli.TypeURLMsgWithdrawShield,
				Msg:        &shieldv1.MsgWithdrawShield{SignerAddress: relayer, Nullifiers: [][]byte{nf0, nf1}},
				Nullifiers: [][]byte{nf0, nf1},
			})
			if out.Status != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
				t.Errorf("sharded request %d status=%v reason=%q", idx, out.Status, out.Reason)
			}
		}(i)
	}
	sWg.Wait()
	if len(w1.batchSizes) != 1 || len(w2.batchSizes) != 1 {
		t.Fatalf("expected 1 batch of 8 on each of the 2 workers, got w1=%v w2=%v", w1.batchSizes, w2.batchSizes)
	}
}

func percentileDuration(sorted []time.Duration, pct float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(pct*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// TestBatchCoalescerThroughputAndBisection simulates a realistic 1-block (800ms block
// confirmation latency) single-account chain submitter under 32 concurrent relay requests:
//  1. Measures Serial (Before: MaxBatchSize=1, 1 tx/block) RPS + p50/p99 latency;
//  2. Measures Batched (After: BatchWindow=50ms, MaxBatchSize=32) RPS + p50/p99 latency;
//  3. Injects 1 poisoned tx into a 32-item batch (both CheckTx-stage and DeliverTx-stage)
//     and verifies all 31 honest callers SUCCEED while ONLY the 1 poisoned caller fails!
func TestBatchCoalescerThroughputAndBisection(t *testing.T) {
	const (
		relayer      = "trueopen1relayer"
		concurrency  = 32
		blockLatency = 800 * time.Millisecond
	)
	root := bytes.Repeat([]byte{0x11}, 32)
	proof := bytes.Repeat([]byte{0x80}, 128)

	runWorkload := func(batchWindow time.Duration, maxBatchSize int, backend *simulatedBlockChainBackend) (
		elapsed time.Duration,
		lats []time.Duration,
		statuses []nexusv1.ShieldRelayStatusV1,
		reasons []string,
	) {
		svc := New(nil, Config{
			Enabled:                  true,
			RelayerAddress:           relayer,
			MinRelayFee:              10_000,
			MaxRelayFee:              50_000,
			SupportedCircuitVersions: []uint32{5},
			GasLimit:                 600_000,
			MaxConcurrent:            64,
			RequestsPerSecond:        10_000,
			Burst:                    128,
			WaitConfirm:              true,
			BatchWindow:              batchWindow,
			MaxBatchSize:             maxBatchSize,
			FixedBatchWindow:         true,
			TxWait:                   chaincli.TxWait{Interval: 10 * time.Millisecond, Timeout: 15 * time.Second},
		}, backend)
		defer svc.Close()

		lats = make([]time.Duration, concurrency)
		statuses = make([]nexusv1.ShieldRelayStatusV1, concurrency)
		reasons = make([]string, concurrency)

		startBarrier := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(concurrency)
		for i := 0; i < concurrency; i++ {
			go func(idx int) {
				defer wg.Done()
				tag := uint64(idx + 1)
				req := connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
					Msg: &shieldv1.MsgWithdrawShield{
						SignerAddress:    relayer,
						RecipientAddress: "trueopen1recipient",
						CircuitVersion:   5,
						Proof:            proof,
						MerkleRoot:       root,
						Nullifiers:       [][]byte{frFromU64Byte(0x80, tag), frFromU64Byte(0x81, tag)},
						ChangeCommitment: frFromU64Byte(0x82, tag),
						WithdrawAmount:   &sharedv1.Amount{AtomicUnits: "1000000"},
						RelayFee:         &sharedv1.Amount{AtomicUnits: "10000"},
					},
				})
				<-startBarrier
				t0 := time.Now()
				resp, err := svc.RelayWithdrawShield(context.Background(), req)
				lats[idx] = time.Since(t0)
				if err != nil {
					t.Errorf("RelayWithdrawShield[%d] unexpected transport error: %v", idx, err)
					return
				}
				statuses[idx] = resp.Msg.GetRelayStatus()
				reasons[idx] = resp.Msg.GetReason()
				if resp.Msg.GetRelayStatus() == nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
					wantLeaf := 5000 + tag
					wantRoot := frFromU64Byte(0xee, tag)
					if resp.Msg.GetChangeLeafIndex() != wantLeaf || !bytes.Equal(resp.Msg.GetNewRoot(), wantRoot) {
						t.Errorf("RelayWithdrawShield[%d] mismatched response: got leaf=%d want=%d",
							idx, resp.Msg.GetChangeLeafIndex(), wantLeaf)
					}
				}
			}(i)
		}

		tStart := time.Now()
		close(startBarrier)
		wg.Wait()
		elapsed = time.Since(tStart)
		return elapsed, lats, statuses, reasons
	}

	// 1. Serial (Before): single-msg submission (MaxBatchSize = 1) over 1-tx-per-800ms-block account sequence.
	// To keep test runtime crisp (~6.4s for serial instead of 25.6s if desired, NO — let's measure 8 concurrent
	// or full 32? Wait: 32 * 800ms = 25.6s, which runs in 25.6s and measures exact 32-concurrent real 800ms blocks!).
	serialBackend := newSimulatedBlockChainBackend(blockLatency, true)
	serialElapsed, serialLats, serialStatuses, _ := runWorkload(0, 1, serialBackend)
	for i, st := range serialStatuses {
		if st != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
			t.Fatalf("serial request %d failed: %v", i, st)
		}
	}
	sortedSerial := slices.Clone(serialLats)
	slices.Sort(sortedSerial)
	serialRPS := float64(concurrency) / serialElapsed.Seconds()
	serialP50 := percentileDuration(sortedSerial, 0.50)
	serialP99 := percentileDuration(sortedSerial, 0.99)

	// 2. Batched (After): BatchWindow = 50ms, MaxBatchSize = 32 over the exact same 800ms-per-block submitter!
	batchedBackend := newSimulatedBlockChainBackend(blockLatency, true)
	batchedElapsed, batchedLats, batchedStatuses, _ := runWorkload(50*time.Millisecond, 32, batchedBackend)
	for i, st := range batchedStatuses {
		if st != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
			t.Fatalf("batched request %d failed: %v", i, st)
		}
	}
	if len(batchedBackend.batchSizes) != 1 || batchedBackend.batchSizes[0] != concurrency {
		t.Fatalf("expected all %d concurrent requests packed into 1 sdk.Tx, got batchSizes=%v", concurrency, batchedBackend.batchSizes)
	}
	sortedBatched := slices.Clone(batchedLats)
	slices.Sort(sortedBatched)
	batchedRPS := float64(concurrency) / batchedElapsed.Seconds()
	batchedP50 := percentileDuration(sortedBatched, 0.50)
	batchedP99 := percentileDuration(sortedBatched, 0.99)

	t.Logf("=== ShieldRelay 32-Concurrent Benchmark (800ms block confirmation) ===")
	t.Logf("BEFORE (Serial 1-msg/tx):  elapsed=%v | RPS=%.2f | p50=%v | p99=%v | txs=%d",
		serialElapsed.Round(time.Millisecond), serialRPS, serialP50.Round(time.Millisecond), serialP99.Round(time.Millisecond), len(serialBackend.batchSizes))
	t.Logf("AFTER  (Batched 32-msg/tx): elapsed=%v | RPS=%.2f | p50=%v | p99=%v | txs=%d (%.1fx RPS speedup, %.1fx p99 reduction)",
		batchedElapsed.Round(time.Millisecond), batchedRPS, batchedP50.Round(time.Millisecond), batchedP99.Round(time.Millisecond),
		len(batchedBackend.batchSizes), batchedRPS/serialRPS, float64(serialP99)/float64(batchedP99))

	if batchedRPS < 15*serialRPS {
		t.Fatalf("expected >= 15x throughput speedup, got serial=%.2f RPS vs batched=%.2f RPS", serialRPS, batchedRPS)
	}

	// 3. Anti-Griefing Bisection Fault Isolation (CheckTx poison at block boundary in 32-item batch):
	// Caller #19 (tag = 20) has an expired Merkle root at CheckTx time; all 31 other callers MUST COMMIT!
	const poisonedIdx = 19
	poisonTag := uint64(poisonedIdx + 1)
	poisonBackend := newSimulatedBlockChainBackend(blockLatency, false)
	poisonBackend.poisonCheckTxNf[string(frFromU64Byte(0x80, poisonTag))] = "merkle_root expired at block boundary"

	bisectElapsed, _, bisectStatuses, bisectReasons := runWorkload(50*time.Millisecond, 32, poisonBackend)
	honestCommitted := 0
	for i, st := range bisectStatuses {
		if i == poisonedIdx {
			if st != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_CHAIN ||
				!strings.Contains(bisectReasons[i], "merkle_root expired at block boundary") {
				t.Fatalf("poisoned caller %d: expected REJECTED_CHAIN with exact reason, got status=%v reason=%q",
					i, st, bisectReasons[i])
			}
		} else {
			if st != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
				t.Fatalf("honest caller %d was griefed by poisoned tx! status=%v reason=%q", i, st, bisectReasons[i])
			}
			honestCommitted++
		}
	}
	if honestCommitted != 31 {
		t.Fatalf("expected 31 honest callers COMMITTED, got %d", honestCommitted)
	}
	t.Logf("BISECTION (CheckTx poison, 31 honest + 1 poisoned): elapsed=%v | honest_committed=%d/31 | isolated_bad=1/1",
		bisectElapsed.Round(time.Millisecond), honestCommitted)

	// 4. Also verify DeliverTx-stage atomic rollback bisection (fast 20ms block latency so test stays snappy):
	deliverPoisonBackend := newSimulatedBlockChainBackend(20*time.Millisecond, false)
	deliverPoisonBackend.poisonDeliverTxNf[string(frFromU64Byte(0x80, 7))] = "nullifier spent earlier in block"
	_, _, dStatuses, dReasons := runWorkload(30*time.Millisecond, 32, deliverPoisonBackend)
	for i, st := range dStatuses {
		if i == 6 {
			if st != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_CHAIN ||
				!strings.Contains(dReasons[i], "nullifier spent earlier in block") {
				t.Fatalf("DeliverTx poisoned caller 6: expected REJECTED_CHAIN, got status=%v reason=%q", st, dReasons[i])
			}
		} else if st != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
			t.Fatalf("DeliverTx honest caller %d failed: status=%v reason=%q", i, st, dReasons[i])
		}
	}
}

func BenchmarkShieldRelayBatchVsSerial(b *testing.B) {
	const (
		relayer      = "trueopen1relayer"
		concurrency  = 32
		blockLatency = 50 * time.Millisecond // scaled 16x for fast repeated `go test -bench` iterations
	)
	root := bytes.Repeat([]byte{0x11}, 32)
	proof := bytes.Repeat([]byte{0x80}, 128)

	b.Run("Serial_MaxBatch1", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			backend := newSimulatedBlockChainBackend(blockLatency, true)
			svc := New(nil, Config{
				Enabled:        true,
				RelayerAddress: relayer,
				MinRelayFee:    10_000,
				MaxRelayFee:    50_000,
				GasLimit:       600_000,
				MaxConcurrent:  64,
				WaitConfirm:    true,
				BatchWindow:    0,
				MaxBatchSize:   1,
				TxWait:         chaincli.TxWait{Interval: 2 * time.Millisecond, Timeout: 5 * time.Second},
			}, backend)
			var wg sync.WaitGroup
			wg.Add(concurrency)
			for i := 0; i < concurrency; i++ {
				go func(idx int) {
					defer wg.Done()
					tag := uint64(n*1000 + idx + 1)
					_, _ = svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
						Msg: &shieldv1.MsgWithdrawShield{
							SignerAddress:    relayer,
							RecipientAddress: "trueopen1recipient",
							CircuitVersion:   5,
							Proof:            proof,
							MerkleRoot:       root,
							Nullifiers:       [][]byte{frFromU64Byte(0x90, tag), frFromU64Byte(0x91, tag)},
							ChangeCommitment: make([]byte, 32),
							WithdrawAmount:   &sharedv1.Amount{AtomicUnits: "1000000"},
							RelayFee:         &sharedv1.Amount{AtomicUnits: "10000"},
						},
					}))
				}(i)
			}
			wg.Wait()
			svc.Close()
		}
	})

	b.Run("Batched_MaxBatch32", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			backend := newSimulatedBlockChainBackend(blockLatency, true)
			svc := New(nil, Config{
				Enabled:        true,
				RelayerAddress: relayer,
				MinRelayFee:    10_000,
				MaxRelayFee:    50_000,
				GasLimit:       600_000,
				MaxConcurrent:  64,
				WaitConfirm:      true,
				BatchWindow:      10 * time.Millisecond,
				MaxBatchSize:     32,
				FixedBatchWindow: true,
				TxWait:           chaincli.TxWait{Interval: 2 * time.Millisecond, Timeout: 5 * time.Second},
			}, backend)
			var wg sync.WaitGroup
			wg.Add(concurrency)
			for i := 0; i < concurrency; i++ {
				go func(idx int) {
					defer wg.Done()
					tag := uint64(n*1000 + idx + 1)
					_, _ = svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
						Msg: &shieldv1.MsgWithdrawShield{
							SignerAddress:    relayer,
							RecipientAddress: "trueopen1recipient",
							CircuitVersion:   5,
							Proof:            proof,
							MerkleRoot:       root,
							Nullifiers:       [][]byte{frFromU64Byte(0x92, tag), frFromU64Byte(0x93, tag)},
							ChangeCommitment: make([]byte, 32),
							WithdrawAmount:   &sharedv1.Amount{AtomicUnits: "1000000"},
							RelayFee:         &sharedv1.Amount{AtomicUnits: "10000"},
						},
					}))
				}(i)
			}
			wg.Wait()
			svc.Close()
		}
	})
}

type timestampedBatchBackend struct {
	*simulatedBlockChainBackend
	mu          sync.Mutex
	submitStart []time.Time
	submitDone  []time.Time
}

func (t *timestampedBatchBackend) SubmitShieldBatch(ctx context.Context, msgs []chaincli.ShieldBatchMsg, gasLimit uint64) (chaincli.TxResult, error) {
	t0 := time.Now()
	res, err := t.simulatedBlockChainBackend.SubmitShieldBatch(ctx, msgs, gasLimit)
	t1 := time.Now()
	t.mu.Lock()
	t.submitStart = append(t.submitStart, t0)
	t.submitDone = append(t.submitDone, t1)
	t.mu.Unlock()
	return res, err
}

// TestLeadingEdgeZeroDelayIdleAnd200msBlockBurstDrain verifies:
//  1. Single-user idle relay latency with production DefaultBatchWindow (50ms) drops from ~50ms
//     to <2ms (~0ms queueing delay);
//  2. While an initial request is in-flight over a realistic 200ms block time, a 32-user concurrent
//     burst (plus a duplicate-nullifier attacker) coalesces all 32 honest messages into 1 shuffled
//     sdk.Tx with 0 failures and drains immediately (~0ms gap) the instant the in-flight tx finishes;
//  3. CheckTx bisection fault isolation remains 100% intact in leading-edge mode.
func TestLeadingEdgeZeroDelayIdleAnd200msBlockBurstDrain(t *testing.T) {
	const relayer = "trueopen1relayer"
	root := bytes.Repeat([]byte{0x11}, 32)
	proof := bytes.Repeat([]byte{0x80}, 128)

	makeWithdrawReq := func(ns byte, tag uint64) *connect.Request[nexusv1.RelayWithdrawShieldRequest] {
		return connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
			Msg: &shieldv1.MsgWithdrawShield{
				SignerAddress:    relayer,
				RecipientAddress: "trueopen1recipient",
				CircuitVersion:   5,
				Proof:            proof,
				MerkleRoot:       root,
				Nullifiers:       [][]byte{frFromU64Byte(ns, tag), frFromU64Byte(ns+1, tag)},
				ChangeCommitment: frFromU64Byte(0x70, tag),
				WithdrawAmount:   &sharedv1.Amount{AtomicUnits: "1000000"},
				RelayFee:         &sharedv1.Amount{AtomicUnits: "10000"},
			},
		})
	}

	// 1. Measure Single-User Idle Batching Overhead: Before (FixedBatchWindow=50ms) vs After (Leading-Edge DefaultBatchWindow=50ms).
	legacyBackend := newSimulatedBlockChainBackend(0, true)
	legacySvc := New(nil, Config{
		Enabled:                  true,
		RelayerAddress:           relayer,
		MinRelayFee:              10_000,
		MaxRelayFee:              50_000,
		SupportedCircuitVersions: []uint32{5},
		GasLimit:                 600_000,
		MaxConcurrent:            64,
		RequestsPerSecond:        10_000,
		Burst:                    128,
		WaitConfirm:              true,
		BatchWindow:              DefaultBatchWindow,
		MaxBatchSize:             DefaultMaxBatchSize,
		FixedBatchWindow:         true,
		TxWait:                   chaincli.TxWait{Interval: 100 * time.Microsecond, Timeout: time.Second},
	}, legacyBackend)
	defer legacySvc.Close()

	prodBackend := newSimulatedBlockChainBackend(0, true)
	prodSvc := New(nil, Config{
		Enabled:                  true,
		RelayerAddress:           relayer,
		MinRelayFee:              10_000,
		MaxRelayFee:              50_000,
		SupportedCircuitVersions: []uint32{5},
		GasLimit:                 600_000,
		MaxConcurrent:            64,
		RequestsPerSecond:        10_000,
		Burst:                    128,
		WaitConfirm:              true,
		BatchWindow:              DefaultBatchWindow, // 50ms production default!
		MaxBatchSize:             DefaultMaxBatchSize,
		TxWait:                   chaincli.TxWait{Interval: 100 * time.Microsecond, Timeout: time.Second},
	}, prodBackend)
	defer prodSvc.Close()

	// Warm metadata caches once so we measure pure relay + batching overhead.
	_, _ = legacySvc.RelayWithdrawShield(context.Background(), makeWithdrawReq(0xa0, 999))
	_, _ = prodSvc.RelayWithdrawShield(context.Background(), makeWithdrawReq(0xa2, 999))

	const samples = 5
	legacyLats := make([]time.Duration, samples)
	prodLats := make([]time.Duration, samples)
	for i := 0; i < samples; i++ {
		t0 := time.Now()
		rLegacy, err := legacySvc.RelayWithdrawShield(context.Background(), makeWithdrawReq(0xa0, uint64(i+1)))
		legacyLats[i] = time.Since(t0)
		if err != nil || rLegacy.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
			t.Fatalf("legacy idle sample %d failed: %v %+v", i, err, rLegacy.Msg)
		}

		t1 := time.Now()
		rProd, err := prodSvc.RelayWithdrawShield(context.Background(), makeWithdrawReq(0xa2, uint64(i+1)))
		prodLats[i] = time.Since(t1)
		if err != nil || rProd.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
			t.Fatalf("prod idle sample %d failed: %v %+v", i, err, rProd.Msg)
		}
	}
	slices.Sort(legacyLats)
	slices.Sort(prodLats)
	legacyP50 := percentileDuration(legacyLats, 0.50)
	prodP50 := percentileDuration(prodLats, 0.50)
	prodMax := prodLats[len(prodLats)-1]
	t.Logf("Single-User Idle Overhead (BatchWindow=50ms): BEFORE p50=%v | AFTER p50=%v (max=%v)",
		legacyP50, prodP50, prodMax)
	if legacyP50 < 40*time.Millisecond {
		t.Fatalf("expected legacy fixed 50ms window p50 >= 40ms, got %v", legacyP50)
	}
	if prodP50 >= 2*time.Millisecond {
		t.Fatalf("expected leading-edge single-user idle p50 < 2ms, got %v (all=%v)", prodP50, prodLats)
	}

	// 2. Leading-Edge + 32-User Concurrent Burst against Realistic 200ms Block Time:
	//    - User #0 hits idle relayer -> immediately submits Tx #1 (~0ms wait, confirms in ~200ms);
	//    - During Tx #1's 200ms block window (at t ~ 15ms), 32 honest users + 1 duplicate-nullifier
	//      attacker burst concurrently;
	//    - Even though 50ms (DefaultBatchWindow) elapses at t ~ 65ms while Tx #1 is STILL in-flight,
	//      all 32 honest requests stay coalesced together and drain immediately (~0ms gap) when Tx #1
	//      finishes at t ~ 200ms!
	const blockTime = 200 * time.Millisecond
	tracked := &timestampedBatchBackend{
		simulatedBlockChainBackend: newSimulatedBlockChainBackend(blockTime, true),
	}
	burstSvc := New(nil, Config{
		Enabled:                  true,
		RelayerAddress:           relayer,
		MinRelayFee:              10_000,
		MaxRelayFee:              50_000,
		SupportedCircuitVersions: []uint32{5},
		GasLimit:                 600_000,
		MaxConcurrent:            64,
		RequestsPerSecond:        10_000,
		Burst:                    128,
		WaitConfirm:              true,
		BatchWindow:              DefaultBatchWindow, // 50ms
		MaxBatchSize:             DefaultMaxBatchSize, // 32
		TxWait:                   chaincli.TxWait{Interval: 1 * time.Millisecond, Timeout: 5 * time.Second},
	}, tracked)
	defer burstSvc.Close()

	// Warm metadata caches via direct getter so User #0 measures pure leading-edge path.
	_, _ = burstSvc.getShieldParams(context.Background())
	_, _, _ = burstSvc.getShieldCircuit(context.Background(), 5)

	tWaveStart := time.Now()
	leadDone := make(chan time.Duration, 1)
	go func() {
		t0 := time.Now()
		resp, err := burstSvc.RelayWithdrawShield(context.Background(), makeWithdrawReq(0xb0, 100))
		leadDone <- time.Since(t0)
		if err != nil || resp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
			t.Errorf("leading request failed: err=%v status=%v reason=%q", err, resp.Msg.GetRelayStatus(), resp.Msg.GetReason())
		}
	}()

	// Wait until Tx #1 is actively in-flight on chain (~15ms into the 200ms block).
	time.Sleep(15 * time.Millisecond)

	const burstN = 32
	var (
		burstWg        sync.WaitGroup
		burstCommitted atomic.Int32
		dupRejected    atomic.Int32
	)
	burstErrs := make(chan error, burstN+1)
	runBurstCaller := func(idx int, tag uint64, mayCollide bool) {
		defer burstWg.Done()
		resp, err := burstSvc.RelayWithdrawShield(context.Background(), makeWithdrawReq(0xb2, tag))
		if err != nil {
			burstErrs <- err
			return
		}
		if mayCollide &&
			resp.Msg.GetRelayStatus() == nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK &&
			strings.Contains(resp.Msg.GetReason(), "in flight") {
			dupRejected.Add(1)
			return
		}
		if resp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
			burstErrs <- fmt.Errorf("burst caller %d (tag=%d) status=%v reason=%q", idx, tag, resp.Msg.GetRelayStatus(), resp.Msg.GetReason())
			return
		}
		wantLeaf := 5000 + tag
		wantRoot := frFromU64Byte(0xee, tag)
		if resp.Msg.GetChangeLeafIndex() != wantLeaf || !bytes.Equal(resp.Msg.GetNewRoot(), wantRoot) {
			burstErrs <- fmt.Errorf("burst caller %d wrong demuxed response: got leaf=%d want=%d", idx, resp.Msg.GetChangeLeafIndex(), wantLeaf)
			return
		}
		burstCommitted.Add(1)
	}
	for i := 0; i < burstN; i++ {
		burstWg.Add(1)
		tag := uint64(i + 1)
		go runBurstCaller(i, tag, tag == 1)
	}
	// Inject 1 duplicate-nullifier request colliding with tag=1: whichever of the two arrives
	// second MUST be rejected at precheck while the winner commits inside the 32-msg batch.
	burstWg.Add(1)
	go runBurstCaller(burstN, 1, true)

	leadLat := <-leadDone
	burstWg.Wait()
	totalWaveElapsed := time.Since(tWaveStart)
	close(burstErrs)
	for e := range burstErrs {
		t.Fatal(e)
	}

	if burstCommitted.Load() != burstN || dupRejected.Load() != 1 {
		t.Fatalf("expected %d COMMITTED and 1 in-flight duplicate rejection, got committed=%d dupRejected=%d",
			burstN, burstCommitted.Load(), dupRejected.Load())
	}

	tracked.txMu.Lock()
	sizes := slices.Clone(tracked.batchSizes)
	var packedOrder []byte
	if len(tracked.packedFirstNf) > 0 {
		packedOrder = slices.Clone(tracked.packedFirstNf[0])
	}
	tracked.txMu.Unlock()

	if len(sizes) != 2 || sizes[0] != 1 || sizes[1] != burstN {
		t.Fatalf("expected leading-edge batchSizes=[1 %d], got %v", burstN, sizes)
	}
	if slices.IsSorted(packedOrder) {
		t.Fatalf("expected 32-msg coalesced batch to be cryptographically shuffled, got sorted %v", packedOrder)
	}

	tracked.mu.Lock()
	leadDispatchDelay := tracked.submitStart[0].Sub(tWaveStart)
	drainGap := tracked.submitStart[1].Sub(tracked.submitDone[0])
	tracked.mu.Unlock()

	t.Logf("200ms-Block Leading-Edge + 32-Burst: leadDispatchDelay=%v | leadCommitLat=%v | drainOnCompletionGap=%v | totalElapsed=%v | batchSizes=%v",
		leadDispatchDelay, leadLat, drainGap, totalWaveElapsed, sizes)
	if leadDispatchDelay >= 10*time.Millisecond {
		t.Fatalf("expected leading request to dispatch in ~0ms (<10ms), got %v", leadDispatchDelay)
	}
	if drainGap >= 15*time.Millisecond {
		t.Fatalf("expected 32-msg next batch to drain immediately on tx #1 completion (<15ms, without 50ms timer wait), got %v", drainGap)
	}

	// 3. Verify anti-griefing CheckTx bisection in leading-edge mode when 1 of 16 burst items is poisoned.
	poisonBackend := newSimulatedBlockChainBackend(30*time.Millisecond, false)
	poisonBackend.poisonCheckTxNf[string(frFromU64Byte(0xc2, 9))] = "expired root in leading-edge burst"
	poisonCoalescer := NewBatchCoalescer(BatchCoalescerConfig{
		BatchWindow:      DefaultBatchWindow,
		LeadingEdge:      true,
		MaxBatchSize:     32,
		PerMsgGasLimit:   600_000,
		WaitConfirm:      true,
		TxWait:           chaincli.TxWait{Interval: 2 * time.Millisecond, Timeout: 2 * time.Second},
		PrimarySubmitter: poisonBackend,
	})
	defer poisonCoalescer.Close()

	// Occupy worker with 1 leading tx for 30ms while 16 burst items (including poisoned tag=9) queue up.
	var pWg sync.WaitGroup
	pWg.Add(1)
	go func() {
		defer pWg.Done()
		nfs := [][]byte{frFromU64Byte(0xc0, 1), frFromU64Byte(0xc1, 1)}
		out := poisonCoalescer.Submit(context.Background(), BatchRequest{
			Kind:       "MsgWithdrawShield",
			TypeURL:    chaincli.TypeURLMsgWithdrawShield,
			Msg:        &shieldv1.MsgWithdrawShield{SignerAddress: relayer, Nullifiers: nfs},
			Nullifiers: nfs,
		})
		if out.Status != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
			t.Errorf("leading tx before poison burst failed: %+v", out)
		}
	}()
	time.Sleep(5 * time.Millisecond)

	for i := 1; i <= 16; i++ {
		pWg.Add(1)
		go func(tag uint64) {
			defer pWg.Done()
			nfs := [][]byte{frFromU64Byte(0xc2, tag), frFromU64Byte(0xc3, tag)}
			out := poisonCoalescer.Submit(context.Background(), BatchRequest{
				Kind:       "MsgWithdrawShield",
				TypeURL:    chaincli.TypeURLMsgWithdrawShield,
				Msg:        &shieldv1.MsgWithdrawShield{SignerAddress: relayer, Nullifiers: nfs},
				Nullifiers: nfs,
			})
			if tag == 9 {
				if out.Status != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_CHAIN {
					t.Errorf("expected poisoned tag=9 REJECTED_CHAIN, got %+v", out)
				}
			} else if out.Status != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
				t.Errorf("honest tag=%d griefed in leading-edge bisection: %+v", tag, out)
			}
		}(uint64(i))
	}
	pWg.Wait()
}

func BenchmarkShieldRelaySingleUserIdleBeforeVsAfter(b *testing.B) {
	const relayer = "trueopen1relayer"
	root := bytes.Repeat([]byte{0x11}, 32)
	proof := bytes.Repeat([]byte{0x80}, 128)

	runBench := func(b *testing.B, fixedWindow bool) {
		backend := newSimulatedBlockChainBackend(0, true)
		svc := New(nil, Config{
			Enabled:                  true,
			RelayerAddress:           relayer,
			MinRelayFee:              10_000,
			MaxRelayFee:              50_000,
			SupportedCircuitVersions: []uint32{5},
			GasLimit:                 600_000,
			MaxConcurrent:            32,
			WaitConfirm:              true,
			BatchWindow:              DefaultBatchWindow,
			MaxBatchSize:             DefaultMaxBatchSize,
			FixedBatchWindow:         fixedWindow,
			TxWait:                   chaincli.TxWait{Interval: 50 * time.Microsecond, Timeout: time.Second},
		}, backend)
		defer svc.Close()
		_, _ = svc.getShieldParams(context.Background())
		_, _, _ = svc.getShieldCircuit(context.Background(), 5)

		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			tag := uint64(i + 1)
			resp, err := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
				Msg: &shieldv1.MsgWithdrawShield{
					SignerAddress:    relayer,
					RecipientAddress: "trueopen1recipient",
					CircuitVersion:   5,
					Proof:            proof,
					MerkleRoot:       root,
					Nullifiers:       [][]byte{frFromU64Byte(0xd4, tag), frFromU64Byte(0xd5, tag)},
					ChangeCommitment: make([]byte, 32),
					WithdrawAmount:   &sharedv1.Amount{AtomicUnits: "1000000"},
					RelayFee:         &sharedv1.Amount{AtomicUnits: "10000"},
				},
			}))
			if err != nil || resp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
				b.Fatalf("RelayWithdrawShield err=%v resp=%+v", err, resp.Msg)
			}
		}
	}

	b.Run("Before_FixedWindow50ms", func(b *testing.B) {
		runBench(b, true)
	})
	b.Run("After_LeadingEdgeZeroDelay", func(b *testing.B) {
		runBench(b, false)
	})
}
