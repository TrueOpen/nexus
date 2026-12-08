package shieldrelay

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	abciv1beta1 "cosmossdk.io/api/cosmos/base/abci/v1beta1"
	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	shieldv1 "github.com/TrueOpen/nexus/gen/trueopen/shield/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
)

type realGroth16V2Fixture struct {
	Schema                 string   `json:"schema"`
	ChainID                string   `json:"chain_id"`
	Denominations          []string `json:"denominations"`
	MinDenomination        string   `json:"min_denomination"`
	AdminReserve           string   `json:"admin_reserve"`
	ShieldRelayFeeMax      string   `json:"shield_relay_fee_max"`
	StandardRelayFee       string   `json:"standard_relay_fee"`
	DustSweepMaxRelayFee   string   `json:"dust_sweep_max_relay_fee"`
	DepositorAddressBech32 string   `json:"depositor_address_bech32"`
	RelayerAddressBech32   string   `json:"relayer_address_bech32"`
	InitialBuilderBech32   string   `json:"initial_builder_bech32"`
	OwnerPubkeyHex         string   `json:"owner_pubkey_hex"`
	OwnerAddressBech32     string   `json:"owner_address_bech32"`
	OwnerProofSignatureHex string   `json:"owner_proof_signature_hex"`
	ExpectedSessionIDHex   string   `json:"expected_session_id_hex"`
	RootAfterDepositsHex   string   `json:"root_after_deposits_hex"`
	Circuit                struct {
		Name                string `json:"name"`
		CircuitVersion      uint32 `json:"circuit_version"`
		KindEnumNumber      int32  `json:"kind_enum_number"`
		InputCount          uint32 `json:"input_count"`
		OutputCount         uint32 `json:"output_count"`
		PublicInputCount    uint32 `json:"public_input_count"`
		VerifyingKeyHex     string `json:"verifying_key_hex"`
		VerifyingKeyHashHex string `json:"verifying_key_hash_hex"`
	} `json:"circuit"`
	CreateSession2In struct {
		CircuitVersion          uint32   `json:"circuit_version"`
		MerkleRootHex           string   `json:"merkle_root_hex"`
		NullifiersHex           []string `json:"nullifiers_hex"`
		InitialDeposit          string   `json:"initial_deposit"`
		AdminReserve            string   `json:"admin_reserve"`
		RelayFee                string   `json:"relay_fee"`
		ChangeCommitmentHex     string   `json:"change_commitment_hex"`
		ChangeEncryptedMemoHex  string   `json:"change_encrypted_memo_hex"`
		RefundOwnerBindingHex   string   `json:"refund_owner_binding_hex"`
		RefundEncryptedMemoHex  string   `json:"refund_encrypted_memo_hex"`
		OwnerProofSignatureHex  string   `json:"owner_proof_signature_hex"`
		BindingHashFrHex        string   `json:"binding_hash_fr_hex"`
		ProofHex                string   `json:"proof_hex"`
		PublicSignals           []string `json:"public_signals"`
		ExpectedChangeLeafIndex uint64   `json:"expected_change_leaf_index"`
		ExpectedNewRootHex      string   `json:"expected_new_root_hex"`
	} `json:"create_session_2in"`
	DepositSession2In struct {
		CircuitVersion          uint32   `json:"circuit_version"`
		MerkleRootHex           string   `json:"merkle_root_hex"`
		NullifiersHex           []string `json:"nullifiers_hex"`
		SessionIDHex            string   `json:"session_id_hex"`
		DepositAmount           string   `json:"deposit_amount"`
		RelayFee                string   `json:"relay_fee"`
		ChangeCommitmentHex     string   `json:"change_commitment_hex"`
		ChangeEncryptedMemoHex  string   `json:"change_encrypted_memo_hex"`
		RefundOwnerBindingHex   string   `json:"refund_owner_binding_hex"`
		BindingHashFrHex        string   `json:"binding_hash_fr_hex"`
		ProofHex                string   `json:"proof_hex"`
		PublicSignals           []string `json:"public_signals"`
		ExpectedChangeLeafIndex uint64   `json:"expected_change_leaf_index"`
		ExpectedNewRootHex      string   `json:"expected_new_root_hex"`
	} `json:"deposit_session_2in"`
	MergeSplit2In2Out      realMergeSplitV2Vector `json:"merge_split_2in_2out"`
	MergeSplit1In2OutDummy realMergeSplitV2Vector `json:"merge_split_1in_2out_dummy"`
	WithdrawDustSweep2In   realWithdrawV2Vector   `json:"withdraw_dust_sweep_2in"`
	WithdrawBoundary1In    realWithdrawV2Vector   `json:"withdraw_dust_sweep_boundary_1in_dummy"`
}

type realMergeSplitV2Vector struct {
	CircuitVersion       uint32   `json:"circuit_version"`
	MerkleRootHex        string   `json:"merkle_root_hex"`
	NullifiersHex        []string `json:"nullifiers_hex"`
	OutputCommitmentsHex []string `json:"output_commitments_hex"`
	EncryptedMemosHex    []string `json:"encrypted_memos_hex"`
	RelayFee             string   `json:"relay_fee"`
	BindingHashFrHex     string   `json:"binding_hash_fr_hex"`
	ProofHex             string   `json:"proof_hex"`
	PublicSignals        []string `json:"public_signals"`
	ExpectedLeafIndices  []uint64 `json:"expected_leaf_indices"`
	ExpectedNewRootHex   string   `json:"expected_new_root_hex"`
}

type realWithdrawV2Vector struct {
	CircuitVersion         uint32   `json:"circuit_version"`
	MerkleRootHex          string   `json:"merkle_root_hex"`
	NullifiersHex          []string `json:"nullifiers_hex"`
	WithdrawAmount         string   `json:"withdraw_amount"`
	RelayFee               string   `json:"relay_fee"`
	ChangeCommitmentHex    string   `json:"change_commitment_hex"`
	ChangeEncryptedMemoHex string   `json:"change_encrypted_memo_hex"`
	BindingHashFrHex       string   `json:"binding_hash_fr_hex"`
	ProofHex               string   `json:"proof_hex"`
	PublicSignals          []string `json:"public_signals"`
	ExpectedNewRootHex     string   `json:"expected_new_root_hex"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	if s == "" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex %q: %v", s, err)
	}
	return b
}

func mustHexSlice(t *testing.T, items []string) [][]byte {
	t.Helper()
	out := make([][]byte, len(items))
	for i, s := range items {
		out[i] = mustHex(t, s)
	}
	return out
}

func parseSignalFrs(t *testing.T, signals []string) []fr.Element {
	t.Helper()
	out := make([]fr.Element, len(signals))
	for i, s := range signals {
		bi, ok := new(big.Int).SetString(s, 10)
		if !ok || bi.Cmp(fr.Modulus()) >= 0 {
			t.Fatalf("invalid BN254 Fr decimal signal[%d] = %q", i, s)
		}
		out[i].SetBigInt(bi)
	}
	return out
}

type realV2E2EBackend struct {
	params         *shieldv1.ShieldParamsV1
	circuit        *shieldv1.ShieldCircuitRecordV1
	isoParams      *taskv1.IsolatedSessionParamsV1
	spendableRoots map[string]bool
	sessionRefunds map[string][]byte

	// Keyed by first nullifier raw bytes -> prebuilt (typeURL, marshaled response bytes)
	responsesByNf0 map[string]*anypb.Any

	simCalls     atomic.Int64
	batchSubmits atomic.Int64

	mu         sync.Mutex
	batchSizes []int
	committed  map[string]chaincli.TxResult
}

func (b *realV2E2EBackend) QueryShieldParams(context.Context) (*shieldv1.QueryShieldParamsResponse, error) {
	return &shieldv1.QueryShieldParamsResponse{Params: b.params}, nil
}

func (b *realV2E2EBackend) QueryShieldCircuit(_ context.Context, version uint32) (*shieldv1.QueryShieldCircuitResponse, error) {
	if b.circuit != nil && b.circuit.GetCircuitVersion() == version {
		return &shieldv1.QueryShieldCircuitResponse{Circuit: b.circuit}, nil
	}
	return &shieldv1.QueryShieldCircuitResponse{}, nil
}

func (b *realV2E2EBackend) QueryShieldRootHistory(_ context.Context, root []byte) (*shieldv1.QueryShieldRootHistoryResponse, error) {
	ok := b.spendableRoots[string(root)]
	return &shieldv1.QueryShieldRootHistoryResponse{Known: ok, Spendable: ok}, nil
}

func (b *realV2E2EBackend) QueryShieldNullifier(context.Context, []byte) (*shieldv1.QueryShieldNullifierResponse, error) {
	return &shieldv1.QueryShieldNullifierResponse{Spent: false}, nil
}

func (b *realV2E2EBackend) QueryIsolatedSessionParams(context.Context) (*taskv1.IsolatedSessionParamsV1, error) {
	return b.isoParams, nil
}

func (b *realV2E2EBackend) QueryShieldedSessionRefundBinding(_ context.Context, sessionID []byte) ([]byte, error) {
	rb, ok := b.sessionRefunds[string(sessionID)]
	if !ok {
		return nil, errors.New("session not found")
	}
	return rb, nil
}

func (b *realV2E2EBackend) SimulateShieldMsg(context.Context, string, string, proto.Message, uint64) (chaincli.SimResult, error) {
	b.simCalls.Add(1)
	return chaincli.SimResult{OK: true, GasEstimate: 350_000}, nil
}

func (b *realV2E2EBackend) SubmitShieldMsg(ctx context.Context, kind, typeURL string, msg proto.Message, gasLimit uint64) (chaincli.TxResult, error) {
	return b.SubmitShieldBatch(ctx, []chaincli.ShieldBatchMsg{{Kind: kind, TypeURL: typeURL, Msg: msg}}, gasLimit)
}

func (b *realV2E2EBackend) SubmitShieldBatch(_ context.Context, msgs []chaincli.ShieldBatchMsg, _ uint64) (chaincli.TxResult, error) {
	seq := b.batchSubmits.Add(1)
	anys := make([]*anypb.Any, len(msgs))
	for i, item := range msgs {
		_, nfs := extractMsgTagAndNullifiers(item.Msg)
		if len(nfs) == 0 {
			return chaincli.TxResult{Code: 1, RawLog: "missing nullifiers"}, errors.New("missing nullifiers")
		}
		respAny, ok := b.responsesByNf0[string(nfs[0])]
		if !ok {
			return chaincli.TxResult{Code: 2, RawLog: "unexpected message nullifier"}, errors.New("unexpected message nullifier")
		}
		anys[i] = respAny
	}
	rawData, err := proto.Marshal(&abciv1beta1.TxMsgData{MsgResponses: anys})
	if err != nil {
		return chaincli.TxResult{}, err
	}
	txHash := frFromU64Byte(0xab, uint64(seq))

	b.mu.Lock()
	b.batchSizes = append(b.batchSizes, len(msgs))
	b.committed[string(txHash)] = chaincli.TxResult{
		TxHash: txHash,
		Code:   0,
		Height: 500 + seq,
		Data:   rawData,
	}
	b.mu.Unlock()

	return chaincli.TxResult{TxHash: txHash, Code: 0}, nil
}

func (b *realV2E2EBackend) QueryTx(_ context.Context, txHash []byte) (chaincli.TxResult, error) {
	b.mu.Lock()
	res, ok := b.committed[string(txHash)]
	b.mu.Unlock()
	if !ok {
		return chaincli.TxResult{}, chaincli.ErrNotFound
	}
	return res, nil
}

func mustPackRespAny(t *testing.T, typeURL string, msg proto.Message) *anypb.Any {
	t.Helper()
	val, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal %s: %v", typeURL, err)
	}
	return &anypb.Any{TypeUrl: typeURL, Value: val}
}

func TestShieldRelayUniversalJoinSplitV2RealGroth16(t *testing.T) {
	rawJSON, err := os.ReadFile("testdata/real_groth16_v2_vectors.json")
	if err != nil {
		t.Fatalf("read real_groth16_v2_vectors.json: %v", err)
	}
	var fx realGroth16V2Fixture
	if err := json.Unmarshal(rawJSON, &fx); err != nil {
		t.Fatalf("unmarshal fixture: %v", err)
	}
	if fx.Schema != "trueopen.shield.real_groth16_v2_vectors.v1" {
		t.Fatalf("unexpected fixture schema %q", fx.Schema)
	}
	if shieldv1.ShieldCircuitKindV1(fx.Circuit.KindEnumNumber) != CircuitKindUniversalJoinSplit {
		t.Fatalf("unexpected circuit kind enum %d", fx.Circuit.KindEnumNumber)
	}

	vkBytes := mustHex(t, fx.Circuit.VerifyingKeyHex)
	vkHash := mustHex(t, fx.Circuit.VerifyingKeyHashHex)
	circuitRec := &shieldv1.ShieldCircuitRecordV1{
		CircuitVersion:   fx.Circuit.CircuitVersion,
		Kind:             CircuitKindUniversalJoinSplit,
		ProofSystem:      shieldv1.ShieldProofSystemV1_SHIELD_PROOF_SYSTEM_V1_GROTH16_BN254,
		InputCount:       fx.Circuit.InputCount,
		OutputCount:      fx.Circuit.OutputCount,
		PublicInputCount: fx.Circuit.PublicInputCount,
		Status:           shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_ACTIVE,
		VerifyingKey:     vkBytes,
		VerifyingKeyHash: vkHash,
		ActivatedHeight:  1,
	}

	vkPre, err := ValidateCircuitArityAndVK(circuitRec)
	if err != nil || vkPre == nil {
		t.Fatalf("ValidateCircuitArityAndVK failed on real Circom V2 VK: %v", err)
	}
	vkRaw, err := UnmarshalVK(vkBytes)
	if err != nil {
		t.Fatalf("UnmarshalVK failed: %v", err)
	}

	// Build the 6 real snarkjs V2 messages from the golden vectors.
	createMsg := &shieldv1.MsgCreateShieldedSession{
		RelayerAddress:      fx.RelayerAddressBech32,
		CircuitVersion:      fx.CreateSession2In.CircuitVersion,
		Proof:               mustHex(t, fx.CreateSession2In.ProofHex),
		MerkleRoot:          mustHex(t, fx.CreateSession2In.MerkleRootHex),
		Nullifiers:          mustHexSlice(t, fx.CreateSession2In.NullifiersHex),
		ChangeCommitment:    mustHex(t, fx.CreateSession2In.ChangeCommitmentHex),
		RefundOwnerBinding:  mustHex(t, fx.CreateSession2In.RefundOwnerBindingHex),
		OwnerPubkey:         mustHex(t, fx.OwnerPubkeyHex),
		OwnerProofSignature: mustHex(t, fx.CreateSession2In.OwnerProofSignatureHex),
		InitialDeposit:      &sharedv1.Amount{AtomicUnits: fx.CreateSession2In.InitialDeposit},
		AdminReserve:        &sharedv1.Amount{AtomicUnits: fx.CreateSession2In.AdminReserve},
		RelayFee:            &sharedv1.Amount{AtomicUnits: fx.CreateSession2In.RelayFee},
		InitialBuilder:      fx.InitialBuilderBech32,
		ChangeEncryptedMemo: mustHex(t, fx.CreateSession2In.ChangeEncryptedMemoHex),
		RefundEncryptedMemo: mustHex(t, fx.CreateSession2In.RefundEncryptedMemoHex),
	}

	depositMsg := &shieldv1.MsgDepositShieldedSession{
		RelayerAddress:      fx.RelayerAddressBech32,
		CircuitVersion:      fx.DepositSession2In.CircuitVersion,
		Proof:               mustHex(t, fx.DepositSession2In.ProofHex),
		MerkleRoot:          mustHex(t, fx.DepositSession2In.MerkleRootHex),
		Nullifiers:          mustHexSlice(t, fx.DepositSession2In.NullifiersHex),
		ChangeCommitment:    mustHex(t, fx.DepositSession2In.ChangeCommitmentHex),
		SessionId:           mustHex(t, fx.DepositSession2In.SessionIDHex),
		DepositAmount:       &sharedv1.Amount{AtomicUnits: fx.DepositSession2In.DepositAmount},
		RelayFee:            &sharedv1.Amount{AtomicUnits: fx.DepositSession2In.RelayFee},
		ChangeEncryptedMemo: mustHex(t, fx.DepositSession2In.ChangeEncryptedMemoHex),
	}

	buildMergeSplit := func(v realMergeSplitV2Vector) *shieldv1.MsgMergeSplitShield {
		return &shieldv1.MsgMergeSplitShield{
			RelayerAddress:    fx.RelayerAddressBech32,
			CircuitVersion:    v.CircuitVersion,
			Proof:             mustHex(t, v.ProofHex),
			MerkleRoot:        mustHex(t, v.MerkleRootHex),
			Nullifiers:        mustHexSlice(t, v.NullifiersHex),
			OutputCommitments: mustHexSlice(t, v.OutputCommitmentsHex),
			RelayFee:          &sharedv1.Amount{AtomicUnits: v.RelayFee},
			EncryptedMemos:    mustHexSlice(t, v.EncryptedMemosHex),
		}
	}
	ms2InMsg := buildMergeSplit(fx.MergeSplit2In2Out)
	msDummyMsg := buildMergeSplit(fx.MergeSplit1In2OutDummy)

	buildWithdraw := func(v realWithdrawV2Vector) *shieldv1.MsgWithdrawShield {
		return &shieldv1.MsgWithdrawShield{
			SignerAddress:       fx.RelayerAddressBech32,
			RecipientAddress:    fx.DepositorAddressBech32,
			CircuitVersion:      v.CircuitVersion,
			Proof:               mustHex(t, v.ProofHex),
			MerkleRoot:          mustHex(t, v.MerkleRootHex),
			Nullifiers:          mustHexSlice(t, v.NullifiersHex),
			ChangeCommitment:    mustHex(t, v.ChangeCommitmentHex),
			WithdrawAmount:      &sharedv1.Amount{AtomicUnits: v.WithdrawAmount},
			RelayFee:            &sharedv1.Amount{AtomicUnits: v.RelayFee},
			ChangeEncryptedMemo: mustHex(t, v.ChangeEncryptedMemoHex),
		}
	}
	withdraw2InMsg := buildWithdraw(fx.WithdrawDustSweep2In)
	withdrawBoundaryMsg := buildWithdraw(fx.WithdrawBoundary1In)

	// 1. Direct cross-language verification of all 6 snarkjs vectors:
	// publicInputs[0..9], binding_hash_fr, un-precomputed & precomputed pairings, and per-slot +1 tampering rejection.
	refundBindingBytes := mustHex(t, fx.DepositSession2In.RefundOwnerBindingHex)
	vectorChecks := []struct {
		name          string
		proofBytes    []byte
		bindingHex    string
		publicSignals []string
		buildInputs   func() ([]fr.Element, error)
	}{
		{
			name:          "create_session_2in",
			proofBytes:    createMsg.Proof,
			bindingHex:    fx.CreateSession2In.BindingHashFrHex,
			publicSignals: fx.CreateSession2In.PublicSignals,
			buildInputs: func() ([]fr.Element, error) {
				return BuildCreateSessionPublicInputs(fx.ChainID, CircuitKindUniversalJoinSplit, createMsg)
			},
		},
		{
			name:          "deposit_session_2in",
			proofBytes:    depositMsg.Proof,
			bindingHex:    fx.DepositSession2In.BindingHashFrHex,
			publicSignals: fx.DepositSession2In.PublicSignals,
			buildInputs: func() ([]fr.Element, error) {
				return BuildDepositSessionPublicInputs(fx.ChainID, CircuitKindUniversalJoinSplit, depositMsg, refundBindingBytes)
			},
		},
		{
			name:          "merge_split_2in_2out",
			proofBytes:    ms2InMsg.Proof,
			bindingHex:    fx.MergeSplit2In2Out.BindingHashFrHex,
			publicSignals: fx.MergeSplit2In2Out.PublicSignals,
			buildInputs: func() ([]fr.Element, error) {
				return BuildMergeSplitPublicInputs(fx.ChainID, CircuitKindUniversalJoinSplit, ms2InMsg)
			},
		},
		{
			name:          "merge_split_1in_2out_dummy",
			proofBytes:    msDummyMsg.Proof,
			bindingHex:    fx.MergeSplit1In2OutDummy.BindingHashFrHex,
			publicSignals: fx.MergeSplit1In2OutDummy.PublicSignals,
			buildInputs: func() ([]fr.Element, error) {
				return BuildMergeSplitPublicInputs(fx.ChainID, CircuitKindUniversalJoinSplit, msDummyMsg)
			},
		},
		{
			name:          "withdraw_dust_sweep_2in",
			proofBytes:    withdraw2InMsg.Proof,
			bindingHex:    fx.WithdrawDustSweep2In.BindingHashFrHex,
			publicSignals: fx.WithdrawDustSweep2In.PublicSignals,
			buildInputs: func() ([]fr.Element, error) {
				return BuildWithdrawPublicInputs(fx.ChainID, CircuitKindUniversalJoinSplit, withdraw2InMsg)
			},
		},
		{
			name:          "withdraw_dust_sweep_boundary_1in_dummy",
			proofBytes:    withdrawBoundaryMsg.Proof,
			bindingHex:    fx.WithdrawBoundary1In.BindingHashFrHex,
			publicSignals: fx.WithdrawBoundary1In.PublicSignals,
			buildInputs: func() ([]fr.Element, error) {
				return BuildWithdrawPublicInputs(fx.ChainID, CircuitKindUniversalJoinSplit, withdrawBoundaryMsg)
			},
		},
	}

	var one fr.Element
	one.SetUint64(1)
	for _, vc := range vectorChecks {
		t.Run("CrossLangVector_"+vc.name, func(t *testing.T) {
			gotInputs, err := vc.buildInputs()
			if err != nil {
				t.Fatalf("buildInputs: %v", err)
			}
			wantInputs := parseSignalFrs(t, vc.publicSignals)
			if len(gotInputs) != 10 || len(wantInputs) != 10 {
				t.Fatalf("expected 10 public inputs, got=%d want=%d", len(gotInputs), len(wantInputs))
			}
			for i := range wantInputs {
				if gotInputs[i] != wantInputs[i] {
					t.Fatalf("publicInputs[%d] mismatch: got=%s want=%s", i, gotInputs[i].String(), wantInputs[i].String())
				}
			}
			gotBindingBytes := gotInputs[9].Bytes()
			if !bytes.Equal(gotBindingBytes[:], mustHex(t, vc.bindingHex)) {
				t.Fatalf("binding_hash_fr mismatch: got=%x want=%s", gotBindingBytes, vc.bindingHex)
			}

			proof, err := DecodeProof(vc.proofBytes)
			if err != nil {
				t.Fatalf("DecodeProof failed: %v", err)
			}
			if !bytes.Equal(EncodeProof(proof), vc.proofBytes) {
				t.Fatalf("EncodeProof(DecodeProof(b)) round-trip mismatch")
			}
			if err := VerifyGroth16(vkRaw, proof, gotInputs); err != nil {
				t.Fatalf("un-precomputed VerifyGroth16 failed: %v", err)
			}
			if err := VerifyGroth16(vkPre, proof, gotInputs); err != nil {
				t.Fatalf("precomputed VerifyGroth16 failed: %v", err)
			}
			for i := range gotInputs {
				tampered := append([]fr.Element(nil), gotInputs...)
				tampered[i].Add(&tampered[i], &one)
				if err := VerifyGroth16(vkPre, proof, tampered); err == nil {
					t.Fatalf("mutating public input[%d] by +1 must fail Groth16 verification", i)
				}
			}
		})
	}

	// 2. End-to-End ShieldRelayService + BatchCoalescer execution of ALL 6 real snarkjs V2 proofs concurrently!
	denomAmounts := make([]*sharedv1.Amount, len(fx.Denominations))
	for i, d := range fx.Denominations {
		denomAmounts[i] = &sharedv1.Amount{AtomicUnits: d}
	}
	spendableRoots := map[string]bool{
		string(mustHex(t, fx.RootAfterDepositsHex)):                 true,
		string(mustHex(t, fx.CreateSession2In.MerkleRootHex)):       true,
		string(mustHex(t, fx.DepositSession2In.MerkleRootHex)):      true,
		string(mustHex(t, fx.MergeSplit2In2Out.MerkleRootHex)):      true,
		string(mustHex(t, fx.MergeSplit1In2OutDummy.MerkleRootHex)): true,
		string(mustHex(t, fx.WithdrawDustSweep2In.MerkleRootHex)):   true,
		string(mustHex(t, fx.WithdrawBoundary1In.MerkleRootHex)):    true,
	}

	createLeafIdx := fx.CreateSession2In.ExpectedChangeLeafIndex
	depositLeafIdx := fx.DepositSession2In.ExpectedChangeLeafIndex
	expectedSessionID := mustHex(t, fx.ExpectedSessionIDHex)

	responsesByNf0 := map[string]*anypb.Any{
		string(createMsg.Nullifiers[0]): mustPackRespAny(t, "/shield.v1.MsgCreateShieldedSessionResponse", &shieldv1.MsgCreateShieldedSessionResponse{
			SessionId:       expectedSessionID,
			OwnerAddress:    fx.OwnerAddressBech32,
			ChangeLeafIndex: &createLeafIdx,
			NewRoot:         mustHex(t, fx.CreateSession2In.ExpectedNewRootHex),
		}),
		string(depositMsg.Nullifiers[0]): mustPackRespAny(t, "/shield.v1.MsgDepositShieldedSessionResponse", &shieldv1.MsgDepositShieldedSessionResponse{
			Balance:         &sharedv1.Amount{AtomicUnits: "11000000"},
			ChangeLeafIndex: &depositLeafIdx,
			NewRoot:         mustHex(t, fx.DepositSession2In.ExpectedNewRootHex),
		}),
		string(ms2InMsg.Nullifiers[0]): mustPackRespAny(t, "/shield.v1.MsgMergeSplitShieldResponse", &shieldv1.MsgMergeSplitShieldResponse{
			InsertedLeaves: []*shieldv1.ShieldInsertedLeafV1{
				{OutputSlot: 0, LeafIndex: fx.MergeSplit2In2Out.ExpectedLeafIndices[0], NoteCommitment: ms2InMsg.OutputCommitments[0]},
				{OutputSlot: 1, LeafIndex: fx.MergeSplit2In2Out.ExpectedLeafIndices[1], NoteCommitment: ms2InMsg.OutputCommitments[1]},
			},
			NewRoot: mustHex(t, fx.MergeSplit2In2Out.ExpectedNewRootHex),
		}),
		string(msDummyMsg.Nullifiers[0]): mustPackRespAny(t, "/shield.v1.MsgMergeSplitShieldResponse", &shieldv1.MsgMergeSplitShieldResponse{
			InsertedLeaves: []*shieldv1.ShieldInsertedLeafV1{
				{OutputSlot: 0, LeafIndex: fx.MergeSplit1In2OutDummy.ExpectedLeafIndices[0], NoteCommitment: msDummyMsg.OutputCommitments[0]},
				{OutputSlot: 1, LeafIndex: fx.MergeSplit1In2OutDummy.ExpectedLeafIndices[1], NoteCommitment: msDummyMsg.OutputCommitments[1]},
			},
			NewRoot: mustHex(t, fx.MergeSplit1In2OutDummy.ExpectedNewRootHex),
		}),
		string(withdraw2InMsg.Nullifiers[0]): mustPackRespAny(t, "/shield.v1.MsgWithdrawShieldResponse", &shieldv1.MsgWithdrawShieldResponse{
			NewRoot: mustHex(t, fx.WithdrawDustSweep2In.ExpectedNewRootHex),
		}),
		string(withdrawBoundaryMsg.Nullifiers[0]): mustPackRespAny(t, "/shield.v1.MsgWithdrawShieldResponse", &shieldv1.MsgWithdrawShieldResponse{
			NewRoot: mustHex(t, fx.WithdrawBoundary1In.ExpectedNewRootHex),
		}),
	}

	backend := &realV2E2EBackend{
		params: &shieldv1.ShieldParamsV1{
			SchemaVersion:         1,
			ShieldPaused:          false,
			ShieldDenominations:   denomAmounts,
			ShieldRelayFeeMax:     &sharedv1.Amount{AtomicUnits: fx.ShieldRelayFeeMax},
			MaxEncryptedMemoBytes: 256,
		},
		circuit: circuitRec,
		isoParams: &taskv1.IsolatedSessionParamsV1{
			IsolatedSessionEnabled: true,
			IsolatedSessionFunderTypes: []taskv1.SessionFunderKindV1{
				taskv1.SessionFunderKindV1_SESSION_FUNDER_KIND_V1_SHIELD_POOL,
			},
			IsolatedSessionAdminReserve: &sharedv1.Amount{AtomicUnits: fx.AdminReserve},
		},
		spendableRoots: spendableRoots,
		sessionRefunds: map[string][]byte{
			string(expectedSessionID): refundBindingBytes,
		},
		responsesByNf0: responsesByNf0,
		committed:      make(map[string]chaincli.TxResult),
	}

	svc := New(nil, Config{
		Enabled:                  true,
		ChainID:                  fx.ChainID,
		RelayerAddress:           fx.RelayerAddressBech32,
		MinRelayFee:              50_000,
		MaxRelayFee:              50_000, // Standard policy max is 50_000; dust-sweep withdraws (83_500 and 149_999) still pass!
		SupportedCircuitVersions: []uint32{5},
		GasLimit:                 1_200_000,
		MaxConcurrent:            32,
		RequestsPerSecond:        10_000,
		Burst:                    64,
		WaitConfirm:              true,
		BatchWindow:              120 * time.Millisecond,
		MaxBatchSize:             6,
		FixedBatchWindow:         true,
		TxWait:                   chaincli.TxWait{Interval: 5 * time.Millisecond, Timeout: 2 * time.Second},
	}, backend)
	defer svc.Close()

	// Warm metadata caches once so all 6 concurrent requests enter the BatchCoalescer within microseconds.
	_, _ = svc.getShieldParams(context.Background())
	_, _, _ = svc.getShieldCircuit(context.Background(), 5)
	_, _, _ = svc.getIsolatedSessionParams(context.Background())

	startBarrier := make(chan struct{})
	errCh := make(chan error, 6)
	var wg sync.WaitGroup
	wg.Add(6)

	go func() {
		defer wg.Done()
		<-startBarrier
		resp, err := svc.RelayCreateShieldedSession(context.Background(), connect.NewRequest(&nexusv1.RelayCreateShieldedSessionRequest{Msg: createMsg}))
		if err != nil || resp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
			errCh <- fmt.Errorf("create_session_2in: err=%v status=%v reason=%q", err, resp.Msg.GetRelayStatus(), resp.Msg.GetReason())
			return
		}
		if !bytes.Equal(resp.Msg.GetSessionId(), expectedSessionID) ||
			resp.Msg.GetOwnerAddress() != fx.OwnerAddressBech32 ||
			resp.Msg.GetChangeLeafIndex() != fx.CreateSession2In.ExpectedChangeLeafIndex ||
			!bytes.Equal(resp.Msg.GetNewRoot(), mustHex(t, fx.CreateSession2In.ExpectedNewRootHex)) {
			errCh <- fmt.Errorf("create_session_2in demux mismatch: %+v", resp.Msg)
		}
	}()

	go func() {
		defer wg.Done()
		<-startBarrier
		resp, err := svc.RelayDepositShieldedSession(context.Background(), connect.NewRequest(&nexusv1.RelayDepositShieldedSessionRequest{Msg: depositMsg}))
		if err != nil || resp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
			errCh <- fmt.Errorf("deposit_session_2in: err=%v status=%v reason=%q", err, resp.Msg.GetRelayStatus(), resp.Msg.GetReason())
			return
		}
		if resp.Msg.GetBalance().GetAtomicUnits() != "11000000" ||
			resp.Msg.GetChangeLeafIndex() != fx.DepositSession2In.ExpectedChangeLeafIndex ||
			!bytes.Equal(resp.Msg.GetNewRoot(), mustHex(t, fx.DepositSession2In.ExpectedNewRootHex)) {
			errCh <- fmt.Errorf("deposit_session_2in demux mismatch: %+v", resp.Msg)
		}
	}()

	go func() {
		defer wg.Done()
		<-startBarrier
		resp, err := svc.RelayMergeSplitShield(context.Background(), connect.NewRequest(&nexusv1.RelayMergeSplitShieldRequest{Msg: ms2InMsg}))
		if err != nil || resp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
			errCh <- fmt.Errorf("merge_split_2in_2out: err=%v status=%v reason=%q", err, resp.Msg.GetRelayStatus(), resp.Msg.GetReason())
			return
		}
		leaves := resp.Msg.GetInsertedLeaves()
		if len(leaves) != 2 ||
			leaves[0].GetLeafIndex() != fx.MergeSplit2In2Out.ExpectedLeafIndices[0] ||
			leaves[1].GetLeafIndex() != fx.MergeSplit2In2Out.ExpectedLeafIndices[1] ||
			!bytes.Equal(resp.Msg.GetNewRoot(), mustHex(t, fx.MergeSplit2In2Out.ExpectedNewRootHex)) {
			errCh <- fmt.Errorf("merge_split_2in_2out demux mismatch: %+v", resp.Msg)
		}
	}()

	go func() {
		defer wg.Done()
		<-startBarrier
		resp, err := svc.RelayMergeSplitShield(context.Background(), connect.NewRequest(&nexusv1.RelayMergeSplitShieldRequest{Msg: msDummyMsg}))
		if err != nil || resp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
			errCh <- fmt.Errorf("merge_split_1in_2out_dummy: err=%v status=%v reason=%q", err, resp.Msg.GetRelayStatus(), resp.Msg.GetReason())
			return
		}
		leaves := resp.Msg.GetInsertedLeaves()
		if len(leaves) != 2 ||
			leaves[0].GetLeafIndex() != fx.MergeSplit1In2OutDummy.ExpectedLeafIndices[0] ||
			leaves[1].GetLeafIndex() != fx.MergeSplit1In2OutDummy.ExpectedLeafIndices[1] ||
			!bytes.Equal(resp.Msg.GetNewRoot(), mustHex(t, fx.MergeSplit1In2OutDummy.ExpectedNewRootHex)) {
			errCh <- fmt.Errorf("merge_split_1in_2out_dummy demux mismatch: %+v", resp.Msg)
		}
	}()

	go func() {
		defer wg.Done()
		<-startBarrier
		resp, err := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{Msg: withdraw2InMsg}))
		if err != nil || resp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
			errCh <- fmt.Errorf("withdraw_dust_sweep_2in: err=%v status=%v reason=%q", err, resp.Msg.GetRelayStatus(), resp.Msg.GetReason())
			return
		}
		if !bytes.Equal(resp.Msg.GetNewRoot(), mustHex(t, fx.WithdrawDustSweep2In.ExpectedNewRootHex)) {
			errCh <- fmt.Errorf("withdraw_dust_sweep_2in demux mismatch: %+v", resp.Msg)
		}
	}()

	go func() {
		defer wg.Done()
		<-startBarrier
		resp, err := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{Msg: withdrawBoundaryMsg}))
		if err != nil || resp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
			errCh <- fmt.Errorf("withdraw_dust_sweep_boundary_1in_dummy: err=%v status=%v reason=%q", err, resp.Msg.GetRelayStatus(), resp.Msg.GetReason())
			return
		}
		if !bytes.Equal(resp.Msg.GetNewRoot(), mustHex(t, fx.WithdrawBoundary1In.ExpectedNewRootHex)) {
			errCh <- fmt.Errorf("withdraw_dust_sweep_boundary_1in_dummy demux mismatch: %+v", resp.Msg)
		}
	}()

	close(startBarrier)
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	if submits := backend.batchSubmits.Load(); submits != 1 {
		t.Fatalf("expected all 6 real V2 proofs to coalesce into 1 single SubmitShieldBatch tx, got %d submits (sizes=%v)",
			submits, backend.batchSizes)
	}

	// 3. Negative Precheck Guards: 1-bit flipped proof OR wrong public input MUST return REJECTED_PRECHECK
	// BEFORE ever invoking SimulateShieldMsg or SubmitShieldBatch!
	simsBefore := backend.simCalls.Load()
	submitsBefore := backend.batchSubmits.Load()

	// 3a. 1-bit flipped proof across CreateSession, DepositSession, MergeSplit, and Withdraw.
	badProofCreate := proto.Clone(createMsg).(*shieldv1.MsgCreateShieldedSession)
	badProofCreate.Proof = bytes.Clone(createMsg.Proof)
	badProofCreate.Proof[len(badProofCreate.Proof)-1] ^= 0x01
	badProofCreate.Nullifiers = [][]byte{frFromU64Byte(0xf1, 1), frFromU64Byte(0xf1, 2)}
	r1, _ := svc.RelayCreateShieldedSession(context.Background(), connect.NewRequest(&nexusv1.RelayCreateShieldedSessionRequest{Msg: badProofCreate}))
	if r1.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK ||
		!strings.Contains(r1.Msg.GetReason(), "Groth16") {
		t.Fatalf("1-bit flipped CreateSession proof must fail REJECTED_PRECHECK, got status=%v reason=%q", r1.Msg.GetRelayStatus(), r1.Msg.GetReason())
	}

	badProofWithdraw := proto.Clone(withdrawBoundaryMsg).(*shieldv1.MsgWithdrawShield)
	badProofWithdraw.Proof = bytes.Clone(withdrawBoundaryMsg.Proof)
	badProofWithdraw.Proof[15] ^= 0x01
	badProofWithdraw.Nullifiers = [][]byte{frFromU64Byte(0xf1, 3), frFromU64Byte(0xf1, 4)}
	r2, _ := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{Msg: badProofWithdraw}))
	if r2.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK ||
		!strings.Contains(r2.Msg.GetReason(), "Groth16") {
		t.Fatalf("1-bit flipped Withdraw proof must fail REJECTED_PRECHECK, got status=%v reason=%q", r2.Msg.GetRelayStatus(), r2.Msg.GetReason())
	}

	// 3b. Wrong public input (swapping merkle_root to another spendable root, or altering relay_fee / memo without re-proving).
	wrongRootMerge := proto.Clone(ms2InMsg).(*shieldv1.MsgMergeSplitShield)
	wrongRootMerge.MerkleRoot = mustHex(t, fx.CreateSession2In.MerkleRootHex) // spendable root, but not the root proven by ms2InMsg.Proof!
	wrongRootMerge.Nullifiers = [][]byte{frFromU64Byte(0xf2, 1), frFromU64Byte(0xf2, 2)}
	r3, _ := svc.RelayMergeSplitShield(context.Background(), connect.NewRequest(&nexusv1.RelayMergeSplitShieldRequest{Msg: wrongRootMerge}))
	if r3.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK ||
		!strings.Contains(r3.Msg.GetReason(), "local Groth16 verification failed") {
		t.Fatalf("wrong merkle_root public input must fail local Groth16 precheck, got status=%v reason=%q", r3.Msg.GetRelayStatus(), r3.Msg.GetReason())
	}

	wrongFeeWithdraw := proto.Clone(withdraw2InMsg).(*shieldv1.MsgWithdrawShield)
	wrongFeeWithdraw.RelayFee = &sharedv1.Amount{AtomicUnits: "83501"} // +1 uusdc mutates publicInputs[6] and binding_hash_fr!
	wrongFeeWithdraw.Nullifiers = [][]byte{frFromU64Byte(0xf2, 3), frFromU64Byte(0xf2, 4)}
	r4, _ := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{Msg: wrongFeeWithdraw}))
	if r4.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK ||
		!strings.Contains(r4.Msg.GetReason(), "local Groth16 verification failed") {
		t.Fatalf("tampered relay_fee public input must fail local Groth16 precheck, got status=%v reason=%q", r4.Msg.GetRelayStatus(), r4.Msg.GetReason())
	}

	wrongMemoDeposit := proto.Clone(depositMsg).(*shieldv1.MsgDepositShieldedSession)
	wrongMemoDeposit.ChangeEncryptedMemo = append(bytes.Clone(depositMsg.ChangeEncryptedMemo), 0xff) // mutates binding_hash_fr!
	wrongMemoDeposit.Nullifiers = [][]byte{frFromU64Byte(0xf2, 5), frFromU64Byte(0xf2, 6)}
	r5, _ := svc.RelayDepositShieldedSession(context.Background(), connect.NewRequest(&nexusv1.RelayDepositShieldedSessionRequest{Msg: wrongMemoDeposit}))
	if r5.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK ||
		!strings.Contains(r5.Msg.GetReason(), "local Groth16 verification failed") {
		t.Fatalf("tampered memo binding_hash_fr must fail local Groth16 precheck, got status=%v reason=%q", r5.Msg.GetRelayStatus(), r5.Msg.GetReason())
	}

	if backend.simCalls.Load() != simsBefore || backend.batchSubmits.Load() != submitsBefore {
		t.Fatalf("local Groth16 precheck rejections must NOT touch chain Simulate or SubmitShieldBatch: sims=%d->%d submits=%d->%d",
			simsBefore, backend.simCalls.Load(), submitsBefore, backend.batchSubmits.Load())
	}
}
