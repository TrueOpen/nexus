package shieldrelay

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	shieldv1 "github.com/TrueOpen/nexus/gen/trueopen/shield/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
)

type fakeBackend struct {
	params     *shieldv1.ShieldParamsV1
	circuits   map[uint32]*shieldv1.ShieldCircuitRecordV1
	spendable  map[string]bool
	spent      map[string]bool
	submitCode uint32
	submitHash []byte
	submits    int
}

func newFakeBackend() *fakeBackend {
	root := bytes.Repeat([]byte{0x11}, 32)
	return &fakeBackend{
		params: &shieldv1.ShieldParamsV1{
			SchemaVersion:         1,
			ShieldPaused:          false,
			ShieldRelayFeeMax:     &sharedv1.Amount{AtomicUnits: "100000"},
			MaxEncryptedMemoBytes: 256,
		},
		circuits: map[uint32]*shieldv1.ShieldCircuitRecordV1{
			1: {CircuitVersion: 1, Kind: shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_CREATE_SESSION, InputCount: 1, OutputCount: 1, Status: shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_ACTIVE},
			2: {CircuitVersion: 2, Kind: shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_DEPOSIT_SESSION, InputCount: 1, OutputCount: 1, Status: shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_ACTIVE},
			3: {CircuitVersion: 3, Kind: shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_MERGE_SPLIT, InputCount: 2, OutputCount: 2, Status: shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_ACTIVE},
			4: {CircuitVersion: 4, Kind: shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_WITHDRAW, InputCount: 1, OutputCount: 1, Status: shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_WITHDRAW_ONLY},
		},
		spendable:  map[string]bool{string(root): true},
		spent:      map[string]bool{},
		submitHash: bytes.Repeat([]byte{0xab}, 32),
	}
}

func (f *fakeBackend) QueryShieldParams(context.Context) (*shieldv1.QueryShieldParamsResponse, error) {
	return &shieldv1.QueryShieldParamsResponse{Params: f.params}, nil
}

func (f *fakeBackend) QueryShieldCircuit(_ context.Context, version uint32) (*shieldv1.QueryShieldCircuitResponse, error) {
	return &shieldv1.QueryShieldCircuitResponse{Circuit: f.circuits[version]}, nil
}

func (f *fakeBackend) QueryShieldRootHistory(_ context.Context, root []byte) (*shieldv1.QueryShieldRootHistoryResponse, error) {
	ok := f.spendable[string(root)]
	return &shieldv1.QueryShieldRootHistoryResponse{Known: ok, Spendable: ok}, nil
}

func (f *fakeBackend) QueryShieldNullifier(_ context.Context, nf []byte) (*shieldv1.QueryShieldNullifierResponse, error) {
	return &shieldv1.QueryShieldNullifierResponse{Spent: f.spent[string(nf)]}, nil
}

func (f *fakeBackend) SubmitShieldMsg(context.Context, string, string, proto.Message, uint64) (chaincli.TxResult, error) {
	f.submits++
	return chaincli.TxResult{TxHash: f.submitHash, Code: f.submitCode}, nil
}

func (f *fakeBackend) QueryTx(context.Context, []byte) (chaincli.TxResult, error) {
	return chaincli.TxResult{TxHash: f.submitHash, Code: f.submitCode}, nil
}

func TestShieldRelayPolicyAndPrechecks(t *testing.T) {
	const relayer = "trueopen1relayer"
	backend := newFakeBackend()
	svc := New(nil, Config{
		Enabled:                  true,
		RelayerAddress:           relayer,
		MinRelayFee:              1000,
		MaxRelayFee:              50000,
		SupportedCircuitVersions: []uint32{1, 2, 3, 4},
		MaxConcurrent:            4,
		RequestsPerSecond:        100,
		Burst:                    10,
		WaitConfirm:              true,
	}, backend)

	pol, err := svc.GetShieldRelayPolicy(context.Background(), connect.NewRequest(&nexusv1.GetShieldRelayPolicyRequest{}))
	if err != nil {
		t.Fatalf("GetShieldRelayPolicy: %v", err)
	}
	if !pol.Msg.GetRelayEnabled() || pol.Msg.GetRelayerAddress() != relayer || pol.Msg.GetMinRelayFee().GetAtomicUnits() != "1000" {
		t.Fatalf("unexpected policy: %+v", pol.Msg)
	}

	root := bytes.Repeat([]byte{0x11}, 32)
	nf0 := bytes.Repeat([]byte{0x02}, 32)
	nf1 := bytes.Repeat([]byte{0x03}, 32)
	validProof := bytes.Repeat([]byte{0x80}, 128)
	validRefundBinding := bytes.Repeat([]byte{0x04}, 32)

	// 1. Valid CreateShieldedSession -> COMMITTED.
	resp, err := svc.RelayCreateShieldedSession(context.Background(), connect.NewRequest(&nexusv1.RelayCreateShieldedSessionRequest{
		Msg: &shieldv1.MsgCreateShieldedSession{
			RelayerAddress:      relayer,
			CircuitVersion:      1,
			Proof:               validProof,
			MerkleRoot:          root,
			Nullifiers:          [][]byte{nf0},
			ChangeCommitment:    make([]byte, 32),
			RefundOwnerBinding:  validRefundBinding,
			OwnerPubkey:         bytes.Repeat([]byte{0x02}, 33),
			OwnerProofSignature: bytes.Repeat([]byte{0x01}, 64),
			InitialDeposit:      &sharedv1.Amount{AtomicUnits: "1000000"},
			AdminReserve:        &sharedv1.Amount{AtomicUnits: "50000"},
			RelayFee:            &sharedv1.Amount{AtomicUnits: "10000"},
			InitialBuilder:      relayer,
		},
	}))
	if err != nil || resp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
		t.Fatalf("expected COMMITTED, got status=%v reason=%q err=%v", resp.Msg.GetRelayStatus(), resp.Msg.GetReason(), err)
	}

	// 2. Non-canonical Fr (>= r) in nullifier -> REJECTED_PRECHECK without submitting!
	beforeSubmits := backend.submits
	nonCanon := bytes.Repeat([]byte{0xff}, 32)
	badResp, err := svc.RelayCreateShieldedSession(context.Background(), connect.NewRequest(&nexusv1.RelayCreateShieldedSessionRequest{
		Msg: &shieldv1.MsgCreateShieldedSession{
			RelayerAddress:      relayer,
			CircuitVersion:      1,
			Proof:               validProof,
			MerkleRoot:          root,
			Nullifiers:          [][]byte{nonCanon},
			ChangeCommitment:    make([]byte, 32),
			RefundOwnerBinding:  validRefundBinding,
			OwnerPubkey:         bytes.Repeat([]byte{0x02}, 33),
			OwnerProofSignature: bytes.Repeat([]byte{0x01}, 64),
			RelayFee:            &sharedv1.Amount{AtomicUnits: "10000"},
		},
	}))
	if err != nil || badResp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK {
		t.Fatalf("expected REJECTED_PRECHECK for non-canonical Fr, got %v", badResp.Msg.GetRelayStatus())
	}
	if backend.submits != beforeSubmits {
		t.Fatalf("non-canonical Fr must not reach SubmitShieldMsg")
	}

	// 3. Spent nullifier -> REJECTED_PRECHECK.
	backend.spent[string(nf0)] = true
	spentResp, _ := svc.RelayDepositShieldedSession(context.Background(), connect.NewRequest(&nexusv1.RelayDepositShieldedSessionRequest{
		Msg: &shieldv1.MsgDepositShieldedSession{
			RelayerAddress:   relayer,
			CircuitVersion:   2,
			Proof:            validProof,
			MerkleRoot:       root,
			Nullifiers:       [][]byte{nf0},
			ChangeCommitment: make([]byte, 32),
			SessionId:        bytes.Repeat([]byte{0xaa}, 32),
			DepositAmount:    &sharedv1.Amount{AtomicUnits: "1000000"},
			RelayFee:         &sharedv1.Amount{AtomicUnits: "10000"},
		},
	}))
	if spentResp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK {
		t.Fatalf("expected REJECTED_PRECHECK for spent nullifier, got %v", spentResp.Msg.GetRelayStatus())
	}

	// 4. WITHDRAW_ONLY circuit allowed for RelayWithdrawShield.
	wResp, err := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
		Msg: &shieldv1.MsgWithdrawShield{
			SignerAddress:    relayer,
			RecipientAddress: "trueopen1recipient",
			CircuitVersion:   4,
			Proof:            validProof,
			MerkleRoot:       root,
			Nullifiers:       [][]byte{nf1},
			ChangeCommitment: make([]byte, 32),
			WithdrawAmount:   &sharedv1.Amount{AtomicUnits: "1000000"},
			RelayFee:         &sharedv1.Amount{AtomicUnits: "10000"},
		},
	}))
	if err != nil || wResp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
		t.Fatalf("expected COMMITTED for WITHDRAW_ONLY circuit, got %v reason=%q", wResp.Msg.GetRelayStatus(), wResp.Msg.GetReason())
	}

	// 5. MergeSplit with duplicate nullifiers -> REJECTED_PRECHECK.
	dupResp, _ := svc.RelayMergeSplitShield(context.Background(), connect.NewRequest(&nexusv1.RelayMergeSplitShieldRequest{
		Msg: &shieldv1.MsgMergeSplitShield{
			RelayerAddress:    relayer,
			CircuitVersion:    3,
			Proof:             validProof,
			MerkleRoot:        root,
			Nullifiers:        [][]byte{nf1, nf1},
			OutputCommitments: [][]byte{validRefundBinding, make([]byte, 32)},
			RelayFee:          &sharedv1.Amount{AtomicUnits: "10000"},
		},
	}))
	if dupResp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK {
		t.Fatalf("expected REJECTED_PRECHECK for duplicate nullifiers, got %v", dupResp.Msg.GetRelayStatus())
	}

	// 6. Paused pool -> REJECTED_PRECHECK.
	backend.params.ShieldPaused = true
	pausedResp, _ := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
		Msg: &shieldv1.MsgWithdrawShield{
			SignerAddress:    relayer,
			RecipientAddress: "trueopen1recipient",
			CircuitVersion:   4,
			Proof:            validProof,
			MerkleRoot:       root,
			Nullifiers:       [][]byte{nf1},
			ChangeCommitment: make([]byte, 32),
			WithdrawAmount:   &sharedv1.Amount{AtomicUnits: "1000000"},
			RelayFee:         &sharedv1.Amount{AtomicUnits: "10000"},
		},
	}))
	if pausedResp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK {
		t.Fatalf("expected REJECTED_PRECHECK when paused, got %v", pausedResp.Msg.GetRelayStatus())
	}
}

func TestGRPCOnlyMiddlewareRejectsJSON(t *testing.T) {
	called := false
	h := GRPCOnlyMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/nexus.v1.ShieldRelayService/GetShieldRelayPolicy", nil)
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType || called {
		t.Fatalf("expected 415 for application/json, got %d (called=%v)", rec.Code, called)
	}

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/nexus.v1.ShieldRelayService/GetShieldRelayPolicy", nil)
	req2.Header.Set("Content-Type", "application/grpc+proto")
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK || !called {
		t.Fatalf("expected 200 for application/grpc+proto, got %d (called=%v)", rec2.Code, called)
	}
}
