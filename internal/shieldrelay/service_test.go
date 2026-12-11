package shieldrelay

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	abciv1beta1 "cosmossdk.io/api/cosmos/base/abci/v1beta1"
	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	shieldv1 "github.com/TrueOpen/nexus/gen/trueopen/shield/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
)

type fakeBackend struct {
	params     *shieldv1.ShieldParamsV1
	paramsErr  error
	circuits   map[uint32]*shieldv1.ShieldCircuitRecordV1
	spendable  map[string]bool
	spent      map[string]bool
	simResult  chaincli.SimResult
	simErr     error
	simHook    func()
	simCalls   int
	submitCode uint32
	submitHash []byte
	submitData []byte
	submits    int
}

func newFakeBackend() *fakeBackend {
	root := bytes.Repeat([]byte{0x11}, 32)
	return &fakeBackend{
		params: &shieldv1.ShieldParamsV1{
			SchemaVersion: 1,
			ShieldPaused:  false,
			ShieldDenominations: []*sharedv1.Amount{
				{AtomicUnits: "100000"},
				{AtomicUnits: "500000"},
				{AtomicUnits: "1000000"},
			},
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
		simResult:  chaincli.SimResult{OK: true, GasEstimate: 250_000},
		submitHash: bytes.Repeat([]byte{0xab}, 32),
	}
}

func mustTxMsgData(t *testing.T, typeURL string, msg proto.Message) []byte {
	t.Helper()
	val, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal msg response: %v", err)
	}
	raw, err := proto.Marshal(&abciv1beta1.TxMsgData{
		MsgResponses: []*anypb.Any{{TypeUrl: typeURL, Value: val}},
	})
	if err != nil {
		t.Fatalf("marshal TxMsgData: %v", err)
	}
	return raw
}

func (f *fakeBackend) QueryShieldParams(context.Context) (*shieldv1.QueryShieldParamsResponse, error) {
	if f.paramsErr != nil {
		return nil, f.paramsErr
	}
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

func (f *fakeBackend) SimulateShieldMsg(context.Context, string, string, proto.Message, uint64) (chaincli.SimResult, error) {
	f.simCalls++
	if f.simHook != nil {
		f.simHook()
	}
	if f.simErr != nil {
		return chaincli.SimResult{}, f.simErr
	}
	return f.simResult, nil
}

func (f *fakeBackend) SubmitShieldMsg(context.Context, string, string, proto.Message, uint64) (chaincli.TxResult, error) {
	f.submits++
	return chaincli.TxResult{TxHash: f.submitHash, Code: f.submitCode}, nil
}

func (f *fakeBackend) QueryTx(context.Context, []byte) (chaincli.TxResult, error) {
	return chaincli.TxResult{TxHash: f.submitHash, Code: f.submitCode, Data: f.submitData}, nil
}

func TestShieldRelayPolicyPrechecksSimulateAndDecode(t *testing.T) {
	const relayer = "trueopen1relayer"
	backend := newFakeBackend()
	now := time.Now()
	svc := New(nil, Config{
		Enabled:                  true,
		RelayerAddress:           relayer,
		MinRelayFee:              1000,
		MaxRelayFee:              50000,
		SupportedCircuitVersions: []uint32{1, 2, 3, 4},
		GasLimit:                 600_000,
		MaxConcurrent:            4,
		RequestsPerSecond:        100,
		Burst:                    10,
		WaitConfirm:              true,
	}, backend)
	svc.nowFn = func() time.Time { return now }

	pol, err := svc.GetShieldRelayPolicy(context.Background(), connect.NewRequest(&nexusv1.GetShieldRelayPolicyRequest{}))
	if err != nil {
		t.Fatalf("GetShieldRelayPolicy: %v", err)
	}
	if !pol.Msg.GetRelayEnabled() || pol.Msg.GetRelayerAddress() != relayer || pol.Msg.GetMinRelayFee().GetAtomicUnits() != "1000" {
		t.Fatalf("unexpected policy: %+v", pol.Msg)
	}

	root := bytes.Repeat([]byte{0x11}, 32)
	newRoot := bytes.Repeat([]byte{0x22}, 32)
	sessionID := bytes.Repeat([]byte{0x33}, 32)
	nf0 := bytes.Repeat([]byte{0x02}, 32)
	nf1 := bytes.Repeat([]byte{0x03}, 32)
	validProof := bytes.Repeat([]byte{0x80}, 128)
	validRefundBinding := bytes.Repeat([]byte{0x04}, 32)
	leafIdx := uint64(7)

	// 1. Valid CreateShieldedSession -> simulates, broadcasts, commits, and decodes MsgCreateShieldedSessionResponse.
	backend.submitData = mustTxMsgData(t, "/shield.v1.MsgCreateShieldedSessionResponse", &shieldv1.MsgCreateShieldedSessionResponse{
		SessionId:       sessionID,
		OwnerAddress:    "trueopen1sessionowner",
		ChangeLeafIndex: &leafIdx,
		NewRoot:         newRoot,
	})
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
	if !bytes.Equal(resp.Msg.GetSessionId(), sessionID) || resp.Msg.GetOwnerAddress() != "trueopen1sessionowner" || resp.Msg.GetChangeLeafIndex() != 7 || !bytes.Equal(resp.Msg.GetNewRoot(), newRoot) {
		t.Fatalf("COMMITTED response fields not decoded: %+v", resp.Msg)
	}
	if backend.simCalls != 1 || backend.submits != 1 {
		t.Fatalf("expected 1 simulate and 1 submit, got sim=%d submits=%d", backend.simCalls, backend.submits)
	}

	// 2. Simulate rejecting an invalid Groth16 proof MUST return REJECTED_PRECHECK with ZERO SubmitShieldMsg!
	backend.simResult = chaincli.SimResult{OK: false, Error: "Groth16 pairing check failed"}
	simFailResp, err := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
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
	if err != nil || simFailResp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK {
		t.Fatalf("expected REJECTED_PRECHECK on simulate failure, got %v reason=%q", simFailResp.Msg.GetRelayStatus(), simFailResp.Msg.GetReason())
	}
	if backend.submits != 1 {
		t.Fatalf("simulate rejection must NOT call SubmitShieldMsg (gas drain guard), submits=%d", backend.submits)
	}

	// 3. Simulated gas > GasLimit -> REJECTED_PRECHECK with ZERO SubmitShieldMsg!
	backend.simResult = chaincli.SimResult{OK: true, GasEstimate: 900_000}
	gasFailResp, _ := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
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
	if gasFailResp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK || backend.submits != 1 {
		t.Fatalf("expected REJECTED_PRECHECK on gas exceed, got %v submits=%d", gasFailResp.Msg.GetRelayStatus(), backend.submits)
	}
	backend.simResult = chaincli.SimResult{OK: true, GasEstimate: 250_000}

	// 4. Concurrent duplicate nullifier in flight -> second caller rejected immediately!
	started := make(chan struct{})
	releaseSim := make(chan struct{})
	backend.simHook = func() {
		close(started)
		<-releaseSim
	}
	done := make(chan *nexusv1.RelayWithdrawShieldResponse, 1)
	go func() {
		r, _ := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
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
		done <- r.Msg
	}()
	<-started
	dupInFlight, _ := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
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
	close(releaseSim)
	<-done
	backend.simHook = nil
	if dupInFlight.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK ||
		!strings.Contains(dupInFlight.Msg.GetReason(), "in flight") {
		t.Fatalf("expected in-flight duplicate nullifier rejection, got status=%v reason=%q", dupInFlight.Msg.GetRelayStatus(), dupInFlight.Msg.GetReason())
	}

	// 5. Paused pool (after cache expiry) -> REJECTED_PRECHECK.
	backend.params.ShieldPaused = true
	now = now.Add(metadataCacheTTL + time.Second)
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

	// 6. Sanitized backend errors: internal node address must NOT leak to client.
	backend.paramsErr = errors.New("dial tcp 10.0.0.42:9090: connection refused")
	now = now.Add(metadataCacheTTL + time.Second)
	errResp, _ := svc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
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
	if strings.Contains(errResp.Msg.GetReason(), "10.0.0.42") {
		t.Fatalf("backend internal address leaked in reason: %q", errResp.Msg.GetReason())
	}
}

func TestGRPCOnlyMiddlewareStrictNativeGRPC(t *testing.T) {
	called := 0
	h := GRPCOnlyMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called++
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Non-POST rejected with 405.
	recGet := httptest.NewRecorder()
	reqGet := httptest.NewRequest(http.MethodGet, "/nexus.v1.ShieldRelayService/GetShieldRelayPolicy", nil)
	reqGet.ProtoMajor = 2
	reqGet.Header.Set("Content-Type", "application/grpc")
	h.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET, got %d", recGet.Code)
	}

	// 2. HTTP/1.1 rejected with 426.
	recH1 := httptest.NewRecorder()
	reqH1 := httptest.NewRequest(http.MethodPost, "/nexus.v1.ShieldRelayService/GetShieldRelayPolicy", nil)
	reqH1.ProtoMajor = 1
	reqH1.Header.Set("Content-Type", "application/grpc")
	h.ServeHTTP(recH1, reqH1)
	if recH1.Code != http.StatusUpgradeRequired {
		t.Fatalf("expected 426 for HTTP/1.1, got %d", recH1.Code)
	}

	// 3. JSON, grpc+json, grpc-web, connect+proto rejected with 415.
	for _, ct := range []string{
		"application/json",
		"application/grpc+json",
		"application/grpc-web",
		"application/grpc-web+proto",
		"application/connect+proto",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/nexus.v1.ShieldRelayService/GetShieldRelayPolicy", nil)
		req.ProtoMajor = 2
		req.Header.Set("Content-Type", ct)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("content-type %q: expected 415, got %d", ct, rec.Code)
		}
	}
	if called != 0 {
		t.Fatalf("handler must not be called for rejected requests, got %d", called)
	}

	// 4. HTTP/2 POST with application/grpc or application/grpc+proto passes.
	for _, ct := range []string{"application/grpc", "application/grpc+proto", "application/grpc; charset=utf-8"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/nexus.v1.ShieldRelayService/GetShieldRelayPolicy", nil)
		req.ProtoMajor = 2
		req.Header.Set("Content-Type", ct)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("content-type %q: expected 200, got %d", ct, rec.Code)
		}
	}
	if called != 3 {
		t.Fatalf("expected 3 accepted calls, got %d", called)
	}
}

func TestR2Node02ShieldRelayPolicyQuotesQuantizedFeeFloor(t *testing.T) {
	relayer := "trueopen1relayerquantized"
	backend := newFakeBackend() // min_denomination = 100,000 -> step = 100,000 / 200 = 500

	for _, tc := range []struct {
		minCfg  uint64
		maxCfg  uint64
		wantMin string
		wantMax string
	}{
		{750, 2000, "1000", "2000"},
		{1234, 0, "1500", "1500"},
		{1000, 5000, "1000", "5000"},
	} {
		svc := New(nil, Config{
			Enabled:                  true,
			RelayerAddress:           relayer,
			MinRelayFee:              tc.minCfg,
			MaxRelayFee:              tc.maxCfg,
			SupportedCircuitVersions: []uint32{1},
			GasLimit:                 500_000,
			MaxConcurrent:            4,
			RequestsPerSecond:        10,
			Burst:                    10,
		}, backend)
		pol, err := svc.GetShieldRelayPolicy(context.Background(), connect.NewRequest(&nexusv1.GetShieldRelayPolicyRequest{}))
		if err != nil {
			t.Fatalf("GetShieldRelayPolicy(%d,%d): %v", tc.minCfg, tc.maxCfg, err)
		}
		if gotMin, gotMax := pol.Msg.GetMinRelayFee().GetAtomicUnits(), pol.Msg.GetMaxRelayFee().GetAtomicUnits(); gotMin != tc.wantMin || gotMax != tc.wantMax {
			t.Fatalf("GetShieldRelayPolicy(%d,%d) quoted [%s, %s], want [%s, %s] (R2-node-02)",
				tc.minCfg, tc.maxCfg, gotMin, gotMax, tc.wantMin, tc.wantMax)
		}
	}

	// Governance-adjusted min_denomination = 1,000,000 -> dynamic step = 5,000.
	govBackend := newFakeBackend()
	govBackend.params.ShieldDenominations = []*sharedv1.Amount{{AtomicUnits: "1000000"}}
	govSvc := New(nil, Config{
		Enabled:                  true,
		RelayerAddress:           relayer,
		MinRelayFee:              1200,
		MaxRelayFee:              20000,
		SupportedCircuitVersions: []uint32{1},
		GasLimit:                 500_000,
		MaxConcurrent:            4,
		RequestsPerSecond:        10,
		Burst:                    10,
	}, govBackend)
	govPol, err := govSvc.GetShieldRelayPolicy(context.Background(), connect.NewRequest(&nexusv1.GetShieldRelayPolicyRequest{}))
	if err != nil {
		t.Fatalf("GetShieldRelayPolicy(gov): %v", err)
	}
	if got := govPol.Msg.GetMinRelayFee().GetAtomicUnits(); got != "5000" {
		t.Fatalf("GetShieldRelayPolicy(gov min_denom=1_000_000) quoted %s, want 5000", got)
	}

	// Round-03 cross-repo check: when MinRelayFee=1234 and MaxRelayFee=0 (defaulting MaxRelayFee to
	// MinRelayFee=1234 while GetShieldRelayPolicy quotes quantized 1500), RelayWithdrawShield MUST
	// accept the quoted 1500 fee (and reject 1501)!
	quantBackend := newFakeBackend()
	quantBackend.submitData = mustTxMsgData(t, "/shield.v1.MsgWithdrawShieldResponse", &shieldv1.MsgWithdrawShieldResponse{
		NewRoot: bytes.Repeat([]byte{0x22}, 32),
	})
	quantSvc := New(nil, Config{
		Enabled:                  true,
		RelayerAddress:           relayer,
		MinRelayFee:              1234,
		MaxRelayFee:              0,
		SupportedCircuitVersions: []uint32{1, 4},
		GasLimit:                 500_000,
		MaxConcurrent:            4,
		RequestsPerSecond:        10,
		Burst:                    10,
		WaitConfirm:              true,
	}, quantBackend)
	root := bytes.Repeat([]byte{0x11}, 32)
	proof := bytes.Repeat([]byte{0x80}, 128)
	change := bytes.Repeat([]byte{0x05}, 32) // non-zero change -> non-dust-sweep ceiling check!

	acceptResp, err := quantSvc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
		Msg: &shieldv1.MsgWithdrawShield{
			SignerAddress:    relayer,
			RecipientAddress: "trueopen1recipient",
			CircuitVersion:   4,
			Proof:            proof,
			MerkleRoot:       root,
			Nullifiers:       [][]byte{bytes.Repeat([]byte{0x07}, 32)},
			ChangeCommitment: change,
			WithdrawAmount:   &sharedv1.Amount{AtomicUnits: "1000000"},
			RelayFee:         &sharedv1.Amount{AtomicUnits: "1500"},
		},
	}))
	if err != nil || acceptResp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED {
		t.Fatalf("quoted quantized relay_fee=1500 (with MinRelayFee=1234, MaxRelayFee=0) rejected: status=%v reason=%q err=%v",
			acceptResp.Msg.GetRelayStatus(), acceptResp.Msg.GetReason(), err)
	}

	rejectResp, err := quantSvc.RelayWithdrawShield(context.Background(), connect.NewRequest(&nexusv1.RelayWithdrawShieldRequest{
		Msg: &shieldv1.MsgWithdrawShield{
			SignerAddress:    relayer,
			RecipientAddress: "trueopen1recipient",
			CircuitVersion:   4,
			Proof:            proof,
			MerkleRoot:       root,
			Nullifiers:       [][]byte{bytes.Repeat([]byte{0x08}, 32)},
			ChangeCommitment: change,
			WithdrawAmount:   &sharedv1.Amount{AtomicUnits: "1000000"},
			RelayFee:         &sharedv1.Amount{AtomicUnits: "1501"},
		},
	}))
	if err != nil || rejectResp.Msg.GetRelayStatus() != nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK {
		t.Fatalf("relay_fee=1501 above quantized ceiling 1500 should reject, got status=%v reason=%q err=%v",
			rejectResp.Msg.GetRelayStatus(), rejectResp.Msg.GetReason(), err)
	}
}
