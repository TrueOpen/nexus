// Package shieldrelay implements the native gRPC-only, unauthenticated
// nexus.v1.ShieldRelayService for Builder relaying of shielded pool spends.
package shieldrelay

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/nexus/v1/nexusv1connect"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	shieldv1 "github.com/TrueOpen/nexus/gen/trueopen/shield/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
)

const (
	// ShieldProofSize is the fixed 128-byte compressed BN254 Groth16 proof encoding.
	ShieldProofSize = 128
	// ShieldFieldSize is the fixed 32-byte big-endian BN254 Fr scalar encoding.
	ShieldFieldSize = 32
)

var bn254FrModulus, _ = new(big.Int).SetString(
	"21888242871839275222246405745257275088548364400416034343698204186575808495617",
	10,
)

// Config controls Builder shielded relay policy and DoS bounds.
type Config struct {
	Enabled                  bool
	RelayerAddress           string
	MinRelayFee              uint64
	MaxRelayFee              uint64
	SupportedCircuitVersions []uint32
	GasLimit                 uint64
	MaxConcurrent            int
	RequestsPerSecond        float64
	Burst                    int
	WaitConfirm              bool
	TxWait                   chaincli.TxWait
}

// ChainBackend abstracts chain queries and Builder transaction broadcast for ShieldRelayService.
type ChainBackend interface {
	QueryShieldParams(ctx context.Context) (*shieldv1.QueryShieldParamsResponse, error)
	QueryShieldCircuit(ctx context.Context, version uint32) (*shieldv1.QueryShieldCircuitResponse, error)
	QueryShieldRootHistory(ctx context.Context, root []byte) (*shieldv1.QueryShieldRootHistoryResponse, error)
	QueryShieldNullifier(ctx context.Context, nullifier []byte) (*shieldv1.QueryShieldNullifierResponse, error)
	SubmitShieldMsg(ctx context.Context, kind, typeURL string, msg proto.Message, gasLimit uint64) (chaincli.TxResult, error)
	QueryTx(ctx context.Context, txHash []byte) (chaincli.TxResult, error)
}

type tokenBucket struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
}

func newTokenBucket(rate float64, burst int) *tokenBucket {
	if rate <= 0 || burst <= 0 {
		return nil
	}
	return &tokenBucket{
		rate:   rate,
		burst:  float64(burst),
		tokens: float64(burst),
		last:   time.Now(),
	}
}

func (b *tokenBucket) allow(now time.Time) bool {
	if b == nil {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
		b.last = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// Service implements nexusv1connect.ShieldRelayServiceHandler with independent
// ingress rate limiting, concurrency bounds, and cheap prechecks before broadcast.
type Service struct {
	log       *slog.Logger
	cfg       Config
	backend   ChainBackend
	supported map[uint32]struct{}
	sem       chan struct{}
	limiter   *tokenBucket
	nowFn     func() time.Time
}

var _ nexusv1connect.ShieldRelayServiceHandler = (*Service)(nil)

// New constructs a ShieldRelayService handler.
func New(log *slog.Logger, cfg Config, backend ChainBackend) *Service {
	if log == nil {
		log = slog.Default()
	}
	supported := make(map[uint32]struct{}, len(cfg.SupportedCircuitVersions))
	for _, v := range cfg.SupportedCircuitVersions {
		supported[v] = struct{}{}
	}
	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = 16
	}
	var sem chan struct{}
	sem = make(chan struct{}, maxConc)
	return &Service{
		log:       log,
		cfg:       cfg,
		backend:   backend,
		supported: supported,
		sem:       sem,
		limiter:   newTokenBucket(cfg.RequestsPerSecond, cfg.Burst),
		nowFn:     time.Now,
	}
}

// GRPCOnlyMiddleware enforces that ShieldRelayService is served exclusively over
// native gRPC (rejecting HTTP/JSON and REST projections with 415 Unsupported Media Type).
func GRPCOnlyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
		if !strings.HasPrefix(ct, "application/grpc") {
			http.Error(w, "ShieldRelayService is native gRPC-only", http.StatusUnsupportedMediaType)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Service) GetShieldRelayPolicy(
	_ context.Context,
	_ *connect.Request[nexusv1.GetShieldRelayPolicyRequest],
) (*connect.Response[nexusv1.GetShieldRelayPolicyResponse], error) {
	versions := make([]uint32, len(s.cfg.SupportedCircuitVersions))
	copy(versions, s.cfg.SupportedCircuitVersions)
	return connect.NewResponse(&nexusv1.GetShieldRelayPolicyResponse{
		RelayEnabled:             s.cfg.Enabled,
		RelayerAddress:           s.cfg.RelayerAddress,
		MinRelayFee:              &sharedv1.Amount{AtomicUnits: strconv.FormatUint(s.cfg.MinRelayFee, 10)},
		MaxRelayFee:              &sharedv1.Amount{AtomicUnits: strconv.FormatUint(s.cfg.MaxRelayFee, 10)},
		SupportedCircuitVersions: versions,
	}), nil
}

func (s *Service) acquireSlot() (func(), string) {
	if !s.cfg.Enabled {
		return nil, "shield relay is disabled"
	}
	if !s.limiter.allow(s.nowFn()) {
		return nil, "shield relay rate limit exceeded"
	}
	select {
	case s.sem <- struct{}{}:
		return func() { <-s.sem }, ""
	default:
		return nil, "shield relay concurrency limit reached"
	}
}

func validateCanonicalFr(field string, b []byte) error {
	if len(b) != ShieldFieldSize {
		return fmt.Errorf("%s must be %d bytes, got %d", field, ShieldFieldSize, len(b))
	}
	v := new(big.Int).SetBytes(b)
	if v.Cmp(bn254FrModulus) >= 0 {
		return fmt.Errorf("%s is >= BN254 Fr modulus", field)
	}
	return nil
}

func isZero32(b []byte) bool {
	if len(b) != ShieldFieldSize {
		return false
	}
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func parseAmountU64(field string, a *sharedv1.Amount) (uint64, error) {
	if a == nil || a.AtomicUnits == "" {
		return 0, fmt.Errorf("%s is required", field)
	}
	v, err := strconv.ParseUint(a.AtomicUnits, 10, 64)
	if err != nil || strconv.FormatUint(v, 10) != a.AtomicUnits {
		return 0, fmt.Errorf("%s must be a canonical uint64 decimal", field)
	}
	return v, nil
}

func (s *Service) precheckCommon(
	ctx context.Context,
	expectedKind shieldv1.ShieldCircuitKindV1,
	signerAddr string,
	circuitVersion uint32,
	proof []byte,
	merkleRoot []byte,
	nullifiers [][]byte,
	relayFeeAmt *sharedv1.Amount,
) (*shieldv1.ShieldParamsV1, *shieldv1.ShieldCircuitRecordV1, error) {
	if signerAddr != s.cfg.RelayerAddress {
		return nil, nil, fmt.Errorf("relayer address %q does not match this Builder %q", signerAddr, s.cfg.RelayerAddress)
	}
	if len(s.supported) > 0 {
		if _, ok := s.supported[circuitVersion]; !ok {
			return nil, nil, fmt.Errorf("circuit_version %d is not supported by this relayer", circuitVersion)
		}
	}
	if len(proof) != ShieldProofSize {
		return nil, nil, fmt.Errorf("proof must be %d bytes, got %d", ShieldProofSize, len(proof))
	}
	if err := validateCanonicalFr("merkle_root", merkleRoot); err != nil {
		return nil, nil, err
	}
	if len(nullifiers) == 0 {
		return nil, nil, errors.New("at least one nullifier is required")
	}
	seen := make(map[string]struct{}, len(nullifiers))
	for i, nf := range nullifiers {
		if err := validateCanonicalFr(fmt.Sprintf("nullifiers[%d]", i), nf); err != nil {
			return nil, nil, err
		}
		k := string(nf)
		if _, dup := seen[k]; dup {
			return nil, nil, fmt.Errorf("duplicate nullifier at index %d", i)
		}
		seen[k] = struct{}{}
	}
	relayFee, err := parseAmountU64("relay_fee", relayFeeAmt)
	if err != nil {
		return nil, nil, err
	}
	if relayFee < s.cfg.MinRelayFee || (s.cfg.MaxRelayFee > 0 && relayFee > s.cfg.MaxRelayFee) {
		return nil, nil, fmt.Errorf("relay_fee %d outside policy range [%d, %d]", relayFee, s.cfg.MinRelayFee, s.cfg.MaxRelayFee)
	}

	// Cheap chain-state prechecks BEFORE broadcast / Groth16 pairing.
	if s.backend == nil {
		return nil, nil, errors.New("chain backend is not configured")
	}
	paramsResp, err := s.backend.QueryShieldParams(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("query shield params: %w", err)
	}
	params := paramsResp.GetParams()
	if params == nil {
		return nil, nil, errors.New("shield params unavailable")
	}
	if params.GetShieldPaused() {
		return nil, nil, errors.New("shielded pool is paused")
	}
	chainFeeMax, err := parseAmountU64("shield_relay_fee_max", params.GetShieldRelayFeeMax())
	if err != nil {
		return nil, nil, err
	}
	if relayFee > chainFeeMax {
		return nil, nil, fmt.Errorf("relay_fee %d exceeds chain shield_relay_fee_max %d", relayFee, chainFeeMax)
	}

	circuitResp, err := s.backend.QueryShieldCircuit(ctx, circuitVersion)
	if err != nil {
		return nil, nil, fmt.Errorf("query shield circuit %d: %w", circuitVersion, err)
	}
	circuit := circuitResp.GetCircuit()
	if circuit == nil {
		return nil, nil, fmt.Errorf("circuit_version %d not found", circuitVersion)
	}
	if circuit.GetKind() != expectedKind {
		return nil, nil, fmt.Errorf("circuit_version %d kind %s does not match %s", circuitVersion, circuit.GetKind(), expectedKind)
	}
	switch circuit.GetStatus() {
	case shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_ACTIVE:
	case shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_WITHDRAW_ONLY:
		if expectedKind != shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_WITHDRAW {
			return nil, nil, errors.New("WITHDRAW_ONLY circuit is only allowed for withdraw")
		}
	default:
		return nil, nil, fmt.Errorf("circuit_version %d status %s is not executable", circuitVersion, circuit.GetStatus())
	}
	if uint32(len(nullifiers)) != circuit.GetInputCount() {
		return nil, nil, fmt.Errorf("nullifiers count %d does not match circuit input_count %d", len(nullifiers), circuit.GetInputCount())
	}

	rootResp, err := s.backend.QueryShieldRootHistory(ctx, merkleRoot)
	if err != nil {
		return nil, nil, fmt.Errorf("query merkle root: %w", err)
	}
	if !rootResp.GetKnown() || !rootResp.GetSpendable() {
		return nil, nil, errors.New("merkle_root is not known or not spendable")
	}

	for i, nf := range nullifiers {
		nfResp, err := s.backend.QueryShieldNullifier(ctx, nf)
		if err != nil {
			return nil, nil, fmt.Errorf("query nullifier[%d]: %w", i, err)
		}
		if nfResp.GetSpent() {
			return nil, nil, fmt.Errorf("nullifier[%d] is already spent", i)
		}
	}
	return params, circuit, nil
}

func validateChangeAndMemo(commitment, memo []byte, maxMemoBytes uint32) error {
	if err := validateCanonicalFr("change_commitment", commitment); err != nil {
		return err
	}
	if isZero32(commitment) {
		if len(memo) != 0 {
			return errors.New("change_encrypted_memo must be empty when change_commitment is zero")
		}
		return nil
	}
	if uint32(len(memo)) > maxMemoBytes {
		return fmt.Errorf("change_encrypted_memo length %d exceeds max_encrypted_memo_bytes %d", len(memo), maxMemoBytes)
	}
	return nil
}

type broadcastOutcome struct {
	status nexusv1.ShieldRelayStatusV1
	txHash []byte
	code   uint32
	reason string
	result chaincli.TxResult
}

func (s *Service) submitAndMaybeWait(ctx context.Context, kind, typeURL string, msg proto.Message) broadcastOutcome {
	res, err := s.backend.SubmitShieldMsg(ctx, kind, typeURL, msg, s.cfg.GasLimit)
	if err != nil {
		return broadcastOutcome{
			status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_CHAIN,
			code:   res.Code,
			reason: err.Error(),
			txHash: res.TxHash,
		}
	}
	if res.Code != 0 {
		return broadcastOutcome{
			status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_CHAIN,
			txHash: res.TxHash,
			code:   res.Code,
			reason: chaincli.TruncateRawLog(res.RawLog),
		}
	}
	if !s.cfg.WaitConfirm {
		return broadcastOutcome{
			status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_SUBMITTED,
			txHash: res.TxHash,
			result: res,
		}
	}
	waitCfg := s.cfg.TxWait
	waitCfg.Kind = kind
	waitCfg.TaskID = hex.EncodeToString(res.TxHash)
	committed, waitErr := chaincli.WaitTx(ctx, s.log, s.backend, res.TxHash, waitCfg)
	if waitErr != nil {
		return broadcastOutcome{
			status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_SUBMITTED,
			txHash: res.TxHash,
			reason: waitErr.Error(),
		}
	}
	if committed.Code != 0 {
		return broadcastOutcome{
			status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_CHAIN,
			txHash: committed.TxHash,
			code:   committed.Code,
			reason: chaincli.TruncateRawLog(committed.RawLog),
		}
	}
	return broadcastOutcome{
		status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED,
		txHash: committed.TxHash,
		result: committed,
	}
}

func (s *Service) RelayCreateShieldedSession(
	ctx context.Context,
	req *connect.Request[nexusv1.RelayCreateShieldedSessionRequest],
) (*connect.Response[nexusv1.RelayCreateShieldedSessionResponse], error) {
	release, rejectReason := s.acquireSlot()
	if rejectReason != "" {
		return connect.NewResponse(&nexusv1.RelayCreateShieldedSessionResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      rejectReason,
		}), nil
	}
	defer release()

	msg := req.Msg.GetMsg()
	if msg == nil {
		return connect.NewResponse(&nexusv1.RelayCreateShieldedSessionResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      "msg is required",
		}), nil
	}
	params, _, err := s.precheckCommon(
		ctx,
		shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_CREATE_SESSION,
		msg.GetRelayerAddress(),
		msg.GetCircuitVersion(),
		msg.GetProof(),
		msg.GetMerkleRoot(),
		msg.GetNullifiers(),
		msg.GetRelayFee(),
	)
	if err == nil {
		if err = validateChangeAndMemo(msg.GetChangeCommitment(), msg.GetChangeEncryptedMemo(), params.GetMaxEncryptedMemoBytes()); err == nil {
			if err = validateCanonicalFr("refund_owner_binding", msg.GetRefundOwnerBinding()); err == nil && isZero32(msg.GetRefundOwnerBinding()) {
				err = errors.New("refund_owner_binding must be nonzero")
			}
		}
	}
	if err == nil && uint32(len(msg.GetRefundEncryptedMemo())) > params.GetMaxEncryptedMemoBytes() {
		err = errors.New("refund_encrypted_memo exceeds max_encrypted_memo_bytes")
	}
	if err == nil && (len(msg.GetOwnerPubkey()) != 33 || len(msg.GetOwnerProofSignature()) != 64) {
		err = errors.New("owner_pubkey must be 33 bytes and owner_proof_signature must be 64 bytes")
	}
	if err != nil {
		return connect.NewResponse(&nexusv1.RelayCreateShieldedSessionResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      err.Error(),
		}), nil
	}

	out := s.submitAndMaybeWait(ctx, "MsgCreateShieldedSession", chaincli.TypeURLMsgCreateShieldedSession, msg)
	resp := &nexusv1.RelayCreateShieldedSessionResponse{
		RelayStatus: out.status,
		Code:        out.code,
		Reason:      out.reason,
	}
	if len(out.txHash) > 0 {
		resp.TxHash = out.txHash
	}
	return connect.NewResponse(resp), nil
}

func (s *Service) RelayDepositShieldedSession(
	ctx context.Context,
	req *connect.Request[nexusv1.RelayDepositShieldedSessionRequest],
) (*connect.Response[nexusv1.RelayDepositShieldedSessionResponse], error) {
	release, rejectReason := s.acquireSlot()
	if rejectReason != "" {
		return connect.NewResponse(&nexusv1.RelayDepositShieldedSessionResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      rejectReason,
		}), nil
	}
	defer release()

	msg := req.Msg.GetMsg()
	if msg == nil {
		return connect.NewResponse(&nexusv1.RelayDepositShieldedSessionResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      "msg is required",
		}), nil
	}
	params, _, err := s.precheckCommon(
		ctx,
		shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_DEPOSIT_SESSION,
		msg.GetRelayerAddress(),
		msg.GetCircuitVersion(),
		msg.GetProof(),
		msg.GetMerkleRoot(),
		msg.GetNullifiers(),
		msg.GetRelayFee(),
	)
	if err == nil {
		if len(msg.GetSessionId()) != ShieldFieldSize {
			err = errors.New("session_id must be 32 bytes")
		} else {
			err = validateChangeAndMemo(msg.GetChangeCommitment(), msg.GetChangeEncryptedMemo(), params.GetMaxEncryptedMemoBytes())
		}
	}
	if err != nil {
		return connect.NewResponse(&nexusv1.RelayDepositShieldedSessionResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      err.Error(),
		}), nil
	}

	out := s.submitAndMaybeWait(ctx, "MsgDepositShieldedSession", chaincli.TypeURLMsgDepositShieldedSession, msg)
	resp := &nexusv1.RelayDepositShieldedSessionResponse{
		RelayStatus: out.status,
		Code:        out.code,
		Reason:      out.reason,
	}
	if len(out.txHash) > 0 {
		resp.TxHash = out.txHash
	}
	return connect.NewResponse(resp), nil
}

func (s *Service) RelayMergeSplitShield(
	ctx context.Context,
	req *connect.Request[nexusv1.RelayMergeSplitShieldRequest],
) (*connect.Response[nexusv1.RelayMergeSplitShieldResponse], error) {
	release, rejectReason := s.acquireSlot()
	if rejectReason != "" {
		return connect.NewResponse(&nexusv1.RelayMergeSplitShieldResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      rejectReason,
		}), nil
	}
	defer release()

	msg := req.Msg.GetMsg()
	if msg == nil {
		return connect.NewResponse(&nexusv1.RelayMergeSplitShieldResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      "msg is required",
		}), nil
	}
	params, circuit, err := s.precheckCommon(
		ctx,
		shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_MERGE_SPLIT,
		msg.GetRelayerAddress(),
		msg.GetCircuitVersion(),
		msg.GetProof(),
		msg.GetMerkleRoot(),
		msg.GetNullifiers(),
		msg.GetRelayFee(),
	)
	if err == nil {
		outputs := msg.GetOutputCommitments()
		memos := msg.GetEncryptedMemos()
		if uint32(len(outputs)) != circuit.GetOutputCount() {
			err = fmt.Errorf("output_commitments count %d does not match circuit output_count %d", len(outputs), circuit.GetOutputCount())
		} else if len(memos) != 0 && len(memos) != len(outputs) {
			err = errors.New("encrypted_memos must be empty or match output_commitments length")
		} else {
			nonzero := 0
			for i, cm := range outputs {
				if fErr := validateCanonicalFr(fmt.Sprintf("output_commitments[%d]", i), cm); fErr != nil {
					err = fErr
					break
				}
				if isZero32(cm) {
					if len(memos) > 0 && len(memos[i]) != 0 {
						err = fmt.Errorf("encrypted_memos[%d] must be empty for zero commitment", i)
						break
					}
				} else {
					nonzero++
					if len(memos) > 0 && uint32(len(memos[i])) > params.GetMaxEncryptedMemoBytes() {
						err = fmt.Errorf("encrypted_memos[%d] exceeds max_encrypted_memo_bytes", i)
						break
					}
				}
			}
			if err == nil && nonzero == 0 {
				err = errors.New("at least one output_commitment must be nonzero")
			}
		}
	}
	if err != nil {
		return connect.NewResponse(&nexusv1.RelayMergeSplitShieldResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      err.Error(),
		}), nil
	}

	out := s.submitAndMaybeWait(ctx, "MsgMergeSplitShield", chaincli.TypeURLMsgMergeSplitShield, msg)
	resp := &nexusv1.RelayMergeSplitShieldResponse{
		RelayStatus: out.status,
		Code:        out.code,
		Reason:      out.reason,
	}
	if len(out.txHash) > 0 {
		resp.TxHash = out.txHash
	}
	return connect.NewResponse(resp), nil
}

func (s *Service) RelayWithdrawShield(
	ctx context.Context,
	req *connect.Request[nexusv1.RelayWithdrawShieldRequest],
) (*connect.Response[nexusv1.RelayWithdrawShieldResponse], error) {
	release, rejectReason := s.acquireSlot()
	if rejectReason != "" {
		return connect.NewResponse(&nexusv1.RelayWithdrawShieldResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      rejectReason,
		}), nil
	}
	defer release()

	msg := req.Msg.GetMsg()
	if msg == nil {
		return connect.NewResponse(&nexusv1.RelayWithdrawShieldResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      "msg is required",
		}), nil
	}
	params, _, err := s.precheckCommon(
		ctx,
		shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_WITHDRAW,
		msg.GetSignerAddress(),
		msg.GetCircuitVersion(),
		msg.GetProof(),
		msg.GetMerkleRoot(),
		msg.GetNullifiers(),
		msg.GetRelayFee(),
	)
	if err == nil {
		if strings.TrimSpace(msg.GetRecipientAddress()) == "" {
			err = errors.New("recipient_address is required")
		} else {
			err = validateChangeAndMemo(msg.GetChangeCommitment(), msg.GetChangeEncryptedMemo(), params.GetMaxEncryptedMemoBytes())
		}
	}
	if err != nil {
		return connect.NewResponse(&nexusv1.RelayWithdrawShieldResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      err.Error(),
		}), nil
	}

	out := s.submitAndMaybeWait(ctx, "MsgWithdrawShield", chaincli.TypeURLMsgWithdrawShield, msg)
	resp := &nexusv1.RelayWithdrawShieldResponse{
		RelayStatus: out.status,
		Code:        out.code,
		Reason:      out.reason,
	}
	if len(out.txHash) > 0 {
		resp.TxHash = out.txHash
	}
	return connect.NewResponse(resp), nil
}
