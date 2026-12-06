// Package shieldrelay implements the native gRPC-only, unauthenticated
// nexus.v1.ShieldRelayService for Builder relaying of shielded pool spends.
package shieldrelay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"mime"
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
	// maxNullifiersPerTx bounds stateless precheck work before big.Int parsing.
	maxNullifiersPerTx = 16
	// metadataCacheTTL caches rarely-changing params and circuit records to curb query amplification.
	metadataCacheTTL = 5 * time.Second
	// recentNullifierTTL suppresses duplicate re-broadcasts while a SUBMITTED tx awaits block inclusion.
	recentNullifierTTL = 15 * time.Second
	maxRecentNullifier = 4096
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

// ChainBackend abstracts chain queries, dry-run simulation, and Builder transaction broadcast for ShieldRelayService.
type ChainBackend interface {
	QueryShieldParams(ctx context.Context) (*shieldv1.QueryShieldParamsResponse, error)
	QueryShieldCircuit(ctx context.Context, version uint32) (*shieldv1.QueryShieldCircuitResponse, error)
	QueryShieldRootHistory(ctx context.Context, root []byte) (*shieldv1.QueryShieldRootHistoryResponse, error)
	QueryShieldNullifier(ctx context.Context, nullifier []byte) (*shieldv1.QueryShieldNullifierResponse, error)
	SimulateShieldMsg(ctx context.Context, kind, typeURL string, msg proto.Message, gasLimit uint64) (chaincli.SimResult, error)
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

type cachedParams struct {
	params  *shieldv1.ShieldParamsV1
	expires time.Time
}

type cachedCircuit struct {
	circuit *shieldv1.ShieldCircuitRecordV1
	expires time.Time
}

// Service implements nexusv1connect.ShieldRelayServiceHandler with independent
// ingress rate limiting, concurrency bounds, in-flight nullifier deduplication,
// and dry-run simulation before broadcasting with the Builder's gas.
type Service struct {
	log       *slog.Logger
	cfg       Config
	backend   ChainBackend
	supported map[uint32]struct{}
	sem       chan struct{}
	limiter   *tokenBucket
	nowFn     func() time.Time

	inFlightMu       sync.Mutex
	inFlight         map[string]struct{}
	recentNullifiers map[string]time.Time

	cacheMu       sync.Mutex
	paramsCache   cachedParams
	circuitCaches map[uint32]cachedCircuit
}

var _ nexusv1connect.ShieldRelayServiceHandler = (*Service)(nil)

// New constructs a ShieldRelayService handler.
func New(log *slog.Logger, cfg Config, backend ChainBackend) *Service {
	if log == nil {
		log = slog.Default()
	}
	if cfg.MaxRelayFee == 0 && cfg.MinRelayFee > 0 {
		cfg.MaxRelayFee = cfg.MinRelayFee
	}
	supported := make(map[uint32]struct{}, len(cfg.SupportedCircuitVersions))
	for _, v := range cfg.SupportedCircuitVersions {
		supported[v] = struct{}{}
	}
	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = 16
	}
	return &Service{
		log:              log,
		cfg:              cfg,
		backend:          backend,
		supported:        supported,
		sem:              make(chan struct{}, maxConc),
		limiter:          newTokenBucket(cfg.RequestsPerSecond, cfg.Burst),
		nowFn:            time.Now,
		inFlight:         make(map[string]struct{}),
		recentNullifiers: make(map[string]time.Time),
		circuitCaches:    make(map[uint32]cachedCircuit),
	}
}

// GRPCOnlyMiddleware enforces that ShieldRelayService is served exclusively over
// HTTP/2 native gRPC with binary protobuf framing (rejecting HTTP/1.1, non-POST,
// gRPC-Web, gRPC+JSON, Connect, and REST projections).
func GRPCOnlyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "ShieldRelayService requires HTTP POST", http.StatusMethodNotAllowed)
			return
		}
		if r.ProtoMajor != 2 {
			http.Error(w, "ShieldRelayService requires HTTP/2 native gRPC", http.StatusUpgradeRequired)
			return
		}
		mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || (mediaType != "application/grpc" && mediaType != "application/grpc+proto") {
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

// acquireSlot checks the concurrency semaphore BEFORE deducting a rate-limit
// token so over-concurrency rejections do not drain the token bucket.
func (s *Service) acquireSlot() (func(), string) {
	if !s.cfg.Enabled {
		return nil, "shield relay is disabled"
	}
	select {
	case s.sem <- struct{}{}:
	default:
		return nil, "shield relay concurrency limit reached"
	}
	if !s.limiter.allow(s.nowFn()) {
		<-s.sem
		return nil, "shield relay rate limit exceeded"
	}
	return func() { <-s.sem }, ""
}

func (s *Service) reserveInFlightNullifiers(nullifiers [][]byte) (func(retainSubmitted bool), bool) {
	now := s.nowFn()
	s.inFlightMu.Lock()
	defer s.inFlightMu.Unlock()
	for _, nf := range nullifiers {
		k := string(nf)
		if _, busy := s.inFlight[k]; busy {
			return nil, false
		}
		if exp, recent := s.recentNullifiers[k]; recent {
			if now.Before(exp) {
				return nil, false
			}
			delete(s.recentNullifiers, k)
		}
	}
	keys := make([]string, len(nullifiers))
	for i, nf := range nullifiers {
		k := string(nf)
		s.inFlight[k] = struct{}{}
		keys[i] = k
	}
	return func(retainSubmitted bool) {
		releaseNow := s.nowFn()
		s.inFlightMu.Lock()
		defer s.inFlightMu.Unlock()
		for _, k := range keys {
			delete(s.inFlight, k)
			if retainSubmitted {
				if len(s.recentNullifiers) >= maxRecentNullifier {
					for rk, exp := range s.recentNullifiers {
						if !releaseNow.Before(exp) {
							delete(s.recentNullifiers, rk)
						}
					}
					if len(s.recentNullifiers) >= maxRecentNullifier {
						clear(s.recentNullifiers)
					}
				}
				s.recentNullifiers[k] = releaseNow.Add(recentNullifierTTL)
			}
		}
	}, true
}

func (s *Service) getShieldParams(ctx context.Context) (*shieldv1.ShieldParamsV1, error) {
	now := s.nowFn()
	s.cacheMu.Lock()
	if s.paramsCache.params != nil && now.Before(s.paramsCache.expires) {
		p := s.paramsCache.params
		s.cacheMu.Unlock()
		return p, nil
	}
	s.cacheMu.Unlock()

	resp, err := s.backend.QueryShieldParams(ctx)
	if err != nil {
		s.log.Debug("shield relay params query failed", "err", err)
		return nil, errors.New("chain shield params unavailable")
	}
	params := resp.GetParams()
	if params == nil {
		return nil, errors.New("shield params unavailable")
	}
	s.cacheMu.Lock()
	s.paramsCache = cachedParams{params: params, expires: now.Add(metadataCacheTTL)}
	s.cacheMu.Unlock()
	return params, nil
}

func (s *Service) getShieldCircuit(ctx context.Context, version uint32) (*shieldv1.ShieldCircuitRecordV1, error) {
	now := s.nowFn()
	s.cacheMu.Lock()
	if c, ok := s.circuitCaches[version]; ok && c.circuit != nil && now.Before(c.expires) {
		s.cacheMu.Unlock()
		return c.circuit, nil
	}
	s.cacheMu.Unlock()

	resp, err := s.backend.QueryShieldCircuit(ctx, version)
	if err != nil {
		s.log.Debug("shield relay circuit query failed", "circuit_version", version, "err", err)
		return nil, fmt.Errorf("circuit_version %d unavailable", version)
	}
	circuit := resp.GetCircuit()
	if circuit == nil {
		return nil, fmt.Errorf("circuit_version %d not found", version)
	}
	s.cacheMu.Lock()
	s.circuitCaches[version] = cachedCircuit{circuit: circuit, expires: now.Add(metadataCacheTTL)}
	s.cacheMu.Unlock()
	return circuit, nil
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

func hasDenomination(params *shieldv1.ShieldParamsV1, amount uint64) bool {
	denoms := params.GetShieldDenominations()
	if len(denoms) == 0 {
		return true
	}
	for _, d := range denoms {
		if v, err := parseAmountU64("shield_denomination", d); err == nil && v == amount {
			return true
		}
	}
	return false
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
) (*shieldv1.ShieldParamsV1, *shieldv1.ShieldCircuitRecordV1, uint64, error) {
	if signerAddr != s.cfg.RelayerAddress {
		return nil, nil, 0, fmt.Errorf("relayer address does not match this Builder")
	}
	if len(s.supported) > 0 {
		if _, ok := s.supported[circuitVersion]; !ok {
			return nil, nil, 0, fmt.Errorf("circuit_version %d is not supported by this relayer", circuitVersion)
		}
	}
	if len(proof) != ShieldProofSize {
		return nil, nil, 0, fmt.Errorf("proof must be %d bytes, got %d", ShieldProofSize, len(proof))
	}
	if err := validateCanonicalFr("merkle_root", merkleRoot); err != nil {
		return nil, nil, 0, err
	}
	if len(nullifiers) == 0 || len(nullifiers) > maxNullifiersPerTx {
		return nil, nil, 0, fmt.Errorf("nullifiers count must be in [1, %d]", maxNullifiersPerTx)
	}
	seen := make(map[string]struct{}, len(nullifiers))
	for i, nf := range nullifiers {
		if err := validateCanonicalFr(fmt.Sprintf("nullifiers[%d]", i), nf); err != nil {
			return nil, nil, 0, err
		}
		k := string(nf)
		if _, dup := seen[k]; dup {
			return nil, nil, 0, fmt.Errorf("duplicate nullifier at index %d", i)
		}
		seen[k] = struct{}{}
	}
	relayFee, err := parseAmountU64("relay_fee", relayFeeAmt)
	if err != nil {
		return nil, nil, 0, err
	}
	if relayFee < s.cfg.MinRelayFee || (s.cfg.MaxRelayFee > 0 && relayFee > s.cfg.MaxRelayFee) {
		return nil, nil, 0, fmt.Errorf("relay_fee %d outside policy range [%d, %d]", relayFee, s.cfg.MinRelayFee, s.cfg.MaxRelayFee)
	}

	if s.backend == nil {
		return nil, nil, 0, errors.New("chain backend is not configured")
	}
	params, err := s.getShieldParams(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	if params.GetShieldPaused() {
		return nil, nil, 0, errors.New("shielded pool is paused")
	}
	chainFeeMax, err := parseAmountU64("shield_relay_fee_max", params.GetShieldRelayFeeMax())
	if err != nil {
		return nil, nil, 0, errors.New("invalid chain shield_relay_fee_max")
	}
	if relayFee > chainFeeMax {
		return nil, nil, 0, fmt.Errorf("relay_fee %d exceeds chain shield_relay_fee_max %d", relayFee, chainFeeMax)
	}

	circuit, err := s.getShieldCircuit(ctx, circuitVersion)
	if err != nil {
		return nil, nil, 0, err
	}
	if circuit.GetKind() != expectedKind {
		return nil, nil, 0, fmt.Errorf("circuit_version %d kind %s does not match %s", circuitVersion, circuit.GetKind(), expectedKind)
	}
	switch circuit.GetStatus() {
	case shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_ACTIVE:
	case shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_WITHDRAW_ONLY:
		if expectedKind != shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_WITHDRAW {
			return nil, nil, 0, errors.New("WITHDRAW_ONLY circuit is only allowed for withdraw")
		}
	default:
		return nil, nil, 0, fmt.Errorf("circuit_version %d status %s is not executable", circuitVersion, circuit.GetStatus())
	}
	if uint32(len(nullifiers)) != circuit.GetInputCount() {
		return nil, nil, 0, fmt.Errorf("nullifiers count %d does not match circuit input_count %d", len(nullifiers), circuit.GetInputCount())
	}

	rootResp, err := s.backend.QueryShieldRootHistory(ctx, merkleRoot)
	if err != nil {
		s.log.Debug("shield relay root query failed", "err", err)
		return nil, nil, 0, errors.New("merkle root lookup unavailable")
	}
	if !rootResp.GetKnown() || !rootResp.GetSpendable() {
		return nil, nil, 0, errors.New("merkle_root is not known or not spendable")
	}

	for i, nf := range nullifiers {
		nfResp, err := s.backend.QueryShieldNullifier(ctx, nf)
		if err != nil {
			s.log.Debug("shield relay nullifier query failed", "index", i, "err", err)
			return nil, nil, 0, errors.New("nullifier lookup unavailable")
		}
		if nfResp.GetSpent() {
			return nil, nil, 0, fmt.Errorf("nullifier[%d] is already spent", i)
		}
	}
	return params, circuit, relayFee, nil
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

func (s *Service) simulateAndSubmit(ctx context.Context, kind, typeURL string, msg proto.Message, nullifiers [][]byte) broadcastOutcome {
	releaseInFlight, ok := s.reserveInFlightNullifiers(nullifiers)
	if !ok {
		return broadcastOutcome{
			status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			reason: "nullifier is already in flight",
		}
	}
	retainSubmitted := false
	defer func() { releaseInFlight(retainSubmitted) }()

	// Authoritative dry-run simulation (verifies Groth16 proof, binding_hash_fr,
	// owner_proof_signature, denominations, ActivatedHeight, and gas) BEFORE
	// spending any Builder gas on BroadcastTx.
	sim, err := s.backend.SimulateShieldMsg(ctx, kind, typeURL, msg, s.cfg.GasLimit)
	if err != nil {
		s.log.Debug("shield relay simulation failed", "kind", kind, "err", err)
		return broadcastOutcome{
			status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			reason: "relay simulation unavailable",
		}
	}
	if !sim.OK {
		return broadcastOutcome{
			status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			reason: "simulation rejected: " + chaincli.TruncateRawLog(sim.Error),
		}
	}
	if s.cfg.GasLimit > 0 && sim.GasEstimate > s.cfg.GasLimit {
		return broadcastOutcome{
			status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			reason: fmt.Sprintf("simulated gas %d exceeds relayer gas_limit %d", sim.GasEstimate, s.cfg.GasLimit),
		}
	}

	res, err := s.backend.SubmitShieldMsg(ctx, kind, typeURL, msg, s.cfg.GasLimit)
	if err != nil {
		reason := "chain broadcast failed"
		if res.RawLog != "" {
			reason = chaincli.TruncateRawLog(res.RawLog)
		}
		s.log.Debug("shield relay broadcast failed", "kind", kind, "code", res.Code, "err", err)
		return broadcastOutcome{
			status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_CHAIN,
			code:   res.Code,
			reason: reason,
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
		retainSubmitted = true
		return broadcastOutcome{
			status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_SUBMITTED,
			txHash: res.TxHash,
			result: res,
		}
	}
	waitCfg := s.cfg.TxWait
	waitCfg.Kind = kind
	waitCfg.TaskID = ""
	// Pass nil logger so WaitTx / LogTxFailure never emits WARN logs containing tx_hash.
	committed, waitErr := chaincli.WaitTx(ctx, nil, s.backend, res.TxHash, waitCfg)
	if waitErr != nil {
		retainSubmitted = true
		return broadcastOutcome{
			status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_SUBMITTED,
			txHash: res.TxHash,
			reason: "transaction broadcast; confirmation pending",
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
	params, _, _, err := s.precheckCommon(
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
		if initDep, pErr := parseAmountU64("initial_deposit", msg.GetInitialDeposit()); pErr != nil || initDep == 0 {
			err = errors.New("initial_deposit must be positive")
		} else if !hasDenomination(params, initDep) {
			err = fmt.Errorf("initial_deposit %d is not an allowed shield denomination", initDep)
		} else if adminRes, pErr := parseAmountU64("admin_reserve", msg.GetAdminReserve()); pErr != nil || adminRes == 0 {
			err = errors.New("admin_reserve must be positive")
		} else if err = validateChangeAndMemo(msg.GetChangeCommitment(), msg.GetChangeEncryptedMemo(), params.GetMaxEncryptedMemoBytes()); err == nil {
			if err = validateCanonicalFr("refund_owner_binding", msg.GetRefundOwnerBinding()); err == nil && isZero32(msg.GetRefundOwnerBinding()) {
				err = errors.New("refund_owner_binding must be nonzero")
			}
		}
	}
	if err == nil && uint32(len(msg.GetRefundEncryptedMemo())) > params.GetMaxEncryptedMemoBytes() {
		err = errors.New("refund_encrypted_memo exceeds max_encrypted_memo_bytes")
	}
	if err == nil {
		pub := msg.GetOwnerPubkey()
		if len(pub) != 33 || (pub[0] != 0x02 && pub[0] != 0x03) || len(msg.GetOwnerProofSignature()) != 64 {
			err = errors.New("owner_pubkey must be a 33-byte compressed secp256k1 key and owner_proof_signature must be 64 bytes")
		}
	}
	if err != nil {
		return connect.NewResponse(&nexusv1.RelayCreateShieldedSessionResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      err.Error(),
		}), nil
	}

	out := s.simulateAndSubmit(ctx, "MsgCreateShieldedSession", chaincli.TypeURLMsgCreateShieldedSession, msg, msg.GetNullifiers())
	resp := &nexusv1.RelayCreateShieldedSessionResponse{
		RelayStatus: out.status,
		Code:        out.code,
		Reason:      out.reason,
	}
	if len(out.txHash) > 0 {
		resp.TxHash = out.txHash
	}
	if out.status == nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED && len(out.result.Data) > 0 {
		var msgResp shieldv1.MsgCreateShieldedSessionResponse
		if decErr := chaincli.DecodeMsgResponse(out.result, 0, &msgResp); decErr == nil {
			if len(msgResp.SessionId) > 0 {
				resp.SessionId = msgResp.SessionId
			}
			if msgResp.OwnerAddress != "" {
				owner := msgResp.OwnerAddress
				resp.OwnerAddress = &owner
			}
			if msgResp.ChangeLeafIndex != nil {
				idx := *msgResp.ChangeLeafIndex
				resp.ChangeLeafIndex = &idx
			}
			if len(msgResp.NewRoot) > 0 {
				resp.NewRoot = msgResp.NewRoot
			}
		}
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
	params, _, _, err := s.precheckCommon(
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
		} else if depAmt, pErr := parseAmountU64("deposit_amount", msg.GetDepositAmount()); pErr != nil || depAmt == 0 {
			err = errors.New("deposit_amount must be positive")
		} else if !hasDenomination(params, depAmt) {
			err = fmt.Errorf("deposit_amount %d is not an allowed shield denomination", depAmt)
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

	out := s.simulateAndSubmit(ctx, "MsgDepositShieldedSession", chaincli.TypeURLMsgDepositShieldedSession, msg, msg.GetNullifiers())
	resp := &nexusv1.RelayDepositShieldedSessionResponse{
		RelayStatus: out.status,
		Code:        out.code,
		Reason:      out.reason,
	}
	if len(out.txHash) > 0 {
		resp.TxHash = out.txHash
	}
	if out.status == nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED && len(out.result.Data) > 0 {
		var msgResp shieldv1.MsgDepositShieldedSessionResponse
		if decErr := chaincli.DecodeMsgResponse(out.result, 0, &msgResp); decErr == nil {
			if msgResp.Balance != nil {
				resp.Balance = msgResp.Balance
			}
			if msgResp.ChangeLeafIndex != nil {
				idx := *msgResp.ChangeLeafIndex
				resp.ChangeLeafIndex = &idx
			}
			if len(msgResp.NewRoot) > 0 {
				resp.NewRoot = msgResp.NewRoot
			}
		}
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
	params, circuit, _, err := s.precheckCommon(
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

	out := s.simulateAndSubmit(ctx, "MsgMergeSplitShield", chaincli.TypeURLMsgMergeSplitShield, msg, msg.GetNullifiers())
	resp := &nexusv1.RelayMergeSplitShieldResponse{
		RelayStatus: out.status,
		Code:        out.code,
		Reason:      out.reason,
	}
	if len(out.txHash) > 0 {
		resp.TxHash = out.txHash
	}
	if out.status == nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED && len(out.result.Data) > 0 {
		var msgResp shieldv1.MsgMergeSplitShieldResponse
		if decErr := chaincli.DecodeMsgResponse(out.result, 0, &msgResp); decErr == nil {
			if len(msgResp.InsertedLeaves) > 0 {
				resp.InsertedLeaves = msgResp.InsertedLeaves
			}
			if len(msgResp.NewRoot) > 0 {
				resp.NewRoot = msgResp.NewRoot
			}
		}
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
	params, _, relayFee, err := s.precheckCommon(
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
		recip := strings.TrimSpace(msg.GetRecipientAddress())
		if recip == "" {
			err = errors.New("recipient_address is required")
		} else if recip == msg.GetSignerAddress() && relayFee != 0 {
			err = errors.New("relay_fee must be 0 when signer_address equals recipient_address")
		} else if wAmt, pErr := parseAmountU64("withdraw_amount", msg.GetWithdrawAmount()); pErr != nil || wAmt == 0 {
			err = errors.New("withdraw_amount must be positive")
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

	out := s.simulateAndSubmit(ctx, "MsgWithdrawShield", chaincli.TypeURLMsgWithdrawShield, msg, msg.GetNullifiers())
	resp := &nexusv1.RelayWithdrawShieldResponse{
		RelayStatus: out.status,
		Code:        out.code,
		Reason:      out.reason,
	}
	if len(out.txHash) > 0 {
		resp.TxHash = out.txHash
	}
	if out.status == nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED && len(out.result.Data) > 0 {
		var msgResp shieldv1.MsgWithdrawShieldResponse
		if decErr := chaincli.DecodeMsgResponse(out.result, 0, &msgResp); decErr == nil {
			if msgResp.ChangeLeafIndex != nil {
				idx := *msgResp.ChangeLeafIndex
				resp.ChangeLeafIndex = &idx
			}
			if len(msgResp.NewRoot) > 0 {
				resp.NewRoot = msgResp.NewRoot
			}
		}
	}
	return connect.NewResponse(resp), nil
}
