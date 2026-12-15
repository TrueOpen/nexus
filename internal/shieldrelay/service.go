// Package shieldrelay implements the native gRPC-only, unauthenticated
// nexus.v1.ShieldRelayService for Builder relaying of shielded pool spends.
package shieldrelay

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"math/bits"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/nexus/v1/nexusv1connect"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	shieldv1 "github.com/TrueOpen/nexus/gen/trueopen/shield/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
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

	// RelayFeeQuantizationBucketsPerMinDenom and DefaultRelayFeeQuantizationStep match node x/shield
	// RelayFeeQuantizationStep (min_denomination / 200, default 500 atomic units) so quoted Builder
	// relay fee floors never produce unquantized proofs rejected on-chain (R2-node-02).
	RelayFeeQuantizationBucketsPerMinDenom uint64 = 200
	DefaultRelayFeeQuantizationStep        uint64 = 500
)

var bn254FrModulus, _ = new(big.Int).SetString(
	"21888242871839275222246405745257275088548364400416034343698204186575808495617",
	10,
)

// Config controls Builder shielded relay policy, micro-batching, worker sharding, and DoS bounds.
type Config struct {
	Enabled                  bool
	ChainID                  string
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
	BatchWindow              time.Duration
	IdleBatchWindow          time.Duration
	MaxBatchSize             int
	// FixedBatchWindow disables leading-edge zero-delay idle dispatch, forcing even idle
	// single-request arrivals to wait the full BatchWindow before flushing.
	FixedBatchWindow         bool
	AdditionalSubmitters     []TxSubmitter
	AdditionalWorkers        []RelayerWorker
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

// TaskIsolatedSessionParamsQuerier is an optional ChainBackend extension for caching
// x/task IsolatedSessionParamsV1 to enforce exact canonical admin_reserve equality locally.
type TaskIsolatedSessionParamsQuerier interface {
	QueryIsolatedSessionParams(ctx context.Context) (*taskv1.IsolatedSessionParamsV1, error)
}

// ShieldSessionRefundQuerier is an optional ChainBackend extension for reading an isolated
// session's immutable refund_owner_binding during local RelayDepositShieldedSession Groth16 pre-verification.
type ShieldSessionRefundQuerier interface {
	QueryShieldedSessionRefundBinding(ctx context.Context, sessionID []byte) ([]byte, error)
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
	vk      *VerifyingKey
	expires time.Time
}

type cachedIsolatedParams struct {
	params  *taskv1.IsolatedSessionParamsV1
	expires time.Time
}

type addressWorkerGroup struct {
	address   string
	coalescer *BatchCoalescer
}

// Service implements nexusv1connect.ShieldRelayServiceHandler with independent
// ingress rate limiting, concurrency bounds, in-flight nullifier deduplication,
// optional local BN254 Groth16 V1/V2 pre-verification, dry-run simulation, and
// multi-message micro-batch coalescing with bisection fault isolation.
type Service struct {
	log       *slog.Logger
	cfg       Config
	backend   ChainBackend
	supported map[uint32]struct{}
	sem       chan struct{}
	limiter   *tokenBucket
	nowFn     func() time.Time

	workerGroups []*addressWorkerGroup
	workerByAddr map[string]*addressWorkerGroup
	policyRR     atomic.Uint64

	inFlightMu       sync.Mutex
	inFlight         map[string]struct{}
	recentNullifiers map[string]time.Time

	cacheMu        sync.Mutex
	paramsCache    cachedParams
	isoParamsCache cachedIsolatedParams
	circuitCaches  map[uint32]cachedCircuit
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
	if cfg.MaxBatchSize == 0 && cfg.BatchWindow > 0 {
		cfg.MaxBatchSize = DefaultMaxBatchSize
	}
	supported := make(map[uint32]struct{}, len(cfg.SupportedCircuitVersions))
	for _, v := range cfg.SupportedCircuitVersions {
		supported[v] = struct{}{}
	}
	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = 16
		if cfg.MaxBatchSize > maxConc {
			maxConc = cfg.MaxBatchSize
		}
	}

	workerByAddr := make(map[string]*addressWorkerGroup, 1+len(cfg.AdditionalWorkers))
	workerGroups := make([]*addressWorkerGroup, 0, 1+len(cfg.AdditionalWorkers))

	leadingEdge := cfg.BatchWindow > 0 && !cfg.FixedBatchWindow
	primaryCoalescer := NewBatchCoalescer(BatchCoalescerConfig{
		Log:                  log,
		BatchWindow:          cfg.BatchWindow,
		IdleBatchWindow:      cfg.IdleBatchWindow,
		LeadingEdge:          leadingEdge,
		MaxBatchSize:         cfg.MaxBatchSize,
		PerMsgGasLimit:       cfg.GasLimit,
		WaitConfirm:          cfg.WaitConfirm,
		TxWait:               cfg.TxWait,
		PrimarySubmitter:     backend,
		AdditionalSubmitters: cfg.AdditionalSubmitters,
	})
	primaryGroup := &addressWorkerGroup{
		address:   cfg.RelayerAddress,
		coalescer: primaryCoalescer,
	}
	workerGroups = append(workerGroups, primaryGroup)
	if cfg.RelayerAddress != "" {
		workerByAddr[cfg.RelayerAddress] = primaryGroup
	}

	for _, w := range cfg.AdditionalWorkers {
		if w.Address == "" || w.Submitter == nil {
			continue
		}
		if existing, exists := workerByAddr[w.Address]; exists {
			existing.coalescer.workers = append(existing.coalescer.workers, &submitterWorker{sub: w.Submitter})
			continue
		}
		grp := &addressWorkerGroup{
			address: w.Address,
			coalescer: NewBatchCoalescer(BatchCoalescerConfig{
				Log:              log,
				BatchWindow:      cfg.BatchWindow,
				IdleBatchWindow:  cfg.IdleBatchWindow,
				LeadingEdge:      leadingEdge,
				MaxBatchSize:     cfg.MaxBatchSize,
				PerMsgGasLimit:   cfg.GasLimit,
				WaitConfirm:      cfg.WaitConfirm,
				TxWait:           cfg.TxWait,
				PrimarySubmitter: w.Submitter,
			}),
		}
		workerGroups = append(workerGroups, grp)
		workerByAddr[w.Address] = grp
	}

	return &Service{
		log:              log,
		cfg:              cfg,
		backend:          backend,
		supported:        supported,
		sem:              make(chan struct{}, maxConc),
		limiter:          newTokenBucket(cfg.RequestsPerSecond, cfg.Burst),
		nowFn:            time.Now,
		workerGroups:     workerGroups,
		workerByAddr:     workerByAddr,
		inFlight:         make(map[string]struct{}),
		recentNullifiers: make(map[string]time.Time),
		circuitCaches:    make(map[uint32]cachedCircuit),
	}
}

// Close flushes and stops any active batch coalescer timers.
func (s *Service) Close() {
	for _, g := range s.workerGroups {
		g.coalescer.Close()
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

func (s *Service) selectPolicyRelayerAddress() string {
	if len(s.workerGroups) <= 1 {
		return s.cfg.RelayerAddress
	}
	n := len(s.workerGroups)
	start := int((s.policyRR.Add(1) - 1) % uint64(n))
	best := s.workerGroups[start]
	bestLoad := best.coalescer.InFlightLoad()
	for offset := 1; offset < n; offset++ {
		cand := s.workerGroups[(start+offset)%n]
		if load := cand.coalescer.InFlightLoad(); load < bestLoad {
			best = cand
			bestLoad = load
		}
	}
	return best.address
}

// RelayFeeQuantizationStep computes the on-chain relay_fee bucket step (min_denomination / 200 when
// divisible, matching node x/shield ShieldParamsV1.RelayFeeQuantizationStep), or
// DefaultRelayFeeQuantizationStep (500) when chain params are unavailable.
func RelayFeeQuantizationStep(params *shieldv1.ShieldParamsV1) uint64 {
	if params == nil {
		return DefaultRelayFeeQuantizationStep
	}
	minDenom, ok := minDenomination(params)
	if !ok {
		return DefaultRelayFeeQuantizationStep
	}
	if minDenom >= RelayFeeQuantizationBucketsPerMinDenom && minDenom%RelayFeeQuantizationBucketsPerMinDenom == 0 {
		return minDenom / RelayFeeQuantizationBucketsPerMinDenom
	}
	return 1
}

// QuantizeRelayFeeFloor rounds fee up to the nearest multiple of step so policy quotes never fall
// between quantization buckets (R2-node-02).
func QuantizeRelayFeeFloor(fee, step uint64) uint64 {
	if fee == 0 || step <= 1 {
		return fee
	}
	rem := fee % step
	if rem == 0 {
		return fee
	}
	add := step - rem
	if fee > math.MaxUint64-add {
		return math.MaxUint64
	}
	return fee + add
}

// effectiveMaxRelayFee returns max(s.cfg.MaxRelayFee, quotedMin) when MaxRelayFee > 0 so
// RelayShield submission checks never reject the exact quantized fee floor quoted by
// GetShieldRelayPolicy (e.g. MinRelayFee=1234 -> quotedMin=1500 when MaxRelayFee defaulted to 1234).
func (s *Service) effectiveMaxRelayFee(quotedMin uint64) uint64 {
	if s.cfg.MaxRelayFee > 0 && s.cfg.MaxRelayFee < quotedMin {
		return quotedMin
	}
	return s.cfg.MaxRelayFee
}

func (s *Service) GetShieldRelayPolicy(
	ctx context.Context,
	_ *connect.Request[nexusv1.GetShieldRelayPolicyRequest],
) (*connect.Response[nexusv1.GetShieldRelayPolicyResponse], error) {
	versions := make([]uint32, len(s.cfg.SupportedCircuitVersions))
	copy(versions, s.cfg.SupportedCircuitVersions)

	step := DefaultRelayFeeQuantizationStep
	if s.backend != nil {
		if params, err := s.getShieldParams(ctx); err == nil && params != nil {
			step = RelayFeeQuantizationStep(params)
		}
	}
	quotedMin := QuantizeRelayFeeFloor(s.cfg.MinRelayFee, step)
	quotedMax := s.effectiveMaxRelayFee(quotedMin)
	return connect.NewResponse(&nexusv1.GetShieldRelayPolicyResponse{
		RelayEnabled:             s.cfg.Enabled,
		RelayerAddress:           s.selectPolicyRelayerAddress(),
		MinRelayFee:              &sharedv1.Amount{AtomicUnits: strconv.FormatUint(quotedMin, 10)},
		MaxRelayFee:              &sharedv1.Amount{AtomicUnits: strconv.FormatUint(quotedMax, 10)},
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

func (s *Service) getIsolatedSessionParams(ctx context.Context) (*taskv1.IsolatedSessionParamsV1, bool, error) {
	q, ok := s.backend.(TaskIsolatedSessionParamsQuerier)
	if !ok {
		return nil, false, nil
	}
	now := s.nowFn()
	s.cacheMu.Lock()
	if s.isoParamsCache.params != nil && now.Before(s.isoParamsCache.expires) {
		p := s.isoParamsCache.params
		s.cacheMu.Unlock()
		return p, true, nil
	}
	s.cacheMu.Unlock()

	iso, err := q.QueryIsolatedSessionParams(ctx)
	if err != nil {
		s.log.Debug("shield relay isolated_session params query failed", "err", err)
		return nil, false, nil
	}
	if iso == nil {
		return nil, false, nil
	}
	s.cacheMu.Lock()
	s.isoParamsCache = cachedIsolatedParams{params: iso, expires: now.Add(metadataCacheTTL)}
	s.cacheMu.Unlock()
	return iso, true, nil
}

func (s *Service) getShieldCircuit(ctx context.Context, version uint32) (*shieldv1.ShieldCircuitRecordV1, *VerifyingKey, error) {
	now := s.nowFn()
	s.cacheMu.Lock()
	if c, ok := s.circuitCaches[version]; ok && c.circuit != nil && now.Before(c.expires) {
		s.cacheMu.Unlock()
		return c.circuit, c.vk, nil
	}
	s.cacheMu.Unlock()

	resp, err := s.backend.QueryShieldCircuit(ctx, version)
	if err != nil {
		s.log.Debug("shield relay circuit query failed", "circuit_version", version, "err", err)
		return nil, nil, fmt.Errorf("circuit_version %d unavailable", version)
	}
	circuit := resp.GetCircuit()
	if circuit == nil {
		return nil, nil, fmt.Errorf("circuit_version %d not found", version)
	}
	vk, vkErr := ValidateCircuitArityAndVK(circuit)
	if vkErr != nil {
		return nil, nil, fmt.Errorf("circuit_version %d invalid: %w", version, vkErr)
	}
	s.cacheMu.Lock()
	s.circuitCaches[version] = cachedCircuit{circuit: circuit, vk: vk, expires: now.Add(metadataCacheTTL)}
	s.cacheMu.Unlock()
	return circuit, vk, nil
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

// minDenomination returns the smallest positive configured denomination in ShieldParamsV1.
func minDenomination(params *shieldv1.ShieldParamsV1) (uint64, bool) {
	denoms := params.GetShieldDenominations()
	var (
		minVal uint64
		found  bool
	)
	for _, d := range denoms {
		v, err := parseAmountU64("shield_denomination", d)
		if err != nil || v == 0 {
			continue
		}
		if !found || v < minVal {
			minVal = v
			found = true
		}
	}
	return minVal, found
}

// dustSweepRelayFeeCap computes shield_relay_fee_max + (min_denomination - 1) using overflow-safe uint64 addition.
func dustSweepRelayFeeCap(chainFeeMax uint64, params *shieldv1.ShieldParamsV1) uint64 {
	minDenom, ok := minDenomination(params)
	if !ok || minDenom <= 1 {
		return chainFeeMax
	}
	sum, carry := bits.Add64(chainFeeMax, minDenom-1, 0)
	if carry != 0 {
		return math.MaxUint64
	}
	return sum
}

func (s *Service) resolveWorkerGroup(signerAddr string) (*addressWorkerGroup, bool) {
	if grp, ok := s.workerByAddr[signerAddr]; ok {
		return grp, true
	}
	if signerAddr == s.cfg.RelayerAddress && len(s.workerGroups) > 0 {
		return s.workerGroups[0], true
	}
	return nil, false
}

type precheckContext struct {
	params   *shieldv1.ShieldParamsV1
	circuit  *shieldv1.ShieldCircuitRecordV1
	vk       *VerifyingKey
	relayFee uint64
	group    *addressWorkerGroup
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
	allowDustSweepFee bool,
) (precheckContext, error) {
	var out precheckContext
	grp, ok := s.resolveWorkerGroup(signerAddr)
	if !ok {
		return out, fmt.Errorf("relayer address does not match this Builder")
	}
	out.group = grp

	if len(s.supported) > 0 {
		if _, ok := s.supported[circuitVersion]; !ok {
			return out, fmt.Errorf("circuit_version %d is not supported by this relayer", circuitVersion)
		}
	}
	if len(proof) != ShieldProofSize {
		return out, fmt.Errorf("proof must be %d bytes, got %d", ShieldProofSize, len(proof))
	}
	if err := validateCanonicalFr("merkle_root", merkleRoot); err != nil {
		return out, err
	}
	if len(nullifiers) == 0 || len(nullifiers) > maxNullifiersPerTx {
		return out, fmt.Errorf("nullifiers count must be in [1, %d]", maxNullifiersPerTx)
	}
	seen := make(map[string]struct{}, len(nullifiers))
	for i, nf := range nullifiers {
		if err := validateCanonicalFr(fmt.Sprintf("nullifiers[%d]", i), nf); err != nil {
			return out, err
		}
		k := string(nf)
		if _, dup := seen[k]; dup {
			return out, fmt.Errorf("duplicate nullifier at index %d", i)
		}
		seen[k] = struct{}{}
	}
	relayFee, err := parseAmountU64("relay_fee", relayFeeAmt)
	if err != nil {
		return out, err
	}
	if s.backend == nil {
		quotedMin := QuantizeRelayFeeFloor(s.cfg.MinRelayFee, DefaultRelayFeeQuantizationStep)
		policyMax := s.effectiveMaxRelayFee(quotedMin)
		if relayFee < s.cfg.MinRelayFee || (!allowDustSweepFee && policyMax > 0 && relayFee > policyMax) {
			return out, fmt.Errorf("relay_fee %d outside policy range [%d, %d]", relayFee, s.cfg.MinRelayFee, policyMax)
		}
		return out, errors.New("chain backend is not configured")
	}
	params, err := s.getShieldParams(ctx)
	if err != nil {
		return out, err
	}
	quotedMin := QuantizeRelayFeeFloor(s.cfg.MinRelayFee, RelayFeeQuantizationStep(params))
	policyMax := s.effectiveMaxRelayFee(quotedMin)
	if relayFee < s.cfg.MinRelayFee {
		return out, fmt.Errorf("relay_fee %d outside policy range [%d, %d]", relayFee, s.cfg.MinRelayFee, policyMax)
	}
	if !allowDustSweepFee && policyMax > 0 && relayFee > policyMax {
		return out, fmt.Errorf("relay_fee %d outside policy range [%d, %d]", relayFee, s.cfg.MinRelayFee, policyMax)
	}
	if params.GetShieldPaused() {
		return out, errors.New("shielded pool is paused")
	}
	chainFeeMax, err := parseAmountU64("shield_relay_fee_max", params.GetShieldRelayFeeMax())
	if err != nil {
		return out, errors.New("invalid chain shield_relay_fee_max")
	}
	if allowDustSweepFee {
		effectiveMax := dustSweepRelayFeeCap(chainFeeMax, params)
		if relayFee > effectiveMax {
			return out, fmt.Errorf("relay_fee %d exceeds dust-sweep maximum %d", relayFee, effectiveMax)
		}
	} else if relayFee > chainFeeMax {
		return out, fmt.Errorf("relay_fee %d exceeds chain shield_relay_fee_max %d", relayFee, chainFeeMax)
	}

	circuit, vk, err := s.getShieldCircuit(ctx, circuitVersion)
	if err != nil {
		return out, err
	}
	if circuit.GetKind() != expectedKind && circuit.GetKind() != CircuitKindUniversalJoinSplit {
		return out, fmt.Errorf("circuit_version %d kind %s does not match %s", circuitVersion, circuit.GetKind(), expectedKind)
	}
	switch circuit.GetStatus() {
	case shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_ACTIVE:
	case shieldv1.ShieldCircuitStatusV1_SHIELD_CIRCUIT_STATUS_V1_WITHDRAW_ONLY:
		if expectedKind != shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_WITHDRAW {
			return out, errors.New("WITHDRAW_ONLY circuit is only allowed for withdraw")
		}
	default:
		return out, fmt.Errorf("circuit_version %d status %s is not executable", circuitVersion, circuit.GetStatus())
	}
	if uint32(len(nullifiers)) != circuit.GetInputCount() {
		return out, fmt.Errorf("nullifiers count %d does not match circuit input_count %d", len(nullifiers), circuit.GetInputCount())
	}

	rootResp, err := s.backend.QueryShieldRootHistory(ctx, merkleRoot)
	if err != nil {
		s.log.Debug("shield relay root query failed", "err", err)
		return out, errors.New("merkle root lookup unavailable")
	}
	if !rootResp.GetKnown() || !rootResp.GetSpendable() {
		return out, errors.New("merkle_root is not known or not spendable")
	}

	for i, nf := range nullifiers {
		nfResp, err := s.backend.QueryShieldNullifier(ctx, nf)
		if err != nil {
			s.log.Debug("shield relay nullifier query failed", "index", i, "err", err)
			return out, errors.New("nullifier lookup unavailable")
		}
		if nfResp.GetSpent() {
			return out, fmt.Errorf("nullifier[%d] is already spent", i)
		}
	}

	out.params = params
	out.circuit = circuit
	out.vk = vk
	out.relayFee = relayFee
	return out, nil
}

func (s *Service) verifyLocalGroth16IfAvailable(vk *VerifyingKey, proofBytes []byte, buildInputs func() ([]fr.Element, error)) error {
	if vk == nil {
		return nil
	}
	proof, err := DecodeProof(proofBytes)
	if err != nil {
		return fmt.Errorf("invalid Groth16 proof encoding: %w", err)
	}
	if s.cfg.ChainID == "" || buildInputs == nil {
		return nil
	}
	publicInputs, err := buildInputs()
	if err != nil {
		return err
	}
	if err := VerifyGroth16(vk, proof, publicInputs); err != nil {
		return fmt.Errorf("local Groth16 verification failed: %w", err)
	}
	return nil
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

func (s *Service) simulateAndSubmit(
	ctx context.Context,
	grp *addressWorkerGroup,
	kind, typeURL string,
	msg proto.Message,
	nullifiers [][]byte,
) BatchOutcome {
	releaseInFlight, ok := s.reserveInFlightNullifiers(nullifiers)
	if !ok {
		return BatchOutcome{
			Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason: "duplicate nullifier in flight",
		}
	}
	retainSubmitted := false
	defer func() { releaseInFlight(retainSubmitted) }()

	simWorker := grp.coalescer.pickWorker()
	if simWorker == nil {
		return BatchOutcome{
			Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason: "chain backend is not configured",
		}
	}

	// Authoritative dry-run simulation (verifies Groth16 proof, binding_hash_fr,
	// owner_proof_signature, denominations, ActivatedHeight, and gas) BEFORE
	// spending any Builder gas on BroadcastTx or entering a shared batch.
	sim, err := simWorker.sub.SimulateShieldMsg(ctx, kind, typeURL, msg, s.cfg.GasLimit)
	if err != nil {
		s.log.Debug("shield relay simulation failed", "kind", kind, "err", err)
		return BatchOutcome{
			Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason: "relay simulation unavailable",
		}
	}
	if !sim.OK {
		return BatchOutcome{
			Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason: "simulation rejected: " + chaincli.TruncateRawLog(sim.Error),
		}
	}
	if s.cfg.GasLimit > 0 && sim.GasEstimate > s.cfg.GasLimit {
		return BatchOutcome{
			Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason: fmt.Sprintf("simulated gas %d exceeds relayer gas_limit %d", sim.GasEstimate, s.cfg.GasLimit),
		}
	}

	out := grp.coalescer.Submit(ctx, BatchRequest{
		Kind:       kind,
		TypeURL:    typeURL,
		Msg:        msg,
		Nullifiers: nullifiers,
	})
	retainSubmitted = out.RetainSubmitted
	return out
}

func (s *Service) validateCanonicalAdminReserve(ctx context.Context, adminReserve uint64) error {
	iso, ok, err := s.getIsolatedSessionParams(ctx)
	if err != nil || !ok || iso == nil {
		return nil
	}
	if !iso.GetIsolatedSessionEnabled() {
		return errors.New("isolated sessions are disabled")
	}
	funderTypes := iso.GetIsolatedSessionFunderTypes()
	if len(funderTypes) > 0 {
		shieldAllowed := false
		for _, ft := range funderTypes {
			if ft == taskv1.SessionFunderKindV1_SESSION_FUNDER_KIND_V1_SHIELD_POOL {
				shieldAllowed = true
				break
			}
		}
		if !shieldAllowed {
			return errors.New("shielded pool isolated session funding is disabled")
		}
	}
	if iso.GetIsolatedSessionAdminReserve() != nil {
		expected, parseErr := parseAmountU64("isolated_session_admin_reserve", iso.GetIsolatedSessionAdminReserve())
		if parseErr != nil {
			return errors.New("invalid chain isolated_session_admin_reserve")
		}
		if adminReserve != expected {
			return fmt.Errorf("admin_reserve %d must equal canonical isolated_session_admin_reserve %d", adminReserve, expected)
		}
	}
	return nil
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
	pre, err := s.precheckCommon(
		ctx,
		shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_CREATE_SESSION,
		msg.GetRelayerAddress(),
		msg.GetCircuitVersion(),
		msg.GetProof(),
		msg.GetMerkleRoot(),
		msg.GetNullifiers(),
		msg.GetRelayFee(),
		false,
	)
	if err == nil {
		if initDep, pErr := parseAmountU64("initial_deposit", msg.GetInitialDeposit()); pErr != nil || initDep == 0 {
			err = errors.New("initial_deposit must be positive")
		} else if !hasDenomination(pre.params, initDep) {
			err = fmt.Errorf("initial_deposit %d is not an allowed shield denomination", initDep)
		} else if adminRes, pErr := parseAmountU64("admin_reserve", msg.GetAdminReserve()); pErr != nil || adminRes == 0 {
			err = errors.New("admin_reserve must be positive")
		} else if sum, carry := bits.Add64(initDep, adminRes, 0); carry != 0 {
			err = errors.New("initial_deposit + admin_reserve overflows uint64")
		} else if _, carry2 := bits.Add64(sum, pre.relayFee, 0); carry2 != 0 {
			err = errors.New("session funding outflow overflows uint64")
		} else if err = s.validateCanonicalAdminReserve(ctx, adminRes); err == nil {
			if err = validateChangeAndMemo(msg.GetChangeCommitment(), msg.GetChangeEncryptedMemo(), pre.params.GetMaxEncryptedMemoBytes()); err == nil {
				if err = validateCanonicalFr("refund_owner_binding", msg.GetRefundOwnerBinding()); err == nil && isZero32(msg.GetRefundOwnerBinding()) {
					err = errors.New("refund_owner_binding must be nonzero")
				}
			}
		}
	}
	if err == nil && uint32(len(msg.GetRefundEncryptedMemo())) > pre.params.GetMaxEncryptedMemoBytes() {
		err = errors.New("refund_encrypted_memo exceeds max_encrypted_memo_bytes")
	}
	if err == nil {
		pub := msg.GetOwnerPubkey()
		if len(pub) != 33 || (pub[0] != 0x02 && pub[0] != 0x03) || len(msg.GetOwnerProofSignature()) != 64 {
			err = errors.New("owner_pubkey must be a 33-byte compressed secp256k1 key and owner_proof_signature must be 64 bytes")
		}
	}
	if err == nil {
		err = s.verifyLocalGroth16IfAvailable(pre.vk, msg.GetProof(), func() ([]fr.Element, error) {
			return BuildCreateSessionPublicInputs(s.cfg.ChainID, pre.circuit.GetKind(), msg)
		})
	}
	if err != nil {
		return connect.NewResponse(&nexusv1.RelayCreateShieldedSessionResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      err.Error(),
		}), nil
	}

	out := s.simulateAndSubmit(ctx, pre.group, "MsgCreateShieldedSession", chaincli.TypeURLMsgCreateShieldedSession, msg, msg.GetNullifiers())
	resp := &nexusv1.RelayCreateShieldedSessionResponse{
		RelayStatus: out.Status,
		Code:        out.Code,
		Reason:      out.Reason,
	}
	if len(out.TxHash) > 0 {
		resp.TxHash = out.TxHash
	}
	if out.Status == nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED && len(out.Result.Data) > 0 {
		var msgResp shieldv1.MsgCreateShieldedSessionResponse
		if decErr := chaincli.DecodeMsgResponse(out.Result, out.MsgIndex, &msgResp); decErr == nil {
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
	pre, err := s.precheckCommon(
		ctx,
		shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_DEPOSIT_SESSION,
		msg.GetRelayerAddress(),
		msg.GetCircuitVersion(),
		msg.GetProof(),
		msg.GetMerkleRoot(),
		msg.GetNullifiers(),
		msg.GetRelayFee(),
		false,
	)
	if err == nil {
		if len(msg.GetSessionId()) != ShieldFieldSize {
			err = errors.New("session_id must be 32 bytes")
		} else if depAmt, pErr := parseAmountU64("deposit_amount", msg.GetDepositAmount()); pErr != nil || depAmt == 0 {
			err = errors.New("deposit_amount must be positive")
		} else if !hasDenomination(pre.params, depAmt) {
			err = fmt.Errorf("deposit_amount %d is not an allowed shield denomination", depAmt)
		} else if _, carry := bits.Add64(depAmt, pre.relayFee, 0); carry != 0 {
			err = errors.New("session deposit outflow overflows uint64")
		} else {
			err = validateChangeAndMemo(msg.GetChangeCommitment(), msg.GetChangeEncryptedMemo(), pre.params.GetMaxEncryptedMemoBytes())
		}
	}
	if err == nil && pre.vk != nil {
		var buildFn func() ([]fr.Element, error)
		if rq, ok := s.backend.(ShieldSessionRefundQuerier); ok && s.cfg.ChainID != "" {
			refundBinding, rErr := rq.QueryShieldedSessionRefundBinding(ctx, msg.GetSessionId())
			if rErr != nil {
				err = errors.New("target shielded session unavailable or not eligible for deposit")
			} else {
				buildFn = func() ([]fr.Element, error) {
					return BuildDepositSessionPublicInputs(s.cfg.ChainID, pre.circuit.GetKind(), msg, refundBinding)
				}
			}
		}
		if err == nil {
			err = s.verifyLocalGroth16IfAvailable(pre.vk, msg.GetProof(), buildFn)
		}
	}
	if err != nil {
		return connect.NewResponse(&nexusv1.RelayDepositShieldedSessionResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      err.Error(),
		}), nil
	}

	out := s.simulateAndSubmit(ctx, pre.group, "MsgDepositShieldedSession", chaincli.TypeURLMsgDepositShieldedSession, msg, msg.GetNullifiers())
	resp := &nexusv1.RelayDepositShieldedSessionResponse{
		RelayStatus: out.Status,
		Code:        out.Code,
		Reason:      out.Reason,
	}
	if len(out.TxHash) > 0 {
		resp.TxHash = out.TxHash
	}
	if out.Status == nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED && len(out.Result.Data) > 0 {
		var msgResp shieldv1.MsgDepositShieldedSessionResponse
		if decErr := chaincli.DecodeMsgResponse(out.Result, out.MsgIndex, &msgResp); decErr == nil {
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
	pre, err := s.precheckCommon(
		ctx,
		shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_MERGE_SPLIT,
		msg.GetRelayerAddress(),
		msg.GetCircuitVersion(),
		msg.GetProof(),
		msg.GetMerkleRoot(),
		msg.GetNullifiers(),
		msg.GetRelayFee(),
		false,
	)
	if err == nil {
		outputs := msg.GetOutputCommitments()
		memos := msg.GetEncryptedMemos()
		if uint32(len(outputs)) != pre.circuit.GetOutputCount() {
			err = fmt.Errorf("output_commitments count %d does not match circuit output_count %d", len(outputs), pre.circuit.GetOutputCount())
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
					if len(memos) > 0 && uint32(len(memos[i])) > pre.params.GetMaxEncryptedMemoBytes() {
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
	if err == nil {
		err = s.verifyLocalGroth16IfAvailable(pre.vk, msg.GetProof(), func() ([]fr.Element, error) {
			return BuildMergeSplitPublicInputs(s.cfg.ChainID, pre.circuit.GetKind(), msg)
		})
	}
	if err != nil {
		return connect.NewResponse(&nexusv1.RelayMergeSplitShieldResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      err.Error(),
		}), nil
	}

	out := s.simulateAndSubmit(ctx, pre.group, "MsgMergeSplitShield", chaincli.TypeURLMsgMergeSplitShield, msg, msg.GetNullifiers())
	resp := &nexusv1.RelayMergeSplitShieldResponse{
		RelayStatus: out.Status,
		Code:        out.Code,
		Reason:      out.Reason,
	}
	if len(out.TxHash) > 0 {
		resp.TxHash = out.TxHash
	}
	if out.Status == nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED && len(out.Result.Data) > 0 {
		var msgResp shieldv1.MsgMergeSplitShieldResponse
		if decErr := chaincli.DecodeMsgResponse(out.Result, out.MsgIndex, &msgResp); decErr == nil {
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
	recip := strings.TrimSpace(msg.GetRecipientAddress())
	// SHIELD_OPT_V2_SPEC Section 3: Zero-Change Dust-Sweep Exit permits relay_fee up to
	// shield_relay_fee_max + (min_denomination - 1) when change_commitment == 0 and signer != recipient.
	allowDustSweepFee := isZero32(msg.GetChangeCommitment()) && recip != "" && recip != msg.GetSignerAddress()

	pre, err := s.precheckCommon(
		ctx,
		shieldv1.ShieldCircuitKindV1_SHIELD_CIRCUIT_KIND_V1_WITHDRAW,
		msg.GetSignerAddress(),
		msg.GetCircuitVersion(),
		msg.GetProof(),
		msg.GetMerkleRoot(),
		msg.GetNullifiers(),
		msg.GetRelayFee(),
		allowDustSweepFee,
	)
	if err == nil {
		if recip == "" {
			err = errors.New("recipient_address is required")
		} else if recip == msg.GetSignerAddress() && pre.relayFee != 0 {
			err = errors.New("relay_fee must be 0 when signer_address equals recipient_address")
		} else if wAmt, pErr := parseAmountU64("withdraw_amount", msg.GetWithdrawAmount()); pErr != nil || wAmt == 0 {
			err = errors.New("withdraw_amount must be positive")
		} else if !hasDenomination(pre.params, wAmt) {
			err = fmt.Errorf("withdraw_amount %d is not an allowed shield denomination", wAmt)
		} else if _, carry := bits.Add64(wAmt, pre.relayFee, 0); carry != 0 {
			err = errors.New("withdrawal outflow overflows uint64")
		} else {
			err = validateChangeAndMemo(msg.GetChangeCommitment(), msg.GetChangeEncryptedMemo(), pre.params.GetMaxEncryptedMemoBytes())
		}
	}
	if err == nil {
		err = s.verifyLocalGroth16IfAvailable(pre.vk, msg.GetProof(), func() ([]fr.Element, error) {
			return BuildWithdrawPublicInputs(s.cfg.ChainID, pre.circuit.GetKind(), msg)
		})
	}
	if err != nil {
		return connect.NewResponse(&nexusv1.RelayWithdrawShieldResponse{
			RelayStatus: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason:      err.Error(),
		}), nil
	}

	out := s.simulateAndSubmit(ctx, pre.group, "MsgWithdrawShield", chaincli.TypeURLMsgWithdrawShield, msg, msg.GetNullifiers())
	resp := &nexusv1.RelayWithdrawShieldResponse{
		RelayStatus: out.Status,
		Code:        out.Code,
		Reason:      out.Reason,
	}
	if len(out.TxHash) > 0 {
		resp.TxHash = out.TxHash
	}
	if out.Status == nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED && len(out.Result.Data) > 0 {
		var msgResp shieldv1.MsgWithdrawShieldResponse
		if decErr := chaincli.DecodeMsgResponse(out.Result, out.MsgIndex, &msgResp); decErr == nil {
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
