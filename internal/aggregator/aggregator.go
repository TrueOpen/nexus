// Package aggregator implements the ADR-0047 v4.0 L4 M=5 Height-Rotated Global
// Microbatch Aggregator service:
//   - Ingests & verifies 220-byte compact ShardMicrobatchHeader frames from 30~50 Edge Nexus shards;
//   - Builds canonical Global 2D (fee_micro, audit_work_tokens) Merkle-Sum Trees;
//   - Rotates primary leadership by block height `leader = (height / 4) mod 5` (steady-state 0.5 TPS);
//   - Seamlessly fails over to backup `(leader + 1) mod 5` after 2 missed blocks (~1.0s).
package aggregator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/nexus/internal/microbatch"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

const (
	// DomainGlobalAnchorSignV1 domain-separates L4 Aggregator signatures on MsgAnchorGlobalMicrobatch.
	DomainGlobalAnchorSignV1 = "TRUEOPEN_GLOBAL_MICROBATCH_ANCHOR_TX_V1"
	// DisabledErrorCode is returned with HTTP 503 on all unfinalized ADR-0047 SubLease/Aggregator endpoints.
	DisabledErrorCode = "adr0047_sublease_disabled"
)

var (
	ErrUnknownNexusShard = errors.New("aggregator: unregistered regional edge nexus shard")
	ErrInvalidShardSig   = errors.New("aggregator: invalid shard microbatch signature")
	ErrShardContinuity   = errors.New("aggregator: non-contiguous shard mb_seq or chain_acc mismatch")
)

// ShardChainCursor tracks the latest confirmed mb_seq and chain_acc_k for one Edge Nexus shard on L5.
type ShardChainCursor struct {
	LastAnchoredMBSeq uint64
	LastChainAcc      [32]byte
}

// GlobalChainState provides the L5 chain's confirmed per-shard cursors and 4-block slot anchor status.
type GlobalChainState struct {
	ShardCursors map[[20]byte]ShardChainCursor
	SlotAnchored map[uint64]bool
}

// GlobalMicrobatchAnchor represents MsgAnchorGlobalMicrobatch broadcast to L5 by the active primary
// (or 2-block takeover backup) L4 Aggregator.
type GlobalMicrobatchAnchor struct {
	ChainID            string
	Slot               uint64
	AnchorHeight       uint64
	AggregatorIndex    int
	AggregatorOperator string
	IsBackupTakeover   bool
	GlobalMSTRoot      dispatch.MSTNode2D
	ShardHeaders       []dispatch.ShardMicrobatchHeader
	AggregatorSig      []byte
}

// Digest computes the canonical signing digest of GlobalMicrobatchAnchor.
func (a GlobalMicrobatchAnchor) Digest() [32]byte {
	var shardRollup [32]byte
	for _, sh := range a.ShardHeaders {
		d := sh.SigningDigest(a.ChainID)
		shardRollup = dispatch.HashFields(
			"TRUEOPEN_GLOBAL_SHARD_ITEM_V1",
			shardRollup[:],
			d[:],
		)
	}
	var backupByte byte
	if a.IsBackupTakeover {
		backupByte = 1
	}
	return dispatch.HashFields(
		DomainGlobalAnchorSignV1,
		[]byte(a.ChainID),
		dispatch.Uint64(a.Slot),
		dispatch.Uint64(a.AnchorHeight),
		dispatch.Uint32(uint32(a.AggregatorIndex)),
		[]byte(a.AggregatorOperator),
		[]byte{backupByte},
		a.GlobalMSTRoot.Hash[:],
		dispatch.Uint64(a.GlobalMSTRoot.FeeMicro),
		dispatch.Uint64(a.GlobalMSTRoot.AuditWorkTokens),
		dispatch.Uint32(uint32(len(a.ShardHeaders))),
		shardRollup[:],
	)
}

// GlobalChainBridge connects an L4 Rotating Aggregator node to the L5 chain.
type GlobalChainBridge interface {
	QueryGlobalChainState(ctx context.Context) (GlobalChainState, error)
	SubmitGlobalMicrobatchAnchor(ctx context.Context, anchor GlobalMicrobatchAnchor) error
}

// NexusKeyResolver resolves a 20-byte Nexus operator address to its registered 33-byte compressed secp256k1 public key.
type NexusKeyResolver interface {
	LookupNexusPubKey(nexusAddr20 [20]byte) ([]byte, bool)
}

// StaticNexusRegistry is a concurrent-safe in-memory NexusKeyResolver.
type StaticNexusRegistry struct {
	mu   sync.RWMutex
	pubs map[[20]byte][]byte
}

func NewStaticNexusRegistry() *StaticNexusRegistry {
	return &StaticNexusRegistry{
		pubs: make(map[[20]byte][]byte),
	}
}

func (r *StaticNexusRegistry) Register(nexusOperator string, pubCompressed []byte) ([20]byte, error) {
	var addr20 [20]byte
	raw, err := dispatch.AddressBytes(nexusOperator)
	if err != nil || len(raw) != 20 {
		return addr20, fmt.Errorf("invalid nexus operator address %q: %w", nexusOperator, err)
	}
	if len(pubCompressed) != 33 {
		return addr20, errors.New("compressed secp256k1 pubkey must be 33 bytes")
	}
	copy(addr20[:], raw)
	r.mu.Lock()
	r.pubs[addr20] = append([]byte(nil), pubCompressed...)
	r.mu.Unlock()
	return addr20, nil
}

func (r *StaticNexusRegistry) LookupNexusPubKey(addr20 [20]byte) ([]byte, bool) {
	r.mu.RLock()
	pub, ok := r.pubs[addr20]
	r.mu.RUnlock()
	if !ok {
		return nil, false
	}
	return append([]byte(nil), pub...), true
}

// Config configures one L4 Rotating Aggregator committee member (out of M=5).
type Config struct {
	ChainID          string
	CommitteeSize    int // defaults to dispatch.AggregatorCommitteeSize (5)
	SelfIndex        int // 0 .. CommitteeSize-1
	OperatorAddress  string
	PrivKey          *secp256k1.PrivateKey
	PubKeyCompressed []byte
	SignDigestFn     func(digest [32]byte) ([]byte, error)
	NexusKeys        NexusKeyResolver
	ChainBridge      GlobalChainBridge
	HeightFn         func(context.Context) (uint64, error)
	PollInterval     time.Duration
}

// Service is one L4 Rotating Aggregator node (implementing both HTTP POST /v1/aggregator/microbatch
// and microbatch.MulticastPeer for direct in-process testing/embedding).
type Service struct {
	chainID       string
	committeeSize int
	selfIndex     int
	operatorAddr  string
	pubCompressed []byte
	signFn        func([32]byte) ([]byte, error)
	nexusKeys     NexusKeyResolver
	chainBridge   GlobalChainBridge
	heightFn      func(context.Context) (uint64, error)
	pollInterval  time.Duration

	mu               sync.Mutex
	stagedByAddr     map[[20]byte]map[uint64]dispatch.ShardMicrobatchHeader
	lastSlotSent     map[uint64]bool
	submittedAnchors []GlobalMicrobatchAnchor

	lifecycleMu sync.Mutex
	cancelLoop  context.CancelFunc
	loopDone    chan struct{}
}

// NewService creates an M=5 height-rotated L4 Global Microbatch Aggregator node.
func NewService(cfg Config) (*Service, error) {
	chainID := strings.TrimSpace(cfg.ChainID)
	opAddr := strings.TrimSpace(cfg.OperatorAddress)
	cSize := cfg.CommitteeSize
	if cSize <= 0 {
		cSize = dispatch.AggregatorCommitteeSize
	}
	if chainID == "" || opAddr == "" || cfg.NexusKeys == nil {
		return nil, errors.New("aggregator: chain_id, operator_address, and nexus_keys are required")
	}
	var pub []byte
	signFn := cfg.SignDigestFn
	if cfg.PrivKey != nil {
		priv := cfg.PrivKey
		pub = priv.PubKey().SerializeCompressed()
		if signFn == nil {
			signFn = func(d [32]byte) ([]byte, error) {
				return dispatch.SignDigest(priv, d), nil
			}
		}
	} else if len(cfg.PubKeyCompressed) == 33 && signFn != nil {
		pub = append([]byte(nil), cfg.PubKeyCompressed...)
	} else {
		return nil, errors.New("aggregator: priv_key or (pub_key_compressed + sign_digest_fn) required")
	}
	if cfg.SelfIndex < 0 || cfg.SelfIndex >= cSize {
		return nil, fmt.Errorf("aggregator: self_index %d outside [0, %d)", cfg.SelfIndex, cSize)
	}
	pollInterval := cfg.PollInterval
	if pollInterval <= 0 {
		pollInterval = 500 * time.Millisecond
	}
	return &Service{
		chainID:       chainID,
		committeeSize: cSize,
		selfIndex:     cfg.SelfIndex,
		operatorAddr:  opAddr,
		pubCompressed: pub,
		signFn:        signFn,
		nexusKeys:     cfg.NexusKeys,
		chainBridge:   cfg.ChainBridge,
		heightFn:      cfg.HeightFn,
		pollInterval:  pollInterval,
		stagedByAddr:  make(map[[20]byte]map[uint64]dispatch.ShardMicrobatchHeader),
		lastSlotSent:  make(map[uint64]bool),
	}, nil
}

// ID implements microbatch.MulticastPeer.
func (s *Service) ID() string {
	return fmt.Sprintf("aggregator-%d(%s)", s.selfIndex, s.operatorAddr)
}

// PubKeyCompressed returns this Aggregator's 33-byte compressed secp256k1 public key.
func (s *Service) PubKeyCompressed() []byte {
	return append([]byte(nil), s.pubCompressed...)
}

// SendCompact220 implements microbatch.MulticastPeer directly.
func (s *Service) SendCompact220(_ context.Context, wire220 [dispatch.ShardMicrobatchWireBytes]byte) error {
	_, err := s.IngestCompact220(wire220[:])
	return err
}

// IngestCompact220 decodes a 220-byte ShardMicrobatchHeader, authenticates its Nexus signature
// and chain_acc_k integrity, and stages it for global 2D MST anchoring.
func (s *Service) IngestCompact220(raw []byte) (dispatch.ShardMicrobatchHeader, error) {
	hdr, err := dispatch.UnmarshalShardMicrobatchCompact220(raw)
	if err != nil {
		return dispatch.ShardMicrobatchHeader{}, err
	}
	if hdr.MBSeq == 0 {
		return dispatch.ShardMicrobatchHeader{}, fmt.Errorf("%w: mb_seq must be >= 1", ErrShardContinuity)
	}
	pub, ok := s.nexusKeys.LookupNexusPubKey(hdr.NexusAddr20)
	if !ok {
		return dispatch.ShardMicrobatchHeader{}, ErrUnknownNexusShard
	}
	digest := hdr.SigningDigest(s.chainID)
	if err := dispatch.VerifyDigestSignature(pub, digest[:], hdr.NexusSig[:]); err != nil {
		return dispatch.ShardMicrobatchHeader{}, fmt.Errorf("%w: %v", ErrInvalidShardSig, err)
	}
	expectedAcc := dispatch.AdvanceChainAcc(hdr.PrevChainAcc, hdr.MBSeq, hdr.MSTRoot)
	if hdr.ChainAcc != expectedAcc {
		return dispatch.ShardMicrobatchHeader{}, fmt.Errorf("%w: chain_acc hash mismatch at mb_seq=%d", ErrShardContinuity, hdr.MBSeq)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	bySeq, exists := s.stagedByAddr[hdr.NexusAddr20]
	if !exists {
		bySeq = make(map[uint64]dispatch.ShardMicrobatchHeader)
		s.stagedByAddr[hdr.NexusAddr20] = bySeq
	}
	if prevSame, dup := bySeq[hdr.MBSeq]; dup {
		if prevSame != hdr {
			return dispatch.ShardMicrobatchHeader{}, fmt.Errorf("%w: equivocating header at mb_seq=%d", ErrShardContinuity, hdr.MBSeq)
		}
		return hdr, nil
	}
	if prevHdr, hasPrev := bySeq[hdr.MBSeq-1]; hasPrev {
		if hdr.PrevChainAcc != prevHdr.ChainAcc {
			return dispatch.ShardMicrobatchHeader{}, fmt.Errorf("%w: prev_chain_acc does not link to staged mb_seq=%d", ErrShardContinuity, hdr.MBSeq-1)
		}
	}
	if nextHdr, hasNext := bySeq[hdr.MBSeq+1]; hasNext {
		if nextHdr.PrevChainAcc != hdr.ChainAcc {
			return dispatch.ShardMicrobatchHeader{}, fmt.Errorf("%w: chain_acc does not link to staged mb_seq=%d", ErrShardContinuity, hdr.MBSeq+1)
		}
	}

	bySeq[hdr.MBSeq] = hdr
	return hdr, nil
}

// DisabledHandler unconditionally returns HTTP 503 {"error":"adr0047_sublease_disabled"}
// BEFORE reading or parsing any caller request body or headers.
func DisabledHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"` + DisabledErrorCode + `"}` + "\n"))
	})
}

// Handler mounts hard-disabled /v1/aggregator/* routes returning HTTP 503 (ADR-0047 Option (a)).
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	h := DisabledHandler()
	mux.Handle("/v1/aggregator", h)
	mux.Handle(microbatch.RouteAggregatorMicrobatch, h)
	mux.Handle("/v1/aggregator/{rest...}", h)
	return mux
}

// OnBlock evaluates height-based M=5 primary/backup rotation (`dispatch.RotatingAggregatorLeader(height, M)`):
//   - When this node is Primary for slot `height / 4` and the slot is not yet anchored, it immediately
//     builds the Global 2D MST and submits MsgAnchorGlobalMicrobatch (steady-state 0.5 TPS).
//   - When Primary misses 2 blocks (`(height % 4) >= 2`) and this node is Backup `(primary + 1) mod M`,
//     Backup seamlessly takes over and submits MsgAnchorGlobalMicrobatch!
func (s *Service) OnBlock(ctx context.Context, height uint64) (*GlobalMicrobatchAnchor, error) {
	if s.chainBridge == nil {
		return nil, nil
	}
	chainState, err := s.chainBridge.QueryGlobalChainState(ctx)
	if err != nil {
		return nil, err
	}

	slot := height / dispatch.AggregatorRotationBlocks
	primaryIdx, backupIdx, backupEligible := dispatch.RotatingAggregatorLeader(height, s.committeeSize)

	isPrimary := s.selfIndex == primaryIdx
	isActiveBackup := s.selfIndex == backupIdx && backupEligible
	if !isPrimary && !isActiveBackup {
		s.pruneConfirmed(chainState)
		return nil, nil
	}
	if chainState.SlotAnchored[slot] {
		s.pruneConfirmed(chainState)
		return nil, nil
	}

	s.mu.Lock()
	if s.lastSlotSent[slot] {
		s.mu.Unlock()
		return nil, nil
	}
	headers := s.collectReadyShardHeadersLocked(chainState)
	if len(headers) == 0 {
		s.mu.Unlock()
		return nil, nil
	}
	s.mu.Unlock()

	// Build canonical Global 2D (fee_micro, audit_work_tokens) Merkle-Sum Tree via
	// dispatch.BuildGlobalMicrobatchMST2D (mapping each shard header via sh.ToGlobalMSTLeaf(),
	// PayloadHash = sh.ChainAcc) for 100% byte-for-byte parity with L5 AnchorGlobalMicrobatch.
	globalRoot, sortedHeaders, err := dispatch.BuildGlobalMicrobatchMST2D(headers)
	if err != nil {
		return nil, err
	}

	anchor := GlobalMicrobatchAnchor{
		ChainID:            s.chainID,
		Slot:               slot,
		AnchorHeight:       height,
		AggregatorIndex:    s.selfIndex,
		AggregatorOperator: s.operatorAddr,
		IsBackupTakeover:   !isPrimary && isActiveBackup,
		GlobalMSTRoot:      globalRoot,
		ShardHeaders:       sortedHeaders,
	}
	sig, err := s.signFn(anchor.Digest())
	if err != nil {
		return nil, err
	}
	anchor.AggregatorSig = sig

	if err := s.chainBridge.SubmitGlobalMicrobatchAnchor(ctx, anchor); err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.lastSlotSent[slot] = true
	s.submittedAnchors = append(s.submittedAnchors, anchor)
	s.mu.Unlock()
	return &anchor, nil
}

// SubmittedAnchors returns a snapshot of GlobalMicrobatchAnchors submitted by this Aggregator node.
func (s *Service) SubmittedAnchors() []GlobalMicrobatchAnchor {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]GlobalMicrobatchAnchor, len(s.submittedAnchors))
	copy(out, s.submittedAnchors)
	return out
}

// Start launches the background M=5 height-rotated primary/backup block monitor loop.
func (s *Service) Start(_ context.Context) error {
	s.lifecycleMu.Lock()
	defer s.lifecycleMu.Unlock()
	if s.cancelLoop != nil {
		return nil
	}
	loopCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.cancelLoop = cancel
	s.loopDone = done

	go func() {
		defer close(done)
		if s.heightFn == nil {
			<-loopCtx.Done()
			return
		}
		ticker := time.NewTicker(s.pollInterval)
		defer ticker.Stop()
		rpcTimeout := 2 * time.Second
		if s.pollInterval > rpcTimeout {
			rpcTimeout = 2 * s.pollInterval
		}
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-ticker.C:
				qCtx, qCancel := context.WithTimeout(loopCtx, rpcTimeout)
				h, err := s.heightFn(qCtx)
				qCancel()
				if err != nil || h == 0 {
					continue
				}
				bCtx, bCancel := context.WithTimeout(loopCtx, rpcTimeout)
				_, _ = s.OnBlock(bCtx, h)
				bCancel()
			}
		}
	}()
	return nil
}

// Stop terminates the background M=5 height-rotated block monitor loop gracefully.
func (s *Service) Stop(ctx context.Context) error {
	s.lifecycleMu.Lock()
	cancel := s.cancelLoop
	done := s.loopDone
	s.cancelLoop = nil
	s.loopDone = nil
	s.lifecycleMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (s *Service) pruneConfirmed(chainState GlobalChainState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for addr20, bySeq := range s.stagedByAddr {
		cur := chainState.ShardCursors[addr20]
		for seq := range bySeq {
			if seq <= cur.LastAnchoredMBSeq {
				delete(bySeq, seq)
			}
		}
	}
}

// collectReadyShardHeadersLocked returns all contiguous unanchored shard headers across all shards
// in deterministic (NexusAddr20, MBSeq) ascending order so Primary and Backup produce identical GlobalMSTRoots.
func (s *Service) collectReadyShardHeadersLocked(chainState GlobalChainState) []dispatch.ShardMicrobatchHeader {
	shards := make([][20]byte, 0, len(s.stagedByAddr))
	for addr20, bySeq := range s.stagedByAddr {
		cur := chainState.ShardCursors[addr20]
		for seq := range bySeq {
			if seq <= cur.LastAnchoredMBSeq {
				delete(bySeq, seq)
			}
		}
		if len(bySeq) > 0 {
			shards = append(shards, addr20)
		}
	}
	sort.Slice(shards, func(i, j int) bool {
		return bytes.Compare(shards[i][:], shards[j][:]) < 0
	})

	var ready []dispatch.ShardMicrobatchHeader
	for _, addr20 := range shards {
		bySeq := s.stagedByAddr[addr20]
		cursor := chainState.ShardCursors[addr20]
		nextSeq := cursor.LastAnchoredMBSeq + 1
		expectedPrevAcc := cursor.LastChainAcc
		for {
			hdr, ok := bySeq[nextSeq]
			if !ok {
				break
			}
			if err := hdr.ValidateContinuity(nextSeq-1, expectedPrevAcc); err != nil {
				// Drop corrupted staged entry so an invalid frame cannot wedge subsequent valid frames.
				delete(bySeq, nextSeq)
				break
			}
			ready = append(ready, hdr)
			expectedPrevAcc = hdr.ChainAcc
			nextSeq++
		}
	}
	return ready
}
