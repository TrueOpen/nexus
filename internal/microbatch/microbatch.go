// Package microbatch implements the ADR-0047 v4.0 Regional Edge Nexus L2 2-second
// compact 220-byte ShardMicrobatchHeader producer, M=5 concurrent multicast to L4
// rotating Aggregators, 3.0s (6-block) direct-shard anti-censorship escape hatch
// (up to 4 consecutive microbatches per bundle), and strict chain-halt-only (>20s)
// bidirectional zero-fault refund gating.
package microbatch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

const (
	// DefaultMulticastInterval is the 2s shard microbatch sealing & M=5 multicast cadence.
	DefaultMulticastInterval = 2 * time.Second
	// DefaultPeerMulticastTimeout bounds per-aggregator HTTP multicast latency so slow peers never stall sealing.
	DefaultPeerMulticastTimeout = 800 * time.Millisecond
	// RouteAggregatorMicrobatch is the canonical HTTP POST path accepting 220-byte compact headers.
	RouteAggregatorMicrobatch = "/v1/aggregator/microbatch"
)

var (
	// ErrChainHealthyCannotExpire forbids unilateral timeout expiry of any microbatch while L5 chain blocks progress normally.
	ErrChainHealthyCannotExpire = errors.New("microbatch: unilateral microbatch timeout expiry is forbidden while chain block gap <= 20s")
)

// MulticastPeer represents one of the M=5 staked L4 Rotating Aggregators receiving 220-byte headers.
type MulticastPeer interface {
	ID() string
	SendCompact220(ctx context.Context, wire220 [dispatch.ShardMicrobatchWireBytes]byte) error
}

// HTTPMulticastPeer sends 220-byte ShardMicrobatchHeader frames over HTTP/2 or HTTP/1.1 keep-alive.
type HTTPMulticastPeer struct {
	peerID   string
	endpoint string
	client   *http.Client
}

// NewHTTPMulticastPeer wraps an aggregator base URL (e.g. "https://agg0.trueopen.network:9443") as a MulticastPeer.
func NewHTTPMulticastPeer(peerID, baseURL string, client *http.Client) *HTTPMulticastPeer {
	if client == nil {
		client = &http.Client{Timeout: DefaultPeerMulticastTimeout}
	}
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if !strings.HasSuffix(trimmed, RouteAggregatorMicrobatch) {
		trimmed += RouteAggregatorMicrobatch
	}
	return &HTTPMulticastPeer{
		peerID:   peerID,
		endpoint: trimmed,
		client:   client,
	}
}

func (p *HTTPMulticastPeer) ID() string { return p.peerID }

func (p *HTTPMulticastPeer) SendCompact220(ctx context.Context, wire220 [dispatch.ShardMicrobatchWireBytes]byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(wire220[:]))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := p.client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("aggregator %s HTTP %d", p.peerID, resp.StatusCode)
	}
	return nil
}

// ShardMicrobatchRangeBundle represents MsgAnchorShardMicrobatchRange(mb_seq_start..end)
// packing 1..4 consecutive unanchored local 2s microbatches for the 3.0s (6-block) escape hatch.
type ShardMicrobatchRangeBundle struct {
	ChainID            string
	NexusOperator      string
	NexusAddr20        [20]byte
	NexusPubCompressed []byte
	StartMBSeq         uint64
	EndMBSeq           uint64
	Headers            []dispatch.ShardMicrobatchHeader
	CompactFrames      [][dispatch.ShardMicrobatchWireBytes]byte
}

// ShardChainBridge reads confirmed per-shard anchor state from L5 and submits direct escape-hatch bundles.
type ShardChainBridge interface {
	QueryShardAnchorState(ctx context.Context, nexusAddr20 [20]byte) (lastAnchoredMBSeq uint64, lastChainAcc [32]byte, err error)
	SubmitShardEscapeHatchBundle(ctx context.Context, bundle ShardMicrobatchRangeBundle) error
}

// StagedMicrobatch holds one sealed local 2s microbatch awaiting L5 global or escape-hatch inclusion.
type StagedMicrobatch struct {
	Header                  dispatch.ShardMicrobatchHeader
	Wire220                 [dispatch.ShardMicrobatchWireBytes]byte
	Leaves                  []dispatch.MSTLeaf2D
	CreatedHeight           uint64
	CreatedUnixMs           uint64
	LastEscapeAttemptHeight uint64
}

// ChainHaltRefundRecord documents a zero-fault EXPIRED_CHAIN_HALT transition permitted strictly
// when consensus timestamps prove a true chain halt > 20s.
type ChainHaltRefundRecord struct {
	MBSeq               uint64
	Status              string // "EXPIRED_CHAIN_HALT"
	PrevBlockUnixMs     int64
	CurrentBlockUnixMs  int64
	CustomerChargeMicro uint64 // strictly 0
	VoucherDeltaMicro   uint64 // strictly 0
	WorkerSlashBps      uint64 // strictly 0
}

// ProducerConfig configures the Edge Nexus 2s microbatch producer and 6-block escape hatch.
type ProducerConfig struct {
	ChainID              string
	NexusOperator        string
	NexusPrivKey         *secp256k1.PrivateKey
	NexusPubCompressed   []byte
	SignDigestFn         func(digest [32]byte) ([]byte, error)
	InitialAnchoredMBSeq uint64
	InitialChainAcc      [32]byte
	MulticastInterval    time.Duration
	PeerTimeout          time.Duration
	Peers                []MulticastPeer // M=5 L4 Rotating Aggregators
	ChainBridge          ShardChainBridge
	CurrentHeightFn      func() uint64
	NowUnixMsFn          func() uint64
}

// Batcher aliases Producer for daemon composition and ADR-0047 naming parity.
type Batcher = Producer

// BatcherConfig aliases ProducerConfig.
type BatcherConfig = ProducerConfig

// NewBatcher constructs a Regional Edge Nexus 2s microbatcher & 6-block escape hatch controller.
func NewBatcher(cfg BatcherConfig) (*Batcher, error) {
	return NewProducer(cfg)
}

// Producer seals 2s 220-byte ShardMicrobatchHeaders, multicasts them concurrently to M=5 L4
// Aggregators, and monitors the 6-block (~3.0s) direct-shard escape hatch.
type Producer struct {
	chainID       string
	nexusOperator string
	nexusAddr20   [20]byte
	nexusPub      []byte
	signFn        func([32]byte) ([]byte, error)
	interval      time.Duration
	peerTimeout   time.Duration
	chainBridge   ShardChainBridge
	heightFn      func() uint64
	nowMsFn       func() uint64

	mu            sync.Mutex
	peers         []MulticastPeer
	lastMBSeq     uint64
	lastChainAcc  [32]byte
	pendingLeaves []dispatch.MSTLeaf2D
	unanchored    []StagedMicrobatch
	escapeSubmits uint64
	haltExpires   []ChainHaltRefundRecord

	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}
}

// NewProducer constructs a Regional Edge Nexus 2s microbatch producer & 6-block escape hatch controller.
func NewProducer(cfg ProducerConfig) (*Producer, error) {
	chainID := strings.TrimSpace(cfg.ChainID)
	nexusOp := strings.TrimSpace(cfg.NexusOperator)
	if chainID == "" || nexusOp == "" {
		return nil, errors.New("microbatch: chain_id and nexus_operator are required")
	}
	var pub []byte
	signFn := cfg.SignDigestFn
	if cfg.NexusPrivKey != nil {
		priv := cfg.NexusPrivKey
		pub = priv.PubKey().SerializeCompressed()
		if signFn == nil {
			signFn = func(d [32]byte) ([]byte, error) {
				return dispatch.SignDigest(priv, d), nil
			}
		}
	} else if len(cfg.NexusPubCompressed) == 33 && signFn != nil {
		pub = append([]byte(nil), cfg.NexusPubCompressed...)
	} else {
		return nil, errors.New("microbatch: nexus_priv_key or (nexus_pub_compressed + sign_digest_fn) required")
	}
	rawAddr, err := dispatch.AddressBytes(nexusOp)
	if err != nil || len(rawAddr) != 20 {
		return nil, fmt.Errorf("microbatch: invalid 20-byte nexus operator address %q: %w", nexusOp, err)
	}
	var addr20 [20]byte
	copy(addr20[:], rawAddr)

	interval := cfg.MulticastInterval
	if interval <= 0 {
		interval = DefaultMulticastInterval
	}
	peerTimeout := cfg.PeerTimeout
	if peerTimeout <= 0 {
		peerTimeout = DefaultPeerMulticastTimeout
	}
	nowMs := cfg.NowUnixMsFn
	if nowMs == nil {
		nowMs = func() uint64 { return uint64(time.Now().UnixMilli()) }
	}
	heightFn := cfg.CurrentHeightFn
	if heightFn == nil {
		heightFn = func() uint64 { return 1 }
	}

	return &Producer{
		chainID:       chainID,
		nexusOperator: nexusOp,
		nexusAddr20:   addr20,
		nexusPub:      pub,
		signFn:        signFn,
		interval:      interval,
		peerTimeout:   peerTimeout,
		chainBridge:   cfg.ChainBridge,
		heightFn:      heightFn,
		nowMsFn:       nowMs,
		peers:         append([]MulticastPeer(nil), cfg.Peers...),
		lastMBSeq:     cfg.InitialAnchoredMBSeq,
		lastChainAcc:  cfg.InitialChainAcc,
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
	}, nil
}

// NexusAddr20 returns the 20-byte canonical operator address of this Edge Nexus shard.
func (p *Producer) NexusAddr20() [20]byte { return p.nexusAddr20 }

// NexusPubKeyCompressed returns the 33-byte compressed secp256k1 public key of this Edge Nexus.
func (p *Producer) NexusPubKeyCompressed() []byte { return append([]byte(nil), p.nexusPub...) }

// SetPeers atomically updates the M=5 L4 Aggregator multicast peer list.
func (p *Producer) SetPeers(peers []MulticastPeer) {
	p.mu.Lock()
	p.peers = append([]MulticastPeer(nil), peers...)
	p.mu.Unlock()
}

// EnqueueSegmentLeaf implements sublease.SegmentSink so verified 256-tok stream segments
// automatically enter the current 2s microbatch window.
func (p *Producer) EnqueueSegmentLeaf(leaf dispatch.MSTLeaf2D, _ dispatch.SubStreamSegmentHeader) {
	p.EnqueueLeaf(leaf)
}

// EnqueueLeaf adds a verified 2D (fee_micro, audit_work_tokens) receipt/segment leaf to the next 2s microbatch.
func (p *Producer) EnqueueLeaf(leaf dispatch.MSTLeaf2D) {
	p.mu.Lock()
	p.pendingLeaves = append(p.pendingLeaves, leaf)
	p.mu.Unlock()
}

// SealAndMulticast seals pending 2D MST leaves into a compact 220-byte ShardMicrobatchHeader,
// advances monotonic gap-free mb_seq and chain_acc_k = dispatch.AdvanceChainAcc(...), stages the
// batch for 6-block escape-hatch monitoring, and multicasts the 220B frame concurrently to all M=5 Aggregators.
// Returns (nil, nil) if no leaves are pending in this 2s window.
func (p *Producer) SealAndMulticast(ctx context.Context, currentHeight uint64, windowUnixMs uint64) (*StagedMicrobatch, int, error) {
	p.mu.Lock()
	if len(p.pendingLeaves) == 0 {
		p.mu.Unlock()
		return nil, 0, nil
	}
	leaves := p.pendingLeaves
	p.pendingLeaves = nil

	mstRoot, err := dispatch.BuildMST2D(dispatch.DomainMST2DV1, leaves)
	if err != nil {
		// Restore leaves so transient overflow inspection does not silently lose state.
		p.pendingLeaves = append(leaves, p.pendingLeaves...)
		p.mu.Unlock()
		return nil, 0, err
	}

	nextSeq := p.lastMBSeq + 1
	prevAcc := p.lastChainAcc
	nextAcc := dispatch.AdvanceChainAcc(prevAcc, nextSeq, mstRoot)

	hdr := dispatch.ShardMicrobatchHeader{
		NexusAddr20:  p.nexusAddr20,
		MBSeq:        nextSeq,
		WindowUnixMs: windowUnixMs,
		MSTRoot:      mstRoot,
		LeafCount:    uint32(len(leaves)),
		PrevChainAcc: prevAcc,
		ChainAcc:     nextAcc,
	}
	sig, err := p.signFn(hdr.SigningDigest(p.chainID))
	if err != nil {
		p.pendingLeaves = append(leaves, p.pendingLeaves...)
		p.mu.Unlock()
		return nil, 0, err
	}
	copy(hdr.NexusSig[:], sig)
	wire220 := hdr.MarshalCompact220()

	staged := StagedMicrobatch{
		Header:        hdr,
		Wire220:       wire220,
		Leaves:        leaves,
		CreatedHeight: currentHeight,
		CreatedUnixMs: windowUnixMs,
	}
	p.lastMBSeq = nextSeq
	p.lastChainAcc = nextAcc
	p.unanchored = append(p.unanchored, staged)
	peers := append([]MulticastPeer(nil), p.peers...)
	p.mu.Unlock()

	delivered := p.multicast220(ctx, peers, wire220)
	outCopy := staged
	return &outCopy, delivered, nil
}

func (p *Producer) multicast220(ctx context.Context, peers []MulticastPeer, wire220 [dispatch.ShardMicrobatchWireBytes]byte) int {
	if len(peers) == 0 {
		return 0
	}
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		delivered int
	)
	wg.Add(len(peers))
	for _, peer := range peers {
		go func(target MulticastPeer) {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(ctx, p.peerTimeout)
			err := target.SendCompact220(pCtx, wire220)
			cancel()
			if err == nil {
				mu.Lock()
				delivered++
				mu.Unlock()
			}
		}(peer)
	}
	wg.Wait()
	return delivered
}

// EvaluateEscapeHatch checks L5 chain confirmed last_anchored_mb_seq, prunes confirmed local
// microbatches, and if the oldest unanchored microbatch has waited >= 6 blocks (~3.0s), bundles
// up to 4 consecutive unanchored microbatches and submits MsgAnchorShardMicrobatchRange directly to L5.
func (p *Producer) EvaluateEscapeHatch(ctx context.Context, currentHeight uint64) (*ShardMicrobatchRangeBundle, error) {
	if p.chainBridge == nil {
		return nil, nil
	}
	anchoredSeq, anchoredAcc, err := p.chainBridge.QueryShardAnchorState(ctx, p.nexusAddr20)
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	// Prune already-anchored prefix.
	kept := p.unanchored[:0]
	for _, item := range p.unanchored {
		if item.Header.MBSeq > anchoredSeq {
			kept = append(kept, item)
		}
	}
	p.unanchored = kept

	if len(p.unanchored) == 0 {
		p.mu.Unlock()
		return nil, nil
	}

	oldest := p.unanchored[0]
	if currentHeight < oldest.CreatedHeight+dispatch.ShardEscapeHatchBlocks {
		p.mu.Unlock()
		return nil, nil
	}
	if oldest.LastEscapeAttemptHeight == currentHeight {
		p.mu.Unlock()
		return nil, nil
	}

	bundleCount := len(p.unanchored)
	if bundleCount > dispatch.MaxBundledShardMicrobatches {
		bundleCount = dispatch.MaxBundledShardMicrobatches
	}
	headers := make([]dispatch.ShardMicrobatchHeader, bundleCount)
	frames := make([][dispatch.ShardMicrobatchWireBytes]byte, bundleCount)
	for i := 0; i < bundleCount; i++ {
		p.unanchored[i].LastEscapeAttemptHeight = currentHeight
		headers[i] = p.unanchored[i].Header
		frames[i] = p.unanchored[i].Wire220
	}
	p.mu.Unlock()

	// Pre-validate cryptographic continuity & idempotent overlap before broadcasting to L5.
	if _, _, valErr := dispatch.ValidateShardEscapeHatchBundle(p.chainID, p.nexusPub, anchoredSeq, anchoredAcc, headers); valErr != nil {
		return nil, valErr
	}

	bundle := ShardMicrobatchRangeBundle{
		ChainID:            p.chainID,
		NexusOperator:      p.nexusOperator,
		NexusAddr20:        p.nexusAddr20,
		NexusPubCompressed: append([]byte(nil), p.nexusPub...),
		StartMBSeq:         headers[0].MBSeq,
		EndMBSeq:           headers[len(headers)-1].MBSeq,
		Headers:            headers,
		CompactFrames:      frames,
	}
	if err := p.chainBridge.SubmitShardEscapeHatchBundle(ctx, bundle); err != nil {
		return nil, err
	}

	p.mu.Lock()
	p.escapeSubmits++
	p.mu.Unlock()

	return &bundle, nil
}

// TryExpireOnChainHalt enforces ADR-0047 §3.2: Edge Nexus is STRICTLY FORBIDDEN from unilaterally
// expiring or voiding unanchored microbatches when the chain is producing blocks normally.
// Zero-fault bidirectional EXPIRED_CHAIN_HALT refunds are permitted ONLY when
// dispatch.CanExpireOnChainHalt proves a consensus block halt > 20,000ms.
func (p *Producer) TryExpireOnChainHalt(prevBlockUnixMs, currentBlockUnixMs int64) ([]ChainHaltRefundRecord, error) {
	if !dispatch.CanExpireOnChainHalt(prevBlockUnixMs, currentBlockUnixMs) {
		return nil, ErrChainHealthyCannotExpire
	}
	var anchoredSeq uint64
	if p.chainBridge != nil {
		if seq, _, err := p.chainBridge.QueryShardAnchorState(context.Background(), p.nexusAddr20); err == nil {
			anchoredSeq = seq
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if anchoredSeq > 0 {
		kept := p.unanchored[:0]
		for _, item := range p.unanchored {
			if item.Header.MBSeq > anchoredSeq {
				kept = append(kept, item)
			}
		}
		p.unanchored = kept
	}
	if len(p.unanchored) == 0 {
		return nil, nil
	}
	records := make([]ChainHaltRefundRecord, 0, len(p.unanchored))
	for _, st := range p.unanchored {
		rec := ChainHaltRefundRecord{
			MBSeq:               st.Header.MBSeq,
			Status:              "EXPIRED_CHAIN_HALT",
			PrevBlockUnixMs:     prevBlockUnixMs,
			CurrentBlockUnixMs:  currentBlockUnixMs,
			CustomerChargeMicro: 0,
			VoucherDeltaMicro:   0,
			WorkerSlashBps:      0,
		}
		records = append(records, rec)
		p.haltExpires = append(p.haltExpires, rec)
	}
	p.unanchored = nil
	return records, nil
}

// Stats returns current sequence, unanchored queue depth, and escape-hatch submission count.
func (p *Producer) Stats() (lastMBSeq uint64, unanchoredCount int, escapeSubmits uint64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.lastMBSeq, len(p.unanchored), p.escapeSubmits
}

// Start launches the background 2s microbatch sealing & M=5 multicast loop.
func (p *Producer) Start() {
	go func() {
		defer close(p.doneCh)
		ticker := time.NewTicker(p.interval)
		defer ticker.Stop()
		for {
			select {
			case <-p.stopCh:
				return
			case <-ticker.C:
				tickTimeout := p.interval
				if minT := p.peerTimeout + time.Second; tickTimeout < minT {
					tickTimeout = minT
				}
				ctx, cancel := context.WithTimeout(context.Background(), tickTimeout)
				h := p.heightFn()
				_, _, _ = p.SealAndMulticast(ctx, h, p.nowMsFn())
				_, _ = p.EvaluateEscapeHatch(ctx, h)
				cancel()
			}
		}
	}()
}

// Stop terminates the background 2s loop cleanly.
func (p *Producer) Stop() {
	p.stopOnce.Do(func() {
		close(p.stopCh)
	})
	<-p.doneCh
}
