package app

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/nexus/internal/aggregator"
	"github.com/TrueOpen/nexus/internal/canary"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/fasttrack"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/microbatch"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/sublease"
	"github.com/TrueOpen/wire/dispatch"
)

type adr0047Runtime struct {
	sublease    *sublease.Manager
	batcher     *microbatch.Batcher
	aggregator  *aggregator.Service
	canary      *canary.BlindShadowCanary
	bridge      *daemonMicrobatchChainBridge
	ingressOpts []ingress.Option
	modules     []module
}

// daemonMicrobatchChainBridge implements both aggregator.GlobalChainBridge and
// microbatch.ShardChainBridge for local/devnet and daemon runtime tracking.
type daemonMicrobatchChainBridge struct {
	log     *slog.Logger
	chainID string

	mu           sync.Mutex
	cursors      map[[20]byte]aggregator.ShardChainCursor
	slotAnchored map[uint64]bool
	globalTxs    []aggregator.GlobalMicrobatchAnchor
	escapeTxs    []microbatch.ShardMicrobatchRangeBundle
}

func newDaemonMicrobatchChainBridge(log *slog.Logger, chainID string) *daemonMicrobatchChainBridge {
	return &daemonMicrobatchChainBridge{
		log:          log,
		chainID:      chainID,
		cursors:      make(map[[20]byte]aggregator.ShardChainCursor),
		slotAnchored: make(map[uint64]bool),
	}
}

func (b *daemonMicrobatchChainBridge) QueryGlobalChainState(_ context.Context) (aggregator.GlobalChainState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cursors := make(map[[20]byte]aggregator.ShardChainCursor, len(b.cursors))
	for k, v := range b.cursors {
		cursors[k] = v
	}
	slots := make(map[uint64]bool, len(b.slotAnchored))
	for k, v := range b.slotAnchored {
		slots[k] = v
	}
	return aggregator.GlobalChainState{
		ShardCursors: cursors,
		SlotAnchored: slots,
	}, nil
}

func (b *daemonMicrobatchChainBridge) SubmitGlobalMicrobatchAnchor(_ context.Context, anchor aggregator.GlobalMicrobatchAnchor) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.slotAnchored[anchor.Slot] {
		return nil
	}
	for _, sh := range anchor.ShardHeaders {
		cur := b.cursors[sh.NexusAddr20]
		if sh.MBSeq <= cur.LastAnchoredMBSeq {
			continue
		}
		if err := sh.ValidateContinuity(cur.LastAnchoredMBSeq, cur.LastChainAcc); err != nil {
			return err
		}
		b.cursors[sh.NexusAddr20] = aggregator.ShardChainCursor{
			LastAnchoredMBSeq: sh.MBSeq,
			LastChainAcc:      sh.ChainAcc,
		}
	}
	b.slotAnchored[anchor.Slot] = true
	b.globalTxs = append(b.globalTxs, anchor)
	if b.log != nil {
		b.log.Info("global microbatch anchored",
			"slot", anchor.Slot,
			"height", anchor.AnchorHeight,
			"aggregator_index", anchor.AggregatorIndex,
			"backup_takeover", anchor.IsBackupTakeover,
			"shards", len(anchor.ShardHeaders),
			"fee_micro", anchor.GlobalMSTRoot.FeeMicro,
			"audit_work_tokens", anchor.GlobalMSTRoot.AuditWorkTokens,
		)
	}
	return nil
}

func (b *daemonMicrobatchChainBridge) QueryShardAnchorState(_ context.Context, nexusAddr20 [20]byte) (uint64, [32]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cur := b.cursors[nexusAddr20]
	return cur.LastAnchoredMBSeq, cur.LastChainAcc, nil
}

func (b *daemonMicrobatchChainBridge) SubmitShardEscapeHatchBundle(_ context.Context, bundle microbatch.ShardMicrobatchRangeBundle) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	cur := b.cursors[bundle.NexusAddr20]
	applied, finalAcc, err := dispatch.ValidateShardEscapeHatchBundle(
		b.chainID,
		bundle.NexusPubCompressed,
		cur.LastAnchoredMBSeq,
		cur.LastChainAcc,
		bundle.Headers,
	)
	if err != nil {
		return err
	}
	if len(applied) > 0 {
		b.cursors[bundle.NexusAddr20] = aggregator.ShardChainCursor{
			LastAnchoredMBSeq: applied[len(applied)-1].MBSeq,
			LastChainAcc:      finalAcc,
		}
	}
	b.escapeTxs = append(b.escapeTxs, bundle)
	if b.log != nil {
		b.log.Warn("shard microbatch 6-block escape hatch submitted",
			"start_mb_seq", bundle.StartMBSeq,
			"end_mb_seq", bundle.EndMBSeq,
			"applied", len(applied),
		)
	}
	return nil
}

type dynamicIngressMulticastPeer struct {
	addrFn   func() string
	isTLS    bool
	fallback microbatch.MulticastPeer
	client   *http.Client
}

func (p *dynamicIngressMulticastPeer) ID() string { return "local-ingress-aggregator" }

func (p *dynamicIngressMulticastPeer) SendCompact220(ctx context.Context, wire220 [dispatch.ShardMicrobatchWireBytes]byte) error {
	if p.addrFn != nil {
		if addr := strings.TrimSpace(p.addrFn()); addr != "" {
			scheme := "http"
			if p.isTLS {
				scheme = "https"
			}
			httpPeer := microbatch.NewHTTPMulticastPeer(p.ID(), scheme+"://"+addr, p.client)
			return httpPeer.SendCompact220(ctx, wire220)
		}
	}
	if p.fallback != nil {
		return p.fallback.SendCompact220(ctx, wire220)
	}
	return fmt.Errorf("local ingress aggregator listener not ready")
}

type dynamicFastTrackQuarantine struct {
	ft *fasttrack.Handler
}

func (q dynamicFastTrackQuarantine) BlacklistWorker(workerID, reason string) {
	if q.ft == nil {
		return
	}
	if r := q.ft.AffinityRouter(); r != nil {
		r.BlacklistWorker(workerID, reason)
	}
}

func resolveADR0047Signer(cfg config.Config, accountSigner signer.Signer) (signer.Signer, error) {
	if accountSigner != nil {
		return accountSigner, nil
	}
	prefix := strings.TrimSpace(cfg.Identity.Bech32Prefix)
	if prefix == "" {
		prefix = "trueopen"
	}
	var sg signer.Signer
	var err error
	if f := strings.TrimSpace(cfg.SubLease.PrivateKeyFile); f != "" {
		b, readErr := os.ReadFile(f)
		if readErr != nil {
			return nil, fmt.Errorf("sublease.private_key_file: %w", readErr)
		}
		sg, err = signer.LoadPrivateKeyMaterial(b, nil, prefix)
		if err != nil {
			return nil, fmt.Errorf("sublease.private_key_file: %w", err)
		}
	} else if h := strings.TrimSpace(cfg.SubLease.PrivateKeyHex); h != "" {
		sg, err = signer.NewFromHex(h, prefix)
		if err != nil {
			return nil, fmt.Errorf("sublease.private_key_hex: %w", err)
		}
	}
	if sg != nil {
		if op := strings.TrimSpace(cfg.SubLease.OperatorAddress); op != "" && op != sg.Address() {
			return nil, fmt.Errorf("sublease.operator_address %s does not match derived key address %s", op, sg.Address())
		}
	}
	return sg, nil
}

func newADR0047Runtime(
	log *slog.Logger,
	cfg config.Config,
	accountSigner signer.Signer,
	latestHeightFn func(context.Context) (uint64, error),
	fastTrackHandler *fasttrack.Handler,
	ingressAddrFn func() string,
	ingressTLS bool,
) (*adr0047Runtime, error) {
	adrSigner, err := resolveADR0047Signer(cfg, accountSigner)
	if err != nil {
		return nil, err
	}
	hasSigner := adrSigner != nil
	if !hasSigner {
		if (cfg.SubLease.Enabled != nil && *cfg.SubLease.Enabled) ||
			(cfg.Microbatch.Enabled != nil && *cfg.Microbatch.Enabled) ||
			(cfg.Aggregator.Enabled != nil && *cfg.Aggregator.Enabled) {
			return nil, fmt.Errorf("adr0047: identity signer or sublease.private_key_file is required when sublease/microbatch/aggregator is explicitly enabled")
		}
		return &adr0047Runtime{}, nil
	}

	chainID := strings.TrimSpace(cfg.Chain.ChainID)
	operatorAddr := adrSigner.Address()
	pubCompressed := adrSigner.PubKeyCompressed()
	cachedH := newCachedHeight(latestHeightFn)

	readHeight := func() uint64 {
		qCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		h, hErr := cachedH.LatestHeight(qCtx)
		cancel()
		if hErr != nil || h == 0 {
			return 1
		}
		return h
	}
	epochBlocks := cfg.SubLease.EffectiveEpochBlocks()
	readEpoch := func() uint64 {
		if cfg.SubLease.DefaultEpoch > 0 {
			return cfg.SubLease.DefaultEpoch
		}
		h := readHeight()
		if epochBlocks == 0 {
			return 1
		}
		ep := h / epochBlocks
		if ep == 0 {
			return 1
		}
		return ep
	}

	rt := &adr0047Runtime{
		bridge: newDaemonMicrobatchChainBridge(log, chainID),
	}

	// 1. L4 M=5 Height-Rotated Global Microbatch Aggregator (/v1/aggregator/microbatch).
	if cfg.Aggregator.IsEnabled(hasSigner) {
		nexusReg := aggregator.NewStaticNexusRegistry()
		if _, err := nexusReg.Register(operatorAddr, pubCompressed); err != nil {
			return nil, fmt.Errorf("aggregator register local nexus key: %w", err)
		}
		for peerAddr, pubHex := range cfg.Aggregator.NexusPubKeys {
			cleanHex := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(pubHex), "0x"), "0X")
			pubBytes, decErr := hex.DecodeString(cleanHex)
			if decErr != nil {
				return nil, fmt.Errorf("aggregator.nexus_pubkeys[%q]: %w", peerAddr, decErr)
			}
			if _, err := nexusReg.Register(strings.TrimSpace(peerAddr), pubBytes); err != nil {
				return nil, fmt.Errorf("aggregator.nexus_pubkeys[%q]: %w", peerAddr, err)
			}
		}

		pollInterval := cfg.Aggregator.PollInterval
		if pollInterval <= 0 {
			pollInterval = cfg.Chain.HeightPoll()
		}
		aggSvc, aggErr := aggregator.NewService(aggregator.Config{
			ChainID:          chainID,
			CommitteeSize:    cfg.Aggregator.EffectiveCommitteeSize(),
			SelfIndex:        cfg.Aggregator.SelfIndex,
			OperatorAddress:  operatorAddr,
			PubKeyCompressed: pubCompressed,
			SignDigestFn:     adrSigner.SignDigest,
			NexusKeys:        nexusReg,
			ChainBridge:      rt.bridge,
			HeightFn:         latestHeightFn,
			PollInterval:     pollInterval,
		})
		if aggErr != nil {
			return nil, aggErr
		}
		rt.aggregator = aggSvc
		rt.ingressOpts = append(rt.ingressOpts, ingress.WithRoute("POST "+microbatch.RouteAggregatorMicrobatch, aggSvc.Handler()))
		rt.modules = append(rt.modules, module{
			name:  "aggregator",
			start: aggSvc.Start,
			stop:  aggSvc.Stop,
		})
		log.Info("L4 global microbatch aggregator enabled",
			"route", microbatch.RouteAggregatorMicrobatch,
			"committee_size", cfg.Aggregator.EffectiveCommitteeSize(),
			"self_index", cfg.Aggregator.SelfIndex,
		)
	}

	// 2. L2 2s Shard Microbatch Batcher & 6-block Escape Hatch.
	if cfg.Microbatch.IsEnabled(hasSigner) {
		var peers []microbatch.MulticastPeer
		if len(cfg.Microbatch.AggregatorURLs) > 0 {
			for i, u := range cfg.Microbatch.AggregatorURLs {
				peers = append(peers, microbatch.NewHTTPMulticastPeer(fmt.Sprintf("aggregator-%d", i), u, nil))
			}
		} else if rt.aggregator != nil {
			peerTimeout := cfg.Microbatch.PeerTimeout
			if peerTimeout <= 0 {
				peerTimeout = microbatch.DefaultPeerMulticastTimeout
			}
			localClient := &http.Client{
				Timeout: peerTimeout,
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
				},
			}
			peers = []microbatch.MulticastPeer{
				&dynamicIngressMulticastPeer{
					addrFn:   ingressAddrFn,
					isTLS:    ingressTLS,
					fallback: rt.aggregator,
					client:   localClient,
				},
			}
		}

		batcher, mbErr := microbatch.NewBatcher(microbatch.BatcherConfig{
			ChainID:            chainID,
			NexusOperator:      operatorAddr,
			NexusPubCompressed: pubCompressed,
			SignDigestFn:       adrSigner.SignDigest,
			MulticastInterval:  cfg.Microbatch.MulticastInterval,
			PeerTimeout:        cfg.Microbatch.PeerTimeout,
			Peers:              peers,
			ChainBridge:        rt.bridge,
			CurrentHeightFn:    readHeight,
		})
		if mbErr != nil {
			return nil, mbErr
		}
		rt.batcher = batcher
		rt.modules = append(rt.modules, module{
			name:  "microbatch",
			start: func(context.Context) error { batcher.Start(); return nil },
			stop:  func(context.Context) error { batcher.Stop(); return nil },
		})
		log.Info("L2 2s shard microbatcher enabled",
			"interval", cfg.Microbatch.MulticastInterval,
			"peers", len(peers),
		)
	}

	// 3. L2 SubLeaseCert & 2D MST Voucher Manager (/v1/sublease/segment & /v1/sublease/voucher).
	if cfg.SubLease.IsEnabled(hasSigner) {
		var sink sublease.SegmentSink
		if rt.batcher != nil {
			sink = rt.batcher
		}
		subMgr, subErr := sublease.NewManager(sublease.Config{
			ChainID:            chainID,
			NexusOperator:      operatorAddr,
			NexusPubCompressed: pubCompressed,
			SignDigestFn:       adrSigner.SignDigest,
			SegmentSink:        sink,
		})
		if subErr != nil {
			return nil, subErr
		}
		rt.sublease = subMgr
		for _, r := range subMgr.Routes(readEpoch) {
			rt.ingressOpts = append(rt.ingressOpts, ingress.WithRoute(r.Pattern, r.Handler))
		}
		if fastTrackHandler != nil {
			fastTrackHandler.SetSubLeaseManager(subMgr)
			fastTrackHandler.SetTicketTTLBlocks(cfg.SubLease.EffectiveTicketTTLBlocks())
			if cfg.SubLease.DefaultEpoch > 0 {
				fastTrackHandler.SetEpochHeightProvider(func() (uint64, uint64) {
					return cfg.SubLease.DefaultEpoch, readHeight()
				})
			} else {
				fastTrackHandler.SetEpochHeightProvider(func() (uint64, uint64) {
					// Return 0 epoch when default_epoch is unset so cert.EpochStart..EpochEnd
					// rolling check uses live chain height when calibrated or cert window in devnet.
					return 0, readHeight()
				})
			}
		}
		log.Info("L2 sublease & 2D MST voucher manager enabled",
			"operator", operatorAddr,
			"segment_route", sublease.RouteSubLeaseSegment,
			"voucher_route", sublease.RouteSubLeaseVoucher,
		)
	}

	// 4. 0.05% (500 ppm) BlindShadowCanary coupled to fasttrack.Handler & affinity.Router.BlacklistWorker.
	if cfg.Canary.IsEnabled(fastTrackHandler != nil, hasSigner) {
		upstreamKey, _ := cfg.FastTrack.ResolveUpstreamAPIKey()
		var sharedTicketSeq = fastTrackHandler.ReqSeqPtr()
		if rt.sublease != nil {
			sharedTicketSeq = rt.sublease.TicketSeqPtr()
		}
		canarySched, cErr := canary.NewBlindShadowCanary(canary.Config{
			ChainID:             chainID,
			NexusOperator:       operatorAddr,
			NexusPubCompressed:  pubCompressed,
			SignDigestFn:        adrSigner.SignDigest,
			UpstreamAPIKey:      upstreamKey,
			ProbeRatePPM:        cfg.Canary.ProbeRatePPM,
			RequestTimeout:      cfg.Canary.RequestTimeout,
			MaxConcurrentProbes: cfg.Canary.MaxConcurrentProbes,
			Quarantine:          dynamicFastTrackQuarantine{ft: fastTrackHandler},
			SharedReqIDPrefix:   fastTrackHandler.ReqIDPrefix(),
			SharedReqSeq:        fastTrackHandler.ReqSeqPtr(),
			SharedTicketSeq:     sharedTicketSeq,
			CurrentHeightFn:     readHeight,
		})
		if cErr != nil {
			return nil, cErr
		}
		for _, gp := range cfg.Canary.GoldenProbes {
			msgs := make([]canary.ProbeMessage, 0, len(gp.Messages))
			for _, m := range gp.Messages {
				msgs = append(msgs, canary.ProbeMessage{Role: m.Role, Content: m.Content})
			}
			if err := canarySched.RegisterGoldenProbe(canary.GoldenProbeSpec{
				ProbeID:              gp.ProbeID,
				Model:                gp.Model,
				Messages:             msgs,
				MaxTokens:            gp.MaxTokens,
				Seed:                 gp.Seed,
				MinExpectedTokens:    gp.MinExpectedTokens,
				ExpectedExactPrefix:  gp.ExpectedExactPrefix,
				ExpectedAnchorTokens: gp.ExpectedAnchorTokens,
				GoldenCharClassDist:  gp.GoldenCharClassDist,
				MaxAllowedL1Drift:    gp.MaxAllowedL1Drift,
			}); err != nil {
				return nil, err
			}
		}
		fastTrackHandler.SetCanary(canarySched)
		rt.canary = canarySched
		log.Info("0.05% blind shadow canary enabled",
			"probe_rate_ppm", cfg.Canary.ProbeRatePPM,
		)
	}

	return rt, nil
}
