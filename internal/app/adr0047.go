package app

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/TrueOpen/nexus/internal/aggregator"
	"github.com/TrueOpen/nexus/internal/canary"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/fasttrack"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/microbatch"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/sublease"
)

type adr0047Runtime struct {
	sublease    *sublease.Manager
	batcher     *microbatch.Batcher
	aggregator  *aggregator.Service
	canary      *canary.BlindShadowCanary
	ingressOpts []ingress.Option
	modules     []module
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

func disabledADR0047IngressOptions() []ingress.Option {
	subH := sublease.DisabledHandler()
	aggH := aggregator.DisabledHandler()
	opts := make([]ingress.Option, 0, 8)
	for _, r := range sublease.DisabledRoutes() {
		opts = append(opts, ingress.WithRoute(r.Pattern, r.Handler))
	}
	opts = append(opts,
		ingress.WithRoute("/v1/aggregator", aggH),
		ingress.WithRoute(microbatch.RouteAggregatorMicrobatch, aggH),
		ingress.WithRoute("/v1/aggregator/{rest...}", aggH),
	)
	_ = subH
	return opts
}

func newADR0047Runtime(
	log *slog.Logger,
	cfg config.Config,
	accountSigner signer.Signer,
	latestHeightFn func(context.Context) (uint64, error),
	fastTrackHandler *fasttrack.Handler,
	_ func() string,
	_ bool,
) (*adr0047Runtime, error) {
	// ADR-0047 Round-01 Option (a): SubLease, 2D-MST cumulative voucher issuance, 2s shard
	// microbatcher, and M=5 global aggregator endpoints are hard-disabled until on-chain
	// ADR-0047 settlement design is finalized. All /v1/sublease/* and /v1/aggregator/* routes
	// unconditionally return HTTP 503 {"error":"adr0047_sublease_disabled"} before parsing body/headers.
	rt := &adr0047Runtime{
		ingressOpts: disabledADR0047IngressOptions(),
	}

	if (cfg.SubLease.Enabled != nil && *cfg.SubLease.Enabled) ||
		(cfg.Microbatch.Enabled != nil && *cfg.Microbatch.Enabled) ||
		(cfg.Aggregator.Enabled != nil && *cfg.Aggregator.Enabled) {
		if log != nil {
			log.Warn("ADR-0047 sublease/microbatch/aggregator modules are hard-disabled (Option a); /v1/sublease/* and /v1/aggregator/* return HTTP 503 adr0047_sublease_disabled")
		}
	}

	adrSigner, err := resolveADR0047Signer(cfg, accountSigner)
	if err != nil {
		return nil, err
	}
	hasSigner := adrSigner != nil
	if !hasSigner || fastTrackHandler == nil {
		return rt, nil
	}

	// Only start BlindShadowCanary when explicitly configured with non-empty golden_probes (N-S3).
	if cfg.Canary.IsEnabled(fastTrackHandler != nil, hasSigner) && len(cfg.Canary.GoldenProbes) > 0 {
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
		upstreamKey, _ := cfg.FastTrack.ResolveUpstreamAPIKey()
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
			SharedTicketSeq:     fastTrackHandler.ReqSeqPtr(),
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
		if log != nil {
			log.Info("blind shadow canary enabled",
				"probe_rate_ppm", cfg.Canary.ProbeRatePPM,
				"golden_probes", len(cfg.Canary.GoldenProbes),
			)
		}
	}

	return rt, nil
}
