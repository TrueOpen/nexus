package app

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"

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
	// N-S3: BlindShadowCanary is disabled by default while ADR-0047 is disabled (the static
	// 0.05% canary probe carries distinguishable PreDispatchTicket/temperature=0 headers and lacks
	// a live cryptographic/reference golden verifier callback in the daemon config). Reject
	// starting canary when explicitly enabled without a configured golden verifier callback.
	if cfg.Canary.Enabled != nil && *cfg.Canary.Enabled {
		return nil, fmt.Errorf("canary: live 0.05%% blind shadow canary cannot be started without a configured golden verifier callback while ADR-0047 is disabled")
	}
	_ = adrSigner
	_ = fastTrackHandler
	_ = latestHeightFn

	return rt, nil
}
