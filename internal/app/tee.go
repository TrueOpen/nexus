package app

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/ingresstls"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/tee"
)

type teeBootstrapRuntime struct {
	provider tee.QuoteProvider
	sealer   tee.SealingKeyDeriver
	summary  *tee.PublicIdentitySummary
}

func bootstrapTEERuntime(cfg *config.Config, log *slog.Logger) (*teeBootstrapRuntime, error) {
	if cfg == nil || !cfg.TEE.Enabled {
		return nil, nil
	}
	provider, sealer, err := tee.NewHardwareProvider(cfg.TEE)
	if err != nil {
		return nil, fmt.Errorf("tee hardware provider: %w", err)
	}
	summary, err := tee.Bootstrap(cfg, log, sealer, "")
	if err != nil {
		return nil, fmt.Errorf("tee bootstrap: %w", err)
	}
	return &teeBootstrapRuntime{
		provider: provider,
		sealer:   sealer,
		summary:  summary,
	}, nil
}

func buildTEEService(
	cfg config.Config,
	log *slog.Logger,
	rt *teeBootstrapRuntime,
	builderAddr string,
	tlsMat ingresstls.Material,
	initialServiceSigner signer.Signer,
) (*tee.Service, []ingress.Option, error) {
	if !cfg.TEE.Enabled || rt == nil {
		return nil, nil, nil
	}
	if !tlsMat.Enabled() || tlsMat.Leaf == nil {
		return nil, nil, fmt.Errorf("tee mode requires ingress.tls.enabled=true with a loaded leaf certificate")
	}
	if builderAddr == "" {
		return nil, nil, fmt.Errorf("tee mode requires identity.builder_address (or an account signer / tee.generate_account_key)")
	}
	if initialServiceSigner == nil {
		return nil, nil, fmt.Errorf("tee mode requires a configured Builder service key")
	}
	if len(cfg.Identity.VRFKeyFiles) == 0 {
		return nil, nil, fmt.Errorf("tee mode requires identity.vrf_key_files so VRF identity is bound in REPORT_DATA")
	}
	vrfKeys, err := dispatchdraw.LoadVRFKeys(cfg.Identity.VRFKeyFiles, cfg.Identity.VRFKeyPasswordFile)
	if err != nil {
		return nil, nil, fmt.Errorf("tee load VRF keys: %w", err)
	}
	latestVRF := vrfKeys[len(vrfKeys)-1]
	vrfPub := append([]byte(nil), latestVRF.Public().(ed25519.PublicKey)...)
	for i := range vrfKeys {
		clear(vrfKeys[i])
	}

	initCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	svc, err := tee.NewService(initCtx, tee.ServiceDeps{
		Config:         cfg,
		Provider:       rt.provider,
		Collateral:     tee.NewCollateralResolver(cfg.TEE, nil, nil),
		BuilderAddress: builderAddr,
		TLSPubKeySPKI:  tlsMat.Leaf.RawSubjectPublicKeyInfo,
		ServicePubKey:  initialServiceSigner.PubKeyCompressed(),
		ServiceAddress: initialServiceSigner.Address(),
		VRFPubKey:      vrfPub,
		Log:            log,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("tee attestation service: %w", err)
	}
	opts := []ingress.Option{
		ingress.WithDisableReflection(true),
		ingress.WithRoute("GET "+tee.AttestationPath, svc.Handler()),
	}
	return svc, opts, nil
}

func notifyTEEServiceKeySwitch(log *slog.Logger, svcPtr *atomic.Pointer[tee.Service], s signer.Signer) {
	if svcPtr == nil || s == nil {
		return
	}
	svc := svcPtr.Load()
	if svc == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := svc.UpdateServiceKey(ctx, s.PubKeyCompressed(), s.Address()); err != nil {
		log.Warn("tee attestation static quote refresh after service-key cutover failed", "err", err)
	}
}
