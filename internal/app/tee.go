package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/ingresstls"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/tee"
)

type teeBootstrapRuntime struct {
	provider tee.QuoteProvider
	sealer   tee.SealingKeyDeriver
	summary  *tee.PublicIdentitySummary
}

type teeVRFQuerier interface {
	QueryVrfKey(ctx context.Context, participantType, operator string) (chaincli.VrfKey, error)
}

var (
	newTEEHardwareProviderForApp = tee.NewHardwareProvider
	teeAppMountOpts              config.ProtectedMountOptions
	teeAppTrustedRoots           *tee.AMDRootChain
	teeAppExecutablePath         string
)

func bootstrapTEERuntime(cfg *config.Config, log *slog.Logger) (*teeBootstrapRuntime, error) {
	if cfg == nil || !cfg.TEE.Enabled {
		return nil, nil
	}
	provider, sealer, err := newTEEHardwareProviderForApp(cfg.TEE)
	if err != nil {
		return nil, fmt.Errorf("tee hardware provider: %w", err)
	}
	summary, err := tee.BootstrapWithOptions(cfg, log, sealer, teeAppMountOpts)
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
	vrfChain teeVRFQuerier,
	builderAddr string,
	tlsMat ingresstls.Material,
	initialServiceSigner signer.Signer,
) (*tee.Service, []ingress.Option, *module, error) {
	if !cfg.TEE.Enabled || rt == nil {
		return nil, nil, nil, nil
	}
	if !tlsMat.Enabled() || tlsMat.Leaf == nil {
		return nil, nil, nil, fmt.Errorf("tee mode requires ingress.tls.enabled=true with a loaded leaf certificate")
	}
	if builderAddr == "" {
		return nil, nil, nil, fmt.Errorf("tee mode requires identity.builder_address (or an account signer / tee.generate_account_key)")
	}
	if initialServiceSigner == nil {
		return nil, nil, nil, fmt.Errorf("tee mode requires a configured Builder service key")
	}
	if len(cfg.Identity.VRFKeyFiles) == 0 {
		return nil, nil, nil, fmt.Errorf("tee mode requires identity.vrf_key_files so VRF identity is bound in REPORT_DATA")
	}
	vrfKeys, err := dispatchdraw.LoadVRFKeys(cfg.Identity.VRFKeyFiles, cfg.Identity.VRFKeyPasswordFile)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("tee load VRF keys: %w", err)
	}
	localVRFPubs := make([][]byte, 0, len(vrfKeys))
	for i := range vrfKeys {
		pub := append([]byte(nil), vrfKeys[i].Public().(ed25519.PublicKey)...)
		localVRFPubs = append(localVRFPubs, pub)
		clear(vrfKeys[i])
	}

	// Default to the first configured VRF key (current epoch slot); if multiple keys are configured
	// and the chain is reachable, select whichever key matches on-chain ActivePubKey (or PendingPubKey).
	initialVRFPub := localVRFPubs[0]
	if len(localVRFPubs) > 1 && vrfChain != nil {
		qCtx, qCancel := context.WithTimeout(context.Background(), 3*time.Second)
		if vrfRow, qErr := vrfChain.QueryVrfKey(qCtx, servicekey.ParticipantBuilder, builderAddr); qErr == nil {
			if matched, ok := selectActiveLocalVRFKey(localVRFPubs, vrfRow); ok {
				initialVRFPub = matched
			}
		}
		qCancel()
	}

	var bootChain tee.BootChainQuoter
	if cfg.TEE.BootChain != "" {
		var ok bool
		if bootChain, ok = rt.sealer.(tee.BootChainQuoter); !ok {
			return nil, nil, nil, fmt.Errorf("tee.boot_chain %q is set but no boot chain evidence is available", cfg.TEE.BootChain)
		}
	}

	initCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	svc, err := tee.NewService(initCtx, tee.ServiceDeps{
		Config:         cfg,
		Provider:       rt.provider,
		BootChain:      bootChain,
		Collateral:     tee.NewCollateralResolver(cfg.TEE, nil, teeAppTrustedRoots),
		BuilderAddress: builderAddr,
		TLSPubKeySPKI:  tlsMat.Leaf.RawSubjectPublicKeyInfo,
		ServicePubKey:  initialServiceSigner.PubKeyCompressed(),
		ServiceAddress: initialServiceSigner.Address(),
		VRFPubKey:      initialVRFPub,
		ExecutablePath: teeAppExecutablePath,
		Log:            log,
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("tee attestation service: %w", err)
	}
	opts := []ingress.Option{
		ingress.WithTLSMinVersion(tls.VersionTLS13),
		ingress.WithDisableReflection(true),
		ingress.WithRoute("GET "+tee.AttestationPath, svc.Handler()),
	}
	pollInterval := max(cfg.Chain.HeightPoll(), 2*time.Second)
	syncMod := teeKeySyncModule(log, svc, vrfChain, builderAddr, localVRFPubs, pollInterval)
	return svc, opts, &syncMod, nil
}

// selectActiveLocalVRFKey selects the local Ed25519 VRF public key matching on-chain ActivePubKey
// (falling back to PendingPubKey only when ActivePubKey is empty before first epoch activation).
func selectActiveLocalVRFKey(localVRFPubs [][]byte, vrfRow chaincli.VrfKey) ([]byte, bool) {
	if len(vrfRow.ActivePubKey) == ed25519.PublicKeySize {
		for _, candidate := range localVRFPubs {
			if bytes.Equal(candidate, vrfRow.ActivePubKey) {
				return append([]byte(nil), candidate...), true
			}
		}
		return nil, false
	}
	if len(vrfRow.PendingPubKey) == ed25519.PublicKeySize {
		for _, candidate := range localVRFPubs {
			if bytes.Equal(candidate, vrfRow.PendingPubKey) {
				return append([]byte(nil), candidate...), true
			}
		}
	}
	return nil, false
}

func teeKeySyncModule(
	log *slog.Logger,
	svc *tee.Service,
	vrfChain teeVRFQuerier,
	builderAddr string,
	localVRFPubs [][]byte,
	pollInterval time.Duration,
) module {
	var cancel context.CancelFunc = func() {}
	done := make(chan struct{})
	close(done)

	syncOnce := func(ctx context.Context) {
		if svc == nil || vrfChain == nil || len(localVRFPubs) == 0 {
			return
		}
		qCtx, qCancel := context.WithTimeout(ctx, 5*time.Second)
		vrfRow, err := vrfChain.QueryVrfKey(qCtx, servicekey.ParticipantBuilder, builderAddr)
		qCancel()
		if err != nil {
			return
		}
		matched, ok := selectActiveLocalVRFKey(localVRFPubs, vrfRow)
		if !ok || bytes.Equal(matched, svc.CurrentVRFPubKey()) {
			return
		}
		uCtx, uCancel := context.WithTimeout(ctx, 15*time.Second)
		defer uCancel()
		if err := svc.UpdateVRFKey(uCtx, matched); err != nil {
			log.Warn("tee attestation static quote refresh after VRF epoch cutover failed; background retry scheduled", "err", err)
		}
	}

	start := func(ctx context.Context) error {
		syncOnce(ctx)
		if svc == nil || vrfChain == nil || len(localVRFPubs) <= 1 {
			return nil
		}
		if pollInterval <= 0 {
			pollInterval = 5 * time.Second
		}
		var bg context.Context
		bg, cancel = context.WithCancel(context.Background())
		done = make(chan struct{})
		go func(done chan struct{}) {
			defer close(done)
			ticker := time.NewTicker(pollInterval)
			defer ticker.Stop()
			for {
				select {
				case <-bg.Done():
					return
				case <-ticker.C:
					syncOnce(bg)
				}
			}
		}(done)
		return nil
	}

	stop := func(context.Context) error {
		cancel()
		<-done
		if svc != nil {
			svc.Stop()
		}
		return nil
	}
	return module{name: "tee-key-sync", start: start, stop: stop}
}

// syncTEEServiceKey reconciles teeSvc's attested service public key with serviceRing's current
// on-chain active service key immediately after the initial startup Refresh completes.
func syncTEEServiceKey(log *slog.Logger, svcPtr *atomic.Pointer[tee.Service], ring *servicekey.Ring) {
	if svcPtr == nil || ring == nil {
		return
	}
	svc := svcPtr.Load()
	if svc == nil {
		return
	}
	cur := ring.Key()
	if cur.Revoked || cur.Signer == nil {
		return
	}
	if bytes.Equal(cur.Signer.PubKeyCompressed(), svc.CurrentServicePubKey()) && cur.Signer.Address() == svc.CurrentServiceAddress() {
		return
	}
	notifyTEEServiceKeySwitch(log, svcPtr, cur.Signer)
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
		log.Warn("tee attestation static quote refresh after service-key cutover failed; background retry scheduled", "err", err)
	}
}
