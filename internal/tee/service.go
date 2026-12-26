package tee

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/nexus/internal/config"
)

// AttestationPath is the public read-only HTTPS endpoint serving AMD SEV-SNP remote attestations.
const AttestationPath = "/v1/tee/attestation"

// ServiceDeps wires the TEE attestation service.
type ServiceDeps struct {
	Config   config.Config
	Provider QuoteProvider
	// BootChain adds vTPM evidence of the boot chain; required when tee.boot_chain is set.
	BootChain      BootChainQuoter
	Collateral     *CollateralResolver
	BuilderAddress string
	TLSPubKeySPKI  []byte
	ServicePubKey  []byte
	ServiceAddress string
	VRFPubKey      []byte
	// ExecutablePath overrides /proc/self/exe (or os.Executable()) in unit tests.
	ExecutablePath string
	Now            func() time.Time
	Log            *slog.Logger
}

type cachedStaticQuote struct {
	generation uint64
	bundle     *AttestationBundle
	raw        []byte
}

// Service serves cached static SEV-SNP attestations at 0 ms hot-path cost and rate-limited live
// ?nonce=<64-hex> challenge attestations on GET /v1/tee/attestation.
type Service struct {
	cfg             config.Config
	provider        QuoteProvider
	bootChain       BootChainQuoter
	collateral      *CollateralResolver
	builderAddress  string
	tlsPubKeySPKI   []byte
	binarySHA256    [32]byte
	policySnapshot  config.TEESecurityPolicySnapshot
	canonicalPolicy []byte
	now             func() time.Time
	log             *slog.Logger

	mu                sync.Mutex
	servicePubKey     []byte
	serviceAddress    string
	vrfPubKey         []byte
	keyGeneration     uint64
	staticDirty       bool
	retryRunning      bool
	staticQuote       atomic.Pointer[cachedStaticQuote]
	liveSigned        atomic.Uint64
	liveReportPending atomic.Bool

	stopOnce   sync.Once
	stopCh     chan struct{}
	retryWG    sync.WaitGroup
	refreshSem chan struct{}

	rateMu     sync.Mutex
	ratePerSec float64
	burst      float64
	tokens     float64
	lastRefill time.Time
}

// NewService initializes the attestation service, hashes the running nexus binary (/proc/self/exe
// on Linux) and canonical security policy, and pre-generates the initial static attestation bundle.
func NewService(ctx context.Context, deps ServiceDeps) (*Service, error) {
	if deps.Provider == nil {
		return nil, fmt.Errorf("tee service: QuoteProvider is required")
	}
	if (deps.Config.TEE.BootChain != "") != (deps.BootChain != nil) {
		return nil, fmt.Errorf("tee service: tee.boot_chain %q does not match the available boot chain evidence", deps.Config.TEE.BootChain)
	}
	if deps.Collateral == nil {
		deps.Collateral = NewCollateralResolver(deps.Config.TEE, nil, nil)
	}
	log := deps.Log
	if log == nil {
		log = slog.Default()
	}
	nowFn := deps.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	exePath := strings.TrimSpace(deps.ExecutablePath)
	if exePath == "" {
		if runtime.GOOS == "linux" {
			exePath = "/proc/self/exe"
		} else {
			var err error
			exePath, err = os.Executable()
			if err != nil {
				return nil, fmt.Errorf("tee service: resolve executable path: %w", err)
			}
		}
	}
	binHash, err := HashFileSHA256(exePath)
	if err != nil {
		return nil, fmt.Errorf("tee service: hash binary %q: %w", exePath, err)
	}
	snap, canonicalJSON, err := deps.Config.CanonicalTEESecurityPolicy()
	if err != nil {
		return nil, err
	}
	if v, ok := deps.BootChain.(interface{ SetLogger(*slog.Logger) }); ok {
		v.SetLogger(log)
	}
	rateInt, burstInt := deps.Config.TEE.EffectiveNonceRate()

	refreshSem := make(chan struct{}, 1)
	refreshSem <- struct{}{}
	svc := &Service{
		cfg:             deps.Config,
		provider:        deps.Provider,
		bootChain:       deps.BootChain,
		collateral:      deps.Collateral,
		builderAddress:  strings.TrimSpace(deps.BuilderAddress),
		tlsPubKeySPKI:   append([]byte(nil), deps.TLSPubKeySPKI...),
		binarySHA256:    binHash,
		policySnapshot:  snap,
		canonicalPolicy: canonicalJSON,
		now:             nowFn,
		log:             log,
		servicePubKey:   append([]byte(nil), deps.ServicePubKey...),
		serviceAddress:  strings.TrimSpace(deps.ServiceAddress),
		vrfPubKey:       append([]byte(nil), deps.VRFPubKey...),
		keyGeneration:   1,
		staticDirty:     true,
		stopCh:          make(chan struct{}),
		refreshSem:      refreshSem,
		ratePerSec:      float64(rateInt),
		burst:           float64(burstInt),
		tokens:          float64(burstInt),
		lastRefill:      nowFn(),
	}

	if err := svc.RefreshStaticQuote(ctx); err != nil {
		return nil, err
	}
	return svc, nil
}

// Stop terminates any background static-quote retry loop.
func (s *Service) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
	})
	s.retryWG.Wait()
}

// CurrentServicePubKey returns a copy of the currently bound 33-byte compressed service public key.
func (s *Service) CurrentServicePubKey() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.servicePubKey...)
}

// CurrentServiceAddress returns the currently bound service key address.
func (s *Service) CurrentServiceAddress() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.serviceAddress
}

// CurrentVRFPubKey returns a copy of the currently bound 32-byte Ed25519 VRF public key.
func (s *Service) CurrentVRFPubKey() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.vrfPubKey...)
}

// RefreshStaticQuote generates and atomically caches a static (no-nonce) attestation bundle for the
// current key generation, coalescing concurrent refreshes during key-rotation dirty windows so at
// most one hardware quote is fetched per generation.
func (s *Service) RefreshStaticQuote(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-s.stopCh:
		return errors.New("tee attestation service stopped")
	default:
	}

	s.mu.Lock()
	targetGen := s.keyGeneration
	s.mu.Unlock()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-s.stopCh:
		return errors.New("tee attestation service stopped")
	case <-s.refreshSem:
	}
	defer func() { s.refreshSem <- struct{}{} }()

	s.mu.Lock()
	gen := s.keyGeneration
	dirty := s.staticDirty
	cur := s.staticQuote.Load()
	if !dirty && cur != nil && cur.generation == gen && gen >= targetGen {
		s.mu.Unlock()
		return nil
	}
	svcPub := append([]byte(nil), s.servicePubKey...)
	svcAddr := s.serviceAddress
	vrfPub := append([]byte(nil), s.vrfPubKey...)
	s.mu.Unlock()

	bundle, raw, err := s.buildBundle(ctx, svcPub, svcAddr, vrfPub, nil)
	if err != nil {
		return err
	}

	s.mu.Lock()
	if gen != s.keyGeneration {
		s.mu.Unlock()
		return fmt.Errorf("tee static quote superseded by newer key generation (%d -> %d)", gen, s.keyGeneration)
	}
	s.staticQuote.Store(&cachedStaticQuote{generation: gen, bundle: bundle, raw: raw})
	s.staticDirty = false
	s.mu.Unlock()

	s.log.Info("tee static SEV-SNP attestation cached",
		"provider", bundle.Provider,
		"product", bundle.ProductLine,
		"measurement", bundle.MeasurementHex,
		"tls_pubkey_hash", bundle.TLSPubKeyHash,
		"service_pubkey", bundle.ServicePubKeyHex,
		"vrf_pubkey", bundle.VRFPubKeyHex,
		"bundle_bytes", len(raw))
	return nil
}

// UpdateServiceKey atomically rotates the bound service key, invalidates any stale static bundle
// immediately, and refreshes the hardware quote (scheduling background retries on transient failure).
func (s *Service) UpdateServiceKey(ctx context.Context, newServicePubKey []byte, newServiceAddr string) error {
	if len(newServicePubKey) != Secp256k1CompressedPubKeyBytes {
		return fmt.Errorf("tee update service key: expected %d-byte compressed secp256k1 pubkey, got %d",
			Secp256k1CompressedPubKeyBytes, len(newServicePubKey))
	}
	cleanAddr := strings.TrimSpace(newServiceAddr)

	s.mu.Lock()
	sameKey := bytes.Equal(s.servicePubKey, newServicePubKey) && s.serviceAddress == cleanAddr
	if sameKey && !s.staticDirty && s.staticQuote.Load() != nil {
		s.mu.Unlock()
		return nil
	}
	if !sameKey {
		s.servicePubKey = append([]byte(nil), newServicePubKey...)
		s.serviceAddress = cleanAddr
		s.keyGeneration++
		s.staticDirty = true
		s.staticQuote.Store(nil)
	}
	s.mu.Unlock()

	if err := s.RefreshStaticQuote(ctx); err != nil {
		s.ensureBackgroundRefresh()
		return err
	}
	return nil
}

// UpdateVRFKey atomically rotates the bound Ed25519 VRF public key on epoch transitions,
// invalidates any stale static bundle immediately, and refreshes the hardware quote.
func (s *Service) UpdateVRFKey(ctx context.Context, newVRFPubKey []byte) error {
	if len(newVRFPubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("tee update VRF key: expected %d-byte Ed25519 pubkey, got %d",
			ed25519.PublicKeySize, len(newVRFPubKey))
	}

	s.mu.Lock()
	sameKey := bytes.Equal(s.vrfPubKey, newVRFPubKey)
	if sameKey && !s.staticDirty && s.staticQuote.Load() != nil {
		s.mu.Unlock()
		return nil
	}
	if !sameKey {
		s.vrfPubKey = append([]byte(nil), newVRFPubKey...)
		s.keyGeneration++
		s.staticDirty = true
		s.staticQuote.Store(nil)
	}
	s.mu.Unlock()

	if err := s.RefreshStaticQuote(ctx); err != nil {
		s.ensureBackgroundRefresh()
		return err
	}
	return nil
}

func (s *Service) currentFreshStaticQuote() *cachedStaticQuote {
	s.mu.Lock()
	gen := s.keyGeneration
	dirty := s.staticDirty
	s.mu.Unlock()
	if dirty {
		return nil
	}
	cur := s.staticQuote.Load()
	if cur == nil || cur.generation != gen {
		return nil
	}
	return cur
}

func (s *Service) ensureBackgroundRefresh() {
	s.mu.Lock()
	if s.retryRunning || !s.staticDirty {
		s.mu.Unlock()
		return
	}
	select {
	case <-s.stopCh:
		s.mu.Unlock()
		return
	default:
	}
	s.retryRunning = true
	s.retryWG.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.retryWG.Done()
		backoff := 200 * time.Millisecond
		const maxBackoff = 5 * time.Second
		for {
			timer := time.NewTimer(backoff)
			select {
			case <-s.stopCh:
				timer.Stop()
				s.mu.Lock()
				s.retryRunning = false
				s.mu.Unlock()
				return
			case <-timer.C:
			}

			s.mu.Lock()
			stillDirty := s.staticDirty
			s.mu.Unlock()
			if !stillDirty {
				s.mu.Lock()
				s.retryRunning = false
				s.mu.Unlock()
				return
			}

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			err := s.RefreshStaticQuote(ctx)
			cancel()
			if err == nil {
				s.mu.Lock()
				if !s.staticDirty {
					s.retryRunning = false
					s.mu.Unlock()
					return
				}
				s.mu.Unlock()
			} else {
				s.log.Warn("tee background static quote refresh failed; will retry", "backoff", backoff.String(), "err", err)
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}()
}

// StaticBundle returns the currently cached fresh static AttestationBundle and its serialized JSON bytes.
func (s *Service) StaticBundle() (*AttestationBundle, []byte) {
	cur := s.currentFreshStaticQuote()
	if cur == nil {
		return nil, nil
	}
	return cur.bundle, append([]byte(nil), cur.raw...)
}

// Handler serves GET /v1/tee/attestation (with optional ?nonce=<64-hex-chars>).
func (s *Service) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		nonceParam := strings.TrimSpace(r.URL.Query().Get("nonce"))
		if nonceParam == "" {
			cur := s.currentFreshStaticQuote()
			if cur == nil {
				reqCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
				err := s.RefreshStaticQuote(reqCtx)
				cancel()
				if err != nil {
					s.log.Warn("tee lazy static quote refresh failed", "err", err)
					s.ensureBackgroundRefresh()
				}
				cur = s.currentFreshStaticQuote()
			}
			if cur == nil {
				writeJSONError(w, http.StatusServiceUnavailable, "tee static attestation refresh pending")
				return
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(cur.raw)
			return
		}

		nonceBytes, err := decodeFixedHex(nonceParam, ChallengeNonceBytes, "nonce")
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("invalid nonce query parameter (want 64 hex chars / 32 bytes): %v", err))
			return
		}
		if !s.allowNonceChallenge() {
			writeJSONError(w, http.StatusTooManyRequests, "tee live nonce challenge rate limit exceeded; omit ?nonce for cached static quote or retry shortly")
			return
		}

		s.mu.Lock()
		svcPub := append([]byte(nil), s.servicePubKey...)
		svcAddr := s.serviceAddress
		vrfPub := append([]byte(nil), s.vrfPubKey...)
		s.mu.Unlock()

		reqCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		_, raw, err := s.buildBundle(reqCtx, svcPub, svcAddr, vrfPub, nonceBytes)
		if err != nil {
			s.log.Warn("tee live challenge quote failed", "err", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to generate live SEV-SNP attestation quote")
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		s.noteLiveAttestation()
	})
}

// noteLiveAttestation records that challenge quotes were signed, in one log line a minute at most:
// anyone can ask for them.
func (s *Service) noteLiveAttestation() {
	s.liveSigned.Add(1)
	if s.liveReportPending.CompareAndSwap(false, true) {
		time.AfterFunc(time.Minute, func() {
			s.liveReportPending.Store(false)
			s.log.Info("tee live attestations signed", "total", s.liveSigned.Load())
		})
	}
}

func (s *Service) buildBundle(ctx context.Context, servicePubKey []byte, serviceAddr string, vrfPubKey []byte, nonce []byte) (*AttestationBundle, []byte, error) {
	id := IdentityBinding{
		TLSPubKeySPKI:  s.tlsPubKeySPKI,
		ServicePubKey:  servicePubKey,
		VRFPubKey:      vrfPubKey,
		ChainID:        s.cfg.Chain.ChainID,
		BuilderAddress: s.builderAddress,
	}
	var akSPKI []byte
	if s.bootChain != nil {
		akSPKI = s.bootChain.AKPublicKeyDER()
	}
	reportData, err := ComputeReportDataWithBootChain(id, s.binarySHA256, s.canonicalPolicy, nonce, akSPKI)
	if err != nil {
		return nil, nil, err
	}
	rawQuote, err := s.provider.GetSNPQuote(ctx, reportData)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch SEV-SNP quote (%s): %w", s.provider.ProviderName(), err)
	}
	parsed, err := ParseSNPReport(rawQuote.Report[:])
	if err != nil {
		return nil, nil, err
	}
	col, err := s.collateral.Resolve(ctx, parsed, rawQuote.CertTable)
	if err != nil {
		return nil, nil, err
	}

	// The verifier has AMD's root and intermediate built in and does not need them from here. A
	// bundle with a boot chain drops them to stay well below the size limit; others keep their format.
	askDER, arkDER := col.ASKDER, col.ARKDER
	var bootChain *BootChainEvidence
	if s.bootChain != nil {
		askDER, arkDER = nil, nil
		bootChain, err = s.bootChain.QuoteBootChain(ctx, ComputeQuoteQualifyingData(rawQuote.Report[:]))
		if err != nil {
			return nil, nil, fmt.Errorf("quote boot chain: %w", err)
		}
	}

	bundle := &AttestationBundle{
		SchemaVersion:    "trueopen.tee.attestation.v1",
		TEEType:          TEETypeAMDSEVSNP,
		TEETypeEnum:      TEETypeEnumAMDSEVSNP,
		ProductLine:      col.ProductLine,
		Provider:         rawQuote.Provider,
		IssuedAt:         s.now().UTC().Format(time.RFC3339),
		NonceHex:         hex.EncodeToString(nonce),
		ReportBase64:     base64.StdEncoding.EncodeToString(rawQuote.Report[:]),
		VCEKDERBase64:    base64.StdEncoding.EncodeToString(col.VCEKDER),
		ASKDERBase64:     base64.StdEncoding.EncodeToString(askDER),
		ARKDERBase64:     base64.StdEncoding.EncodeToString(arkDER),
		ChainID:          strings.TrimSpace(s.cfg.Chain.ChainID),
		BuilderAddress:   s.builderAddress,
		TLSPubKeyHash:    id.TLSPubKeyHashHex(),
		TLSSPKIDERBase64: base64.StdEncoding.EncodeToString(s.tlsPubKeySPKI),
		ServicePubKeyHex: hex.EncodeToString(servicePubKey),
		ServiceAddress:   serviceAddr,
		VRFPubKeyHex:     hex.EncodeToString(vrfPubKey),
		MeasurementHex:   hex.EncodeToString(parsed.Measurement[:]),
		ReportedTCB:      parsed.ReportedTCB,
		ReportedTCBParts: DecomposeTCB(parsed.ReportedTCB),
		BinarySHA256Hex:  hex.EncodeToString(s.binarySHA256[:]),
		SecurityPolicy:   s.policySnapshot,
		ReportDataHex:    hex.EncodeToString(parsed.ReportData[:]),
		Platform:         platformName(),
		BootChain:        bootChain,
	}

	rawJSON, err := json.Marshal(bundle)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal attestation bundle: %w", err)
	}
	if len(rawJSON) > MaxOnChainAttestationBytes {
		return nil, nil, fmt.Errorf("attestation bundle size %d exceeds %d-byte limit", len(rawJSON), MaxOnChainAttestationBytes)
	}
	return bundle, rawJSON, nil
}

func (s *Service) allowNonceChallenge() bool {
	s.rateMu.Lock()
	defer s.rateMu.Unlock()

	now := s.now()
	if elapsed := now.Sub(s.lastRefill).Seconds(); elapsed > 0 {
		s.tokens += elapsed * s.ratePerSec
		if s.tokens > s.burst {
			s.tokens = s.burst
		}
		s.lastRefill = now
	}
	if s.tokens < 1.0 {
		return false
	}
	s.tokens -= 1.0
	return true
}

// HashFileSHA256 streams path and computes its 32-byte SHA-256 digest.
func HashFileSHA256(path string) ([32]byte, error) {
	var out [32]byte
	f, err := os.Open(path)
	if err != nil {
		return out, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return out, err
	}
	copy(out[:], h.Sum(nil))
	return out, nil
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	body, _ := json.Marshal(map[string]string{"error": msg})
	_, _ = w.Write(body)
}
