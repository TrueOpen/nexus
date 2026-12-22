package tee

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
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
	Config         config.Config
	Provider       QuoteProvider
	Collateral     *CollateralResolver
	BuilderAddress string
	TLSPubKeySPKI  []byte
	ServicePubKey  []byte
	ServiceAddress string
	VRFPubKey      []byte
	// ExecutablePath overrides os.Executable() in unit tests; empty hashes os.Executable().
	ExecutablePath string
	Now            func() time.Time
	Log            *slog.Logger
}

type cachedStaticQuote struct {
	bundle *AttestationBundle
	raw    []byte
}

// Service serves cached static SEV-SNP attestations at 0 ms hot-path cost and rate-limited live
// ?nonce=<64-hex> challenge attestations on GET /v1/tee/attestation.
type Service struct {
	cfg             config.Config
	provider        QuoteProvider
	collateral      *CollateralResolver
	builderAddress  string
	tlsPubKeySPKI   []byte
	vrfPubKey       []byte
	binarySHA256    [32]byte
	policySnapshot  config.TEESecurityPolicySnapshot
	canonicalPolicy []byte
	now             func() time.Time
	log             *slog.Logger

	mu             sync.Mutex
	servicePubKey  []byte
	serviceAddress string
	staticQuote    atomic.Pointer[cachedStaticQuote]

	rateMu     sync.Mutex
	ratePerSec float64
	burst      float64
	tokens     float64
	lastRefill time.Time
}

// NewService initializes the attestation service, hashes the running nexus binary and canonical
// security policy, and pre-generates + self-verifies the initial static attestation bundle.
func NewService(ctx context.Context, deps ServiceDeps) (*Service, error) {
	if deps.Provider == nil {
		return nil, fmt.Errorf("tee service: QuoteProvider is required")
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
		var err error
		exePath, err = os.Executable()
		if err != nil {
			return nil, fmt.Errorf("tee service: resolve executable path: %w", err)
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
	rateInt, burstInt := deps.Config.TEE.EffectiveNonceRate()

	svc := &Service{
		cfg:             deps.Config,
		provider:        deps.Provider,
		collateral:      deps.Collateral,
		builderAddress:  strings.TrimSpace(deps.BuilderAddress),
		tlsPubKeySPKI:   append([]byte(nil), deps.TLSPubKeySPKI...),
		vrfPubKey:       append([]byte(nil), deps.VRFPubKey...),
		binarySHA256:    binHash,
		policySnapshot:  snap,
		canonicalPolicy: canonicalJSON,
		now:             nowFn,
		log:             log,
		servicePubKey:   append([]byte(nil), deps.ServicePubKey...),
		serviceAddress:  strings.TrimSpace(deps.ServiceAddress),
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

// RefreshStaticQuote generates and caches a new static (no-nonce) attestation bundle.
func (s *Service) RefreshStaticQuote(ctx context.Context) error {
	s.mu.Lock()
	svcPub := append([]byte(nil), s.servicePubKey...)
	svcAddr := s.serviceAddress
	s.mu.Unlock()

	bundle, raw, err := s.buildBundle(ctx, svcPub, svcAddr, nil)
	if err != nil {
		return err
	}
	s.staticQuote.Store(&cachedStaticQuote{bundle: bundle, raw: raw})
	s.log.Info("tee static SEV-SNP attestation cached",
		"provider", bundle.Provider,
		"product", bundle.ProductLine,
		"measurement", bundle.MeasurementHex,
		"tls_pubkey_hash", bundle.TLSPubKeyHash,
		"service_pubkey", bundle.ServicePubKeyHex,
		"bundle_bytes", len(raw))
	return nil
}

// UpdateServiceKey refreshes the cached static attestation when servicekey.Ring rotates to next_service_key.
func (s *Service) UpdateServiceKey(ctx context.Context, newServicePubKey []byte, newServiceAddr string) error {
	s.mu.Lock()
	s.servicePubKey = append([]byte(nil), newServicePubKey...)
	s.serviceAddress = strings.TrimSpace(newServiceAddr)
	s.mu.Unlock()
	return s.RefreshStaticQuote(ctx)
}

// StaticBundle returns the currently cached static AttestationBundle and its serialized JSON bytes.
func (s *Service) StaticBundle() (*AttestationBundle, []byte) {
	cur := s.staticQuote.Load()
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
			cur := s.staticQuote.Load()
			if cur == nil {
				writeJSONError(w, http.StatusServiceUnavailable, "tee attestation not initialized")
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
		s.mu.Unlock()

		reqCtx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		_, raw, err := s.buildBundle(reqCtx, svcPub, svcAddr, nonceBytes)
		if err != nil {
			s.log.Warn("tee live challenge quote failed", "err", err)
			writeJSONError(w, http.StatusInternalServerError, "failed to generate live SEV-SNP attestation quote")
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
	})
}

func (s *Service) buildBundle(ctx context.Context, servicePubKey []byte, serviceAddr string, nonce []byte) (*AttestationBundle, []byte, error) {
	id := IdentityBinding{
		TLSPubKeySPKI:  s.tlsPubKeySPKI,
		ServicePubKey:  servicePubKey,
		VRFPubKey:      s.vrfPubKey,
		ChainID:        s.cfg.Chain.ChainID,
		BuilderAddress: s.builderAddress,
	}
	reportData, err := ComputeReportData(id, s.binarySHA256, s.canonicalPolicy, nonce)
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
		ASKDERBase64:     base64.StdEncoding.EncodeToString(col.ASKDER),
		ARKDERBase64:     base64.StdEncoding.EncodeToString(col.ARKDER),
		ChainID:          strings.TrimSpace(s.cfg.Chain.ChainID),
		BuilderAddress:   s.builderAddress,
		TLSPubKeyHash:    id.TLSPubKeyHashHex(),
		TLSSPKIDERBase64: base64.StdEncoding.EncodeToString(s.tlsPubKeySPKI),
		ServicePubKeyHex: hex.EncodeToString(servicePubKey),
		ServiceAddress:   serviceAddr,
		VRFPubKeyHex:     hex.EncodeToString(s.vrfPubKey),
		MeasurementHex:   hex.EncodeToString(parsed.Measurement[:]),
		ReportedTCB:      parsed.ReportedTCB,
		ReportedTCBParts: DecomposeTCB(parsed.ReportedTCB),
		BinarySHA256Hex:  hex.EncodeToString(s.binarySHA256[:]),
		SecurityPolicy:   s.policySnapshot,
		ReportDataHex:    hex.EncodeToString(parsed.ReportData[:]),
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
