package tee

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type gatedSlowSNPProvider struct {
	base    *syntheticSNPFixture
	delay   time.Duration
	failOne atomic.Bool
	calls   atomic.Int32
}

func (p *gatedSlowSNPProvider) ProviderName() string { return p.base.ProviderName() }

func (p *gatedSlowSNPProvider) GetSNPQuote(ctx context.Context, reportData [64]byte) (RawSNPQuote, error) {
	p.calls.Add(1)
	if p.failOne.CompareAndSwap(true, false) {
		return RawSNPQuote{}, errors.New("transient hardware quote busy")
	}
	if p.delay > 0 {
		timer := time.NewTimer(p.delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return RawSNPQuote{}, ctx.Err()
		case <-timer.C:
		}
	}
	return p.base.GetSNPQuote(ctx, reportData)
}

func TestStaticQuoteRefreshCoalescesConcurrentDirtyWindowRequests(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	fix := newSyntheticSNPFixture(t, true)
	tmpDir := t.TempDir()
	vcekPath := filepath.Join(tmpDir, "vcek.der")
	if err := os.WriteFile(vcekPath, fix.vcekDER, 0o600); err != nil {
		t.Fatal(err)
	}
	fakeBinary := filepath.Join(tmpDir, "nexus-bin")
	if err := os.WriteFile(fakeBinary, []byte("deterministic-nexus-elf-v1"), 0o755); err != nil {
		t.Fatal(err)
	}

	cfg := makeHardenedTestConfig("trueopen-localnet-1")
	cfg.TEE.VCEKCertFile = vcekPath
	cfg.TEE.CacheDir = filepath.Join(tmpDir, "cache")

	tlsKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tlsSPKI, _ := x509.MarshalPKIXPublicKey(&tlsKey.PublicKey)
	svcPub1 := append([]byte{0x02}, bytes.Repeat([]byte{0x41}, 32)...)
	svcPub2 := append([]byte{0x03}, bytes.Repeat([]byte{0x52}, 32)...)
	vrfPub, _, _ := ed25519.GenerateKey(rand.Reader)

	prov := &gatedSlowSNPProvider{base: fix, delay: 35 * time.Millisecond}
	svc, err := NewService(context.Background(), ServiceDeps{
		Config:         cfg,
		Provider:       prov,
		Collateral:     NewCollateralResolver(cfg.TEE, nil, fix.roots),
		BuilderAddress: "trueopen1builder0000000000000000000000000000000",
		TLSPubKeySPKI:  tlsSPKI,
		ServicePubKey:  svcPub1,
		ServiceAddress: "trueopen1service1",
		VRFPubKey:      vrfPub,
		ExecutablePath: fakeBinary,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	// Force UpdateServiceKey to leave staticDirty=true by failing its immediate refresh once.
	prov.failOne.Store(true)
	if err := svc.UpdateServiceKey(context.Background(), svcPub2, "trueopen1service2"); err == nil {
		t.Fatal("expected transient refresh error to leave staticDirty window open")
	}

	// Reset counter right before 32 concurrent no-nonce GET requests hit the dirty window.
	prov.calls.Store(0)

	srv := httptest.NewServer(svc.Handler())
	defer srv.Close()

	const workers = 32
	startBarrier := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startBarrier
			resp, reqErr := http.Get(srv.URL + AttestationPath)
			if reqErr != nil {
				errs <- reqErr
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errs <- errors.New("unexpected status " + resp.Status)
				return
			}
			var b AttestationBundle
			if decErr := json.NewDecoder(resp.Body).Decode(&b); decErr != nil {
				errs <- decErr
				return
			}
			if !strings.EqualFold(b.ServicePubKeyHex, hex.EncodeToString(svcPub2)) {
				errs <- errors.New("unexpected service pubkey " + b.ServicePubKeyHex)
			}
		}()
	}
	close(startBarrier)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent static attestation request failed: %v", err)
	}
	if got := prov.calls.Load(); got != 1 {
		t.Fatalf("QuoteProvider.GetSNPQuote calls during 32-way dirty-window burst = %d, want 1", got)
	}
}

func TestPSPQuoteGateHonorsContextCancellationDuringPacing(t *testing.T) {
	gate := newPSPQuoteGate()
	release1, err := gate.acquire(context.Background(), 40*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	release1()

	shortCtx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := gate.acquire(shortCtx, 40*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded during pacing wait, got %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 40*time.Millisecond {
		t.Fatalf("cancelled acquire waited full pacing interval (%v)", elapsed)
	}
}

func TestPEMTrailingResidueAndOfflineCRLHierarchy(t *testing.T) {
	now := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)

	arkPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	askPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	vcekPriv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)

	makeChain := func(askCRLSign bool, askSerial, vcekSerial int64) (*AMDRootChain, *x509.Certificate, []byte, [48]byte, *syntheticSNPFixture) {
		arkTpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "ARK-Milan"},
			NotBefore:             now.Add(-24 * time.Hour),
			NotAfter:              now.Add(365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
			SignatureAlgorithm:    x509.SHA384WithRSAPSS,
		}
		arkDER, err := x509.CreateCertificate(rand.Reader, arkTpl, arkTpl, &arkPriv.PublicKey, arkPriv)
		if err != nil {
			t.Fatal(err)
		}
		arkCert, _ := x509.ParseCertificate(arkDER)

		askUsage := x509.KeyUsageCertSign
		if askCRLSign {
			askUsage |= x509.KeyUsageCRLSign
		}
		askTpl := &x509.Certificate{
			SerialNumber:          big.NewInt(askSerial),
			Subject:               pkix.Name{CommonName: "SEV-Milan"},
			NotBefore:             now.Add(-24 * time.Hour),
			NotAfter:              now.Add(365 * 24 * time.Hour),
			KeyUsage:              askUsage,
			BasicConstraintsValid: true,
			IsCA:                  true,
			SignatureAlgorithm:    x509.SHA384WithRSAPSS,
		}
		askDER, err := x509.CreateCertificate(rand.Reader, askTpl, arkCert, &askPriv.PublicKey, arkPriv)
		if err != nil {
			t.Fatal(err)
		}
		askCert, _ := x509.ParseCertificate(askDER)

		var chipID [64]byte
		chipID[0] = 0x99
		var measurement [48]byte
		measurement[0] = 0x77
		parts := TCBParts{BlSPL: 4, TeeSPL: 0, SnpSPL: 31, UcodeSPL: 225}
		tcbVal, _ := ComposeTCB(parts)

		vcekDER := issueTestVCEKWithSerial(t, askCert, askPriv, &vcekPriv.PublicKey, chipID, parts, now, vcekSerial)
		vcekCert, _ := x509.ParseCertificate(vcekDER)

		chainPEM := append(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: askDER}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: arkDER})...,
		)
		roots, err := ParseCertChainPEM("Milan", chainPEM)
		if err != nil {
			t.Fatal(err)
		}
		fix := &syntheticSNPFixture{
			roots:       roots,
			vcekPriv:    vcekPriv,
			vcekDER:     vcekDER,
			chipID:      chipID,
			measurement: measurement,
			reportedTCB: tcbVal,
			policy:      uint64(1) << PolicyReserved1Bit,
			vmpl:        0,
		}
		return roots, vcekCert, chainPEM, measurement, fix
	}

	rootsSplit, _, chainPEM, _, fixSplit := makeChain(true, 20, 30)

	t.Run("ParseCertChainPEM rejects trailing non-whitespace residue", func(t *testing.T) {
		corrupted := append(append([]byte(nil), chainPEM...), []byte("-----BEGIN CERTIFICATE-----\ntruncated")...)
		if _, err := ParseCertChainPEM("Milan", corrupted); err == nil || !strings.Contains(err.Error(), "trailing") {
			t.Fatalf("expected trailing non-PEM rejection, got %v", err)
		}
	})

	makeCRL := func(issuer *x509.Certificate, priv *rsa.PrivateKey, revokedSerials ...int64) []byte {
		entries := make([]x509.RevocationListEntry, 0, len(revokedSerials))
		for _, s := range revokedSerials {
			entries = append(entries, x509.RevocationListEntry{
				SerialNumber:   big.NewInt(s),
				RevocationTime: now.Add(-time.Hour),
			})
		}
		der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number:             big.NewInt(1),
			ThisUpdate:         now.Add(-time.Hour),
			NextUpdate:         now.Add(24 * time.Hour),
			RevokedCertificateEntries: entries,
			SignatureAlgorithm: x509.SHA384WithRSAPSS,
		}, issuer, priv)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der})
	}

	arkCleanCRL := makeCRL(rootsSplit.ARK, arkPriv)
	askCleanCRL := makeCRL(rootsSplit.ASK, askPriv)

	t.Run("ParseCRLs rejects trailing non-whitespace residue", func(t *testing.T) {
		corrupted := append(append([]byte(nil), arkCleanCRL...), []byte("GARBAGE_BYTES")...)
		if _, err := ParseCRLs(corrupted); err == nil || !strings.Contains(err.Error(), "trailing") {
			t.Fatalf("expected trailing non-PEM CRL rejection, got %v", err)
		}
	})

	// Build a valid bundle under fixSplit for offline CRL verification matrix.
	tmpDir := t.TempDir()
	vcekPath := filepath.Join(tmpDir, "vcek.der")
	_ = os.WriteFile(vcekPath, fixSplit.vcekDER, 0o600)
	fakeBin := filepath.Join(tmpDir, "nexus")
	_ = os.WriteFile(fakeBin, []byte("nexus-elf"), 0o755)
	cfg := makeHardenedTestConfig("trueopen-localnet-1")
	cfg.TEE.VCEKCertFile = vcekPath
	cfg.TEE.CacheDir = filepath.Join(tmpDir, "cache")
	tlsKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tlsSPKI, _ := x509.MarshalPKIXPublicKey(&tlsKey.PublicKey)
	svcPub := append([]byte{0x02}, bytes.Repeat([]byte{0x11}, 32)...)
	vrfPub, _, _ := ed25519.GenerateKey(rand.Reader)

	svc, err := NewService(context.Background(), ServiceDeps{
		Config:         cfg,
		Provider:       fixSplit,
		Collateral:     NewCollateralResolver(cfg.TEE, nil, rootsSplit),
		BuilderAddress: "trueopen1builder",
		TLSPubKeySPKI:  tlsSPKI,
		ServicePubKey:  svcPub,
		VRFPubKey:      vrfPub,
		ExecutablePath: fakeBin,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()
	bundle, _ := svc.StaticBundle()

	joinCRLs := func(pems ...[]byte) []byte {
		var joined []byte
		for _, p := range pems {
			joined = append(joined, p...)
		}
		return joined
	}

	t.Run("ASK-only CRL without ARK root CRL is rejected", func(t *testing.T) {
		exp := ExpectedPolicy{
			TrustedRootChain: rootsSplit,
			CRLBytes:         joinCRLs(askCleanCRL),
			VerifyAt:         now,
		}
		if _, err := VerifyAttestationBundle(bundle, exp); err == nil || !strings.Contains(err.Error(), "ARK") {
			t.Fatalf("expected missing ARK root CRL failure, got %v", err)
		}
	})

	t.Run("ARK-only CRL when ASK has KeyUsageCRLSign is rejected", func(t *testing.T) {
		exp := ExpectedPolicy{
			TrustedRootChain: rootsSplit,
			CRLBytes:         joinCRLs(arkCleanCRL),
			VerifyAt:         now,
		}
		if _, err := VerifyAttestationBundle(bundle, exp); err == nil || !strings.Contains(err.Error(), "ASK") {
			t.Fatalf("expected missing ASK CRL failure, got %v", err)
		}
	})

	t.Run("Split ARK+ASK CRLs scope serial checks strictly by issuer", func(t *testing.T) {
		// Serial 30 (VCEK's serial) revoked on ARK CRL (not ASK's serial 20) + clean ASK CRL -> must PASS,
		// whereas serial 20 on ARK CRL revokes ASK, and serial 30 on ASK CRL revokes VCEK.
		arkWith30 := makeCRL(rootsSplit.ARK, arkPriv, 30)
		expPass := ExpectedPolicy{
			TrustedRootChain: rootsSplit,
			CRLBytes:         joinCRLs(arkWith30, askCleanCRL),
			VerifyAt:         now,
		}
		if _, err := VerifyAttestationBundle(bundle, expPass); err != nil {
			t.Fatalf("expected split CRL issuer domain isolation to pass, got %v", err)
		}

		arkRevokeASK := makeCRL(rootsSplit.ARK, arkPriv, 20)
		expASKRevoked := ExpectedPolicy{
			TrustedRootChain: rootsSplit,
			CRLBytes:         joinCRLs(arkRevokeASK, askCleanCRL),
			VerifyAt:         now,
		}
		if _, err := VerifyAttestationBundle(bundle, expASKRevoked); err == nil || !strings.Contains(err.Error(), "ASK") {
			t.Fatalf("expected ASK revocation failure, got %v", err)
		}

		askRevokeVCEK := makeCRL(rootsSplit.ASK, askPriv, 30)
		expVCEKRevoked := ExpectedPolicy{
			TrustedRootChain: rootsSplit,
			CRLBytes:         joinCRLs(arkCleanCRL, askRevokeVCEK),
			VerifyAt:         now,
		}
		if _, err := VerifyAttestationBundle(bundle, expVCEKRevoked); err == nil || !strings.Contains(err.Error(), "VCEK") {
			t.Fatalf("expected VCEK revocation failure, got %v", err)
		}
	})

	t.Run("Unified ARK CRL mode (ASK without KeyUsageCRLSign) checks both ASK and VCEK", func(t *testing.T) {
		rootsUnified, _, _, _, fixUnified := makeChain(false, 200, 300)
		uVCEKPath := filepath.Join(tmpDir, "vcek-unified.der")
		_ = os.WriteFile(uVCEKPath, fixUnified.vcekDER, 0o600)
		uCfg := cfg
		uCfg.TEE.VCEKCertFile = uVCEKPath
		uCfg.TEE.CacheDir = filepath.Join(tmpDir, "cache-unified")
		uSvc, uErr := NewService(context.Background(), ServiceDeps{
			Config:         uCfg,
			Provider:       fixUnified,
			Collateral:     NewCollateralResolver(uCfg.TEE, nil, rootsUnified),
			BuilderAddress: "trueopen1builder",
			TLSPubKeySPKI:  tlsSPKI,
			ServicePubKey:  svcPub,
			VRFPubKey:      vrfPub,
			ExecutablePath: fakeBin,
			Now:            func() time.Time { return now },
		})
		if uErr != nil {
			t.Fatal(uErr)
		}
		defer uSvc.Stop()
		uBundle, _ := uSvc.StaticBundle()

		uClean := makeCRL(rootsUnified.ARK, arkPriv)
		if _, err := VerifyAttestationBundle(uBundle, ExpectedPolicy{
			TrustedRootChain: rootsUnified,
			CRLBytes:         joinCRLs(uClean),
			VerifyAt:         now,
		}); err != nil {
			t.Fatalf("unified ARK CRL clean check failed: %v", err)
		}

		uRevokeVCEK := makeCRL(rootsUnified.ARK, arkPriv, 300)
		if _, err := VerifyAttestationBundle(uBundle, ExpectedPolicy{
			TrustedRootChain: rootsUnified,
			CRLBytes:         joinCRLs(uRevokeVCEK),
			VerifyAt:         now,
		}); err == nil || !strings.Contains(err.Error(), "VCEK") {
			t.Fatalf("expected unified ARK CRL VCEK revocation failure, got %v", err)
		}
	})
}

func issueTestVCEKWithSerial(
	t *testing.T,
	askCert *x509.Certificate,
	askPriv *rsa.PrivateKey,
	vcekPub *ecdsa.PublicKey,
	chipID [64]byte,
	tcb TCBParts,
	now time.Time,
	serial int64,
) []byte {
	t.Helper()
	der := issueTestVCEK(t, askCert, askPriv, vcekPub, chipID, tcb, now, true)
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:       big.NewInt(serial),
		Subject:            parsed.Subject,
		NotBefore:          parsed.NotBefore,
		NotAfter:           parsed.NotAfter,
		KeyUsage:           parsed.KeyUsage,
		SignatureAlgorithm: parsed.SignatureAlgorithm,
		ExtraExtensions:    parsed.Extensions,
	}
	outDER, err := x509.CreateCertificate(rand.Reader, tpl, askCert, vcekPub, askPriv)
	if err != nil {
		t.Fatal(err)
	}
	return outDER
}
