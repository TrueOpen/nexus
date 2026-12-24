package tee

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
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
	"fmt"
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

	"github.com/TrueOpen/wire/dispatch"
	voied25519 "github.com/oasisprotocol/curve25519-voi/primitives/ed25519"
	"github.com/oasisprotocol/curve25519-voi/primitives/ed25519/extra/ecvrf"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/signer"
)

func TestColdOperatorRegistrationProofsAndKeyPathResolution(t *testing.T) {
	root := t.TempDir()
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	ramDir := filepath.Join(realRoot, "ramfs")
	dataDir := filepath.Join(realRoot, "tmpfs-data")
	sealFile := filepath.Join(realRoot, "host-seal", "sealed_keys.bin")
	mountsFile := filepath.Join(realRoot, "mounts")

	mountsBody := fmt.Sprintf(
		"/dev/sda1 / ext4 rw 0 0\n"+
			"ramfs %s ramfs rw,mode=700 0 0\n"+
			"tmpfs %s tmpfs rw,mode=700 0 0\n",
		ramDir, dataDir,
	)
	if err := os.WriteFile(mountsFile, []byte(mountsBody), 0o600); err != nil {
		t.Fatal(err)
	}
	mountOpts := config.ProtectedMountOptions{MountsFile: mountsFile}

	coldOpSG, err := signer.NewFromBytes(bytes.Repeat([]byte{0x42}, 32), "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	coldOperatorAddr := coldOpSG.Address()

	cfg := makeHardenedTestConfig("trueopen-testnet-1")
	cfg.DataDir = dataDir
	cfg.TEE.KeyDir = filepath.Join(ramDir, "keys")
	cfg.TEE.CacheDir = filepath.Join(ramDir, "cache")
	cfg.TEE.SealFile = sealFile
	cfg.TEE.AutoGenerateKeys = true
	cfg.TEE.GenerateAccountKey = false
	cfg.Identity.KeystoreFile = ""
	cfg.Identity.KeystorePasswordFile = ""
	cfg.Identity.BuilderAddress = coldOperatorAddr
	cfg.Identity.PublicEndpoint = "https://builder.trueopen.example:8080"
	cfg.Ingress.TLS.CertFile = ""
	cfg.Ingress.TLS.KeyFile = ""

	sealer := fakeHardwareSealer{measurementSeed: 9}
	sum, err := BootstrapWithOptions(&cfg, nil, sealer, mountOpts)
	if err != nil {
		t.Fatalf("cold-operator Bootstrap failed: %v", err)
	}
	if sum.AccountPubKeyHex != "" {
		t.Fatalf("cold-operator mode unexpectedly generated in-TEE account key: %s", sum.AccountPubKeyHex)
	}
	if _, statErr := os.Lstat(filepath.Join(cfg.TEE.KeyDir, "account.keystore")); !os.IsNotExist(statErr) {
		t.Fatalf("expected no account.keystore in cold-operator mode, got err=%v", statErr)
	}
	if sum.BuilderAddress != coldOperatorAddr {
		t.Fatalf("BuilderAddress = %q, want %q", sum.BuilderAddress, coldOperatorAddr)
	}

	// 1. Cryptographically verify service_key_proof_hex against TRUEOPEN_SERVICE_REGISTRATION_V1 (nonce=1).
	svcPub, err := hex.DecodeString(sum.ServicePubKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	svcProof, err := hex.DecodeString(sum.ServiceKeyProofHex)
	if err != nil {
		t.Fatal(err)
	}
	regDigest, err := nodecontract.ServiceRegistrationBytes(
		"trueopen-testnet-1",
		sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER,
		coldOperatorAddr,
		svcPub,
		1,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatch.VerifyDigestSignature(svcPub, regDigest, svcProof); err != nil {
		t.Fatalf("service_key_proof_hex failed TRUEOPEN_SERVICE_REGISTRATION_V1 verification: %v", err)
	}

	// 2. Cryptographically verify next_service_key_proof_hex against TRUEOPEN_SERVICE_KEY_ROTATION_V1 (1 -> 2).
	nextPub, err := hex.DecodeString(sum.NextServicePubKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	nextProof, err := hex.DecodeString(sum.NextServiceKeyProofHex)
	if err != nil {
		t.Fatal(err)
	}
	rotDigest, err := nodecontract.ServiceKeyRotationBytes(
		"trueopen-testnet-1",
		sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER,
		coldOperatorAddr,
		nextPub,
		1,
		2,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatch.VerifyDigestSignature(nextPub, rotDigest, nextProof); err != nil {
		t.Fatalf("next_service_key_proof_hex failed TRUEOPEN_SERVICE_KEY_ROTATION_V1 verification: %v", err)
	}

	// 3. Cryptographically verify vrf_key_pop_hex against TRUEOPEN_VRF_KEY_POP_V1 (nonce=1).
	vrfPub, err := hex.DecodeString(sum.VRFPubKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	vrfPoP, err := hex.DecodeString(sum.VRFKeyPoPHex)
	if err != nil {
		t.Fatal(err)
	}
	vrfDigest, err := dispatchdraw.VRFKeyPoPDigest("trueopen-testnet-1", coldOperatorAddr, vrfPub, 1)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := ecvrf.Verify(voied25519.PublicKey(vrfPub), vrfPoP, vrfDigest[:]); !ok {
		t.Fatal("vrf_key_pop_hex failed ECVRF PoP verification")
	}
	if sum.RegisterBuilderPayload == nil || len(sum.RegisterBuilderPayload.Endpoints) != 3 || sum.RegisterVRFKeyPayload == nil || sum.RotateServiceKeyPayload == nil {
		t.Fatalf("incomplete unsigned registration payloads in summary: %+v", sum)
	}

	// 4. Simulate cold reboot (ramfs wiped) and resolve paths via ResolveExistingKeyPathsWithOptions.
	if err := WipeDirectorySecurely(cfg.TEE.KeyDir); err != nil {
		t.Fatal(err)
	}
	cliCfg := makeHardenedTestConfig("trueopen-testnet-1")
	cliCfg.DataDir = dataDir
	cliCfg.TEE.KeyDir = filepath.Join(ramDir, "keys")
	cliCfg.TEE.CacheDir = filepath.Join(ramDir, "cache")
	cliCfg.TEE.SealFile = sealFile
	cliCfg.TEE.GenerateAccountKey = false
	cliCfg.Identity.KeystoreFile = ""
	cliCfg.Identity.KeystorePasswordFile = ""
	cliCfg.Identity.ServiceKeystoreFile = ""
	cliCfg.Identity.VRFKeyFiles = nil
	cliCfg.Ingress.TLS.CertFile = ""
	cliCfg.Ingress.TLS.KeyFile = ""
	cliCfg.Identity.BuilderAddress = coldOperatorAddr

	hwSealed, _, err := ResolveExistingKeyPathsWithOptions(&cliCfg, nil, sealer, mountOpts)
	if err != nil {
		t.Fatalf("ResolveExistingKeyPathsWithOptions after reboot failed: %v", err)
	}
	if !hwSealed {
		t.Fatal("expected hwSealed=true")
	}
	if cliCfg.Identity.KeystoreFile != "" {
		t.Fatalf("expected empty KeystoreFile in cold-operator mode, got %q", cliCfg.Identity.KeystoreFile)
	}
	if cliCfg.Identity.ServiceKeystoreFile == "" || cliCfg.Identity.NextServiceKeystoreFile == "" ||
		len(cliCfg.Identity.VRFKeyFiles) != 1 || cliCfg.Ingress.TLS.CertFile == "" {
		t.Fatalf("expected hot key paths to be populated from unsealed tee.key_dir: %+v / %+v", cliCfg.Identity, cliCfg.Ingress.TLS)
	}
}

func TestSealedBundleSizeLimitsAndAtomic0600FilePermissions(t *testing.T) {
	tmpDir := t.TempDir()
	sealer := fakeHardwareSealer{measurementSeed: 3}

	// 1. Oversized seal_file on untrusted host disk must be rejected before full read / decryption.
	oversizedSeal := filepath.Join(tmpDir, "oversized.sealed")
	f, err := os.Create(oversizedSeal)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(MaxSealedBundleBytes + 4096); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	if err := unsealDirectoryFromHardware(oversizedSeal, filepath.Join(tmpDir, "out1"), sealer); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected oversized seal_file rejection, got %v", err)
	}

	// 2. Sealed bundle containing > MaxSealedBundleFiles entries must be rejected.
	hwKey, _ := sealer.DeriveSealingKey(DefaultSealingFieldSelect)
	aeadKey := deriveDomainAESKey(hwKey)
	block, _ := aes.NewCipher(aeadKey[:])
	gcm, _ := cipher.NewGCM(block)
	many := sealedKeyBundle{Files: make(map[string][]byte, MaxSealedBundleFiles+1)}
	for i := 0; i <= MaxSealedBundleFiles; i++ {
		many.Files[fmt.Sprintf("k_%03d.key", i)] = []byte("x")
	}
	plain, _ := json.Marshal(many)
	nonce := make([]byte, gcm.NonceSize())
	sealedMany := gcm.Seal(nonce, nonce, plain, []byte(sealedBundleMagicAAD))
	manyPath := filepath.Join(tmpDir, "many.sealed")
	if err := os.WriteFile(manyPath, sealedMany, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := unsealDirectoryFromHardware(manyPath, filepath.Join(tmpDir, "out2"), sealer); err == nil || !strings.Contains(err.Error(), "exceeding") {
		t.Fatalf("expected excessive file-count bundle rejection, got %v", err)
	}

	// 3. Stale 0644 .tmp file must NOT leak permissive mode into writeAtomic0600 output.
	target := filepath.Join(tmpDir, "secret.pass")
	staleTmp := target + ".tmp"
	if err := os.WriteFile(staleTmp, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(staleTmp, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeAtomic0600(target, []byte("fresh-secret")); err != nil {
		t.Fatalf("writeAtomic0600 failed: %v", err)
	}
	info, err := os.Lstat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("target file permissions = %04o, want 0600", info.Mode().Perm())
	}
}

type slowCountingQuoteProvider struct {
	inner QuoteProvider
	delay time.Duration
	calls atomic.Int32
}

func (p *slowCountingQuoteProvider) ProviderName() string { return p.inner.ProviderName() }

func (p *slowCountingQuoteProvider) GetSNPQuote(ctx context.Context, reportData [64]byte) (RawSNPQuote, error) {
	if err := ctx.Err(); err != nil {
		return RawSNPQuote{}, err
	}
	p.calls.Add(1)
	if p.delay > 0 {
		timer := time.NewTimer(p.delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return RawSNPQuote{}, ctx.Err()
		case <-timer.C:
		}
	}
	return p.inner.GetSNPQuote(ctx, reportData)
}

func TestStaticQuoteRefreshSingleflightAndQuoteGateContextCancellation(t *testing.T) {
	now := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)
	fix := newSyntheticSNPFixture(t, true)
	fallible := &fallibleQuoteProvider{inner: fix}
	slowProv := &slowCountingQuoteProvider{inner: fallible, delay: 75 * time.Millisecond}

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "nexus")
	_ = os.WriteFile(fakeBin, []byte("nexus-elf"), 0o755)
	tlsPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tlsSPKI, _ := x509.MarshalPKIXPublicKey(&tlsPriv.PublicKey)
	svcPub0 := append([]byte{0x02}, bytes.Repeat([]byte{0x11}, 32)...)
	svcPub1 := append([]byte{0x03}, bytes.Repeat([]byte{0x22}, 32)...)
	vrfPub, _, _ := ed25519.GenerateKey(rand.Reader)

	cfg := makeHardenedTestConfig("trueopen-testnet-1")
	cfg.TEE.CacheDir = filepath.Join(tmpDir, "cache")
	svc, err := NewService(context.Background(), ServiceDeps{
		Config: cfg, Provider: slowProv, Collateral: NewCollateralResolver(cfg.TEE, nil, fix.roots),
		BuilderAddress: "trueopen1sspzmuggm5j5afemjd8eexym30wt7vhknxnxdm",
		TLSPubKeySPKI:  tlsSPKI, ServicePubKey: svcPub0, ServiceAddress: "trueopen1svc0",
		VRFPubKey: vrfPub, ExecutablePath: fakeBin, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	// Put service into staticDirty=true state by rotating while fallible fails once, then restore provider.
	fallible.failNow.Store(true)
	_ = svc.UpdateServiceKey(context.Background(), svcPub1, "trueopen1svc1")
	slowProv.calls.Store(0)
	fallible.failNow.Store(false)

	// Fire 40 concurrent static (no-nonce) GET /v1/tee/attestation requests simultaneously.
	const concurrency = 40
	var wg sync.WaitGroup
	startGate := make(chan struct{})
	errs := make(chan error, concurrency)
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startGate
			rec := httptest.NewRecorder()
			svc.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, AttestationPath, nil))
			if rec.Code != http.StatusOK {
				errs <- fmt.Errorf("HTTP %d: %s", rec.Code, rec.Body.String())
				return
			}
			var b AttestationBundle
			if uErr := json.Unmarshal(rec.Body.Bytes(), &b); uErr != nil {
				errs <- uErr
				return
			}
			if !strings.EqualFold(b.ServicePubKeyHex, hex.EncodeToString(svcPub1)) {
				errs <- fmt.Errorf("unexpected ServicePubKeyHex %s", b.ServicePubKeyHex)
			}
		}()
	}
	close(startGate)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent static attestation request failed: %v", e)
	}
	if gotCalls := slowProv.calls.Load(); gotCalls != 1 {
		t.Fatalf("expected singleflight coalescing to issue exactly 1 hardware GetSNPQuote call across %d concurrent requests, got %d", concurrency, gotCalls)
	}

	// Verify pspQuoteGate honors context cancellation both while contended and during 25ms pacing.
	gate := newPSPQuoteGate()
	rel1, err := gate.acquire(context.Background(), 80*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	cancelCtx, cancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer cancel()
	if _, err := gate.acquire(cancelCtx, 80*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		rel1()
		t.Fatalf("expected context.DeadlineExceeded while waiting on held gate, got %v", err)
	}
	rel1() // sets lastCall = time.Now()

	// Immediate second acquire must wait on the pacing window and abort promptly if ctx cancels.
	paceCtx, paceCancel := context.WithTimeout(context.Background(), 15*time.Millisecond)
	defer paceCancel()
	if _, err := gate.acquire(paceCtx, 200*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded during PSP pacing sleep, got %v", err)
	}
}

func TestCRLTrailingGarbageRejectionAndHierarchicalIssuerScoping(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	arkPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	askPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	vcekPriv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)

	arkTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ARK-Milan", Organization: []string{"Advanced Micro Devices"}},
		NotBefore:    now.Add(-48 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
	}
	arkDER, err := x509.CreateCertificate(rand.Reader, arkTpl, arkTpl, &arkPriv.PublicKey, arkPriv)
	if err != nil {
		t.Fatal(err)
	}
	arkCert, _ := x509.ParseCertificate(arkDER)

	// Intermediate ASK WITH KeyUsageCRLSign enabled (serial = 20).
	askTpl := &x509.Certificate{
		SerialNumber: big.NewInt(20),
		Subject:      pkix.Name{CommonName: "SEV-Milan", Organization: []string{"Advanced Micro Devices"}},
		NotBefore:    now.Add(-48 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
	}
	askDER, err := x509.CreateCertificate(rand.Reader, askTpl, arkCert, &askPriv.PublicKey, arkPriv)
	if err != nil {
		t.Fatal(err)
	}
	askCert, _ := x509.ParseCertificate(askDER)

	chainPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: askDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: arkDER})...,
	)
	if _, err := ParseCertChainPEM("Milan", append(append([]byte(nil), chainPEM...), []byte("-----BEGIN CERTIFICATE-----\ncorrupted")...)); err == nil {
		t.Fatal("ParseCertChainPEM accepted trailing malformed PEM data")
	}
	roots, err := ParseCertChainPEM("Milan", chainPEM)
	if err != nil {
		t.Fatal(err)
	}

	var chipID [64]byte
	chipID[0] = 0x55
	var meas [48]byte
	meas[0] = 0xaa
	parts := TCBParts{BlSPL: 4, TeeSPL: 0, SnpSPL: 31, UcodeSPL: 225}
	reportedTCB, _ := ComposeTCB(parts)
	// issueTestVCEK issues VCEK with SerialNumber = 100.
	vcekDER := issueTestVCEK(t, askCert, askPriv, &vcekPriv.PublicKey, chipID, parts, now, true)
	vcekCert, _ := x509.ParseCertificate(vcekDER)
	_ = reportedTCB

	makeCRL := func(issuer *x509.Certificate, priv *rsa.PrivateKey, revokedSerials ...int64) []byte {
		entries := make([]x509.RevocationListEntry, 0, len(revokedSerials))
		for _, s := range revokedSerials {
			entries = append(entries, x509.RevocationListEntry{
				SerialNumber:   big.NewInt(s),
				RevocationTime: now.Add(-15 * time.Minute),
			})
		}
		der, cErr := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number:                    big.NewInt(1),
			ThisUpdate:                now.Add(-time.Hour),
			NextUpdate:                now.Add(24 * time.Hour),
			SignatureAlgorithm:        x509.SHA384WithRSAPSS,
			RevokedCertificateEntries: entries,
		}, issuer, priv)
		if cErr != nil {
			t.Fatal(cErr)
		}
		return der
	}

	arkCleanDER := makeCRL(arkCert, arkPriv)
	askCleanDER := makeCRL(askCert, askPriv)
	arkCleanPEM := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: arkCleanDER})
	askCleanPEM := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: askCleanDER})

	// 1. ParseCRLs must reject trailing non-PEM / malformed second CRL block and trailing DER bytes.
	if _, err := ParseCRLs(append(append([]byte(nil), arkCleanPEM...), []byte("CORRUPTED_TRAILING_CRL")...)); err == nil {
		t.Fatal("ParseCRLs silently discarded trailing non-PEM data")
	}
	if _, err := ParseCRLs(append(append([]byte(nil), arkCleanDER...), 0x30, 0x00)); err == nil {
		t.Fatal("ParseCRLs silently accepted trailing bytes after DER CRL")
	}

	// 2. Supplying ONLY an ASK CRL without an ARK root CRL must fail closed.
	if err := verifyOfflineCRLs(askCleanPEM, roots, vcekCert, now); err == nil || !strings.Contains(err.Error(), "ARK-issued root CRL") {
		t.Fatalf("expected missing ARK root CRL rejection, got %v", err)
	}

	// 3. When intermediate ASK carries KeyUsageCRLSign, supplying ONLY an ARK CRL must fail closed.
	if err := verifyOfflineCRLs(arkCleanPEM, roots, vcekCert, now); err == nil || !strings.Contains(err.Error(), "both ARK CRL and ASK CRL are required") {
		t.Fatalf("expected missing ASK leaf CRL rejection when ASK has KeyUsageCRLSign, got %v", err)
	}

	// 4. Supplying ARK CRL (revoking ASK serial 20) + clean ASK CRL must detect ASK revocation!
	arkRevokingASK := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: makeCRL(arkCert, arkPriv, 20)})
	if err := verifyOfflineCRLs(append(arkRevokingASK, askCleanPEM...), roots, vcekCert, now); err == nil || !strings.Contains(err.Error(), "intermediate ASK") {
		t.Fatalf("expected revoked ASK rejection, got %v", err)
	}

	// 5. Hierarchical serial-namespace isolation: serial 100 in ARK CRL (another intermediate CA)
	// must NOT false-positive against VCEK serial 100 when ASK CRL is clean; serial 100 in ASK CRL MUST reject VCEK.
	arkRevokingOtherIntermediate100 := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: makeCRL(arkCert, arkPriv, 100)})
	if err := verifyOfflineCRLs(append(arkRevokingOtherIntermediate100, askCleanPEM...), roots, vcekCert, now); err != nil {
		t.Fatalf("ARK CRL serial 100 falsely collided with ASK leaf VCEK serial namespace: %v", err)
	}
	askRevokingVCEK100 := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: makeCRL(askCert, askPriv, 100)})
	if err := verifyOfflineCRLs(append(arkCleanPEM, askRevokingVCEK100...), roots, vcekCert, now); err == nil || !strings.Contains(err.Error(), "VCEK leaf certificate") {
		t.Fatalf("expected revoked VCEK rejection from ASK CRL, got %v", err)
	}
}
