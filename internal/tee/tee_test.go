package tee

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/config"
)

// TestOfficialEmbeddedAMDRootChains verifies that both official AMD Milan and Genoa ARK->ASK PEM
// bundles embedded in Nexus parse and pass RSASSA-PSS SHA-384 cryptographic verification offline.
func TestOfficialEmbeddedAMDRootChains(t *testing.T) {
	for _, prod := range []string{"Milan", "Genoa"} {
		chain, err := OfficialAMDRootChain(prod)
		if err != nil {
			t.Fatalf("OfficialAMDRootChain(%s) failed: %v", prod, err)
		}
		if chain.ARK == nil || chain.ASK == nil {
			t.Fatalf("OfficialAMDRootChain(%s) returned nil cert", prod)
		}
		if !strings.Contains(chain.ARK.Subject.CommonName, prod) {
			t.Fatalf("ARK CN = %q, want %s", chain.ARK.Subject.CommonName, prod)
		}
	}
}

type syntheticSNPFixture struct {
	roots       *AMDRootChain
	vcekPriv    *ecdsa.PrivateKey
	vcekDER     []byte
	chipID      [64]byte
	measurement [48]byte
	reportedTCB uint64
	policy      uint64
	vmpl        uint32
}

func newSyntheticSNPFixture(t *testing.T, rawUntaggedHWID bool) *syntheticSNPFixture {
	t.Helper()
	now := time.Date(2026, 12, 22, 8, 0, 0, 0, time.UTC)

	arkPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	askPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	vcekPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	arkTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ARK-Milan", Organization: []string{"Advanced Micro Devices"}},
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
	arkCert, err := x509.ParseCertificate(arkDER)
	if err != nil {
		t.Fatal(err)
	}

	askTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "SEV-Milan", Organization: []string{"Advanced Micro Devices"}},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.SHA384WithRSAPSS,
	}
	askDER, err := x509.CreateCertificate(rand.Reader, askTpl, arkCert, &askPriv.PublicKey, arkPriv)
	if err != nil {
		t.Fatal(err)
	}
	askCert, err := x509.ParseCertificate(askDER)
	if err != nil {
		t.Fatal(err)
	}

	var chipID [64]byte
	for i := range chipID {
		chipID[i] = byte(0xA0 + (i % 37))
	}
	var measurement [48]byte
	for i := range measurement {
		measurement[i] = byte(0x10 + i)
	}
	tcbParts := TCBParts{BlSPL: 3, TeeSPL: 0, SnpSPL: 22, UcodeSPL: 209}
	reportedTCB, err := ComposeTCB(tcbParts)
	if err != nil {
		t.Fatal(err)
	}

	vcekDER := issueTestVCEK(t, askCert, askPriv, &vcekPriv.PublicKey, chipID, tcbParts, now, rawUntaggedHWID)

	chainPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: askDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: arkDER})...,
	)
	roots, err := ParseCertChainPEM("Milan", chainPEM)
	if err != nil {
		t.Fatal(err)
	}

	return &syntheticSNPFixture{
		roots:       roots,
		vcekPriv:    vcekPriv,
		vcekDER:     vcekDER,
		chipID:      chipID,
		measurement: measurement,
		reportedTCB: reportedTCB,
		policy:      (uint64(1) << PolicyReserved1Bit) | (uint64(1) << PolicySMTBit), // DEBUG=0, MIGRATE_MA=0
		vmpl:        0,
	}
}

func issueTestVCEK(
	t *testing.T,
	askCert *x509.Certificate,
	askPriv *rsa.PrivateKey,
	pub *ecdsa.PublicKey,
	chipID [64]byte,
	parts TCBParts,
	now time.Time,
	rawUntaggedHWID bool,
) []byte {
	t.Helper()
	mustInt := func(v uint8) []byte {
		b, err := asn1.Marshal(int(v))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	prodBytes, err := asn1.MarshalWithParams("Milan-B0", "ia5")
	if err != nil {
		t.Fatal(err)
	}
	var hwidVal []byte
	if rawUntaggedHWID {
		// Real AMD KDS quirk: raw 64 bytes without ASN.1 OCTET STRING tag.
		hwidVal = append([]byte(nil), chipID[:]...)
	} else {
		hwidVal, err = asn1.Marshal(chipID[:])
		if err != nil {
			t.Fatal(err)
		}
	}

	tpl := &x509.Certificate{
		SerialNumber:       big.NewInt(100),
		Subject:            pkix.Name{CommonName: "SEV-VCEK", Organization: []string{"Advanced Micro Devices"}},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(30 * 24 * time.Hour),
		KeyUsage:           x509.KeyUsageDigitalSignature,
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
		ExtraExtensions: []pkix.Extension{
			{Id: OIDStructVersion, Value: mustInt(1)},
			{Id: OIDProductName, Value: prodBytes},
			{Id: OIDBlSPL, Value: mustInt(parts.BlSPL)},
			{Id: OIDTeeSPL, Value: mustInt(parts.TeeSPL)},
			{Id: OIDSnpSPL, Value: mustInt(parts.SnpSPL)},
			{Id: OIDSPL4, Value: mustInt(parts.SPL4)},
			{Id: OIDSPL5, Value: mustInt(parts.SPL5)},
			{Id: OIDSPL6, Value: mustInt(parts.SPL6)},
			{Id: OIDSPL7, Value: mustInt(parts.SPL7)},
			{Id: OIDUcodeSPL, Value: mustInt(parts.UcodeSPL)},
			{Id: OIDHWID, Value: hwidVal},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, askCert, pub, askPriv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func (f *syntheticSNPFixture) ProviderName() string { return "synthetic-sev-guest" }

func (f *syntheticSNPFixture) GetSNPQuote(_ context.Context, reportData [64]byte) (RawSNPQuote, error) {
	var raw [SNPReportSize]byte
	binary.LittleEndian.PutUint32(raw[0x00:0x04], 3) // Report v3
	binary.LittleEndian.PutUint32(raw[0x04:0x08], 1) // GuestSVN
	binary.LittleEndian.PutUint64(raw[0x08:0x10], f.policy)
	binary.LittleEndian.PutUint32(raw[0x30:0x34], f.vmpl)
	binary.LittleEndian.PutUint32(raw[0x34:0x38], SignAlgoECDSAP384SHA384)
	binary.LittleEndian.PutUint64(raw[0x38:0x40], f.reportedTCB)
	binary.LittleEndian.PutUint64(raw[0x40:0x48], 0x3) // SMT + TSME
	binary.LittleEndian.PutUint32(raw[0x48:0x4C], 0)   // VCEK, MaskChipKey=0
	copy(raw[0x50:0x90], reportData[:])
	copy(raw[0x90:0xC0], f.measurement[:])
	binary.LittleEndian.PutUint64(raw[0x180:0x188], f.reportedTCB)
	raw[0x188] = 0x19 // Family 19h (Milan)
	raw[0x189] = 0x01 // Model 01h
	raw[0x18A] = 0x01 // Stepping B1
	copy(raw[0x1A0:0x1E0], f.chipID[:])
	binary.LittleEndian.PutUint64(raw[0x1E0:0x1E8], f.reportedTCB)
	binary.LittleEndian.PutUint64(raw[0x1F0:0x1F8], f.reportedTCB)

	digest := sha512.Sum384(raw[:SNPSignedBodySize])
	rSig, sSig, err := ecdsa.Sign(rand.Reader, f.vcekPriv, digest[:])
	if err != nil {
		return RawSNPQuote{}, err
	}
	if err := EncodeECDSAP384SignatureToSNP(raw[:], rSig, sSig); err != nil {
		return RawSNPQuote{}, err
	}

	// Build GHCB cert_table carrying VCEK in mixed-endian EFI GUID format.
	const hdrBytes = 2 * 24
	certTable := make([]byte, hdrBytes+len(f.vcekDER))
	copy(certTable[0:16], guidVCEKEFI[:])
	binary.LittleEndian.PutUint32(certTable[16:20], uint32(hdrBytes))
	binary.LittleEndian.PutUint32(certTable[20:24], uint32(len(f.vcekDER)))
	copy(certTable[hdrBytes:], f.vcekDER)

	return RawSNPQuote{
		Report:    raw,
		CertTable: certTable,
		Provider:  f.ProviderName(),
	}, nil
}

func makeHardenedTestConfig(chainID string) config.Config {
	cfg := config.Load()
	cfg.Security.Mode = config.SecurityProduction
	cfg.TEE.Enabled = true
	cfg.TEE.AutoGenerateKeys = true
	cfg.TEE.SealFile = "/var/lib/trueopen-tee/sealed_keys.bin"
	cfg.TEE.CacheDir = ""
	cfg.Chain.ChainID = chainID
	cfg.Chain.GRPCAddr = "https://node.trueopen.example:9090"
	cfg.Ingress.TLS.Enabled = true
	cfg.Identity.PublicEndpoint = "https://tee-builder.trueopen.example:8080"
	cfg.Identity.KeystoreFile = "/mnt/ramfs/account.ks"
	cfg.Identity.KeystorePasswordFile = "/mnt/ramfs/account.pw"
	cfg.Log.Level = "info"
	return cfg
}

func TestSEVSNPAttestationEndToEndAndAllTamperRejections(t *testing.T) {
	now := time.Date(2026, 12, 22, 8, 30, 0, 0, time.UTC)
	fix := newSyntheticSNPFixture(t, true) // tests AMD KDS raw 64-byte untagged HWID too!

	tmpDir := t.TempDir()
	fakeBinary := filepath.Join(tmpDir, "nexus-fake-bin")
	if err := os.WriteFile(fakeBinary, []byte("reproducible-nexus-elf-v1-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	binHash, err := HashFileSHA256(fakeBinary)
	if err != nil {
		t.Fatal(err)
	}

	// Prepare realistic Builder keys (ECDSA P-256 TLS SPKI, 33B secp256k1 service key, 32B Ed25519 VRF key).
	tlsPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tlsSPKI, err := x509.MarshalPKIXPublicKey(&tlsPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsHash := sha256.Sum256(tlsSPKI)
	tlsHashHex := hex.EncodeToString(tlsHash[:])

	servicePub := append([]byte{0x02}, bytes.Repeat([]byte{0x5a}, 32)...)
	vrfPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const chainID = "trueopen-testnet-1"
	const builderAddr = "trueopen1sspzmuggm5j5afemjd8eexym30wt7vhknxnxdm"

	cfg := makeHardenedTestConfig(chainID)
	cfg.TEE.CacheDir = filepath.Join(tmpDir, "cache")
	colResolver := NewCollateralResolver(cfg.TEE, nil, fix.roots)

	svc, err := NewService(context.Background(), ServiceDeps{
		Config:         cfg,
		Provider:       fix,
		Collateral:     colResolver,
		BuilderAddress: builderAddr,
		TLSPubKeySPKI:  tlsSPKI,
		ServicePubKey:  servicePub,
		ServiceAddress: builderAddr,
		VRFPubKey:      vrfPub,
		ExecutablePath: fakeBinary,
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	// 1. Verify GET /v1/tee/attestation static quote (< 16 KiB) passes 100% offline verification.
	srv := httptest.NewServer(svc.Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + AttestationPath)
	if err != nil {
		t.Fatal(err)
	}
	rawBody, err := os.ReadFile("/dev/null")
	_ = rawBody
	var staticBuf bytes.Buffer
	if _, err := staticBuf.ReadFrom(resp.Body); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET static attestation HTTP %d: %s", resp.StatusCode, staticBuf.String())
	}
	if staticBuf.Len() >= MaxOnChainAttestationBytes {
		t.Fatalf("attestation payload %d bytes exceeds %d-byte limit", staticBuf.Len(), MaxOnChainAttestationBytes)
	}

	var baseBundle AttestationBundle
	if err := json.Unmarshal(staticBuf.Bytes(), &baseBundle); err != nil {
		t.Fatal(err)
	}

	baseExpected := ExpectedPolicy{
		ChainID:          chainID,
		BuilderAddress:   builderAddr,
		TLSPubKeyHashHex: tlsHashHex,
		ServicePubKeyHex: hex.EncodeToString(servicePub),
		VRFPubKeyHex:     hex.EncodeToString(vrfPub),
		MeasurementHex:   hex.EncodeToString(fix.measurement[:]),
		BinarySHA256Hex:  hex.EncodeToString(binHash[:]),
		LivePeerTLSSPKI:  tlsSPKI,
		TrustedRootChain: fix.roots,
		VerifyAt:         now,
	}

	res, err := VerifyAttestationBundle(&baseBundle, baseExpected)
	if err != nil {
		t.Fatalf("valid static attestation failed offline verification: %v", err)
	}
	if res.DebugEnabled || res.VMPL != 0 || res.TLSPubKeyHash != tlsHashHex {
		t.Fatalf("unexpected verification summary: %+v", res)
	}

	// 2. Verify live ?nonce=<64-hex> challenge mode passes with exact nonce and rejects wrong nonce.
	challengeNonce := strings.Repeat("ab", 32)
	cResp, err := http.Get(srv.URL + AttestationPath + "?nonce=" + challengeNonce)
	if err != nil {
		t.Fatal(err)
	}
	var cBuf bytes.Buffer
	_, _ = cBuf.ReadFrom(cResp.Body)
	_ = cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("GET nonce attestation HTTP %d: %s", cResp.StatusCode, cBuf.String())
	}
	var nonceBundle AttestationBundle
	if err := json.Unmarshal(cBuf.Bytes(), &nonceBundle); err != nil {
		t.Fatal(err)
	}
	nonceExpected := baseExpected
	nonceExpected.ExpectedNonceHex = challengeNonce
	if _, err := VerifyAttestationBundle(&nonceBundle, nonceExpected); err != nil {
		t.Fatalf("valid dynamic nonce attestation failed: %v", err)
	}

	// 3. Exhaustive Negative Tamper Suite (HANDOFF §2 Phase 2: "改一个字节的镜像或换一把密钥，验证失败").
	cloneBundle := func() AttestationBundle {
		var c AttestationBundle
		_ = json.Unmarshal(staticBuf.Bytes(), &c)
		return c
	}

	t.Run("tamper 1 byte of launch MEASUREMENT fails", func(t *testing.T) {
		b := cloneBundle()
		exp := baseExpected
		mutMeas := fix.measurement
		mutMeas[47] ^= 0x01
		exp.MeasurementHex = hex.EncodeToString(mutMeas[:])
		if _, err := VerifyAttestationBundle(&b, exp); err == nil || !strings.Contains(err.Error(), "MEASUREMENT mismatch") {
			t.Fatalf("expected MEASUREMENT mismatch failure, got %v", err)
		}
	})

	t.Run("tamper 1 byte of nexus binary SHA-256 fails", func(t *testing.T) {
		b := cloneBundle()
		exp := baseExpected
		mutBin := binHash
		mutBin[0] ^= 0x01
		exp.BinarySHA256Hex = hex.EncodeToString(mutBin[:])
		if _, err := VerifyAttestationBundle(&b, exp); err == nil || !strings.Contains(err.Error(), "binary SHA-256 mismatch") {
			t.Fatalf("expected binary hash mismatch failure, got %v", err)
		}
	})

	t.Run("swap service_pubkey fails", func(t *testing.T) {
		b := cloneBundle()
		exp := baseExpected
		otherSvc := append([]byte{0x03}, bytes.Repeat([]byte{0x77}, 32)...)
		exp.ServicePubKeyHex = hex.EncodeToString(otherSvc)
		if _, err := VerifyAttestationBundle(&b, exp); err == nil || !strings.Contains(err.Error(), "service_pubkey") {
			t.Fatalf("expected service_pubkey mismatch failure, got %v", err)
		}
	})

	t.Run("swap vrf_pubkey fails", func(t *testing.T) {
		b := cloneBundle()
		exp := baseExpected
		otherVRF, _, _ := ed25519.GenerateKey(rand.Reader)
		exp.VRFPubKeyHex = hex.EncodeToString(otherVRF)
		if _, err := VerifyAttestationBundle(&b, exp); err == nil || !strings.Contains(err.Error(), "vrf_pubkey") {
			t.Fatalf("expected vrf_pubkey mismatch failure, got %v", err)
		}
	})

	t.Run("MITM TLS peer certificate mismatch fails", func(t *testing.T) {
		b := cloneBundle()
		exp := baseExpected
		mitmKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		mitmSPKI, _ := x509.MarshalPKIXPublicKey(&mitmKey.PublicKey)
		exp.LivePeerTLSSPKI = mitmSPKI
		if _, err := VerifyAttestationBundle(&b, exp); err == nil || !strings.Contains(err.Error(), "live HTTPS peer TLS") {
			t.Fatalf("expected live TLS peer mismatch failure, got %v", err)
		}
	})

	t.Run("tamper security policy in JSON fails REPORT_DATA[32:64]", func(t *testing.T) {
		b := cloneBundle()
		b.SecurityPolicy.OutputPlaintextTTLSeconds = 999999
		if _, err := VerifyAttestationBundle(&b, baseExpected); err == nil || !strings.Contains(err.Error(), "REPORT_DATA[32:64]") {
			t.Fatalf("expected REPORT_DATA[32:64] binding failure, got %v", err)
		}
	})

	t.Run("tamper 1 bit of raw SNP report fails ECDSA-P384 hardware signature", func(t *testing.T) {
		b := cloneBundle()
		raw, _ := base64.StdEncoding.DecodeString(b.ReportBase64)
		raw[0x04] ^= 0x01 // mutate GuestSVN without VCEK private key
		b.ReportBase64 = base64.StdEncoding.EncodeToString(raw)
		if _, err := VerifyAttestationBundle(&b, baseExpected); err == nil || !strings.Contains(err.Error(), "signature verification FAILED") {
			t.Fatalf("expected ECDSA-P384 signature failure, got %v", err)
		}
	})

	t.Run("guest POLICY.DEBUG enabled is unconditionally rejected even when validly signed", func(t *testing.T) {
		debugFix := newSyntheticSNPFixture(t, true)
		debugFix.policy |= uint64(1) << PolicyDebugBit
		debugSvc, err := NewService(context.Background(), ServiceDeps{
			Config:         cfg,
			Provider:       debugFix,
			Collateral:     NewCollateralResolver(cfg.TEE, nil, debugFix.roots),
			BuilderAddress: builderAddr,
			TLSPubKeySPKI:  tlsSPKI,
			ServicePubKey:  servicePub,
			VRFPubKey:      vrfPub,
			ExecutablePath: fakeBinary,
			Now:            func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		debugBundle, _ := debugSvc.StaticBundle()
		exp := baseExpected
		exp.TrustedRootChain = debugFix.roots
		exp.MeasurementHex = hex.EncodeToString(debugFix.measurement[:])
		if _, err := VerifyAttestationBundle(debugBundle, exp); err == nil || !strings.Contains(err.Error(), "POLICY.DEBUG") {
			t.Fatalf("expected POLICY.DEBUG rejection, got %v", err)
		}
	})

	t.Run("forged untrusted root CA is rejected", func(t *testing.T) {
		rogueFix := newSyntheticSNPFixture(t, true)
		b := cloneBundle()
		// Verify bundle signed by fix.roots against rogueFix.roots (simulating rogue CA vs pinned AMD ARK).
		exp := baseExpected
		exp.TrustedRootChain = rogueFix.roots
		if _, err := VerifyAttestationBundle(&b, exp); err == nil || !strings.Contains(err.Error(), "ARK") {
			t.Fatalf("expected untrusted ARK rejection, got %v", err)
		}
	})

	t.Run("wrong challenge nonce fails", func(t *testing.T) {
		exp := baseExpected
		exp.ExpectedNonceHex = strings.Repeat("cd", 32)
		if _, err := VerifyAttestationBundle(&nonceBundle, exp); err == nil || !strings.Contains(err.Error(), "challenge nonce") {
			t.Fatalf("expected challenge nonce failure, got %v", err)
		}
	})
}

type fakeHardwareSealer struct {
	measurementSeed byte
}

func (f fakeHardwareSealer) DeriveSealingKey(fieldSelect uint64) ([32]byte, error) {
	return sha256.Sum256([]byte(fmt.Sprintf("psp-vcek-key:select=%d:meas=%d", fieldSelect, f.measurementSeed))), nil
}

func TestBootstrapProtectedStorageKeyGenAndHardwareSealing(t *testing.T) {
	root := t.TempDir()
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	ramDir := filepath.Join(realRoot, "ramfs")
	cryptDataDir := filepath.Join(realRoot, "crypt-data")
	unprotectedDir := filepath.Join(realRoot, "host-ext4")
	sealFile := filepath.Join(realRoot, "host-seal", "keys.sealed")

	sysfsDir := filepath.Join(realRoot, "sys")
	if err := os.MkdirAll(filepath.Join(sysfsDir, "dev", "block", "253:0", "dm"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysfsDir, "dev", "block", "253:0", "dm", "uuid"), []byte("CRYPT-PLAIN-nexus_ephemeral\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	mountsFile := filepath.Join(realRoot, "mounts")
	mountsBody := fmt.Sprintf(
		"/dev/sda1 / ext4 rw,relatime 0 0\n"+
			"ramfs %s ramfs rw,nosuid,nodev,mode=700 0 0\n"+
			"/dev/mapper/nexus_ephemeral %s ext4 rw,noatime 0 0\n"+
			"/dev/sda2 %s ext4 rw,relatime 0 0\n",
		ramDir, cryptDataDir, unprotectedDir,
	)
	if err := os.WriteFile(mountsFile, []byte(mountsBody), 0o600); err != nil {
		t.Fatal(err)
	}
	mountOpts := config.ProtectedMountOptions{
		MountsFile: mountsFile,
		SysfsRoot:  sysfsDir,
		ResolveBlockDev: func(dev string) (uint32, uint32, error) {
			if dev == "/dev/mapper/nexus_ephemeral" {
				return 253, 0, nil
			}
			return 0, 0, fmt.Errorf("unexpected block device %s", dev)
		},
	}

	// 1. Unprotected ext4 data_dir MUST be rejected in TEE mode.
	badCfg := makeHardenedTestConfig("trueopen-localnet-1")
	badCfg.DataDir = unprotectedDir
	badCfg.TEE.KeyDir = filepath.Join(ramDir, "keys")
	badCfg.TEE.CacheDir = filepath.Join(ramDir, "cache")
	badCfg.Identity.KeystoreFile = ""
	badCfg.Identity.KeystorePasswordFile = ""
	if _, err := BootstrapWithOptions(&badCfg, nil, nil, mountOpts); err == nil || !strings.Contains(err.Error(), "unprotected host disk") {
		t.Fatalf("expected unprotected host disk rejection, got %v", err)
	}

	// 2. Protected dm-crypt data_dir + ramfs key_dir auto-generates full Builder identity and hardware-seals it.
	cfg1 := makeHardenedTestConfig("trueopen-localnet-1")
	cfg1.DataDir = cryptDataDir
	cfg1.TEE.KeyDir = filepath.Join(ramDir, "keys1")
	cfg1.TEE.CacheDir = filepath.Join(ramDir, "cache1")
	cfg1.TEE.SealFile = sealFile
	cfg1.TEE.AutoGenerateKeys = true
	cfg1.TEE.GenerateAccountKey = true
	cfg1.Identity.KeystoreFile = ""
	cfg1.Identity.KeystorePasswordFile = ""
	cfg1.Diffusion.LoraStore.Dir = filepath.Join(cryptDataDir, "loras")

	sealerV1 := fakeHardwareSealer{measurementSeed: 1}
	sum1, err := BootstrapWithOptions(&cfg1, nil, sealerV1, mountOpts)
	if err != nil {
		t.Fatalf("Bootstrap first boot failed: %v", err)
	}
	if sum1.BuilderAddress == "" || sum1.ServicePubKeyHex == "" || sum1.VRFPubKeyHex == "" || sum1.TLSPubKeyHash == "" || !sum1.HardwareSealedBundle {
		t.Fatalf("incomplete generated identity summary: %+v", sum1)
	}

	// 3. Reboot into empty ramfs with the SAME guest measurement unseals identical keys.
	cfg2 := makeHardenedTestConfig("trueopen-localnet-1")
	cfg2.DataDir = cryptDataDir
	cfg2.TEE.KeyDir = filepath.Join(ramDir, "keys2-after-reboot")
	cfg2.TEE.CacheDir = filepath.Join(ramDir, "cache1")
	cfg2.TEE.SealFile = sealFile
	cfg2.TEE.AutoGenerateKeys = true
	cfg2.TEE.GenerateAccountKey = true
	cfg2.Identity.KeystoreFile = ""
	cfg2.Identity.KeystorePasswordFile = ""

	cfg3Base := cfg2
	sum2, err := BootstrapWithOptions(&cfg2, nil, sealerV1, mountOpts)
	if err != nil {
		t.Fatalf("Bootstrap hardware unseal failed: %v", err)
	}
	if sum2.BuilderAddress != sum1.BuilderAddress ||
		sum2.ServicePubKeyHex != sum1.ServicePubKeyHex ||
		sum2.VRFPubKeyHex != sum1.VRFPubKeyHex ||
		sum2.TLSPubKeyHash != sum1.TLSPubKeyHash {
		t.Fatalf("unsealed identity differs: got %+v, want %+v", sum2, sum1)
	}

	// 4. Modified guest image (different MEASUREMENT -> different PSP derived key) CANNOT unseal the keys!
	cfg3 := cfg3Base
	cfg3.TEE.KeyDir = filepath.Join(ramDir, "keys3-tampered")
	sealerTampered := fakeHardwareSealer{measurementSeed: 2}
	if _, err := BootstrapWithOptions(&cfg3, nil, sealerTampered, mountOpts); err == nil || !strings.Contains(err.Error(), "decrypt hardware-sealed key bundle") {
		t.Fatalf("tampered measurement unexpectedly unsealed keys: %v", err)
	}
}
