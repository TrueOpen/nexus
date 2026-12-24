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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/config"
)

type fallibleQuoteProvider struct {
	inner   QuoteProvider
	failNow atomic.Bool
}

func (p *fallibleQuoteProvider) ProviderName() string { return p.inner.ProviderName() }

func (p *fallibleQuoteProvider) GetSNPQuote(ctx context.Context, reportData [64]byte) (RawSNPQuote, error) {
	if p.failNow.Load() {
		return RawSNPQuote{}, errors.New("transient hardware quote error")
	}
	return p.inner.GetSNPQuote(ctx, reportData)
}

func TestProtectedStorageSysfsDeviceMapperAndSymlinkGates(t *testing.T) {
	root := t.TempDir()
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	ramDir := filepath.Join(realRoot, "ramfs")
	lvmDir := filepath.Join(realRoot, "lvm-data")
	luksDir := filepath.Join(realRoot, "luks-static")
	plainCryptDir := filepath.Join(realRoot, "plain-crypt")
	hostDir := filepath.Join(realRoot, "host-ext4")
	sysfsDir := filepath.Join(realRoot, "sys")

	for _, entry := range []struct {
		devNum string
		uuid   string
	}{
		{"253:0", "LVM-ubuntu-vg-root-lv\n"},
		{"253:1", "CRYPT-LUKS2-1234567890abcdef-static\n"},
		{"253:2", "CRYPT-PLAIN-trueopen_tee_ephemeral\n"},
	} {
		dir := filepath.Join(sysfsDir, "dev", "block", entry.devNum, "dm")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "uuid"), []byte(entry.uuid), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mountsFile := filepath.Join(realRoot, "mounts")
	mountsBody := fmt.Sprintf(
		"/dev/sda1 / ext4 rw 0 0\n"+
			"ramfs %s ramfs rw 0 0\n"+
			"/dev/mapper/ubuntu--vg-ubuntu--lv %s ext4 rw 0 0\n"+
			"/dev/mapper/static_luks %s ext4 rw 0 0\n"+
			"/dev/dm-2 %s ext4 rw 0 0\n"+
			"/dev/sda2 %s ext4 rw 0 0\n",
		ramDir, lvmDir, luksDir, plainCryptDir, hostDir,
	)
	if err := os.WriteFile(mountsFile, []byte(mountsBody), 0o600); err != nil {
		t.Fatal(err)
	}

	opts := config.ProtectedMountOptions{
		MountsFile: mountsFile,
		SysfsRoot:  sysfsDir,
		ResolveBlockDev: func(dev string) (uint32, uint32, error) {
			switch dev {
			case "/dev/mapper/ubuntu--vg-ubuntu--lv":
				return 253, 0, nil
			case "/dev/mapper/static_luks":
				return 253, 1, nil
			case "/dev/dm-2":
				return 253, 2, nil
			default:
				return 0, 0, fmt.Errorf("unknown block device %s", dev)
			}
		},
	}

	baseCfg := func() config.Config {
		cfg := makeHardenedTestConfig("trueopen-localnet-1")
		cfg.DataDir = plainCryptDir
		cfg.TEE.KeyDir = filepath.Join(ramDir, "keys")
		cfg.TEE.CacheDir = filepath.Join(ramDir, "cache")
		cfg.Identity.KeystoreFile = ""
		cfg.Identity.KeystorePasswordFile = ""
		return cfg
	}

	t.Run("lvm_logical_volume_rejected", func(t *testing.T) {
		cfg := baseCfg()
		cfg.DataDir = lvmDir
		if _, err := VerifyProtectedStorageMountsWithOptions(cfg, opts); err == nil || !strings.Contains(err.Error(), "LVM-") {
			t.Fatalf("expected LVM device-mapper volume to be rejected, got %v", err)
		}
	})

	t.Run("static_luks_volume_rejected", func(t *testing.T) {
		cfg := baseCfg()
		cfg.DataDir = luksDir
		if _, err := VerifyProtectedStorageMountsWithOptions(cfg, opts); err == nil || !strings.Contains(err.Error(), "CRYPT-LUKS2-") {
			t.Fatalf("expected static LUKS2 volume to be rejected, got %v", err)
		}
	})

	t.Run("transient_crypt_plain_volume_accepted", func(t *testing.T) {
		cfg := baseCfg()
		if _, err := VerifyProtectedStorageMountsWithOptions(cfg, opts); err != nil {
			t.Fatalf("verified CRYPT-PLAIN dm-crypt volume rejected: %v", err)
		}
	})

	t.Run("external_secret_files_and_unprotected_log_rejected", func(t *testing.T) {
		_ = os.MkdirAll(hostDir, 0o700)
		hostSecret := filepath.Join(hostDir, "external.key")
		_ = os.WriteFile(hostSecret, []byte("0123456789"), 0o600)

		cases := []struct {
			name   string
			mutate func(*config.Config)
		}{
			{"service_keystore_file", func(c *config.Config) { c.Identity.ServiceKeystoreFile = hostSecret }},
			{"vrf_key_files", func(c *config.Config) { c.Identity.VRFKeyFiles = []string{hostSecret} }},
			{"ingress_tls_key_file", func(c *config.Config) { c.Ingress.TLS.KeyFile = hostSecret }},
			{"download_proxy_tls_key_file", func(c *config.Config) { c.V1.Material.DownloadProxy.TLSKeyFile = hostSecret }},
			{"lora_master_key_file", func(c *config.Config) { c.Diffusion.LoraStore.MasterKeyFile = hostSecret }},
			{"sublease_private_key_file", func(c *config.Config) { c.SubLease.PrivateKeyFile = hostSecret }},
			{"log_file", func(c *config.Config) { c.Log.File = filepath.Join(hostDir, "nexus.log") }},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := baseCfg()
				tc.mutate(&cfg)
				if _, err := VerifyProtectedStorageMountsWithOptions(cfg, opts); err == nil {
					t.Fatalf("expected unprotected %s path to be rejected", tc.name)
				}
			})
		}
	})

	t.Run("symlink_key_file_and_symlink_inside_key_dir_rejected", func(t *testing.T) {
		_ = os.MkdirAll(hostDir, 0o700)
		hostTarget := filepath.Join(hostDir, "target.ks")
		_ = os.WriteFile(hostTarget, []byte("secret"), 0o600)

		cfg := baseCfg()
		cfg.TEE.KeyDir = filepath.Join(ramDir, "keys-with-symlink")
		_ = os.MkdirAll(cfg.TEE.KeyDir, 0o700)
		symInside := filepath.Join(cfg.TEE.KeyDir, "service.keystore")
		if err := os.Symlink(hostTarget, symInside); err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyProtectedStorageMountsWithOptions(cfg, opts); err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("expected symlink inside tee.key_dir to be rejected, got %v", err)
		}
	})
}

func TestStrictSNPReportVCEKCRLTCPFloorAndLivePeerTLS(t *testing.T) {
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)

	// Build full synthetic CA hierarchy where we also retain arkPriv/askPriv for CRL signing tests.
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
		SerialNumber: big.NewInt(10),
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

	askTpl := &x509.Certificate{
		SerialNumber: big.NewInt(20),
		Subject:      pkix.Name{CommonName: "SEV-Milan", Organization: []string{"Advanced Micro Devices"}},
		NotBefore:    now.Add(-48 * time.Hour), NotAfter: now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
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
	// Test automatic product line inference when productLine="" is passed to ParseCertChainPEM.
	roots, err := ParseCertChainPEM("", chainPEM)
	if err != nil {
		t.Fatalf("ParseCertChainPEM auto-detect failed: %v", err)
	}
	if roots.ProductLine != "Milan" {
		t.Fatalf("auto-detected ProductLine = %q, want Milan", roots.ProductLine)
	}

	var chipID [64]byte
	chipID[0] = 0x99
	var meas [48]byte
	meas[0] = 0x33
	parts := TCBParts{BlSPL: 4, TeeSPL: 0, SnpSPL: 31, UcodeSPL: 225}
	reportedTCB, _ := ComposeTCB(parts)
	vcekDER := issueTestVCEK(t, askCert, askPriv, &vcekPriv.PublicKey, chipID, parts, now, true)

	fix := &syntheticSNPFixture{
		roots: roots, vcekPriv: vcekPriv, vcekDER: vcekDER,
		chipID: chipID, measurement: meas, reportedTCB: reportedTCB,
		policy: (uint64(1) << PolicyReserved1Bit) | (uint64(1) << PolicySMTBit),
		vmpl:   0,
	}

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "nexus")
	_ = os.WriteFile(fakeBin, []byte("reproducible-elf"), 0o755)
	binHash, _ := HashFileSHA256(fakeBin)

	tlsPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tlsSPKI, _ := x509.MarshalPKIXPublicKey(&tlsPriv.PublicKey)
	tlsSum := sha256.Sum256(tlsSPKI)
	svcPub := append([]byte{0x02}, bytes.Repeat([]byte{0x44}, 32)...)
	vrfActive, _, _ := ed25519.GenerateKey(rand.Reader)
	vrfPending, _, _ := ed25519.GenerateKey(rand.Reader)

	cfg := makeHardenedTestConfig("trueopen-testnet-1")
	cfg.TEE.CacheDir = filepath.Join(tmpDir, "cache")
	svc, err := NewService(context.Background(), ServiceDeps{
		Config: cfg, Provider: fix, Collateral: NewCollateralResolver(cfg.TEE, nil, roots),
		BuilderAddress: "trueopen1sspzmuggm5j5afemjd8eexym30wt7vhknxnxdm",
		TLSPubKeySPKI:  tlsSPKI, ServicePubKey: svcPub, ServiceAddress: "trueopen1svc",
		VRFPubKey: vrfPending, ExecutablePath: fakeBin, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle, _ := svc.StaticBundle()

	baseExp := ExpectedPolicy{
		ChainID:             "trueopen-testnet-1",
		BuilderAddress:      "trueopen1sspzmuggm5j5afemjd8eexym30wt7vhknxnxdm",
		TLSPubKeyHashHex:    hex.EncodeToString(tlsSum[:]),
		ServicePubKeyHex:    hex.EncodeToString(svcPub),
		VRFPubKeyHex:        hex.EncodeToString(vrfActive),
		PendingVRFPubKeyHex: hex.EncodeToString(vrfPending),
		VRFSlotHint:         "active",
		ProductLine:         "Milan",
		MeasurementHex:      hex.EncodeToString(meas[:]),
		BinarySHA256Hex:     hex.EncodeToString(binHash[:]),
		RequireLivePeerTLS:  true,
		LivePeerTLSSPKI:     tlsSPKI,
		TrustedRootChain:    roots,
		VerifyAt:            now,
	}

	t.Run("pending_vrf_slot_matches_when_allowed", func(t *testing.T) {
		res, err := VerifyAttestationBundle(bundle, baseExp)
		if err != nil {
			t.Fatalf("expected pending VRF match, got %v", err)
		}
		if res.MatchedVRFSlot != "pending" {
			t.Fatalf("MatchedVRFSlot = %q, want pending", res.MatchedVRFSlot)
		}
	})

	t.Run("require_live_peer_tls_rejects_empty_peer_spki", func(t *testing.T) {
		exp := baseExp
		exp.LivePeerTLSSPKI = nil
		if _, err := VerifyAttestationBundle(bundle, exp); err == nil || !strings.Contains(err.Error(), "live HTTPS peer TLS") {
			t.Fatalf("expected missing live TLS peer SPKI rejection, got %v", err)
		}
	})

	t.Run("min_tcb_requires_product_line_and_enforces_floor", func(t *testing.T) {
		floorOK, err := ParseMinTCB("bl=4,tee=0,snp=31,ucode=225")
		if err != nil {
			t.Fatal(err)
		}
		expMissingProd := baseExp
		expMissingProd.ProductLine = ""
		expMissingProd.MinTCBParts = &floorOK
		if _, err := VerifyAttestationBundle(bundle, expMissingProd); err == nil || !strings.Contains(err.Error(), "ProductLine") {
			t.Fatalf("expected missing ProductLine error with MinTCBParts, got %v", err)
		}

		expPass := baseExp
		expPass.MinTCBParts = &floorOK
		if _, err := VerifyAttestationBundle(bundle, expPass); err != nil {
			t.Fatalf("expected exact TCB floor to pass, got %v", err)
		}

		floorHigh, _ := ParseMinTCB("bl=4,tee=0,snp=32,ucode=225")
		expFail := baseExp
		expFail.MinTCBParts = &floorHigh
		if _, err := VerifyAttestationBundle(bundle, expFail); err == nil || !strings.Contains(err.Error(), "below minimum floor") {
			t.Fatalf("expected TCB floor rejection, got %v", err)
		}
	})

	t.Run("offline_crl_passes_clean_and_rejects_revoked_or_expired", func(t *testing.T) {
		cleanCRL, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number:             big.NewInt(1),
			ThisUpdate:         now.Add(-time.Hour),
			NextUpdate:         now.Add(24 * time.Hour),
			SignatureAlgorithm: x509.SHA384WithRSAPSS,
			RevokedCertificateEntries: []x509.RevocationListEntry{
				{SerialNumber: big.NewInt(99999), RevocationTime: now.Add(-time.Hour)},
			},
		}, arkCert, arkPriv)
		if err != nil {
			t.Fatal(err)
		}
		expClean := baseExp
		expClean.CRLBytes = pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: cleanCRL})
		if _, err := VerifyAttestationBundle(bundle, expClean); err != nil {
			t.Fatalf("clean CRL rejected: %v", err)
		}
		// Ensure ParseCRLs passes raw DER bytes unaltered without trimming trailing 0x09..0x20 signature bytes.
		if _, err := ParseCRLs(cleanCRL); err != nil {
			t.Fatalf("ParseCRLs DER failed: %v", err)
		}

		// Revoke VCEK serial 100 (from issueTestVCEK).
		revokedVCEKCRL, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number:             big.NewInt(2),
			ThisUpdate:         now.Add(-time.Hour),
			NextUpdate:         now.Add(24 * time.Hour),
			SignatureAlgorithm: x509.SHA384WithRSAPSS,
			RevokedCertificateEntries: []x509.RevocationListEntry{
				{SerialNumber: big.NewInt(100), RevocationTime: now.Add(-30 * time.Minute)},
			},
		}, arkCert, arkPriv)
		if err != nil {
			t.Fatal(err)
		}
		expRevoked := baseExp
		expRevoked.CRLBytes = revokedVCEKCRL
		if _, err := VerifyAttestationBundle(bundle, expRevoked); err == nil || !strings.Contains(err.Error(), "revoked") {
			t.Fatalf("expected revoked VCEK rejection, got %v", err)
		}

		// Expired CRL (NextUpdate < VerifyAt).
		expiredCRL, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
			Number:             big.NewInt(3),
			ThisUpdate:         now.Add(-48 * time.Hour),
			NextUpdate:         now.Add(-time.Minute),
			SignatureAlgorithm: x509.SHA384WithRSAPSS,
		}, arkCert, arkPriv)
		if err != nil {
			t.Fatal(err)
		}
		expExpired := baseExp
		expExpired.CRLBytes = expiredCRL
		if _, err := VerifyAttestationBundle(bundle, expExpired); err == nil || !strings.Contains(err.Error(), "expired") {
			t.Fatalf("expected expired CRL rejection, got %v", err)
		}
	})

	t.Run("vcek_duplicate_oid_missing_product_and_product_mismatch_rejected", func(t *testing.T) {
		mustInt := func(v uint8) []byte { b, _ := asn1.Marshal(int(v)); return b }
		genoaProd, _ := asn1.MarshalWithParams("Genoa-B0", "ia5")
		milanProd, _ := asn1.MarshalWithParams("Milan-B0", "ia5")

		// 1. Duplicate OIDBlSPL and missing OIDProductName in ParseVCEKExtensions.
		dupCert := &x509.Certificate{
			Extensions: []pkix.Extension{
				{Id: OIDStructVersion, Value: mustInt(1)},
				{Id: OIDProductName, Value: milanProd},
				{Id: OIDBlSPL, Value: mustInt(4)},
				{Id: OIDBlSPL, Value: mustInt(4)},
				{Id: OIDTeeSPL, Value: mustInt(0)},
				{Id: OIDSnpSPL, Value: mustInt(31)},
				{Id: OIDUcodeSPL, Value: mustInt(225)},
				{Id: OIDHWID, Value: chipID[:]},
			},
		}
		if _, err := ParseVCEKExtensions(dupCert); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("expected duplicate OID rejection, got %v", err)
		}

		noProdCert := &x509.Certificate{
			Extensions: []pkix.Extension{
				{Id: OIDStructVersion, Value: mustInt(1)},
				{Id: OIDBlSPL, Value: mustInt(4)},
				{Id: OIDTeeSPL, Value: mustInt(0)},
				{Id: OIDSnpSPL, Value: mustInt(31)},
				{Id: OIDUcodeSPL, Value: mustInt(225)},
				{Id: OIDHWID, Value: chipID[:]},
			},
		}
		if _, err := ParseVCEKExtensions(noProdCert); err == nil || !strings.Contains(err.Error(), "productName") {
			t.Fatalf("expected missing productName rejection, got %v", err)
		}

		// 2. VCEK ProductName=Genoa-B0 signed under Milan roots.
		mismatchTpl := &x509.Certificate{
			SerialNumber: big.NewInt(102), Subject: pkix.Name{CommonName: "SEV-VCEK"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			SignatureAlgorithm: x509.SHA384WithRSAPSS,
			ExtraExtensions: []pkix.Extension{
				{Id: OIDStructVersion, Value: mustInt(1)},
				{Id: OIDProductName, Value: genoaProd},
				{Id: OIDBlSPL, Value: mustInt(4)},
				{Id: OIDTeeSPL, Value: mustInt(0)},
				{Id: OIDSnpSPL, Value: mustInt(31)},
				{Id: OIDUcodeSPL, Value: mustInt(225)},
				{Id: OIDHWID, Value: chipID[:]},
			},
		}
		mismatchDER, err := x509.CreateCertificate(rand.Reader, mismatchTpl, askCert, &vcekPriv.PublicKey, askPriv)
		if err != nil {
			t.Fatal(err)
		}
		bCopy := *bundle
		bCopy.VCEKDERBase64 = base64.StdEncoding.EncodeToString(mismatchDER)
		if _, err := VerifyAttestationBundle(&bCopy, baseExp); err == nil || !strings.Contains(err.Error(), "productName") {
			t.Fatalf("expected VCEK productName mismatch rejection, got %v", err)
		}

		// 3. Unknown critical extension on VCEK.
		critTpl := &x509.Certificate{
			SerialNumber: big.NewInt(103), Subject: pkix.Name{CommonName: "SEV-VCEK"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			SignatureAlgorithm: x509.SHA384WithRSAPSS,
			ExtraExtensions: []pkix.Extension{
				{Id: OIDStructVersion, Value: mustInt(1)},
				{Id: OIDProductName, Value: milanProd},
				{Id: OIDBlSPL, Value: mustInt(4)},
				{Id: OIDTeeSPL, Value: mustInt(0)},
				{Id: OIDSnpSPL, Value: mustInt(31)},
				{Id: OIDUcodeSPL, Value: mustInt(225)},
				{Id: OIDHWID, Value: chipID[:]},
				{Id: asn1.ObjectIdentifier{1, 2, 840, 113556, 99, 1}, Critical: true, Value: mustInt(1)},
			},
		}
		critDER, err := x509.CreateCertificate(rand.Reader, critTpl, askCert, &vcekPriv.PublicKey, askPriv)
		if err != nil {
			t.Fatal(err)
		}
		bCrit := *bundle
		bCrit.VCEKDERBase64 = base64.StdEncoding.EncodeToString(critDER)
		if _, err := VerifyAttestationBundle(&bCrit, baseExp); err == nil || !strings.Contains(err.Error(), "critical") {
			t.Fatalf("expected unhandled critical extension rejection, got %v", err)
		}

		// 4. Expired ASK/ARK at VerifyAt.
		expFuture := baseExp
		expFuture.VerifyAt = now.Add(400 * 24 * time.Hour)
		if _, err := VerifyAttestationBundle(bundle, expFuture); err == nil || !strings.Contains(err.Error(), "ARK certificate expired") {
			t.Fatalf("expected expired ARK rejection, got %v", err)
		}
	})

	t.Run("snp_report_signer_info_and_v2_v4_mbz_checks", func(t *testing.T) {
		var raw [SNPReportSize]byte
		binary.LittleEndian.PutUint32(raw[0x00:0x04], 3)
		binary.LittleEndian.PutUint64(raw[0x08:0x10], uint64(1)<<PolicyReserved1Bit)
		binary.LittleEndian.PutUint32(raw[0x34:0x38], SignAlgoECDSAP384SHA384)

		maskChip := raw
		binary.LittleEndian.PutUint32(maskChip[0x48:0x4C], 0x2)
		if _, err := ParseSNPReport(maskChip[:]); err == nil || !strings.Contains(err.Error(), "MASK_CHIP_KEY") {
			t.Fatalf("expected MASK_CHIP_KEY rejection, got %v", err)
		}

		highSignerBits := raw
		binary.LittleEndian.PutUint32(highSignerBits[0x48:0x4C], 1<<5)
		if _, err := ParseSNPReport(highSignerBits[:]); err == nil || !strings.Contains(err.Error(), "reserved bits [31:5]") {
			t.Fatalf("expected SignerInfo reserved bits rejection, got %v", err)
		}

		v4NonZeroMit := raw
		binary.LittleEndian.PutUint32(v4NonZeroMit[0x00:0x04], 4)
		v4NonZeroMit[0x1F8] = 0x01
		if _, err := ParseSNPReport(v4NonZeroMit[:]); err == nil || !strings.Contains(err.Error(), "reserved_v2_v4") {
			t.Fatalf("expected v4 [0x1f8:0x208] MBZ rejection, got %v", err)
		}
	})
}

func TestServiceKeyAndVRFKeyRotationRetryAndWipeHardening(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	fix := newSyntheticSNPFixture(t, true)
	prov := &fallibleQuoteProvider{inner: fix}

	tmpDir := t.TempDir()
	fakeBin := filepath.Join(tmpDir, "nexus")
	_ = os.WriteFile(fakeBin, []byte("nexus-bin"), 0o755)
	tlsPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tlsSPKI, _ := x509.MarshalPKIXPublicKey(&tlsPriv.PublicKey)
	svcPub0 := append([]byte{0x02}, bytes.Repeat([]byte{0x11}, 32)...)
	svcPub1 := append([]byte{0x03}, bytes.Repeat([]byte{0x22}, 32)...)
	vrfPub0, _, _ := ed25519.GenerateKey(rand.Reader)
	vrfPub1, _, _ := ed25519.GenerateKey(rand.Reader)

	cfg := makeHardenedTestConfig("trueopen-testnet-1")
	cfg.TEE.CacheDir = filepath.Join(tmpDir, "cache")
	svc, err := NewService(context.Background(), ServiceDeps{
		Config: cfg, Provider: prov, Collateral: NewCollateralResolver(cfg.TEE, nil, fix.roots),
		BuilderAddress: "trueopen1sspzmuggm5j5afemjd8eexym30wt7vhknxnxdm",
		TLSPubKeySPKI:  tlsSPKI, ServicePubKey: svcPub0, ServiceAddress: "trueopen1old",
		VRFPubKey: vrfPub0, ExecutablePath: fakeBin, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Stop()

	// 1. Transient failure during UpdateServiceKey must invalidate stale cache ( returning 503 while
	//    unavailable ) and automatically recover once hardware quote succeeds.
	prov.failNow.Store(true)
	if err := svc.UpdateServiceKey(context.Background(), svcPub1, "trueopen1new"); err == nil {
		t.Fatal("expected transient quote error on UpdateServiceKey")
	}
	if b, _ := svc.StaticBundle(); b != nil {
		t.Fatalf("StaticBundle returned stale bundle %+v while dirty", b)
	}
	rec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, AttestationPath, nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET %s during transient hardware outage = HTTP %d, want 503", AttestationPath, rec.Code)
	}

	// Restore hardware provider: lazy refresh on next GET /v1/tee/attestation must immediately succeed with svcPub1.
	prov.failNow.Store(false)
	rec2 := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, AttestationPath, nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET %s after provider recovery = HTTP %d: %s", AttestationPath, rec2.Code, rec2.Body.String())
	}
	var refreshed AttestationBundle
	if err := json.Unmarshal(rec2.Body.Bytes(), &refreshed); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(refreshed.ServicePubKeyHex, hex.EncodeToString(svcPub1)) {
		t.Fatalf("refreshed ServicePubKeyHex = %q, want %x", refreshed.ServicePubKeyHex, svcPub1)
	}

	// 2. UpdateVRFKey rotates the attested VRF public key cleanly.
	if err := svc.UpdateVRFKey(context.Background(), vrfPub1); err != nil {
		t.Fatalf("UpdateVRFKey failed: %v", err)
	}
	bVRF, _ := svc.StaticBundle()
	if bVRF == nil || !strings.EqualFold(bVRF.VRFPubKeyHex, hex.EncodeToString(vrfPub1)) {
		t.Fatalf("StaticBundle VRFPubKeyHex = %v, want %x", bVRF, vrfPub1)
	}

	// 3. WipeDirectorySecurely chmods and zeroes 0400 read-only files before unlink.
	wipeBase := t.TempDir()
	wipeDir := filepath.Join(wipeBase, "secrets")
	_ = os.MkdirAll(wipeDir, 0o700)
	roFile := filepath.Join(wipeDir, "vrf.ks")
	if err := os.WriteFile(roFile, []byte("sensitive-0400-vrf-keystore-bytes"), 0o400); err != nil {
		t.Fatal(err)
	}
	hardLink := filepath.Join(wipeBase, "hardlink-check")
	if err := os.Link(roFile, hardLink); err != nil {
		t.Fatal(err)
	}
	if err := WipeDirectorySecurely(wipeDir); err != nil {
		t.Fatalf("WipeDirectorySecurely: %v", err)
	}
	afterBytes, err := os.ReadFile(hardLink)
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range afterBytes {
		if b != 0 {
			t.Fatalf("0400 file byte %d was not zeroed (0x%02x)", i, b)
		}
	}

	// 4. CollateralResolver explicitly reports oversized KDS responses (> 32 KiB).
	kds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("X"), maxKDSResponseBytes+64))
	}))
	defer kds.Close()
	rawQuote, _ := fix.GetSNPQuote(context.Background(), [64]byte{})
	parsedRep, _ := ParseSNPReport(rawQuote.Report[:])
	kdsCfg := cfg.TEE
	kdsCfg.KDSBaseURL = kds.URL
	kdsCfg.CacheDir = t.TempDir()
	resolver := NewCollateralResolver(kdsCfg, kds.Client(), fix.roots)
	if _, err := resolver.Resolve(context.Background(), parsedRep, nil); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected explicit KDS response size limit error, got %v", err)
	}
}
