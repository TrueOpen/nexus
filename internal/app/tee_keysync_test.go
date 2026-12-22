package app

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/tee"
)

type appTestSNPProvider struct {
	vcekPriv *ecdsa.PrivateKey
	vcekDER  []byte
	roots    *tee.AMDRootChain
	chipID   [64]byte
	tcb      uint64
}

func newAppTestSNPProvider(t *testing.T) *appTestSNPProvider {
	t.Helper()
	now := time.Now().UTC()
	arkPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	askPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	vcekPriv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)

	arkTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ARK-Milan"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
	}
	arkDER, err := x509.CreateCertificate(rand.Reader, arkTpl, arkTpl, &arkPriv.PublicKey, arkPriv)
	if err != nil {
		t.Fatal(err)
	}
	arkCert, _ := x509.ParseCertificate(arkDER)

	askTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "SEV-Milan"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
	}
	askDER, err := x509.CreateCertificate(rand.Reader, askTpl, arkCert, &askPriv.PublicKey, arkPriv)
	if err != nil {
		t.Fatal(err)
	}
	askCert, _ := x509.ParseCertificate(askDER)

	var chipID [64]byte
	chipID[0] = 0x55
	parts := tee.TCBParts{BlSPL: 4, TeeSPL: 0, SnpSPL: 31, UcodeSPL: 225}
	tcbVal, _ := tee.ComposeTCB(parts)
	mustInt := func(v uint8) []byte { b, _ := asn1.Marshal(int(v)); return b }
	prodASN1, _ := asn1.MarshalWithParams("Milan-B0", "ia5")
	vcekTpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "SEV-VCEK"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, SignatureAlgorithm: x509.SHA384WithRSAPSS,
		ExtraExtensions: []pkix.Extension{
			{Id: tee.OIDStructVersion, Value: mustInt(1)},
			{Id: tee.OIDProductName, Value: prodASN1},
			{Id: tee.OIDBlSPL, Value: mustInt(parts.BlSPL)},
			{Id: tee.OIDTeeSPL, Value: mustInt(parts.TeeSPL)},
			{Id: tee.OIDSnpSPL, Value: mustInt(parts.SnpSPL)},
			{Id: tee.OIDUcodeSPL, Value: mustInt(parts.UcodeSPL)},
			{Id: tee.OIDHWID, Value: chipID[:]},
		},
	}
	vcekDER, err := x509.CreateCertificate(rand.Reader, vcekTpl, askCert, &vcekPriv.PublicKey, askPriv)
	if err != nil {
		t.Fatal(err)
	}
	chainPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: askDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: arkDER})...,
	)
	roots, err := tee.ParseCertChainPEM("Milan", chainPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &appTestSNPProvider{vcekPriv: vcekPriv, vcekDER: vcekDER, roots: roots, chipID: chipID, tcb: tcbVal}
}

func (p *appTestSNPProvider) ProviderName() string { return "test-snp" }

func (p *appTestSNPProvider) GetSNPQuote(_ context.Context, reportData [64]byte) (tee.RawSNPQuote, error) {
	var raw [tee.SNPReportSize]byte
	binary.LittleEndian.PutUint32(raw[0x00:0x04], 3)
	binary.LittleEndian.PutUint64(raw[0x08:0x10], uint64(1)<<tee.PolicyReserved1Bit)
	binary.LittleEndian.PutUint32(raw[0x34:0x38], tee.SignAlgoECDSAP384SHA384)
	binary.LittleEndian.PutUint64(raw[0x38:0x40], p.tcb)
	copy(raw[0x50:0x90], reportData[:])
	binary.LittleEndian.PutUint64(raw[0x180:0x188], p.tcb)
	raw[0x188], raw[0x189] = 0x19, 0x01
	copy(raw[0x1A0:0x1E0], p.chipID[:])
	dig := sha512.Sum384(raw[:tee.SNPSignedBodySize])
	rSig, sSig, err := ecdsa.Sign(rand.Reader, p.vcekPriv, dig[:])
	if err != nil {
		return tee.RawSNPQuote{}, err
	}
	_ = tee.EncodeECDSAP384SignatureToSNP(raw[:], rSig, sSig)
	return tee.RawSNPQuote{Report: raw, Provider: p.ProviderName()}, nil
}

type dynamicVRFQuerier struct {
	mu  sync.Mutex
	row chaincli.VrfKey
}

func (d *dynamicVRFQuerier) QueryVrfKey(context.Context, string, string) (chaincli.VrfKey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.row, nil
}

func TestTEEServiceKeyRestartAlignmentAndMultiEpochVRFSync(t *testing.T) {
	operator := mustSigner(t, 0x10)
	retiredKey0 := mustSigner(t, 0x11)
	activeKey1 := mustSigner(t, 0x12)

	prov := newAppTestSNPProvider(t)
	tmpDir := t.TempDir()
	vcekPath := filepath.Join(tmpDir, "vcek.der")
	_ = os.WriteFile(vcekPath, prov.vcekDER, 0o600)
	fakeBin := filepath.Join(tmpDir, "nexus")
	_ = os.WriteFile(fakeBin, []byte("nexus-elf"), 0o755)
	tlsPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tlsSPKI, _ := x509.MarshalPKIXPublicKey(&tlsPriv.PublicKey)
	vrfEpoch1, _, _ := ed25519.GenerateKey(rand.Reader)
	vrfEpoch2, _, _ := ed25519.GenerateKey(rand.Reader)

	cfg := config.Load()
	cfg.Security.Mode = config.SecurityProduction
	cfg.TEE.Enabled = true
	cfg.TEE.AutoGenerateKeys = true
	cfg.TEE.SealFile = filepath.Join(tmpDir, "sealed.bin")
	cfg.TEE.VCEKCertFile = vcekPath
	cfg.TEE.CacheDir = filepath.Join(tmpDir, "cache")
	cfg.Chain.ChainID = wiringChainID
	cfg.Chain.GRPCAddr = "https://rpc.trueopen.example:9090"
	cfg.Ingress.TLS.Enabled = true

	// Initialize teeSvc with local[0] (retiredKey0) and vrfEpoch2 (simulating mismatch before startup sync).
	teeSvc, err := tee.NewService(context.Background(), tee.ServiceDeps{
		Config:         cfg,
		Provider:       prov,
		Collateral:     tee.NewCollateralResolver(cfg.TEE, nil, prov.roots),
		BuilderAddress: operator.Address(),
		TLSPubKeySPKI:  tlsSPKI,
		ServicePubKey:  retiredKey0.PubKeyCompressed(),
		ServiceAddress: retiredKey0.Address(),
		VRFPubKey:      vrfEpoch2,
		ExecutablePath: fakeBin,
	})
	if err != nil {
		t.Fatal(err)
	}
	var teeSvcPtr atomic.Pointer[tee.Service]
	teeSvcPtr.Store(teeSvc)

	chain := &wiringChain{
		Client: chaincli.NewStub(slog.New(slog.DiscardHandler), config.ChainConfig{}),
		keys:   map[string]chaincli.ServiceKeyState{"BUILDER/" + operator.Address(): serviceKeyState("BUILDER", operator.Address(), activeKey1, 2)},
	}
	ring, err := servicekey.NewRing(chain, wiringPrefix, operator.Address(), func(_, current servicekey.Key) {
		if !current.Revoked && current.Signer != nil {
			notifyTEEServiceKeySwitch(slog.New(slog.DiscardHandler), &teeSvcPtr, current.Signer)
		}
	}, retiredKey0, activeKey1)
	if err != nil {
		t.Fatal(err)
	}

	vrfQ := &dynamicVRFQuerier{
		row: chaincli.VrfKey{
			ActivePubKey:     vrfEpoch1,
			ActiveFromEpoch:  1,
			PendingPubKey:    vrfEpoch2,
			PendingFromEpoch: 2,
		},
	}

	svcKeyMod := serviceKeyModule(slog.New(slog.DiscardHandler), ring, &teeSvcPtr)
	vrfSyncMod := teeKeySyncModule(slog.New(slog.DiscardHandler), teeSvc, vrfQ, operator.Address(), [][]byte{vrfEpoch1, vrfEpoch2}, 25*time.Millisecond)

	if err := svcKeyMod.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := vrfSyncMod.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = vrfSyncMod.stop(context.Background())
		_ = svcKeyMod.stop(context.Background())
	}()

	// 1. Both service_pubkey (activeKey1) and vrf_pubkey (vrfEpoch1 ActivePubKey) must align at startup.
	bundle, _ := teeSvc.StaticBundle()
	if bundle == nil {
		t.Fatal("nil static bundle after startup sync")
	}
	if !strings.EqualFold(bundle.ServicePubKeyHex, hex.EncodeToString(activeKey1.PubKeyCompressed())) {
		t.Fatalf("ServicePubKeyHex = %q, want %x", bundle.ServicePubKeyHex, activeKey1.PubKeyCompressed())
	}
	if !strings.EqualFold(bundle.VRFPubKeyHex, hex.EncodeToString(vrfEpoch1)) {
		t.Fatalf("VRFPubKeyHex in Epoch 1 = %q, want ActivePubKey %x", bundle.VRFPubKeyHex, vrfEpoch1)
	}

	// 2. Simulate Epoch 2 transition promoting PendingPubKey (vrfEpoch2) to ActivePubKey.
	vrfQ.mu.Lock()
	vrfQ.row = chaincli.VrfKey{
		ActivePubKey:    vrfEpoch2,
		ActiveFromEpoch: 2,
	}
	vrfQ.mu.Unlock()

	deadline := time.Now().Add(3 * time.Second)
	for {
		b, _ := teeSvc.StaticBundle()
		if b != nil && strings.EqualFold(b.VRFPubKeyHex, hex.EncodeToString(vrfEpoch2)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("teeSvc did not auto-rotate VRF attestation to Epoch 2 ActivePubKey (%x)", vrfEpoch2)
		}
		time.Sleep(15 * time.Millisecond)
	}
}
