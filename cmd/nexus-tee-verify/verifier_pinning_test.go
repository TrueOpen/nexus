package main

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
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/ingresstls"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/tee"
	"github.com/TrueOpen/nexus/internal/types"
)

func TestVerifierDefaultFailClosedPinningAndAllowUnpinnedOutput(t *testing.T) {
	tmpDir := t.TempDir()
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
	arkDER, _ := x509.CreateCertificate(rand.Reader, arkTpl, arkTpl, &arkPriv.PublicKey, arkPriv)
	arkCert, _ := x509.ParseCertificate(arkDER)

	askTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "SEV-Milan"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
	}
	askDER, _ := x509.CreateCertificate(rand.Reader, askTpl, arkCert, &askPriv.PublicKey, arkPriv)
	askCert, _ := x509.ParseCertificate(askDER)

	var chipID [64]byte
	chipID[0] = 0x12
	var meas [48]byte
	meas[0] = 0x34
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
	rootPEMFile := filepath.Join(tmpDir, "roots.pem")
	vcekFile := filepath.Join(tmpDir, "vcek.der")
	_ = os.WriteFile(rootPEMFile, append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: askDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: arkDER})...,
	), 0o600)
	_ = os.WriteFile(vcekFile, vcekDER, 0o600)

	tlsMat, _ := ingresstls.LoadOrCreate(config.IngressTLSConfig{Enabled: true}, tmpDir, []string{"127.0.0.1"})
	opSG, _ := signer.NewFromBytes(bytes.Repeat([]byte{0x51}, 32), "trueopen")
	svcSG, _ := signer.NewFromBytes(bytes.Repeat([]byte{0x52}, 32), "trueopen")
	vrfPub, _, _ := ed25519.GenerateKey(rand.Reader)
	fakeBin := filepath.Join(tmpDir, "nexus")
	_ = os.WriteFile(fakeBin, []byte("nexus-elf-bytes"), 0o755)
	binHash, _ := tee.HashFileSHA256(fakeBin)

	cfg := config.Load()
	cfg.Security.Mode = config.SecurityProduction
	cfg.TEE.Enabled = true
	cfg.TEE.AutoGenerateKeys = true
	cfg.TEE.SealFile = filepath.Join(tmpDir, "sealed.bin")
	cfg.TEE.VCEKCertFile = vcekFile
	cfg.TEE.CertChainFile = rootPEMFile
	cfg.TEE.CacheDir = filepath.Join(tmpDir, "cache")
	cfg.Chain.ChainID = "trueopen-testnet-1"
	cfg.Chain.GRPCAddr = "https://rpc.trueopen.example:9090"
	cfg.Ingress.TLS.Enabled = true

	prov := &testLiveSNPProvider{vcekPriv: vcekPriv, vcekDER: vcekDER, chipID: chipID, measurement: meas, tcb: tcbVal}
	teeSvc, err := tee.NewService(context.Background(), tee.ServiceDeps{
		Config: cfg, Provider: prov,
		BuilderAddress: opSG.Address(), TLSPubKeySPKI: tlsMat.Leaf.RawSubjectPublicKeyInfo,
		ServicePubKey: svcSG.PubKeyCompressed(), ServiceAddress: svcSG.Address(),
		VRFPubKey: vrfPub, ExecutablePath: fakeBin,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, rawBundle := teeSvc.StaticBundle()
	bundleFile := filepath.Join(tmpDir, "bundle.json")
	_ = os.WriteFile(bundleFile, rawBundle, 0o600)

	// 1. Default invocation WITHOUT identity anchors MUST fail closed (exit code 1).
	var stdout, stderr bytes.Buffer
	rc := runCLI([]string{"--bundle-file", bundleFile, "--static", "--root-cert-chain", rootPEMFile}, &stdout, &stderr)
	if rc == 0 || !strings.Contains(stderr.String(), "incomplete identity anchors") {
		t.Fatalf("expected fail-closed missing identity anchors error, got rc=%d stdout=%q stderr=%q", rc, stdout.String(), stderr.String())
	}

	// 2. Default invocation WITH all 5 identity anchors but WITHOUT --binary-sha256 or --measurement MUST fail closed.
	stdout.Reset()
	stderr.Reset()
	rc = runCLI([]string{
		"--bundle-file", bundleFile, "--static", "--root-cert-chain", rootPEMFile,
		"--chain-id", "trueopen-testnet-1",
		"--builder-address", opSG.Address(),
		"--tls-pubkey-hash", tlsMat.PubKeyHash,
		"--service-pubkey", hex.EncodeToString(svcSG.PubKeyCompressed()),
		"--vrf-pubkey", hex.EncodeToString(vrfPub),
	}, &stdout, &stderr)
	if rc == 0 || !strings.Contains(stderr.String(), "missing code integrity anchor") {
		t.Fatalf("expected fail-closed missing code hash error, got rc=%d stdout=%q stderr=%q", rc, stdout.String(), stderr.String())
	}

	// 3. Explicit --allow-unpinned inspection succeeds, never prints PASSED, and reports verified=false in JSON.
	stdout.Reset()
	stderr.Reset()
	rc = runCLI([]string{"--bundle-file", bundleFile, "--static", "--root-cert-chain", rootPEMFile, "--allow-unpinned"}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("--allow-unpinned text mode failed: rc=%d stderr=%q", rc, stderr.String())
	}
	if strings.Contains(stdout.String(), "PASSED") || !strings.Contains(stdout.String(), "VERIFICATION INCOMPLETE") {
		t.Fatalf("unpinned banner misleadingly claimed identity binding: %q", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	rc = runCLI([]string{"--bundle-file", bundleFile, "--static", "--root-cert-chain", rootPEMFile, "--allow-unpinned", "--json"}, &stdout, &stderr)
	if rc != 0 {
		t.Fatalf("--allow-unpinned JSON mode failed: rc=%d stderr=%q", rc, stderr.String())
	}
	var jsonPayload verificationReport
	if err := json.Unmarshal(stdout.Bytes(), &jsonPayload); err != nil {
		t.Fatal(err)
	}
	if jsonPayload.Verified || !jsonPayload.HardwareVerified || jsonPayload.Result.IdentityPinned ||
		jsonPayload.Result.MeasurementMatched || jsonPayload.Result.ReportedBinarySHA256Matched {
		t.Fatalf("expected verified=false and nothing pinned in --allow-unpinned JSON, got %+v", jsonPayload)
	}

	// 4. All 5 identity anchors plus the self-reported binary hash: every check passes, but the code
	// is not proven, so the exit code is 3 and verified stays false.
	stdout.Reset()
	stderr.Reset()
	rc = runCLI([]string{
		"--bundle-file", bundleFile, "--static", "--root-cert-chain", rootPEMFile, "--json",
		"--chain-id", "trueopen-testnet-1",
		"--builder-address", opSG.Address(),
		"--tls-pubkey-hash", tlsMat.PubKeyHash,
		"--service-pubkey", hex.EncodeToString(svcSG.PubKeyCompressed()),
		"--vrf-pubkey", hex.EncodeToString(vrfPub),
		"--binary-sha256", hex.EncodeToString(binHash[:]),
	}, &stdout, &stderr)
	if rc != exitIncomplete {
		t.Fatalf("binary hash alone: rc=%d, want %d; stderr=%q", rc, exitIncomplete, stderr.String())
	}
	jsonPayload = verificationReport{}
	if err := json.Unmarshal(stdout.Bytes(), &jsonPayload); err != nil {
		t.Fatal(err)
	}
	if jsonPayload.Verified || !jsonPayload.Result.IdentityPinned || !jsonPayload.Result.ReportedBinarySHA256Matched ||
		jsonPayload.Result.MeasurementMatched || !slices.Contains(claimNames(jsonPayload.NotProven), "code") {
		t.Fatalf("binary hash alone must leave the code unproven, got %+v", jsonPayload)
	}

	// 5. A matching measurement without --measurement-is-full-image leaves the code unproven; with
	// it the code is proven, and what is still missing keeps the result incomplete.
	for _, fullImage := range []bool{false, true} {
		stdout.Reset()
		stderr.Reset()
		args := []string{
			"--bundle-file", bundleFile, "--static", "--root-cert-chain", rootPEMFile, "--json",
			"--chain-id", "trueopen-testnet-1",
			"--builder-address", opSG.Address(),
			"--tls-pubkey-hash", tlsMat.PubKeyHash,
			"--service-pubkey", hex.EncodeToString(svcSG.PubKeyCompressed()),
			"--vrf-pubkey", hex.EncodeToString(vrfPub),
			"--measurement", hex.EncodeToString(meas[:]),
		}
		if fullImage {
			args = append(args, "--measurement-is-full-image")
		}
		if rc = runCLI(args, &stdout, &stderr); rc != exitIncomplete {
			t.Fatalf("measurement (full image %v): rc=%d stderr=%q", fullImage, rc, stderr.String())
		}
		jsonPayload = verificationReport{}
		if err := json.Unmarshal(stdout.Bytes(), &jsonPayload); err != nil {
			t.Fatal(err)
		}
		if jsonPayload.Verified || slices.Contains(claimNames(jsonPayload.Proven), "code") != fullImage ||
			!slices.Contains(claimNames(jsonPayload.NotProven), "freshness") ||
			!slices.Contains(claimNames(jsonPayload.NotProven), "amd_root") {
			t.Fatalf("measurement (full image %v): %+v", fullImage, jsonPayload)
		}
	}
}

type customDescriptorRegistry struct {
	fakeOnChainRegistry
	chainID     string
	builderRow  chaincli.BuilderState
	descRow     chaincli.ServiceDescriptorState
	overrideRow bool
}

func (c customDescriptorRegistry) LatestBlockHeader(context.Context) (string, uint64, error) {
	return c.chainID, 100, nil
}

func (c customDescriptorRegistry) QueryBuilder(ctx context.Context, addr string) (chaincli.BuilderState, error) {
	if c.overrideRow {
		return c.builderRow, nil
	}
	return c.fakeOnChainRegistry.QueryBuilder(ctx, addr)
}

func (c customDescriptorRegistry) QueryServiceDescriptor(context.Context, string, string, uint64) (chaincli.ServiceDescriptorState, error) {
	return c.descRow, nil
}

func TestPopulateExpectedFromChainSelectsStrictlyNexusGRPCEndpoint(t *testing.T) {
	opSG, _ := signer.NewFromBytes(bytes.Repeat([]byte{0x61}, 32), "trueopen")
	svcSG, _ := signer.NewFromBytes(bytes.Repeat([]byte{0x62}, 32), "trueopen")
	vrfPub, _, _ := ed25519.GenerateKey(rand.Reader)
	pinNexus := strings.Repeat("aa", 32)
	pinObjectGW := strings.Repeat("bb", 32)

	base := fakeOnChainRegistry{
		builder:    opSG.Address(),
		endpoint:   "https://grpc.builder.example:8080",
		tlsPinHex:  pinNexus,
		servicePub: strings.ToLower(hex.EncodeToString(svcSG.PubKeyCompressed())),
		serviceAdr: svcSG.Address(),
		vrfPub:     vrfPub,
	}

	// 1. Descriptor with ONLY OBJECT_GATEWAY_HTTPS (no NEXUS_GRPC) must be rejected.
	onlyGateway := customDescriptorRegistry{
		fakeOnChainRegistry: base,
		chainID:             "trueopen-testnet-1",
		descRow: chaincli.ServiceDescriptorState{
			ParticipantType:   servicekey.ParticipantBuilder,
			OperatorAddress:   opSG.Address(),
			DescriptorVersion: 1,
			Endpoints: []chaincli.ServiceEndpoint{
				{
					Kind:            hubv1.ServiceEndpointKind_SERVICE_ENDPOINT_KIND_OBJECT_GATEWAY_HTTPS,
					URI:             "https://s3.builder.example:8443",
					ProtocolVersion: "v1",
					TLSPubKeyHash:   pinObjectGW,
				},
			},
		},
	}
	opts1 := verifyOptions{BuilderAddress: opSG.Address()}
	if err := populateExpectedFromChain(context.Background(), onlyGateway, &opts1); err == nil || !strings.Contains(err.Error(), "no NEXUS_GRPC endpoint") {
		t.Fatalf("expected missing NEXUS_GRPC endpoint rejection, got %v", err)
	}

	// 2. NEXUS_GRPC without TLSPubKeyHash alongside OBJECT_GATEWAY_HTTPS with TLSPubKeyHash must NOT splice across endpoints!
	splitHash := customDescriptorRegistry{
		fakeOnChainRegistry: base,
		chainID:             "trueopen-testnet-1",
		descRow: chaincli.ServiceDescriptorState{
			ParticipantType:   servicekey.ParticipantBuilder,
			OperatorAddress:   opSG.Address(),
			DescriptorVersion: 1,
			Endpoints: []chaincli.ServiceEndpoint{
				{
					Kind:            hubv1.ServiceEndpointKind_SERVICE_ENDPOINT_KIND_NEXUS_GRPC,
					URI:             "https://grpc.builder.example:8080",
					ProtocolVersion: "v1",
					TLSPubKeyHash:   "",
				},
				{
					Kind:            hubv1.ServiceEndpointKind_SERVICE_ENDPOINT_KIND_OBJECT_GATEWAY_HTTPS,
					URI:             "https://s3.builder.example:8443",
					ProtocolVersion: "v1",
					TLSPubKeyHash:   pinObjectGW,
				},
			},
		},
	}
	opts2 := verifyOptions{BuilderAddress: opSG.Address()}
	if err := populateExpectedFromChain(context.Background(), splitHash, &opts2); err == nil || !strings.Contains(err.Error(), "NEXUS_GRPC endpoint") {
		t.Fatalf("expected empty NEXUS_GRPC tls_pubkey_hash rejection without cross-endpoint splicing, got %v", err)
	}

	// 3. Valid multi-endpoint descriptor atomically picks (URI, TLSPubKeyHash) from NEXUS_GRPC and populates ChainID from LatestBlockHeader.
	validMulti := customDescriptorRegistry{
		fakeOnChainRegistry: base,
		chainID:             "trueopen-testnet-1",
		descRow: chaincli.ServiceDescriptorState{
			ParticipantType:   servicekey.ParticipantBuilder,
			OperatorAddress:   opSG.Address(),
			DescriptorVersion: 1,
			Endpoints: []chaincli.ServiceEndpoint{
				{
					Kind:            hubv1.ServiceEndpointKind_SERVICE_ENDPOINT_KIND_NEXUS_GRPC,
					URI:             "https://grpc.builder.example:8080",
					ProtocolVersion: "v1",
					TLSPubKeyHash:   pinNexus,
				},
				{
					Kind:            hubv1.ServiceEndpointKind_SERVICE_ENDPOINT_KIND_OBJECT_GATEWAY_HTTPS,
					URI:             "https://s3.builder.example:8443",
					ProtocolVersion: "v1",
					TLSPubKeyHash:   pinObjectGW,
				},
			},
		},
	}
	opts3 := verifyOptions{BuilderAddress: opSG.Address()}
	if err := populateExpectedFromChain(context.Background(), validMulti, &opts3); err != nil {
		t.Fatalf("valid multi-endpoint descriptor rejected: %v", err)
	}
	if opts3.URL != "https://grpc.builder.example:8080" || opts3.TLSPubKeyHashHex != pinNexus || opts3.ChainID != "trueopen-testnet-1" {
		t.Fatalf("unexpected populated options: URL=%q TLSHash=%q ChainID=%q", opts3.URL, opts3.TLSPubKeyHashHex, opts3.ChainID)
	}

	// 4. Owner mismatch on QueryBuilder must fail closed.
	wrongOwner := validMulti
	wrongOwner.overrideRow = true
	wrongOwner.builderRow = chaincli.BuilderState{Address: types.BuilderRef{Address: "trueopen1wrong"}.Address, CurrentDescriptorVersion: 1}
	opts4 := verifyOptions{BuilderAddress: opSG.Address()}
	if err := populateExpectedFromChain(context.Background(), wrongOwner, &opts4); err == nil || !strings.Contains(err.Error(), "owner mismatch") {
		t.Fatalf("expected QueryBuilder owner mismatch rejection, got %v", err)
	}
}
