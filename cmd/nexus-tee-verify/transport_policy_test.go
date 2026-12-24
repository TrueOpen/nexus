package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/ingresstls"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/tee"
)

func TestTransportPolicyAddressFilteringAndCLIFlags(t *testing.T) {
	t.Run("normalize_url_accepts_only_https", func(t *testing.T) {
		for _, bad := range []string{
			"http://builder.trueopen.example:8080",
			"http://127.0.0.1:8080/v1/tee/attestation",
			"ws://builder.trueopen.example:8080",
			"https://user:pass@builder.trueopen.example:8080",
			"builder.trueopen.example:8080",
		} {
			if got, err := normalizeAttestationURL(bad, ""); err == nil {
				t.Fatalf("normalizeAttestationURL(%q) unexpectedly succeeded: %q", bad, got)
			}
		}
		got, err := normalizeAttestationURL("https://builder.trueopen.example:8080", strings.Repeat("aa", 32))
		if err != nil || !strings.HasPrefix(got, "https://builder.trueopen.example:8080/v1/tee/attestation?nonce=") {
			t.Fatalf("normalizeAttestationURL valid https failed: got=%q err=%v", got, err)
		}
	})

	t.Run("public_unicast_ip_filter_covers_private_linklocal_cgnat_ula_and_ipv6_transitions", func(t *testing.T) {
		blocked := []string{
			"0.0.0.0",
			"127.0.0.1",
			"10.0.0.1",
			"172.16.5.4",
			"192.168.1.1",
			"169.254.169.254",
			"100.64.0.1",
			"192.0.2.1",
			"198.18.0.1",
			"224.0.0.1",
			"::",
			"::1",
			"fe80::1",
			"fc00::1",
			"fd12:3456::1",
			"ff02::1",
			"::ffff:127.0.0.1",
			"::ffff:169.254.169.254",
			"64:ff9b::10.0.0.1",
			"64:ff9b::169.254.169.254",
			"2002:7f00:0001::1",
			"2001:0000:4136:e378:8000:63bf:3fff:fdd2",
			"2001:db8::1",
		}
		for _, ipStr := range blocked {
			addr := netip.MustParseAddr(ipStr)
			if isAllowedAttestationAddr(addr, false) {
				t.Fatalf("non-public IP %s was permitted with allowPrivateIP=false", ipStr)
			}
		}
		for _, pubStr := range []string{"8.8.8.8", "34.87.7.238", "2606:4700:4700::1111"} {
			addr := netip.MustParseAddr(pubStr)
			if !isAllowedAttestationAddr(addr, false) {
				t.Fatalf("public global unicast IP %s was rejected", pubStr)
			}
		}
	})

	t.Run("redirects_rejected_resolved_ip_pinned_and_http_errors_truncated", func(t *testing.T) {
		tmpDir := t.TempDir()
		tlsMat, err := ingresstls.LoadOrCreate(config.IngressTLSConfig{Enabled: true}, tmpDir, []string{"127.0.0.1", "builder.example"})
		if err != nil {
			t.Fatal(err)
		}

		// 1. 302 redirect is never followed even when --allow-private-ip is enabled.
		redirectFollowed := false
		downstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			redirectFollowed = true
			w.WriteHeader(http.StatusOK)
		}))
		defer downstream.Close()

		redirectSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, downstream.URL, http.StatusFound)
		}))
		redirectSrv.TLS = &tls.Config{
			Certificates: []tls.Certificate{tlsMat.Certificate},
			MinVersion:   tls.VersionTLS13,
		}
		redirectSrv.StartTLS()
		defer redirectSrv.Close()

		_, _, err = fetchLiveAttestationWithDialOpts(context.Background(), redirectSrv.URL, "", tlsMat.PubKeyHash, liveDialOptions{
			allowPrivateIP: true,
		})
		if redirectFollowed {
			t.Fatal("HTTP client followed 302 redirect")
		}
		if err == nil || !strings.Contains(err.Error(), "HTTP 302") {
			t.Fatalf("expected HTTP 302 status error without redirect, got %v", err)
		}

		// 2. Hostname resolving to private IP via custom lookupIP is blocked before dialing.
		_, _, err = fetchLiveAttestationWithDialOpts(context.Background(), "https://builder.example:8080", "", tlsMat.PubKeyHash, liveDialOptions{
			allowPrivateIP: false,
			lookupIP: func(context.Context, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "not a permitted public global unicast IP") {
			t.Fatalf("expected private IP resolution rejection, got %v", err)
		}

		// 3. Non-200 error response body is sanitized and truncated to <= 256 bytes, and >20KB 200 OK body fails with size limit.
		noisyErrBody := strings.Repeat("UPSTREAM_DIAGNOSTIC_PAYLOAD_", 400) // 11,200 bytes
		errSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("oversized") == "1" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(bytes.Repeat([]byte("A"), maxLiveAttestationResponseBytes+512))
				return
			}
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("\x00\x07" + noisyErrBody))
		}))
		errSrv.TLS = &tls.Config{
			Certificates: []tls.Certificate{tlsMat.Certificate},
			MinVersion:   tls.VersionTLS13,
		}
		errSrv.StartTLS()
		defer errSrv.Close()

		_, _, err = fetchLiveAttestationWithDialOpts(context.Background(), errSrv.URL, "", tlsMat.PubKeyHash, liveDialOptions{
			allowPrivateIP: true,
		})
		if err == nil || len(err.Error()) > 450 || !strings.HasSuffix(err.Error(), "...") {
			t.Fatalf("expected truncated non-200 error summary, got len=%d err=%v", len(err.Error()), err)
		}

		_, _, err = fetchLiveAttestationWithDialOpts(context.Background(), errSrv.URL+"/v1/tee/attestation?oversized=1", "", tlsMat.PubKeyHash, liveDialOptions{
			allowPrivateIP: true,
		})
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("expected explicit response size limit error, got %v", err)
		}
	})

	t.Run("chain_grpc_tls_gate_inactive_builder_check_and_genoa_auto_root_cn", func(t *testing.T) {
		if err := validateChainGRPCAddr("rpc.trueopen.example:9090", false, nil); err == nil {
			t.Fatal("accepted bare remote --chain-grpc without TLS")
		}
		if err := validateChainGRPCAddr("http://127.evil.example:9090", false, nil); err == nil {
			t.Fatal("accepted non-loopback 127.evil.example host without TLS")
		}
		if err := validateChainGRPCAddr("127.0.0.1:9090", false, nil); err != nil {
			t.Fatalf("rejected loopback 127.0.0.1:9090: %v", err)
		}
		if err := validateChainGRPCAddr("grpcs://rpc.trueopen.example:9090", false, nil); err != nil {
			t.Fatalf("rejected grpcs:// endpoint: %v", err)
		}

		// Build synthetic Genoa root chain PEM to verify --root-cert-chain auto-detects Genoa by CN
		// and active BuilderSet / pending VRF slot work end-to-end.
		tmpDir := t.TempDir()
		now := time.Now().UTC()
		arkPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
		askPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
		vcekPriv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)

		arkTpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ARK-Genoa"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
			SignatureAlgorithm: x509.SHA384WithRSAPSS,
		}
		arkDER, _ := x509.CreateCertificate(rand.Reader, arkTpl, arkTpl, &arkPriv.PublicKey, arkPriv)
		arkCert, _ := x509.ParseCertificate(arkDER)

		askTpl := &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "SEV-Genoa"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
			SignatureAlgorithm: x509.SHA384WithRSAPSS,
		}
		askDER, _ := x509.CreateCertificate(rand.Reader, askTpl, arkCert, &askPriv.PublicKey, arkPriv)
		askCert, _ := x509.ParseCertificate(askDER)

		var chipID [64]byte
		chipID[0] = 0xab
		var meas [48]byte
		meas[0] = 0xcd
		parts := tee.TCBParts{BlSPL: 8, TeeSPL: 0, SnpSPL: 20, UcodeSPL: 68}
		tcbVal, _ := tee.ComposeTCB(parts)
		mustInt := func(v uint8) []byte { b, _ := asn1.Marshal(int(v)); return b }
		prodASN1, _ := asn1.MarshalWithParams("Genoa-B1", "ia5")
		vcekTpl := &x509.Certificate{
			SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "SEV-VCEK"},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
			SignatureAlgorithm: x509.SHA384WithRSAPSS,
			ExtraExtensions: []pkix.Extension{
				{Id: tee.OIDStructVersion, Value: mustInt(0)},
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
		rootPEMFile := filepath.Join(tmpDir, "genoa_roots.pem")
		vcekFile := filepath.Join(tmpDir, "genoa_vcek.der")
		_ = os.WriteFile(rootPEMFile, append(
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: askDER}),
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: arkDER})...,
		), 0o600)
		_ = os.WriteFile(vcekFile, vcekDER, 0o600)

		tlsMat, _ := ingresstls.LoadOrCreate(config.IngressTLSConfig{Enabled: true}, tmpDir, []string{"127.0.0.1"})
		opSG, _ := signer.NewFromBytes(bytes.Repeat([]byte{0x31}, 32), "trueopen")
		svcSG, _ := signer.NewFromBytes(bytes.Repeat([]byte{0x32}, 32), "trueopen")
		vrfActive, _, _ := ed25519.GenerateKey(rand.Reader)
		vrfPending, _, _ := ed25519.GenerateKey(rand.Reader)

		fakeBin := filepath.Join(tmpDir, "nexus")
		_ = os.WriteFile(fakeBin, []byte("nexus-genoa-bin"), 0o755)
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

		genoaProv := &genoaTestProvider{
			testLiveSNPProvider: testLiveSNPProvider{
				vcekPriv: vcekPriv, vcekDER: vcekDER, chipID: chipID, measurement: meas, tcb: tcbVal,
			},
		}
		teeSvc, err := tee.NewService(context.Background(), tee.ServiceDeps{
			Config: cfg, Provider: genoaProv,
			BuilderAddress: opSG.Address(), TLSPubKeySPKI: tlsMat.Leaf.RawSubjectPublicKeyInfo,
			ServicePubKey: svcSG.PubKeyCompressed(), ServiceAddress: svcSG.Address(),
			VRFPubKey: vrfPending, ExecutablePath: fakeBin,
		})
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		mux.Handle("GET "+tee.AttestationPath, teeSvc.Handler())
		srv := httptest.NewUnstartedServer(mux)
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{tlsMat.Certificate}, MinVersion: tls.VersionTLS13}
		srv.StartTLS()
		defer srv.Close()

		inactiveChain := fakeOnChainRegistry{
			builder: opSG.Address(), endpoint: srv.URL, tlsPinHex: tlsMat.PubKeyHash,
			servicePub: strings.ToLower(hex.EncodeToString(svcSG.PubKeyCompressed())),
			serviceAdr: svcSG.Address(), vrfPub: vrfActive, pendingVRFPub: vrfPending,
			inactive: true,
		}

		// Inactive Builder MUST fail by default.
		if _, err := executeVerify(context.Background(), verifyOptions{
			ChainID:          "trueopen-testnet-1",
			BuilderAddress:   opSG.Address(),
			RootCertChainPEM: rootPEMFile,
			AllowPrivateIP:   true,
		}, inactiveChain); err == nil || !strings.Contains(err.Error(), "not in the active BuilderSet") {
			t.Fatalf("expected inactive BuilderSet rejection, got %v", err)
		}

		// With --allow-inactive-builder, --min-tcb, and Genoa CN auto-detection, verification succeeds
		// and reports OnChainActiveBuilder=false, ProductLine=Genoa, MatchedVRFSlot=pending.
		res, err := executeVerify(context.Background(), verifyOptions{
			ChainID:              "trueopen-testnet-1",
			BuilderAddress:       opSG.Address(),
			BinarySHA256Hex:      hex.EncodeToString(binHash[:]),
			MeasurementHex:       hex.EncodeToString(meas[:]),
			MinTCBSpec:           "bl=8,tee=0,snp=20,ucode=68",
			RootCertChainPEM:     rootPEMFile,
			AllowPendingVRF:      true,
			AllowInactiveBuilder: true,
			AllowPrivateIP:       true,
		}, inactiveChain)
		if err != nil {
			t.Fatalf("expected Genoa + allow-inactive-builder + pending-vrf verification to pass, got %v", err)
		}
		if res.ProductLine != "Genoa" || res.OnChainActiveBuilder || res.MatchedVRFSlot != "pending" {
			rawJSON, _ := json.Marshal(res)
			t.Fatalf("unexpected verification result: %s", rawJSON)
		}
	})

	t.Run("cli_version_flag_outputs_build_metadata", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := runCLI([]string{"-version"}, &stdout, &stderr)
		if code != 0 || !strings.Contains(stdout.String(), "nexus-tee-verify") || !strings.Contains(stdout.String(), "commit_id:") {
			t.Fatalf("unexpected -version output: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
	})
}

type genoaTestProvider struct {
	testLiveSNPProvider
}

func (p *genoaTestProvider) GetSNPQuote(ctx context.Context, reportData [64]byte) (tee.RawSNPQuote, error) {
	q, err := p.testLiveSNPProvider.GetSNPQuote(ctx, reportData)
	if err != nil {
		return q, err
	}
	// Set CPUID Family 0x19, Model 0x11 (Genoa) and re-sign.
	q.Report[0x188], q.Report[0x189] = 0x19, 0x11
	return resignSNPReport(q, p.vcekPriv)
}

func resignSNPReport(q tee.RawSNPQuote, priv *ecdsa.PrivateKey) (tee.RawSNPQuote, error) {
	h := cryptoSHA384(q.Report[:tee.SNPSignedBodySize])
	rSig, sSig, err := ecdsa.Sign(rand.Reader, priv, h)
	if err != nil {
		return q, err
	}
	if err := tee.EncodeECDSAP384SignatureToSNP(q.Report[:], rSig, sSig); err != nil {
		return q, err
	}
	return q, nil
}

func cryptoSHA384(b []byte) []byte {
	sum := sha512.Sum384(b)
	return sum[:]
}
