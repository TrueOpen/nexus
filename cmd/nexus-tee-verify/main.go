// Command nexus-tee-verify is the standalone, zero-trust third-party verifier for TrueOpen TEE
// Builders (AMD SEV-SNP). Given ONLY on-chain Builder registration data (queried directly from a
// chain gRPC endpoint or supplied via flags) and expected reproducible build hashes, it fetches and
// verifies the Builder's hardware attestation 100% offline against embedded official AMD roots.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/tee"
)

type verifyOptions struct {
	URL              string
	BundleFile       string
	ChainGRPC        string
	ChainID          string
	Bech32Prefix     string
	BuilderAddress   string
	TLSPubKeyHashHex string
	ServicePubKeyHex string
	VRFPubKeyHex     string
	MeasurementHex   string
	BinarySHA256Hex  string
	NonceHex         string
	StaticQuote      bool
	AllowPendingVRF  bool
	RootCertChainPEM string
	Timeout          time.Duration
	JSONOutput       bool
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nexus-tee-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var opts verifyOptions
	fs.StringVar(&opts.URL, "url", "", "Builder base HTTPS URL or full /v1/tee/attestation URL (auto-discovered when --chain-grpc is set)")
	fs.StringVar(&opts.BundleFile, "bundle-file", "", "Verify an offline saved attestation JSON file instead of querying HTTPS")
	fs.StringVar(&opts.ChainGRPC, "chain-grpc", "", "Chain/Hub gRPC address (e.g. https://rpc.trueopen.example:9090) to look up registered Builder keys on-chain")
	fs.StringVar(&opts.ChainID, "chain-id", "", "Expected chain_id bound in REPORT_DATA")
	fs.StringVar(&opts.Bech32Prefix, "bech32-prefix", "trueopen", "Bech32 account prefix for on-chain service key verification")
	fs.StringVar(&opts.BuilderAddress, "builder-address", "", "Expected canonical Builder operator address")
	fs.StringVar(&opts.TLSPubKeyHashHex, "tls-pubkey-hash", "", "Expected 32-byte hex TLS SPKI SHA-256 (auto-queried with --chain-grpc)")
	fs.StringVar(&opts.ServicePubKeyHex, "service-pubkey", "", "Expected 33-byte hex compressed secp256k1 service pubkey (auto-queried with --chain-grpc)")
	fs.StringVar(&opts.VRFPubKeyHex, "vrf-pubkey", "", "Expected 32-byte hex Ed25519 VRF pubkey (auto-queried with --chain-grpc)")
	fs.StringVar(&opts.MeasurementHex, "measurement", "", "Expected 48-byte hex SEV-SNP launch MEASUREMENT (LAUNCH_DIGEST)")
	fs.StringVar(&opts.BinarySHA256Hex, "binary-sha256", "", "Expected 32-byte hex reproducible SHA-256 of the nexus binary")
	fs.StringVar(&opts.NonceHex, "nonce", "", "Explicit 32-byte hex challenge nonce (default: auto-generate fresh 32B cryptographic nonce on live --url)")
	fs.BoolVar(&opts.StaticQuote, "static", false, "Fetch cached static attestation without ?nonce challenge")
	fs.BoolVar(&opts.AllowPendingVRF, "allow-pending-vrf", true, "Accept on-chain PendingPubKey when ActivePubKey is not yet cut over at epoch boundary")
	fs.StringVar(&opts.RootCertChainPEM, "root-cert-chain", "", "Optional custom ASK+ARK PEM file (defaults to embedded official AMD Milan/Genoa roots)")
	fs.DurationVar(&opts.Timeout, "timeout", 20*time.Second, "Network query timeout")
	fs.BoolVar(&opts.JSONOutput, "json", false, "Emit machine-readable JSON verification result")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	ctx, cancel := context.WithTimeout(context.Background(), opts.Timeout)
	defer cancel()

	res, err := executeVerify(ctx, opts, nil)
	if err != nil {
		if opts.JSONOutput {
			out, _ := json.Marshal(map[string]any{"verified": false, "error": err.Error()})
			fmt.Fprintln(stdout, string(out))
		} else {
			fmt.Fprintf(stderr, "VERIFICATION FAILED: %v\n", err)
		}
		return 1
	}

	if opts.JSONOutput {
		payload := struct {
			Verified bool                    `json:"verified"`
			Result   *tee.VerificationResult `json:"result"`
		}{Verified: true, Result: res}
		out, _ := json.MarshalIndent(payload, "", "  ")
		fmt.Fprintln(stdout, string(out))
		return 0
	}

	fmt.Fprintln(stdout, "VERIFICATION PASSED (AMD SEV-SNP Hardware Attestation + On-Chain Identity Bound)")
	fmt.Fprintf(stdout, "  tee_type:         %s (%s, report v%d, VMPL=%d, DEBUG=%v)\n",
		res.TEEType, res.ProductLine, res.ReportVersion, res.VMPL, res.DebugEnabled)
	fmt.Fprintf(stdout, "  chain_id:         %s\n", res.ChainID)
	fmt.Fprintf(stdout, "  builder_address:  %s\n", res.BuilderAddress)
	fmt.Fprintf(stdout, "  tls_pubkey_hash:  %s\n", res.TLSPubKeyHash)
	fmt.Fprintf(stdout, "  service_pubkey:   %s\n", res.ServicePubKeyHex)
	fmt.Fprintf(stdout, "  vrf_pubkey:       %s\n", res.VRFPubKeyHex)
	fmt.Fprintf(stdout, "  measurement:      %s\n", res.MeasurementHex)
	fmt.Fprintf(stdout, "  binary_sha256:    %s\n", res.BinarySHA256Hex)
	fmt.Fprintf(stdout, "  reported_tcb:     0x%016x (bl=%d tee=%d snp=%d ucode=%d)\n",
		res.ReportedTCB, res.ReportedTCBParts.BlSPL, res.ReportedTCBParts.TeeSPL,
		res.ReportedTCBParts.SnpSPL, res.ReportedTCBParts.UcodeSPL)
	if res.NonceHex != "" {
		fmt.Fprintf(stdout, "  challenge_nonce:  %s\n", res.NonceHex)
	}
	return 0
}

type chainIdentityReader interface {
	QueryBuilder(ctx context.Context, addr string) (chaincli.BuilderState, error)
	QueryServiceDescriptor(ctx context.Context, participantType, operatorAddr string, version uint64) (chaincli.ServiceDescriptorState, error)
	QueryCurrentServiceKey(ctx context.Context, participantType, operatorAddr string) (chaincli.ServiceKeyState, error)
	QueryVrfKey(ctx context.Context, participantType, operator string) (chaincli.VrfKey, error)
}

func executeVerify(ctx context.Context, opts verifyOptions, customChain chainIdentityReader) (*tee.VerificationResult, error) {
	if strings.TrimSpace(opts.BundleFile) != "" && strings.TrimSpace(opts.URL) != "" {
		return nil, errors.New("specify either --bundle-file or --url, not both")
	}

	// 1. Resolve on-chain registered Builder keys if --chain-grpc (or injected customChain) is provided.
	if strings.TrimSpace(opts.ChainGRPC) != "" || customChain != nil {
		if strings.TrimSpace(opts.BuilderAddress) == "" {
			return nil, errors.New("--builder-address is required when querying --chain-grpc")
		}
		reader := customChain
		if reader == nil {
			quietLog := slog.New(slog.NewTextHandler(io.Discard, nil))
			c := chaincli.New(quietLog, config.ChainConfig{
				GRPCAddr: strings.TrimSpace(opts.ChainGRPC),
				ChainID:  strings.TrimSpace(opts.ChainID),
			})
			defer func() { _ = c.Stop(context.Background()) }()
			reader = c
		}
		if err := populateExpectedFromChain(ctx, reader, &opts); err != nil {
			return nil, err
		}
	}

	var customRoots *tee.AMDRootChain
	if strings.TrimSpace(opts.RootCertChainPEM) != "" {
		pemBytes, err := os.ReadFile(strings.TrimSpace(opts.RootCertChainPEM))
		if err != nil {
			return nil, fmt.Errorf("read --root-cert-chain: %w", err)
		}
		customRoots, err = tee.ParseCertChainPEM("Milan", pemBytes)
		if err != nil {
			return nil, fmt.Errorf("parse --root-cert-chain: %w", err)
		}
	}

	var bundle tee.AttestationBundle
	var livePeerSPKI []byte
	expectedNonce := strings.TrimSpace(opts.NonceHex)

	if strings.TrimSpace(opts.BundleFile) != "" {
		raw, err := os.ReadFile(strings.TrimSpace(opts.BundleFile))
		if err != nil {
			return nil, fmt.Errorf("read bundle file: %w", err)
		}
		if err := json.Unmarshal(raw, &bundle); err != nil {
			return nil, fmt.Errorf("decode attestation bundle JSON: %w", err)
		}
	} else {
		if strings.TrimSpace(opts.URL) == "" {
			return nil, errors.New("either --url, --bundle-file, or --chain-grpc (for endpoint discovery) is required")
		}
		if !opts.StaticQuote && expectedNonce == "" {
			var nonce [tee.ChallengeNonceBytes]byte
			if _, err := rand.Read(nonce[:]); err != nil {
				return nil, fmt.Errorf("generate challenge nonce: %w", err)
			}
			expectedNonce = hex.EncodeToString(nonce[:])
		}
		fetched, peerSPKI, err := fetchLiveAttestation(ctx, opts.URL, expectedNonce, opts.TLSPubKeyHashHex)
		if err != nil {
			return nil, err
		}
		bundle = *fetched
		livePeerSPKI = peerSPKI
	}

	expected := tee.ExpectedPolicy{
		ChainID:          opts.ChainID,
		BuilderAddress:   opts.BuilderAddress,
		TLSPubKeyHashHex: opts.TLSPubKeyHashHex,
		ServicePubKeyHex: opts.ServicePubKeyHex,
		VRFPubKeyHex:     opts.VRFPubKeyHex,
		MeasurementHex:   opts.MeasurementHex,
		BinarySHA256Hex:  opts.BinarySHA256Hex,
		ExpectedNonceHex: expectedNonce,
		AllowAnyNonce:    opts.BundleFile != "" && expectedNonce == "" && !opts.StaticQuote,
		LivePeerTLSSPKI:  livePeerSPKI,
		TrustedRootChain: customRoots,
	}
	return tee.VerifyAttestationBundle(&bundle, expected)
}

func populateExpectedFromChain(ctx context.Context, chain chainIdentityReader, opts *verifyOptions) error {
	addr := strings.TrimSpace(opts.BuilderAddress)
	bState, err := chain.QueryBuilder(ctx, addr)
	if err != nil {
		return fmt.Errorf("on-chain QueryBuilder(%s): %w", addr, err)
	}
	if bState.CurrentDescriptorVersion == 0 {
		return fmt.Errorf("on-chain Builder %s has no registered service descriptor", addr)
	}
	desc, err := chain.QueryServiceDescriptor(ctx, servicekey.ParticipantBuilder, addr, bState.CurrentDescriptorVersion)
	if err != nil {
		return fmt.Errorf("on-chain QueryServiceDescriptor(%s, v%d): %w", addr, bState.CurrentDescriptorVersion, err)
	}
	var discoveredURI, discoveredTLSHash string
	for _, ep := range desc.Endpoints {
		if ep.Kind == hubv1.ServiceEndpointKind_SERVICE_ENDPOINT_KIND_NEXUS_GRPC ||
			ep.Kind == hubv1.ServiceEndpointKind_SERVICE_ENDPOINT_KIND_OBJECT_GATEWAY_HTTPS {
			if discoveredURI == "" {
				discoveredURI = ep.URI
			}
			if discoveredTLSHash == "" && ep.TLSPubKeyHash != "" {
				discoveredTLSHash = ep.TLSPubKeyHash
			}
		}
	}
	if discoveredTLSHash == "" {
		return fmt.Errorf("on-chain ServiceDescriptor for %s carries no tls_pubkey_hash", addr)
	}
	if opts.TLSPubKeyHashHex == "" {
		opts.TLSPubKeyHashHex = discoveredTLSHash
	} else if !strings.EqualFold(opts.TLSPubKeyHashHex, discoveredTLSHash) {
		return fmt.Errorf("flag --tls-pubkey-hash %s mismatches on-chain %s", opts.TLSPubKeyHashHex, discoveredTLSHash)
	}
	if opts.URL == "" && opts.BundleFile == "" {
		opts.URL = discoveredURI
	}

	prefix := strings.TrimSpace(opts.Bech32Prefix)
	if prefix == "" {
		prefix = "trueopen"
	}
	svcPubBytes, _, err := servicekey.Current(ctx, chain, prefix, servicekey.ParticipantBuilder, addr)
	if err != nil {
		return fmt.Errorf("on-chain QueryCurrentServiceKey(%s): %w", addr, err)
	}
	onChainSvcHex := hex.EncodeToString(svcPubBytes)
	if opts.ServicePubKeyHex == "" {
		opts.ServicePubKeyHex = onChainSvcHex
	} else if !strings.EqualFold(opts.ServicePubKeyHex, onChainSvcHex) {
		return fmt.Errorf("flag --service-pubkey %s mismatches on-chain %s", opts.ServicePubKeyHex, onChainSvcHex)
	}

	vrfRow, err := chain.QueryVrfKey(ctx, servicekey.ParticipantBuilder, addr)
	if err != nil {
		return fmt.Errorf("on-chain QueryVrfKey(%s): %w", addr, err)
	}
	vrfBytes := vrfRow.ActivePubKey
	if len(vrfBytes) == 0 && opts.AllowPendingVRF {
		vrfBytes = vrfRow.PendingPubKey
	}
	if len(vrfBytes) == 0 {
		return fmt.Errorf("on-chain Builder %s has no active (or pending) VRF public key", addr)
	}
	onChainVRFHex := hex.EncodeToString(vrfBytes)
	if opts.VRFPubKeyHex == "" {
		opts.VRFPubKeyHex = onChainVRFHex
	} else if !strings.EqualFold(opts.VRFPubKeyHex, onChainVRFHex) {
		return fmt.Errorf("flag --vrf-pubkey %s mismatches on-chain %s", opts.VRFPubKeyHex, onChainVRFHex)
	}
	return nil
}

func fetchLiveAttestation(ctx context.Context, rawURL, nonceHex, pinnedTLSHashHex string) (*tee.AttestationBundle, []byte, error) {
	targetURL, err := normalizeAttestationURL(rawURL, nonceHex)
	if err != nil {
		return nil, nil, err
	}
	wantPin := strings.ToLower(strings.TrimSpace(pinnedTLSHashHex))

	// Nexus terminates TLS with a self-signed ECDSA P-256 certificate pinned by SPKI SHA-256 on chain
	// (identical to trueopen-sdk PinnedHttpsAgent and cortex tlstrust).
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // Verified strictly via VerifyPeerCertificate SPKI SHA-256 below.
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("builder presented no TLS peer certificate")
			}
			leaf, parseErr := x509.ParseCertificate(rawCerts[0])
			if parseErr != nil {
				return fmt.Errorf("parse builder TLS leaf certificate: %w", parseErr)
			}
			sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			gotHex := hex.EncodeToString(sum[:])
			if wantPin != "" && gotHex != wantPin {
				return fmt.Errorf("TLS SPKI pin mismatch: peer presented %s, on-chain expected %s", gotHex, wantPin)
			}
			return nil
		},
	}

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   tlsCfg,
			ForceAttemptHTTP2: true,
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("fetch %s: %w", targetURL, err)
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, tee.MaxOnChainAttestationBytes+4096))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, nil, fmt.Errorf("read attestation body: %w", readErr)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("GET %s returned HTTP %d: %s", targetURL, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var peerSPKI []byte
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		peerSPKI = append([]byte(nil), resp.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo...)
	}
	var bundle tee.AttestationBundle
	if err := json.Unmarshal(body, &bundle); err != nil {
		return nil, nil, fmt.Errorf("decode attestation JSON: %w", err)
	}
	return &bundle, peerSPKI, nil
}

func normalizeAttestationURL(rawURL, nonceHex string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("invalid builder URL %q", rawURL)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = tee.AttestationPath
	}
	if nonceHex != "" {
		q := u.Query()
		q.Set("nonce", nonceHex)
		u.RawQuery = q.Encode()
	}
	return u.String(), nil
}
