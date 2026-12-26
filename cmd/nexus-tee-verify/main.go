// Command nexus-tee-verify is the standalone third-party verifier for TrueOpen TEE Builders (AMD
// SEV-SNP). Given on-chain Builder registration data (queried from a chain gRPC endpoint or supplied
// via flags), it fetches the Builder's hardware attestation, verifies it against the embedded AMD
// roots, and states which claims the report proves, which it does not, and which the machine only
// reports about itself. It prints PASSED and exits 0 only when no claim is left unproven; exit code
// 3 means the report is valid but incomplete, 1 that a check failed (see claims.go).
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
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/tee"
)

// Injected at build time via -ldflags "-X main.version=... -X main.commitID=... -X main.buildTime=...".
var (
	version   = "dev"
	commitID  = "none"
	buildTime = "unknown"
)

const (
	maxLiveAttestationResponseBytes = tee.MaxOnChainAttestationBytes + 4096
	maxHTTPErrorPreviewBytes        = 256
)

type verifyOptions struct {
	URL                    string
	BundleFile             string
	ChainGRPC              string
	ChainID                string
	Bech32Prefix           string
	BuilderAddress         string
	TLSPubKeyHashHex       string
	ServicePubKeyHex       string
	VRFPubKeyHex           string
	MeasurementHex         string
	MeasurementIsFullImage bool
	BinarySHA256Hex        string
	ImageManifestFile      string
	FirmwareEndorsement    string
	RejectMeasurements     string
	ProductLine            string
	MinTCBSpec             string
	CRLFile                string
	NonceHex               string
	ReleaseList            string
	ReleaseKeys            []string
	ReleaseThreshold       int
	StaticQuote            bool
	AllowPendingVRF        bool
	AllowPrivateIP         bool
	AllowInsecureChainGRPC bool
	AllowInactiveBuilder   bool
	AllowUnsealedKeys      bool
	AllowUnpinned          bool
	RootCertChainPEM       string
	Timeout                time.Duration
	JSONOutput             bool
	PrintVersion           bool

	// Internal hooks / derived state populated from chain or unit tests.
	pendingVRFPubKeyHex  string
	vrfSlotHint          string
	onChainActiveBuilder bool
	releases             *tee.ReleaseList
	lookupIP             func(ctx context.Context, host string) ([]netip.Addr, error)
}

func main() {
	os.Exit(runCLI(os.Args[1:], os.Stdout, os.Stderr))
}

func runCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "watch" {
		return runWatch(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "release" {
		return runRelease(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("nexus-tee-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var opts verifyOptions
	fs.StringVar(&opts.URL, "url", "", "Builder base HTTPS URL or full /v1/tee/attestation HTTPS URL (auto-discovered when --chain-grpc is set)")
	fs.StringVar(&opts.BundleFile, "bundle-file", "", "Verify an offline saved attestation JSON file instead of querying HTTPS")
	fs.StringVar(&opts.ChainGRPC, "chain-grpc", "", "Chain/Hub gRPC address (https:// or grpcs:// required for non-loopback endpoints)")
	fs.StringVar(&opts.ChainID, "chain-id", "", "Expected chain_id bound in REPORT_DATA")
	fs.StringVar(&opts.Bech32Prefix, "bech32-prefix", "trueopen", "Bech32 account prefix for on-chain service key verification")
	fs.StringVar(&opts.BuilderAddress, "builder-address", "", "Expected canonical Builder operator address")
	fs.StringVar(&opts.TLSPubKeyHashHex, "tls-pubkey-hash", "", "Expected 32-byte hex TLS SPKI SHA-256 (auto-queried with --chain-grpc)")
	fs.StringVar(&opts.ServicePubKeyHex, "service-pubkey", "", "Expected 33-byte hex compressed secp256k1 service pubkey (auto-queried with --chain-grpc)")
	fs.StringVar(&opts.VRFPubKeyHex, "vrf-pubkey", "", "Expected 32-byte hex Ed25519 VRF pubkey (auto-queried with --chain-grpc)")
	fs.StringVar(&opts.MeasurementHex, "measurement", "", "Expected 48-byte hex SEV-SNP launch MEASUREMENT (LAUNCH_DIGEST); proves the running code only together with --measurement-is-full-image")
	fs.BoolVar(&opts.MeasurementIsFullImage, "measurement-is-full-image", false, "State that the --measurement value covers firmware, kernel, initrd, root filesystem and nexus. Refused for Compute Engine, where it covers only the guest firmware; use --image-manifest there")
	fs.StringVar(&opts.ImageManifestFile, "image-manifest", "", "Manifest of the expected image (image.json of the image build); proves the running code through the vTPM quote of the boot chain")
	fs.StringVar(&opts.FirmwareEndorsement, "firmware-endorsement", "", "File with Google's signed endorsement of the guest firmware, or \"auto\" to download it for the reported measurement (the signature is checked against the embedded Google root)")
	fs.StringVar(&opts.RejectMeasurements, "reject-measurements", "", "File with SEV-SNP launch measurements to refuse even though Google signed them, one 48-byte hex value per line, # starts a comment")
	fs.StringVar(&opts.BinarySHA256Hex, "binary-sha256", "", "Expected 32-byte hex SHA-256 of the nexus binary; compared with what the machine reports about itself, which never proves the running code")
	fs.StringVar(&opts.ProductLine, "product-line", "", "Expected AMD EPYC product line (Milan, Genoa, or Turin; required when --min-tcb is set)")
	fs.StringVar(&opts.MinTCBSpec, "min-tcb", "", "Minimum acceptable firmware/microcode TCB floor (e.g. bl=4,tee=0,snp=31,ucode=225)")
	fs.StringVar(&opts.CRLFile, "crl-file", "", "PEM or DER X.509 CRL file signed by AMD ARK/ASK, or \"auto\" to download it from AMD (the signature is checked against the AMD root)")
	fs.StringVar(&opts.NonceHex, "nonce", "", "Explicit 32-byte hex challenge nonce (default: auto-generate fresh 32B cryptographic nonce on live --url)")
	fs.BoolVar(&opts.StaticQuote, "static", false, "Fetch cached static attestation without ?nonce challenge")
	fs.BoolVar(&opts.AllowPendingVRF, "allow-pending-vrf", true, "Accept on-chain PendingPubKey during epoch transition")
	addReleaseFlags(fs, &opts)
	fs.BoolVar(&opts.AllowPrivateIP, "allow-private-ip", false, "Allow loopback or private network addresses when connecting to --url (local integration only)")
	fs.BoolVar(&opts.AllowInsecureChainGRPC, "allow-insecure-chain-grpc", false, "Allow non-TLS remote --chain-grpc endpoint (not recommended)")
	fs.BoolVar(&opts.AllowInactiveBuilder, "allow-inactive-builder", false, "Allow verifying a registered Builder that is not in the active BuilderSet")
	fs.BoolVar(&opts.AllowUnsealedKeys, "allow-unsealed-keys", false, "Allow security_policy.hardware_sealing_enabled=false for ephemeral-only mode")
	fs.BoolVar(&opts.AllowUnpinned, "allow-unpinned", false, "Inspect the hardware report without all anchors and exit 0 even when claims are not proven; the result still says so")
	fs.StringVar(&opts.RootCertChainPEM, "root-cert-chain", "", "Optional custom ASK+ARK PEM file (defaults to embedded official AMD Milan/Genoa roots)")
	fs.DurationVar(&opts.Timeout, "timeout", 20*time.Second, "Network query timeout")
	fs.BoolVar(&opts.JSONOutput, "json", false, "Emit machine-readable JSON verification result")
	fs.BoolVar(&opts.PrintVersion, "version", false, "Print version information and exit")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if opts.PrintVersion {
		v := version
		if v == "" {
			v = "dev"
		}
		c := commitID
		if c == "" {
			c = "none"
		}
		bt := buildTime
		if bt == "" {
			bt = "unknown"
		}
		fmt.Fprintf(stdout, "nexus-tee-verify %s\ncommit_id: %s\nbuild_time: %s\nruntime: %s %s/%s\n",
			v, c, bt, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	}

	ctx, cancel := context.WithTimeout(context.Background(), opts.Timeout)
	defer cancel()

	var err error
	if opts.ReleaseList != "" {
		opts.releases, _, err = loadReleaseList(ctx, opts)
	}
	var res *tee.VerificationResult
	if err == nil {
		res, err = executeVerifyWithOutput(ctx, opts, nil, stderr)
	}
	if err != nil {
		if opts.JSONOutput {
			out, _ := json.Marshal(map[string]any{"verified": false, "error": err.Error()})
			fmt.Fprintln(stdout, string(out))
		} else {
			fmt.Fprintf(stderr, "VERIFICATION FAILED: %v\n", err)
		}
		return exitFailed
	}

	report := buildVerificationReport(opts, res)
	if opts.JSONOutput {
		out, _ := json.MarshalIndent(report, "", "  ")
		fmt.Fprintln(stdout, string(out))
		return report.exitCode(opts.AllowUnpinned)
	}

	report.print(stdout)
	fmt.Fprintf(stdout, "  tee_type:         %s (%s, report v%d, VMPL=%d, DEBUG=%v)\n",
		res.TEEType, res.ProductLine, res.ReportVersion, res.VMPL, res.DebugEnabled)
	fmt.Fprintf(stdout, "  chain_id:         %s\n", res.ChainID)
	fmt.Fprintf(stdout, "  builder_address:  %s (active_builder_set=%v)\n", res.BuilderAddress, res.OnChainActiveBuilder)
	fmt.Fprintf(stdout, "  tls_pubkey_hash:  %s\n", res.TLSPubKeyHash)
	fmt.Fprintf(stdout, "  service_pubkey:   %s\n", res.ServicePubKeyHex)
	if res.MatchedVRFSlot != "" {
		fmt.Fprintf(stdout, "  vrf_pubkey:       %s (slot=%s)\n", res.VRFPubKeyHex, res.MatchedVRFSlot)
	} else {
		fmt.Fprintf(stdout, "  vrf_pubkey:       %s\n", res.VRFPubKeyHex)
	}
	fmt.Fprintf(stdout, "  measurement:      %s\n", res.MeasurementHex)
	fmt.Fprintf(stdout, "  binary_sha256:    %s\n", res.BinarySHA256Hex)
	fmt.Fprintf(stdout, "  reported_tcb:     0x%016x (bl=%d tee=%d snp=%d ucode=%d)\n",
		res.ReportedTCB, res.ReportedTCBParts.BlSPL, res.ReportedTCBParts.TeeSPL,
		res.ReportedTCBParts.SnpSPL, res.ReportedTCBParts.UcodeSPL)
	if res.BootChain != nil {
		vm := res.BootChain.Instance
		fmt.Fprintf(stdout, "  google_vm:        %s (id %d, zone %s, project %s)\n", vm.Name, vm.InstanceID, vm.Zone, vm.ProjectID)
	}
	if res.NonceHex != "" {
		fmt.Fprintf(stdout, "  challenge_nonce:  %s\n", res.NonceHex)
	}
	return report.exitCode(opts.AllowUnpinned)
}

type chainIdentityReader interface {
	LatestHeight(ctx context.Context) (uint64, error)
	QueryBuilderSetAtHeight(ctx context.Context, height uint64) (chaincli.BuilderSet, error)
	QueryBuilder(ctx context.Context, addr string) (chaincli.BuilderState, error)
	QueryServiceDescriptor(ctx context.Context, participantType, operatorAddr string, version uint64) (chaincli.ServiceDescriptorState, error)
	QueryCurrentServiceKey(ctx context.Context, participantType, operatorAddr string) (chaincli.ServiceKeyState, error)
	QueryVrfKey(ctx context.Context, participantType, operator string) (chaincli.VrfKey, error)
}

func executeVerify(ctx context.Context, opts verifyOptions, customChain chainIdentityReader) (*tee.VerificationResult, error) {
	return executeVerifyWithOutput(ctx, opts, customChain, io.Discard)
}

func executeVerifyWithOutput(ctx context.Context, opts verifyOptions, customChain chainIdentityReader, warnOut io.Writer) (*tee.VerificationResult, error) {
	if strings.TrimSpace(opts.BundleFile) != "" && strings.TrimSpace(opts.URL) != "" {
		return nil, errors.New("specify either --bundle-file or --url, not both")
	}

	var minTCB *tee.TCBParts
	if spec := strings.TrimSpace(opts.MinTCBSpec); spec != "" {
		parsedTCB, err := tee.ParseMinTCB(spec)
		if err != nil {
			return nil, fmt.Errorf("parse --min-tcb: %w", err)
		}
		minTCB = &parsedTCB
	}

	// 1. Resolve on-chain registered Builder keys and active BuilderSet status if --chain-grpc (or injected customChain) is provided.
	if strings.TrimSpace(opts.ChainGRPC) != "" || customChain != nil {
		if strings.TrimSpace(opts.BuilderAddress) == "" {
			return nil, errors.New("--builder-address is required when querying --chain-grpc")
		}
		if rawGRPC := strings.TrimSpace(opts.ChainGRPC); rawGRPC != "" {
			if err := validateChainGRPCAddr(rawGRPC, opts.AllowInsecureChainGRPC, warnOut); err != nil {
				return nil, err
			}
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

	if err := validateMandatoryVerificationAnchors(opts); err != nil {
		return nil, err
	}

	var customRoots *tee.AMDRootChain
	if strings.TrimSpace(opts.RootCertChainPEM) != "" {
		pemBytes, err := os.ReadFile(strings.TrimSpace(opts.RootCertChainPEM))
		if err != nil {
			return nil, fmt.Errorf("read --root-cert-chain: %w", err)
		}
		customRoots, err = tee.ParseCertChainPEM(strings.TrimSpace(opts.ProductLine), pemBytes)
		if err != nil {
			return nil, fmt.Errorf("parse --root-cert-chain: %w", err)
		}
		if strings.TrimSpace(opts.ProductLine) == "" {
			opts.ProductLine = customRoots.ProductLine
		}
	}

	var bundle tee.AttestationBundle
	var livePeerSPKI []byte
	requireLivePeerTLS := false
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
		fetched, peerSPKI, err := fetchLiveAttestationWithDialOpts(ctx, opts.URL, expectedNonce, opts.TLSPubKeyHashHex, liveDialOptions{
			allowPrivateIP: opts.AllowPrivateIP,
			lookupIP:       opts.lookupIP,
		})
		if err != nil {
			return nil, err
		}
		bundle = *fetched
		livePeerSPKI = peerSPKI
		requireLivePeerTLS = true
	}

	var image *tee.ImageManifest
	if path := strings.TrimSpace(opts.ImageManifestFile); path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read --image-manifest: %w", err)
		}
		if image, err = tee.ParseImageManifest(raw); err != nil {
			return nil, err
		}
	}
	rejected, err := loadRejectedMeasurements(opts.RejectMeasurements)
	if err != nil {
		return nil, err
	}
	expected := tee.ExpectedPolicy{
		Image:                image,
		RejectedMeasurements: rejected,
		ChainID:              opts.ChainID,
		BuilderAddress:       opts.BuilderAddress,
		TLSPubKeyHashHex:     opts.TLSPubKeyHashHex,
		ServicePubKeyHex:     opts.ServicePubKeyHex,
		VRFPubKeyHex:         opts.VRFPubKeyHex,
		PendingVRFPubKeyHex:  opts.pendingVRFPubKeyHex,
		VRFSlotHint:          opts.vrfSlotHint,
		MeasurementHex:       opts.MeasurementHex,
		BinarySHA256Hex:      opts.BinarySHA256Hex,
		ProductLine:          opts.ProductLine,
		MinTCBParts:          minTCB,
		ExpectedNonceHex:     expectedNonce,
		AllowAnyNonce:        opts.BundleFile != "" && expectedNonce == "" && !opts.StaticQuote,
		RequireLivePeerTLS:   requireLivePeerTLS,
		LivePeerTLSSPKI:      livePeerSPKI,
		AllowUnsealedKeys:    opts.AllowUnsealedKeys,
		OnChainActiveBuilder: opts.onChainActiveBuilder,
		TrustedRootChain:     customRoots,
	}
	if opts.releases != nil {
		if err := opts.releases.CheckFor(opts.ChainID, time.Now()); err != nil {
			return nil, fmt.Errorf("%w: %w", errUndecided, err)
		}
		if err := opts.releases.Apply(&bundle, &expected); err != nil {
			return nil, err
		}
	}
	expected.FirmwareEndorsement, err = loadFirmwareEndorsement(ctx, strings.TrimSpace(opts.FirmwareEndorsement), &bundle)
	if err != nil {
		return nil, err
	}
	expected.CRLBytes, err = loadCRL(ctx, strings.TrimSpace(opts.CRLFile), &bundle)
	if err != nil {
		return nil, err
	}
	res, err := tee.VerifyAttestationBundle(&bundle, expected)
	if err != nil {
		return nil, err
	}
	if opts.MeasurementIsFullImage && res.Platform == tee.PlatformGCE {
		return nil, errors.New("--measurement-is-full-image is wrong for Compute Engine: the SEV-SNP measurement covers only the guest firmware there; use --image-manifest")
	}
	return res, nil
}

const (
	maxFirmwareEndorsementBytes = 64 << 10
	maxCRLBytes                 = 1 << 20
)

// loadRejectedMeasurements reads --reject-measurements. A line it cannot read is an error: skipping
// it would accept what the caller wanted refused.
func loadRejectedMeasurements(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read --reject-measurements: %w", err)
	}
	var out []string
	for n, line := range strings.Split(string(raw), "\n") {
		line, _, _ = strings.Cut(line, "#")
		if line = strings.ToLower(strings.TrimSpace(line)); line == "" {
			continue
		}
		if m, err := hex.DecodeString(line); err != nil || len(m) != 48 {
			return nil, fmt.Errorf("--reject-measurements line %d is not a 48-byte hex value", n+1)
		}
		out = append(out, line)
	}
	return out, nil
}

// loadFirmwareEndorsement reads Google's firmware endorsement from a file, or with "auto" downloads
// the one for the bundle's measurement. Where it comes from does not matter: its signature is
// checked against the embedded root.
func loadFirmwareEndorsement(ctx context.Context, source string, bundle *tee.AttestationBundle) ([]byte, error) {
	if source == "" {
		return nil, nil
	}
	if source != "auto" {
		raw, err := os.ReadFile(source)
		if err != nil {
			return nil, fmt.Errorf("read --firmware-endorsement: %w", err)
		}
		return raw, nil
	}
	raw, err := hex.DecodeString(bundle.MeasurementHex)
	if err != nil || len(raw) != 48 {
		return nil, fmt.Errorf("attestation has no valid measurement_hex")
	}
	return download(ctx, tee.FirmwareEndorsementURL([48]byte(raw)), maxFirmwareEndorsementBytes)
}

// loadCRL reads AMD's certificate revocation list from a file, or with "auto" downloads the one for
// the bundle's product line. Its signature and its dates are checked with the bundle.
func loadCRL(ctx context.Context, source string, bundle *tee.AttestationBundle) ([]byte, error) {
	if source == "" {
		return nil, nil
	}
	if source != "auto" {
		raw, err := os.ReadFile(source)
		if err != nil {
			return nil, fmt.Errorf("read --crl-file: %w", err)
		}
		return raw, nil
	}
	product, err := tee.CanonicalProductLine(bundle.ProductLine)
	if err != nil {
		return nil, err
	}
	return download(ctx, "https://kdsintf.amd.com/vcek/v1/"+product+"/crl", maxCRLBytes)
}

func validateChainGRPCAddr(addr string, allowInsecure bool, warnOut io.Writer) error {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return errors.New("--chain-grpc address is empty")
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "grpcs://") {
		u, err := url.Parse(trimmed)
		if err != nil || u.Host == "" {
			return fmt.Errorf("invalid --chain-grpc URL %q", addr)
		}
		return nil
	}

	hostPart := trimmed
	for _, prefix := range []string{"http://", "grpc://", "tcp://"} {
		if strings.HasPrefix(lower, prefix) {
			hostPart = trimmed[len(prefix):]
			break
		}
	}
	if idx := strings.IndexAny(hostPart, "/?#"); idx >= 0 {
		hostPart = hostPart[:idx]
	}
	host := hostPart
	if h, _, err := net.SplitHostPort(hostPart); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if isLoopbackHost(host) {
		return nil
	}
	if !allowInsecure {
		return fmt.Errorf("--chain-grpc %q must use https:// or grpcs:// for non-loopback endpoints (or pass --allow-insecure-chain-grpc)", addr)
	}
	if warnOut != nil {
		fmt.Fprintf(warnOut, "WARNING: using unencrypted --chain-grpc %q (--allow-insecure-chain-grpc enabled)\n", addr)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	clean := strings.ToLower(strings.TrimSpace(host))
	if clean == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(clean)
	if err != nil {
		return false
	}
	return ip.WithZone("").Unmap().IsLoopback()
}

type chainHeaderReader interface {
	LatestBlockHeader(ctx context.Context) (string, uint64, error)
}

func validateMandatoryVerificationAnchors(opts verifyOptions) error {
	if opts.MeasurementIsFullImage && strings.TrimSpace(opts.MeasurementHex) == "" {
		return errors.New("--measurement-is-full-image requires --measurement")
	}
	if opts.releases != nil && (opts.ImageManifestFile != "" || opts.MinTCBSpec != "" || opts.ProductLine != "") {
		return errors.New("--release-list already sets the image, the product line and the TCB floor; do not pass --image-manifest, --product-line or --min-tcb with it")
	}
	if opts.AllowUnpinned {
		return nil
	}
	var missingIdentity []string
	if strings.TrimSpace(opts.ChainID) == "" {
		missingIdentity = append(missingIdentity, "--chain-id")
	}
	if strings.TrimSpace(opts.BuilderAddress) == "" {
		missingIdentity = append(missingIdentity, "--builder-address")
	}
	if strings.TrimSpace(opts.TLSPubKeyHashHex) == "" {
		missingIdentity = append(missingIdentity, "--tls-pubkey-hash")
	}
	if strings.TrimSpace(opts.ServicePubKeyHex) == "" {
		missingIdentity = append(missingIdentity, "--service-pubkey")
	}
	if strings.TrimSpace(opts.VRFPubKeyHex) == "" && strings.TrimSpace(opts.pendingVRFPubKeyHex) == "" {
		missingIdentity = append(missingIdentity, "--vrf-pubkey")
	}
	if len(missingIdentity) > 0 {
		return fmt.Errorf(
			"incomplete identity anchors (missing %s): pass --chain-grpc with --builder-address (or supply all 5 identity flags), or explicitly pass --allow-unpinned for unpinned hardware-only inspection",
			strings.Join(missingIdentity, ", "))
	}
	if strings.TrimSpace(opts.BinarySHA256Hex) == "" && strings.TrimSpace(opts.MeasurementHex) == "" && strings.TrimSpace(opts.ImageManifestFile) == "" && opts.releases == nil {
		return errors.New("missing code integrity anchor: specify --release-list, --image-manifest, --measurement or --binary-sha256 (or explicitly pass --allow-unpinned for unpinned hardware-only inspection)")
	}
	return nil
}

func populateExpectedFromChain(ctx context.Context, chain chainIdentityReader, opts *verifyOptions) error {
	addr := strings.TrimSpace(opts.BuilderAddress)

	var height uint64
	var err error
	if hdrReader, ok := chain.(chainHeaderReader); ok {
		var onChainID string
		onChainID, height, err = hdrReader.LatestBlockHeader(ctx)
		if err != nil {
			return fmt.Errorf("on-chain LatestBlockHeader: %w", err)
		}
		if onChainID != "" {
			if strings.TrimSpace(opts.ChainID) == "" {
				opts.ChainID = onChainID
			} else if strings.TrimSpace(opts.ChainID) != onChainID {
				return fmt.Errorf("flag --chain-id %q mismatches on-chain %q", opts.ChainID, onChainID)
			}
		}
	} else {
		height, err = chain.LatestHeight(ctx)
		if err != nil {
			return fmt.Errorf("on-chain LatestHeight: %w", err)
		}
	}
	if height == 0 {
		return errors.New("on-chain LatestHeight returned 0")
	}
	activeInSet := false
	bSet, err := chain.QueryBuilderSetAtHeight(ctx, height)
	if err != nil && !errors.Is(err, chaincli.ErrNotFound) {
		return fmt.Errorf("on-chain QueryBuilderSetAtHeight(%d): %w", height, err)
	}
	if err == nil {
		for _, member := range bSet.Members {
			if member.Address == addr {
				activeInSet = true
				break
			}
		}
	}
	opts.onChainActiveBuilder = activeInSet
	if !activeInSet && !opts.AllowInactiveBuilder {
		return fmt.Errorf("on-chain Builder %s is not in the active BuilderSet at height %d (pass --allow-inactive-builder for pre-admission verification)",
			addr, height)
	}

	bState, err := chain.QueryBuilder(ctx, addr)
	if err != nil {
		return fmt.Errorf("on-chain QueryBuilder(%s): %w", addr, err)
	}
	if bState.Address != addr {
		return fmt.Errorf("on-chain QueryBuilder owner mismatch: got %q, want %q", bState.Address, addr)
	}
	if bState.ServiceKeyStatus != "" && !strings.EqualFold(bState.ServiceKeyStatus, servicekey.StatusActive) {
		return fmt.Errorf("on-chain Builder %s service key status is %q, want ACTIVE", addr, bState.ServiceKeyStatus)
	}
	if bState.CurrentDescriptorVersion == 0 {
		return fmt.Errorf("on-chain Builder %s has no registered service descriptor", addr)
	}
	desc, err := chain.QueryServiceDescriptor(ctx, servicekey.ParticipantBuilder, addr, bState.CurrentDescriptorVersion)
	if err != nil {
		return fmt.Errorf("on-chain QueryServiceDescriptor(%s, v%d): %w", addr, bState.CurrentDescriptorVersion, err)
	}
	if desc.ParticipantType != servicekey.ParticipantBuilder {
		return fmt.Errorf("on-chain ServiceDescriptor participant_type mismatch: got %q, want %q", desc.ParticipantType, servicekey.ParticipantBuilder)
	}
	if desc.OperatorAddress != addr {
		return fmt.Errorf("on-chain ServiceDescriptor owner mismatch: got %q, want %q", desc.OperatorAddress, addr)
	}
	if desc.DescriptorVersion != bState.CurrentDescriptorVersion {
		return fmt.Errorf("on-chain ServiceDescriptor version mismatch: got %d, want %d", desc.DescriptorVersion, bState.CurrentDescriptorVersion)
	}
	if desc.DescriptorHash != "" {
		if strings.TrimSpace(desc.DescriptorHash) != desc.DescriptorHash || len(desc.DescriptorHash) != 64 || strings.ToLower(desc.DescriptorHash) != desc.DescriptorHash {
			return fmt.Errorf("on-chain ServiceDescriptor carries malformed descriptor_hash %q", desc.DescriptorHash)
		}
		if _, decErr := hex.DecodeString(desc.DescriptorHash); decErr != nil {
			return fmt.Errorf("on-chain ServiceDescriptor carries non-hex descriptor_hash %q", desc.DescriptorHash)
		}
	}
	if _, err := nodecontract.CanonicalServiceEndpointFields(desc.Endpoints, nodecontract.DefaultServiceEndpointLimits()); err != nil {
		return fmt.Errorf("on-chain ServiceDescriptor invalid endpoints: %w", err)
	}

	var nexusEndpoint *chaincli.ServiceEndpoint
	for i := range desc.Endpoints {
		if desc.Endpoints[i].Kind == hubv1.ServiceEndpointKind_SERVICE_ENDPOINT_KIND_NEXUS_GRPC {
			if nexusEndpoint != nil {
				return fmt.Errorf("on-chain ServiceDescriptor for %s carries duplicate NEXUS_GRPC endpoints", addr)
			}
			ep := desc.Endpoints[i]
			nexusEndpoint = &ep
		}
	}
	if nexusEndpoint == nil {
		return fmt.Errorf("on-chain ServiceDescriptor for %s publishes no NEXUS_GRPC endpoint", addr)
	}
	discoveredURI := strings.TrimSpace(nexusEndpoint.URI)
	discoveredTLSHash := strings.TrimSpace(nexusEndpoint.TLSPubKeyHash)
	if discoveredURI == "" {
		return fmt.Errorf("on-chain NEXUS_GRPC endpoint for %s has empty URI", addr)
	}
	if discoveredTLSHash == "" {
		return fmt.Errorf("on-chain NEXUS_GRPC endpoint for %s carries no tls_pubkey_hash", addr)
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
	activeVRFHex := hex.EncodeToString(vrfRow.ActivePubKey)
	pendingVRFHex := hex.EncodeToString(vrfRow.PendingPubKey)

	if opts.VRFPubKeyHex == "" {
		switch {
		case activeVRFHex != "":
			opts.VRFPubKeyHex = activeVRFHex
			opts.vrfSlotHint = "active"
			if opts.AllowPendingVRF && pendingVRFHex != "" && !strings.EqualFold(pendingVRFHex, activeVRFHex) {
				opts.pendingVRFPubKeyHex = pendingVRFHex
			}
		case opts.AllowPendingVRF && pendingVRFHex != "":
			opts.VRFPubKeyHex = pendingVRFHex
			opts.vrfSlotHint = "pending"
		default:
			return fmt.Errorf("on-chain Builder %s has no active VRF public key", addr)
		}
	} else {
		switch {
		case activeVRFHex != "" && strings.EqualFold(opts.VRFPubKeyHex, activeVRFHex):
			opts.vrfSlotHint = "active"
		case opts.AllowPendingVRF && pendingVRFHex != "" && strings.EqualFold(opts.VRFPubKeyHex, pendingVRFHex):
			opts.vrfSlotHint = "pending"
		default:
			return fmt.Errorf("flag --vrf-pubkey %s mismatches on-chain VRF key (active=%q pending=%q)",
				opts.VRFPubKeyHex, activeVRFHex, pendingVRFHex)
		}
	}
	return nil
}

type liveDialOptions struct {
	allowPrivateIP bool
	lookupIP       func(ctx context.Context, host string) ([]netip.Addr, error)
}

var blockedPublicIPv4Prefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var blockedPublicIPv6Prefixes = []netip.Prefix{
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

var (
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	sixToFourPrefix      = netip.MustParsePrefix("2002::/16")
)

func isPublicGlobalIPv4(addr netip.Addr) bool {
	if !addr.Is4() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, p := range blockedPublicIPv4Prefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func isPublicGlobalUnicastAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.WithZone("").Unmap()
	if addr.Is4() {
		return isPublicGlobalIPv4(addr)
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, p := range blockedPublicIPv6Prefixes {
		if p.Contains(addr) {
			return false
		}
	}
	raw := addr.As16()
	if nat64WellKnownPrefix.Contains(addr) {
		return isPublicGlobalIPv4(netip.AddrFrom4([4]byte{raw[12], raw[13], raw[14], raw[15]}))
	}
	if sixToFourPrefix.Contains(addr) {
		return isPublicGlobalIPv4(netip.AddrFrom4([4]byte{raw[2], raw[3], raw[4], raw[5]}))
	}
	return true
}

func isAllowedAttestationAddr(addr netip.Addr, allowPrivateIP bool) bool {
	if !addr.IsValid() {
		return false
	}
	clean := addr.WithZone("").Unmap()
	if clean.IsUnspecified() || clean.IsMulticast() {
		return false
	}
	if allowPrivateIP {
		return true
	}
	return isPublicGlobalUnicastAddr(clean)
}

func fetchLiveAttestation(ctx context.Context, rawURL, nonceHex, pinnedTLSHashHex string) (*tee.AttestationBundle, []byte, error) {
	return fetchLiveAttestationWithDialOpts(ctx, rawURL, nonceHex, pinnedTLSHashHex, liveDialOptions{})
}

func fetchLiveAttestationWithDialOpts(ctx context.Context, rawURL, nonceHex, pinnedTLSHashHex string, dialOpts liveDialOptions) (*tee.AttestationBundle, []byte, error) {
	targetURL, err := normalizeAttestationURL(rawURL, nonceHex)
	if err != nil {
		return nil, nil, err
	}
	parsedTarget, err := url.Parse(targetURL)
	if err != nil {
		return nil, nil, err
	}
	wantPin := strings.ToLower(strings.TrimSpace(pinnedTLSHashHex))

	// Nexus terminates TLS 1.3 with a self-signed ECDSA P-256 certificate pinned by SPKI SHA-256 on chain.
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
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
				return &pinMismatchError{got: gotHex, want: wantPin}
			}
			return nil
		},
	}
	if hostName := parsedTarget.Hostname(); hostName != "" {
		if _, parseErr := netip.ParseAddr(hostName); parseErr != nil {
			tlsCfg.ServerName = hostName
		}
	}

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	lookup := dialOpts.lookupIP
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}

	transport := &http.Transport{
		TLSClientConfig:   tlsCfg,
		ForceAttemptHTTP2: true,
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, fmt.Errorf("invalid builder address %q: %w", addr, splitErr)
			}
			var addrs []netip.Addr
			if literalIP, ipErr := netip.ParseAddr(strings.Trim(host, "[]")); ipErr == nil {
				addrs = []netip.Addr{literalIP}
			} else {
				resolved, rErr := lookup(ctx, host)
				if rErr != nil {
					return nil, fmt.Errorf("resolve builder host %q: %w", host, rErr)
				}
				if len(resolved) == 0 {
					return nil, fmt.Errorf("builder host %q resolved to zero IP addresses", host)
				}
				addrs = resolved
			}

			validated := make([]netip.Addr, 0, len(addrs))
			for _, ip := range addrs {
				clean := ip.WithZone("").Unmap()
				if !isAllowedAttestationAddr(clean, dialOpts.allowPrivateIP) {
					return nil, fmt.Errorf("builder address %s is not a permitted public global unicast IP (pass --allow-private-ip for local integration)", ip.String())
				}
				validated = append(validated, clean)
			}

			var lastErr error
			for _, ip := range validated {
				conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dErr == nil {
					return conn, nil
				}
				lastErr = dErr
			}
			return nil, lastErr
		},
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		var pin *pinMismatchError
		if errors.As(err, &pin) {
			return nil, nil, fmt.Errorf("fetch %s: %w", targetURL, err)
		}
		return nil, nil, fmt.Errorf("%w: fetch %s: %w", errUnreachable, targetURL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil, fmt.Errorf("%w: GET %s returned HTTP 404", errNoAttestation, targetURL)
	}
	if resp.StatusCode != http.StatusOK {
		errPreview, _ := io.ReadAll(io.LimitReader(resp.Body, maxHTTPErrorPreviewBytes+64))
		summary := summarizeHTTPErrorBody(errPreview, maxHTTPErrorPreviewBytes)
		if summary == "" {
			return nil, nil, fmt.Errorf("%w: GET %s returned HTTP %d", errUnreachable, targetURL, resp.StatusCode)
		}
		return nil, nil, fmt.Errorf("%w: GET %s returned HTTP %d: %s", errUnreachable, targetURL, resp.StatusCode, summary)
	}

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxLiveAttestationResponseBytes+1))
	if readErr != nil {
		return nil, nil, fmt.Errorf("%w: read attestation body: %w", errUnreachable, readErr)
	}
	if len(body) > maxLiveAttestationResponseBytes {
		return nil, nil, fmt.Errorf("attestation response body exceeds %d-byte limit", maxLiveAttestationResponseBytes)
	}

	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return nil, nil, errors.New("live attestation connection lacks verified TLS peer certificate")
	}
	peerSPKI := append([]byte(nil), resp.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo...)
	if len(peerSPKI) == 0 {
		return nil, nil, errors.New("live attestation TLS peer certificate has empty SubjectPublicKeyInfo")
	}

	var bundle tee.AttestationBundle
	if err := json.Unmarshal(body, &bundle); err != nil {
		return nil, nil, fmt.Errorf("decode attestation JSON: %w", err)
	}
	return &bundle, peerSPKI, nil
}

func summarizeHTTPErrorBody(raw []byte, maxBytes int) string {
	var b strings.Builder
	lastSpace := true
	truncated := false
	for _, c := range raw {
		if c >= 0x20 && c <= 0x7e {
			if b.Len() >= maxBytes {
				truncated = true
				break
			}
			b.WriteByte(c)
			lastSpace = (c == ' ')
		} else if c == '\n' || c == '\r' || c == '\t' {
			if !lastSpace && b.Len() < maxBytes {
				b.WriteByte(' ')
				lastSpace = true
			}
		}
	}
	out := strings.TrimSpace(b.String())
	if truncated || len(raw) > maxBytes {
		out += "..."
	}
	return out
}

func normalizeAttestationURL(rawURL, nonceHex string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || u.User != nil || !strings.EqualFold(u.Scheme, "https") {
		return "", fmt.Errorf("invalid builder HTTPS URL %q (https:// is required)", rawURL)
	}
	u.Scheme = "https"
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
