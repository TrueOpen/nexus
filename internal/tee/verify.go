package tee

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/TrueOpen/nexus/internal/config"
)

// AMD KDS VCEK X.509v3 extension OIDs (1.3.6.1.4.1.3704.1.*).
var (
	OIDStructVersion = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 1}
	OIDProductName   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 2}
	OIDBlSPL         = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 1}
	OIDTeeSPL        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 2}
	OIDSnpSPL        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 3}
	OIDSPL4          = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 4}
	OIDSPL5          = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 5}
	OIDSPL6          = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 6}
	OIDSPL7          = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 7}
	OIDUcodeSPL      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 8}
	OIDHWID          = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 4}
)

// AttestationBundle is the self-contained (< 16 KiB) JSON payload served by GET /v1/tee/attestation
// and suitable for offline third-party verification as well as future MsgRecordBuilderTee recording.
// ASKDERBase64 and ARKDERBase64 are empty in a bundle with a boot chain: the verifier has both built in.
type AttestationBundle struct {
	SchemaVersion    string                           `json:"schema_version"`
	TEEType          string                           `json:"tee_type"`
	TEETypeEnum      int                              `json:"tee_type_enum"`
	ProductLine      string                           `json:"product_line"`
	Provider         string                           `json:"provider"`
	IssuedAt         string                           `json:"issued_at"`
	NonceHex         string                           `json:"nonce_hex,omitempty"`
	ReportBase64     string                           `json:"report_base64"`
	VCEKDERBase64    string                           `json:"vcek_der_base64"`
	ASKDERBase64     string                           `json:"ask_der_base64"`
	ARKDERBase64     string                           `json:"ark_der_base64"`
	ChainID          string                           `json:"chain_id"`
	BuilderAddress   string                           `json:"builder_address"`
	TLSPubKeyHash    string                           `json:"tls_pubkey_hash"`
	TLSSPKIDERBase64 string                           `json:"tls_spki_der_base64"`
	ServicePubKeyHex string                           `json:"service_pubkey_hex"`
	ServiceAddress   string                           `json:"service_address,omitempty"`
	VRFPubKeyHex     string                           `json:"vrf_pubkey_hex"`
	MeasurementHex   string                           `json:"measurement_hex"`
	ReportedTCB      uint64                           `json:"reported_tcb"`
	ReportedTCBParts TCBParts                         `json:"reported_tcb_parts"`
	BinarySHA256Hex  string                           `json:"binary_sha256_hex"`
	SecurityPolicy   config.TEESecurityPolicySnapshot `json:"security_policy"`
	ReportDataHex    string                           `json:"report_data_hex"`
	// Platform is what the VM says about its cloud; informative only.
	Platform  string             `json:"platform,omitempty"`
	BootChain *BootChainEvidence `json:"boot_chain,omitempty"`
}

// VCEKExtensions holds the parsed AMD KDS X.509v3 extensions of a VCEK leaf certificate.
type VCEKExtensions struct {
	StructVersion uint8
	ProductName   string
	HWID          [64]byte
	HasHWID       bool
	TCBParts      TCBParts
	TCBVersion    uint64
}

// ParseVCEKExtensions extracts and validates AMD KDS OID extensions from a VCEK certificate,
// rejecting duplicate OIDs, missing required extensions, and unrecognized critical extensions.
// Note: AMD KDS encodes OIDHWID (1.3.6.1.4.1.3704.1.4) either as raw 64 untagged bytes or as an
// ASN.1 OCTET STRING; both encodings are supported per AMD KDS / go-sev-guest specification.
func ParseVCEKExtensions(cert *x509.Certificate) (*VCEKExtensions, error) {
	if cert == nil {
		return nil, fmt.Errorf("vcek certificate is nil")
	}
	var out VCEKExtensions
	var hasStructVer, hasProdName, hasBl, hasTee, hasSnp, hasUcode bool
	seenOIDs := make(map[string]bool, len(cert.Extensions))

	for _, ext := range cert.Extensions {
		oidKey := ext.Id.String()
		if seenOIDs[oidKey] {
			return nil, fmt.Errorf("vcek certificate contains duplicate X.509 extension OID %s", oidKey)
		}
		seenOIDs[oidKey] = true

		recognizedAMD := true
		switch {
		case ext.Id.Equal(OIDStructVersion):
			v, err := decodeASN1Uint8(ext, "structVersion")
			if err != nil {
				return nil, err
			}
			if v > 1 {
				return nil, fmt.Errorf("unsupported VCEK structVersion %d", v)
			}
			out.StructVersion, hasStructVer = v, true
		case ext.Id.Equal(OIDProductName):
			s, err := decodeASN1String(ext, "productName")
			if err != nil {
				return nil, err
			}
			if strings.TrimSpace(s) == "" {
				return nil, fmt.Errorf("vcek productName extension is empty")
			}
			out.ProductName, hasProdName = strings.TrimSpace(s), true
		case ext.Id.Equal(OIDBlSPL):
			v, err := decodeASN1Uint8(ext, "blSPL")
			if err != nil {
				return nil, err
			}
			out.TCBParts.BlSPL, hasBl = v, true
		case ext.Id.Equal(OIDTeeSPL):
			v, err := decodeASN1Uint8(ext, "teeSPL")
			if err != nil {
				return nil, err
			}
			out.TCBParts.TeeSPL, hasTee = v, true
		case ext.Id.Equal(OIDSnpSPL):
			v, err := decodeASN1Uint8(ext, "snpSPL")
			if err != nil {
				return nil, err
			}
			out.TCBParts.SnpSPL, hasSnp = v, true
		case ext.Id.Equal(OIDSPL4):
			v, err := decodeASN1Uint8(ext, "spl4")
			if err != nil {
				return nil, err
			}
			out.TCBParts.SPL4 = v
		case ext.Id.Equal(OIDSPL5):
			v, err := decodeASN1Uint8(ext, "spl5")
			if err != nil {
				return nil, err
			}
			out.TCBParts.SPL5 = v
		case ext.Id.Equal(OIDSPL6):
			v, err := decodeASN1Uint8(ext, "spl6")
			if err != nil {
				return nil, err
			}
			out.TCBParts.SPL6 = v
		case ext.Id.Equal(OIDSPL7):
			v, err := decodeASN1Uint8(ext, "spl7")
			if err != nil {
				return nil, err
			}
			out.TCBParts.SPL7 = v
		case ext.Id.Equal(OIDUcodeSPL):
			v, err := decodeASN1Uint8(ext, "ucodeSPL")
			if err != nil {
				return nil, err
			}
			out.TCBParts.UcodeSPL, hasUcode = v, true
		case ext.Id.Equal(OIDHWID):
			hwid, err := decodeHWIDExtension(ext)
			if err != nil {
				return nil, err
			}
			out.HWID = hwid
			out.HasHWID = true
		default:
			recognizedAMD = false
		}
		if ext.Critical && !recognizedAMD && !isStandardHandledCertCriticalOID(ext.Id) {
			return nil, fmt.Errorf("vcek certificate contains unhandled critical X.509 extension %s", oidKey)
		}
	}
	for _, unhandled := range cert.UnhandledCriticalExtensions {
		if !isRecognizedAMDKDSOID(unhandled) {
			return nil, fmt.Errorf("vcek certificate contains unhandled critical X.509 extension %s", unhandled.String())
		}
	}
	if !hasStructVer {
		return nil, fmt.Errorf("vcek certificate missing AMD structVersion extension (1.3.6.1.4.1.3704.1.1)")
	}
	if !hasProdName {
		return nil, fmt.Errorf("vcek certificate missing AMD productName extension (1.3.6.1.4.1.3704.1.2)")
	}
	if !hasBl || !hasTee || !hasSnp || !hasUcode {
		return nil, fmt.Errorf("vcek certificate missing required AMD TCB SPL extensions (bl=%v tee=%v snp=%v ucode=%v)",
			hasBl, hasTee, hasSnp, hasUcode)
	}
	if !out.HasHWID {
		return nil, fmt.Errorf("vcek certificate missing AMD HWID extension (1.3.6.1.4.1.3704.1.4)")
	}
	tcb, err := ComposeTCB(out.TCBParts)
	if err != nil {
		return nil, fmt.Errorf("vcek TCB extension invalid: %w", err)
	}
	out.TCBVersion = tcb
	return &out, nil
}

// ExpectedPolicy specifies the on-chain identity and expected reproducible build measurements against
// which an AttestationBundle is verified offline.
type ExpectedPolicy struct {
	ChainID             string
	BuilderAddress      string
	TLSPubKeyHashHex    string // 64-char lowercase hex sha256(SubjectPublicKeyInfo DER) from chain ServiceDescriptor
	ServicePubKeyHex    string // 66-char hex compressed secp256k1 pubkey from chain ServiceKeyBinding
	VRFPubKeyHex        string // 64-char hex Ed25519 pubkey from chain VrfKey (active or explicit)
	PendingVRFPubKeyHex string // optional 64-char hex Ed25519 pending VRF pubkey allowed during epoch transition
	VRFSlotHint         string // "active" or "pending" for VRFPubKeyHex when populated from chain

	// ExpectedNonceHex (optional, 64-char hex): when set, requires dynamic challenge mode matching this 32-byte nonce.
	// When empty, requires static mode unless AllowAnyNonce is true.
	ExpectedNonceHex string
	AllowAnyNonce    bool

	// MeasurementHex (optional, 96-char hex = 48 bytes): expected SEV-SNP launch MEASUREMENT (LAUNCH_DIGEST).
	MeasurementHex string
	// BinarySHA256Hex (optional, 64-char hex = 32 bytes): expected reproducible SHA-256 of the nexus binary.
	BinarySHA256Hex string

	// Image (optional): the image the VM must have booted, checked against its vTPM quote.
	Image *ImageManifest
	// FirmwareEndorsement (optional): Google's signed statement that MEASUREMENT is its firmware.
	FirmwareEndorsement []byte
	// RejectedMeasurements (optional): launch MEASUREMENT values that must not be accepted even
	// though Google signed them, such as firmware with a known vulnerability.
	RejectedMeasurements []string
	// BootChainRoot and FirmwareRoot override the embedded Google roots (unit tests only).
	BootChainRoot *x509.Certificate
	FirmwareRoot  *x509.Certificate

	// ProductLine (optional, e.g. "Milan" or "Genoa"): required when MinTCBParts is set.
	ProductLine string

	// RequireLivePeerTLS forces LivePeerTLSSPKI to be non-empty and match bundle.TLSSPKIDERBase64.
	RequireLivePeerTLS bool
	// LivePeerTLSSPKI: raw SubjectPublicKeyInfo DER of the TLS peer certificate observed on the
	// HTTPS connection to the Builder, proving live TLS channel possession.
	LivePeerTLSSPKI []byte

	// MinTCBParts (optional): minimum acceptable firmware/microcode SPLs (requires ProductLine to be pinned).
	MinTCBParts *TCBParts

	// CRLBytes (optional): PEM or DER X.509 Certificate Revocation List(s) signed by ARK or ASK.
	CRLBytes []byte

	// AllowMigrateMA allows POLICY.MIGRATE_MA == 1 when true (false by default).
	AllowMigrateMA bool

	// AllowUnsealedKeys allows security_policy.hardware_sealing_enabled == false when true (false by default).
	AllowUnsealedKeys bool

	// OnChainActiveBuilder records whether on-chain BuilderSet check confirmed active status.
	OnChainActiveBuilder bool

	// TrustedRootChain overrides the embedded official AMD ARK+ASK root anchor (for synthetic unit tests only).
	TrustedRootChain *AMDRootChain

	// VerifyAt (optional): reference time for X.509 certificate and CRL validity checks (defaults to time.Now()).
	VerifyAt time.Time
}

// VerificationResult summarizes a verified SEV-SNP Builder attestation.
type VerificationResult struct {
	TEEType              string   `json:"tee_type"`
	ProductLine          string   `json:"product_line"`
	ReportVersion        uint32   `json:"report_version"`
	VMPL                 uint32   `json:"vmpl"`
	Policy               uint64   `json:"policy"`
	DebugEnabled         bool     `json:"debug_enabled"`
	MeasurementHex       string   `json:"measurement_hex"`
	ChipIDHex            string   `json:"chip_id_hex"`
	ReportedTCB          uint64   `json:"reported_tcb"`
	ReportedTCBParts     TCBParts `json:"reported_tcb_parts"`
	ChainID              string   `json:"chain_id"`
	BuilderAddress       string   `json:"builder_address"`
	TLSPubKeyHash        string   `json:"tls_pubkey_hash"`
	ServicePubKeyHex     string   `json:"service_pubkey_hex"`
	VRFPubKeyHex         string   `json:"vrf_pubkey_hex"`
	MatchedVRFSlot       string   `json:"matched_vrf_slot,omitempty"`
	OnChainActiveBuilder bool     `json:"on_chain_active_builder"`
	IdentityPinned       bool     `json:"identity_pinned"`
	// MeasurementMatched: the hardware launch measurement equals the expected value. It covers only
	// what the platform measures at launch, which may be no more than the guest firmware.
	MeasurementMatched bool `json:"measurement_matched"`
	// FirmwareEndorsed: Google signed the launch measurement as its own guest firmware.
	FirmwareEndorsed bool `json:"firmware_endorsed"`
	// Platform is what the VM says about its cloud, or what its evidence shows.
	Platform string `json:"platform,omitempty"`
	// BootChain is the verified vTPM quote; nil when the bundle has none.
	BootChain *BootChainResult `json:"boot_chain,omitempty"`
	// ReportedBinarySHA256Matched: the binary hash the attested software states about itself equals
	// the expected value. It is not evidence of the code that runs.
	ReportedBinarySHA256Matched bool `json:"reported_binary_sha256_matched"`
	// NonceMatched: the report answers the verifier's challenge nonce.
	NonceMatched           bool   `json:"nonce_matched"`
	AutoGenerateKeys       bool   `json:"auto_generate_keys"`
	HardwareSealingEnabled bool   `json:"hardware_sealing_enabled"`
	BinarySHA256Hex        string `json:"binary_sha256_hex"`
	NonceHex               string `json:"nonce_hex,omitempty"`
	ARKSubject             string `json:"ark_subject"`
	ASKSubject             string `json:"ask_subject"`
	VCEKSubject            string `json:"vcek_subject"`
}

// VerifyAttestationBundle performs complete, deterministic, 100% offline cryptographic verification
// of an AMD SEV-SNP AttestationBundle against on-chain Builder identity and reproducible build hashes.
func VerifyAttestationBundle(bundle *AttestationBundle, expected ExpectedPolicy) (*VerificationResult, error) {
	if bundle == nil {
		return nil, fmt.Errorf("tee verify: attestation bundle is nil")
	}
	encodedSize, err := json.Marshal(bundle)
	if err != nil {
		return nil, fmt.Errorf("tee verify: marshal bundle: %w", err)
	}
	if len(encodedSize) > MaxOnChainAttestationBytes {
		return nil, fmt.Errorf("tee verify: bundle size %d exceeds %d-byte limit", len(encodedSize), MaxOnChainAttestationBytes)
	}
	if bundle.TEEType != TEETypeAMDSEVSNP || bundle.TEETypeEnum != TEETypeEnumAMDSEVSNP {
		return nil, fmt.Errorf("tee verify: unexpected tee_type=%q (enum=%d), want %s (%d)",
			bundle.TEEType, bundle.TEETypeEnum, TEETypeAMDSEVSNP, TEETypeEnumAMDSEVSNP)
	}

	rawReport, err := base64.StdEncoding.DecodeString(bundle.ReportBase64)
	if err != nil {
		return nil, fmt.Errorf("tee verify: decode report_base64: %w", err)
	}
	report, err := ParseSNPReport(rawReport)
	if err != nil {
		return nil, fmt.Errorf("tee verify: parse SNP_GUEST_REPORT: %w", err)
	}

	// 1. Hardware Guest Policy & VMPL Checks
	if report.PolicyDebug() {
		return nil, fmt.Errorf("tee verify: REJECTED — SEV-SNP guest POLICY.DEBUG bit (bit 19) is ENABLED (0x%x)", report.Policy)
	}
	if report.PolicyMigrateMA() && !expected.AllowMigrateMA {
		return nil, fmt.Errorf("tee verify: REJECTED — SEV-SNP guest POLICY.MIGRATE_MA bit is enabled (0x%x)", report.Policy)
	}
	if report.VMPL != 0 {
		return nil, fmt.Errorf("tee verify: REJECTED — report VMPL is %d, want 0 (direct guest without paravisor)", report.VMPL)
	}
	if report.SignatureAlgo != SignAlgoECDSAP384SHA384 {
		return nil, fmt.Errorf("tee verify: unsupported report signature_algo %d, want %d (ECDSA-P384-SHA384)",
			report.SignatureAlgo, SignAlgoECDSAP384SHA384)
	}
	if report.SigningKeyKind() != 0 {
		return nil, fmt.Errorf("tee verify: unsupported report signing key kind %d, want 0 (VCEK)", report.SigningKeyKind())
	}

	// Because Milan/Genoa/Turin SPL numbers have independent baselines, enforcing MinTCBParts
	// requires locking the expected product line explicitly.
	if expected.MinTCBParts != nil && strings.TrimSpace(expected.ProductLine) == "" {
		return nil, fmt.Errorf("tee verify: ExpectedPolicy.ProductLine (--product-line) must be set when MinTCBParts (--min-tcb) is enforced")
	}

	// 2. Trusted Root Anchor (ARK -> ASK -> VCEK) & Product-Line Cross-Verification
	reportProd, hasReportCPUID, err := report.StrictProductLine()
	if err != nil {
		return nil, fmt.Errorf("tee verify: %w", err)
	}

	var targetProduct string
	switch {
	case expected.TrustedRootChain != nil && strings.TrimSpace(expected.TrustedRootChain.ProductLine) != "":
		targetProduct = expected.TrustedRootChain.ProductLine
	case strings.TrimSpace(expected.ProductLine) != "":
		targetProduct = expected.ProductLine
	case hasReportCPUID:
		targetProduct = reportProd
	default:
		targetProduct = strings.TrimSpace(bundle.ProductLine)
	}
	if targetProduct == "" {
		targetProduct = "Milan"
	}
	canonTargetProd, err := CanonicalProductLine(targetProduct)
	if err != nil {
		return nil, fmt.Errorf("tee verify: %w", err)
	}

	verifyNow := expected.VerifyAt
	if verifyNow.IsZero() {
		verifyNow = time.Now().UTC()
	}

	trustedRoots := expected.TrustedRootChain
	if trustedRoots == nil {
		trustedRoots, err = OfficialAMDRootChain(canonTargetProd)
		if err != nil {
			return nil, fmt.Errorf("tee verify: resolve official AMD root chain: %w", err)
		}
	} else {
		if trustedRoots.ARK == nil || trustedRoots.ASK == nil {
			return nil, fmt.Errorf("tee verify: custom TrustedRootChain has nil ARK or ASK")
		}
		if err := trustedRoots.ARK.CheckSignatureFrom(trustedRoots.ARK); err != nil {
			return nil, fmt.Errorf("tee verify: custom trusted ARK self-signature invalid: %w", err)
		}
		if err := trustedRoots.ASK.CheckSignatureFrom(trustedRoots.ARK); err != nil {
			return nil, fmt.Errorf("tee verify: custom trusted ASK signature invalid: %w", err)
		}
	}

	trustedProd, err := CanonicalProductLine(trustedRoots.ProductLine)
	if err != nil {
		return nil, fmt.Errorf("tee verify: trusted root product line: %w", err)
	}
	if err := validateCACertificate(trustedRoots.ARK, "ARK", verifyNow); err != nil {
		return nil, fmt.Errorf("tee verify: %w", err)
	}
	if err := validateCACertificate(trustedRoots.ASK, "ASK", verifyNow); err != nil {
		return nil, fmt.Errorf("tee verify: %w", err)
	}

	if wantProd := strings.TrimSpace(expected.ProductLine); wantProd != "" {
		canonWant, pErr := CanonicalProductLine(wantProd)
		if pErr != nil {
			return nil, fmt.Errorf("tee verify: %w", pErr)
		}
		if canonWant != trustedProd {
			return nil, fmt.Errorf("tee verify: expected product_line %q mismatches trusted root chain %q", canonWant, trustedProd)
		}
	}
	if bunProd := strings.TrimSpace(bundle.ProductLine); bunProd != "" {
		canonBun, pErr := CanonicalProductLine(bunProd)
		if pErr != nil {
			return nil, fmt.Errorf("tee verify: bundle product_line: %w", pErr)
		}
		if canonBun != trustedProd {
			return nil, fmt.Errorf("tee verify: bundle product_line %q mismatches trusted root chain %q", canonBun, trustedProd)
		}
	}
	if hasReportCPUID && reportProd != trustedProd {
		return nil, fmt.Errorf("tee verify: report CPUID product line %q mismatches trusted root chain %q", reportProd, trustedProd)
	}

	// Cross-check any ARK/ASK carried in the bundle against the pinned root anchor.
	if bundle.ARKDERBase64 != "" {
		arkDER, decErr := base64.StdEncoding.DecodeString(bundle.ARKDERBase64)
		if decErr != nil {
			return nil, fmt.Errorf("tee verify: decode ark_der_base64: %w", decErr)
		}
		if !bytes.Equal(arkDER, trustedRoots.ARK.Raw) {
			return nil, fmt.Errorf("tee verify: bundle ARK certificate does not match trusted AMD %s ARK root anchor", trustedProd)
		}
	}
	if bundle.ASKDERBase64 != "" {
		askDER, decErr := base64.StdEncoding.DecodeString(bundle.ASKDERBase64)
		if decErr != nil {
			return nil, fmt.Errorf("tee verify: decode ask_der_base64: %w", decErr)
		}
		if !bytes.Equal(askDER, trustedRoots.ASK.Raw) {
			return nil, fmt.Errorf("tee verify: bundle ASK certificate does not match trusted AMD %s ASK intermediate", trustedProd)
		}
	}

	vcekDER, err := base64.StdEncoding.DecodeString(bundle.VCEKDERBase64)
	if err != nil || len(vcekDER) == 0 {
		return nil, fmt.Errorf("tee verify: missing or invalid vcek_der_base64: %v", err)
	}
	vcek, err := x509.ParseCertificate(vcekDER)
	if err != nil {
		return nil, fmt.Errorf("tee verify: parse VCEK X.509 certificate: %w", err)
	}
	if err := validateVCEKLeafCertificate(vcek, verifyNow); err != nil {
		return nil, fmt.Errorf("tee verify: %w", err)
	}
	if err := vcek.CheckSignatureFrom(trustedRoots.ASK); err != nil {
		return nil, fmt.Errorf("tee verify: VCEK signature invalid under trusted AMD ASK: %w", err)
	}
	vcekPub, ok := vcek.PublicKey.(*ecdsa.PublicKey)
	if !ok || vcekPub.Curve != elliptic.P384() {
		return nil, fmt.Errorf("tee verify: VCEK public key is not ECDSA P-384")
	}

	// Optional offline X.509 CRL revocation verification against ARK/ASK.
	if len(expected.CRLBytes) > 0 {
		if err := verifyOfflineCRLs(expected.CRLBytes, trustedRoots, vcek, verifyNow); err != nil {
			return nil, fmt.Errorf("tee verify: CRL check failed: %w", err)
		}
	}

	// 3. VCEK AMD KDS OID Extension Cross-Check (ProductName, ChipID & ReportedTCB)
	vcekExts, err := ParseVCEKExtensions(vcek)
	if err != nil {
		return nil, fmt.Errorf("tee verify: VCEK extensions: %w", err)
	}
	vcekProd, err := CanonicalProductLine(vcekExts.ProductName)
	if err != nil {
		return nil, fmt.Errorf("tee verify: VCEK productName %q: %w", vcekExts.ProductName, err)
	}
	if vcekProd != trustedProd {
		return nil, fmt.Errorf("tee verify: VCEK productName %q (%s) mismatches trusted root chain %q",
			vcekExts.ProductName, vcekProd, trustedProd)
	}
	if report.ChipID == ([64]byte{}) {
		return nil, fmt.Errorf("tee verify: report CHIP_ID is all zeros (MASK_CHIP_KEY must not be set)")
	}
	if !bytes.Equal(vcekExts.HWID[:], report.ChipID[:]) {
		return nil, fmt.Errorf("tee verify: VCEK HWID (%x) does not match report CHIP_ID (%x)",
			vcekExts.HWID[:8], report.ChipID[:8])
	}
	if vcekExts.TCBVersion != report.ReportedTCB {
		return nil, fmt.Errorf("tee verify: VCEK TCB (0x%016x) does not match report REPORTED_TCB (0x%016x)",
			vcekExts.TCBVersion, report.ReportedTCB)
	}
	reportedParts := DecomposeTCB(report.ReportedTCB)
	if expected.MinTCBParts != nil && !reportedParts.MeetsFloor(*expected.MinTCBParts) {
		return nil, fmt.Errorf("tee verify: report TCB %+v is below minimum floor %+v", reportedParts, *expected.MinTCBParts)
	}

	// 4. Hardware ECDSA P-384 Signature Verification over ATTESTATION_REPORT[0x00:0x2A0]
	bodyDigest := sha512.Sum384(report.Raw[:SNPSignedBodySize])
	if report.SignatureR == nil || report.SignatureS == nil ||
		report.SignatureR.Sign() <= 0 || report.SignatureS.Sign() <= 0 ||
		!ecdsa.Verify(vcekPub, bodyDigest[:], report.SignatureR, report.SignatureS) {
		return nil, fmt.Errorf("tee verify: SNP_GUEST_REPORT ECDSA-P384 hardware signature verification FAILED")
	}

	// 5. Launch Measurement & Reproducible Binary Hash Verification
	gotMeasurementHex := hex.EncodeToString(report.Measurement[:])
	if bundle.MeasurementHex != "" && !strings.EqualFold(bundle.MeasurementHex, gotMeasurementHex) {
		return nil, fmt.Errorf("tee verify: bundle measurement_hex %q mismatches report MEASUREMENT %q",
			bundle.MeasurementHex, gotMeasurementHex)
	}
	if wantMeas := normalizeHex(expected.MeasurementHex); wantMeas != "" {
		if !strings.EqualFold(gotMeasurementHex, wantMeas) {
			return nil, fmt.Errorf("tee verify: launch MEASUREMENT mismatch: report=%s, expected=%s",
				gotMeasurementHex, wantMeas)
		}
	}

	binaryHashBytes, err := decodeFixedHex(bundle.BinarySHA256Hex, 32, "binary_sha256_hex")
	if err != nil {
		return nil, fmt.Errorf("tee verify: %w", err)
	}
	var binarySHA256 [32]byte
	copy(binarySHA256[:], binaryHashBytes)
	if wantBin := normalizeHex(expected.BinarySHA256Hex); wantBin != "" {
		if !strings.EqualFold(hex.EncodeToString(binarySHA256[:]), wantBin) {
			return nil, fmt.Errorf("tee verify: nexus binary SHA-256 mismatch: bundle=%x, expected=%s",
				binarySHA256, wantBin)
		}
	}

	// 6. Security Policy Invariant Verification
	if err := validateAttestedSecurityPolicy(bundle, expected.AllowUnsealedKeys); err != nil {
		return nil, fmt.Errorf("tee verify: security policy violation: %w", err)
	}

	// 7. On-Chain Identity & 64-Byte REPORT_DATA Cryptographic Binding Verification
	tlsSPKI, err := base64.StdEncoding.DecodeString(bundle.TLSSPKIDERBase64)
	if err != nil || len(tlsSPKI) == 0 {
		return nil, fmt.Errorf("tee verify: decode tls_spki_der_base64: %v", err)
	}
	if expected.RequireLivePeerTLS && len(expected.LivePeerTLSSPKI) == 0 {
		return nil, fmt.Errorf("tee verify: live HTTPS peer TLS public key is required for online attestation verification")
	}
	if (expected.RequireLivePeerTLS || len(expected.LivePeerTLSSPKI) > 0) && !bytes.Equal(tlsSPKI, expected.LivePeerTLSSPKI) {
		return nil, fmt.Errorf("tee verify: live HTTPS peer TLS public key does not match attested tls_spki_der")
	}
	computedTLSHash := sha256.Sum256(tlsSPKI)
	computedTLSHashHex := hex.EncodeToString(computedTLSHash[:])
	if !strings.EqualFold(bundle.TLSPubKeyHash, computedTLSHashHex) {
		return nil, fmt.Errorf("tee verify: bundle tls_pubkey_hash %q != sha256(tls_spki_der) %q",
			bundle.TLSPubKeyHash, computedTLSHashHex)
	}
	if wantTLS := normalizeHex(expected.TLSPubKeyHashHex); wantTLS != "" && !strings.EqualFold(computedTLSHashHex, wantTLS) {
		return nil, fmt.Errorf("tee verify: TLS pubkey hash %s mismatches on-chain tls_pubkey_hash %s",
			computedTLSHashHex, wantTLS)
	}

	servicePub, err := decodeFixedHex(bundle.ServicePubKeyHex, Secp256k1CompressedPubKeyBytes, "service_pubkey_hex")
	if err != nil {
		return nil, fmt.Errorf("tee verify: %w", err)
	}
	if wantSvc := normalizeHex(expected.ServicePubKeyHex); wantSvc != "" && !strings.EqualFold(hex.EncodeToString(servicePub), wantSvc) {
		return nil, fmt.Errorf("tee verify: service_pubkey %x mismatches on-chain service_pubkey %s",
			servicePub, wantSvc)
	}

	vrfPub, err := decodeFixedHex(bundle.VRFPubKeyHex, ed25519.PublicKeySize, "vrf_pubkey_hex")
	if err != nil {
		return nil, fmt.Errorf("tee verify: %w", err)
	}
	gotVRFHex := hex.EncodeToString(vrfPub)
	matchedVRFSlot := ""
	wantVRF := normalizeHex(expected.VRFPubKeyHex)
	wantPendingVRF := normalizeHex(expected.PendingVRFPubKeyHex)
	if wantVRF != "" || wantPendingVRF != "" {
		switch {
		case wantVRF != "" && strings.EqualFold(gotVRFHex, wantVRF):
			matchedVRFSlot = expected.VRFSlotHint
		case wantPendingVRF != "" && strings.EqualFold(gotVRFHex, wantPendingVRF):
			matchedVRFSlot = "pending"
		default:
			if wantPendingVRF != "" {
				return nil, fmt.Errorf("tee verify: vrf_pubkey %s mismatches on-chain active (%s) and pending (%s) VRF keys",
					gotVRFHex, wantVRF, wantPendingVRF)
			}
			return nil, fmt.Errorf("tee verify: vrf_pubkey %s mismatches on-chain vrf_pubkey %s",
				gotVRFHex, wantVRF)
		}
	}

	if wantChain := strings.TrimSpace(expected.ChainID); wantChain != "" && bundle.ChainID != wantChain {
		return nil, fmt.Errorf("tee verify: chain_id %q mismatches expected %q", bundle.ChainID, wantChain)
	}
	if wantBuilder := strings.TrimSpace(expected.BuilderAddress); wantBuilder != "" && bundle.BuilderAddress != wantBuilder {
		return nil, fmt.Errorf("tee verify: builder_address %q mismatches expected %q", bundle.BuilderAddress, wantBuilder)
	}

	var nonceBytes []byte
	if strings.TrimSpace(bundle.NonceHex) != "" {
		nonceBytes, err = decodeFixedHex(bundle.NonceHex, ChallengeNonceBytes, "nonce_hex")
		if err != nil {
			return nil, fmt.Errorf("tee verify: %w", err)
		}
	}
	if wantNonce := normalizeHex(expected.ExpectedNonceHex); wantNonce != "" {
		if len(nonceBytes) == 0 || !strings.EqualFold(hex.EncodeToString(nonceBytes), wantNonce) {
			return nil, fmt.Errorf("tee verify: challenge nonce %q mismatches expected %q",
				bundle.NonceHex, wantNonce)
		}
	} else if !expected.AllowAnyNonce && len(nonceBytes) != 0 {
		return nil, fmt.Errorf("tee verify: unexpected non-empty nonce_hex %q when verifying static quote", bundle.NonceHex)
	}

	canonicalPolicyJSON, err := json.Marshal(bundle.SecurityPolicy)
	if err != nil {
		return nil, fmt.Errorf("tee verify: marshal security_policy: %w", err)
	}
	akSPKI, err := bootChainAKSPKI(bundle.BootChain)
	if err != nil {
		return nil, fmt.Errorf("tee verify: boot chain: %w", err)
	}
	wantReportData, err := ComputeReportDataWithBootChain(IdentityBinding{
		TLSPubKeySPKI:  tlsSPKI,
		ServicePubKey:  servicePub,
		VRFPubKey:      vrfPub,
		ChainID:        bundle.ChainID,
		BuilderAddress: bundle.BuilderAddress,
	}, binarySHA256, canonicalPolicyJSON, nonceBytes, akSPKI)
	if err != nil {
		return nil, fmt.Errorf("tee verify: compute expected REPORT_DATA: %w", err)
	}
	if !bytes.Equal(report.ReportData[:32], wantReportData[:32]) {
		return nil, fmt.Errorf("tee verify: REPORT_DATA[0:32] identity binding mismatch: report=%x, expected=%x",
			report.ReportData[:32], wantReportData[:32])
	}
	if !bytes.Equal(report.ReportData[32:64], wantReportData[32:64]) {
		return nil, fmt.Errorf("tee verify: REPORT_DATA[32:64] binary/config/nonce binding mismatch: report=%x, expected=%x",
			report.ReportData[32:64], wantReportData[32:64])
	}

	// 8. Guest firmware endorsement and vTPM boot chain.
	for _, m := range expected.RejectedMeasurements {
		if normalizeHex(m) == gotMeasurementHex {
			return nil, fmt.Errorf("tee verify: guest firmware measurement %s is on the list of rejected ones", gotMeasurementHex)
		}
	}
	if len(expected.FirmwareEndorsement) > 0 {
		if err := VerifyFirmwareEndorsement(expected.FirmwareEndorsement, report.Measurement, expected.FirmwareRoot, verifyNow); err != nil {
			return nil, fmt.Errorf("tee verify: %w", err)
		}
	}
	var bootChain *BootChainResult
	if bundle.BootChain != nil {
		bootChain, err = VerifyBootChain(bundle.BootChain, rawReport, expected.Image, expected.BootChainRoot, verifyNow)
		if err != nil {
			return nil, fmt.Errorf("tee verify: boot chain: %w", err)
		}
	} else if expected.Image != nil {
		return nil, fmt.Errorf("tee verify: an image was given to compare with, but the attestation has no boot chain evidence")
	}
	platform := bundle.Platform
	if bootChain != nil || len(expected.FirmwareEndorsement) > 0 || slices.Contains(knownGCEFirmware, gotMeasurementHex) {
		platform = PlatformGCE
	}

	identityPinned := strings.TrimSpace(expected.ChainID) != "" &&
		strings.TrimSpace(expected.BuilderAddress) != "" &&
		normalizeHex(expected.TLSPubKeyHashHex) != "" &&
		normalizeHex(expected.ServicePubKeyHex) != "" &&
		(normalizeHex(expected.VRFPubKeyHex) != "" || normalizeHex(expected.PendingVRFPubKeyHex) != "")

	return &VerificationResult{
		TEEType:              TEETypeAMDSEVSNP,
		ProductLine:          trustedProd,
		ReportVersion:        report.Version,
		VMPL:                 report.VMPL,
		Policy:               report.Policy,
		DebugEnabled:         false,
		MeasurementHex:       gotMeasurementHex,
		ChipIDHex:            hex.EncodeToString(report.ChipID[:]),
		ReportedTCB:          report.ReportedTCB,
		ReportedTCBParts:     reportedParts,
		ChainID:              bundle.ChainID,
		BuilderAddress:       bundle.BuilderAddress,
		TLSPubKeyHash:        computedTLSHashHex,
		ServicePubKeyHex:     hex.EncodeToString(servicePub),
		VRFPubKeyHex:         gotVRFHex,
		MatchedVRFSlot:       matchedVRFSlot,
		OnChainActiveBuilder: expected.OnChainActiveBuilder,
		IdentityPinned:       identityPinned,
		// A given value that did not match was rejected above.
		MeasurementMatched:          normalizeHex(expected.MeasurementHex) != "",
		FirmwareEndorsed:            len(expected.FirmwareEndorsement) > 0,
		Platform:                    platform,
		BootChain:                   bootChain,
		ReportedBinarySHA256Matched: normalizeHex(expected.BinarySHA256Hex) != "",
		NonceMatched:                normalizeHex(expected.ExpectedNonceHex) != "",
		AutoGenerateKeys:            bundle.SecurityPolicy.AutoGenerateKeys,
		HardwareSealingEnabled:      bundle.SecurityPolicy.HardwareSealingEnabled,
		BinarySHA256Hex:             hex.EncodeToString(binarySHA256[:]),
		NonceHex:                    hex.EncodeToString(nonceBytes),
		ARKSubject:                  trustedRoots.ARK.Subject.String(),
		ASKSubject:                  trustedRoots.ASK.Subject.String(),
		VCEKSubject:                 vcek.Subject.String(),
	}, nil
}

func validateCACertificate(cert *x509.Certificate, role string, verifyNow time.Time) error {
	if verifyNow.Before(cert.NotBefore) || verifyNow.After(cert.NotAfter) {
		return fmt.Errorf("%s certificate expired or not yet valid (now=%s, valid=[%s, %s])",
			role, verifyNow.Format(time.RFC3339), cert.NotBefore.Format(time.RFC3339), cert.NotAfter.Format(time.RFC3339))
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return fmt.Errorf("%s certificate must have BasicConstraintsValid=true and IsCA=true", role)
	}
	if cert.KeyUsage == 0 || (cert.KeyUsage&x509.KeyUsageCertSign) == 0 {
		return fmt.Errorf("%s certificate must carry KeyUsageCertSign", role)
	}
	if len(cert.UnhandledCriticalExtensions) > 0 {
		return fmt.Errorf("%s certificate carries unhandled critical X.509 extension %s", role, cert.UnhandledCriticalExtensions[0].String())
	}
	return nil
}

func validateVCEKLeafCertificate(vcek *x509.Certificate, verifyNow time.Time) error {
	if vcek.SignatureAlgorithm != x509.SHA384WithRSAPSS {
		return fmt.Errorf("VCEK signature algorithm is %v, want SHA384WithRSAPSS", vcek.SignatureAlgorithm)
	}
	if verifyNow.Before(vcek.NotBefore) || verifyNow.After(vcek.NotAfter) {
		return fmt.Errorf("VCEK certificate expired or not yet valid (now=%s, valid=[%s, %s])",
			verifyNow.Format(time.RFC3339), vcek.NotBefore.Format(time.RFC3339), vcek.NotAfter.Format(time.RFC3339))
	}
	if vcek.IsCA {
		return fmt.Errorf("VCEK leaf certificate must not have IsCA=true")
	}
	if vcek.KeyUsage != 0 {
		if (vcek.KeyUsage & (x509.KeyUsageCertSign | x509.KeyUsageCRLSign)) != 0 {
			return fmt.Errorf("VCEK leaf certificate must not have CA or CRL signing KeyUsage")
		}
		if (vcek.KeyUsage & x509.KeyUsageDigitalSignature) == 0 {
			return fmt.Errorf("VCEK leaf certificate KeyUsage must include DigitalSignature")
		}
	}
	return nil
}

// ParseCRLs decodes one or more X.509 CRLs from PEM blocks or a single raw DER CRL.
func ParseCRLs(raw []byte) ([]*x509.RevocationList, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("empty CRL input")
	}
	var crls []*x509.RevocationList
	if bytes.Contains(raw, []byte("-----BEGIN")) {
		rest := raw
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if !strings.Contains(block.Type, "CRL") {
				return nil, fmt.Errorf("unexpected PEM block type %q in CRL file", block.Type)
			}
			rl, err := x509.ParseRevocationList(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse PEM CRL: %w", err)
			}
			crls = append(crls, rl)
		}
		if len(crls) == 0 {
			return nil, fmt.Errorf("no X509 CRL PEM blocks found")
		}
		if len(bytes.TrimSpace(rest)) != 0 {
			return nil, fmt.Errorf("trailing non-PEM or malformed PEM data in CRL input")
		}
		return crls, nil
	}
	var rawSeq asn1.RawValue
	if trailing, err := asn1.Unmarshal(raw, &rawSeq); err != nil {
		return nil, fmt.Errorf("parse DER CRL: %w", err)
	} else if len(trailing) != 0 {
		return nil, fmt.Errorf("trailing bytes after DER CRL (%d extra bytes)", len(trailing))
	}
	rl, err := x509.ParseRevocationList(raw)
	if err != nil {
		return nil, fmt.Errorf("parse DER CRL: %w", err)
	}
	return []*x509.RevocationList{rl}, nil
}

func verifyOfflineCRLs(rawCRL []byte, roots *AMDRootChain, vcek *x509.Certificate, verifyNow time.Time) error {
	crls, err := ParseCRLs(rawCRL)
	if err != nil {
		return err
	}
	var arkCRL, askCRL *x509.RevocationList
	arkIndex, askIndex := -1, -1

	for i, rl := range crls {
		var issuer *x509.Certificate
		var isARK bool
		switch {
		case bytes.Equal(rl.RawIssuer, roots.ARK.RawSubject):
			if arkCRL != nil {
				return fmt.Errorf("CRL[%d] duplicates an existing ARK-issued CRL", i)
			}
			issuer = roots.ARK
			isARK = true
		case bytes.Equal(rl.RawIssuer, roots.ASK.RawSubject):
			if askCRL != nil {
				return fmt.Errorf("CRL[%d] duplicates an existing ASK-issued CRL", i)
			}
			issuer = roots.ASK
		default:
			return fmt.Errorf("CRL[%d] issuer %q matches neither trusted ARK nor ASK", i, rl.Issuer.String())
		}
		if issuer.KeyUsage != 0 && (issuer.KeyUsage&x509.KeyUsageCRLSign) == 0 {
			return fmt.Errorf("CRL[%d] issuer %q lacks KeyUsageCRLSign", i, issuer.Subject.CommonName)
		}
		if err := rl.CheckSignatureFrom(issuer); err != nil {
			return fmt.Errorf("CRL[%d] signature invalid under %s: %w", i, issuer.Subject.CommonName, err)
		}
		if verifyNow.Before(rl.ThisUpdate) {
			return fmt.Errorf("CRL[%d] ThisUpdate (%s) is in the future (now=%s)",
				i, rl.ThisUpdate.Format(time.RFC3339), verifyNow.Format(time.RFC3339))
		}
		if rl.NextUpdate.IsZero() || verifyNow.After(rl.NextUpdate) {
			return fmt.Errorf("CRL[%d] expired or missing NextUpdate (now=%s, next_update=%s)",
				i, verifyNow.Format(time.RFC3339), rl.NextUpdate.Format(time.RFC3339))
		}
		for _, ext := range rl.Extensions {
			if ext.Critical && !isStandardHandledCRLCriticalOID(ext.Id) {
				return fmt.Errorf("CRL[%d] contains unhandled critical extension %s", i, ext.Id.String())
			}
		}
		if isARK {
			arkCRL, arkIndex = rl, i
		} else {
			askCRL, askIndex = rl, i
		}
	}

	if arkCRL == nil {
		return fmt.Errorf("offline CRL verification requires an ARK-issued root CRL (%q) to check intermediate ASK revocation",
			roots.ARK.Subject.CommonName)
	}
	if (roots.ASK.KeyUsage&x509.KeyUsageCRLSign) != 0 && askCRL == nil {
		return fmt.Errorf("intermediate ASK certificate %q carries KeyUsageCRLSign; both ARK CRL and ASK CRL are required",
			roots.ASK.Subject.CommonName)
	}

	// 1. ARK CRL always checks intermediate ASK revocation within ARK's serial namespace.
	for _, entry := range arkCRL.RevokedCertificateEntries {
		if entry.SerialNumber == nil {
			continue
		}
		if roots.ASK.SerialNumber != nil && entry.SerialNumber.Cmp(roots.ASK.SerialNumber) == 0 {
			return fmt.Errorf("AMD intermediate ASK certificate (serial %s) is revoked in CRL[%d]",
				roots.ASK.SerialNumber.Text(16), arkIndex)
		}
		// When no separate ASK CRL exists (AMD KDS unified root CRL mode where ASK lacks CRLSign),
		// ARK's root CRL also covers VCEK revocations.
		if askCRL == nil && vcek.SerialNumber != nil && entry.SerialNumber.Cmp(vcek.SerialNumber) == 0 {
			return fmt.Errorf("VCEK leaf certificate (serial %s) is revoked in CRL[%d]",
				vcek.SerialNumber.Text(16), arkIndex)
		}
	}

	// 2. When a separate ASK CRL is present, VCEK serial numbers are checked strictly in ASK's CRL.
	if askCRL != nil {
		for _, entry := range askCRL.RevokedCertificateEntries {
			if entry.SerialNumber != nil && vcek.SerialNumber != nil && entry.SerialNumber.Cmp(vcek.SerialNumber) == 0 {
				return fmt.Errorf("VCEK leaf certificate (serial %s) is revoked in CRL[%d]",
					vcek.SerialNumber.Text(16), askIndex)
			}
		}
	}
	return nil
}

func isRecognizedAMDKDSOID(id asn1.ObjectIdentifier) bool {
	for _, known := range []asn1.ObjectIdentifier{
		OIDStructVersion, OIDProductName, OIDBlSPL, OIDTeeSPL, OIDSnpSPL,
		OIDSPL4, OIDSPL5, OIDSPL6, OIDSPL7, OIDUcodeSPL, OIDHWID,
	} {
		if id.Equal(known) {
			return true
		}
	}
	return false
}

func isStandardHandledCertCriticalOID(id asn1.ObjectIdentifier) bool {
	// BasicConstraints (2.5.29.19) and KeyUsage (2.5.29.15).
	return id.Equal(asn1.ObjectIdentifier{2, 5, 29, 19}) ||
		id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15})
}

func isStandardHandledCRLCriticalOID(id asn1.ObjectIdentifier) bool {
	// AuthorityKeyIdentifier (2.5.29.35) and CRLNumber (2.5.29.20).
	return id.Equal(asn1.ObjectIdentifier{2, 5, 29, 35}) ||
		id.Equal(asn1.ObjectIdentifier{2, 5, 29, 20})
}

func validateAttestedSecurityPolicy(bundle *AttestationBundle, allowUnsealedKeys bool) error {
	p, chainID := bundle.SecurityPolicy, bundle.ChainID
	kind := ""
	if bundle.BootChain != nil {
		kind = bundle.BootChain.Kind
	}
	if p.BootChain != kind {
		return fmt.Errorf("boot_chain=%q, but the attestation carries %q", p.BootChain, kind)
	}
	if kind != "" && p.HardwareSealingEnabled && p.KeySealing != config.TEEKeySealingVTPM {
		return fmt.Errorf("key_sealing=%q does not depend on the boot chain, want %s", p.KeySealing, config.TEEKeySealingVTPM)
	}
	if p.SchemaVersion != "trueopen.tee.config.v1" {
		return fmt.Errorf("unsupported security_policy.schema_version %q", p.SchemaVersion)
	}
	if p.SecurityMode != string(config.SecurityProduction) {
		return fmt.Errorf("security_mode=%q, want production", p.SecurityMode)
	}
	if p.ChainID != strings.TrimSpace(chainID) {
		return fmt.Errorf("security_policy.chain_id=%q != bundle.chain_id=%q", p.ChainID, chainID)
	}
	if !p.IngressTLSEnabled {
		return fmt.Errorf("ingress_tls_enabled must be true")
	}
	if p.AuditKeyDirAllowNonRAMFS {
		return fmt.Errorf("audit_key_dir_allow_non_ramfs must be false")
	}
	if p.DownloadProxyAllowInsecureHTTP {
		return fmt.Errorf("download_proxy_allow_insecure_http must be false")
	}
	if p.FastTrackEnabled {
		return fmt.Errorf("fast_track_enabled must be false")
	}
	if !p.GRPCReflectionDisabled {
		return fmt.Errorf("grpc_reflection_disabled must be true")
	}
	if !p.ProtectedStorageRequired {
		return fmt.Errorf("protected_storage_required must be true")
	}
	if !p.AutoGenerateKeys {
		return fmt.Errorf("auto_generate_keys must be true")
	}
	if !p.HardwareSealingEnabled && !allowUnsealedKeys {
		return fmt.Errorf("hardware_sealing_enabled must be true (or explicitly allow unsealed ephemeral mode)")
	}
	if strings.EqualFold(p.LogLevel, "debug") {
		return fmt.Errorf("log_level=debug is forbidden")
	}
	return nil
}

func decodeASN1Uint8(ext pkix.Extension, name string) (uint8, error) {
	var val int
	rest, err := asn1.Unmarshal(ext.Value, &val)
	if err != nil || len(rest) != 0 || val < 0 || val > 255 {
		return 0, fmt.Errorf("decode VCEK extension %s: err=%v rest=%d val=%d", name, err, len(rest), val)
	}
	return uint8(val), nil
}

func decodeASN1String(ext pkix.Extension, name string) (string, error) {
	var val string
	rest, err := asn1.Unmarshal(ext.Value, &val)
	if err != nil || len(rest) != 0 {
		return "", fmt.Errorf("decode VCEK extension %s: %v", name, err)
	}
	return val, nil
}

func decodeHWIDExtension(ext pkix.Extension) ([64]byte, error) {
	var out [64]byte
	if len(ext.Value) == 64 {
		copy(out[:], ext.Value)
		return out, nil
	}
	var octets []byte
	rest, err := asn1.Unmarshal(ext.Value, &octets)
	if err != nil || len(rest) != 0 || len(octets) != 64 {
		return out, fmt.Errorf("decode VCEK HWID extension: len=%d err=%v", len(ext.Value), err)
	}
	copy(out[:], octets)
	return out, nil
}

func normalizeHex(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
	return strings.ToLower(s)
}

func decodeFixedHex(s string, wantBytes int, field string) ([]byte, error) {
	clean := normalizeHex(s)
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("invalid hex in %s: %w", field, err)
	}
	if len(raw) != wantBytes {
		return nil, fmt.Errorf("%s has %d bytes, want %d", field, len(raw), wantBytes)
	}
	return raw, nil
}
