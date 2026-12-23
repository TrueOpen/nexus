// Package tee implements AMD SEV-SNP Confidential VM attestation, 64-byte REPORT_DATA identity
// and config binding, in-TEE key generation/sealing, protected-storage verification, and offline
// third-party attestation verification.
package tee

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"strconv"
	"strings"
)

const (
	// TEETypeAMDSEVSNP matches wire task.v1.TeeTypeV1 TEE_TYPE_V1_AMD_SEV_SNP = 3.
	TEETypeAMDSEVSNP     = "AMD_SEV_SNP"
	TEETypeEnumAMDSEVSNP = 3

	// SNPReportSize is the exact byte length of an AMD SEV-SNP ATTESTATION_REPORT (0x4A0 = 1184).
	SNPReportSize = 0x4A0

	// SNPSignedBodySize is the signed prefix [0x00:0x2A0] (672 bytes) covered by SHA-384 + ECDSA P-384.
	SNPSignedBodySize = 0x2A0

	// SignAlgoECDSAP384SHA384 is the SEV-SNP ABI constant for ECDSA P-384 with SHA-384.
	SignAlgoECDSAP384SHA384 = 1

	// Policy bit positions in ATTESTATION_REPORT.POLICY (offset 0x08, uint64 LE).
	PolicySMTBit       = 16
	PolicyReserved1Bit = 17
	PolicyMigrateMABit = 18
	PolicyDebugBit     = 19
	PolicySingleSocket = 20

	minSNPReportVersion = 2
	maxSNPReportVersion = 5

	snpECDSAComponentBytes = 72 // 72-byte zero-extended little-endian R and S
	p384CoordBytes         = 48 // 384-bit curve coordinate/scalar size

	// MaxOnChainAttestationBytes is RecommendedMaxTeeAttestationBytesV4 (16 KiB) in node PR #85.
	MaxOnChainAttestationBytes = 16384
)

// GHCB certificate table GUIDs in both canonical RFC-4122 byte order and mixed-endian EFI GUID order.
var (
	guidVCEKRFC = [16]byte{0x63, 0xda, 0x75, 0x8d, 0xe6, 0x64, 0x45, 0x64, 0xad, 0xc5, 0xf4, 0xb9, 0x3b, 0xe8, 0xac, 0xcd}
	guidVCEKEFI = [16]byte{0x8d, 0x75, 0xda, 0x63, 0x64, 0xe6, 0x64, 0x45, 0xad, 0xc5, 0xf4, 0xb9, 0x3b, 0xe8, 0xac, 0xcd}

	guidVLEKRFC = [16]byte{0xa8, 0x07, 0x4b, 0xc2, 0xa2, 0x5a, 0x48, 0x3e, 0xaa, 0xe6, 0x39, 0xc0, 0x45, 0xa0, 0xb8, 0xa1}
	guidVLEKEFI = [16]byte{0xc2, 0x4b, 0x07, 0xa8, 0x5a, 0xa2, 0x3e, 0x48, 0xaa, 0xe6, 0x39, 0xc0, 0x45, 0xa0, 0xb8, 0xa1}

	guidASKRFC = [16]byte{0x4a, 0xb7, 0xb3, 0x79, 0xbb, 0xac, 0x4f, 0xe4, 0xa0, 0x2f, 0x05, 0xae, 0xf3, 0x27, 0xc7, 0x82}
	guidASKEFI = [16]byte{0x79, 0xb3, 0xb7, 0x4a, 0xac, 0xbb, 0xe4, 0x4f, 0xa0, 0x2f, 0x05, 0xae, 0xf3, 0x27, 0xc7, 0x82}

	guidARKRFC = [16]byte{0xc0, 0xb4, 0x06, 0xa4, 0xa8, 0x03, 0x49, 0x52, 0x97, 0x43, 0x3f, 0xb6, 0x01, 0x4c, 0xd0, 0xae}
	guidARKEFI = [16]byte{0xa4, 0x06, 0xb4, 0xc0, 0x03, 0xa8, 0x52, 0x49, 0x97, 0x43, 0x3f, 0xb6, 0x01, 0x4c, 0xd0, 0xae}
)

// TCBParts decomposes the 64-bit AMD SEV-SNP TCB_VERSION bitfield.
type TCBParts struct {
	BlSPL    uint8 `json:"bl_spl"`
	TeeSPL   uint8 `json:"tee_spl"`
	SPL4     uint8 `json:"spl4,omitempty"`
	SPL5     uint8 `json:"spl5,omitempty"`
	SPL6     uint8 `json:"spl6,omitempty"`
	SPL7     uint8 `json:"spl7,omitempty"`
	SnpSPL   uint8 `json:"snp_spl"`
	UcodeSPL uint8 `json:"ucode_spl"`
}

// DecomposeTCB unpacks a uint64 TCB_VERSION into its 8 component SPL bytes.
func DecomposeTCB(tcb uint64) TCBParts {
	return TCBParts{
		BlSPL:    uint8((tcb >> 0) & 0xff),
		TeeSPL:   uint8((tcb >> 8) & 0xff),
		SPL4:     uint8((tcb >> 16) & 0xff),
		SPL5:     uint8((tcb >> 24) & 0xff),
		SPL6:     uint8((tcb >> 32) & 0xff),
		SPL7:     uint8((tcb >> 40) & 0xff),
		SnpSPL:   uint8((tcb >> 48) & 0xff),
		UcodeSPL: uint8((tcb >> 56) & 0xff),
	}
}

// ComposeTCB packs TCBParts into a 64-bit SEV-SNP TCB_VERSION, validating 7-bit bounds on non-ucode fields.
func ComposeTCB(p TCBParts) (uint64, error) {
	for _, item := range []struct {
		name string
		val  uint8
	}{
		{"BlSPL", p.BlSPL},
		{"TeeSPL", p.TeeSPL},
		{"SPL4", p.SPL4},
		{"SPL5", p.SPL5},
		{"SPL6", p.SPL6},
		{"SPL7", p.SPL7},
		{"SnpSPL", p.SnpSPL},
	} {
		if item.val > 127 {
			return 0, fmt.Errorf("invalid %s=%d (must be 0..127)", item.name, item.val)
		}
	}
	return (uint64(p.UcodeSPL) << 56) |
		(uint64(p.SnpSPL) << 48) |
		(uint64(p.SPL7) << 40) |
		(uint64(p.SPL6) << 32) |
		(uint64(p.SPL5) << 24) |
		(uint64(p.SPL4) << 16) |
		(uint64(p.TeeSPL) << 8) |
		uint64(p.BlSPL), nil
}

// LessOrEqualAll reports whether every SPL component of p is >= floor (i.e. floor <= p).
func (p TCBParts) MeetsFloor(floor TCBParts) bool {
	return p.BlSPL >= floor.BlSPL &&
		p.TeeSPL >= floor.TeeSPL &&
		p.SPL4 >= floor.SPL4 &&
		p.SPL5 >= floor.SPL5 &&
		p.SPL6 >= floor.SPL6 &&
		p.SPL7 >= floor.SPL7 &&
		p.SnpSPL >= floor.SnpSPL &&
		p.UcodeSPL >= floor.UcodeSPL
}

// ParseMinTCB parses a comma-separated minimum TCB floor specification such as
// "bl=4,tee=0,snp=31,ucode=225" into TCBParts and validates SEV-SNP SPL bounds.
func ParseMinTCB(spec string) (TCBParts, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return TCBParts{}, fmt.Errorf("empty min-tcb specification")
	}
	var out TCBParts
	seen := make(map[string]bool)
	for _, token := range strings.Split(spec, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			return TCBParts{}, fmt.Errorf("empty component in min-tcb %q", spec)
		}
		kv := strings.SplitN(token, "=", 2)
		if len(kv) != 2 {
			return TCBParts{}, fmt.Errorf("invalid min-tcb component %q (expected key=value)", token)
		}
		key := strings.ToLower(strings.TrimSpace(kv[0]))
		valStr := strings.TrimSpace(kv[1])
		num, err := strconv.ParseUint(valStr, 10, 8)
		if err != nil {
			return TCBParts{}, fmt.Errorf("invalid min-tcb integer for %q: %w", key, err)
		}
		v := uint8(num)
		var canonKey string
		switch key {
		case "bl", "bl_spl", "blspl":
			canonKey = "bl"
			out.BlSPL = v
		case "tee", "tee_spl", "teespl":
			canonKey = "tee"
			out.TeeSPL = v
		case "snp", "snp_spl", "snpspl":
			canonKey = "snp"
			out.SnpSPL = v
		case "ucode", "ucode_spl", "ucodespl":
			canonKey = "ucode"
			out.UcodeSPL = v
		case "spl4":
			canonKey = "spl4"
			out.SPL4 = v
		case "spl5":
			canonKey = "spl5"
			out.SPL5 = v
		case "spl6":
			canonKey = "spl6"
			out.SPL6 = v
		case "spl7":
			canonKey = "spl7"
			out.SPL7 = v
		default:
			return TCBParts{}, fmt.Errorf("unknown min-tcb component %q (supported: bl, tee, snp, ucode, spl4..spl7)", key)
		}
		if seen[canonKey] {
			return TCBParts{}, fmt.Errorf("duplicate min-tcb component %q", canonKey)
		}
		seen[canonKey] = true
	}
	if _, err := ComposeTCB(out); err != nil {
		return TCBParts{}, err
	}
	return out, nil
}

// CanonicalProductLine normalizes AMD SEV-SNP processor product names (e.g. "Milan-B0" -> "Milan").
func CanonicalProductLine(raw string) (string, error) {
	lower := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case lower == "milan" || strings.HasPrefix(lower, "milan-"):
		return "Milan", nil
	case lower == "genoa" || strings.HasPrefix(lower, "genoa-"):
		return "Genoa", nil
	case lower == "turin" || strings.HasPrefix(lower, "turin-"):
		return "Turin", nil
	default:
		return "", fmt.Errorf("unsupported AMD SEV-SNP product line %q", raw)
	}
}

// SNPReport is the parsed representation of a 1,184-byte AMD SEV-SNP ATTESTATION_REPORT.
type SNPReport struct {
	Version         uint32
	GuestSVN        uint32
	Policy          uint64
	FamilyID        [16]byte
	ImageID         [16]byte
	VMPL            uint32
	SignatureAlgo   uint32
	CurrentTCB      uint64
	PlatformInfo    uint64
	SignerInfo      uint32
	ReportData      [64]byte
	Measurement     [48]byte
	HostData        [32]byte
	IDKeyDigest     [48]byte
	AuthorKeyDigest [48]byte
	ReportID        [32]byte
	ReportIDMA      [32]byte
	ReportedTCB     uint64
	CPUIDFamID      uint8
	CPUIDModID      uint8
	CPUIDStep       uint8
	ChipID          [64]byte
	CommittedTCB    uint64
	CurrentBuild    uint8
	CurrentMinor    uint8
	CurrentMajor    uint8
	CommittedBuild  uint8
	CommittedMinor  uint8
	CommittedMajor  uint8
	LaunchTCB       uint64
	SignatureR      *big.Int
	SignatureS      *big.Int
	Raw             [SNPReportSize]byte
}

func (r *SNPReport) PolicyDebug() bool     { return (r.Policy & (uint64(1) << PolicyDebugBit)) != 0 }
func (r *SNPReport) PolicyMigrateMA() bool { return (r.Policy & (uint64(1) << PolicyMigrateMABit)) != 0 }
func (r *SNPReport) PolicySMT() bool       { return (r.Policy & (uint64(1) << PolicySMTBit)) != 0 }

// SigningKeyKind returns 0 for VCEK, 1 for VLEK, 7 for NONE (bits [4:2] of SignerInfo).
func (r *SNPReport) SigningKeyKind() uint32 { return (r.SignerInfo >> 2) & 0x7 }

// ProductLine resolves "Milan", "Genoa", or "Turin" from v3+ CPUID fields, defaulting to "Milan"
// (GCP N2D EPYC 7B13 Milan) when v2 omits CPUID fields.
func (r *SNPReport) ProductLine() string {
	if prod, ok, err := r.StrictProductLine(); ok && err == nil {
		return prod
	}
	return "Milan"
}

// StrictProductLine resolves the exact processor family from v3+ CPUID fields, failing if a v3+
// report carries missing or unrecognized CPUID values. For v2 reports (which omit CPUID), ok=false.
func (r *SNPReport) StrictProductLine() (product string, hasCPUID bool, err error) {
	if r.Version < 3 {
		return "", false, nil
	}
	switch r.CPUIDFamID {
	case 0x19:
		if (r.CPUIDModID >> 4) == 0 {
			return "Milan", true, nil
		}
		if (r.CPUIDModID >> 4) == 1 || (r.CPUIDModID >= 0x10 && r.CPUIDModID <= 0x1f) {
			return "Genoa", true, nil
		}
	case 0x1A:
		return "Turin", true, nil
	}
	return "", true, fmt.Errorf("sevsnp: unrecognized v%d CPUID family=0x%02x model=0x%02x", r.Version, r.CPUIDFamID, r.CPUIDModID)
}

// ParseSNPReport parses and structurally validates a 1,184-byte AMD SEV-SNP ATTESTATION_REPORT.
func ParseSNPReport(data []byte) (*SNPReport, error) {
	if len(data) != SNPReportSize {
		return nil, fmt.Errorf("sevsnp: report length is %d bytes, want %d (0x%x)", len(data), SNPReportSize, SNPReportSize)
	}
	r := &SNPReport{}
	copy(r.Raw[:], data)

	r.Version = binary.LittleEndian.Uint32(data[0x00:0x04])
	if r.Version < minSNPReportVersion || r.Version > maxSNPReportVersion {
		return nil, fmt.Errorf("sevsnp: unsupported report version %d (supported %d..%d)", r.Version, minSNPReportVersion, maxSNPReportVersion)
	}
	r.GuestSVN = binary.LittleEndian.Uint32(data[0x04:0x08])
	r.Policy = binary.LittleEndian.Uint64(data[0x08:0x10])
	if (r.Policy & (uint64(1) << PolicyReserved1Bit)) == 0 {
		return nil, fmt.Errorf("sevsnp: malformed policy 0x%x (reserved bit 17 must be 1)", r.Policy)
	}
	copy(r.FamilyID[:], data[0x10:0x20])
	copy(r.ImageID[:], data[0x20:0x30])
	r.VMPL = binary.LittleEndian.Uint32(data[0x30:0x34])
	r.SignatureAlgo = binary.LittleEndian.Uint32(data[0x34:0x38])
	r.CurrentTCB = binary.LittleEndian.Uint64(data[0x38:0x40])
	r.PlatformInfo = binary.LittleEndian.Uint64(data[0x40:0x48])
	r.SignerInfo = binary.LittleEndian.Uint32(data[0x48:0x4C])
	if (r.SignerInfo & 0x2) != 0 {
		return nil, fmt.Errorf("sevsnp: SignerInfo MASK_CHIP_KEY (bit 1) must be 0, got 0x%x", r.SignerInfo)
	}
	if (r.SignerInfo >> 5) != 0 {
		return nil, fmt.Errorf("sevsnp: SignerInfo reserved bits [31:5] must be zero, got 0x%x", r.SignerInfo)
	}
	if err := checkZeroRange(data, 0x4C, 0x50, "reserved[0x4c:0x50]"); err != nil {
		return nil, err
	}
	copy(r.ReportData[:], data[0x50:0x90])
	copy(r.Measurement[:], data[0x90:0xC0])
	copy(r.HostData[:], data[0xC0:0xE0])
	copy(r.IDKeyDigest[:], data[0xE0:0x110])
	copy(r.AuthorKeyDigest[:], data[0x110:0x140])
	copy(r.ReportID[:], data[0x140:0x160])
	copy(r.ReportIDMA[:], data[0x160:0x180])
	r.ReportedTCB = binary.LittleEndian.Uint64(data[0x180:0x188])

	mbzStart := 0x188
	if r.Version >= 3 {
		r.CPUIDFamID = data[0x188]
		r.CPUIDModID = data[0x189]
		r.CPUIDStep = data[0x18A]
		mbzStart = 0x18B
	}
	if err := checkZeroRange(data, mbzStart, 0x1A0, "reserved[cpuid:0x1a0]"); err != nil {
		return nil, err
	}
	copy(r.ChipID[:], data[0x1A0:0x1E0])
	r.CommittedTCB = binary.LittleEndian.Uint64(data[0x1E0:0x1E8])
	r.CurrentBuild = data[0x1E8]
	r.CurrentMinor = data[0x1E9]
	r.CurrentMajor = data[0x1EA]
	if data[0x1EB] != 0 {
		return nil, fmt.Errorf("sevsnp: non-zero reserved byte at 0x1eb")
	}
	r.CommittedBuild = data[0x1EC]
	r.CommittedMinor = data[0x1ED]
	r.CommittedMajor = data[0x1EE]
	if data[0x1EF] != 0 {
		return nil, fmt.Errorf("sevsnp: non-zero reserved byte at 0x1ef")
	}
	r.LaunchTCB = binary.LittleEndian.Uint64(data[0x1F0:0x1F8])

	if r.Version < 5 {
		if err := checkZeroRange(data, 0x1F8, 0x208, "reserved_v2_v4[0x1f8:0x208]"); err != nil {
			return nil, err
		}
	}
	if err := checkZeroRange(data, 0x208, SNPSignedBodySize, "reserved[0x208:0x2a0]"); err != nil {
		return nil, err
	}
	if r.SignatureAlgo == SignAlgoECDSAP384SHA384 {
		sigEnd := SNPSignedBodySize + 2*snpECDSAComponentBytes
		if err := checkZeroRange(data, sigEnd, SNPReportSize, "signature_padding[0x330:0x4a0]"); err != nil {
			return nil, err
		}
		rBytes := data[SNPSignedBodySize : SNPSignedBodySize+snpECDSAComponentBytes]
		sBytes := data[SNPSignedBodySize+snpECDSAComponentBytes : sigEnd]
		if err := checkZeroRange(rBytes, p384CoordBytes, snpECDSAComponentBytes, "signature_r_high_padding"); err != nil {
			return nil, err
		}
		if err := checkZeroRange(sBytes, p384CoordBytes, snpECDSAComponentBytes, "signature_s_high_padding"); err != nil {
			return nil, err
		}
		r.SignatureR = littleEndianToBigInt(rBytes[:p384CoordBytes])
		r.SignatureS = littleEndianToBigInt(sBytes[:p384CoordBytes])
	}
	return r, nil
}

// EncodeECDSAP384SignatureToSNP writes big-endian R and S scalars into the 512-byte little-endian
// signature slot [0x2A0:0x4A0] of a 1,184-byte report buffer.
func EncodeECDSAP384SignatureToSNP(report []byte, rScalar, sScalar *big.Int) error {
	if len(report) != SNPReportSize {
		return fmt.Errorf("sevsnp: invalid report buffer size %d", len(report))
	}
	clear(report[SNPSignedBodySize:SNPReportSize])
	rBuf, err := bigIntToLittleEndian(rScalar, snpECDSAComponentBytes)
	if err != nil {
		return fmt.Errorf("sevsnp: encode R: %w", err)
	}
	sBuf, err := bigIntToLittleEndian(sScalar, snpECDSAComponentBytes)
	if err != nil {
		return fmt.Errorf("sevsnp: encode S: %w", err)
	}
	copy(report[SNPSignedBodySize:SNPSignedBodySize+snpECDSAComponentBytes], rBuf)
	copy(report[SNPSignedBodySize+snpECDSAComponentBytes:SNPSignedBodySize+2*snpECDSAComponentBytes], sBuf)
	return nil
}

// KDSVCEKURL constructs the AMD Key Distribution Service URL for fetching a chip's VCEK DER certificate.
func KDSVCEKURL(baseURL, productLine string, chipID [64]byte, reportedTCB uint64) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = "https://kdsintf.amd.com"
	}
	prod := strings.TrimSpace(productLine)
	if prod == "" {
		prod = "Milan"
	}
	parts := DecomposeTCB(reportedTCB)
	return fmt.Sprintf("%s/vcek/v1/%s/%s?blSPL=%d&teeSPL=%d&snpSPL=%d&ucodeSPL=%d",
		base, prod, hex.EncodeToString(chipID[:]),
		parts.BlSPL, parts.TeeSPL, parts.SnpSPL, parts.UcodeSPL)
}

// ParsedCertTable holds optional certificates extracted from a GHCB extended report cert_table or TSM auxblob.
type ParsedCertTable struct {
	VCEKDER []byte
	VLEKDER []byte
	ASKDER  []byte
	ARKDER  []byte
}

// ParseGHBCertTable parses an SEV-SNP GHCB extended report certificate table (24-byte header entries
// terminated by 24 zero bytes), converting PEM entries to DER if the hypervisor stored PEM.
func ParseGHBCertTable(blob []byte) (ParsedCertTable, error) {
	var out ParsedCertTable
	trimmed := bytes.TrimRight(blob, "\x00")
	if len(trimmed) == 0 {
		return out, nil
	}
	const entrySize = 24
	for pos := 0; ; pos += entrySize {
		if pos+entrySize > len(blob) {
			return out, fmt.Errorf("sevsnp: truncated cert_table header at offset %d", pos)
		}
		entry := blob[pos : pos+entrySize]
		var guid [16]byte
		copy(guid[:], entry[0:16])
		offset := binary.LittleEndian.Uint32(entry[16:20])
		length := binary.LittleEndian.Uint32(entry[20:24])
		if guid == ([16]byte{}) && offset == 0 && length == 0 {
			break
		}
		if uint64(offset)+uint64(length) > uint64(len(blob)) {
			return out, fmt.Errorf("sevsnp: cert_table entry offset=%d len=%d exceeds blob size %d", offset, length, len(blob))
		}
		if length == 0 {
			continue
		}
		der, err := certBytesToDER(blob[offset : offset+length])
		if err != nil {
			return out, fmt.Errorf("sevsnp: decode cert_table entry: %w", err)
		}
		switch guid {
		case guidVCEKRFC, guidVCEKEFI:
			out.VCEKDER = der
		case guidVLEKRFC, guidVLEKEFI:
			out.VLEKDER = der
		case guidASKRFC, guidASKEFI:
			out.ASKDER = der
		case guidARKRFC, guidARKEFI:
			out.ARKDER = der
		default:
			if c, parseErr := x509.ParseCertificate(der); parseErr == nil {
				cn := strings.ToUpper(c.Subject.CommonName)
				switch {
				case strings.Contains(cn, "VCEK"):
					out.VCEKDER = der
				case strings.Contains(cn, "VLEK"):
					out.VLEKDER = der
				case strings.HasPrefix(cn, "ARK-"):
					out.ARKDER = der
				case strings.HasPrefix(cn, "SEV-") || strings.HasPrefix(cn, "ASK-"):
					out.ASKDER = der
				}
			}
		}
	}
	return out, nil
}

func certBytesToDER(raw []byte) ([]byte, error) {
	// 1. Exact DER certificate (preserving any legitimate trailing 0x00 byte in the signature BIT STRING).
	if _, err := x509.ParseCertificate(raw); err == nil {
		return append([]byte(nil), raw...), nil
	}
	// 2. NUL-padded DER certificate in a fixed-size hypervisor GHCB buffer: slice to exact ASN.1 TLV length
	// and verify any remaining bytes are solely NUL padding.
	if len(raw) > 0 && raw[0] == 0x30 {
		var rv asn1.RawValue
		if rest, err := asn1.Unmarshal(raw, &rv); err == nil && len(rv.FullBytes) > 0 && len(bytes.TrimRight(rest, "\x00")) == 0 {
			if _, parseErr := x509.ParseCertificate(rv.FullBytes); parseErr == nil {
				return append([]byte(nil), rv.FullBytes...), nil
			}
		}
	}
	// 3. PEM-encoded certificate (allowing trailing NUL padding from hypervisor buffers, rejecting non-whitespace residue).
	trimmed := bytes.TrimRight(raw, "\x00")
	if block, rest := pem.Decode(trimmed); block != nil && block.Type == "CERTIFICATE" && len(bytes.TrimSpace(rest)) == 0 {
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return nil, err
		}
		return append([]byte(nil), block.Bytes...), nil
	}
	_, err := x509.ParseCertificate(raw)
	return nil, err
}

func checkZeroRange(buf []byte, lo, hi int, label string) error {
	for i := lo; i < hi; i++ {
		if buf[i] != 0 {
			return fmt.Errorf("sevsnp: non-zero byte in %s at +0x%x (0x%02x)", label, i, buf[i])
		}
	}
	return nil
}

func littleEndianToBigInt(le []byte) *big.Int {
	be := make([]byte, len(le))
	for i := range le {
		be[len(le)-1-i] = le[i]
	}
	return new(big.Int).SetBytes(be)
}

func bigIntToLittleEndian(v *big.Int, width int) ([]byte, error) {
	if v == nil || v.Sign() < 0 {
		return nil, fmt.Errorf("negative or nil integer")
	}
	be := v.Bytes()
	if len(be) > width {
		return nil, fmt.Errorf("integer byte length %d exceeds %d", len(be), width)
	}
	le := make([]byte, width)
	for i := range be {
		le[i] = be[len(be)-1-i]
	}
	return le, nil
}
