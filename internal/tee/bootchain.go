package tee

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/go-tpm/tpm2"
)

// On Google Compute Engine the SEV-SNP launch MEASUREMENT covers the guest firmware only. Everything
// the firmware starts (kernel, command line, initrd, and with a single-file image all of user space)
// is measured into the PCRs of the VM's virtual TPM, which Google's host software implements. The
// boot chain evidence is a TPM2 quote over those PCRs by the attestation key Google certified for
// this VM. It is as trustworthy as Google's host; the AMD report does not vouch for it.

const (
	// PlatformGCE names Google Compute Engine.
	PlatformGCE = "google-compute-engine"

	// BootChainGCEVTPM names the only supported boot chain evidence.
	BootChainGCEVTPM = "gce-vtpm"

	domainConfigBootChain = "TRUEOPEN_BUILDER_TEE_CONFIG_BOOT_CHAIN_V1"
	domainVTPMQuote       = "TRUEOPEN_BUILDER_VTPM_QUOTE_V1"

	// ImageManifestSchema identifies the file that lists the expected PCR values of one image.
	ImageManifestSchema = "trueopen.tee.image.v1"
)

// ErrTemporary marks a failure that a later attempt may not see, such as an unreachable server.
var ErrTemporary = errors.New("temporary failure")

// firmwarePCR holds the firmware version and the confidential computing type of the VM.
const firmwarePCR = 0

// ImagePCRs are the SHA-256 PCRs whose values follow from the image: 2 and 3 firmware drivers and
// option ROMs loaded from outside the firmware, 4 every EFI program started (the unified kernel
// image), 11 the sections of that image, 12 command line, credentials and add-ons passed from
// outside the image, 13 system extensions. The sealing key depends on these only: a firmware update
// by Google must not cost a Builder its keys.
var ImagePCRs = []int{2, 3, 4, 11, 12, 13}

// BootChainPCRs are the PCRs a quote covers: firmwarePCR and ImagePCRs.
//
// Nothing in the SEV-SNP report shows which VM an attestation key belongs to: the software that asked
// for the report chose the key. A SEV-SNP VM running anything could name the key of another VM, so
// that other VM must not be able to show PCR values of its choice. Two facts together ensure this:
//
//   - Google issues attestation key certificates to Confidential VMs only, and those start through
//     UEFI firmware, which has filled the PCRs before any code of the operator runs. An ordinary VM
//     can start in legacy BIOS mode with empty PCRs and a working vTPM; root there can extend every
//     PCR, PCR 0 included, to the values of a genuine image. It has no certificate.
//   - PCR 0 shows the confidential computing type, so the quoted VM is a SEV-SNP VM and not one of a
//     type whose memory this package does not judge.
//
// Observed on Compute Engine in December 2026, where the type of a VM is fixed at its creation. If
// Google ever certifies the keys of VMs that can start in BIOS mode, this evidence is void.
var BootChainPCRs = []int{firmwarePCR, 2, 3, 4, 11, 12, 13}

//go:embed certs/gce_ek_ak_root.pem
var gceAKRootPEM []byte

// oidGCEInstance is the certificate extension that names the VM a vTPM key belongs to.
var oidGCEInstance = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 1, 21}

// BootChainEvidence is the vTPM part of an AttestationBundle.
type BootChainEvidence struct {
	Kind            string            `json:"kind"`
	AKCertBase64    string            `json:"ak_cert_der_base64"`
	AKIssuerBase64  string            `json:"ak_issuer_der_base64"`
	QuoteBase64     string            `json:"quote_base64"`
	SignatureBase64 string            `json:"signature_base64"`
	PCRs            map[string]string `json:"pcrs_sha256"`
}

// GCEInstance names the VM in the attestation key certificate.
type GCEInstance struct {
	Zone       string `json:"zone"`
	ProjectID  string `json:"project_id"`
	InstanceID uint64 `json:"instance_id"`
	Name       string `json:"name"`
}

// BootChainResult is the outcome of a verified boot chain quote.
type BootChainResult struct {
	Kind     string            `json:"kind"`
	Instance GCEInstance       `json:"instance"`
	PCRs     map[string]string `json:"pcrs_sha256"`
	// ImageMatched: every PCR of BootChainPCRs has a value the expected image manifest accepts.
	ImageMatched bool   `json:"image_matched"`
	ImageName    string `json:"image_name,omitempty"`
}

// BootChainQuoter produces boot chain evidence inside the VM.
type BootChainQuoter interface {
	// AKPublicKeyDER is the SubjectPublicKeyInfo of the certified attestation key.
	AKPublicKeyDER() []byte
	// QuoteBootChain signs the current PCR values together with qualifying.
	QuoteBootChain(ctx context.Context, qualifying [32]byte) (*BootChainEvidence, error)
}

// ImageManifest lists the PCR values one image produces. The image build computes it from the image
// file alone, so anyone can rebuild the image and obtain the same manifest.
type ImageManifest struct {
	SchemaVersion string            `json:"schema_version"`
	Name          string            `json:"name"`
	UKISHA256     string            `json:"uki_sha256"`
	NexusSHA256   string            `json:"nexus_sha256"`
	PCRs          map[string]string `json:"pcrs_sha256"`
	// FirmwarePCR0 are the accepted values of PCR 0: SEV-SNP VMs with a known firmware version.
	FirmwarePCR0 []string `json:"firmware_pcr0_sha256"`
}

// ParseImageManifest decodes a manifest and requires a value for every PCR of ImagePCRs and at least
// one for PCR 0.
func ParseImageManifest(raw []byte) (*ImageManifest, error) {
	var m ImageManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("decode image manifest: %w", err)
	}
	if m.SchemaVersion != ImageManifestSchema {
		return nil, fmt.Errorf("image manifest schema_version %q, want %q", m.SchemaVersion, ImageManifestSchema)
	}
	if err := m.validate(); err != nil {
		return nil, fmt.Errorf("image manifest: %w", err)
	}
	return &m, nil
}

func (m *ImageManifest) validate() error {
	if _, err := decodePCRMap(m.PCRs, ImagePCRs); err != nil {
		return err
	}
	if len(m.FirmwarePCR0) == 0 {
		return fmt.Errorf("no value for PCR 0 in firmware_pcr0_sha256")
	}
	for _, v := range m.FirmwarePCR0 {
		if _, err := decodeFixedHex(v, sha256.Size, "firmware_pcr0_sha256"); err != nil {
			return err
		}
	}
	return nil
}

// mismatches lists the quoted values that differ from the manifest.
func (m *ImageManifest) mismatches(quoted map[int][]byte) ([]string, error) {
	if err := m.validate(); err != nil {
		return nil, fmt.Errorf("image manifest: %w", err)
	}
	var diff []string
	if v := hex.EncodeToString(quoted[firmwarePCR]); !slices.ContainsFunc(m.FirmwarePCR0, func(w string) bool { return strings.EqualFold(w, v) }) {
		diff = append(diff, fmt.Sprintf("PCR %d (%s): quoted %s, image %s", firmwarePCR, pcrMeaning(firmwarePCR), v, strings.Join(m.FirmwarePCR0, " or ")))
	}
	for _, i := range ImagePCRs {
		v, want := hex.EncodeToString(quoted[i]), m.PCRs[pcrKey(i)]
		if !strings.EqualFold(v, want) {
			diff = append(diff, fmt.Sprintf("PCR %d (%s): quoted %s, image %s", i, pcrMeaning(i), v, want))
		}
	}
	return diff, nil
}

func pcrKey(i int) string { return fmt.Sprintf("%d", i) }

// decodePCRMap requires exactly the PCRs of want, each 32 bytes.
func decodePCRMap(m map[string]string, want []int) (map[int][]byte, error) {
	if len(m) != len(want) {
		return nil, fmt.Errorf("%d PCR values, want exactly PCRs %v", len(m), want)
	}
	out := make(map[int][]byte, len(want))
	for _, i := range want {
		v, ok := m[pcrKey(i)]
		if !ok {
			return nil, fmt.Errorf("no value for PCR %d", i)
		}
		raw, err := decodeFixedHex(v, sha256.Size, "PCR "+pcrKey(i))
		if err != nil {
			return nil, err
		}
		out[i] = raw
	}
	return out, nil
}

// ComputeQuoteQualifyingData binds a boot chain quote to one SEV-SNP report. The report in turn
// commits to the attestation key (see ComputeReportDataWithBootChain), so neither can be exchanged.
func ComputeQuoteQualifyingData(snpReport []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(domainVTPMQuote))
	h.Write([]byte{0})
	writeLenPrefixed(h, snpReport)
	return [32]byte(h.Sum(nil))
}

// ComputeReportDataWithBootChain is ComputeReportData with the vTPM attestation key mixed into
// REPORT_DATA[32:64] under its own domain. An empty akSPKI means no boot chain evidence.
func ComputeReportDataWithBootChain(id IdentityBinding, binarySHA256 [32]byte, canonicalPolicyJSON, nonce, akSPKI []byte) ([64]byte, error) {
	out, err := ComputeReportData(id, binarySHA256, canonicalPolicyJSON, nonce)
	if err != nil || len(akSPKI) == 0 {
		return out, err
	}
	h := sha256.New()
	h.Write([]byte(domainConfigBootChain))
	h.Write([]byte{0})
	h.Write(out[32:64])
	writeLenPrefixed(h, akSPKI)
	copy(out[32:64], h.Sum(nil))
	return out, nil
}

// bootChainAKSPKI returns the attestation key a bundle names, or nil without boot chain evidence.
// The caller must still verify the certificate.
func bootChainAKSPKI(ev *BootChainEvidence) ([]byte, error) {
	if ev == nil {
		return nil, nil
	}
	cert, err := parseBase64Cert(ev.AKCertBase64, "ak_cert_der_base64")
	if err != nil {
		return nil, err
	}
	return cert.RawSubjectPublicKeyInfo, nil
}

func parseBase64Cert(s, field string) (*x509.Certificate, error) {
	der, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(der) == 0 {
		return nil, fmt.Errorf("missing or invalid %s", field)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", field, err)
	}
	return cert, nil
}

func parsePinnedRoot(raw []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("embedded Google root is not PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

// gceSecurity is the part of the instance extension that describes the environment. Google appends
// further fields, which asn1 skips.
type gceSecurity struct {
	Version    int64 `asn1:"optional,explicit,tag:0"`
	Production bool  `asn1:"optional,explicit,tag:1"`
}

// VerifyAKCertificate checks that Google's vTPM CA issued ak for a VM, and returns that VM.
// root overrides the embedded Google root in tests.
func VerifyAKCertificate(ak, issuer, root *x509.Certificate, now time.Time) (GCEInstance, error) {
	var inst GCEInstance
	if root == nil {
		var err error
		if root, err = parsePinnedRoot(gceAKRootPEM); err != nil {
			return inst, err
		}
	}
	for _, c := range []struct {
		name         string
		cert, parent *x509.Certificate
		ca           bool
	}{{"root", root, root, true}, {"intermediate", issuer, root, true}, {"attestation key", ak, issuer, false}} {
		if now.Before(c.cert.NotBefore) || now.After(c.cert.NotAfter) {
			return inst, fmt.Errorf("vTPM %s certificate is not valid at %s", c.name, now.Format(time.RFC3339))
		}
		if c.cert.IsCA != c.ca || !c.cert.BasicConstraintsValid {
			return inst, fmt.Errorf("vTPM %s certificate has CA=%v, want %v", c.name, c.cert.IsCA, c.ca)
		}
		if len(c.cert.UnhandledCriticalExtensions) > 0 {
			return inst, fmt.Errorf("vTPM %s certificate has an unknown critical extension", c.name)
		}
		if err := c.cert.CheckSignatureFrom(c.parent); err != nil {
			return inst, fmt.Errorf("vTPM %s certificate is not signed by its issuer: %w", c.name, err)
		}
	}
	// The same CA certifies the VM's encryption key; only a signing key may attest.
	if ak.KeyUsage != x509.KeyUsageDigitalSignature {
		return inst, fmt.Errorf("vTPM certificate key usage %d is not digital signature only", ak.KeyUsage)
	}
	for _, ext := range ak.Extensions {
		if !ext.Id.Equal(oidGCEInstance) {
			continue
		}
		var info struct {
			Zone          string `asn1:"utf8"`
			ProjectNumber int64
			ProjectID     string `asn1:"utf8"`
			InstanceID    int64
			InstanceName  string      `asn1:"utf8"`
			Security      gceSecurity `asn1:"optional,explicit,tag:0"`
		}
		if _, err := asn1.Unmarshal(ext.Value, &info); err != nil {
			return inst, fmt.Errorf("vTPM certificate instance extension: %w", err)
		}
		if !info.Security.Production {
			return inst, fmt.Errorf("vTPM certificate is not marked as issued in Google's production environment")
		}
		return GCEInstance{Zone: info.Zone, ProjectID: info.ProjectID, InstanceID: uint64(info.InstanceID), Name: info.InstanceName}, nil
	}
	return inst, fmt.Errorf("vTPM certificate does not name a Compute Engine instance")
}

// VerifyBootChain checks ev offline: certificate chain, quote signature, binding to snpReport, and
// that the PCR values listed are the ones quoted. image may be nil; then ImageMatched stays false.
// A manifest that does not match is an error, not an unproven claim.
func VerifyBootChain(ev *BootChainEvidence, snpReport []byte, image *ImageManifest, root *x509.Certificate, now time.Time) (*BootChainResult, error) {
	if ev.Kind != BootChainGCEVTPM {
		return nil, fmt.Errorf("unsupported boot chain kind %q", ev.Kind)
	}
	ak, err := parseBase64Cert(ev.AKCertBase64, "ak_cert_der_base64")
	if err != nil {
		return nil, err
	}
	issuer, err := parseBase64Cert(ev.AKIssuerBase64, "ak_issuer_der_base64")
	if err != nil {
		return nil, err
	}
	inst, err := VerifyAKCertificate(ak, issuer, root, now)
	if err != nil {
		return nil, err
	}

	quoteRaw, err := base64.StdEncoding.DecodeString(ev.QuoteBase64)
	if err != nil {
		return nil, fmt.Errorf("decode quote_base64: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(ev.SignatureBase64)
	if err != nil {
		return nil, fmt.Errorf("decode signature_base64: %w", err)
	}
	pub, ok := ak.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("vTPM attestation key is %T, want RSA", ak.PublicKey)
	}
	digest := sha256.Sum256(quoteRaw)
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return nil, fmt.Errorf("vTPM quote signature is invalid: %w", err)
	}

	// Unmarshal rejects a wrong magic and trailing bytes are compared away below.
	att, err := tpm2.Unmarshal[tpm2.TPMSAttest](quoteRaw)
	if err != nil {
		return nil, fmt.Errorf("parse vTPM quote: %w", err)
	}
	if err := att.Magic.Check(); err != nil {
		return nil, fmt.Errorf("vTPM quote was not made by a TPM: %w", err)
	}
	if att.Type != tpm2.TPMSTAttestQuote {
		return nil, fmt.Errorf("vTPM attestation type %#x is not a quote", att.Type)
	}
	if !bytes.Equal(tpm2.Marshal(*att), quoteRaw) {
		return nil, fmt.Errorf("vTPM quote is not canonically encoded")
	}
	want := ComputeQuoteQualifyingData(snpReport)
	if !bytes.Equal(att.ExtraData.Buffer, want[:]) {
		return nil, fmt.Errorf("vTPM quote was not made for this SEV-SNP report")
	}
	info, err := att.Attested.Quote()
	if err != nil {
		return nil, fmt.Errorf("vTPM quote body: %w", err)
	}
	if err := checkQuotedSelection(info.PCRSelect); err != nil {
		return nil, err
	}
	values, err := decodePCRMap(ev.PCRs, BootChainPCRs)
	if err != nil {
		return nil, fmt.Errorf("boot chain evidence: %w", err)
	}
	h := sha256.New()
	for _, i := range BootChainPCRs {
		h.Write(values[i])
	}
	if !bytes.Equal(h.Sum(nil), info.PCRDigest.Buffer) {
		return nil, fmt.Errorf("listed PCR values are not the quoted ones")
	}

	res := &BootChainResult{Kind: ev.Kind, Instance: inst, PCRs: make(map[string]string, len(values))}
	for i, v := range values {
		res.PCRs[pcrKey(i)] = hex.EncodeToString(v)
	}
	if image != nil {
		diff, err := image.mismatches(values)
		if err != nil {
			return nil, err
		}
		if len(diff) > 0 {
			return nil, fmt.Errorf("the VM did not boot the expected image: %s", strings.Join(diff, "; "))
		}
		res.ImageMatched, res.ImageName = true, image.Name
	}
	return res, nil
}

func pcrMeaning(i int) string {
	switch i {
	case firmwarePCR:
		return "firmware version and confidential computing type"
	case 2, 3:
		return "firmware drivers"
	case 4:
		return "EFI programs started"
	case 11:
		return "unified kernel image"
	case 12:
		return "command line or add-ons from outside the image"
	case 13:
		return "system extensions"
	}
	return "other"
}

// pcrSelection selects SHA-256 PCRs. The TPM hashes them in ascending order, the order of the lists
// above.
func pcrSelection(pcrs []int) tpm2.TPMLPCRSelection {
	idx := make([]uint, 0, len(pcrs))
	for _, i := range pcrs {
		idx = append(idx, uint(i))
	}
	return tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{
		Hash:      tpm2.TPMAlgSHA256,
		PCRSelect: tpm2.PCClientCompatible.PCRs(idx...),
	}}}
}

func checkQuotedSelection(sel tpm2.TPMLPCRSelection) error {
	want := pcrSelection(BootChainPCRs)
	if len(sel.PCRSelections) != 1 || sel.PCRSelections[0].Hash != tpm2.TPMAlgSHA256 ||
		!bytes.Equal(sel.PCRSelections[0].PCRSelect, want.PCRSelections[0].PCRSelect) {
		return fmt.Errorf("vTPM quote does not cover exactly SHA-256 PCRs %v", BootChainPCRs)
	}
	return nil
}
