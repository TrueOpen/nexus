package tee

import (
	"bytes"
	"crypto/sha512"
	"crypto/x509"
	_ "embed"
	"encoding/hex"
	"fmt"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

// Google publishes a signed endorsement for every guest firmware it launches SEV-SNP VMs with:
// https://storage.googleapis.com/gce_tcb_integrity/ovmf_x64_csm/sevsnp/<measurement>.binarypb
// It lists the launch MEASUREMENT for each vCPU count. Checking the signature replaces a hand-kept
// list of measurements, which would go stale with each firmware update.

//go:embed certs/gce_cc_tcb_root.pem
var gceFirmwareRootPEM []byte

// knownGCEFirmware lists Compute Engine firmware measurements seen in attestations that predate the
// platform field, so that the verifier recognizes them.
var knownGCEFirmware = []string{
	"513edd0308ca03ebda65a3647a2e17443c80a1b9b63c21c0fca65b33eb1a0a59be715afba7f3320252ae5260d0a1fe23",
}

// FirmwareEndorsementURL is where Google publishes the endorsement of one measurement.
func FirmwareEndorsementURL(measurement [48]byte) string {
	return "https://storage.googleapis.com/gce_tcb_integrity/ovmf_x64_csm/sevsnp/" + hex.EncodeToString(measurement[:]) + ".binarypb"
}

// VerifyFirmwareEndorsement checks that Google signed raw and that it lists measurement as a
// SEV-SNP launch measurement of its firmware. root overrides the embedded Google root in tests.
func VerifyFirmwareEndorsement(raw []byte, measurement [48]byte, root *x509.Certificate, now time.Time) error {
	if root == nil {
		var err error
		if root, err = parsePinnedRoot(gceFirmwareRootPEM); err != nil {
			return err
		}
	}
	// VMLaunchEndorsement { bytes serialized_uefi_golden = 1; bytes signature = 2; }
	top, err := protoBytesFields(raw)
	if err != nil {
		return fmt.Errorf("firmware endorsement: %w", err)
	}
	golden, sig := one(top[1]), one(top[2])
	if golden == nil || sig == nil {
		return fmt.Errorf("firmware endorsement lacks its body or signature")
	}
	// VMGoldenMeasurement { bytes cert = 4; VMSevSnp sev_snp = 7; }
	body, err := protoBytesFields(golden)
	if err != nil {
		return fmt.Errorf("firmware endorsement body: %w", err)
	}
	cert, err := x509.ParseCertificate(one(body[4]))
	if err != nil {
		return fmt.Errorf("firmware endorsement certificate: %w", err)
	}
	for _, c := range []*x509.Certificate{root, cert} {
		if now.Before(c.NotBefore) || now.After(c.NotAfter) {
			return fmt.Errorf("firmware endorsement certificate %q is not valid at %s", c.Subject.CommonName, now.Format(time.RFC3339))
		}
	}
	if !bytes.Equal(cert.Raw, root.Raw) {
		if err := cert.CheckSignatureFrom(root); err != nil {
			return fmt.Errorf("firmware endorsement certificate is not signed by Google's root: %w", err)
		}
	}
	if err := cert.CheckSignature(x509.SHA256WithRSAPSS, golden, sig); err != nil {
		return fmt.Errorf("firmware endorsement signature is invalid: %w", err)
	}
	// VMSevSnp { map<uint32, bytes> measurements = 2; }
	snp, err := protoBytesFields(one(body[7]))
	if err != nil {
		return fmt.Errorf("firmware endorsement SEV-SNP section: %w", err)
	}
	for _, entry := range snp[2] {
		kv, err := protoBytesFields(entry)
		if err != nil {
			return fmt.Errorf("firmware endorsement measurement: %w", err)
		}
		if v := one(kv[2]); len(v) == sha512.Size384 && bytes.Equal(v, measurement[:]) {
			return nil
		}
	}
	return fmt.Errorf("firmware endorsement does not list launch measurement %x", measurement)
}

// one returns the only value of a field, or nil when it is absent or repeated.
func one(v [][]byte) []byte {
	if len(v) != 1 {
		return nil
	}
	return v[0]
}

// protoBytesFields collects the length-delimited fields of a protobuf message by number.
func protoBytesFields(b []byte) (map[protowire.Number][][]byte, error) {
	out := make(map[protowire.Number][][]byte)
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
		if typ == protowire.BytesType {
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return nil, protowire.ParseError(n)
			}
			out[num] = append(out[num], v)
			b = b[n:]
			continue
		}
		n = protowire.ConsumeFieldValue(num, typ, b)
		if n < 0 {
			return nil, protowire.ParseError(n)
		}
		b = b[n:]
	}
	return out, nil
}
