package tee

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

const (
	// ReleaseListSchema identifies the list of TEE gateway images a chain's users should accept.
	ReleaseListSchema = "trueopen.tee.releases.v1"
	// MaxSignedReleaseListBytes bounds a signed list read from a file or a server.
	MaxSignedReleaseListBytes = 1 << 20

	domainReleaseList = "TRUEOPEN/TEE-RELEASE-LIST/v1"
	// maxReleaseListValidity bounds how long a withheld update can stay unnoticed.
	maxReleaseListValidity = 90 * 24 * time.Hour
)

// ReleaseList names the images that may run a TEE gateway of one chain, and the oldest platform
// firmware they may run on. Its signers decide what verifiers accept, so anyone should rebuild the
// images from their commits and compare (deploy/tee-image/README.md).
type ReleaseList struct {
	SchemaVersion string `json:"schema_version"`
	ChainID       string `json:"chain_id"`
	// Sequence grows with every list. A verifier refuses one lower than the last it accepted, so an
	// old list cannot bring a revoked image back.
	Sequence  uint64    `json:"sequence"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`

	Images []ReleasedImage `json:"images"`
	// RejectedMeasurements are guest firmware versions not to accept although Google signed them.
	RejectedMeasurements []RejectedMeasurement `json:"rejected_measurements,omitempty"`
	// MinTCB maps an AMD product line to the oldest platform firmware, in the form of --min-tcb. A
	// product line without an entry is refused.
	MinTCB map[string]string `json:"min_tcb"`
}

// ReleasedImage is one image with what is needed to rebuild it.
type ReleasedImage struct {
	Commit   string        `json:"commit"`
	Network  string        `json:"network"`
	Manifest ImageManifest `json:"manifest"`
	// Revoked is the reason not to accept the image any more. An image missing from the list is
	// refused too; the entry only lets the refusal say why.
	Revoked string `json:"revoked,omitempty"`
}

// RejectedMeasurement is a SEV-SNP launch measurement and the reason to refuse it.
type RejectedMeasurement struct {
	Measurement string `json:"measurement"`
	Reason      string `json:"reason"`
}

// SignedReleaseList carries the exact bytes that were signed, so no second encoding of the list has
// to agree with the first.
type SignedReleaseList struct {
	Payload    []byte                 `json:"payload"`
	Signatures []ReleaseListSignature `json:"signatures"`
}

// ReleaseListSignature is one Ed25519 signature over the payload.
type ReleaseListSignature struct {
	PublicKey string `json:"public_key"`
	Signature []byte `json:"signature"`
}

// ParseReleaseList decodes a list and checks everything that does not depend on the time.
func ParseReleaseList(raw []byte) (*ReleaseList, error) {
	var l ReleaseList
	if err := decodeStrict(raw, &l); err != nil {
		return nil, fmt.Errorf("decode release list: %w", err)
	}
	if err := l.validate(); err != nil {
		return nil, fmt.Errorf("release list: %w", err)
	}
	return &l, nil
}

func decodeStrict(raw []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the JSON value")
	}
	return nil
}

func (l *ReleaseList) validate() error {
	if l.SchemaVersion != ReleaseListSchema {
		return fmt.Errorf("schema_version %q, want %q", l.SchemaVersion, ReleaseListSchema)
	}
	if strings.TrimSpace(l.ChainID) == "" || l.Sequence == 0 {
		return errors.New("chain_id and a sequence above 0 are required")
	}
	if d := l.ExpiresAt.Sub(l.IssuedAt); l.IssuedAt.IsZero() || d <= 0 || d > maxReleaseListValidity {
		return fmt.Errorf("expires_at must be after issued_at by at most %d days", int(maxReleaseListValidity.Hours()/24))
	}
	seen := map[string]bool{}
	for i := range l.Images {
		img := &l.Images[i]
		if img.Manifest.SchemaVersion != ImageManifestSchema {
			return fmt.Errorf("image %d: manifest schema_version %q", i, img.Manifest.SchemaVersion)
		}
		if err := img.Manifest.validate(); err != nil {
			return fmt.Errorf("image %d: %w", i, err)
		}
		if raw, err := hex.DecodeString(img.Commit); err != nil || len(raw) != 20 || strings.TrimSpace(img.Network) == "" {
			return fmt.Errorf("image %d: a full commit hash and the network directory are required, or nobody can rebuild it", i)
		}
		key := imagePCRKey(img.Manifest.PCRs)
		if seen[key] {
			return fmt.Errorf("image %d is listed twice", i)
		}
		seen[key] = true
	}
	for i, r := range l.RejectedMeasurements {
		if raw, err := hex.DecodeString(r.Measurement); err != nil || len(raw) != 48 {
			return fmt.Errorf("rejected measurement %d is not 48 bytes of hex", i)
		}
	}
	for product, spec := range l.MinTCB {
		if canon, err := CanonicalProductLine(product); err != nil || canon != product {
			return fmt.Errorf("min_tcb: unknown product line %q", product)
		}
		if _, err := ParseMinTCB(spec); err != nil {
			return fmt.Errorf("min_tcb %s: %w", product, err)
		}
	}
	return nil
}

// imagePCRKey joins the PCR values that follow from an image.
func imagePCRKey(pcrs map[string]string) string {
	var b strings.Builder
	for _, i := range ImagePCRs {
		b.WriteString(strings.ToLower(pcrs[pcrKey(i)]))
		b.WriteByte('/')
	}
	return b.String()
}

// CheckFor returns an error unless the list is for the chain and valid at now.
func (l *ReleaseList) CheckFor(chainID string, now time.Time) error {
	if l.ChainID != chainID {
		return fmt.Errorf("release list is for chain %q, not %q", l.ChainID, chainID)
	}
	if now.Before(l.IssuedAt.Add(-5 * time.Minute)) {
		return fmt.Errorf("release list %d is issued in the future (%s)", l.Sequence, l.IssuedAt.Format(time.RFC3339))
	}
	if !now.Before(l.ExpiresAt) {
		return fmt.Errorf("release list %d expired at %s", l.Sequence, l.ExpiresAt.Format(time.RFC3339))
	}
	return nil
}

// Apply fills in what the list requires of the machine that sent bundle: the image, the firmware
// versions to refuse and the oldest platform firmware. The choice follows what the bundle claims;
// VerifyAttestationBundle then checks the claim against the signed evidence.
func (l *ReleaseList) Apply(bundle *AttestationBundle, expected *ExpectedPolicy) error {
	if bundle.BootChain == nil {
		return errors.New("the attestation has no boot chain evidence, so it does not show which image runs")
	}
	claimed := imagePCRKey(bundle.BootChain.PCRs)
	i := slices.IndexFunc(l.Images, func(img ReleasedImage) bool { return imagePCRKey(img.Manifest.PCRs) == claimed })
	if i < 0 {
		return fmt.Errorf("the machine runs an image that release list %d does not contain (PCR 11 %s)", l.Sequence, bundle.BootChain.PCRs[pcrKey(11)])
	}
	img := &l.Images[i]
	if img.Revoked != "" {
		return fmt.Errorf("image %s is revoked: %s", img.Manifest.Name, img.Revoked)
	}
	product, err := CanonicalProductLine(bundle.ProductLine)
	if err != nil {
		return err
	}
	spec, ok := l.MinTCB[product]
	if !ok {
		return fmt.Errorf("release list %d has no min_tcb for product line %s", l.Sequence, product)
	}
	floor, err := ParseMinTCB(spec)
	if err != nil {
		return err
	}
	expected.Image, expected.ProductLine, expected.MinTCBParts = &img.Manifest, product, &floor
	for _, r := range l.RejectedMeasurements {
		expected.RejectedMeasurements = append(expected.RejectedMeasurements, r.Measurement)
	}
	return nil
}

func releaseListMessage(payload []byte) []byte {
	return append([]byte(domainReleaseList+"\x00"), payload...)
}

// SignReleaseList adds key's signature to s. The payload must be a valid list.
func SignReleaseList(s *SignedReleaseList, key ed25519.PrivateKey) error {
	if _, err := ParseReleaseList(s.Payload); err != nil {
		return err
	}
	pub := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	s.Signatures = slices.DeleteFunc(s.Signatures, func(x ReleaseListSignature) bool { return x.PublicKey == pub })
	s.Signatures = append(s.Signatures, ReleaseListSignature{PublicKey: pub, Signature: ed25519.Sign(key, releaseListMessage(s.Payload))})
	return nil
}

// ParseSignedReleaseList decodes a signed list without checking a signature.
func ParseSignedReleaseList(raw []byte) (*SignedReleaseList, error) {
	var s SignedReleaseList
	if err := decodeStrict(raw, &s); err != nil {
		return nil, fmt.Errorf("decode signed release list: %w", err)
	}
	return &s, nil
}

// OpenReleaseList returns the list in raw when at least threshold of the trusted keys signed it.
// It also returns the signed payload.
func OpenReleaseList(raw []byte, trusted []ed25519.PublicKey, threshold int) (*ReleaseList, []byte, error) {
	if threshold < 1 || threshold > len(trusted) {
		return nil, nil, fmt.Errorf("release list: %d signatures wanted from %d trusted keys", threshold, len(trusted))
	}
	s, err := ParseSignedReleaseList(raw)
	if err != nil {
		return nil, nil, err
	}
	msg := releaseListMessage(s.Payload)
	var good []string
	for _, key := range trusted {
		name := hex.EncodeToString(key)
		if slices.Contains(good, name) {
			continue // the same key given twice is one signer
		}
		if slices.ContainsFunc(s.Signatures, func(x ReleaseListSignature) bool {
			return strings.EqualFold(x.PublicKey, name) && ed25519.Verify(key, msg, x.Signature)
		}) {
			good = append(good, name)
		}
	}
	if len(good) < threshold {
		return nil, nil, fmt.Errorf("release list: %d valid signatures from trusted keys, want %d", len(good), threshold)
	}
	l, err := ParseReleaseList(s.Payload)
	return l, s.Payload, err
}

// ParseReleaseKey reads a trusted Ed25519 public key in hex or base64.
func ParseReleaseKey(s string) (ed25519.PublicKey, error) {
	s = strings.TrimSpace(s)
	raw, err := hex.DecodeString(s)
	if err != nil {
		raw, err = base64.StdEncoding.DecodeString(s)
	}
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("a release key is 32 bytes in hex or base64")
	}
	return raw, nil
}
