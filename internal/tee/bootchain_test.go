package tee

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/TrueOpen/nexus/internal/config"
)

type testCA struct {
	key  *rsa.PrivateKey
	cert *x509.Certificate
}

func issueTestCert(t *testing.T, tpl *x509.Certificate, parent *testCA) *testCA {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer := &testCA{key: key, cert: tpl}
	if parent != nil {
		signer = parent
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer.cert, &key.PublicKey, signer.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{key: key, cert: cert}
}

func caTemplate(name string, now time.Time) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
}

// softVTPM signs quotes the way the Compute Engine vTPM does, with a test CA in Google's place.
type softVTPM struct {
	root, intermediate, ak *testCA
	pcrs                   map[string]string
	// edit changes the quote before it is signed.
	edit func(*tpm2.TPMSAttest)
}

func newSoftVTPM(t *testing.T, now time.Time) *softVTPM {
	t.Helper()
	v := &softVTPM{pcrs: map[string]string{}}
	v.root = issueTestCert(t, caTemplate("root", now), nil)
	v.intermediate = issueTestCert(t, caTemplate("intermediate", now), v.root)
	info, err := asn1.Marshal(struct {
		Zone          string `asn1:"utf8"`
		ProjectNumber int64
		ProjectID     string `asn1:"utf8"`
		InstanceID    int64
		InstanceName  string `asn1:"utf8"`
	}{"zone-b", 7, "project", 42, "vm"})
	if err != nil {
		t.Fatal(err)
	}
	v.ak = issueTestCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "ak"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
		ExtraExtensions: []pkix.Extension{{Id: oidGCEInstance, Value: info}},
	}, v.intermediate)
	for _, i := range BootChainPCRs {
		sum := sha256.Sum256([]byte{byte(i)})
		v.pcrs[pcrKey(i)] = hex.EncodeToString(sum[:])
	}
	return v
}

func (v *softVTPM) AKPublicKeyDER() []byte { return v.ak.cert.RawSubjectPublicKeyInfo }

func (v *softVTPM) DeriveSealingKey(uint64) ([32]byte, error) { return [32]byte{1}, nil }

func (v *softVTPM) QuoteBootChain(_ context.Context, qualifying [32]byte) (*BootChainEvidence, error) {
	h := sha256.New()
	for _, i := range sortedBootChainPCRs() {
		raw, err := hex.DecodeString(v.pcrs[pcrKey(i)])
		if err != nil {
			return nil, err
		}
		h.Write(raw)
	}
	att := tpm2.TPMSAttest{
		Magic:     tpm2.TPMGeneratedValue,
		Type:      tpm2.TPMSTAttestQuote,
		ExtraData: tpm2.TPM2BData{Buffer: qualifying[:]},
		Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
			PCRSelect: bootChainPCRSelection(),
			PCRDigest: tpm2.TPM2BDigest{Buffer: h.Sum(nil)},
		}),
	}
	if v.edit != nil {
		v.edit(&att)
	}
	raw := tpm2.Marshal(att)
	digest := sha256.Sum256(raw)
	sig, err := rsa.SignPKCS1v15(rand.Reader, v.ak.key, crypto.SHA256, digest[:])
	if err != nil {
		return nil, err
	}
	b64 := base64.StdEncoding.EncodeToString
	pcrs := make(map[string]string, len(v.pcrs))
	for k, val := range v.pcrs {
		pcrs[k] = val
	}
	return &BootChainEvidence{
		Kind: BootChainGCEVTPM, AKCertBase64: b64(v.ak.cert.Raw), AKIssuerBase64: b64(v.intermediate.cert.Raw),
		QuoteBase64: b64(raw), SignatureBase64: b64(sig), PCRs: pcrs,
	}, nil
}

func (v *softVTPM) manifest() *ImageManifest {
	return &ImageManifest{SchemaVersion: ImageManifestSchema, Name: "test-image", PCRs: v.pcrs}
}

func newBootChainBundle(t *testing.T, now time.Time, fix *syntheticSNPFixture, v *softVTPM) (*AttestationBundle, ExpectedPolicy) {
	t.Helper()
	exe := filepath.Join(t.TempDir(), "nexus")
	if err := os.WriteFile(exe, []byte("nexus"), 0o755); err != nil {
		t.Fatal(err)
	}
	const builder = "trueopen1sspzmuggm5j5afemjd8eexym30wt7vhknxnxdm"
	cfg := makeHardenedTestConfig("trueopen-testnet-1")
	cfg.TEE.BootChain = config.TEEBootChainGCEVTPM
	spki := v.ak.cert.RawSubjectPublicKeyInfo // any valid SubjectPublicKeyInfo
	svcPub := append([]byte{2}, bytes.Repeat([]byte{0x5a}, 32)...)
	svc, err := NewService(context.Background(), ServiceDeps{
		Config: cfg, Provider: fix, BootChain: v, Collateral: NewCollateralResolver(cfg.TEE, nil, fix.roots),
		BuilderAddress: builder, ServiceAddress: builder, TLSPubKeySPKI: spki,
		ServicePubKey: svcPub, VRFPubKey: bytes.Repeat([]byte{9}, 32),
		ExecutablePath: exe, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle, payload, err := svc.buildBundle(context.Background(), svcPub, builder, bytes.Repeat([]byte{9}, 32), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) >= MaxOnChainAttestationBytes {
		t.Fatalf("attestation with boot chain has %d bytes, limit %d", len(payload), MaxOnChainAttestationBytes)
	}
	return bundle, ExpectedPolicy{
		TrustedRootChain: fix.roots, VerifyAt: now,
		BootChainRoot: v.root.cert, Image: v.manifest(),
	}
}

func cloneJSON[T any](t *testing.T, in *T) *T {
	t.Helper()
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	out := new(T)
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestBootChainEvidenceProvesTheImage(t *testing.T) {
	now := time.Date(2026, 12, 22, 8, 30, 0, 0, time.UTC)
	fix, v := newSyntheticSNPFixture(t, true), newSoftVTPM(t, now)
	bundle, expected := newBootChainBundle(t, now, fix, v)

	res, err := VerifyAttestationBundle(bundle, expected)
	if err != nil {
		t.Fatal(err)
	}
	if res.BootChain == nil || !res.BootChain.ImageMatched || res.BootChain.Instance.Name != "vm" || res.Platform != PlatformGCE {
		t.Fatalf("result = %+v", res)
	}
	noImage := expected
	noImage.Image = nil
	if res, err := VerifyAttestationBundle(bundle, noImage); err != nil || res.BootChain.ImageMatched {
		t.Fatalf("without a manifest the image must stay unproven: %+v, %v", res, err)
	}

	for _, tc := range []struct {
		name, want string
		change     func(*AttestationBundle, *ExpectedPolicy)
	}{
		{"boot chain removed", `boot_chain="gce-vtpm", but the attestation carries ""`, func(b *AttestationBundle, _ *ExpectedPolicy) { b.BootChain = nil }},
		{"quote of another VM", "REPORT_DATA[32:64]", func(b *AttestationBundle, _ *ExpectedPolicy) {
			other := issueTestCert(t, &x509.Certificate{
				SerialNumber: big.NewInt(4), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
				ExtraExtensions: v.ak.cert.Extensions,
			}, v.intermediate)
			b.BootChain.AKCertBase64 = base64.StdEncoding.EncodeToString(other.cert.Raw)
		}},
		{"other image", "did not boot the expected image: PCR 4", func(_ *AttestationBundle, e *ExpectedPolicy) {
			m := cloneJSON(t, e.Image)
			m.PCRs["4"] = strings.Repeat("00", 32)
			e.Image = m
		}},
		{"PCR values edited to the expected ones", "not the quoted ones", func(b *AttestationBundle, e *ExpectedPolicy) {
			m := cloneJSON(t, e.Image)
			m.PCRs["12"] = strings.Repeat("00", 32)
			e.Image, b.BootChain.PCRs = m, m.PCRs
		}},
		{"signature changed", "signature is invalid", func(b *AttestationBundle, _ *ExpectedPolicy) {
			b.BootChain.SignatureBase64 = base64.StdEncoding.EncodeToString(make([]byte, 256))
		}},
		{"certificate from another root", "not signed by its issuer", func(_ *AttestationBundle, e *ExpectedPolicy) {
			e.BootChainRoot = newSoftVTPM(t, now).root.cert
		}},
		{"embedded Google root", "not signed by its issuer", func(_ *AttestationBundle, e *ExpectedPolicy) { e.BootChainRoot = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, e := cloneJSON(t, bundle), expected
			tc.change(b, &e)
			if _, err := VerifyAttestationBundle(b, e); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestBootChainQuoteMustBeForThisReport(t *testing.T) {
	now := time.Date(2026, 12, 22, 8, 30, 0, 0, time.UTC)
	v := newSoftVTPM(t, now)
	report := bytes.Repeat([]byte{7}, SNPReportSize)
	for _, tc := range []struct {
		name, want string
		edit       func(*tpm2.TPMSAttest)
	}{
		{"valid", "", nil},
		{"other report", "not made for this SEV-SNP report", func(a *tpm2.TPMSAttest) { a.ExtraData.Buffer = make([]byte, 32) }},
		{"signed data that is no TPM structure", "", func(a *tpm2.TPMSAttest) { a.Magic = 1 }},
		{"fewer PCRs", "does not cover exactly", func(a *tpm2.TPMSAttest) {
			q, err := a.Attested.Quote()
			if err != nil {
				t.Fatal(err)
			}
			sel := *q
			sel.PCRSelect = tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{Hash: tpm2.TPMAlgSHA256, PCRSelect: tpm2.PCClientCompatible.PCRs(4)}}}
			a.Attested = tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &sel)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v.edit = tc.edit
			ev, err := v.QuoteBootChain(context.Background(), ComputeQuoteQualifyingData(report))
			if err != nil {
				t.Fatal(err)
			}
			_, err = VerifyBootChain(ev, report, v.manifest(), v.root.cert, now)
			if valid := tc.edit == nil; valid != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestEmbeddedGoogleRoots(t *testing.T) {
	for raw, want := range map[string]string{
		string(gceAKRootPEM):       "594759594b9b61524f6c8ef668f7177f7b9066bc0674f2f49fe9e052be78beb2",
		string(gceFirmwareRootPEM): "e876bc6978bf4f3da445f98a0a82363c8c0bae5a1fc033c6df65846a6cb0f18c",
	} {
		cert, err := parsePinnedRoot([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(cert.Raw); hex.EncodeToString(sum[:]) != want {
			t.Fatalf("embedded root %q has fingerprint %x, want %s", cert.Subject, sum, want)
		}
	}
}

func TestFirmwareEndorsement(t *testing.T) {
	// The endorsement Google published for the firmware of a real VM.
	raw, err := os.ReadFile("testdata/gce_firmware_513edd03.binarypb")
	if err != nil {
		t.Fatal(err)
	}
	m, err := hex.DecodeString(knownGCEFirmware[0])
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	if err := VerifyFirmwareEndorsement(raw, [48]byte(m), nil, now); err != nil {
		t.Fatal(err)
	}
	other := [48]byte(m)
	other[0] ^= 1
	if err := VerifyFirmwareEndorsement(raw, other, nil, now); err == nil || !strings.Contains(err.Error(), "does not list") {
		t.Fatalf("unlisted measurement: %v", err)
	}
	top, err := protoBytesFields(raw)
	if err != nil {
		t.Fatal(err)
	}
	golden := bytes.Replace(top[1][0], m, other[:], 1)
	forged := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), golden)
	forged = protowire.AppendBytes(protowire.AppendTag(forged, 2, protowire.BytesType), top[2][0])
	if err := VerifyFirmwareEndorsement(forged, other, nil, now); err == nil || !strings.Contains(err.Error(), "signature is invalid") {
		t.Fatalf("edited endorsement: %v", err)
	}
	if err := VerifyFirmwareEndorsement(raw, [48]byte(m), newSoftVTPM(t, now).root.cert, now); err == nil {
		t.Fatal("accepted an endorsement from another root")
	}
}
