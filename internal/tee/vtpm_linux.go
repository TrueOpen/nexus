//go:build linux

package tee

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

const (
	// DefaultVTPMDevice is the kernel's resource-managed TPM device.
	DefaultVTPMDevice = "/dev/tpmrm0"

	nvIndexGCEAKCert     = tpm2.TPMHandle(0x01c10000)
	nvIndexGCEAKTemplate = tpm2.TPMHandle(0x01c10001)

	vtpmSealingContext = "TRUEOPEN_BUILDER_VTPM_SEALING_V1"
	maxAKIssuerBytes   = 16 << 10
)

// VTPM is the Compute Engine virtual TPM: it quotes the boot chain and derives the sealing key.
type VTPM struct {
	path string
	mu   sync.Mutex

	akCert   *x509.Certificate
	akIssuer []byte
	log      *slog.Logger
}

// SetLogger makes v report a cleared TPM lockout.
func (v *VTPM) SetLogger(log *slog.Logger) { v.log = log }

// OpenVTPM reads the attestation key certificate and its issuer. The issuer is fetched once from
// the address in the certificate; it is only accepted if it chains to the embedded Google root. If
// that download fails the error is ErrTemporary.
func OpenVTPM(ctx context.Context, path string, client *http.Client) (*VTPM, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultVTPMDevice
	}
	v := &VTPM{path: path}
	if err := v.with(func(t transport.TPM) error {
		raw, err := readNV(t, nvIndexGCEAKCert)
		if err != nil {
			return fmt.Errorf("read attestation key certificate: %w", err)
		}
		der, err := certBytesToDER(raw)
		if err != nil {
			return err
		}
		v.akCert, err = x509.ParseCertificate(der)
		return err
	}); err != nil {
		return nil, fmt.Errorf("vTPM: %w", err)
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	var err error
	for _, u := range v.akCert.IssuingCertificateURL {
		if v.akIssuer, err = fetchAKIssuer(ctx, client, u); err == nil {
			break
		}
	}
	if len(v.akCert.IssuingCertificateURL) == 0 {
		return nil, errors.New("vTPM: attestation key certificate does not say where its issuer is")
	}
	if err != nil {
		return nil, fmt.Errorf("vTPM: fetch attestation key issuer: %w: %w", ErrTemporary, err)
	}
	issuer, err := x509.ParseCertificate(v.akIssuer)
	if err != nil {
		return nil, fmt.Errorf("vTPM: parse attestation key issuer: %w", err)
	}
	if _, err := VerifyAKCertificate(v.akCert, issuer, nil, time.Now()); err != nil {
		return nil, fmt.Errorf("vTPM: %w", err)
	}
	return v, nil
}

func fetchAKIssuer(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAKIssuerBytes))
	if err != nil {
		return nil, err
	}
	return certBytesToDER(raw)
}

func (v *VTPM) with(fn func(transport.TPM) error) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	t, err := linuxtpm.Open(v.path)
	if err != nil {
		return fmt.Errorf("open %s: %w", v.path, err)
	}
	defer t.Close()
	return fn(t)
}

func readNV(t transport.TPM, index tpm2.TPMHandle) ([]byte, error) {
	pub, err := tpm2.NVReadPublic{NVIndex: index}.Execute(t)
	if err != nil {
		return nil, err
	}
	contents, err := pub.NVPublic.Contents()
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, contents.DataSize)
	for off := uint16(0); off < contents.DataSize; {
		n := min(contents.DataSize-off, 1024)
		rsp, err := tpm2.NVRead{
			AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
			NVIndex:    tpm2.NamedHandle{Handle: index, Name: pub.NVName},
			Size:       n,
			Offset:     off,
		}.Execute(t)
		if err != nil {
			return nil, err
		}
		if len(rsp.Data.Buffer) == 0 {
			return nil, fmt.Errorf("NV index %#x returned no data at offset %d", index, off)
		}
		out = append(out, rsp.Data.Buffer...)
		off += uint16(len(rsp.Data.Buffer))
	}
	return out, nil
}

// AKPublicKeyDER implements BootChainQuoter.
func (v *VTPM) AKPublicKeyDER() []byte { return slices.Clone(v.akCert.RawSubjectPublicKeyInfo) }

// QuoteBootChain implements BootChainQuoter.
func (v *VTPM) QuoteBootChain(ctx context.Context, qualifying [32]byte) (*BootChainEvidence, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ev := &BootChainEvidence{
		Kind:           BootChainGCEVTPM,
		AKCertBase64:   base64.StdEncoding.EncodeToString(v.akCert.Raw),
		AKIssuerBase64: base64.StdEncoding.EncodeToString(v.akIssuer),
	}
	err := v.with(func(t transport.TPM) error {
		rawTemplate, err := readNV(t, nvIndexGCEAKTemplate)
		if err != nil {
			return fmt.Errorf("read attestation key template: %w", err)
		}
		template, err := tpm2.Unmarshal[tpm2.TPMTPublic](rawTemplate)
		if err != nil {
			return fmt.Errorf("parse attestation key template: %w", err)
		}
		// Only a restricted key refuses to sign a forged quote handed to it as plain data.
		if a := template.ObjectAttributes; !a.Restricted || !a.SignEncrypt || !a.FixedTPM || a.Decrypt {
			return fmt.Errorf("attestation key template is not a restricted signing key")
		}
		ak, err := tpm2.CreatePrimary{
			PrimaryHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHEndorsement, Auth: tpm2.PasswordAuth(nil)},
			InPublic:      tpm2.New2B(*template),
		}.Execute(t)
		if err != nil {
			return fmt.Errorf("load attestation key: %w", err)
		}
		defer func() { _, _ = tpm2.FlushContext{FlushHandle: ak.ObjectHandle}.Execute(t) }()

		if ev.PCRs, err = readBootChainPCRs(t); err != nil {
			return err
		}
		quote := tpm2.Quote{
			SignHandle:     tpm2.AuthHandle{Handle: ak.ObjectHandle, Name: ak.Name, Auth: tpm2.PasswordAuth(nil)},
			QualifyingData: tpm2.TPM2BData{Buffer: qualifying[:]},
			InScheme:       tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgNull},
			PCRSelect:      pcrSelection(BootChainPCRs),
		}
		rsp, err := quote.Execute(t)
		if errors.Is(err, tpm2.TPMRCLockout) {
			// Every power loss or reset counts as a failed password attempt. After a few of them the
			// TPM refuses the key for a while, although it has no password to protect.
			if err = resetTPMLockout(t); err == nil {
				if v.log != nil {
					v.log.Warn("tee vTPM lockout cleared")
				}
				rsp, err = quote.Execute(t)
			}
		}
		if err != nil {
			return fmt.Errorf("quote: %w", err)
		}
		sig, err := rsp.Signature.Signature.RSASSA()
		if err != nil {
			return fmt.Errorf("quote signature: %w", err)
		}
		ev.QuoteBase64 = base64.StdEncoding.EncodeToString(rsp.Quoted.Bytes())
		ev.SignatureBase64 = base64.StdEncoding.EncodeToString(sig.Sig.Buffer)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("vTPM: %w", err)
	}
	return ev, nil
}

func readBootChainPCRs(t transport.TPM) (map[string]string, error) {
	out := make(map[string]string, len(BootChainPCRs))
	for _, i := range BootChainPCRs {
		rsp, err := tpm2.PCRRead{PCRSelectionIn: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{
			Hash: tpm2.TPMAlgSHA256, PCRSelect: tpm2.PCClientCompatible.PCRs(uint(i)),
		}}}}.Execute(t)
		if err != nil {
			return nil, fmt.Errorf("read PCR %d: %w", i, err)
		}
		if len(rsp.PCRValues.Digests) != 1 || len(rsp.PCRValues.Digests[0].Buffer) != sha256.Size {
			return nil, fmt.Errorf("PCR %d has no SHA-256 value", i)
		}
		out[pcrKey(i)] = hex.EncodeToString(rsp.PCRValues.Digests[0].Buffer)
	}
	return out, nil
}

// DeriveSealingKey implements SealingKeyDeriver. The key is an HMAC under a primary key whose use
// requires the running values of ImagePCRs. The TPM recreates that key from its seed on
// every boot and never exports it, so nothing has to be stored; a VM that booted anything else gets
// a policy failure, or a different key if it asks with its own PCR values. The SEV-SNP field
// selection does not apply: on Compute Engine it could bind the key to the firmware only.
func (v *VTPM) DeriveSealingKey(uint64) ([32]byte, error) {
	var out [32]byte
	err := v.with(func(t transport.TPM) error {
		sel := pcrSelection(ImagePCRs)
		trial, closeTrial, err := tpm2.PolicySession(t, tpm2.TPMAlgSHA256, 16, tpm2.Trial())
		if err != nil {
			return fmt.Errorf("trial session: %w", err)
		}
		defer func() { _ = closeTrial() }()
		if _, err := (tpm2.PolicyPCR{PolicySession: trial.Handle(), Pcrs: sel}).Execute(t); err != nil {
			return fmt.Errorf("trial PCR policy: %w", err)
		}
		digest, err := tpm2.PolicyGetDigest{PolicySession: trial.Handle()}.Execute(t)
		if err != nil {
			return fmt.Errorf("policy digest: %w", err)
		}

		key, err := tpm2.CreatePrimary{
			PrimaryHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
			InPublic: tpm2.New2B(tpm2.TPMTPublic{
				Type:    tpm2.TPMAlgKeyedHash,
				NameAlg: tpm2.TPMAlgSHA256,
				ObjectAttributes: tpm2.TPMAObject{
					FixedTPM: true, FixedParent: true, SensitiveDataOrigin: true,
					AdminWithPolicy: true, NoDA: true, SignEncrypt: true,
				},
				AuthPolicy: digest.PolicyDigest,
				Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgKeyedHash, &tpm2.TPMSKeyedHashParms{
					Scheme: tpm2.TPMTKeyedHashScheme{
						Scheme:  tpm2.TPMAlgHMAC,
						Details: tpm2.NewTPMUSchemeKeyedHash(tpm2.TPMAlgHMAC, &tpm2.TPMSSchemeHMAC{HashAlg: tpm2.TPMAlgSHA256}),
					},
				}),
			}),
		}.Execute(t)
		if err != nil {
			return fmt.Errorf("sealing key: %w", err)
		}
		defer func() { _, _ = tpm2.FlushContext{FlushHandle: key.ObjectHandle}.Execute(t) }()

		rsp, err := tpm2.Hmac{
			Handle: tpm2.AuthHandle{
				Handle: key.ObjectHandle,
				Name:   key.Name,
				Auth: tpm2.Policy(tpm2.TPMAlgSHA256, 16, func(t transport.TPM, h tpm2.TPMISHPolicy, _ tpm2.TPM2BNonce) error {
					_, err := tpm2.PolicyPCR{PolicySession: h, Pcrs: sel}.Execute(t)
					return err
				}),
			},
			Buffer:  tpm2.TPM2BMaxBuffer{Buffer: []byte(vtpmSealingContext)},
			HashAlg: tpm2.TPMAlgSHA256,
		}.Execute(t)
		if err != nil {
			return fmt.Errorf("derive sealing key: %w", err)
		}
		if len(rsp.OutHMAC.Buffer) != len(out) {
			return fmt.Errorf("sealing key has %d bytes", len(rsp.OutHMAC.Buffer))
		}
		copy(out[:], rsp.OutHMAC.Buffer)
		clear(rsp.OutHMAC.Buffer)
		return nil
	})
	if err != nil {
		return [32]byte{}, fmt.Errorf("vTPM: %w", err)
	}
	return out, nil
}
