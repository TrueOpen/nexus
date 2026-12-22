package tee

import "context"

// GuestFieldSelect bitmasks for SEV-SNP MSG_KEY_REQ (SNP_GET_DERIVED_KEY).
const (
	GuestFieldPolicy      uint64 = 1 << 0
	GuestFieldImageID     uint64 = 1 << 1
	GuestFieldFamilyID    uint64 = 1 << 2
	GuestFieldMeasurement uint64 = 1 << 3
	GuestFieldGuestSVN    uint64 = 1 << 4
	GuestFieldTCBVersion  uint64 = 1 << 5

	// DefaultSealingFieldSelect binds hardware-derived sealing keys to the exact guest launch
	// MEASUREMENT and GUEST_POLICY so a modified image or debug-mode VM derives a different key.
	DefaultSealingFieldSelect = GuestFieldPolicy | GuestFieldMeasurement
)

// RawSNPQuote is the raw output returned by the kernel SEV-SNP attestation interface.
type RawSNPQuote struct {
	Report    [SNPReportSize]byte
	CertTable []byte
	Provider  string
}

// QuoteProvider fetches a hardware-signed 1,184-byte SNP_GUEST_REPORT for a 64-byte REPORT_DATA.
type QuoteProvider interface {
	ProviderName() string
	GetSNPQuote(ctx context.Context, reportData [64]byte) (RawSNPQuote, error)
}

// SealingKeyDeriver derives a 32-byte hardware-rooted key inside an SEV-SNP guest via PSP MSG_KEY_REQ.
type SealingKeyDeriver interface {
	DeriveSealingKey(fieldSelect uint64) ([32]byte, error)
}
