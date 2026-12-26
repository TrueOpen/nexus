package tee

import (
	"context"
	"time"
)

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

	// MinPSPQuoteInterval paces kernel SEV-SNP attestation calls to avoid AMD PSP firmware EBUSY bursts.
	MinPSPQuoteInterval = 25 * time.Millisecond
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

// SealingKeyDeriver derives the 32-byte key that seals the key file: from the AMD PSP (MSG_KEY_REQ), or,
// with tee.boot_chain gce-vtpm, from the vTPM. In the second case it also implements BootChainQuoter.
type SealingKeyDeriver interface {
	DeriveSealingKey(fieldSelect uint64) ([32]byte, error)
}

// pspQuoteGate serializes access to the kernel SEV-SNP attestation interface and enforces a minimum
// inter-call interval while honoring context cancellation during both lock contention and pacing.
type pspQuoteGate struct {
	sem      chan struct{}
	lastCall time.Time
}

func newPSPQuoteGate() pspQuoteGate {
	sem := make(chan struct{}, 1)
	sem <- struct{}{}
	return pspQuoteGate{sem: sem}
}

func (g *pspQuoteGate) acquire(ctx context.Context, minInterval time.Duration) (func(), error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-g.sem:
		}
		if err := ctx.Err(); err != nil {
			g.sem <- struct{}{}
			return nil, err
		}
	} else {
		<-g.sem
	}

	if minInterval > 0 && !g.lastCall.IsZero() {
		if elapsed := time.Since(g.lastCall); elapsed < minInterval {
			timer := time.NewTimer(minInterval - elapsed)
			if ctx != nil {
				select {
				case <-ctx.Done():
					timer.Stop()
					g.sem <- struct{}{}
					return nil, ctx.Err()
				case <-timer.C:
				}
			} else {
				<-timer.C
			}
		}
	}
	return func() {
		if minInterval > 0 {
			g.lastCall = time.Now()
		}
		g.sem <- struct{}{}
	}, nil
}
