//go:build !linux

package tee

import (
	"errors"

	"github.com/TrueOpen/nexus/internal/config"
)

func platformName() string { return "" }

func NewHardwareProvider(_ config.TEEConfig) (QuoteProvider, SealingKeyDeriver, error) {
	return nil, nil, errors.New("AMD SEV-SNP hardware attestation requires Linux (/dev/sev-guest or configfs-tsm)")
}
