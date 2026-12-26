//go:build linux

package tee

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/TrueOpen/nexus/internal/config"
)

// Linux /dev/sev-guest ioctl constants matching <uapi/linux/sev-guest.h> on x86_64.
// sizeof(struct snp_guest_request_ioctl) == 32 (1-byte msg_version + 7-byte pad + 3 * uint64).
const (
	iocSnpGetReport         uintptr = 0xC0205300
	iocSnpGetDerivedKey     uintptr = 0xC0205301
	iocSnpGetExtendedReport uintptr = 0xC0205302

	snpGuestMsgVersion uint8 = 1
	snpMaxCertBlobSize       = 16384
	snpReportRespTotal       = 4000
	snpMsgRespHdrBytes       = 0x20
)

type snpReportReqABI struct {
	UserData [64]byte
	VMPL     uint32
	Reserved [28]byte
}

type snpExtReportReqABI struct {
	Data         snpReportReqABI
	CertsAddress uint64
	CertsLen     uint32
	_            [4]byte
}

type snpReportRespABI struct {
	Status     uint32
	ReportSize uint32
	Reserved   [snpMsgRespHdrBytes - 8]byte
	Data       [snpReportRespTotal - snpMsgRespHdrBytes]byte
}

type snpDerivedKeyReqABI struct {
	RootKeySelect    uint32
	Reserved         uint32
	GuestFieldSelect uint64
	VMPL             uint32
	GuestSVN         uint32
	TCBVersion       uint64
}

type snpDerivedKeyRespABI struct {
	Status   uint32
	Reserved [snpMsgRespHdrBytes - 4]byte
	Data     [32]byte
}

type snpGuestRequestIoctlABI struct {
	MsgVersion uint8
	_          [7]byte
	ReqData    uint64
	RespData   uint64
	ExitInfo2  uint64
}

// SevGuestIoctlProvider queries /dev/sev-guest via SNP_GET_EXT_REPORT / SNP_GET_REPORT ioctls.
type SevGuestIoctlProvider struct {
	devicePath string
	gate       pspQuoteGate
}

func NewSevGuestIoctlProvider(devicePath string) *SevGuestIoctlProvider {
	if strings.TrimSpace(devicePath) == "" {
		devicePath = config.DefaultTEEDevicePath
	}
	return &SevGuestIoctlProvider{
		devicePath: devicePath,
		gate:       newPSPQuoteGate(),
	}
}

func (p *SevGuestIoctlProvider) ProviderName() string { return "sev-guest-ioctl" }

func (p *SevGuestIoctlProvider) GetSNPQuote(ctx context.Context, reportData [64]byte) (RawSNPQuote, error) {
	release, err := p.gate.acquire(ctx, MinPSPQuoteInterval)
	if err != nil {
		return RawSNPQuote{}, err
	}
	defer release()

	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return RawSNPQuote{}, err
		}
	}

	fd, err := unix.Open(p.devicePath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return RawSNPQuote{}, fmt.Errorf("open %s: %w", p.devicePath, err)
	}
	defer func() { _ = unix.Close(fd) }()

	// Attempt SNP_GET_EXT_REPORT first to obtain any hypervisor-cached VCEK/ASK/ARK cert table.
	if quote, extErr := p.getExtendedReport(fd, reportData); extErr == nil {
		return quote, nil
	}

	// Fall back to standard SNP_GET_REPORT (VCEK will be loaded from local cache or AMD KDS).
	return p.getStandardReport(fd, reportData)
}

func (p *SevGuestIoctlProvider) getExtendedReport(fd int, reportData [64]byte) (RawSNPQuote, error) {
	certsBuf := make([]byte, snpMaxCertBlobSize)
	req := snpExtReportReqABI{
		Data:         snpReportReqABI{UserData: reportData, VMPL: 0},
		CertsAddress: uint64(uintptr(unsafe.Pointer(&certsBuf[0]))),
		CertsLen:     uint32(len(certsBuf)),
	}
	var resp snpReportRespABI
	ioc := snpGuestRequestIoctlABI{
		MsgVersion: snpGuestMsgVersion,
		ReqData:    uint64(uintptr(unsafe.Pointer(&req))),
		RespData:   uint64(uintptr(unsafe.Pointer(&resp))),
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), iocSnpGetExtendedReport, uintptr(unsafe.Pointer(&ioc)))
	runtime.KeepAlive(&req)
	runtime.KeepAlive(&resp)
	runtime.KeepAlive(certsBuf)
	if errno != 0 {
		return RawSNPQuote{}, fmt.Errorf("ioctl SNP_GET_EXT_REPORT failed: errno=%v exitinfo2=0x%x", errno, ioc.ExitInfo2)
	}
	if resp.Status != 0 {
		return RawSNPQuote{}, fmt.Errorf("SNP_GET_EXT_REPORT firmware status=0x%x", resp.Status)
	}
	if resp.ReportSize < SNPReportSize {
		return RawSNPQuote{}, fmt.Errorf("SNP_GET_EXT_REPORT short report_size=%d", resp.ReportSize)
	}
	var out RawSNPQuote
	copy(out.Report[:], resp.Data[:SNPReportSize])
	if req.CertsLen > 0 && int(req.CertsLen) <= len(certsBuf) {
		out.CertTable = append([]byte(nil), certsBuf[:req.CertsLen]...)
	}
	out.Provider = p.ProviderName()
	return out, nil
}

func (p *SevGuestIoctlProvider) getStandardReport(fd int, reportData [64]byte) (RawSNPQuote, error) {
	req := snpReportReqABI{UserData: reportData, VMPL: 0}
	var resp snpReportRespABI
	ioc := snpGuestRequestIoctlABI{
		MsgVersion: snpGuestMsgVersion,
		ReqData:    uint64(uintptr(unsafe.Pointer(&req))),
		RespData:   uint64(uintptr(unsafe.Pointer(&resp))),
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), iocSnpGetReport, uintptr(unsafe.Pointer(&ioc)))
	runtime.KeepAlive(&req)
	runtime.KeepAlive(&resp)
	if errno != 0 {
		return RawSNPQuote{}, fmt.Errorf("ioctl SNP_GET_REPORT failed: errno=%v exitinfo2=0x%x", errno, ioc.ExitInfo2)
	}
	if resp.Status != 0 {
		return RawSNPQuote{}, fmt.Errorf("SNP_GET_REPORT firmware status=0x%x", resp.Status)
	}
	if resp.ReportSize < SNPReportSize {
		return RawSNPQuote{}, fmt.Errorf("SNP_GET_REPORT short report_size=%d", resp.ReportSize)
	}
	var out RawSNPQuote
	copy(out.Report[:], resp.Data[:SNPReportSize])
	out.Provider = p.ProviderName()
	return out, nil
}

// DeriveSealingKey derives a 32-byte hardware-rooted key inside the AMD PSP via SNP_GET_DERIVED_KEY,
// mixing the VCEK root and the selected guest fields (default: GUEST_POLICY | MEASUREMENT).
func (p *SevGuestIoctlProvider) DeriveSealingKey(fieldSelect uint64) ([32]byte, error) {
	var zero [32]byte
	if fieldSelect == 0 {
		fieldSelect = DefaultSealingFieldSelect
	}
	release, err := p.gate.acquire(context.Background(), 0)
	if err != nil {
		return zero, err
	}
	defer release()

	fd, err := unix.Open(p.devicePath, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return zero, fmt.Errorf("open %s for key derivation: %w", p.devicePath, err)
	}
	defer func() { _ = unix.Close(fd) }()

	req := snpDerivedKeyReqABI{
		RootKeySelect:    0, // VCEK-rooted chip-unique key
		GuestFieldSelect: fieldSelect,
		VMPL:             0,
	}
	var resp snpDerivedKeyRespABI
	ioc := snpGuestRequestIoctlABI{
		MsgVersion: snpGuestMsgVersion,
		ReqData:    uint64(uintptr(unsafe.Pointer(&req))),
		RespData:   uint64(uintptr(unsafe.Pointer(&resp))),
	}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), iocSnpGetDerivedKey, uintptr(unsafe.Pointer(&ioc)))
	runtime.KeepAlive(&req)
	runtime.KeepAlive(&resp)
	if errno != 0 {
		return zero, fmt.Errorf("ioctl SNP_GET_DERIVED_KEY failed: errno=%v exitinfo2=0x%x", errno, ioc.ExitInfo2)
	}
	if resp.Status != 0 {
		return zero, fmt.Errorf("SNP_GET_DERIVED_KEY firmware status=0x%x", resp.Status)
	}
	out := resp.Data
	clear(resp.Data[:])
	return out, nil
}

// ConfigFSTSMProvider queries Linux 6.7+ /sys/kernel/config/tsm/report.
type ConfigFSTSMProvider struct {
	tsmReportRoot string
	gate          pspQuoteGate
}

func NewConfigFSTSMProvider(tsmReportRoot string) *ConfigFSTSMProvider {
	if strings.TrimSpace(tsmReportRoot) == "" {
		tsmReportRoot = config.DefaultTEETSMPath
	}
	return &ConfigFSTSMProvider{
		tsmReportRoot: tsmReportRoot,
		gate:          newPSPQuoteGate(),
	}
}

func (p *ConfigFSTSMProvider) ProviderName() string { return "configfs-tsm" }

func (p *ConfigFSTSMProvider) GetSNPQuote(ctx context.Context, reportData [64]byte) (RawSNPQuote, error) {
	release, err := p.gate.acquire(ctx, MinPSPQuoteInterval)
	if err != nil {
		return RawSNPQuote{}, err
	}
	defer release()

	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return RawSNPQuote{}, err
		}
	}

	var randSuffix [8]byte
	if _, err := rand.Read(randSuffix[:]); err != nil {
		return RawSNPQuote{}, fmt.Errorf("tsm random entry name: %w", err)
	}
	entryDir := filepath.Join(p.tsmReportRoot, "nexus_"+hex.EncodeToString(randSuffix[:]))
	if err := os.Mkdir(entryDir, 0o700); err != nil {
		return RawSNPQuote{}, fmt.Errorf("create configfs-tsm report dir %s: %w", entryDir, err)
	}
	defer func() { _ = os.Remove(entryDir) }()

	// If privlevel_floor / vmpl attribute exists, pin VMPL 0.
	if privPath := filepath.Join(entryDir, "privlevel"); fileExists(privPath) {
		_ = os.WriteFile(privPath, []byte("0"), 0o600)
	}
	if err := os.WriteFile(filepath.Join(entryDir, "inblob"), reportData[:], 0o600); err != nil {
		return RawSNPQuote{}, fmt.Errorf("write configfs-tsm inblob: %w", err)
	}
	if provBytes, err := os.ReadFile(filepath.Join(entryDir, "provider")); err == nil {
		prov := strings.TrimSpace(string(provBytes))
		if prov != "" && !strings.Contains(strings.ToLower(prov), "sev") {
			return RawSNPQuote{}, fmt.Errorf("configfs-tsm provider is %q, want sev_guest", prov)
		}
	}
	outBlob, err := os.ReadFile(filepath.Join(entryDir, "outblob"))
	if err != nil {
		return RawSNPQuote{}, fmt.Errorf("read configfs-tsm outblob: %w", err)
	}
	if len(outBlob) < SNPReportSize {
		return RawSNPQuote{}, fmt.Errorf("configfs-tsm outblob is %d bytes, want >= %d", len(outBlob), SNPReportSize)
	}
	var out RawSNPQuote
	copy(out.Report[:], outBlob[:SNPReportSize])
	if auxBlob, auxErr := os.ReadFile(filepath.Join(entryDir, "auxblob")); auxErr == nil && len(auxBlob) > 0 {
		out.CertTable = auxBlob
	} else if len(outBlob) > SNPReportSize {
		out.CertTable = append([]byte(nil), outBlob[SNPReportSize:]...)
	}
	out.Provider = p.ProviderName()
	return out, nil
}

// NewHardwareProvider selects /dev/sev-guest or /sys/kernel/config/tsm/report according to cfg.
// With tee.boot_chain gce-vtpm the returned SealingKeyDeriver is the vTPM.
func NewHardwareProvider(cfg config.TEEConfig) (QuoteProvider, SealingKeyDeriver, error) {
	provider, sealer, err := newSNPProvider(cfg)
	if err != nil {
		return nil, nil, err
	}
	if cfg.BootChain == config.TEEBootChainGCEVTPM {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		vtpm, err := OpenVTPM(ctx, cfg.EffectiveVTPMDevice(), nil)
		if err != nil {
			return nil, nil, err
		}
		return provider, vtpm, nil
	}
	if cfg.KeySealing() == config.TEEKeySealingSNP && platformName() == PlatformGCE {
		return nil, nil, errors.New("on Compute Engine the SEV-SNP derived key is bound to the guest firmware only, " +
			"so any system booted on the same chip could open tee.seal_file; set tee.boot_chain: " + config.TEEBootChainGCEVTPM)
	}
	return provider, sealer, nil
}

// platformName identifies the cloud from the firmware's product name.
func platformName() string {
	raw, err := os.ReadFile("/sys/class/dmi/id/product_name")
	if err == nil && strings.TrimSpace(string(raw)) == "Google Compute Engine" {
		return PlatformGCE
	}
	return ""
}

func newSNPProvider(cfg config.TEEConfig) (QuoteProvider, SealingKeyDeriver, error) {
	mode := cfg.EffectiveProvider()
	devPath := cfg.EffectiveDevicePath()
	tsmPath := cfg.EffectiveTSMPath()

	switch mode {
	case config.TEEProviderSevGuest:
		if _, err := os.Stat(devPath); err != nil {
			return nil, nil, fmt.Errorf("tee provider sev-guest: %w", err)
		}
		prov := NewSevGuestIoctlProvider(devPath)
		return prov, prov, nil
	case config.TEEProviderConfigFSTSM:
		if info, err := os.Stat(tsmPath); err != nil || !info.IsDir() {
			return nil, nil, fmt.Errorf("tee provider configfs-tsm (%s) unavailable: %v", tsmPath, err)
		}
		var sealer SealingKeyDeriver
		if _, err := os.Stat(devPath); err == nil {
			sealer = NewSevGuestIoctlProvider(devPath)
		}
		return NewConfigFSTSMProvider(tsmPath), sealer, nil
	case config.TEEProviderAuto:
		if _, err := os.Stat(devPath); err == nil {
			prov := NewSevGuestIoctlProvider(devPath)
			return prov, prov, nil
		}
		if info, err := os.Stat(tsmPath); err == nil && info.IsDir() {
			return NewConfigFSTSMProvider(tsmPath), nil, nil
		}
		return nil, nil, errors.New("no AMD SEV-SNP kernel interface found (checked " + devPath + " and " + tsmPath + ")")
	default:
		return nil, nil, fmt.Errorf("unknown tee.provider %q", cfg.Provider)
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
