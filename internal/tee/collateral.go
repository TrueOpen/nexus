package tee

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/nexus/internal/config"
)

const maxKDSResponseBytes = 32 << 10

// Collateral holds the verified DER certificates accompanying an SNP_GUEST_REPORT.
type Collateral struct {
	ProductLine string
	VCEKDER     []byte
	ASKDER      []byte
	ARKDER      []byte
}

// CollateralResolver resolves and caches the AMD VCEK, ASK, and ARK certificate chain so runtime
// attestation serving and third-party verification are completely offline after initial warmup.
type CollateralResolver struct {
	cfg        config.TEEConfig
	httpClient *http.Client
	customRoot *AMDRootChain

	mu       sync.Mutex
	memCache map[string]Collateral
}

func NewCollateralResolver(cfg config.TEEConfig, httpClient *http.Client, customRoot *AMDRootChain) *CollateralResolver {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	return &CollateralResolver{
		cfg:        cfg,
		httpClient: httpClient,
		customRoot: customRoot,
		memCache:   make(map[string]Collateral),
	}
}

// Resolve obtains and cryptographically validates the VCEK + ASK + ARK chain for report.
func (r *CollateralResolver) Resolve(ctx context.Context, report *SNPReport, rawCertTable []byte) (Collateral, error) {
	if report == nil {
		return Collateral{}, fmt.Errorf("tee collateral: nil report")
	}
	product := report.ProductLine()
	cacheKey := fmt.Sprintf("%s_%x_%016x", strings.ToLower(product), report.ChipID[:16], report.ReportedTCB)

	r.mu.Lock()
	if cached, ok := r.memCache[cacheKey]; ok {
		r.mu.Unlock()
		return cached, nil
	}
	r.mu.Unlock()

	roots, err := r.loadRootChain(product)
	if err != nil {
		return Collateral{}, err
	}

	var vcekDER []byte
	// 1. Explicit pre-provisioned VCEK file (air-gapped deployment).
	if path := strings.TrimSpace(r.cfg.VCEKCertFile); path != "" {
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return Collateral{}, fmt.Errorf("read tee.vcek_cert_file %q: %w", path, readErr)
		}
		vcekDER, err = certBytesToDER(raw)
		if err != nil {
			return Collateral{}, fmt.Errorf("parse tee.vcek_cert_file %q: %w", path, err)
		}
	}

	// 2. Hypervisor GHCB extended report cert_table or configfs-tsm auxblob.
	if len(vcekDER) == 0 && len(rawCertTable) > 0 {
		if table, parseErr := ParseGHBCertTable(rawCertTable); parseErr == nil && len(table.VCEKDER) > 0 {
			vcekDER = table.VCEKDER
		}
	}

	// 3. Local filesystem collateral cache.
	diskPath := ""
	if cacheDir := strings.TrimSpace(r.cfg.EffectiveCacheDir()); cacheDir != "" {
		diskPath = filepath.Join(cacheDir, "vcek_"+cacheKey+".der")
		if len(vcekDER) == 0 {
			if raw, readErr := os.ReadFile(diskPath); readErr == nil && len(raw) > 0 {
				if der, parseErr := certBytesToDER(raw); parseErr == nil {
					vcekDER = der
				}
			}
		}
	}

	// 4. One-time fetch from AMD KDS (https://kdsintf.amd.com/vcek/v1/<Product>/<HWID>?...),
	// immediately verified against trusted ARK->ASK before caching.
	fetchedFromKDS := false
	if len(vcekDER) == 0 {
		url := KDSVCEKURL(r.cfg.EffectiveKDSBaseURL(), roots.ProductLine, report.ChipID, report.ReportedTCB)
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if reqErr != nil {
			return Collateral{}, fmt.Errorf("build AMD KDS request: %w", reqErr)
		}
		resp, doErr := r.httpClient.Do(req)
		if doErr != nil {
			return Collateral{}, fmt.Errorf("fetch VCEK from AMD KDS (%s): %w", url, doErr)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxKDSResponseBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			return Collateral{}, fmt.Errorf("read AMD KDS VCEK response: %w", readErr)
		}
		if len(body) > maxKDSResponseBytes {
			return Collateral{}, fmt.Errorf("AMD KDS VCEK response size exceeds %d-byte limit", maxKDSResponseBytes)
		}
		if resp.StatusCode != http.StatusOK {
			return Collateral{}, fmt.Errorf("AMD KDS returned HTTP %d for %s", resp.StatusCode, url)
		}
		vcekDER, err = certBytesToDER(body)
		if err != nil {
			return Collateral{}, fmt.Errorf("decode AMD KDS VCEK certificate: %w", err)
		}
		fetchedFromKDS = true
	}

	// Verify VCEK against trusted ASK and report ChipID/ReportedTCB before caching.
	vcek, err := x509.ParseCertificate(vcekDER)
	if err != nil {
		return Collateral{}, fmt.Errorf("parse VCEK certificate: %w", err)
	}
	if err := vcek.CheckSignatureFrom(roots.ASK); err != nil {
		return Collateral{}, fmt.Errorf("VCEK signature failed under trusted AMD %s ASK: %w", roots.ProductLine, err)
	}
	exts, err := ParseVCEKExtensions(vcek)
	if err != nil {
		return Collateral{}, fmt.Errorf("VCEK extensions invalid: %w", err)
	}
	if !bytes.Equal(exts.HWID[:], report.ChipID[:]) {
		return Collateral{}, fmt.Errorf("VCEK HWID (%s) mismatches report CHIP_ID (%s)",
			hex.EncodeToString(exts.HWID[:8]), hex.EncodeToString(report.ChipID[:8]))
	}
	if exts.TCBVersion != report.ReportedTCB {
		return Collateral{}, fmt.Errorf("VCEK TCB 0x%016x mismatches report REPORTED_TCB 0x%016x",
			exts.TCBVersion, report.ReportedTCB)
	}

	if fetchedFromKDS && diskPath != "" {
		if mkErr := os.MkdirAll(filepath.Dir(diskPath), 0o700); mkErr == nil {
			tmpPath := diskPath + ".tmp"
			if wErr := os.WriteFile(tmpPath, vcekDER, 0o600); wErr == nil {
				_ = os.Rename(tmpPath, diskPath)
			}
		}
	}

	col := Collateral{
		ProductLine: roots.ProductLine,
		VCEKDER:     append([]byte(nil), vcekDER...),
		ASKDER:      append([]byte(nil), roots.ASKDER...),
		ARKDER:      append([]byte(nil), roots.ARKDER...),
	}
	r.mu.Lock()
	r.memCache[cacheKey] = col
	r.mu.Unlock()
	return col, nil
}

func (r *CollateralResolver) loadRootChain(productLine string) (*AMDRootChain, error) {
	if r.customRoot != nil {
		return r.customRoot, nil
	}
	if path := strings.TrimSpace(r.cfg.CertChainFile); path != "" {
		pemBytes, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read tee.cert_chain_file %q: %w", path, err)
		}
		return ParseCertChainPEM(productLine, pemBytes)
	}
	return OfficialAMDRootChain(productLine)
}
