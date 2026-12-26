package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

const (
	TEEProviderAuto        = "auto"
	TEEProviderSevGuest    = "sev-guest"
	TEEProviderConfigFSTSM = "configfs-tsm"

	// TEEBootChainGCEVTPM quotes the boot chain with the Compute Engine virtual TPM and binds the
	// key seal to it.
	TEEBootChainGCEVTPM = "gce-vtpm"
	// TEEKeySealingVTPM and TEEKeySealingSNP name what a sealed key file is bound to.
	TEEKeySealingVTPM = "vtpm-pcr"
	TEEKeySealingSNP  = "snp-derived-key"

	DefaultTEEDevicePath         = "/dev/sev-guest"
	DefaultTEEVTPMDevice         = "/dev/tpmrm0"
	DefaultTEETSMPath            = "/sys/kernel/config/tsm/report"
	DefaultTEEKeyDir             = "/mnt/trueopen-ramfs/nexus-tee-keys"
	DefaultTEECacheDir           = "/mnt/trueopen-ramfs/nexus-tee-cache"
	DefaultTEEKDSBaseURL         = "https://kdsintf.amd.com"
	DefaultTEENonceRatePerSecond = 2
	DefaultTEENonceBurst         = 5
	MaxTEENonceRatePerSecond     = 50
	MaxTEENonceBurst             = 100
)

// TEEConfig configures AMD SEV-SNP Confidential VM attestation, in-TEE key generation/sealing,
// and memory/encrypted-volume enforcement when Enabled is true.
type TEEConfig struct {
	Enabled bool `yaml:"enabled"`
	// Provider selects the kernel attestation source: "auto" (default: /dev/sev-guest then
	// /sys/kernel/config/tsm/report), "sev-guest", or "configfs-tsm".
	Provider   string `yaml:"provider"`
	DevicePath string `yaml:"device_path"`
	TSMPath    string `yaml:"tsm_path"`
	// BootChain selects the evidence for what the firmware started: "" (none) or "gce-vtpm". On
	// Compute Engine the SEV-SNP measurement covers the firmware only, so without it neither the
	// attestation nor the key seal depends on the kernel, the root filesystem or nexus.
	BootChain string `yaml:"boot_chain"`
	// VTPMDevice is the TPM device used by boot_chain gce-vtpm.
	VTPMDevice string `yaml:"vtpm_device"`
	// KeyDir is the ramfs/tmpfs directory holding in-TEE generated keystores, passphrases, and TLS keys.
	KeyDir string `yaml:"key_dir"`
	// CacheDir holds pre-fetched AMD KDS VCEK/ASK/ARK certificates so verification is 100% offline.
	CacheDir string `yaml:"cache_dir"`
	// SealFile is an optional persistent file storing the AES-256-GCM hardware-sealed key bundle
	// encrypted under /dev/sev-guest SNP_GET_DERIVED_KEY (bound to CPU VCEK + guest MEASUREMENT + POLICY).
	// When empty, generated keys are purely ephemeral in ramfs and vanish on VM power-off.
	SealFile string `yaml:"seal_file"`
	// VCEKCertFile optionally points to a pre-provisioned VCEK certificate (DER or PEM) for air-gapped boots.
	VCEKCertFile string `yaml:"vcek_cert_file"`
	// CertChainFile optionally points to an ASK+ARK PEM chain; defaults to embedded official AMD roots.
	CertChainFile string `yaml:"cert_chain_file"`
	// KDSBaseURL is the AMD Key Distribution Service base URL used once on cache miss (https://kdsintf.amd.com).
	KDSBaseURL string `yaml:"kds_base_url"`
	// AutoGenerateKeys generates missing service, next-service, VRF, ingress TLS, and MediaCAS master
	// keys inside KeyDir on first start so private keys never originate outside the TEE.
	AutoGenerateKeys bool `yaml:"auto_generate_keys"`
	// AllowUnsealedEphemeralKeys permits running with an empty SealFile (pure-RAM ephemeral keys that
	// vanish on power-off without persistent hardware-sealed storage).
	AllowUnsealedEphemeralKeys bool `yaml:"allow_unsealed_ephemeral_keys"`
	// GenerateAccountKey also generates the Builder account/operator keystore inside KeyDir when
	// AutoGenerateKeys is true and identity.keystore_file is empty.
	GenerateAccountKey bool `yaml:"generate_account_key"`
	// RequireProtectedStorage enforces that data_dir, tee.key_dir, audit_material.key_dir, and
	// diffusion.lora_store.dir reside on ramfs, tmpfs, or a transient dm-crypt volume.
	// Defaults to true when tee.enabled=true and cannot be disabled in TEE mode.
	RequireProtectedStorage *bool `yaml:"require_protected_storage"`
	// NonceRatePerSecond and NonceBurst bound live ?nonce=<hex> hardware quote queries so external
	// callers cannot saturate /dev/sev-guest; static cached quotes are served from memory at 0 ms cost.
	NonceRatePerSecond int `yaml:"nonce_rate_per_second"`
	NonceBurst         int `yaml:"nonce_burst"`

	mountOpts ProtectedMountOptions `yaml:"-"`
}

func defaultTEEConfig() TEEConfig {
	return TEEConfig{
		Provider:           TEEProviderAuto,
		DevicePath:         DefaultTEEDevicePath,
		TSMPath:            DefaultTEETSMPath,
		KeyDir:             DefaultTEEKeyDir,
		CacheDir:           DefaultTEECacheDir,
		KDSBaseURL:         DefaultTEEKDSBaseURL,
		NonceRatePerSecond: DefaultTEENonceRatePerSecond,
		NonceBurst:         DefaultTEENonceBurst,
	}
}

func (c TEEConfig) EffectiveProvider() string {
	p := strings.ToLower(strings.TrimSpace(c.Provider))
	if p == "" {
		return TEEProviderAuto
	}
	return p
}

func (c TEEConfig) EffectiveDevicePath() string {
	if p := strings.TrimSpace(c.DevicePath); p != "" {
		return p
	}
	return DefaultTEEDevicePath
}

func (c TEEConfig) EffectiveTSMPath() string {
	if p := strings.TrimSpace(c.TSMPath); p != "" {
		return p
	}
	return DefaultTEETSMPath
}

func (c TEEConfig) EffectiveVTPMDevice() string {
	if p := strings.TrimSpace(c.VTPMDevice); p != "" {
		return p
	}
	return DefaultTEEVTPMDevice
}

// KeySealing names what the seal file is bound to; empty when keys are not sealed.
func (c TEEConfig) KeySealing() string {
	switch {
	case strings.TrimSpace(c.SealFile) == "":
		return ""
	case c.BootChain == TEEBootChainGCEVTPM:
		return TEEKeySealingVTPM
	}
	return TEEKeySealingSNP
}

func (c TEEConfig) EffectiveKeyDir() string {
	if p := strings.TrimSpace(c.KeyDir); p != "" {
		return p
	}
	return DefaultTEEKeyDir
}

func (c TEEConfig) EffectiveCacheDir() string {
	if p := strings.TrimSpace(c.CacheDir); p != "" {
		return p
	}
	return DefaultTEECacheDir
}

func (c TEEConfig) EffectiveKDSBaseURL() string {
	if u := strings.TrimSpace(c.KDSBaseURL); u != "" {
		return strings.TrimRight(u, "/")
	}
	return DefaultTEEKDSBaseURL
}

func (c TEEConfig) EffectiveNonceRate() (int, int) {
	rate := c.NonceRatePerSecond
	if rate == 0 {
		rate = DefaultTEENonceRatePerSecond
	}
	burst := c.NonceBurst
	if burst == 0 {
		burst = DefaultTEENonceBurst
	}
	return rate, burst
}

// ProtectedStorageRequired reports whether filesystem mount verification is active.
// In TEE mode it is unconditionally true.
func (c TEEConfig) ProtectedStorageRequired() bool {
	if c.Enabled {
		return true
	}
	if c.RequireProtectedStorage != nil {
		return *c.RequireProtectedStorage
	}
	return false
}

// Validate checks TEEConfig syntax and bounds.
func (c TEEConfig) Validate() error {
	switch c.EffectiveProvider() {
	case TEEProviderAuto, TEEProviderSevGuest, TEEProviderConfigFSTSM:
	default:
		return fmt.Errorf("tee.provider %q must be one of auto, sev-guest, configfs-tsm", c.Provider)
	}
	if c.BootChain != "" && c.BootChain != TEEBootChainGCEVTPM {
		return fmt.Errorf("tee.boot_chain %q must be empty or %s", c.BootChain, TEEBootChainGCEVTPM)
	}
	if c.NonceRatePerSecond < 0 || c.NonceRatePerSecond > MaxTEENonceRatePerSecond {
		return fmt.Errorf("tee.nonce_rate_per_second %d must be within [0, %d]", c.NonceRatePerSecond, MaxTEENonceRatePerSecond)
	}
	if c.NonceBurst < 0 || c.NonceBurst > MaxTEENonceBurst {
		return fmt.Errorf("tee.nonce_burst %d must be within [0, %d]", c.NonceBurst, MaxTEENonceBurst)
	}
	if raw := strings.TrimSpace(c.KDSBaseURL); raw != "" {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || u.Scheme != "https" {
			return fmt.Errorf("tee.kds_base_url %q must be an https:// URL", c.KDSBaseURL)
		}
	}
	if c.Enabled && c.RequireProtectedStorage != nil && !*c.RequireProtectedStorage {
		return fmt.Errorf("tee.require_protected_storage cannot be disabled when tee.enabled is true")
	}
	return nil
}

// ValidateTEE enforces all TEE security invariants when c.TEE.Enabled is true, closing the 7
// production configuration gaps identified in INVENTORY.md §2.2 so runtime tuning cannot weaken security.
func (c Config) ValidateTEE() error {
	if err := c.TEE.Validate(); err != nil {
		return err
	}
	if !c.TEE.Enabled {
		return nil
	}
	var problems []string
	if c.Security.Mode != SecurityProduction {
		problems = append(problems, "security.mode must be production when tee.enabled is true")
	} else if err := c.ValidateSecurity(); err != nil {
		problems = append(problems, err.Error())
	}
	if rpc := strings.TrimSpace(c.Chain.CometRPC); rpc != "" {
		if err := requireTLSUnlessLoopback("chain.comet_rpc", rpc); err != nil {
			problems = append(problems, err.Error())
		}
	}
	for i, ref := range c.AuditMaterial.ReferenceGRPCAddrs {
		if err := requireTLSUnlessLoopback(fmt.Sprintf("audit_material.reference_grpc_addrs[%d]", i), ref); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if c.AuditMaterial.KeyDirAllowNonRAMFS {
		problems = append(problems, "audit_material.key_dir_allow_non_ramfs must be false in TEE mode")
	}
	if c.V1.Material.DownloadProxy.AllowInsecureHTTP {
		problems = append(problems, "v1.material.download_proxy.allow_insecure_http must be false in TEE mode")
	}
	if c.FastTrack.Enabled {
		problems = append(problems, "fast_track.enabled must be false in TEE mode")
	}
	if c.FastTrack.TLSInsecureSkipVerify {
		problems = append(problems, "fast_track.tls_insecure_skip_verify must be false in TEE mode")
	}
	if c.Canary.Enabled != nil && *c.Canary.Enabled {
		problems = append(problems, "canary.enabled must be false in TEE mode")
	}
	if strings.EqualFold(strings.TrimSpace(c.Log.Level), "debug") {
		problems = append(problems, "log.level=debug is not allowed in TEE mode (use info, warn, or error)")
	}
	if !c.TEE.AutoGenerateKeys {
		problems = append(problems, "tee.auto_generate_keys must be true in TEE mode")
	}
	if strings.TrimSpace(c.TEE.SealFile) == "" && !c.TEE.AllowUnsealedEphemeralKeys {
		problems = append(problems, "tee.seal_file must be configured for hardware sealing in TEE mode (or set tee.allow_unsealed_ephemeral_keys=true)")
	}
	if logFile := strings.TrimSpace(c.Log.File); logFile != "" {
		if _, err := VerifyProtectedFilePath("log.file", logFile, false, c.TEE.mountOpts); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("tee.enabled=true security gate: %s", strings.Join(problems, "; "))
	}
	return nil
}

// TEESecurityPolicySnapshot is the canonical, deterministic projection of security-critical
// configuration fields committed into REPORT_DATA[32:64] and exposed via GET /v1/tee/attestation.
type TEESecurityPolicySnapshot struct {
	SchemaVersion                  string `json:"schema_version"`
	SecurityMode                   string `json:"security_mode"`
	ChainID                        string `json:"chain_id"`
	HubEnabled                     bool   `json:"hub_enabled"`
	HubChainID                     string `json:"hub_chain_id,omitempty"`
	IngressTLSEnabled              bool   `json:"ingress_tls_enabled"`
	RequireSDKEnvelope             bool   `json:"require_sdk_envelope"`
	OutputRequirePlaintext         bool   `json:"output_require_plaintext"`
	OutputPlaintextTTLSeconds      int64  `json:"output_plaintext_ttl_seconds"`
	InlineInputMaxBytes            uint64 `json:"inline_input_max_bytes"`
	InlineMediaMaxOutputBytes      uint64 `json:"inline_media_max_output_bytes"`
	AuditMaterialEnabled           bool   `json:"audit_material_enabled"`
	AuditKeyDirAllowNonRAMFS       bool   `json:"audit_key_dir_allow_non_ramfs"`
	DownloadProxyAllowInsecureHTTP bool   `json:"download_proxy_allow_insecure_http"`
	FastTrackEnabled               bool   `json:"fast_track_enabled"`
	GRPCReflectionDisabled         bool   `json:"grpc_reflection_disabled"`
	ProtectedStorageRequired       bool   `json:"protected_storage_required"`
	AutoGenerateKeys               bool   `json:"auto_generate_keys"`
	HardwareSealingEnabled         bool   `json:"hardware_sealing_enabled"`
	LogLevel                       string `json:"log_level"`
	BootChain                      string `json:"boot_chain,omitempty"`
	KeySealing                     string `json:"key_sealing,omitempty"`
}

// CanonicalTEESecurityPolicy returns the snapshot and its deterministic compact JSON encoding.
func (c Config) CanonicalTEESecurityPolicy() (TEESecurityPolicySnapshot, []byte, error) {
	snap := TEESecurityPolicySnapshot{
		SchemaVersion:                  "trueopen.tee.config.v1",
		SecurityMode:                   string(c.Security.Mode),
		ChainID:                        strings.TrimSpace(c.Chain.ChainID),
		HubEnabled:                     c.Hub.Enabled,
		HubChainID:                     strings.TrimSpace(c.Hub.ChainID),
		IngressTLSEnabled:              c.Ingress.TLS.Enabled,
		RequireSDKEnvelope:             c.Ingress.RequireSDKEnvelope,
		OutputRequirePlaintext:         c.OutputDelivery.RequirePlaintextOutput,
		OutputPlaintextTTLSeconds:      int64(c.OutputDelivery.PlaintextTTL.Seconds()),
		InlineInputMaxBytes:            c.Dispatch.InlineInputMaxBytes,
		InlineMediaMaxOutputBytes:      c.InlineMedia.MaxOutputBytes,
		AuditMaterialEnabled:           c.AuditMaterial.Enabled,
		AuditKeyDirAllowNonRAMFS:       c.AuditMaterial.KeyDirAllowNonRAMFS,
		DownloadProxyAllowInsecureHTTP: c.V1.Material.DownloadProxy.AllowInsecureHTTP,
		FastTrackEnabled:               c.FastTrack.Enabled,
		GRPCReflectionDisabled:         c.TEE.Enabled,
		ProtectedStorageRequired:       c.TEE.ProtectedStorageRequired(),
		AutoGenerateKeys:               c.TEE.AutoGenerateKeys,
		HardwareSealingEnabled:         strings.TrimSpace(c.TEE.SealFile) != "",
		LogLevel:                       strings.ToLower(strings.TrimSpace(c.Log.Level)),
		BootChain:                      c.TEE.BootChain,
	}
	// Only with a boot chain, so that the attestation of every other gateway stays as it was and
	// verifiers built before these fields existed still accept it.
	if c.TEE.BootChain != "" {
		snap.KeySealing = c.TEE.KeySealing()
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return TEESecurityPolicySnapshot{}, nil, fmt.Errorf("marshal tee security policy: %w", err)
	}
	return snap, raw, nil
}

func applyTEEEnv(cfg *TEEConfig) {
	cfg.Enabled = envBool("NEXUS_TEE_ENABLED", cfg.Enabled)
	cfg.Provider = env("NEXUS_TEE_PROVIDER", cfg.Provider)
	cfg.DevicePath = env("NEXUS_TEE_DEVICE_PATH", cfg.DevicePath)
	cfg.TSMPath = env("NEXUS_TEE_TSM_PATH", cfg.TSMPath)
	cfg.BootChain = env("NEXUS_TEE_BOOT_CHAIN", cfg.BootChain)
	cfg.VTPMDevice = env("NEXUS_TEE_VTPM_DEVICE", cfg.VTPMDevice)
	cfg.KeyDir = env("NEXUS_TEE_KEY_DIR", cfg.KeyDir)
	cfg.CacheDir = env("NEXUS_TEE_CACHE_DIR", cfg.CacheDir)
	cfg.SealFile = env("NEXUS_TEE_SEAL_FILE", cfg.SealFile)
	cfg.VCEKCertFile = env("NEXUS_TEE_VCEK_CERT_FILE", cfg.VCEKCertFile)
	cfg.CertChainFile = env("NEXUS_TEE_CERT_CHAIN_FILE", cfg.CertChainFile)
	cfg.KDSBaseURL = env("NEXUS_TEE_KDS_BASE_URL", cfg.KDSBaseURL)
	cfg.AutoGenerateKeys = envBool("NEXUS_TEE_AUTO_GENERATE_KEYS", cfg.AutoGenerateKeys)
	cfg.AllowUnsealedEphemeralKeys = envBool("NEXUS_TEE_ALLOW_UNSEALED_EPHEMERAL_KEYS", cfg.AllowUnsealedEphemeralKeys)
	cfg.GenerateAccountKey = envBool("NEXUS_TEE_GENERATE_ACCOUNT_KEY", cfg.GenerateAccountKey)
	if v, ok := nonEmptyEnv("NEXUS_TEE_REQUIRE_PROTECTED_STORAGE"); ok {
		if b, err := strconvParseBoolStrict(v); err == nil {
			cfg.RequireProtectedStorage = &b
		}
	}
	cfg.NonceRatePerSecond = envInt("NEXUS_TEE_NONCE_RATE_PER_SECOND", cfg.NonceRatePerSecond)
	cfg.NonceBurst = envInt("NEXUS_TEE_NONCE_BURST", cfg.NonceBurst)
}
