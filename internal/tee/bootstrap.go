package tee

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
	"github.com/TrueOpen/nexus/internal/ingresstls"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/signer"
)

const (
	sealedBundleMagicAAD = "TRUEOPEN_SEV_SNP_SEALED_KEYS_V1"
	publicIdentityFile   = "public_identity.json"

	// MaxSealedBundleBytes bounds untrusted host-disk seal_file reads prior to allocation/decryption.
	MaxSealedBundleBytes = 4 << 20
	// MaxSealedBundleFiles bounds the number of entries inside an unsealed key bundle.
	MaxSealedBundleFiles = 64
	maxSecretFileBytes   = 1 << 20
)

// PublicServiceEndpoint describes a canonical Builder ServiceDescriptor endpoint entry.
type PublicServiceEndpoint struct {
	Kind            string `json:"endpoint_kind"`
	URI             string `json:"uri"`
	ProtocolVersion string `json:"protocol_version"`
	TLSPubKeyHash   string `json:"tls_pubkey_hash,omitempty"`
}

// RegisterBuilderPublicPayload contains the public unsigned MsgRegisterBuilder parameters and
// in-TEE generated service key proof-of-possession ready for signing by an external cold operator wallet.
type RegisterBuilderPublicPayload struct {
	TypeURL                   string                  `json:"type_url"`
	AuthorityChainID          string                  `json:"authority_chain_id"`
	BuilderOperatorAddress    string                  `json:"builder_operator_address"`
	ServiceAuthorizationNonce uint64                  `json:"service_authorization_nonce"`
	ServicePubKeyHex          string                  `json:"service_pubkey_hex"`
	ServicePubKeyBase64       string                  `json:"service_pubkey_base64"`
	ServiceKeyProofHex        string                  `json:"service_key_proof_hex"`
	ServiceKeyProofBase64     string                  `json:"service_key_proof_base64"`
	Endpoints                 []PublicServiceEndpoint `json:"endpoints,omitempty"`
}

// RotateServiceKeyPublicPayload contains the public unsigned MsgRotateServiceKey parameters and
// in-TEE generated replacement proof-of-possession (TRUEOPEN_SERVICE_KEY_ROTATION_V1).
type RotateServiceKeyPublicPayload struct {
	TypeURL                                  string `json:"type_url"`
	AuthorityChainID                         string `json:"authority_chain_id"`
	ParticipantType                          string `json:"participant_type"`
	OperatorAddress                          string `json:"operator_address"`
	ExpectedCurrentServiceAuthorizationNonce uint64 `json:"expected_current_service_authorization_nonce"`
	NextServiceAuthorizationNonce            uint64 `json:"next_service_authorization_nonce"`
	NewServicePubKeyHex                      string `json:"new_service_pubkey_hex"`
	NewServicePubKeyBase64                   string `json:"new_service_pubkey_base64"`
	NewServiceKeyProofHex                    string `json:"new_service_key_proof_hex"`
	NewServiceKeyProofBase64                 string `json:"new_service_key_proof_base64"`
}

// RegisterVRFKeyPublicPayload contains the public unsigned MsgRegisterVrfKey parameters and
// in-TEE generated ECVRF proof-of-possession ready for signing by an external cold operator wallet.
type RegisterVRFKeyPublicPayload struct {
	TypeURL               string `json:"type_url"`
	AuthorityChainID      string `json:"authority_chain_id"`
	ParticipantType       string `json:"participant_type"`
	OperatorAddress       string `json:"operator_address"`
	VRFAuthorizationNonce uint64 `json:"vrf_authorization_nonce"`
	VRFPubKeyHex          string `json:"vrf_pubkey_hex"`
	VRFPubKeyBase64       string `json:"vrf_pubkey_base64"`
	VRFKeyPoPHex          string `json:"vrf_key_pop_hex"`
	VRFKeyPoPBase64       string `json:"vrf_key_pop_base64"`
}

// RegistrationProofNonces specifies the authorization nonces used when signing in-TEE PoPs.
type RegistrationProofNonces struct {
	OnChainCurrentServiceNonce uint64
	OnChainServicePubKeyHex    string
	ServiceNonce               uint64
	NextServiceNonce           uint64
	VRFNonce                   uint64
}

// PublicIdentitySummary records only public keys, addresses, proofs-of-possession, and unsigned
// registration payloads generated inside the TEE so a cold operator wallet can register or rotate
// the Builder on-chain without private keys ever crossing the TEE boundary.
type PublicIdentitySummary struct {
	ChainID                       string                         `json:"chain_id"`
	AuthorityChainID              string                         `json:"authority_chain_id,omitempty"`
	BuilderAddress                string                         `json:"builder_address,omitempty"`
	AccountPubKeyHex              string                         `json:"account_pubkey_hex,omitempty"`
	ServiceAddress                string                         `json:"service_address"`
	ServicePubKeyHex              string                         `json:"service_pubkey_hex"`
	ServiceAuthorizationNonce     uint64                         `json:"service_authorization_nonce,omitempty"`
	ServiceKeyProofHex            string                         `json:"service_key_proof_hex,omitempty"`
	ServiceRotationProofHex       string                         `json:"service_rotation_proof_hex,omitempty"`
	NextServiceAddress            string                         `json:"next_service_address,omitempty"`
	NextServicePubKeyHex          string                         `json:"next_service_pubkey_hex,omitempty"`
	NextServiceAuthorizationNonce uint64                         `json:"next_service_authorization_nonce,omitempty"`
	NextServiceKeyProofHex        string                         `json:"next_service_key_proof_hex,omitempty"`
	VRFPubKeyHex                  string                         `json:"vrf_pubkey_hex"`
	VRFAuthorizationNonce         uint64                         `json:"vrf_authorization_nonce,omitempty"`
	VRFKeyPoPHex                  string                         `json:"vrf_key_pop_hex,omitempty"`
	TLSPubKeyHash                 string                         `json:"tls_pubkey_hash"`
	HardwareSealedBundle          bool                           `json:"hardware_sealed_bundle"`
	ProtectedMountSummary         string                         `json:"protected_mount_summary"`
	RegisterBuilderPayload        *RegisterBuilderPublicPayload  `json:"register_builder_payload,omitempty"`
	RotateServiceKeyPayload       *RotateServiceKeyPublicPayload `json:"rotate_service_key_payload,omitempty"`
	RegisterVRFKeyPayload         *RegisterVRFKeyPublicPayload   `json:"register_vrf_key_payload,omitempty"`
}

// warnFirmwareOnlySealing says what the seal file is worth on Compute Engine without a boot chain.
// It only warns: gateways set up before tee.boot_chain existed must keep starting.
func warnFirmwareOnlySealing(log *slog.Logger, cfg config.TEEConfig, platform string) {
	if platform == PlatformGCE && cfg.KeySealing() == config.TEEKeySealingSNP {
		log.Warn("tee keys are bound to the guest firmware only: any system booted on this chip with the same firmware can open tee.seal_file",
			"use", "tee.boot_chain: "+config.TEEBootChainGCEVTPM+" with the image of deploy/tee-image")
	}
}

type sealedKeyBundle struct {
	Files map[string][]byte `json:"files"`
}

// Bootstrap hardens the process environment, verifies that every plaintext-bearing directory and
// configured secret file sits on ramfs/tmpfs or a verified transient CRYPT-PLAIN dm-crypt volume,
// and auto-generates/unseals keys inside the TEE.
func Bootstrap(cfg *config.Config, log *slog.Logger, sealer SealingKeyDeriver, mountsFile string) (*PublicIdentitySummary, error) {
	return BootstrapWithOptions(cfg, log, sealer, config.ProtectedMountOptions{MountsFile: mountsFile})
}

// BootstrapWithOptions runs Bootstrap with custom mount/sysfs options (for testing).
func BootstrapWithOptions(cfg *config.Config, log *slog.Logger, sealer SealingKeyDeriver, mountOpts config.ProtectedMountOptions) (*PublicIdentitySummary, error) {
	if cfg == nil {
		return nil, errors.New("tee bootstrap: nil config")
	}
	if !cfg.TEE.Enabled {
		return nil, nil
	}
	if log == nil {
		log = slog.Default()
	}

	// Strip host-injectable insecure override environment variables before any subsystem checks them.
	_ = os.Unsetenv(config.InsecureMaterialProxyEnv)

	if err := cfg.TEE.Validate(); err != nil {
		return nil, err
	}
	if !cfg.TEE.AutoGenerateKeys {
		return nil, errors.New("tee.enabled=true security gate: tee.auto_generate_keys must be true in TEE mode")
	}
	if strings.TrimSpace(cfg.TEE.SealFile) == "" && !cfg.TEE.AllowUnsealedEphemeralKeys {
		return nil, errors.New("tee.enabled=true security gate: tee.seal_file must be configured for hardware sealing in TEE mode (or set tee.allow_unsealed_ephemeral_keys=true)")
	}

	// Verify all plaintext/key storage roots and configured secret files reside on ramfs, tmpfs,
	// or verified transient CRYPT-PLAIN dm-crypt BEFORE creating or unsealing any key material.
	mountSummary, err := VerifyProtectedStorageMountsWithOptions(*cfg, mountOpts)
	if err != nil {
		return nil, err
	}
	log.Info("tee protected storage verified", "mounts", mountSummary)

	summary, err := bootstrapKeys(cfg, log, sealer)
	if err != nil {
		return nil, err
	}
	// Re-verify protected storage (including newly populated key paths) and full TEE config gates.
	if _, err := VerifyProtectedStorageMountsWithOptions(*cfg, mountOpts); err != nil {
		return nil, err
	}
	if err := cfg.ValidateTEE(); err != nil {
		return nil, err
	}
	summary.ProtectedMountSummary = mountSummary
	return summary, nil
}

// VerifyProtectedStorageMounts checks /proc/mounts (or mountsFile in tests) and sysfs dm/uuid to
// ensure every directory and secret/log file path used by Nexus is backed by ramfs, tmpfs, or a
// verified transient CRYPT-PLAIN dm-crypt volume, and rejects symbolic-link secret files.
func VerifyProtectedStorageMounts(cfg config.Config, mountsFile string) (string, error) {
	return VerifyProtectedStorageMountsWithOptions(cfg, config.ProtectedMountOptions{MountsFile: mountsFile})
}

// VerifyProtectedStorageMountsWithOptions checks protected storage mounts with custom sysfs options.
func VerifyProtectedStorageMountsWithOptions(cfg config.Config, opts config.ProtectedMountOptions) (string, error) {
	dirTargets := []struct {
		label       string
		path        string
		strictRAMFS bool
	}{
		{"data_dir", cfg.DataDir, false},
		{"tee.key_dir", cfg.TEE.EffectiveKeyDir(), false},
		{"tee.cache_dir", cfg.TEE.EffectiveCacheDir(), false},
	}
	if cfg.AuditMaterial.Enabled || strings.TrimSpace(cfg.AuditMaterial.KeyDir) != "" {
		keyDir := strings.TrimSpace(cfg.AuditMaterial.KeyDir)
		if keyDir == "" {
			keyDir = "/mnt/trueopen-ramfs/nexus-keystore"
		}
		dirTargets = append(dirTargets, struct {
			label       string
			path        string
			strictRAMFS bool
		}{"audit_material.key_dir", keyDir, true})
	}
	if storeDir := strings.TrimSpace(cfg.AuditMaterial.StoreDir); storeDir != "" {
		dirTargets = append(dirTargets, struct {
			label       string
			path        string
			strictRAMFS bool
		}{"audit_material.store_dir", storeDir, false})
	}
	if loraDir := strings.TrimSpace(cfg.Diffusion.LoraStore.Dir); loraDir != "" {
		dirTargets = append(dirTargets, struct {
			label       string
			path        string
			strictRAMFS bool
		}{"diffusion.lora_store.dir", loraDir, false})
	}

	var verified []string
	for _, t := range dirTargets {
		summary, _, err := config.VerifyProtectedDirectory(t.label, t.path, t.strictRAMFS, true, opts)
		if err != nil {
			return "", err
		}
		verified = append(verified, summary)
	}

	fileTargets := []struct {
		label string
		path  string
	}{
		{"log.file", cfg.Log.File},
		{"audit_material.runlog_path", cfg.AuditMaterial.RunlogPath},
		{"identity.keystore_file", cfg.Identity.KeystoreFile},
		{"identity.keystore_password_file", cfg.Identity.KeystorePasswordFile},
		{"identity.private_key_file", cfg.Identity.PrivateKeyFile},
		{"identity.service_keystore_file", cfg.Identity.ServiceKeystoreFile},
		{"identity.service_keystore_password_file", cfg.Identity.ServiceKeystorePasswordFile},
		{"identity.next_service_keystore_file", cfg.Identity.NextServiceKeystoreFile},
		{"identity.next_service_keystore_password_file", cfg.Identity.NextServiceKeystorePasswordFile},
		{"identity.vrf_key_password_file", cfg.Identity.VRFKeyPasswordFile},
		{"ingress.tls.cert_file", cfg.Ingress.TLS.CertFile},
		{"ingress.tls.key_file", cfg.Ingress.TLS.KeyFile},
		{"v1.material.download_proxy.tls_cert_file", cfg.V1.Material.DownloadProxy.TLSCertFile},
		{"v1.material.download_proxy.tls_key_file", cfg.V1.Material.DownloadProxy.TLSKeyFile},
		{"diffusion.lora_store.master_key_file", cfg.Diffusion.LoraStore.MasterKeyFile},
		{"diffusion.lora_store.upload_token_file", cfg.Diffusion.LoraStore.UploadTokenFile},
		{"sublease.private_key_file", cfg.SubLease.PrivateKeyFile},
	}
	for i, vf := range cfg.Identity.VRFKeyFiles {
		fileTargets = append(fileTargets, struct {
			label string
			path  string
		}{fmt.Sprintf("identity.vrf_key_files[%d]", i), vf})
	}
	for _, ft := range fileTargets {
		if strings.TrimSpace(ft.path) == "" {
			continue
		}
		summary, err := config.VerifyProtectedFilePath(ft.label, ft.path, false, opts)
		if err != nil {
			return "", err
		}
		if summary != "" {
			verified = append(verified, summary)
		}
	}
	return strings.Join(verified, ", "), nil
}

func bootstrapKeys(cfg *config.Config, log *slog.Logger, sealer SealingKeyDeriver) (*PublicIdentitySummary, error) {
	keyDir := cfg.TEE.EffectiveKeyDir()
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("tee key bootstrap: mkdir %s: %w", keyDir, err)
	}
	if err := os.Chmod(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("tee key bootstrap: chmod %s: %w", keyDir, err)
	}
	if err := config.VerifyNoSymlinksInTree("tee.key_dir", keyDir); err != nil {
		return nil, err
	}
	realKeyDir, err := filepath.EvalSymlinks(keyDir)
	if err != nil {
		return nil, fmt.Errorf("tee key bootstrap: resolve key_dir %q: %w", keyDir, err)
	}
	if err := ensureConfiguredKeysInsideKeyDir(*cfg, realKeyDir); err != nil {
		return nil, err
	}

	sealPath := strings.TrimSpace(cfg.TEE.SealFile)
	unsealedFromHardware := false
	if sealPath != "" {
		if sealer == nil {
			return nil, fmt.Errorf("tee.seal_file %q configured but no SEV-SNP hardware SealingKeyDeriver is available", sealPath)
		}
		info, statErr := os.Lstat(sealPath)
		if statErr == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return nil, fmt.Errorf("tee.seal_file %q must be a regular file, not a symbolic link", sealPath)
			}
			// Clear any unsealed files in keyDir prior to unsealing the hardware-authenticated bundle.
			if err := clearDirectoryChildren(keyDir); err != nil {
				return nil, fmt.Errorf("prepare tee.key_dir before unseal: %w", err)
			}
			if err := unsealDirectoryFromHardware(sealPath, keyDir, sealer); err != nil {
				return nil, fmt.Errorf("tee hardware unseal %q: %w", sealPath, err)
			}
			unsealedFromHardware = true
			log.Info("tee keys unsealed into protected memory", "seal_file", sealPath, "bound_to", cfg.TEE.KeySealing())
			warnFirmwareOnlySealing(log, cfg.TEE, platformName())
		} else if errors.Is(statErr, fs.ErrNotExist) {
			if hasExistingSecretFiles(keyDir) {
				return nil, fmt.Errorf("tee.key_dir %q already contains pre-existing files while tee.seal_file %q does not exist; external key injection is forbidden", keyDir, sealPath)
			}
		} else {
			return nil, fmt.Errorf("lstat tee.seal_file %q: %w", sealPath, statErr)
		}
	}

	prefix := strings.TrimSpace(cfg.Identity.Bech32Prefix)
	if prefix == "" {
		prefix = "trueopen"
		cfg.Identity.Bech32Prefix = prefix
	}

	createdNewMaterial := false

	// 1. Optional Builder Account / Operator Key inside TEE.
	var accountSG signer.Signer
	if cfg.TEE.GenerateAccountKey && strings.TrimSpace(cfg.Identity.KeystoreFile) == "" && strings.TrimSpace(cfg.Identity.PrivateKeyFile) == "" {
		ksPath := filepath.Join(keyDir, "account.keystore")
		pwPath := filepath.Join(keyDir, "account.pass")
		sg, created, err := ensureSecp256k1Keystore(ksPath, pwPath, prefix)
		if err != nil {
			return nil, fmt.Errorf("tee account key bootstrap: %w", err)
		}
		createdNewMaterial = createdNewMaterial || created
		accountSG = sg
		cfg.Identity.KeystoreFile = ksPath
		cfg.Identity.KeystorePasswordFile = pwPath
		if strings.TrimSpace(cfg.Identity.BuilderAddress) == "" {
			cfg.Identity.BuilderAddress = sg.Address()
		}
	}

	// 2. Builder Active Service Key + Pre-Staged Next Service Key (hot rotation ready).
	var serviceSG, nextServiceSG signer.Signer
	if strings.TrimSpace(cfg.Identity.ServiceKeystoreFile) == "" {
		svcPath := filepath.Join(keyDir, "service.keystore")
		svcPwPath := filepath.Join(keyDir, "service.pass")
		sg, created, err := ensureSecp256k1Keystore(svcPath, svcPwPath, prefix)
		if err != nil {
			return nil, fmt.Errorf("tee service key bootstrap: %w", err)
		}
		createdNewMaterial = createdNewMaterial || created
		serviceSG = sg
		cfg.Identity.ServiceKeystoreFile = svcPath
		cfg.Identity.ServiceKeystorePasswordFile = svcPwPath
	} else {
		pw, err := readTrimmedSecretFile(cfg.Identity.ServiceKeystorePasswordFile)
		if err != nil {
			return nil, err
		}
		rawKS, err := readRegularSecretFile(cfg.Identity.ServiceKeystoreFile)
		if err != nil {
			clear(pw)
			return nil, err
		}
		_ = rawKS
		serviceSG, err = signer.LoadKeystoreFile(cfg.Identity.ServiceKeystoreFile, pw, prefix)
		clear(pw)
		if err != nil {
			return nil, err
		}
	}

	if strings.TrimSpace(cfg.Identity.NextServiceKeystoreFile) == "" {
		nextPath := filepath.Join(keyDir, "next_service.keystore")
		nextPwPath := filepath.Join(keyDir, "next_service.pass")
		sg, created, err := ensureSecp256k1Keystore(nextPath, nextPwPath, prefix)
		if err != nil {
			return nil, fmt.Errorf("tee next_service key bootstrap: %w", err)
		}
		createdNewMaterial = createdNewMaterial || created
		nextServiceSG = sg
		cfg.Identity.NextServiceKeystoreFile = nextPath
		cfg.Identity.NextServiceKeystorePasswordFile = nextPwPath
	} else {
		pw, err := readTrimmedSecretFile(cfg.Identity.NextServiceKeystorePasswordFile)
		if err != nil {
			return nil, err
		}
		if _, err := readRegularSecretFile(cfg.Identity.NextServiceKeystoreFile); err != nil {
			clear(pw)
			return nil, err
		}
		nextServiceSG, err = signer.LoadKeystoreFile(cfg.Identity.NextServiceKeystoreFile, pw, prefix)
		clear(pw)
		if err != nil {
			return nil, err
		}
	}

	// 3. Builder Direct-Dispatch Ed25519 VRF Key.
	var vrfPub ed25519.PublicKey
	var vrfPriv ed25519.PrivateKey
	defer func() {
		if len(vrfPriv) > 0 {
			clear(vrfPriv)
		}
	}()
	if len(cfg.Identity.VRFKeyFiles) == 0 {
		vrfPath := filepath.Join(keyDir, "vrf.keystore")
		vrfPwPath := filepath.Join(keyDir, "vrf.pass")
		priv, pub, created, err := ensureEd25519VRFKeystore(vrfPath, vrfPwPath)
		if err != nil {
			return nil, fmt.Errorf("tee VRF key bootstrap: %w", err)
		}
		createdNewMaterial = createdNewMaterial || created
		vrfPriv = priv
		vrfPub = pub
		cfg.Identity.VRFKeyFiles = []string{vrfPath}
		cfg.Identity.VRFKeyPasswordFile = vrfPwPath
	} else {
		pw, err := readTrimmedSecretFile(cfg.Identity.VRFKeyPasswordFile)
		if err != nil {
			return nil, err
		}
		armored, err := readRegularSecretFile(cfg.Identity.VRFKeyFiles[len(cfg.Identity.VRFKeyFiles)-1])
		if err != nil {
			clear(pw)
			return nil, err
		}
		priv, err := signer.LoadEd25519KeystoreArmor(armored, pw)
		clear(pw)
		if err != nil {
			return nil, err
		}
		vrfPriv = priv
		vrfPub = append(ed25519.PublicKey(nil), priv.Public().(ed25519.PublicKey)...)
	}

	// 4. Self-Terminated Ingress TLS ECDSA P-256 Certificate & Private Key inside KeyDir.
	targetCert := strings.TrimSpace(cfg.Ingress.TLS.CertFile)
	targetKey := strings.TrimSpace(cfg.Ingress.TLS.KeyFile)
	if targetCert == "" && targetKey == "" {
		targetCert = filepath.Join(keyDir, "tls", "cert.pem")
		targetKey = filepath.Join(keyDir, "tls", "key.pem")
	}
	var tlsMat ingresstls.Material
	if _, statErr := os.Lstat(targetCert); errors.Is(statErr, fs.ErrNotExist) {
		genStageDir := keyDir
		defaultCert := filepath.Join(genStageDir, "tls", "cert.pem")
		defaultKey := filepath.Join(genStageDir, "tls", "key.pem")
		if targetCert != defaultCert || targetKey != defaultKey {
			genStageDir = filepath.Join(keyDir, ".tls-gen")
			_ = os.RemoveAll(genStageDir)
		}
		var err error
		tlsMat, err = ingresstls.LoadOrCreate(
			config.IngressTLSConfig{Enabled: true},
			genStageDir,
			ingresstls.HostsFromEndpoint(cfg.Identity.PublicEndpoint),
		)
		if err != nil {
			return nil, fmt.Errorf("tee ingress TLS generate: %w", err)
		}
		if genStageDir != keyDir {
			certBytes, cErr := readRegularSecretFile(filepath.Join(genStageDir, "tls", "cert.pem"))
			keyBytes, kErr := readRegularSecretFile(filepath.Join(genStageDir, "tls", "key.pem"))
			_ = WipeDirectorySecurely(genStageDir)
			if cErr != nil || kErr != nil {
				return nil, fmt.Errorf("tee ingress TLS stage read: cert=%v key=%v", cErr, kErr)
			}
			if err := writeAtomic0600(targetKey, keyBytes); err != nil {
				clear(keyBytes)
				return nil, fmt.Errorf("tee ingress TLS write key: %w", err)
			}
			clear(keyBytes)
			if err := writeAtomic0600(targetCert, certBytes); err != nil {
				return nil, fmt.Errorf("tee ingress TLS write cert: %w", err)
			}
		}
		createdNewMaterial = true
	} else if statErr != nil {
		return nil, fmt.Errorf("lstat ingress TLS cert %q: %w", targetCert, statErr)
	} else {
		if _, err := readRegularSecretFile(targetCert); err != nil {
			return nil, err
		}
		if _, err := readRegularSecretFile(targetKey); err != nil {
			return nil, err
		}
		var err error
		tlsMat, err = ingresstls.Load(config.IngressTLSConfig{
			Enabled:  true,
			CertFile: targetCert,
			KeyFile:  targetKey,
		}, keyDir)
		if err != nil {
			return nil, fmt.Errorf("tee ingress TLS load: %w", err)
		}
	}
	cfg.Ingress.TLS.Enabled = true
	cfg.Ingress.TLS.CertFile = targetCert
	cfg.Ingress.TLS.KeyFile = targetKey

	// 5. MediaCAS / LoRA Store 32-byte Master Key when lora_store.dir is enabled.
	if strings.TrimSpace(cfg.Diffusion.LoraStore.Dir) != "" &&
		strings.TrimSpace(cfg.Diffusion.LoraStore.MasterKeyFile) == "" &&
		strings.TrimSpace(cfg.Diffusion.LoraStore.MasterKeyHex) == "" {
		casKeyPath := filepath.Join(keyDir, "cas_master.key")
		created, err := ensureHexKeyFile(casKeyPath, 32)
		if err != nil {
			return nil, fmt.Errorf("tee MediaCAS master key bootstrap: %w", err)
		}
		createdNewMaterial = createdNewMaterial || created
		cfg.Diffusion.LoraStore.MasterKeyFile = casKeyPath
	}

	if err := config.VerifyNoSymlinksInTree("tee.key_dir", keyDir); err != nil {
		return nil, err
	}

	// 6. Hardware-seal the key bundle if seal_file is configured and new material was generated.
	hardwareSealed := unsealedFromHardware
	if sealPath != "" && createdNewMaterial {
		if err := sealDirectoryToHardware(keyDir, sealPath, sealer); err != nil {
			return nil, fmt.Errorf("tee hardware seal %q: %w", sealPath, err)
		}
		hardwareSealed = true
		log.Info("tee keys sealed", "seal_file", sealPath, "bound_to", cfg.TEE.KeySealing())
		warnFirmwareOnlySealing(log, cfg.TEE, platformName())
	}

	summary := &PublicIdentitySummary{
		ChainID:              cfg.Chain.ChainID,
		BuilderAddress:       cfg.Identity.BuilderAddress,
		ServiceAddress:       serviceSG.Address(),
		ServicePubKeyHex:     hex.EncodeToString(serviceSG.PubKeyCompressed()),
		NextServiceAddress:   nextServiceSG.Address(),
		NextServicePubKeyHex: hex.EncodeToString(nextServiceSG.PubKeyCompressed()),
		VRFPubKeyHex:         hex.EncodeToString(vrfPub),
		TLSPubKeyHash:        tlsMat.PubKeyHash,
		HardwareSealedBundle: hardwareSealed,
	}
	if accountSG != nil {
		summary.BuilderAddress = accountSG.Address()
		summary.AccountPubKeyHex = hex.EncodeToString(accountSG.PubKeyCompressed())
	}
	if strings.TrimSpace(summary.BuilderAddress) != "" {
		endpoints := derivePublicEndpoints(cfg.Identity, tlsMat.PubKeyHash)
		if err := PopulateSummaryProofs(*cfg, summary, serviceSG, nextServiceSG, vrfPriv, RegistrationProofNonces{}, endpoints); err != nil {
			return nil, fmt.Errorf("tee registration proofs: %w", err)
		}
	}

	_ = WritePublicIdentitySummaryFile(filepath.Join(keyDir, publicIdentityFile), summary)
	log.Info("tee in-enclave identity ready (public material only)",
		"builder_address", summary.BuilderAddress,
		"service_address", summary.ServiceAddress,
		"service_pubkey", summary.ServicePubKeyHex,
		"vrf_pubkey", summary.VRFPubKeyHex,
		"tls_pubkey_hash", summary.TLSPubKeyHash,
		"hardware_sealed", summary.HardwareSealedBundle)
	return summary, nil
}

func ensureConfiguredKeysInsideKeyDir(cfg config.Config, realKeyDir string) error {
	cleanRoot := strings.TrimRight(filepath.Clean(realKeyDir), string(filepath.Separator))
	candidates := []struct {
		label string
		path  string
	}{
		{"identity.keystore_file", cfg.Identity.KeystoreFile},
		{"identity.keystore_password_file", cfg.Identity.KeystorePasswordFile},
		{"identity.private_key_file", cfg.Identity.PrivateKeyFile},
		{"identity.service_keystore_file", cfg.Identity.ServiceKeystoreFile},
		{"identity.service_keystore_password_file", cfg.Identity.ServiceKeystorePasswordFile},
		{"identity.next_service_keystore_file", cfg.Identity.NextServiceKeystoreFile},
		{"identity.next_service_keystore_password_file", cfg.Identity.NextServiceKeystorePasswordFile},
		{"identity.vrf_key_password_file", cfg.Identity.VRFKeyPasswordFile},
		{"ingress.tls.cert_file", cfg.Ingress.TLS.CertFile},
		{"ingress.tls.key_file", cfg.Ingress.TLS.KeyFile},
		{"diffusion.lora_store.master_key_file", cfg.Diffusion.LoraStore.MasterKeyFile},
	}
	for i, vf := range cfg.Identity.VRFKeyFiles {
		candidates = append(candidates, struct {
			label string
			path  string
		}{fmt.Sprintf("identity.vrf_key_files[%d]", i), vf})
	}
	for _, item := range candidates {
		p := strings.TrimSpace(item.path)
		if p == "" {
			continue
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return fmt.Errorf("tee key boundary (%s): %w", item.label, err)
		}
		resolved := abs
		// Resolve existing ancestor symlinks so aliases of keyDir match realKeyDir.
		cur := abs
		for {
			if realCur, rErr := filepath.EvalSymlinks(cur); rErr == nil {
				if rel, relErr := filepath.Rel(cur, abs); relErr == nil && rel != "." {
					resolved = filepath.Join(realCur, rel)
				} else {
					resolved = realCur
				}
				break
			}
			next := filepath.Dir(cur)
			if next == cur {
				break
			}
			cur = next
		}
		resolved = filepath.Clean(resolved)
		if resolved != cleanRoot && !strings.HasPrefix(resolved, cleanRoot+string(filepath.Separator)) {
			return fmt.Errorf("tee key boundary: %s (%s) must reside inside tee.key_dir (%s) when tee.auto_generate_keys is true",
				item.label, p, cleanRoot)
		}
	}
	return nil
}

func hasExistingSecretFiles(keyDir string) bool {
	found := false
	_ = filepath.WalkDir(keyDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		if filepath.Base(path) == publicIdentityFile {
			return nil
		}
		found = true
		return fs.SkipAll
	})
	return found
}

func clearDirectoryChildren(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, ent := range entries {
		child := filepath.Join(dir, ent.Name())
		if err := WipeDirectorySecurely(child); err != nil {
			return err
		}
	}
	return nil
}

// WipeDirectorySecurely overwrites regular files (including 0400 read-only key files) with zeros
// before removing dir, so reset archives and staged secrets never linger on storage.
func WipeDirectorySecurely(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	var firstOverwriteErr error
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if !errors.Is(walkErr, fs.ErrNotExist) && firstOverwriteErr == nil {
				firstOverwriteErr = walkErr
			}
			return nil
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := os.Lstat(path)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) && firstOverwriteErr == nil {
				firstOverwriteErr = err
			}
			return nil
		}
		if !info.Mode().IsRegular() || info.Size() <= 0 {
			return nil
		}
		if info.Mode().Perm()&0o200 == 0 {
			if cErr := os.Chmod(path, 0o600); cErr != nil && !errors.Is(cErr, fs.ErrNotExist) && firstOverwriteErr == nil {
				firstOverwriteErr = cErr
			}
		}
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) && firstOverwriteErr == nil {
				firstOverwriteErr = err
			}
			return nil
		}
		zeros := make([]byte, 32<<10)
		rem := info.Size()
		for rem > 0 {
			chunk := int64(len(zeros))
			if rem < chunk {
				chunk = rem
			}
			n, wErr := f.Write(zeros[:chunk])
			if wErr != nil {
				if firstOverwriteErr == nil {
					firstOverwriteErr = wErr
				}
				break
			}
			if n == 0 {
				break
			}
			rem -= int64(n)
		}
		if sErr := f.Sync(); sErr != nil && firstOverwriteErr == nil {
			firstOverwriteErr = sErr
		}
		_ = f.Close()
		return nil
	})
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return firstOverwriteErr
}

func ensureSecp256k1Keystore(ksPath, pwPath, prefix string) (signer.Signer, bool, error) {
	ksOK, err := fileExistsRegularNoSymlink(ksPath)
	if err != nil {
		return nil, false, err
	}
	pwOK, err := fileExistsRegularNoSymlink(pwPath)
	if err != nil {
		return nil, false, err
	}
	if ksOK && pwOK {
		pw, err := readTrimmedSecretFile(pwPath)
		if err != nil {
			return nil, false, err
		}
		sg, err := signer.LoadKeystoreFile(ksPath, pw, prefix)
		clear(pw)
		return sg, false, err
	}
	passphrase, err := randomHexBytes(32)
	if err != nil {
		return nil, false, err
	}
	defer clear(passphrase)

	var rawKey [32]byte
	var sg signer.Signer
	for {
		if _, err := io.ReadFull(rand.Reader, rawKey[:]); err != nil {
			return nil, false, fmt.Errorf("generate secp256k1 key: %w", err)
		}
		sg, err = signer.NewFromBytes(rawKey[:], prefix)
		if err == nil {
			break
		}
	}
	defer clear(rawKey[:])

	armored, err := signer.EncryptKeystoreArmor(rawKey[:], passphrase)
	if err != nil {
		return nil, false, err
	}
	if err := writeAtomic0600(pwPath, append([]byte(nil), passphrase...)); err != nil {
		return nil, false, err
	}
	if err := writeAtomic0600(ksPath, armored); err != nil {
		return nil, false, err
	}
	return sg, true, nil
}

func ensureEd25519VRFKeystore(ksPath, pwPath string) (ed25519.PrivateKey, ed25519.PublicKey, bool, error) {
	ksOK, err := fileExistsRegularNoSymlink(ksPath)
	if err != nil {
		return nil, nil, false, err
	}
	pwOK, err := fileExistsRegularNoSymlink(pwPath)
	if err != nil {
		return nil, nil, false, err
	}
	if ksOK && pwOK {
		pw, err := readTrimmedSecretFile(pwPath)
		if err != nil {
			return nil, nil, false, err
		}
		armored, err := readRegularSecretFile(ksPath)
		if err != nil {
			clear(pw)
			return nil, nil, false, err
		}
		priv, err := signer.LoadEd25519KeystoreArmor(armored, pw)
		clear(pw)
		if err != nil {
			return nil, nil, false, err
		}
		pub := append(ed25519.PublicKey(nil), priv.Public().(ed25519.PublicKey)...)
		return priv, pub, false, nil
	}
	passphrase, err := randomHexBytes(32)
	if err != nil {
		return nil, nil, false, err
	}
	defer clear(passphrase)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, false, err
	}

	armored, err := signer.EncryptEd25519KeystoreArmor(priv, passphrase)
	if err != nil {
		clear(priv)
		return nil, nil, false, err
	}
	if err := writeAtomic0600(pwPath, append([]byte(nil), passphrase...)); err != nil {
		clear(priv)
		return nil, nil, false, err
	}
	if err := writeAtomic0600(ksPath, armored); err != nil {
		clear(priv)
		return nil, nil, false, err
	}
	return priv, pub, true, nil
}

func ensureHexKeyFile(path string, numBytes int) (bool, error) {
	ok, err := fileExistsRegularNoSymlink(path)
	if err != nil {
		return false, err
	}
	if ok {
		return false, nil
	}
	hexBytes, err := randomHexBytes(numBytes)
	if err != nil {
		return false, err
	}
	defer clear(hexBytes)
	return true, writeAtomic0600(path, append(hexBytes, '\n'))
}

func sealDirectoryToHardware(keyDir, sealPath string, sealer SealingKeyDeriver) error {
	if err := config.VerifyNoSymlinksInTree("tee.key_dir", keyDir); err != nil {
		return err
	}
	hwKey, err := sealer.DeriveSealingKey(DefaultSealingFieldSelect)
	if err != nil {
		return err
	}
	defer clear(hwKey[:])

	aeadKey := deriveDomainAESKey(hwKey)
	defer clear(aeadKey[:])

	bundle := sealedKeyBundle{Files: make(map[string][]byte)}
	err = filepath.WalkDir(keyDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symbolic link %q inside tee.key_dir is forbidden", path)
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(keyDir, path)
		if err != nil || rel == publicIdentityFile {
			return err
		}
		raw, err := readRegularSecretFile(path)
		if err != nil {
			return err
		}
		bundle.Files[filepath.ToSlash(rel)] = raw
		return nil
	})
	if err != nil {
		return err
	}

	plain, err := json.Marshal(bundle)
	if err != nil {
		return err
	}
	defer clear(plain)

	block, err := aes.NewCipher(aeadKey[:])
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	sealed := gcm.Seal(nonce, nonce, plain, []byte(sealedBundleMagicAAD))
	if err := os.MkdirAll(filepath.Dir(sealPath), 0o700); err != nil {
		return err
	}
	return writeAtomic0600(sealPath, sealed)
}

func unsealDirectoryFromHardware(sealPath, keyDir string, sealer SealingKeyDeriver) error {
	sealed, err := readBoundedRegularFile(sealPath, MaxSealedBundleBytes)
	if err != nil {
		return err
	}
	hwKey, err := sealer.DeriveSealingKey(DefaultSealingFieldSelect)
	if err != nil {
		return err
	}
	defer clear(hwKey[:])

	aeadKey := deriveDomainAESKey(hwKey)
	defer clear(aeadKey[:])

	block, err := aes.NewCipher(aeadKey[:])
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	if len(sealed) < gcm.NonceSize()+gcm.Overhead() {
		return errors.New("sealed key bundle truncated")
	}
	plain, err := gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], []byte(sealedBundleMagicAAD))
	if err != nil {
		return fmt.Errorf("decrypt hardware-sealed key bundle (sealed by another image, VM or CPU): %w", err)
	}
	defer clear(plain)

	var bundle sealedKeyBundle
	if err := json.Unmarshal(plain, &bundle); err != nil {
		return err
	}
	if len(bundle.Files) > MaxSealedBundleFiles {
		return fmt.Errorf("sealed key bundle contains %d files, exceeding %d-file limit", len(bundle.Files), MaxSealedBundleFiles)
	}
	var totalBytes int64
	for rel, content := range bundle.Files {
		totalBytes += int64(len(content))
		if totalBytes > MaxSealedBundleBytes {
			return fmt.Errorf("unsealed key bundle content exceeds %d-byte limit", MaxSealedBundleBytes)
		}
		cleanRel := filepath.Clean(filepath.FromSlash(rel))
		if cleanRel == "." || strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
			return fmt.Errorf("invalid relative path %q in sealed key bundle", rel)
		}
		dst := filepath.Join(keyDir, cleanRel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := writeAtomic0600(dst, content); err != nil {
			return err
		}
	}
	return nil
}

func deriveDomainAESKey(hwKey [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(sealedBundleMagicAAD))
	h.Write([]byte{0})
	h.Write(hwKey[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func randomHexBytes(numBytes int) ([]byte, error) {
	raw := make([]byte, numBytes)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, err
	}
	defer clear(raw)
	out := make([]byte, hex.EncodedLen(numBytes))
	hex.Encode(out, raw)
	return out, nil
}

func writeAtomic0600(path string, content []byte) error {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to write secret to symbolic link %q", path)
	}
	parentDir := filepath.Dir(path)
	if err := os.MkdirAll(parentDir, 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if info, err := os.Lstat(tmp); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write secret to symbolic link %q", tmp)
		}
		if rmErr := os.Remove(tmp); rmErr != nil && !errors.Is(rmErr, fs.ErrNotExist) {
			return fmt.Errorf("remove stale temporary file %q: %w", tmp, rmErr)
		}
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := f.Write(content); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncParentDirectory(parentDir)
}

func syncParentDirectory(dir string) error {
	df, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func readRegularSecretFile(path string) ([]byte, error) {
	return readBoundedRegularFile(path, maxSecretFileBytes)
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	clean := strings.TrimSpace(path)
	info, err := os.Lstat(clean)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("secret file %q must not be a symbolic link", clean)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("secret file %q is not a regular file", clean)
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("file %q size %d exceeds %d-byte limit", clean, info.Size(), maxBytes)
	}
	f, err := os.Open(clean)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fdInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fdInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("opened file %q is not a regular file", clean)
	}
	if maxBytes > 0 && fdInfo.Size() > maxBytes {
		return nil, fmt.Errorf("file %q size %d exceeds %d-byte limit", clean, fdInfo.Size(), maxBytes)
	}
	if maxBytes <= 0 {
		return io.ReadAll(f)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		clear(data)
		return nil, fmt.Errorf("file %q size exceeds %d-byte limit", clean, maxBytes)
	}
	return data, nil
}

func readTrimmedSecretFile(path string) ([]byte, error) {
	raw, err := readRegularSecretFile(path)
	if err != nil {
		return nil, err
	}
	return []byte(strings.TrimRight(string(raw), "\r\n")), nil
}

func fileExistsRegularNoSymlink(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("secret file %q must not be a symbolic link", path)
	}
	return info.Mode().IsRegular(), nil
}

// WritePublicIdentitySummaryFile atomically writes public_identity.json with 0600 permissions.
func WritePublicIdentitySummaryFile(path string, summary *PublicIdentitySummary) error {
	if summary == nil {
		return nil
	}
	pubJSON, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic0600(path, append(pubJSON, '\n'))
}

// ResolveExistingKeyPaths resolves (and if needed hardware-unseals) in-TEE generated key files inside
// cfg.TEE.EffectiveKeyDir() into cfg.Identity and cfg.Ingress.TLS for CLI subcommands such as
// `nexus tee pubkeys` and `nexus builder register*`.
func ResolveExistingKeyPaths(cfg *config.Config, log *slog.Logger, sealer SealingKeyDeriver, mountsFile string) (bool, string, error) {
	return ResolveExistingKeyPathsWithOptions(cfg, log, sealer, config.ProtectedMountOptions{MountsFile: mountsFile})
}

// ResolveExistingKeyPathsWithOptions runs ResolveExistingKeyPaths with custom mount/sysfs options.
func ResolveExistingKeyPathsWithOptions(
	cfg *config.Config,
	log *slog.Logger,
	sealer SealingKeyDeriver,
	mountOpts config.ProtectedMountOptions,
) (bool, string, error) {
	if cfg == nil || !cfg.TEE.Enabled {
		return false, "", nil
	}
	if log == nil {
		log = slog.Default()
	}
	if err := cfg.TEE.Validate(); err != nil {
		return false, "", err
	}
	mountSummary, err := VerifyProtectedStorageMountsWithOptions(*cfg, mountOpts)
	if err != nil {
		return false, "", err
	}

	keyDir := cfg.TEE.EffectiveKeyDir()
	if info, statErr := os.Lstat(keyDir); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return false, "", fmt.Errorf("tee.key_dir %q must be a real directory, not a symbolic link", keyDir)
		}
		if err := config.VerifyNoSymlinksInTree("tee.key_dir", keyDir); err != nil {
			return false, "", err
		}
	} else if !errors.Is(statErr, fs.ErrNotExist) {
		return false, "", statErr
	}

	svcKSPath := filepath.Join(keyDir, "service.keystore")
	svcPWPath := filepath.Join(keyDir, "service.pass")
	svcExists, err := fileExistsRegularNoSymlink(svcKSPath)
	if err != nil {
		return false, "", err
	}

	sealPath := strings.TrimSpace(cfg.TEE.SealFile)
	hardwareSealed := false
	if sealPath != "" {
		if info, sErr := os.Lstat(sealPath); sErr == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return false, "", fmt.Errorf("tee.seal_file %q must be a regular file, not a symbolic link", sealPath)
			}
			hardwareSealed = true
			if !svcExists && strings.TrimSpace(cfg.Identity.ServiceKeystoreFile) == "" {
				if sealer == nil {
					_, hwSealer, pErr := NewHardwareProvider(cfg.TEE)
					if pErr != nil {
						return false, "", fmt.Errorf("unseal tee.seal_file %q: %w", sealPath, pErr)
					}
					if hwSealer == nil {
						return false, "", fmt.Errorf("tee.seal_file %q requires /dev/sev-guest SealingKeyDeriver", sealPath)
					}
					sealer = hwSealer
				}
				if err := os.MkdirAll(keyDir, 0o700); err != nil {
					return false, "", err
				}
				if err := clearDirectoryChildren(keyDir); err != nil {
					return false, "", err
				}
				if err := unsealDirectoryFromHardware(sealPath, keyDir, sealer); err != nil {
					return false, "", fmt.Errorf("tee hardware unseal %q: %w", sealPath, err)
				}
				svcExists = true
			}
		} else if !errors.Is(sErr, fs.ErrNotExist) {
			return false, "", sErr
		}
	}

	if strings.TrimSpace(cfg.Identity.KeystoreFile) == "" &&
		strings.TrimSpace(cfg.Identity.PrivateKeyFile) == "" &&
		strings.TrimSpace(cfg.Identity.PrivateKey) == "" &&
		strings.TrimSpace(cfg.Identity.PrivateKeyHex) == "" {
		accKS := filepath.Join(keyDir, "account.keystore")
		accPW := filepath.Join(keyDir, "account.pass")
		ksOK, kErr := fileExistsRegularNoSymlink(accKS)
		pwOK, pErr := fileExistsRegularNoSymlink(accPW)
		if kErr != nil || pErr != nil {
			return false, "", fmt.Errorf("inspect tee account keystore: %v / %v", kErr, pErr)
		}
		if ksOK && pwOK {
			cfg.Identity.KeystoreFile = accKS
			cfg.Identity.KeystorePasswordFile = accPW
		}
	}

	if strings.TrimSpace(cfg.Identity.ServiceKeystoreFile) == "" {
		pwOK, pErr := fileExistsRegularNoSymlink(svcPWPath)
		if pErr != nil {
			return false, "", pErr
		}
		if svcExists && pwOK {
			cfg.Identity.ServiceKeystoreFile = svcKSPath
			cfg.Identity.ServiceKeystorePasswordFile = svcPWPath
		}
	}
	if strings.TrimSpace(cfg.Identity.ServiceKeystoreFile) == "" {
		return false, "", fmt.Errorf("tee service key not initialized in %q; run `nexus tee bootstrap` first", keyDir)
	}

	if strings.TrimSpace(cfg.Identity.NextServiceKeystoreFile) == "" {
		nextKS := filepath.Join(keyDir, "next_service.keystore")
		nextPW := filepath.Join(keyDir, "next_service.pass")
		ksOK, kErr := fileExistsRegularNoSymlink(nextKS)
		pwOK, pErr := fileExistsRegularNoSymlink(nextPW)
		if kErr == nil && pErr == nil && ksOK && pwOK {
			cfg.Identity.NextServiceKeystoreFile = nextKS
			cfg.Identity.NextServiceKeystorePasswordFile = nextPW
		}
	}

	if len(cfg.Identity.VRFKeyFiles) == 0 {
		vrfKS := filepath.Join(keyDir, "vrf.keystore")
		vrfPW := filepath.Join(keyDir, "vrf.pass")
		ksOK, kErr := fileExistsRegularNoSymlink(vrfKS)
		pwOK, pErr := fileExistsRegularNoSymlink(vrfPW)
		if kErr == nil && pErr == nil && ksOK && pwOK {
			cfg.Identity.VRFKeyFiles = []string{vrfKS}
			cfg.Identity.VRFKeyPasswordFile = vrfPW
		}
	}

	if strings.TrimSpace(cfg.Ingress.TLS.CertFile) == "" || strings.TrimSpace(cfg.Ingress.TLS.KeyFile) == "" {
		certPath := filepath.Join(keyDir, "tls", "cert.pem")
		keyPath := filepath.Join(keyDir, "tls", "key.pem")
		cOK, cErr := fileExistsRegularNoSymlink(certPath)
		kOK, kErr := fileExistsRegularNoSymlink(keyPath)
		if cErr == nil && kErr == nil && cOK && kOK {
			cfg.Ingress.TLS.Enabled = true
			cfg.Ingress.TLS.CertFile = certPath
			cfg.Ingress.TLS.KeyFile = keyPath
		}
	}

	mountSummary, err = VerifyProtectedStorageMountsWithOptions(*cfg, mountOpts)
	if err != nil {
		return false, "", err
	}
	return hardwareSealed, mountSummary, nil
}

// PopulateSummaryProofs signs in-TEE proofs-of-possession (TRUEOPEN_SERVICE_REGISTRATION_V1,
// TRUEOPEN_SERVICE_KEY_ROTATION_V1, and TRUEOPEN_VRF_KEY_POP_V1) and populates unsigned transaction
// payload summaries so an external cold operator wallet can register or rotate the Builder on chain.
func PopulateSummaryProofs(
	cfg config.Config,
	summary *PublicIdentitySummary,
	serviceSG, nextServiceSG signer.Signer,
	vrfPriv ed25519.PrivateKey,
	nonces RegistrationProofNonces,
	endpoints []PublicServiceEndpoint,
) error {
	if summary == nil {
		return nil
	}
	builderAddr := strings.TrimSpace(summary.BuilderAddress)
	if builderAddr == "" {
		return nil
	}
	authorityChainID := strings.TrimSpace(cfg.Chain.ChainID)
	if authority, err := cfg.BuilderAuthority(); err == nil && strings.TrimSpace(authority.Chain.ChainID) != "" {
		authorityChainID = strings.TrimSpace(authority.Chain.ChainID)
	}
	if authorityChainID == "" {
		return nil
	}
	summary.AuthorityChainID = authorityChainID
	if len(endpoints) == 0 {
		endpoints = derivePublicEndpoints(cfg.Identity, summary.TLSPubKeyHash)
	}

	svcNonce := nonces.ServiceNonce
	if svcNonce == 0 {
		svcNonce = 1
	}
	nextSvcNonce := nonces.NextServiceNonce
	if nextSvcNonce == 0 {
		nextSvcNonce = svcNonce + 1
	}
	vrfNonce := nonces.VRFNonce
	if vrfNonce == 0 {
		vrfNonce = 1
	}

	if serviceSG != nil {
		svcPub := serviceSG.PubKeyCompressed()
		regDigest, err := nodecontract.ServiceRegistrationBytes(
			authorityChainID,
			sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER,
			builderAddr,
			svcPub,
			svcNonce,
		)
		if err != nil {
			return fmt.Errorf("build service registration digest: %w", err)
		}
		var d [32]byte
		copy(d[:], regDigest)
		proofBytes, err := serviceSG.SignDigest(d)
		if err != nil {
			return fmt.Errorf("sign service key proof: %w", err)
		}
		proofHex := hex.EncodeToString(proofBytes)
		summary.ServiceAuthorizationNonce = svcNonce
		summary.ServiceKeyProofHex = proofHex
		summary.RegisterBuilderPayload = &RegisterBuilderPublicPayload{
			TypeURL:                   "/hub.v1.MsgRegisterBuilder",
			AuthorityChainID:          authorityChainID,
			BuilderOperatorAddress:    builderAddr,
			ServiceAuthorizationNonce: svcNonce,
			ServicePubKeyHex:          hex.EncodeToString(svcPub),
			ServicePubKeyBase64:       base64.StdEncoding.EncodeToString(svcPub),
			ServiceKeyProofHex:        proofHex,
			ServiceKeyProofBase64:     base64.StdEncoding.EncodeToString(proofBytes),
			Endpoints:                 endpoints,
		}

		// When --query-nonces observes that the Builder operator is already registered on chain with
		// a different service key (e.g. CVM migrated to a new physical host), also compute the
		// MsgRotateServiceKey proof rotating from OnChainCurrentServiceNonce -> +1 into serviceSG.
		if nonces.OnChainCurrentServiceNonce > 0 && !strings.EqualFold(nonces.OnChainServicePubKeyHex, summary.ServicePubKeyHex) {
			targetNonce := nonces.OnChainCurrentServiceNonce + 1
			rotDigest, err := nodecontract.ServiceKeyRotationBytes(
				authorityChainID,
				sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER,
				builderAddr,
				svcPub,
				nonces.OnChainCurrentServiceNonce,
				targetNonce,
			)
			if err != nil {
				return fmt.Errorf("build service key migration rotation digest: %w", err)
			}
			var rd [32]byte
			copy(rd[:], rotDigest)
			rotProof, err := serviceSG.SignDigest(rd)
			if err != nil {
				return fmt.Errorf("sign service key migration rotation proof: %w", err)
			}
			rotHex := hex.EncodeToString(rotProof)
			summary.ServiceRotationProofHex = rotHex
			summary.RotateServiceKeyPayload = &RotateServiceKeyPublicPayload{
				TypeURL:                                  "/hub.v1.MsgRotateServiceKey",
				AuthorityChainID:                         authorityChainID,
				ParticipantType:                          "PARTICIPANT_TYPE_BUILDER",
				OperatorAddress:                          builderAddr,
				ExpectedCurrentServiceAuthorizationNonce: nonces.OnChainCurrentServiceNonce,
				NextServiceAuthorizationNonce:            targetNonce,
				NewServicePubKeyHex:                      hex.EncodeToString(svcPub),
				NewServicePubKeyBase64:                   base64.StdEncoding.EncodeToString(svcPub),
				NewServiceKeyProofHex:                    rotHex,
				NewServiceKeyProofBase64:                 base64.StdEncoding.EncodeToString(rotProof),
			}
			if nonces.NextServiceNonce == 0 {
				nextSvcNonce = targetNonce + 1
			}
		}
	}

	if nextServiceSG != nil {
		nextPub := nextServiceSG.PubKeyCompressed()
		var nextProofBytes []byte
		if nextSvcNonce >= 2 {
			prevNonce := nextSvcNonce - 1
			rotDigest, err := nodecontract.ServiceKeyRotationBytes(
				authorityChainID,
				sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER,
				builderAddr,
				nextPub,
				prevNonce,
				nextSvcNonce,
			)
			if err != nil {
				return fmt.Errorf("build next_service rotation digest: %w", err)
			}
			var rd [32]byte
			copy(rd[:], rotDigest)
			nextProofBytes, err = nextServiceSG.SignDigest(rd)
			if err != nil {
				return fmt.Errorf("sign next_service rotation proof: %w", err)
			}
			if summary.RotateServiceKeyPayload == nil {
				nextHex := hex.EncodeToString(nextProofBytes)
				summary.RotateServiceKeyPayload = &RotateServiceKeyPublicPayload{
					TypeURL:                                  "/hub.v1.MsgRotateServiceKey",
					AuthorityChainID:                         authorityChainID,
					ParticipantType:                          "PARTICIPANT_TYPE_BUILDER",
					OperatorAddress:                          builderAddr,
					ExpectedCurrentServiceAuthorizationNonce: prevNonce,
					NextServiceAuthorizationNonce:            nextSvcNonce,
					NewServicePubKeyHex:                      hex.EncodeToString(nextPub),
					NewServicePubKeyBase64:                   base64.StdEncoding.EncodeToString(nextPub),
					NewServiceKeyProofHex:                    nextHex,
					NewServiceKeyProofBase64:                 base64.StdEncoding.EncodeToString(nextProofBytes),
				}
			}
		} else {
			regDigest, err := nodecontract.ServiceRegistrationBytes(
				authorityChainID,
				sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER,
				builderAddr,
				nextPub,
				nextSvcNonce,
			)
			if err != nil {
				return fmt.Errorf("build next_service registration digest: %w", err)
			}
			var d [32]byte
			copy(d[:], regDigest)
			nextProofBytes, err = nextServiceSG.SignDigest(d)
			if err != nil {
				return fmt.Errorf("sign next_service proof: %w", err)
			}
		}
		summary.NextServiceAuthorizationNonce = nextSvcNonce
		summary.NextServiceKeyProofHex = hex.EncodeToString(nextProofBytes)
	}

	if len(vrfPriv) == ed25519.PrivateKeySize {
		vrfPub := vrfPriv.Public().(ed25519.PublicKey)
		vrfPoP, err := dispatchdraw.ProveVRFKeyPossession(vrfPriv, authorityChainID, builderAddr, vrfNonce)
		if err != nil {
			return fmt.Errorf("prove VRF key possession: %w", err)
		}
		vrfPoPHex := hex.EncodeToString(vrfPoP)
		summary.VRFAuthorizationNonce = vrfNonce
		summary.VRFKeyPoPHex = vrfPoPHex
		summary.RegisterVRFKeyPayload = &RegisterVRFKeyPublicPayload{
			TypeURL:               "/hub.v1.MsgRegisterVrfKey",
			AuthorityChainID:      authorityChainID,
			ParticipantType:       "PARTICIPANT_TYPE_BUILDER",
			OperatorAddress:       builderAddr,
			VRFAuthorizationNonce: vrfNonce,
			VRFPubKeyHex:          hex.EncodeToString(vrfPub),
			VRFPubKeyBase64:       base64.StdEncoding.EncodeToString(vrfPub),
			VRFKeyPoPHex:          vrfPoPHex,
			VRFKeyPoPBase64:       base64.StdEncoding.EncodeToString(vrfPoP),
		}
	}
	return nil
}

func derivePublicEndpoints(identityCfg config.IdentityConfig, tlsPubKeyHash string) []PublicServiceEndpoint {
	tlsHash := strings.TrimSpace(tlsPubKeyHash)
	var raw []nodecontract.ServiceEndpoint
	if len(identityCfg.ServiceEndpoints) > 0 {
		for _, entry := range identityCfg.ServiceEndpoints {
			kind, err := nodecontract.ParseServiceEndpointKind(entry.Kind)
			if err != nil {
				return nil
			}
			pv := strings.TrimSpace(entry.ProtocolVersion)
			if pv == "" {
				pv = "v1"
			}
			uri := strings.TrimSpace(entry.URI)
			h := strings.TrimSpace(entry.TLSPubKeyHash)
			if h == "" && tlsHash != "" {
				if u, uErr := url.Parse(uri); uErr == nil && (strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "grpcs")) {
					h = tlsHash
				}
			}
			raw = append(raw, nodecontract.ServiceEndpoint{Kind: kind, URI: uri, ProtocolVersion: pv, TLSPubKeyHash: h})
		}
	} else if trimmed := strings.TrimRight(strings.TrimSpace(identityCfg.PublicEndpoint), "/"); trimmed != "" {
		raw = []nodecontract.ServiceEndpoint{
			{Kind: hubv1.ServiceEndpointKind_SERVICE_ENDPOINT_KIND_NEXUS_GRPC, URI: trimmed, ProtocolVersion: "v1", TLSPubKeyHash: tlsHash},
			{Kind: hubv1.ServiceEndpointKind_SERVICE_ENDPOINT_KIND_OBJECT_GATEWAY_HTTPS, URI: trimmed, ProtocolVersion: "v1", TLSPubKeyHash: tlsHash},
			{Kind: hubv1.ServiceEndpointKind_SERVICE_ENDPOINT_KIND_HEALTH_HTTPS, URI: trimmed + "/healthz", ProtocolVersion: "v1", TLSPubKeyHash: tlsHash},
		}
	} else {
		return nil
	}
	canonical, err := nodecontract.CanonicalServiceEndpoints(raw, nodecontract.DefaultServiceEndpointLimits())
	if err != nil {
		return nil
	}
	out := make([]PublicServiceEndpoint, 0, len(canonical))
	for _, ep := range canonical {
		out = append(out, PublicServiceEndpoint{
			Kind:            ep.Kind.String(),
			URI:             ep.URI,
			ProtocolVersion: ep.ProtocolVersion,
			TLSPubKeyHash:   ep.TLSPubKeyHash,
		})
	}
	return out
}
