package tee

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/ingresstls"
	"github.com/TrueOpen/nexus/internal/signer"
)

const (
	sealedBundleMagicAAD = "TRUEOPEN_SEV_SNP_SEALED_KEYS_V1"
	publicIdentityFile   = "public_identity.json"
)

// PublicIdentitySummary records only public keys and addresses generated inside the TEE so an
// operator can register the Builder on-chain without ever accessing private keys.
type PublicIdentitySummary struct {
	ChainID               string `json:"chain_id"`
	BuilderAddress        string `json:"builder_address,omitempty"`
	AccountPubKeyHex      string `json:"account_pubkey_hex,omitempty"`
	ServiceAddress        string `json:"service_address"`
	ServicePubKeyHex      string `json:"service_pubkey_hex"`
	NextServiceAddress    string `json:"next_service_address,omitempty"`
	NextServicePubKeyHex  string `json:"next_service_pubkey_hex,omitempty"`
	VRFPubKeyHex          string `json:"vrf_pubkey_hex"`
	TLSPubKeyHash         string `json:"tls_pubkey_hash"`
	HardwareSealedBundle  bool   `json:"hardware_sealed_bundle"`
	ProtectedMountSummary string `json:"protected_mount_summary"`
}

type sealedKeyBundle struct {
	Files map[string][]byte `json:"files"`
}

// Bootstrap hardens the process environment, verifies that every plaintext-bearing directory sits
// on ramfs/tmpfs or a dm-crypt (/dev/mapper/*) encrypted volume, and auto-generates/unseals keys
// inside the TEE when configured.
func Bootstrap(cfg *config.Config, log *slog.Logger, sealer SealingKeyDeriver, mountsFile string) (*PublicIdentitySummary, error) {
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

	// Verify all plaintext/key storage roots reside on ramfs, tmpfs, or dm-crypt (/dev/mapper/*)
	// BEFORE creating or unsealing any key material.
	mountSummary, err := VerifyProtectedStorageMounts(*cfg, mountsFile)
	if err != nil {
		return nil, err
	}
	log.Info("tee protected storage verified", "mounts", mountSummary)

	if !cfg.TEE.AutoGenerateKeys {
		if err := cfg.ValidateTEE(); err != nil {
			return nil, err
		}
		return &PublicIdentitySummary{
			ChainID:               cfg.Chain.ChainID,
			BuilderAddress:        cfg.Identity.BuilderAddress,
			ProtectedMountSummary: mountSummary,
		}, nil
	}

	summary, err := bootstrapKeys(cfg, log, sealer)
	if err != nil {
		return nil, err
	}
	// Run full production + TEE security validation after auto-generated key paths (such as
	// diffusion.lora_store.master_key_file and ingress TLS files) are populated.
	if err := cfg.ValidateTEE(); err != nil {
		return nil, err
	}
	summary.ProtectedMountSummary = mountSummary
	return summary, nil
}

// VerifyProtectedStorageMounts checks /proc/mounts (or mountsFile in tests) to ensure every
// directory where Nexus writes user data or key material is backed by ramfs, tmpfs, or dm-crypt.
func VerifyProtectedStorageMounts(cfg config.Config, mountsFile string) (string, error) {
	if mountsFile == "" {
		mountsFile = "/proc/mounts"
	}
	targets := []struct {
		label       string
		path        string
		strictRAMFS bool
	}{
		{"data_dir", cfg.DataDir, false},
		{"tee.key_dir", cfg.TEE.EffectiveKeyDir(), false},
		{"tee.cache_dir", cfg.TEE.EffectiveCacheDir(), false},
	}
	if cfg.AuditMaterial.Enabled {
		keyDir := strings.TrimSpace(cfg.AuditMaterial.KeyDir)
		if keyDir == "" {
			keyDir = "/mnt/trueopen-ramfs/nexus-keystore"
		}
		targets = append(targets, struct {
			label       string
			path        string
			strictRAMFS bool
		}{"audit_material.key_dir", keyDir, true})
	}
	if loraDir := strings.TrimSpace(cfg.Diffusion.LoraStore.Dir); loraDir != "" {
		targets = append(targets, struct {
			label       string
			path        string
			strictRAMFS bool
		}{"diffusion.lora_store.dir", loraDir, false})
	}

	var verified []string
	for _, t := range targets {
		abs, err := filepath.Abs(t.path)
		if err != nil {
			return "", fmt.Errorf("tee storage check (%s): resolve %q: %w", t.label, t.path, err)
		}
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return "", fmt.Errorf("tee storage check (%s): mkdir %q: %w", t.label, abs, err)
		}
		realPath, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return "", fmt.Errorf("tee storage check (%s): eval symlinks %q: %w", t.label, abs, err)
		}
		dev, fstype, err := lookupMount(mountsFile, realPath)
		if err != nil {
			return "", fmt.Errorf("tee storage check (%s=%s): %w", t.label, realPath, err)
		}
		if t.strictRAMFS {
			if fstype != "ramfs" {
				return "", fmt.Errorf("tee storage gate: %s (%s) is on fstype=%q (dev=%s), must be ramfs",
					t.label, realPath, fstype, dev)
			}
		} else if !isProtectedMount(dev, fstype) {
			return "", fmt.Errorf("tee storage gate: %s (%s) is on unprotected host disk (fstype=%q dev=%s); mount tmpfs, ramfs, or ephemeral-key dm-crypt (/dev/mapper/*)",
				t.label, realPath, fstype, dev)
		}
		verified = append(verified, fmt.Sprintf("%s=%s(%s)", t.label, fstype, dev))
	}
	return strings.Join(verified, ", "), nil
}

func isProtectedMount(device, fstype string) bool {
	switch fstype {
	case "ramfs", "tmpfs":
		return true
	}
	// Ephemeral or hardware-sealed LUKS2 / dm-crypt block device inside the guest.
	if strings.HasPrefix(device, "/dev/mapper/") || strings.HasPrefix(device, "/dev/dm-") {
		return true
	}
	return false
}

func lookupMount(mountsFile, targetPath string) (device, fstype string, err error) {
	f, err := os.Open(mountsFile)
	if err != nil {
		return "", "", fmt.Errorf("open mount table %s: %w", mountsFile, err)
	}
	defer func() { _ = f.Close() }()

	bestMount := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		mp := unescapeMountPath(fields[1])
		if pathWithinMount(targetPath, mp) && len(mp) >= len(bestMount) {
			bestMount = mp
			device = fields[0]
			fstype = fields[2]
		}
	}
	if err := sc.Err(); err != nil {
		return "", "", fmt.Errorf("read mount table %s: %w", mountsFile, err)
	}
	if bestMount == "" {
		return "", "", fmt.Errorf("no matching mount entry in %s for %s", mountsFile, targetPath)
	}
	return device, fstype, nil
}

func pathWithinMount(path, mount string) bool {
	if mount == "/" {
		return strings.HasPrefix(path, "/")
	}
	mount = strings.TrimRight(mount, "/")
	return path == mount || strings.HasPrefix(path, mount+"/")
}

func unescapeMountPath(s string) string {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return r.Replace(s)
}

func bootstrapKeys(cfg *config.Config, log *slog.Logger, sealer SealingKeyDeriver) (*PublicIdentitySummary, error) {
	keyDir := cfg.TEE.EffectiveKeyDir()
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("tee key bootstrap: mkdir %s: %w", keyDir, err)
	}
	if err := os.Chmod(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("tee key bootstrap: chmod %s: %w", keyDir, err)
	}

	sealPath := strings.TrimSpace(cfg.TEE.SealFile)
	unsealedFromHardware := false
	if sealPath != "" {
		if _, statErr := os.Stat(sealPath); statErr == nil {
			if sealer == nil {
				return nil, fmt.Errorf("tee.seal_file %q exists but no SEV-SNP hardware SealingKeyDeriver is available", sealPath)
			}
			if err := unsealDirectoryFromHardware(sealPath, keyDir, sealer); err != nil {
				return nil, fmt.Errorf("tee hardware unseal %q: %w", sealPath, err)
			}
			unsealedFromHardware = true
			log.Info("tee keys unsealed from hardware-derived SEV-SNP key into protected memory", "seal_file", sealPath)
		} else if !errors.Is(statErr, fs.ErrNotExist) {
			return nil, fmt.Errorf("stat tee.seal_file %q: %w", sealPath, statErr)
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
		serviceSG, err = signer.LoadKeystoreFile(cfg.Identity.ServiceKeystoreFile, pw, prefix)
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
		nextServiceSG, err = signer.LoadKeystoreFile(cfg.Identity.NextServiceKeystoreFile, pw, prefix)
		if err != nil {
			return nil, err
		}
	}

	// 3. Builder Direct-Dispatch Ed25519 VRF Key.
	var vrfPub ed25519.PublicKey
	if len(cfg.Identity.VRFKeyFiles) == 0 {
		vrfPath := filepath.Join(keyDir, "vrf.keystore")
		vrfPwPath := filepath.Join(keyDir, "vrf.pass")
		pub, created, err := ensureEd25519VRFKeystore(vrfPath, vrfPwPath)
		if err != nil {
			return nil, fmt.Errorf("tee VRF key bootstrap: %w", err)
		}
		createdNewMaterial = createdNewMaterial || created
		vrfPub = pub
		cfg.Identity.VRFKeyFiles = []string{vrfPath}
		cfg.Identity.VRFKeyPasswordFile = vrfPwPath
	} else {
		pw, err := readTrimmedSecretFile(cfg.Identity.VRFKeyPasswordFile)
		if err != nil {
			return nil, err
		}
		armored, err := os.ReadFile(cfg.Identity.VRFKeyFiles[len(cfg.Identity.VRFKeyFiles)-1])
		if err != nil {
			return nil, err
		}
		priv, err := signer.LoadEd25519KeystoreArmor(armored, pw)
		if err != nil {
			return nil, err
		}
		vrfPub = append(ed25519.PublicKey(nil), priv.Public().(ed25519.PublicKey)...)
		clear(priv)
	}

	// 4. Self-Terminated Ingress TLS ECDSA P-256 Certificate & Private Key inside KeyDir.
	targetCert := strings.TrimSpace(cfg.Ingress.TLS.CertFile)
	targetKey := strings.TrimSpace(cfg.Ingress.TLS.KeyFile)
	if targetCert == "" && targetKey == "" {
		targetCert = filepath.Join(keyDir, "tls", "cert.pem")
		targetKey = filepath.Join(keyDir, "tls", "key.pem")
	}
	var tlsMat ingresstls.Material
	if _, statErr := os.Stat(targetCert); errors.Is(statErr, fs.ErrNotExist) {
		// ingresstls.LoadOrCreate generates <baseDir>/tls/{cert.pem,key.pem} when CertFile is empty.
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
			certBytes, cErr := os.ReadFile(filepath.Join(genStageDir, "tls", "cert.pem"))
			keyBytes, kErr := os.ReadFile(filepath.Join(genStageDir, "tls", "key.pem"))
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
	} else {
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

	// 6. Hardware-seal the key bundle if seal_file is configured and new material was generated.
	hardwareSealed := unsealedFromHardware
	if sealPath != "" && createdNewMaterial {
		if sealer == nil {
			return nil, fmt.Errorf("tee.seal_file %q configured but no SEV-SNP hardware SealingKeyDeriver is available", sealPath)
		}
		if err := sealDirectoryToHardware(keyDir, sealPath, sealer); err != nil {
			return nil, fmt.Errorf("tee hardware seal %q: %w", sealPath, err)
		}
		hardwareSealed = true
		log.Info("tee keys hardware-sealed via SEV-SNP SNP_GET_DERIVED_KEY", "seal_file", sealPath)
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

	pubJSON, err := json.MarshalIndent(summary, "", "  ")
	if err == nil {
		_ = os.WriteFile(filepath.Join(keyDir, publicIdentityFile), append(pubJSON, '\n'), 0o600)
	}
	log.Info("tee in-enclave identity ready (public material only)",
		"builder_address", summary.BuilderAddress,
		"service_address", summary.ServiceAddress,
		"service_pubkey", summary.ServicePubKeyHex,
		"vrf_pubkey", summary.VRFPubKeyHex,
		"tls_pubkey_hash", summary.TLSPubKeyHash,
		"hardware_sealed", summary.HardwareSealedBundle)
	return summary, nil
}

// WipeDirectorySecurely overwrites regular files with zeros before removing dir (used on chain reset
// in TEE mode so reset archives never linger on storage).
func WipeDirectorySecurely(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return nil
	}
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
			return nil
		}
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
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
			if wErr != nil || n == 0 {
				break
			}
			rem -= int64(n)
		}
		_ = f.Sync()
		_ = f.Close()
		return nil
	})
	return os.RemoveAll(dir)
}

func ensureSecp256k1Keystore(ksPath, pwPath, prefix string) (signer.Signer, bool, error) {
	if fileExistsRegular(ksPath) && fileExistsRegular(pwPath) {
		pw, err := readTrimmedSecretFile(pwPath)
		if err != nil {
			return nil, false, err
		}
		sg, err := signer.LoadKeystoreFile(ksPath, pw, prefix)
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

func ensureEd25519VRFKeystore(ksPath, pwPath string) (ed25519.PublicKey, bool, error) {
	if fileExistsRegular(ksPath) && fileExistsRegular(pwPath) {
		pw, err := readTrimmedSecretFile(pwPath)
		if err != nil {
			return nil, false, err
		}
		armored, err := os.ReadFile(ksPath)
		if err != nil {
			return nil, false, err
		}
		priv, err := signer.LoadEd25519KeystoreArmor(armored, pw)
		if err != nil {
			return nil, false, err
		}
		pub := append(ed25519.PublicKey(nil), priv.Public().(ed25519.PublicKey)...)
		clear(priv)
		return pub, false, nil
	}
	passphrase, err := randomHexBytes(32)
	if err != nil {
		return nil, false, err
	}
	defer clear(passphrase)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, err
	}
	defer clear(priv)

	armored, err := signer.EncryptEd25519KeystoreArmor(priv, passphrase)
	if err != nil {
		return nil, false, err
	}
	if err := writeAtomic0600(pwPath, append([]byte(nil), passphrase...)); err != nil {
		return nil, false, err
	}
	if err := writeAtomic0600(ksPath, armored); err != nil {
		return nil, false, err
	}
	return pub, true, nil
}

func ensureHexKeyFile(path string, numBytes int) (bool, error) {
	if fileExistsRegular(path) {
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
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(keyDir, path)
		if err != nil || rel == publicIdentityFile {
			return err
		}
		raw, err := os.ReadFile(path)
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
	sealed, err := os.ReadFile(sealPath)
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
		return fmt.Errorf("decrypt hardware-sealed key bundle (measurement/policy or CPU mismatch): %w", err)
	}
	defer clear(plain)

	var bundle sealedKeyBundle
	if err := json.Unmarshal(plain, &bundle); err != nil {
		return err
	}
	for rel, content := range bundle.Files {
		cleanRel := filepath.Clean(filepath.FromSlash(rel))
		if strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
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
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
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
	return os.Rename(tmp, path)
}

func readTrimmedSecretFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(strings.TrimSpace(path))
	if err != nil {
		return nil, err
	}
	return []byte(strings.TrimRight(string(raw), "\r\n")), nil
}

func fileExistsRegular(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}
