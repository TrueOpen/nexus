package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const DefaultFile = "nexus.yaml"

// LoadFile applies defaults, an optional YAML file, then environment overrides.
func LoadFile(path string) (Config, error) {
	cfg := defaults()
	if strings.TrimSpace(path) != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return Config{}, fmt.Errorf("read config %q: %w", path, err)
		}
		if err := decodeYAML(path, data, &cfg); err != nil {
			return Config{}, err
		}
		if err := resolveYAMLPaths(path, data, &cfg); err != nil {
			return Config{}, err
		}
	}
	applyEnv(&cfg)
	return cfg, nil
}

func decodeYAML(path string, data []byte, cfg *Config) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("decode config %q: %w", path, err)
	}

	var extra any
	err := decoder.Decode(&extra)
	switch {
	case errors.Is(err, io.EOF):
		return nil
	case err != nil:
		return fmt.Errorf("decode config %q: %w", path, err)
	default:
		return fmt.Errorf("decode config %q: multiple YAML documents are not supported", path)
	}
}

type yamlPathFields struct {
	DataDir *string `yaml:"data_dir"`
	Log     struct {
		File *string `yaml:"file"`
	} `yaml:"log"`
	Ingress struct {
		TLS struct {
			CertFile *string `yaml:"cert_file"`
			KeyFile  *string `yaml:"key_file"`
		} `yaml:"tls"`
	} `yaml:"ingress"`
	Identity struct {
		KeystoreFile                    *string   `yaml:"keystore_file"`
		KeystorePasswordFile            *string   `yaml:"keystore_password_file"`
		PrivateKeyFile                  *string   `yaml:"private_key_file"`
		ServiceKeystoreFile             *string   `yaml:"service_keystore_file"`
		ServiceKeystorePasswordFile     *string   `yaml:"service_keystore_password_file"`
		NextServiceKeystoreFile         *string   `yaml:"next_service_keystore_file"`
		NextServiceKeystorePasswordFile *string   `yaml:"next_service_keystore_password_file"`
		VRFKeyFiles                     *[]string `yaml:"vrf_key_files"`
		VRFKeyPasswordFile              *string   `yaml:"vrf_key_password_file"`
	} `yaml:"identity"`
	Diffusion struct {
		LoraStore struct {
			Dir             *string `yaml:"dir"`
			UploadTokenFile *string `yaml:"upload_token_file"`
			MasterKeyFile   *string `yaml:"master_key_file"`
		} `yaml:"lora_store"`
	} `yaml:"diffusion"`
	FastTrack struct {
		UpstreamAPIKeyFile *string `yaml:"upstream_api_key_file"`
		ClientAPIKeyFile   *string `yaml:"client_api_key_file"`
	} `yaml:"fast_track"`
	SubLease struct {
		PrivateKeyFile *string `yaml:"private_key_file"`
	} `yaml:"sublease"`
	BillingCheck struct {
		SpecDir    *string `yaml:"spec_dir"`
		HFHubCache *string `yaml:"hf_hub_cache"`
	} `yaml:"billing_check"`
	AuditMaterial struct {
		StoreDir   *string `yaml:"store_dir"`
		KeyDir     *string `yaml:"key_dir"`
		RunlogPath *string `yaml:"runlog_path"`
	} `yaml:"audit_material"`
	V1 struct {
		Material struct {
			DownloadProxy struct {
				TLSCertFile *string `yaml:"tls_cert_file"`
				TLSKeyFile  *string `yaml:"tls_key_file"`
			} `yaml:"download_proxy"`
		} `yaml:"material"`
	} `yaml:"v1"`
	TEE struct {
		DevicePath    *string `yaml:"device_path"`
		TSMPath       *string `yaml:"tsm_path"`
		KeyDir        *string `yaml:"key_dir"`
		CacheDir      *string `yaml:"cache_dir"`
		SealFile      *string `yaml:"seal_file"`
		VCEKCertFile  *string `yaml:"vcek_cert_file"`
		CertChainFile *string `yaml:"cert_chain_file"`
	} `yaml:"tee"`
}

func resolveYAMLPaths(path string, data []byte, cfg *Config) error {
	var fields yamlPathFields
	if err := yaml.Unmarshal(data, &fields); err != nil {
		return fmt.Errorf("decode config paths %q: %w", path, err)
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve config path %q: %w", path, err)
	}
	baseDir := filepath.Dir(absPath)
	if fields.DataDir != nil {
		cfg.DataDir = resolveRelativePath(baseDir, cfg.DataDir)
	}
	if fields.Log.File != nil {
		cfg.Log.File = resolveRelativePath(baseDir, cfg.Log.File)
	}
	if fields.Ingress.TLS.CertFile != nil {
		cfg.Ingress.TLS.CertFile = resolveRelativePath(baseDir, cfg.Ingress.TLS.CertFile)
	}
	if fields.Ingress.TLS.KeyFile != nil {
		cfg.Ingress.TLS.KeyFile = resolveRelativePath(baseDir, cfg.Ingress.TLS.KeyFile)
	}
	if fields.Identity.KeystoreFile != nil {
		cfg.Identity.KeystoreFile = resolveRelativePath(baseDir, cfg.Identity.KeystoreFile)
	}
	if fields.Identity.KeystorePasswordFile != nil {
		cfg.Identity.KeystorePasswordFile = resolveRelativePath(baseDir, cfg.Identity.KeystorePasswordFile)
	}
	if fields.Identity.PrivateKeyFile != nil {
		cfg.Identity.PrivateKeyFile = resolveRelativePath(baseDir, cfg.Identity.PrivateKeyFile)
	}
	if fields.Identity.ServiceKeystoreFile != nil {
		cfg.Identity.ServiceKeystoreFile = resolveRelativePath(baseDir, cfg.Identity.ServiceKeystoreFile)
	}
	if fields.Identity.ServiceKeystorePasswordFile != nil {
		cfg.Identity.ServiceKeystorePasswordFile = resolveRelativePath(baseDir, cfg.Identity.ServiceKeystorePasswordFile)
	}
	if fields.Identity.NextServiceKeystoreFile != nil {
		cfg.Identity.NextServiceKeystoreFile = resolveRelativePath(baseDir, cfg.Identity.NextServiceKeystoreFile)
	}
	if fields.Identity.NextServiceKeystorePasswordFile != nil {
		cfg.Identity.NextServiceKeystorePasswordFile = resolveRelativePath(baseDir, cfg.Identity.NextServiceKeystorePasswordFile)
	}
	if fields.Identity.VRFKeyFiles != nil {
		for i, f := range cfg.Identity.VRFKeyFiles {
			cfg.Identity.VRFKeyFiles[i] = resolveRelativePath(baseDir, f)
		}
	}
	if fields.Identity.VRFKeyPasswordFile != nil {
		cfg.Identity.VRFKeyPasswordFile = resolveRelativePath(baseDir, cfg.Identity.VRFKeyPasswordFile)
	}
	if fields.Diffusion.LoraStore.Dir != nil {
		cfg.Diffusion.LoraStore.Dir = resolveRelativePath(baseDir, cfg.Diffusion.LoraStore.Dir)
	}
	if fields.Diffusion.LoraStore.UploadTokenFile != nil {
		cfg.Diffusion.LoraStore.UploadTokenFile = resolveRelativePath(baseDir, cfg.Diffusion.LoraStore.UploadTokenFile)
	}
	if fields.Diffusion.LoraStore.MasterKeyFile != nil {
		cfg.Diffusion.LoraStore.MasterKeyFile = resolveRelativePath(baseDir, cfg.Diffusion.LoraStore.MasterKeyFile)
	}
	if fields.FastTrack.UpstreamAPIKeyFile != nil {
		cfg.FastTrack.UpstreamAPIKeyFile = resolveRelativePath(baseDir, cfg.FastTrack.UpstreamAPIKeyFile)
	}
	if fields.FastTrack.ClientAPIKeyFile != nil {
		cfg.FastTrack.ClientAPIKeyFile = resolveRelativePath(baseDir, cfg.FastTrack.ClientAPIKeyFile)
	}
	if fields.SubLease.PrivateKeyFile != nil {
		cfg.SubLease.PrivateKeyFile = resolveRelativePath(baseDir, cfg.SubLease.PrivateKeyFile)
	}
	if fields.BillingCheck.SpecDir != nil {
		cfg.BillingCheck.SpecDir = resolveRelativePath(baseDir, cfg.BillingCheck.SpecDir)
	}
	if fields.BillingCheck.HFHubCache != nil {
		cfg.BillingCheck.HFHubCache = resolveRelativePath(baseDir, cfg.BillingCheck.HFHubCache)
	}
	if fields.AuditMaterial.StoreDir != nil {
		cfg.AuditMaterial.StoreDir = resolveRelativePath(baseDir, cfg.AuditMaterial.StoreDir)
	}
	if fields.AuditMaterial.KeyDir != nil {
		cfg.AuditMaterial.KeyDir = resolveRelativePath(baseDir, cfg.AuditMaterial.KeyDir)
	}
	if fields.AuditMaterial.RunlogPath != nil {
		cfg.AuditMaterial.RunlogPath = resolveRelativePath(baseDir, cfg.AuditMaterial.RunlogPath)
	}
	if fields.V1.Material.DownloadProxy.TLSCertFile != nil {
		cfg.V1.Material.DownloadProxy.TLSCertFile = resolveRelativePath(baseDir, cfg.V1.Material.DownloadProxy.TLSCertFile)
	}
	if fields.V1.Material.DownloadProxy.TLSKeyFile != nil {
		cfg.V1.Material.DownloadProxy.TLSKeyFile = resolveRelativePath(baseDir, cfg.V1.Material.DownloadProxy.TLSKeyFile)
	}
	if fields.TEE.DevicePath != nil {
		cfg.TEE.DevicePath = resolveRelativePath(baseDir, cfg.TEE.DevicePath)
	}
	if fields.TEE.TSMPath != nil {
		cfg.TEE.TSMPath = resolveRelativePath(baseDir, cfg.TEE.TSMPath)
	}
	if fields.TEE.KeyDir != nil {
		cfg.TEE.KeyDir = resolveRelativePath(baseDir, cfg.TEE.KeyDir)
	}
	if fields.TEE.CacheDir != nil {
		cfg.TEE.CacheDir = resolveRelativePath(baseDir, cfg.TEE.CacheDir)
	}
	if fields.TEE.SealFile != nil {
		cfg.TEE.SealFile = resolveRelativePath(baseDir, cfg.TEE.SealFile)
	}
	if fields.TEE.VCEKCertFile != nil {
		cfg.TEE.VCEKCertFile = resolveRelativePath(baseDir, cfg.TEE.VCEKCertFile)
	}
	if fields.TEE.CertChainFile != nil {
		cfg.TEE.CertChainFile = resolveRelativePath(baseDir, cfg.TEE.CertChainFile)
	}
	return nil
}

func resolveRelativePath(baseDir, value string) string {
	if value == "" || filepath.IsAbs(value) {
		return value
	}
	return filepath.Clean(filepath.Join(baseDir, value))
}
