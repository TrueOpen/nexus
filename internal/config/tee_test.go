package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hardenedTEEConfig() Config {
	cfg := productionConfig()
	cfg.TEE.Enabled = true
	cfg.TEE.AutoGenerateKeys = true
	cfg.TEE.SealFile = "/var/lib/trueopen-tee/sealed_keys.bin"
	cfg.Log.Level = "info"
	return cfg
}

func TestValidateTEEAcceptsHardenedProductionConfig(t *testing.T) {
	cfg := hardenedTEEConfig()
	if err := cfg.ValidateTEE(); err != nil {
		t.Fatalf("hardened TEE config rejected: %v", err)
	}
	snap1, raw1, err := cfg.CanonicalTEESecurityPolicy()
	if err != nil {
		t.Fatalf("CanonicalTEESecurityPolicy: %v", err)
	}
	_, raw2, err := cfg.CanonicalTEESecurityPolicy()
	if err != nil {
		t.Fatalf("CanonicalTEESecurityPolicy second call: %v", err)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatalf("canonical policy JSON is not deterministic: %s vs %s", raw1, raw2)
	}
	// Verifiers built before these fields existed must still accept a gateway without a boot chain.
	if s := string(raw1); strings.Contains(s, "boot_chain") || strings.Contains(s, "key_sealing") {
		t.Fatalf("policy of a gateway without a boot chain changed: %s", s)
	}
	cfg.TEE.BootChain = TEEBootChainGCEVTPM
	if snap, _, err := cfg.CanonicalTEESecurityPolicy(); err != nil || snap.KeySealing != TEEKeySealingVTPM {
		t.Fatalf("policy with a boot chain: %+v, %v", snap, err)
	}
	if !snap1.GRPCReflectionDisabled || !snap1.ProtectedStorageRequired || !snap1.IngressTLSEnabled || !snap1.AutoGenerateKeys || !snap1.HardwareSealingEnabled {
		t.Fatalf("unexpected policy snapshot flags: %+v", snap1)
	}
}

func TestValidateTEEEnforcesAllSevenSecurityGates(t *testing.T) {
	boolFalse := false
	boolTrue := true
	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{
			name:   "dev mode forbidden in TEE",
			mutate: func(c *Config) { c.Security.Mode = SecurityDev },
			want:   "security.mode must be production",
		},
		{
			name:   "plaintext remote comet_rpc forbidden",
			mutate: func(c *Config) { c.Chain.CometRPC = "http://203.0.113.10:26657" },
			want:   "chain.comet_rpc",
		},
		{
			name: "plaintext remote audit reference_grpc_addrs forbidden",
			mutate: func(c *Config) {
				c.AuditMaterial.ReferenceGRPCAddrs = []string{"https://ok.example:9090", "203.0.113.11:9090"}
			},
			want: "audit_material.reference_grpc_addrs[1]",
		},
		{
			name:   "audit key_dir_allow_non_ramfs forbidden",
			mutate: func(c *Config) { c.AuditMaterial.KeyDirAllowNonRAMFS = true },
			want:   "key_dir_allow_non_ramfs",
		},
		{
			name:   "download_proxy allow_insecure_http forbidden",
			mutate: func(c *Config) { c.V1.Material.DownloadProxy.AllowInsecureHTTP = true },
			want:   "allow_insecure_http",
		},
		{
			name:   "fast_track enabled forbidden",
			mutate: func(c *Config) { c.FastTrack.Enabled = true },
			want:   "fast_track.enabled",
		},
		{
			name:   "fast_track tls_insecure_skip_verify forbidden",
			mutate: func(c *Config) { c.FastTrack.TLSInsecureSkipVerify = true },
			want:   "tls_insecure_skip_verify",
		},
		{
			name:   "canary enabled forbidden",
			mutate: func(c *Config) { c.Canary.Enabled = &boolTrue },
			want:   "canary.enabled",
		},
		{
			name:   "debug log level forbidden",
			mutate: func(c *Config) { c.Log.Level = "debug" },
			want:   "log.level=debug",
		},
		{
			name:   "disabling protected storage forbidden",
			mutate: func(c *Config) { c.TEE.RequireProtectedStorage = &boolFalse },
			want:   "require_protected_storage",
		},
		{
			name:   "non-https kds url forbidden",
			mutate: func(c *Config) { c.TEE.KDSBaseURL = "http://kdsintf.amd.com" },
			want:   "tee.kds_base_url",
		},
		{
			name:   "auto_generate_keys disabled forbidden",
			mutate: func(c *Config) { c.TEE.AutoGenerateKeys = false },
			want:   "tee.auto_generate_keys",
		},
		{
			name:   "missing seal_file without ephemeral opt-in forbidden",
			mutate: func(c *Config) { c.TEE.SealFile = "" },
			want:   "tee.seal_file",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := hardenedTEEConfig()
			tc.mutate(&cfg)
			err := cfg.ValidateTEE()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateTEE() = %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestValidateTEEAllowsLoopbackCometAndReferenceGRPC(t *testing.T) {
	cfg := hardenedTEEConfig()
	cfg.Chain.CometRPC = "http://127.0.0.1:26657"
	cfg.AuditMaterial.ReferenceGRPCAddrs = []string{"localhost:9090", "https://val2.example:9090"}
	if err := cfg.ValidateTEE(); err != nil {
		t.Fatalf("loopback comet_rpc / reference_grpc_addrs rejected: %v", err)
	}
}

func TestDeployArtifactsDefaultColdOperatorAndSystemdDevices(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	teeYAMLPath := filepath.Join(repoRoot, "deploy", "tee-gcp-sev-snp", "nexus.tee.yaml")
	cfg, err := LoadFile(teeYAMLPath)
	if err != nil {
		t.Fatalf("LoadFile(%s): %v", teeYAMLPath, err)
	}
	if !cfg.TEE.Enabled || !cfg.TEE.AutoGenerateKeys {
		t.Fatalf("expected tee.enabled=true and tee.auto_generate_keys=true in nexus.tee.yaml")
	}
	if cfg.TEE.GenerateAccountKey {
		t.Fatalf("nexus.tee.yaml must default tee.generate_account_key to false so operator stake stays on an external cold wallet")
	}

	unitPath := filepath.Join(repoRoot, "deploy", "tee-gcp-sev-snp", "trueopen-nexus-tee.service")
	unitRaw, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", unitPath, err)
	}
	unitText := string(unitRaw)
	for _, want := range []string{
		"EnvironmentFile=-/etc/default/trueopen-nexus-tee",
		"DeviceAllow=/dev/loop-control rw",
		"DeviceAllow=/dev/mapper/control rw",
		"DeviceAllow=block-loop rw",
		"DeviceAllow=block-device-mapper rw",
	} {
		if !strings.Contains(unitText, want) {
			t.Fatalf("trueopen-nexus-tee.service missing required directive %q", want)
		}
	}

	storageScriptPath := filepath.Join(repoRoot, "deploy", "tee-gcp-sev-snp", "setup_tee_storage.sh")
	scriptRaw, err := os.ReadFile(storageScriptPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", storageScriptPath, err)
	}
	if !strings.Contains(string(scriptRaw), "CRYPT-PLAIN-*") || !strings.Contains(string(scriptRaw), "/dm/uuid") {
		t.Fatalf("setup_tee_storage.sh must pre-verify sysfs dm/uuid CRYPT-PLAIN-* on existing device-mapper mounts")
	}
}
