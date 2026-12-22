package config

import (
	"bytes"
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
