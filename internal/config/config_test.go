package config

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/sdkauth"
)

func TestOutputDeliveryDefaults(t *testing.T) {
	cfg := defaults().OutputDelivery
	if cfg.RequirePlaintextOutput || cfg.MaxBytes != 1<<20 ||
		cfg.PlaintextTTL != 4*time.Hour || cfg.TombstoneTTL != 24*time.Hour ||
		cfg.SweepInterval != time.Minute {
		t.Fatalf("output delivery defaults = %+v", cfg)
	}
}

func TestPayloadStorageDefaultsAndEnvironment(t *testing.T) {
	if got := defaults().PayloadStorage.MaxBytes; got != 16<<20 {
		t.Fatalf("payload storage default max bytes = %d, want %d", got, 16<<20)
	}
	t.Setenv("NEXUS_PAYLOAD_MAX_BYTES", "2097152")
	if got := Load().PayloadStorage.MaxBytes; got != 2<<20 {
		t.Fatalf("payload storage env max bytes = %d, want %d", got, 2<<20)
	}
}

func TestTaskDataDefaults(t *testing.T) {
	got := defaults().TaskData
	if got.InlineMaxBytes != 1<<20 || got.ChunkSizeBytes != 256<<10 || got.MaxRangeBytes != 8<<20 ||
		got.MaxBlobBytes != 1<<30 || got.SpoolReservationBytes != 4<<30 || got.DiskAcceptWatermarkPercent != 85 ||
		got.RequestTTLBlocks != 120 || got.RetentionLeaseBlocks != 1000 || got.SweepInterval != time.Minute ||
		got.CleanupRecheckInterval != 10*time.Minute || got.TombstoneRetentionBlocks != 120960 {
		t.Fatalf("task data defaults = %+v", got)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("default config invalid: %v", err)
	}
}

// The frame count limit and the minimum frame size come from the chain; a configured value only
// cross-checks it.
func TestOutputStreamWithChainLimits(t *testing.T) {
	stream := defaults().TaskData.OutputStream
	if stream.MaxOutputMMRLeaves != 0 || stream.MinFrameBytes != 0 {
		t.Fatalf("output stream defaults carry chain limits: %+v", stream)
	}
	got, err := stream.WithChainLimits(65536, 16, 256<<10)
	if err != nil || got.MaxOutputMMRLeaves != 65536 || got.MinFrameBytes != 16 {
		t.Fatalf("chain limits = %+v, %v", got, err)
	}
	stream.MaxOutputMMRLeaves, stream.MinFrameBytes = 65536, 16
	if _, err := stream.WithChainLimits(65536, 16, 256<<10); err != nil {
		t.Fatalf("matching cross-check refused: %v", err)
	}
	tests := []struct {
		name             string
		leaves, frame    uint64
		cfgLeaves, chunk uint64
		cfgFrame         uint64
		wantErr          string
	}{
		{name: "min frame differs", leaves: 65536, frame: 256, cfgFrame: 16, chunk: 256 << 10, wantErr: "min_output_stream_frame_bytes 16 differs from the chain parameter 256"},
		{name: "leaves differ", leaves: 1024, frame: 16, cfgLeaves: 65536, chunk: 256 << 10, wantErr: "max_output_mmr_leaves 65536 differs from the chain parameter 1024"},
		{name: "chain frame over chunk", leaves: 65536, frame: 4096, chunk: 2048, wantErr: "exceeds task_data.chunk_size_bytes 2048"},
		{name: "zero chain frame", leaves: 65536, chunk: 2048, wantErr: "must be positive"},
		{name: "zero chain leaves", frame: 16, chunk: 2048, wantErr: "must be positive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := OutputStreamConfig{Enabled: true, MaxOutputMMRLeaves: tt.cfgLeaves, MinFrameBytes: tt.cfgFrame}
			if _, err := cfg.WithChainLimits(tt.leaves, tt.frame, tt.chunk); err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("WithChainLimits error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestTaskDataEnvironment(t *testing.T) {
	t.Setenv("NEXUS_TASK_DATA_INLINE_MAX_BYTES", "1024")
	t.Setenv("NEXUS_TASK_DATA_CHUNK_SIZE_BYTES", "2048")
	t.Setenv("NEXUS_TASK_DATA_MAX_RANGE_BYTES", "4096")
	t.Setenv("NEXUS_TASK_DATA_MAX_BLOB_BYTES", "8192")
	t.Setenv("NEXUS_TASK_DATA_SPOOL_RESERVATION_BYTES", "16384")
	t.Setenv("NEXUS_TASK_DATA_DISK_ACCEPT_WATERMARK_PERCENT", "72")
	t.Setenv("NEXUS_TASK_DATA_REQUEST_TTL_BLOCKS", "12")
	t.Setenv("NEXUS_TASK_DATA_RETENTION_LEASE_BLOCKS", "34")
	t.Setenv("NEXUS_TASK_DATA_SWEEP_INTERVAL", "30s")
	t.Setenv("NEXUS_TASK_DATA_CLEANUP_RECHECK_INTERVAL", "0s")
	t.Setenv("NEXUS_TASK_DATA_TOMBSTONE_RETENTION_BLOCKS", "0")
	got := Load().TaskData
	if got.InlineMaxBytes != 1024 || got.ChunkSizeBytes != 2048 || got.MaxRangeBytes != 4096 ||
		got.MaxBlobBytes != 8192 || got.SpoolReservationBytes != 16384 || got.DiskAcceptWatermarkPercent != 72 ||
		got.RequestTTLBlocks != 12 || got.RetentionLeaseBlocks != 34 || got.SweepInterval != 30*time.Second ||
		got.CleanupRecheckInterval != 0 || got.TombstoneRetentionBlocks != 0 {
		t.Fatalf("task data environment = %+v", got)
	}
}

func TestTaskDataWatermarkEnvironmentRejectsUint32Overflow(t *testing.T) {
	t.Setenv("NEXUS_TASK_DATA_DISK_ACCEPT_WATERMARK_PERCENT", "4294967380")
	if got := Load().TaskData.DiskAcceptWatermarkPercent; got != 85 {
		t.Fatalf("overflow watermark = %d, want default 85", got)
	}
}

func TestLoadFileTaskData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nexus.yaml")
	body := []byte("task_data:\n  inline_max_bytes: 1024\n  chunk_size_bytes: 2048\n  max_range_bytes: 4096\n  max_blob_bytes: 8192\n  spool_reservation_bytes: 16384\n  disk_accept_watermark_percent: 70\n  request_ttl_blocks: 12\n  retention_lease_blocks: 34\n  sweep_interval: 45s\n  cleanup_recheck_interval: 3m\n  tombstone_retention_blocks: 77\n")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TaskData.MaxBlobBytes != 8192 || cfg.TaskData.DiskAcceptWatermarkPercent != 70 ||
		cfg.TaskData.RequestTTLBlocks != 12 || cfg.TaskData.RetentionLeaseBlocks != 34 || cfg.TaskData.SweepInterval != 45*time.Second ||
		cfg.TaskData.CleanupRecheckInterval != 3*time.Minute || cfg.TaskData.TombstoneRetentionBlocks != 77 {
		t.Fatalf("task data yaml = %+v", cfg.TaskData)
	}
}

func TestExampleConfigStrictlyLoadsWithTaskDataDefaults(t *testing.T) {
	cfg, err := LoadFile(filepath.Join("..", "..", "nexus.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.TaskData.Validate(); err != nil {
		t.Fatalf("example task data config: %v", err)
	}
	if cfg.TaskData.RequestTTLBlocks != 120 || cfg.TaskData.RetentionLeaseBlocks != 1000 || cfg.TaskData.SweepInterval != time.Minute ||
		cfg.TaskData.TombstoneRetentionBlocks != 120960 {
		t.Fatalf("example task data config = %+v", cfg.TaskData)
	}
	// The example configuration of the public deadline runner: disabled by default, turning it on is an operational decision.
	if cfg.Chain.DeadlineSweep.Enabled || cfg.Chain.DeadlineSweep.GraceBlocks != 10 {
		t.Fatalf("example deadline sweep config = %+v, want disabled with a non-zero grace window", cfg.Chain.DeadlineSweep)
	}
}

// The relay's block result wait stays under the 30 s JetStream redelivery wait and the 60 s
// Cortex relay call timeout.
func TestTxConfirmConfigBoundsTheWait(t *testing.T) {
	cfg, err := LoadFile(filepath.Join("..", "..", "nexus.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Chain.TxConfirm != defaults().Chain.TxConfirm || cfg.Chain.TxConfirm.Validate() != nil {
		t.Fatalf("example tx_confirm = %+v, want the valid defaults", cfg.Chain.TxConfirm)
	}
	if d := defaults().Chain.TxConfirm; d.BlockInterval != 500*time.Millisecond || d.WaitBlocks != 30 {
		t.Fatalf("default tx_confirm = %+v, want 500ms x 30", d)
	}
	for _, valid := range []TxConfirmConfig{
		{}, {BlockInterval: 2 * time.Second, WaitBlocks: 10}, {WaitBlocks: 4},
		{BlockInterval: 5 * time.Second, WaitBlocks: 3}, // the old complete configuration
	} {
		if err := valid.Validate(); err != nil {
			t.Fatalf("%+v: %v", valid, err)
		}
	}
	for _, invalid := range []TxConfirmConfig{
		{BlockInterval: 10 * time.Second},
		{BlockInterval: time.Second, WaitBlocks: 21},
		{BlockInterval: -time.Second, WaitBlocks: 1},
		{BlockInterval: time.Second}, // only the interval set: 1s x the default 30 = 30s
	} {
		if err := invalid.Validate(); err == nil {
			t.Fatalf("%+v accepted", invalid)
		}
	}
	// The error names the effective values, defaults included.
	err = TxConfirmConfig{BlockInterval: time.Second}.Validate()
	if err == nil || !strings.Contains(err.Error(), "block_interval 1s × wait_blocks 30 = 30s") {
		t.Fatalf("over-cap error = %v, want the effective values", err)
	}
	t.Setenv("NEXUS_TX_CONFIRM_BLOCK_INTERVAL", "2s")
	t.Setenv("NEXUS_TX_CONFIRM_WAIT_BLOCKS", "4")
	cfg = Load()
	if cfg.Chain.TxConfirm != (TxConfirmConfig{BlockInterval: 2 * time.Second, WaitBlocks: 4}) {
		t.Fatalf("environment tx_confirm = %+v", cfg.Chain.TxConfirm)
	}
}

// Zero fields take the defaults; a set field is kept as it is.
func TestTxConfirmConfigEffective(t *testing.T) {
	for _, tc := range []struct {
		cfg      TxConfirmConfig
		interval time.Duration
		blocks   uint64
	}{
		{TxConfirmConfig{}, DefaultTxConfirmBlockInterval, DefaultTxConfirmWaitBlocks},
		{TxConfirmConfig{BlockInterval: time.Second}, time.Second, DefaultTxConfirmWaitBlocks},
		{TxConfirmConfig{WaitBlocks: 4}, DefaultTxConfirmBlockInterval, 4},
		{TxConfirmConfig{BlockInterval: 2 * time.Second, WaitBlocks: 10}, 2 * time.Second, 10},
		{TxConfirmConfig{BlockInterval: -time.Second, WaitBlocks: 1}, DefaultTxConfirmBlockInterval, 1},
	} {
		interval, blocks := tc.cfg.Effective()
		if interval != tc.interval || blocks != tc.blocks {
			t.Fatalf("%+v: effective = %s x %d, want %s x %d", tc.cfg, interval, blocks, tc.interval, tc.blocks)
		}
	}
}

// The height poll defaults to about one block; zero takes the default, and values far outside a
// block interval are rejected as unit mistakes.
func TestChainHeightPollInterval(t *testing.T) {
	if got := defaults().Chain.HeightPollInterval; got != 500*time.Millisecond {
		t.Fatalf("default height_poll_interval = %s, want 500ms", got)
	}
	example, err := LoadFile(filepath.Join("..", "..", "nexus.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.Chain.HeightPollInterval != DefaultHeightPollInterval {
		t.Fatalf("example height_poll_interval = %s, want the default %s", example.Chain.HeightPollInterval, DefaultHeightPollInterval)
	}
	if got := (ChainConfig{}).HeightPoll(); got != DefaultHeightPollInterval {
		t.Fatalf("zero height_poll_interval takes %s, want the default", got)
	}
	if got := (ChainConfig{HeightPollInterval: time.Second}).HeightPoll(); got != time.Second {
		t.Fatalf("height_poll_interval 1s takes %s", got)
	}
	for _, valid := range []time.Duration{0, MinHeightPollInterval, DefaultHeightPollInterval, MaxHeightPollInterval} {
		if err := (ChainConfig{HeightPollInterval: valid}).ValidateHeightPoll(); err != nil {
			t.Fatalf("%s: %v", valid, err)
		}
	}
	for _, invalid := range []time.Duration{-time.Second, MinHeightPollInterval - time.Millisecond, MaxHeightPollInterval + time.Millisecond} {
		if err := (ChainConfig{HeightPollInterval: invalid}).ValidateHeightPoll(); err == nil {
			t.Fatalf("%s accepted", invalid)
		}
	}

	path := filepath.Join(t.TempDir(), "nexus.yaml")
	if err := os.WriteFile(path, []byte("chain:\n  height_poll_interval: 750ms\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Chain.HeightPollInterval != 750*time.Millisecond {
		t.Fatalf("yaml height_poll_interval = %s", cfg.Chain.HeightPollInterval)
	}

	t.Setenv("NEXUS_CHAIN_HEIGHT_POLL_INTERVAL", "250ms")
	if got := Load().Chain.HeightPollInterval; got != 250*time.Millisecond {
		t.Fatalf("environment height_poll_interval = %s", got)
	}
}

func TestTaskDataConfigRejectsInvalidCombinations(t *testing.T) {
	valid := defaults().TaskData
	tests := map[string]TaskDataConfig{
		"zero inline":       func() TaskDataConfig { v := valid; v.InlineMaxBytes = 0; return v }(),
		"chunk above range": func() TaskDataConfig { v := valid; v.ChunkSizeBytes = v.MaxRangeBytes + 1; return v }(),
		"chunk above builder sync frame": func() TaskDataConfig {
			v := valid
			v.ChunkSizeBytes = MaxBuilderSyncFrameBytes + 1
			return v
		}(),
		"range above blob":  func() TaskDataConfig { v := valid; v.MaxRangeBytes = v.MaxBlobBytes + 1; return v }(),
		"inline above blob": func() TaskDataConfig { v := valid; v.InlineMaxBytes = v.MaxBlobBytes + 1; return v }(),
		"reserve below blob": func() TaskDataConfig {
			v := valid
			v.SpoolReservationBytes = v.MaxBlobBytes - 1
			return v
		}(),
		"zero watermark":         func() TaskDataConfig { v := valid; v.DiskAcceptWatermarkPercent = 0; return v }(),
		"full watermark":         func() TaskDataConfig { v := valid; v.DiskAcceptWatermarkPercent = 100; return v }(),
		"zero request ttl":       func() TaskDataConfig { v := valid; v.RequestTTLBlocks = 0; return v }(),
		"zero authorization ttl": func() TaskDataConfig { v := valid; v.RetentionLeaseBlocks = 0; return v }(),
		"zero sweep interval":    func() TaskDataConfig { v := valid; v.SweepInterval = 0; return v }(),
	}
	for name, cfg := range tests {
		t.Run(name, func(t *testing.T) {
			if err := cfg.Validate(); err == nil {
				t.Fatalf("Validate(%+v) succeeded", cfg)
			}
		})
	}
	largest := valid
	largest.ChunkSizeBytes = MaxBuilderSyncFrameBytes
	if err := largest.Validate(); err != nil {
		t.Fatalf("the largest chunk a builder sync request carries: %v", err)
	}
}

func TestLoadFilePayloadStorage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nexus.yaml")
	if err := os.WriteFile(path, []byte("payload_storage:\n  max_bytes: 4194304\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PayloadStorage.MaxBytes != 4<<20 {
		t.Fatalf("payload storage yaml = %+v", cfg.PayloadStorage)
	}
}

func TestOutputDeliveryEnvironment(t *testing.T) {
	t.Setenv("NEXUS_OUTPUT_REQUIRE_PLAINTEXT", "true")
	t.Setenv("NEXUS_OUTPUT_MAX_BYTES", "2048")
	t.Setenv("NEXUS_OUTPUT_PLAINTEXT_TTL", "2h")
	t.Setenv("NEXUS_OUTPUT_TOMBSTONE_TTL", "12h")
	t.Setenv("NEXUS_OUTPUT_SWEEP_INTERVAL", "30s")
	cfg := Load().OutputDelivery
	if !cfg.RequirePlaintextOutput || cfg.MaxBytes != 2048 ||
		cfg.PlaintextTTL != 2*time.Hour || cfg.TombstoneTTL != 12*time.Hour ||
		cfg.SweepInterval != 30*time.Second {
		t.Fatalf("output delivery env = %+v", cfg)
	}
}

func TestLoadFileOutputDelivery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nexus.yaml")
	if err := os.WriteFile(path, []byte(`
output_delivery:
  require_plaintext_output: true
  output_max_bytes: 4096
  plaintext_ttl: 3h
  tombstone_ttl: 18h
  sweep_interval: 45s
`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.OutputDelivery
	if !got.RequirePlaintextOutput || got.MaxBytes != 4096 || got.PlaintextTTL != 3*time.Hour ||
		got.TombstoneTTL != 18*time.Hour || got.SweepInterval != 45*time.Second {
		t.Fatalf("output delivery yaml = %+v", got)
	}
}

func TestLoadPrivateKeyIdentityConfig(t *testing.T) {
	t.Setenv("NEXUS_PRIVATE_KEY", "-----BEGIN TENDERMINT PRIVATE KEY-----")
	t.Setenv("NEXUS_PRIVATE_KEY_HEX", "abc123")
	t.Setenv("NEXUS_PRIVATE_KEY_FILE", "/tmp/builder.key")

	cfg := Load()
	if cfg.Identity.PrivateKey != "-----BEGIN TENDERMINT PRIVATE KEY-----" {
		t.Fatalf("PrivateKey = %q", cfg.Identity.PrivateKey)
	}
	if cfg.Identity.PrivateKeyHex != "abc123" {
		t.Fatalf("PrivateKeyHex = %q", cfg.Identity.PrivateKeyHex)
	}
	if cfg.Identity.PrivateKeyFile != "/tmp/builder.key" {
		t.Fatalf("PrivateKeyFile = %q", cfg.Identity.PrivateKeyFile)
	}
}

func TestLoadServiceIdentityConfig(t *testing.T) {
	t.Setenv("NEXUS_SERVICE_KEYSTORE_FILE", "/tmp/service.key")
	t.Setenv("NEXUS_SERVICE_KEYSTORE_PASSWORD", "secret")
	t.Setenv("NEXUS_SERVICE_KEYSTORE_PASSWORD_FILE", "/tmp/service.password")
	t.Setenv("NEXUS_DESCRIPTOR_VALIDITY_BLOCKS", "200000")
	t.Setenv("NEXUS_DESCRIPTOR_RENEW_BEFORE_BLOCKS", "20000")

	cfg := Load()
	if cfg.Identity.ServiceKeystoreFile != "/tmp/service.key" ||
		cfg.Identity.ServiceKeystorePassword != "secret" ||
		cfg.Identity.ServiceKeystorePasswordFile != "/tmp/service.password" ||
		cfg.Identity.DescriptorValidityBlocks != 200000 ||
		cfg.Identity.DescriptorRenewBeforeBlocks != 20000 {
		t.Fatalf("identity = %+v", cfg.Identity)
	}
}

func TestServiceIdentityDefaults(t *testing.T) {
	cfg := defaults()
	if cfg.Identity.DescriptorValidityBlocks != 100000 || cfg.Identity.DescriptorRenewBeforeBlocks != 10000 {
		t.Fatalf("descriptor defaults = %d/%d", cfg.Identity.DescriptorValidityBlocks, cfg.Identity.DescriptorRenewBeforeBlocks)
	}
}

func TestLoadFileMergesDefaultsYAMLAndEnvironment(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nexus.yaml")
	err := os.WriteFile(path, []byte(`
data_dir: ./state
chain:
  grpc_addr: yaml-node:9090
  gas_limit: 300000
identity:
  private_key_file: ./builder.key
`), 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEXUS_CHAIN_GRPC", "env-node:9090")
	t.Setenv("NEXUS_DATA_DIR", "")
	t.Setenv("NEXUS_PRIVATE_KEY_FILE", "")

	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Chain.GRPCAddr != "env-node:9090" {
		t.Fatalf("grpc = %q", cfg.Chain.GRPCAddr)
	}
	if cfg.Chain.GasLimit != 300000 || cfg.Log.Level != "info" {
		t.Fatalf("config = %+v", cfg)
	}
	if cfg.DataDir != filepath.Join(dir, "state") {
		t.Fatalf("data dir = %q", cfg.DataDir)
	}
	if cfg.Identity.PrivateKeyFile != filepath.Join(dir, "builder.key") {
		t.Fatalf("private key file = %q", cfg.Identity.PrivateKeyFile)
	}
}

func TestLoadFileRejectsInvalidYAML(t *testing.T) {
	tests := map[string]struct {
		body    string
		wantErr string
	}{
		"unknown field": {
			body:    "chain:\n  grpc_adrr: localhost:9090\n",
			wantErr: "field grpc_adrr not found",
		},
		"invalid type": {
			body:    "chain:\n  gas_limit: invalid\n",
			wantErr: "cannot unmarshal",
		},
		"multiple documents": {
			body:    "chain:\n  chain_id: one\n---\nchain:\n  chain_id: two\n",
			wantErr: "multiple YAML documents",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "nexus.yaml")
			if err := os.WriteFile(path, []byte(tt.body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadFile(path)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) || !strings.Contains(err.Error(), path) {
				t.Fatalf("error = %v, want path and %q", err, tt.wantErr)
			}
		})
	}
}

func TestLoadFileAcceptsEmptyFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nexus.yaml")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEXUS_CHAIN_GRPC", "")
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Chain.GRPCAddr != "localhost:9090" {
		t.Fatalf("grpc = %q", cfg.Chain.GRPCAddr)
	}
}

func TestLoadFileReturnsMissingExplicitFileError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.yaml")
	_, err := LoadFile(path)
	if err == nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("error = %v, want missing path", err)
	}
}

func TestLoadFileEnvironmentPathOverrideRemainsProcessRelative(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nexus.yaml")
	if err := os.WriteFile(path, []byte("identity:\n  private_key_file: ./yaml.key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEXUS_PRIVATE_KEY_FILE", "./env.key")
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Identity.PrivateKeyFile != "./env.key" {
		t.Fatalf("private key file = %q", cfg.Identity.PrivateKeyFile)
	}
}

func TestLoadFileMergesHubYAMLAndEnvironment(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nexus.yaml")
	if err := os.WriteFile(path, []byte(`
hub:
  enabled: true
  grpc_addr: yaml-hub:9090
  chain_id: trueopen-hub
  gas_limit: 300000
  fee_denom: utrueopen
  fee_amount: "7"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEXUS_HUB_GRPC", "env-hub:9090")

	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Hub.Enabled || cfg.Hub.GRPCAddr != "env-hub:9090" ||
		cfg.Hub.ChainID != "trueopen-hub" || cfg.Hub.GasLimit != 300000 || cfg.Hub.FeeDenom != "utrueopen" || cfg.Hub.FeeAmount != "7" {
		t.Fatalf("hub = %+v", cfg.Hub)
	}
}

func TestBuilderAuthorityRequiresCompleteEnabledHub(t *testing.T) {
	cfg := defaults()
	cfg.Hub.Enabled = true

	if _, err := cfg.BuilderAuthority(); err == nil || !strings.Contains(err.Error(), "enabled hub requires") {
		t.Fatalf("error = %v, want incomplete hub error", err)
	}
}

func TestBuilderAuthorityUsesHubWhenEnabled(t *testing.T) {
	cfg := defaults()
	cfg.Hub = HubConfig{
		Enabled:   true,
		GRPCAddr:  "hub:9090",
		ChainID:   "trueopen-hub",
		GasLimit:  300000,
		FeeDenom:  "utrueopen",
		FeeAmount: "7",
	}

	authority, err := cfg.BuilderAuthority()
	if err != nil {
		t.Fatal(err)
	}
	if authority.Mode != AuthorityHub || authority.Chain.ChainID != "trueopen-hub" || authority.LegacyChainID != cfg.Chain.ChainID {
		t.Fatalf("authority = %+v", authority)
	}
}

func TestBuilderAuthorityUsesCompatibilityChainWhenHubDisabled(t *testing.T) {
	cfg := defaults()

	authority, err := cfg.BuilderAuthority()
	if err != nil {
		t.Fatal(err)
	}
	if authority.Mode != AuthorityCompatibility || authority.Chain.ChainID != cfg.Chain.ChainID || authority.LegacyChainID != cfg.Chain.ChainID {
		t.Fatalf("authority = %+v", authority)
	}
}

// identity.service_endpoints is the new on-chain descriptor input; the YAML is parsed strictly,
// so a wrong field name or shape blocks startup outright. This test locks in that it parses.
func TestIdentityServiceEndpointsParseFromYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nexus.yaml")
	body := `identity:
  public_endpoint: "https://builder.example:8080"
  service_endpoints:
    - kind: NEXUS_GRPC
      uri: "grpcs://builder.example:9090"
      protocol_version: "v2"
      tls_pubkey_hash: "aabb112233445566778899aabbccddeeff00112233445566778899aabbccddee"
    - kind: HEALTH_HTTPS
      uri: "https://builder.example:8080/healthz"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.Identity.ServiceEndpoints
	if len(got) != 2 {
		t.Fatalf("service endpoints = %+v", got)
	}
	if got[0].Kind != "NEXUS_GRPC" || got[0].URI != "grpcs://builder.example:9090" ||
		got[0].ProtocolVersion != "v2" || len(got[0].TLSPubKeyHash) != 64 {
		t.Fatalf("endpoint 0 = %+v", got[0])
	}
	if got[1].Kind != "HEALTH_HTTPS" || got[1].ProtocolVersion != "" {
		t.Fatalf("endpoint 1 = %+v", got[1])
	}
}

// Unknown fields must still block startup: members of service_endpoints are parsed strictly too.
func TestIdentityServiceEndpointsRejectUnknownField(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nexus.yaml")
	body := `identity:
  service_endpoints:
    - kind: NEXUS_GRPC
      endpoint: "https://builder.example:8080"
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil {
		t.Fatal("an unknown service endpoint field must block startup")
	}
}

func TestExampleYAMLMatchesSchema(t *testing.T) {
	t.Setenv("NEXUS_CHAIN_GRPC", "")
	t.Setenv("NEXUS_PRIVATE_KEY_FILE", "")
	path := filepath.Join("..", "..", "nexus.example.yaml")
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Chain.GRPCAddr == "" || cfg.Identity.PrivateKeyFile == "" {
		t.Fatalf("incomplete example: %+v", cfg)
	}
}

func TestSessionGrantBlocksDefaultAndLimit(t *testing.T) {
	cfg := defaults()
	if got := cfg.Ingress.SessionGrantBlocks(); got != DefaultMaxSessionGrantBlocks {
		t.Fatalf("default window = %d", got)
	}
	cfg.Ingress.MaxSessionGrantBlocks = MaxSessionGrantBlocksLimit
	if err := cfg.ValidateTransport(); err != nil {
		t.Fatalf("window at the limit: %v", err)
	}
	cfg.Ingress.MaxSessionGrantBlocks = MaxSessionGrantBlocksLimit + 1
	if err := cfg.ValidateTransport(); err == nil {
		t.Fatal("window above the limit was accepted")
	}
}

func TestMaxRequestTTLDefaultAndBounds(t *testing.T) {
	cfg := defaults()
	if got := cfg.Ingress.RequestTTL(); got != DefaultMaxRequestTTL || got.Milliseconds() != sdkauth.DefaultMaxTTLMS {
		t.Fatalf("default request ttl = %v, want %v and sdkauth's %d ms", got, DefaultMaxRequestTTL, sdkauth.DefaultMaxTTLMS)
	}
	for ttl, ok := range map[time.Duration]bool{
		0: true, MinMaxRequestTTL: true, MaxMaxRequestTTL: true,
		-time.Minute: false, 5 * time.Minute: false, MaxMaxRequestTTL + 1: false,
	} {
		cfg.Ingress.MaxRequestTTL = ttl
		if err := cfg.ValidateTransport(); (err == nil) != ok {
			t.Errorf("max_request_ttl %v: err = %v, want accepted %v", ttl, err, ok)
		}
	}
	cfg.Ingress.MaxRequestTTL = 0
	cfg.Ingress.ReplayCacheMaxEntries = -1
	if err := cfg.ValidateTransport(); err == nil {
		t.Error("a negative replay_cache_max_entries passed")
	}
	t.Setenv("NEXUS_INGRESS_MAX_REQUEST_TTL", "15m")
	if got := Load().Ingress.RequestTTL(); got != 15*time.Minute {
		t.Fatalf("NEXUS_INGRESS_MAX_REQUEST_TTL: request ttl = %v, want 15m", got)
	}
}

func TestSessionKeyCacheTTLLimit(t *testing.T) {
	cfg := defaults()
	cfg.Ingress.SessionKeyCacheTTLBlocks = MaxSessionKeyCacheTTLBlocks
	if err := cfg.ValidateTransport(); err != nil {
		t.Fatalf("ttl at the limit: %v", err)
	}
	cfg.Ingress.SessionKeyCacheTTLBlocks = MaxSessionKeyCacheTTLBlocks + 1
	if err := cfg.ValidateTransport(); err == nil {
		t.Fatal("ttl above the limit was accepted")
	}
}

func TestSessionKeyEnvironment(t *testing.T) {
	t.Setenv("NEXUS_INGRESS_SESSION_KEY_CACHE_TTL_BLOCKS", "3")
	t.Setenv("NEXUS_INGRESS_SESSION_KEY_LOOKUPS_PER_SECOND", "50")
	cfg := Load()
	if cfg.Ingress.SessionKeyCacheTTLBlocks != 3 || cfg.Ingress.SessionKeyLookupsPerSecond != 50 {
		t.Fatalf("env not applied: ttl %d lookups %d", cfg.Ingress.SessionKeyCacheTTLBlocks, cfg.Ingress.SessionKeyLookupsPerSecond)
	}
}

// nexus.example.yaml carries both session key settings and they load as written.
func TestExampleSessionKeySettings(t *testing.T) {
	cfg, err := LoadFile(filepath.Join("..", "..", "nexus.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Ingress.SessionKeyCacheTTLBlocks != 5 || cfg.Ingress.SessionKeyLookupsPerSecond != 20 {
		t.Fatalf("example: ttl %d lookups %d", cfg.Ingress.SessionKeyCacheTTLBlocks, cfg.Ingress.SessionKeyLookupsPerSecond)
	}
}

// The BuilderSyncService rate limit loads from the environment and the example, where it is the
// default.
func TestBuilderSyncRateLimitSettings(t *testing.T) {
	cfg, err := LoadFile(filepath.Join("..", "..", "nexus.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Ingress.BuilderSyncRequestsPerSecond != 1000 || cfg.Ingress.BuilderSyncBurst != 2000 {
		t.Fatalf("example: %d/s burst %d", cfg.Ingress.BuilderSyncRequestsPerSecond, cfg.Ingress.BuilderSyncBurst)
	}
	t.Setenv("NEXUS_INGRESS_BUILDER_SYNC_REQUESTS_PER_SECOND", "300")
	t.Setenv("NEXUS_INGRESS_BUILDER_SYNC_BURST", "600")
	cfg = Load()
	if cfg.Ingress.BuilderSyncRequestsPerSecond != 300 || cfg.Ingress.BuilderSyncBurst != 600 {
		t.Fatalf("env not applied: %d/s burst %d", cfg.Ingress.BuilderSyncRequestsPerSecond, cfg.Ingress.BuilderSyncBurst)
	}
}

func TestLoadVRFKeyConfig(t *testing.T) {
	t.Setenv("NEXUS_VRF_KEY_FILES", "/etc/nexus/vrf-2.key, /etc/nexus/vrf-1.key")
	t.Setenv("NEXUS_VRF_KEY_PASSWORD_FILE", "/etc/nexus/vrf.pass")

	cfg := Load()
	if len(cfg.Identity.VRFKeyFiles) != 2 || cfg.Identity.VRFKeyFiles[0] != "/etc/nexus/vrf-2.key" || cfg.Identity.VRFKeyFiles[1] != "/etc/nexus/vrf-1.key" {
		t.Fatalf("vrf key files = %q", cfg.Identity.VRFKeyFiles)
	}
	if cfg.Identity.VRFKeyPasswordFile != "/etc/nexus/vrf.pass" {
		t.Fatalf("vrf key password file = %q", cfg.Identity.VRFKeyPasswordFile)
	}
}

func TestLoadFileResolvesVRFKeyPathsAgainstTheConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nexus.yaml")
	body := "identity:\n  vrf_key_files: [./vrf-2.key, /abs/vrf-1.key]\n  vrf_key_password_file: ./vrf.pass\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEXUS_VRF_KEY_FILES", "")
	t.Setenv("NEXUS_VRF_KEY_PASSWORD_FILE", "")
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(dir, "vrf-2.key"), "/abs/vrf-1.key"}
	if len(cfg.Identity.VRFKeyFiles) != 2 || cfg.Identity.VRFKeyFiles[0] != want[0] || cfg.Identity.VRFKeyFiles[1] != want[1] {
		t.Fatalf("vrf key files = %q, want %q", cfg.Identity.VRFKeyFiles, want)
	}
	if cfg.Identity.VRFKeyPasswordFile != filepath.Join(dir, "vrf.pass") {
		t.Fatalf("vrf key password file = %q", cfg.Identity.VRFKeyPasswordFile)
	}
}

// ingress.output_replica_wait defaults to 2s when unset, loads from the example and the
// environment, and must be positive and below MaxOutputReplicaWait.
func TestOutputReplicaWaitSettings(t *testing.T) {
	cfg := defaults()
	if got := cfg.Ingress.ReplicaWait(); got != DefaultOutputReplicaWait || DefaultOutputReplicaWait != 2*time.Second {
		t.Fatalf("default wait = %v", got)
	}
	if err := cfg.ValidateTransport(); err != nil {
		t.Fatalf("default wait: %v", err)
	}
	for _, bad := range []time.Duration{-time.Second, MaxOutputReplicaWait} {
		cfg.Ingress.OutputReplicaWait = bad
		if err := cfg.ValidateTransport(); err == nil {
			t.Fatalf("wait %v was accepted", bad)
		}
	}
	cfg.Ingress.OutputReplicaWait = MaxOutputReplicaWait - time.Millisecond
	if err := cfg.ValidateTransport(); err != nil || cfg.Ingress.ReplicaWait() != MaxOutputReplicaWait-time.Millisecond {
		t.Fatalf("wait just below the limit: %v", err)
	}
	example, err := LoadFile(filepath.Join("..", "..", "nexus.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.Ingress.ReplicaWait() != 2*time.Second || example.Ingress.OutputReplicaWait != 2*time.Second {
		t.Fatalf("example: %v", example.Ingress.OutputReplicaWait)
	}
	t.Setenv("NEXUS_INGRESS_OUTPUT_REPLICA_WAIT", "500ms")
	if got := Load().Ingress.ReplicaWait(); got != 500*time.Millisecond {
		t.Fatalf("env: %v", got)
	}
}

// ingress.diffusion_timeout.work_factor: 0 (unset) means 1; otherwise it must be a number in
// [1, MaxDiffusionWorkFactor]. It is read from YAML.
func TestDiffusionTimeoutWorkFactor(t *testing.T) {
	cfg := defaults()
	if cfg.Ingress.DiffusionTimeout.WorkFactor != 0 {
		t.Fatalf("default work_factor = %v", cfg.Ingress.DiffusionTimeout.WorkFactor)
	}
	for _, ok := range []float64{0, 1, 1.5, 3, MaxDiffusionWorkFactor} {
		cfg.Ingress.DiffusionTimeout.WorkFactor = ok
		if err := cfg.ValidateTransport(); err != nil {
			t.Fatalf("work_factor %v: %v", ok, err)
		}
	}
	for _, bad := range []float64{0.5, -1, MaxDiffusionWorkFactor + 0.1, math.NaN(), math.Inf(1)} {
		cfg.Ingress.DiffusionTimeout.WorkFactor = bad
		if err := cfg.ValidateTransport(); err == nil || !strings.Contains(err.Error(), "work_factor") {
			t.Fatalf("work_factor %v was accepted: %v", bad, err)
		}
	}
	path := filepath.Join(t.TempDir(), "nexus.yaml")
	if err := os.WriteFile(path, []byte("ingress:\n  diffusion_timeout:\n    block_interval: 800ms\n    queue_wait: 30m\n    work_factor: 3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := loaded.Ingress.DiffusionTimeout; got.WorkFactor != 3 || got.QueueWait != 30*time.Minute || got.BlockInterval != 800*time.Millisecond {
		t.Fatalf("loaded %+v", got)
	}
}
