package config

// AuditMaterialConfig is the V1 audit material plane of a Task Builder (C4).
// Both switches default to false; with both off nothing of C4 starts: no
// goroutine, listener, chain read or transaction.
type AuditMaterialConfig struct {
	// HeartbeatEnabled starts the MsgBuilderHeartbeat sender with its
	// self-check gates (C4 §2.1 第 3 条).
	HeartbeatEnabled bool `yaml:"heartbeat_enabled"`
	// Enabled starts the AuditMaterialService listener, the receipt outbox,
	// the DC probes and the cleanup.
	Enabled bool `yaml:"enabled"`
	// ListenAddr is the AuditMaterialService listener (its own port; the
	// ingress request path is untouched).
	ListenAddr string `yaml:"listen_addr"`
	// StoreDir holds the material WAL (Pebble); default <data_dir>/c4material.
	StoreDir string `yaml:"store_dir"`
	// RunlogPath is the append-only outage runlog; default
	// <data_dir>/outage_runlog.jsonl.
	RunlogPath string `yaml:"runlog_path"`
	// HeartbeatIntervalFallback is used while the chain parameter is unset (15).
	HeartbeatIntervalFallback uint64 `yaml:"heartbeat_interval_fallback"`
	// BlockTimeMs estimates chain lag from a stalled head (500).
	BlockTimeMs uint64 `yaml:"block_time_ms"`
	// MaxBundleBytes bounds an envelope (256 MiB).
	MaxBundleBytes uint64 `yaml:"max_bundle_bytes"`
	// DataCenters are the S3 gateways, in preference order.
	DataCenters []AuditDataCenterConfig `yaml:"data_centers"`
	// WorkerKeyEndpoints maps a Worker operator address to its Cortex
	// AuditKeyService base URL. The chain registers no Cortex endpoint kind for
	// it yet, so this is the only resolver.
	WorkerKeyEndpoints map[string]string `yaml:"worker_key_endpoints"`
}

// AuditDataCenterConfig is one S3 gateway. Secrets come from environment
// variables named here, never from the file.
type AuditDataCenterConfig struct {
	ID       string `yaml:"id"`
	Endpoint string `yaml:"endpoint"`
	Region   string `yaml:"region"`
	Bucket   string `yaml:"bucket"`
	// Each *Env names two variables: <NAME>_ACCESS_KEY and <NAME>_SECRET_KEY.
	AdminEnv      string `yaml:"admin_env"`
	UploaderEnv   string `yaml:"uploader_env"`
	DownloaderEnv string `yaml:"downloader_env"`
}
