package config

// AuditMaterialConfig is the V1 audit material plane of a Task Builder (C4).
// Both switches default to false; with both off nothing of C4 starts: no
// goroutine, route, chain read or transaction.
type AuditMaterialConfig struct {
	// HeartbeatEnabled starts the MsgBuilderHeartbeat sender with its
	// self-check gates (C4 §2.1 第 3 条).
	HeartbeatEnabled bool `yaml:"heartbeat_enabled"`
	// Enabled serves AuditMaterialService on the ingress listener (which must
	// terminate TLS: the requests and replies carry the per-object keys) and
	// starts the receipt outbox, the DC probes and the cleanup.
	Enabled bool `yaml:"enabled"`
	// StoreDir holds the material WAL (Pebble); default <data_dir>/c4material.
	StoreDir string `yaml:"store_dir"`
	// KeyDir is the ramfs directory of the per-object keys; default
	// /mnt/trueopen-ramfs/nexus-keystore. The start fails unless it is on a
	// ramfs mount (per /proc/mounts).
	KeyDir string `yaml:"key_dir"`
	// KeyDirAllowNonRAMFS skips the ramfs check. Tests only: a key on a disk
	// file system may reach swap or persistent storage.
	KeyDirAllowNonRAMFS bool `yaml:"key_dir_allow_non_ramfs"`
	// RunlogPath is the append-only outage runlog; default
	// <data_dir>/outage_runlog.jsonl.
	RunlogPath string `yaml:"runlog_path"`
	// HeartbeatIntervalFallback is used while the chain parameter is unset (15).
	HeartbeatIntervalFallback uint64 `yaml:"heartbeat_interval_fallback"`
	// ReferenceGRPCAddrs are other nodes of the network (gRPC, same address
	// rules as chain.grpc_addr) whose heights the chain-lag gate compares the
	// local node with; the gate trips when the local node is more than five
	// blocks behind the highest of them or reports that it is catching up.
	ReferenceGRPCAddrs []string `yaml:"reference_grpc_addrs"`
	// MaxBundleBytes bounds an envelope (256 MiB).
	MaxBundleBytes uint64 `yaml:"max_bundle_bytes"`
	// ConfirmMemoryBytes bounds the memory the confirmations in progress may
	// hold together, counted as three times each envelope (the envelope,
	// its plaintext and the unpacked files); a confirmation that does not fit
	// waits for one to finish. Default 1 GiB: one 256 MiB envelope with room
	// for small ones beside it.
	ConfirmMemoryBytes uint64 `yaml:"confirm_memory_bytes"`
	// DataCenters are the S3 gateways, in preference order.
	DataCenters []AuditDataCenterConfig `yaml:"data_centers"`
}

// AuditDataCenterConfig is one S3 gateway. Secrets come from environment
// variables named here, never from the file.
type AuditDataCenterConfig struct {
	ID string `yaml:"id"`
	// Endpoint is where nexus itself reaches the gateway (e.g.
	// http://127.0.0.1:8333).
	Endpoint string `yaml:"endpoint"`
	// PresignEndpoint is the gateway's public address that the presigned
	// upload and download addresses name (https://host[:port], no path), for
	// Workers and Verifiers that cannot reach Endpoint. A reverse proxy there
	// must forward the path and the Host header unchanged to Endpoint (the
	// signature covers the host) and accept bodies up to max_bundle_bytes.
	// Empty: Endpoint.
	PresignEndpoint string `yaml:"presign_endpoint"`
	Region          string `yaml:"region"`
	Bucket          string `yaml:"bucket"`
	// Each *Env names two variables: <NAME>_ACCESS_KEY and <NAME>_SECRET_KEY.
	AdminEnv      string `yaml:"admin_env"`
	UploaderEnv   string `yaml:"uploader_env"`
	DownloaderEnv string `yaml:"downloader_env"`
}
