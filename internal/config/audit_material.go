package config

import (
	"fmt"
	"net/netip"
	"strings"
)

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
	// KeyServiceAllowedPrivateCIDRs are non-public networks the audit key fetch may dial besides
	// public addresses, for Workers whose key service is reached over a tunnel or a private network
	// (e.g. 127.0.0.1/32). Default empty: public addresses only. See KeyServicePrefixes.
	KeyServiceAllowedPrivateCIDRs []string `yaml:"key_service_allowed_private_cidrs"`
	// ReplicasEnabled keeps a copy of the locked material of every sampled task
	// this Task Builder is selected for, serves it to the task's Verifiers, and
	// hands material and key (sealed to their registered service key) to the
	// task's other Task Builders. Default off. It needs v1.events, a presign
	// endpoint the other Task Builders reach, and data centers of its own: a copy
	// in storage the holder shares is lost together with the original.
	ReplicasEnabled bool `yaml:"replicas_enabled"`
	// DataCenters are the S3 gateways, in preference order.
	DataCenters []AuditDataCenterConfig `yaml:"data_centers"`
}

// privateNetworks are the networks key_service_allowed_private_cidrs may open: loopback, RFC 1918,
// carrier-grade NAT and IPv6 unique local. Link-local (cloud metadata) is not among them.
var privateNetworks = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
}

// KeyServicePrefixes parses KeyServiceAllowedPrivateCIDRs. Each entry must be a CIDR with no host
// bits set that lies inside one private network.
func (c AuditMaterialConfig) KeyServicePrefixes() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, raw := range c.KeyServiceAllowedPrivateCIDRs {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("audit_material.key_service_allowed_private_cidrs: %w", err)
		}
		if p != p.Masked() {
			return nil, fmt.Errorf("audit_material.key_service_allowed_private_cidrs: %s has host bits set, use %s", p, p.Masked())
		}
		private := false
		for _, n := range privateNetworks {
			private = private || (n.Contains(p.Addr()) && p.Bits() >= n.Bits())
		}
		if !private {
			return nil, fmt.Errorf("audit_material.key_service_allowed_private_cidrs: %s is not inside a loopback or private network", p)
		}
		out = append(out, p)
	}
	return out, nil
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
