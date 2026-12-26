// Package config loads and validates the nexus startup configuration.
// Configuration precedence: defaults < YAML < environment variables < cobra flag; hot reload is not supported.
package config

import (
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/TrueOpen/wire/dispatch"
)

type Config struct {
	DataDir        string               `yaml:"data_dir"`
	Log            LogConfig            `yaml:"log"`
	Ingress        IngressConfig        `yaml:"ingress"`
	Security       SecurityConfig       `yaml:"security"`
	Chain          ChainConfig          `yaml:"chain"`
	Hub            HubConfig            `yaml:"hub"`
	Identity       IdentityConfig       `yaml:"identity"`
	PayloadStorage PayloadStorageConfig `yaml:"payload_storage"`
	OutputDelivery OutputDeliveryConfig `yaml:"output_delivery"`
	TaskData       TaskDataConfig       `yaml:"task_data"`
	Dispatch       DispatchConfig       `yaml:"dispatch"`
	SupportRelay   SupportRelayConfig   `yaml:"support_relay"`
	ShieldRelay    ShieldRelayConfig    `yaml:"shield_relay"`
	NodeInventory  NodeInventoryConfig  `yaml:"node_inventory"`
	Diffusion      DiffusionConfig      `yaml:"diffusion"`
	FastTrack      FastTrackConfig      `yaml:"fast_track"`
	SubLease       SubLeaseConfig       `yaml:"sublease"`
	Microbatch     MicrobatchConfig     `yaml:"microbatch"`
	Aggregator     AggregatorConfig     `yaml:"aggregator"`
	Canary         CanaryConfig         `yaml:"canary"`
	BillingCheck   BillingCheckConfig   `yaml:"billing_check"`
	InlineMedia    InlineMediaConfig    `yaml:"inline_media"`
	Probe          ProbeConfig          `yaml:"probe"`
	// V1 holds the V1 off-chain wiring: the event bus and the per-package sections (config/v1*.go).
	V1 V1Config `yaml:"v1"`
	// AuditMaterial is the V1 audit material plane and heartbeat (C4); both
	// switches default to off.
	AuditMaterial AuditMaterialConfig `yaml:"audit_material"`
	// TEE configures AMD SEV-SNP Confidential VM attestation, in-TEE key bootstrap,
	// and memory/encrypted-storage hardening; disabled by default.
	TEE TEEConfig `yaml:"tee"`
}

// BillingCheckConfig controls Nexus's async off-chain token/audio billing verification
// and zero-chain-wait verified usage endpoint (dev/D5/TASK.md:10-13, dev/C6/DESIGN.md §2.1-2.3).
// Disabled (false) by default so baseline behavior is 100% preserved unless opted in.
type BillingCheckConfig struct {
	Enabled                   bool   `yaml:"enabled"`
	Workers                   int    `yaml:"workers"`
	QueueSize                 int    `yaml:"queue_size"`
	AudioDurationToleranceBps uint64 `yaml:"audio_duration_tolerance_bps"`
	// PromptTemplateOverheadTokens is the Builder-wide chat-template allowance of the prompt-token
	// upper bound (0: dispatch.DefaultPromptTemplateOverheadTokens, 64). A profile spec's
	// prompt_template_overhead_tokens applies when larger: the allowance used is the larger of the
	// two, so raising this value widens the bound of every profile, including the ones whose spec
	// sets a smaller value (deploy/billing-specs/README.md).
	PromptTemplateOverheadTokens uint64 `yaml:"prompt_template_overhead_tokens"`
	SpecDir                      string `yaml:"spec_dir"`
	// HFHubCache is a Hugging Face hub cache directory (<hub>/models--<owner>--<name>/snapshots/
	// <revision>/). A spec profile that pins its tokenizer by sha256 and names hf_repo +
	// hf_revision is also looked up there when the file is not in spec_dir; the sha256 is checked
	// either way. Empty: spec_dir only.
	HFHubCache        string `yaml:"hf_hub_cache"`
	AudioStoreBaseURL string `yaml:"audio_store_base_url"`
}

// Validate checks BillingCheckConfig limits (audio tolerance 0=default or 10..2000 bps per C6/D5).
func (c BillingCheckConfig) Validate() error {
	if c.Workers < 0 || c.QueueSize < 0 {
		return fmt.Errorf("billing_check workers and queue_size must not be negative")
	}
	if c.AudioDurationToleranceBps != 0 &&
		(c.AudioDurationToleranceBps < dispatch.MinAudioDurationToleranceBps ||
			c.AudioDurationToleranceBps > dispatch.MaxAudioDurationToleranceBps) {
		return fmt.Errorf(
			"billing_check audio_duration_tolerance_bps %d must be 0 (default) or within [%d, %d]",
			c.AudioDurationToleranceBps,
			dispatch.MinAudioDurationToleranceBps,
			dispatch.MaxAudioDurationToleranceBps,
		)
	}
	if rawURL := strings.TrimSpace(c.AudioStoreBaseURL); rawURL != "" {
		parsed, err := url.Parse(rawURL)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return fmt.Errorf("billing_check audio_store_base_url %q must be an http(s) URL", rawURL)
		}
	}
	return nil
}

// InlineMediaConfig controls zero-chain-wait direct streaming of small multimedia
// outputs (<= MaxOutputBytes) with on-the-fly SHA-256 verification (dev/D5/TASK.md:13-14).
// MaxOutputBytes defaults to 0 (off). 8388608 (8 MiB) covers images, speech and the video outputs
// seen so far (largest 4.3 MB); the protocol ceiling is 16 MiB. Larger outputs take the normal path.
type InlineMediaConfig struct {
	MaxOutputBytes uint64        `yaml:"max_output_bytes"`
	RetentionTTL   time.Duration `yaml:"retention_ttl"`
	// UploadTimeout bounds one Worker upload end to end (authentication and body); 0 means 10s.
	// Inline delivery is only an accelerator, so a slow upload is dropped rather than waited for.
	UploadTimeout time.Duration `yaml:"upload_timeout"`
	// MaxRetainedBytes caps the output bytes the relay holds in memory across all tasks; 0 means
	// 256 MiB. A full relay answers uploads 503 and the Worker's normal upload path carries on.
	MaxRetainedBytes uint64 `yaml:"max_retained_bytes"`
	// ConflictRetention is how long the signed material of an output hash mismatch (inline
	// delivery vs committed output) is kept for evidence; 0 means 24h.
	ConflictRetention time.Duration `yaml:"conflict_retention"`
	// RequireOutputChunkSignature refuses inline uploads that do not carry the Worker's
	// output-chunk signature (the on-chain equivocation evidence). Off by default so Workers that
	// predate the header keep working; the API decides whether it serves a delivery without it.
	RequireOutputChunkSignature bool `yaml:"require_output_chunk_signature"`
	// AllowedWorkers, when not empty, limits the relay to these Worker operator addresses; an
	// inline upload from any other Worker is answered 403 and that Worker's normal upload path
	// carries on. Empty (the default) puts no limit here: whether a delivery is served to a user
	// is the API's decision, which keeps its own allowlist.
	AllowedWorkers []string `yaml:"allowed_workers"`
	// AttemptWait is how long an upload whose Worker signature checks out may wait for its task's
	// dispatch attempt to be booked on this Builder; 0 means 2s, a negative value turns the wait
	// off. A Worker starts computing once its accept is on the stream, so with a fast model its
	// upload can arrive before this Builder has handled the accept; refusing it then sends the
	// output down the slow path for no reason.
	AttemptWait time.Duration `yaml:"attempt_wait"`
	// MaxAttemptWaiters caps the uploads without an attempt being checked or waiting at once; 0
	// means 64. An upload past the cap is refused at once, before any chain read.
	MaxAttemptWaiters int `yaml:"max_attempt_waiters"`
}

// Validate checks InlineMediaConfig limits.
func (c InlineMediaConfig) Validate() error {
	if c.MaxOutputBytes > dispatch.MaxInlineOutputBytes {
		return fmt.Errorf("inline_media.max_output_bytes %d must not exceed %d; 0 disables inline media", c.MaxOutputBytes, dispatch.MaxInlineOutputBytes)
	}
	if c.RetentionTTL < 0 {
		return fmt.Errorf("inline_media.retention_ttl must not be negative")
	}
	if c.UploadTimeout < 0 {
		return fmt.Errorf("inline_media.upload_timeout must not be negative")
	}
	if c.ConflictRetention < 0 {
		return fmt.Errorf("inline_media.conflict_retention must not be negative")
	}
	if c.MaxAttemptWaiters < 0 {
		return fmt.Errorf("inline_media.max_attempt_waiters must not be negative")
	}
	for _, op := range c.AllowedWorkers {
		if _, err := dispatch.AddressBytes(strings.TrimSpace(op)); err != nil {
			return fmt.Errorf("inline_media.allowed_workers: %q is not a canonical operator address: %v", op, err)
		}
	}
	if c.MaxRetainedBytes != 0 && c.MaxRetainedBytes < c.MaxOutputBytes {
		return fmt.Errorf("inline_media.max_retained_bytes %d must be at least max_output_bytes %d", c.MaxRetainedBytes, c.MaxOutputBytes)
	}
	return nil
}

// DiffusionConfig covers diffusion order handling that is local to this Builder.
type DiffusionConfig struct {
	LoraStore LoraStoreConfig `yaml:"lora_store"`
}

// LoraStoreConfig is the LoRA store of wire docs/ANCHOR_DIFFUSION_LORA_V1.md section 5.1, served
// on the ingress port at /v1/loras/. Dir empty disables it: the routes answer 404 and every order
// naming a LoRA is refused lora_unavailable. Several Builders on one host may share Dir. Uploads
// need the bearer token read from UploadTokenFile; without one this Builder serves reads only.
type LoraStoreConfig struct {
	Dir             string `yaml:"dir"`
	UploadTokenFile string `yaml:"upload_token_file"`
	MasterKeyHex    string `yaml:"master_key_hex"`
	MasterKeyFile   string `yaml:"master_key_file"`
	// AllowedHosts optionally restricts the HTTP Host values accepted for CASAuthV2 targetHost
	// signatures (e.g. ["builder.example:8080"]). When empty, hosts from identity.public_endpoint
	// and identity.service_endpoints are used if configured (R3-NW-02).
	AllowedHosts []string `yaml:"allowed_hosts"`
	// DisableCASAuthV1 rejects legacy target-unbound CASAuthV1 download headers when true (default
	// false for rolling-upgrade compatibility with older Cortex nodes, R3-NW-02 / NX-S5).
	DisableCASAuthV1 bool `yaml:"disable_cas_auth_v1"`
	// Limits on transfers and on what one uploader may hold; zero takes the lorastore defaults.
	MaxConcurrentUploads     int `yaml:"max_concurrent_uploads"`
	MaxConcurrentDownloads   int `yaml:"max_concurrent_downloads"`
	MaxDownloadsPerRequester int `yaml:"max_downloads_per_requester"`
	// ReservedDownloads of the download slots serve only the Worker or a drawn panel member of a
	// task naming the file; 0 = the lorastore default, negative = none.
	ReservedDownloads         int   `yaml:"reserved_downloads"`
	UploaderMaxBytes          int64 `yaml:"uploader_max_bytes"`
	UploaderMaxFiles          int   `yaml:"uploader_max_files"`
	UploadsPerUploaderPerHour int   `yaml:"uploads_per_uploader_per_hour"`
	MinTransferBytesPerSecond int64 `yaml:"min_transfer_bytes_per_second"`
	// MinDownloadBytesPerSecond is the slowest download served (0 = the lorastore default); the
	// timeout check of an order naming LoRA files assumes the Worker downloads at this rate.
	MinDownloadBytesPerSecond int64 `yaml:"min_download_bytes_per_second"`
	// RetainAfterFinalityBlocks is how long a file is kept after the last task naming it is final
	// (0 = DefaultLoraRetainAfterFinalityBlocks); OrphanTTL is how long a file no task named is
	// kept after its upload (0 = DefaultLoraOrphanTTL); GCInterval paces the sweep (0 = 10 min).
	RetainAfterFinalityBlocks uint64        `yaml:"retain_after_finality_blocks"`
	OrphanTTL                 time.Duration `yaml:"orphan_ttl"`
	GCInterval                time.Duration `yaml:"gc_interval"`
}

// DefaultLoraRetainAfterFinalityBlocks and DefaultLoraOrphanTTL are the LoRA store's retention
// defaults.
const (
	DefaultLoraRetainAfterFinalityBlocks = uint64(2000)
	DefaultLoraOrphanTTL                 = 7 * 24 * time.Hour
	DefaultLoraGCInterval                = 10 * time.Minute
)

// Validate checks the LoRA store settings.
func (c LoraStoreConfig) Validate() error {
	if c.Dir == "" && c.UploadTokenFile != "" {
		return fmt.Errorf("diffusion.lora_store.upload_token_file needs diffusion.lora_store.dir")
	}
	if strings.TrimSpace(c.MasterKeyHex) != "" && strings.TrimSpace(c.MasterKeyFile) != "" {
		return fmt.Errorf("diffusion.lora_store: master_key_hex and master_key_file must not be set together")
	}
	if rawHex := strings.TrimSpace(c.MasterKeyHex); rawHex != "" {
		if _, err := parseCASMasterKeyHex(rawHex); err != nil {
			return fmt.Errorf("diffusion.lora_store.master_key_hex: %w", err)
		}
	}
	for i, rawHost := range c.AllowedHosts {
		trimmed := strings.TrimSpace(rawHost)
		if trimmed == "" {
			return fmt.Errorf("diffusion.lora_store.allowed_hosts[%d] must not be empty", i)
		}
		if strings.Contains(trimmed, "://") {
			parsed, err := url.Parse(trimmed)
			if err != nil || parsed.Host == "" {
				return fmt.Errorf("diffusion.lora_store.allowed_hosts[%d] %q: invalid URL host", i, rawHost)
			}
		} else if strings.ContainsAny(trimmed, "/?# \t\r\n") {
			return fmt.Errorf("diffusion.lora_store.allowed_hosts[%d] %q must be host or host:port", i, rawHost)
		}
	}
	if c.MaxConcurrentUploads < 0 || c.MaxConcurrentDownloads < 0 || c.MaxDownloadsPerRequester < 0 || c.UploaderMaxBytes < 0 ||
		c.UploaderMaxFiles < 0 || c.UploadsPerUploaderPerHour < 0 || c.MinTransferBytesPerSecond < 0 || c.MinDownloadBytesPerSecond < 0 ||
		c.OrphanTTL < 0 || c.GCInterval < 0 {
		return fmt.Errorf("diffusion.lora_store limits must not be negative")
	}
	if c.MaxConcurrentDownloads > 0 && c.ReservedDownloads > c.MaxConcurrentDownloads {
		return fmt.Errorf("diffusion.lora_store.reserved_downloads %d is above max_concurrent_downloads %d", c.ReservedDownloads, c.MaxConcurrentDownloads)
	}
	return nil
}

func parseCASMasterKeyHex(raw string) ([]byte, error) {
	clean := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(raw), "0x"), "0X")
	if len(clean) != 64 {
		return nil, fmt.Errorf("must be 64 hex characters (32 bytes), got length %d", len(clean))
	}
	key, err := hex.DecodeString(clean)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("invalid 32-byte hex key")
	}
	allZero := true
	for _, b := range key {
		if b != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return nil, fmt.Errorf("master key must not be all zeros")
	}
	return key, nil
}

// ResolveMasterKey returns the configured 32-byte MediaCAS DEK-wrapping master key, or (nil, nil)
// when unset (non-production mode persists and reloads <dir>/.master.key with mode 0600).
func (c LoraStoreConfig) ResolveMasterKey() ([]byte, error) {
	inlineHex := strings.TrimSpace(c.MasterKeyHex)
	keyFile := strings.TrimSpace(c.MasterKeyFile)
	if inlineHex != "" && keyFile != "" {
		return nil, fmt.Errorf("diffusion.lora_store: master_key_hex and master_key_file must not be set together")
	}
	if keyFile != "" {
		b, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, fmt.Errorf("read diffusion.lora_store.master_key_file: %w", err)
		}
		return parseCASMasterKeyHex(string(b))
	}
	if inlineHex != "" {
		return parseCASMasterKeyHex(inlineHex)
	}
	return nil, nil
}

// UploadToken reads the upload token ("" when no token file is set).
func (c LoraStoreConfig) UploadToken() (string, error) {
	if c.UploadTokenFile == "" {
		return "", nil
	}
	b, err := os.ReadFile(c.UploadTokenFile)
	if err != nil {
		return "", fmt.Errorf("read diffusion.lora_store.upload_token_file: %w", err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return "", fmt.Errorf("diffusion.lora_store.upload_token_file %q is empty", c.UploadTokenFile)
	}
	return token, nil
}

type PayloadStorageConfig struct {
	MaxBytes int `yaml:"max_bytes"`
}

type OutputDeliveryConfig struct {
	RequirePlaintextOutput bool          `yaml:"require_plaintext_output"`
	MaxBytes               int           `yaml:"output_max_bytes"`
	PlaintextTTL           time.Duration `yaml:"plaintext_ttl"`
	TombstoneTTL           time.Duration `yaml:"tombstone_ttl"`
	SweepInterval          time.Duration `yaml:"sweep_interval"`
}

type TaskDataConfig struct {
	InlineMaxBytes             uint64 `yaml:"inline_max_bytes"`
	ChunkSizeBytes             uint64 `yaml:"chunk_size_bytes"`
	MaxRangeBytes              uint64 `yaml:"max_range_bytes"`
	MaxBlobBytes               uint64 `yaml:"max_blob_bytes"`
	SpoolReservationBytes      uint64 `yaml:"spool_reservation_bytes"`
	DiskAcceptWatermarkPercent uint32 `yaml:"disk_accept_watermark_percent"`
	// RequestTTLBlocks is how many Task Chain blocks ahead an OpenTask request may expire; the
	// default 120 is about 60 s at 0.5 s blocks.
	RequestTTLBlocks uint64 `yaml:"request_ttl_blocks"`
	// UserRequestsPerMinute caps the Task data requests one user account may make per minute; a
	// request over the cap is refused before its nonce is stored. 0 disables the cap.
	UserRequestsPerMinute uint32        `yaml:"user_requests_per_minute"`
	RetentionLeaseBlocks  uint64        `yaml:"retention_lease_blocks"`
	SweepInterval         time.Duration `yaml:"sweep_interval"`
	// SweepSecond is the second of the minute a sweep starts at when SweepInterval is whole minutes.
	// Shared hosts and chain nodes are slowest around the full minute; the Builders of a group
	// should use seconds well apart, so they do not ask the chain at the same time.
	SweepSecond uint32 `yaml:"sweep_second"`
	// CleanupRecheckInterval is how long the sweep waits before it asks the chain again about a task
	// whose evidence cleanup had not started (each wait is drawn from half to the whole of it); 0
	// asks at every sweep. A task's objects are deleted at most this long after its cleanup starts.
	CleanupRecheckInterval time.Duration `yaml:"cleanup_recheck_interval"`
	// TombstoneRetentionBlocks is how long, in blocks, a deleted object's tombstone is kept after
	// max(deletion height, retention height) before the sweep reclaims it; 0 keeps tombstones
	// forever. The unit is blocks, not time: the default is about 7 days at 5-second blocks.
	TombstoneRetentionBlocks uint64 `yaml:"tombstone_retention_blocks"`
	// OutputStream is the streaming OUTPUT data plane.
	OutputStream OutputStreamConfig `yaml:"output_stream"`
}

// OutputStreamConfig covers streaming OUTPUT upload and subscription. Enabled by default: Cortex
// delivers OUTPUT only over this stream. When Enabled is false, UploadTaskOutputStream and the
// streaming SubscribeOutput / AckOutput return Unimplemented — no OUTPUT can be uploaded at all.
//
// The limits that decide whether a stream is valid must be identical across every Nexus in the
// network. The frame count limit and the minimum frame size come from the chain task params
// evidence.max_output_mmr_leaves and evidence.min_output_stream_frame_bytes, read once at startup
// (both are genesis-only); see WithChainLimits. The other two are local and must still be set to the
// same value on every Nexus: max_attachment_bytes and task_data.chunk_size_bytes, which is also the
// per-frame text limit. Differing values mean the same frame is accepted by one node and rejected by
// another, and Verifiers can then no longer fetch the complete data.
// SubscriberBufferFrames only affects local subscribers and may differ per node.
type OutputStreamConfig struct {
	Enabled bool `yaml:"enabled"`
	// MaxOutputMMRLeaves is an optional cross-check of the chain parameter max_output_mmr_leaves
	// (the maximum frame count): 0 takes the chain value, any other value must equal it.
	MaxOutputMMRLeaves uint64 `yaml:"max_output_mmr_leaves"`
	// MinFrameBytes is an optional cross-check of the chain parameter min_output_stream_frame_bytes
	// (the minimum bytes per frame, except for the last frame): 0 takes the chain value, any other
	// value must equal it.
	MinFrameBytes uint64 `yaml:"min_output_stream_frame_bytes"`
	// MaxAttachmentBytes is the per-frame attachment limit; 0 means attachments are rejected (must be identical across Nexus instances until the protocol settles it).
	MaxAttachmentBytes uint64 `yaml:"max_attachment_bytes"`
	// SubscriberBufferFrames is the buffered frame count per subscriber; subscribers that fall behind are disconnected.
	SubscriberBufferFrames uint32 `yaml:"subscriber_buffer_frames"`
	// MaxStreamBytes bounds the OUTPUT text one streamed upload may write, and is what an open
	// stream reserves against spool_reservation_bytes. 0 takes max_blob_bytes (the bound before this
	// setting existed). Output streams carry text only (media outputs are whole-object uploads), so
	// the default is DefaultOutputStreamMaxBytes rather than the 1 GiB object bound, which let only
	// four streams be open at once against the default 4 GiB spool.
	MaxStreamBytes uint64 `yaml:"max_stream_bytes"`
	// MaxBytesPerToken is the most bytes one generated token may add to a text output, used with
	// the chain's generation.max_output_tokens to check at startup that MaxStreamBytes can hold
	// the largest output an order may ask for (CheckStreamBound). 0 takes DefaultMaxBytesPerToken.
	MaxBytesPerToken uint64 `yaml:"max_bytes_per_token"`
}

// DefaultMaxBytesPerToken is the default task_data.output_stream.max_bytes_per_token. A token
// is a run of bytes of a byte-level BPE vocabulary; 128 bytes covers the long whitespace and
// repeated-punctuation tokens of the vocabularies seen so far with room to spare. It is a stated
// assumption, not a value read from the registered models: raise it for a model with longer tokens.
const DefaultMaxBytesPerToken = 128

// CheckStreamBound refuses an output stream bound that cannot hold the largest output an order
// may ask for: maxOutputTokens (the chain's generation.max_output_tokens) times the bytes per
// token. Without the check an honest Worker could finish an order whose output then cannot be
// delivered (the stream refuses the frames past the bound), and get no Fin and no receipt.
func (c OutputStreamConfig) CheckStreamBound(maxBlob, maxOutputTokens uint64) error {
	if maxOutputTokens == 0 {
		return nil
	}
	perToken := c.MaxBytesPerToken
	if perToken == 0 {
		perToken = DefaultMaxBytesPerToken
	}
	need := maxOutputTokens * perToken
	if maxOutputTokens > 0 && need/maxOutputTokens != perToken {
		need = ^uint64(0)
	}
	if bound := c.EffectiveMaxStreamBytes(maxBlob); bound < need {
		return fmt.Errorf("task_data.output_stream: the stream bound %d bytes (max_stream_bytes, at most max_blob_bytes %d) "+
			"cannot hold the largest output the chain allows: generation.max_output_tokens %d x max_bytes_per_token %d = %d bytes; "+
			"raise task_data.output_stream.max_stream_bytes (and max_blob_bytes if needed)", bound, maxBlob, maxOutputTokens, perToken, need)
	}
	return nil
}

// DefaultOutputStreamMaxBytes is the default task_data.output_stream.max_stream_bytes: 32 MiB. A
// text order's output is its generated tokens' bytes; at the chain's largest output bound
// (131072 tokens) and a generous 128 bytes per token that is 16 MiB, so 32 MiB keeps twice that
// headroom while 128 streams fit in the default 4 GiB spool.
const DefaultOutputStreamMaxBytes = 32 << 20

// EffectiveMaxStreamBytes is MaxStreamBytes, or maxBlob when it is 0 or above it.
func (c OutputStreamConfig) EffectiveMaxStreamBytes(maxBlob uint64) uint64 {
	if c.MaxStreamBytes == 0 || c.MaxStreamBytes > maxBlob {
		return maxBlob
	}
	return c.MaxStreamBytes
}

func (c OutputStreamConfig) Validate(chunkSize uint64) error {
	if !c.Enabled {
		return nil
	}
	switch {
	case c.MinFrameBytes > chunkSize:
		return fmt.Errorf("task_data.output_stream min_output_stream_frame_bytes must not exceed chunk_size_bytes")
	case c.SubscriberBufferFrames == 0:
		return fmt.Errorf("task_data.output_stream subscriber_buffer_frames must be positive")
	default:
		return nil
	}
}

// WithChainLimits returns c with MaxOutputMMRLeaves and MinFrameBytes set to the chain task params.
// A non-zero configured value is only a cross-check and must equal the chain value. The chain minimum
// frame size must also fit within chunkSize (task_data.chunk_size_bytes), the per-frame text limit.
func (c OutputStreamConfig) WithChainLimits(maxOutputMMRLeaves, minFrameBytes, chunkSize uint64) (OutputStreamConfig, error) {
	switch {
	case maxOutputMMRLeaves == 0 || minFrameBytes == 0:
		return c, fmt.Errorf("chain output stream limits must be positive: max_output_mmr_leaves %d, min_output_stream_frame_bytes %d",
			maxOutputMMRLeaves, minFrameBytes)
	case c.MaxOutputMMRLeaves != 0 && c.MaxOutputMMRLeaves != maxOutputMMRLeaves:
		return c, fmt.Errorf("task_data.output_stream max_output_mmr_leaves %d differs from the chain parameter %d; remove it or set it to the chain value",
			c.MaxOutputMMRLeaves, maxOutputMMRLeaves)
	case c.MinFrameBytes != 0 && c.MinFrameBytes != minFrameBytes:
		return c, fmt.Errorf("task_data.output_stream min_output_stream_frame_bytes %d differs from the chain parameter %d; remove it or set it to the chain value",
			c.MinFrameBytes, minFrameBytes)
	case minFrameBytes > chunkSize:
		return c, fmt.Errorf("chain parameter min_output_stream_frame_bytes %d exceeds task_data.chunk_size_bytes %d",
			minFrameBytes, chunkSize)
	}
	c.MaxOutputMMRLeaves, c.MinFrameBytes = maxOutputMMRLeaves, minFrameBytes
	return c, nil
}

// MaxBuilderSyncFrameBytes bounds task_data.chunk_size_bytes, the largest output frame text: a
// Builder sync request carries a recorded winner's frames and is at most 1 MiB, which must hold a
// frame of this size with the batch header, the winner ticket and the frame's own fields. 64 KiB is
// left for those.
const MaxBuilderSyncFrameBytes = 1<<20 - 64<<10

func (c TaskDataConfig) Validate() error {
	switch {
	case c.InlineMaxBytes == 0 || c.ChunkSizeBytes == 0 || c.MaxRangeBytes == 0 ||
		c.MaxBlobBytes == 0 || c.SpoolReservationBytes == 0:
		return fmt.Errorf("task_data byte limits must be positive")
	case c.ChunkSizeBytes > c.MaxRangeBytes:
		return fmt.Errorf("task_data chunk_size_bytes must not exceed max_range_bytes")
	case c.ChunkSizeBytes > MaxBuilderSyncFrameBytes:
		return fmt.Errorf("task_data chunk_size_bytes must not exceed %d: a larger output frame does not fit a Builder sync request", MaxBuilderSyncFrameBytes)
	case c.MaxRangeBytes > c.MaxBlobBytes:
		return fmt.Errorf("task_data max_range_bytes must not exceed max_blob_bytes")
	case c.InlineMaxBytes > c.MaxBlobBytes:
		return fmt.Errorf("task_data inline_max_bytes must not exceed max_blob_bytes")
	case c.SpoolReservationBytes < c.MaxBlobBytes:
		return fmt.Errorf("task_data spool_reservation_bytes must cover max_blob_bytes")
	case c.DiskAcceptWatermarkPercent == 0 || c.DiskAcceptWatermarkPercent >= 100:
		return fmt.Errorf("task_data disk_accept_watermark_percent must be between 1 and 99")
	case c.RequestTTLBlocks == 0 || c.RetentionLeaseBlocks == 0:
		return fmt.Errorf("task_data request TTL and retention lease blocks must be positive")
	case c.SweepInterval <= 0:
		return fmt.Errorf("task_data sweep_interval must be positive")
	case c.SweepSecond > 59:
		return fmt.Errorf("task_data sweep_second must be between 0 and 59")
	case c.CleanupRecheckInterval < 0:
		return fmt.Errorf("task_data cleanup_recheck_interval must not be negative")
	default:
		return c.OutputStream.Validate(c.ChunkSizeBytes)
	}
}

// IdentityConfig is this node's own Builder identity.
// Used by the coordinator self-check (whether this node is in the active set) and the per-order rank computation.
type IdentityConfig struct {
	BuilderAddress string `yaml:"builder_address"` // this node's on-chain builder address (bech32); empty = identity not configured
	Bech32Prefix   string `yaml:"bech32_prefix"`   // account address prefix (default "trueopen"), used to derive the signer address

	KeystoreFile                string `yaml:"keystore_file"`          // path to a Cosmos SDK keys export armor file (production signing entry point)
	KeystorePassword            string `yaml:"keystore_password"`      // keystore passphrase (recommended for dev only; use PasswordFile in production)
	KeystorePasswordFile        string `yaml:"keystore_password_file"` // keystore passphrase file
	PrivateKey                  string `yaml:"private_key"`            // Cosmos armor or --unsafe --unarmored-hex private key content
	PrivateKeyHex               string `yaml:"private_key_hex"`        // legacy config compatibility: 32-byte secp256k1 private key hex
	PrivateKeyFile              string `yaml:"private_key_file"`       // Cosmos armor or --unsafe --unarmored-hex private key file
	ServiceKeystoreFile         string `yaml:"service_keystore_file"`
	ServiceKeystorePassword     string `yaml:"service_keystore_password"`
	ServiceKeystorePasswordFile string `yaml:"service_keystore_password_file"`
	// NextServiceKeystoreFile and its password file hold a second BUILDER service key next to the
	// service keystore: the replacement of a registered rotation, loaded ahead so the cutover
	// needs no restart. The chain binding picks each local key's role, so after a cutover the
	// retired key may stay configured here to keep signing messages of tasks recorded before it.
	NextServiceKeystoreFile         string `yaml:"next_service_keystore_file"`
	NextServiceKeystorePasswordFile string `yaml:"next_service_keystore_password_file"`

	// VRFKeyFiles are the Builder VRF keys (Ed25519 in the Cosmos keystore armor, mode 0600, kept
	// apart from the service key): the key registered on chain now, plus every earlier key still
	// needed to prove orders of an epoch it was active in. The chain's registered key selects one.
	VRFKeyFiles []string `yaml:"vrf_key_files"`
	// VRFKeyPasswordFile holds the passphrase of every VRF key file (mode 0600).
	VRFKeyPasswordFile string `yaml:"vrf_key_password_file"`

	PublicEndpoint string `yaml:"public_endpoint"` // the public nexus endpoint registered on chain, e.g. https://builder.example:8080
	Moniker        string `yaml:"moniker"`
	P2PHint        string `yaml:"p2p_hint"`

	// ServiceEndpoints is the ServiceDescriptorV1.endpoints submitted on chain.
	// When left empty, three entries are derived from PublicEndpoint (see builderreg.ServiceEndpoints),
	// so older deployments that only configured public_endpoint can upgrade without config changes.
	ServiceEndpoints []ServiceEndpointConfig `yaml:"service_endpoints"`

	// Deprecated: the on-chain descriptor no longer has an effective/expires height;
	// without a validity period a descriptor has no renewal window, so these two fields no longer take
	// part in any decision. They are kept only so existing nexus.yaml files still pass strict YAML
	// validation, and will be removed in the next breaking config version.
	DescriptorValidityBlocks    uint64 `yaml:"descriptor_validity_blocks"`
	DescriptorRenewBeforeBlocks uint64 `yaml:"descriptor_renew_before_blocks"`
}

// ServiceEndpointConfig is one on-chain service endpoint. Kind takes a short name from the closed three-value on-chain endpoint kind enum:
// NEXUS_GRPC / OBJECT_GATEWAY_HTTPS / HEALTH_HTTPS.
type ServiceEndpointConfig struct {
	Kind            string `yaml:"kind"`
	URI             string `yaml:"uri"`
	ProtocolVersion string `yaml:"protocol_version"` // empty takes "v1"
	TLSPubKeyHash   string `yaml:"tls_pubkey_hash"`  // optional; 64 lowercase hex characters, must not be all zero
}

type LogConfig struct {
	Level      string `yaml:"level"`        // debug/info/warn/error
	Format     string `yaml:"format"`       // text | json
	File       string `yaml:"file"`         // empty = stdout only; non-empty = also write to a file and rotate it
	MaxSizeMB  int    `yaml:"max_size_mb"`  // per-file limit, rotate once exceeded
	MaxBackups int    `yaml:"max_backups"`  // number of old files kept
	MaxAgeDays int    `yaml:"max_age_days"` // days old files are kept
	Compress   bool   `yaml:"compress"`     // gzip rotated files
}

type IngressConfig struct {
	ListenAddr string `yaml:"listen_addr"` // public :8080 (Connect: gRPC + gRPC-Web + HTTP/JSON + /healthz)
	// APIKeys gates client/gateway SDK IngressAPI procedures (OpenTask, SubscribeOutput, ResumeOutput,
	// AckOutput, GetTaskStatus, GetTaskEvents, PrepareChallenge, and user-authenticated task data /
	// roster reads) via X-API-Key. Empty = disabled. Public explorer reads (ListNodeInventories,
	// GetNodeInventory), Worker/Verifier Cortex service-key IngressAPI procedures (DispatchStream,
	// FetchTaskData, UploadTaskResultObject, UploadTaskOutputStream, FinalizeTaskResult,
	// FinalizeVerifierEvidence, SubmitInferReceipt, SubmitVerifyCommit, SubmitVerifyResult,
	// SubmitModelSupportConfirmation, ReportNodeInventory, and Cortex-authenticated GetTaskDataMetadata /
	// GetDispatchRoster), BuilderSyncService, ShieldRelayService, and HTTP routes (/v1/loras, /v1/cas,
	// /v1/fast-track) use their own protocol auth and are exempt from APIKeys (R3-NW-05).
	APIKeys []string `yaml:"api_keys"`
	// IPWhitelist restricts peer source IPs/CIDRs across all non-public IngressAPI RPCs (both client/SDK
	// AND Worker/Verifier Cortex RPCs; if non-empty, include all Cortex Worker/Verifier IPs/CIDRs as well
	// as gateway/SDK IPs). Empty = unrestricted. Public inventory reads, BuilderSyncService, and
	// ShieldRelayService remain exempt (R3-NW-05).
	IPWhitelist []string `yaml:"ip_whitelist"`
	// RequireSDKEnvelope true = every SDK request must carry a valid SDKRequestEnvelopeV2 (production);
	// false = lenient (devnet): if one is present it must verify, if absent the request passes.
	RequireSDKEnvelope bool `yaml:"require_sdk_envelope"`
	// MaxSessionGrantBlocks bounds a session grant: it is valid while
	// current_height <= expiry_height <= current_height + max_session_grant_blocks. It is off-chain
	// configuration that every Task Builder of a network must set to the same value, and the SDK must
	// issue grants inside it. 0 = DefaultMaxSessionGrantBlocks.
	MaxSessionGrantBlocks uint64 `yaml:"max_session_grant_blocks"`
	// MaxRequestTTL bounds how far ahead of this Builder's clock a signed SDK request may expire
	// (every method but OpenTask, which is bounded in blocks by task_data.request_ttl_blocks).
	// 0 = DefaultMaxRequestTTL.
	MaxRequestTTL time.Duration `yaml:"max_request_ttl"`
	// ReplayCacheMaxEntries bounds the signed SDK request nonces remembered until their expiry; a
	// full cache refuses new requests. 0 = sdkauth.DefaultReplayCacheMaxEntries (262144).
	ReplayCacheMaxEntries int `yaml:"replay_cache_max_entries"`
	// SessionKeyCacheTTLBlocks is how many blocks the session state behind a key registered on chain
	// is reused after it was read (1..10; 0 = 5). A key change seen on a session's event stream drops
	// it sooner; sessions this Builder has no task in rely on the block count alone.
	SessionKeyCacheTTLBlocks uint64 `yaml:"session_key_cache_ttl_blocks"`
	// SessionKeyLookupsPerSecond bounds the chain reads of session state on cache misses (0 = 20); a
	// miss over the budget is answered as unavailable, so the client retries.
	SessionKeyLookupsPerSecond uint32 `yaml:"session_key_lookups_per_second"`
	// BuilderSyncRequestsPerSecond and BuilderSyncBurst limit the BuilderSyncService requests of one
	// source address (0 = 1000 and 2000). The other Builders of this Builder's groups send them.
	BuilderSyncRequestsPerSecond uint32 `yaml:"builder_sync_requests_per_second"`
	BuilderSyncBurst             uint32 `yaml:"builder_sync_burst"`
	// OutputReplicaWait bounds how long SubscribeOutput / ResumeOutput (and the user's
	// GetDispatchRoster) on a Task Builders group member wait for the replica of a task the chain
	// recorded to catch up before answering the retryable NEXUS_OUTPUT_REPLICA_NOT_READY. It must
	// be below MaxOutputReplicaWait; 0 = DefaultOutputReplicaWait, a negative value is refused.
	OutputReplicaWait time.Duration `yaml:"output_replica_wait"`
	// TLS lets ingress terminate TLS itself (HTTP/2 over TLS) instead of depending on a front proxy.
	TLS IngressTLSConfig `yaml:"tls"`
	// DiffusionTimeout sizes the time an image, video or speech order needs before its inference
	// deadline. The Builder dispatches such an order only when the timeout the chain finds for its W
	// covers it (wire ANCHOR_DIFFUSION_STEP_SAMPLING_V1 section 4.1).
	DiffusionTimeout DiffusionTimeoutConfig `yaml:"diffusion_timeout"`
}

// DiffusionTimeoutConfig is the Builder's estimate of the wall-clock time an honest Worker needs
// for a diffusion order of W work units: the registered generation time W x 10 ms scaled by
// WorkFactor, plus QueueWait (the longest the Worker may wait for its GPU, e.g. a host lock
// shared with other services), plus Allowance (upload, the Builder's file check and the receipt's
// inclusion). The timeout the chain gives the order, timeout_blocks x BlockInterval, must be at
// least that.
type DiffusionTimeoutConfig struct {
	// BlockInterval is the expected block time; 0 = chain.tx_confirm.block_interval.
	BlockInterval time.Duration `yaml:"block_interval"`
	// Allowance covers upload, check and inclusion; 0 = DefaultDiffusionTimeoutAllowance.
	Allowance time.Duration `yaml:"allowance"`
	// QueueWait is the GPU wait an honest Worker may meet before generating (0 = none).
	QueueWait time.Duration `yaml:"queue_wait"`
	// WorkFactor scales W x 10 ms, the registered generation time, to the time the Workers this
	// Builder dispatches to really take: a GPU slower than the registration GPU, or one shared with
	// other work, takes longer in proportion to W, which no constant QueueWait or Allowance covers
	// for a large W (a Wan 720p order, W = 74000, 12.3 min registered, took about 27 min on a
	// shared devnet GPU). 0 = 1 (the registered time); otherwise at least 1 and at most
	// MaxDiffusionWorkFactor.
	WorkFactor float64 `yaml:"work_factor"`
}

// MaxDiffusionWorkFactor bounds ingress.diffusion_timeout.work_factor: a factor above it says the
// registration's W does not describe the Workers at all, which the profile's W should fix.
const MaxDiffusionWorkFactor = 100

// DefaultDiffusionTimeoutAllowance is ingress.diffusion_timeout.allowance when unset.
const DefaultDiffusionTimeoutAllowance = 10 * time.Second

// Validate refuses negative durations and a work_factor that is not 0 (= 1) or in [1, MaxDiffusionWorkFactor].
func (c DiffusionTimeoutConfig) Validate() error {
	if c.BlockInterval < 0 || c.Allowance < 0 || c.QueueWait < 0 {
		return fmt.Errorf("ingress.diffusion_timeout durations must not be negative")
	}
	if f := c.WorkFactor; f != 0 && (math.IsNaN(f) || f < 1 || f > MaxDiffusionWorkFactor) {
		return fmt.Errorf("ingress.diffusion_timeout.work_factor must be between 1 and %d (0 = 1), got %v", MaxDiffusionWorkFactor, f)
	}
	return nil
}

// DefaultMaxSessionGrantBlocks is the session grant window when ingress.max_session_grant_blocks is
// unset: 17280 blocks, 24 hours at 5-second blocks. Every Task Builder of a network must use the same
// value; set it explicitly when the network's block time differs.
const DefaultMaxSessionGrantBlocks = uint64(17280)

// MaxSessionGrantBlocksLimit caps ingress.max_session_grant_blocks at 518400 blocks, 30 days at
// 5-second blocks: a session key lives in client memory and cannot be revoked, so a grant must not
// be allowed to last almost forever.
const MaxSessionGrantBlocksLimit = uint64(518400)

// DefaultMaxRequestTTL is ingress.max_request_ttl when unset. SDK requests expire 5 minutes after the
// client's clock, so this leaves 5 minutes for a client clock that runs ahead.
const DefaultMaxRequestTTL = 10 * time.Minute

// MinMaxRequestTTL and MaxMaxRequestTTL bound ingress.max_request_ttl: below the SDK's 5 minutes plus
// one minute of clock difference ordinary requests are refused as expired, and every accepted nonce
// is kept until its expiry.
const (
	MinMaxRequestTTL = 6 * time.Minute
	MaxMaxRequestTTL = time.Hour
)

// DefaultOutputReplicaWait is ingress.output_replica_wait when unset.
const DefaultOutputReplicaWait = 2 * time.Second

// MaxOutputReplicaWait bounds ingress.output_replica_wait from above: the retryable answer must
// reach the SDK well within its own request deadline, or the SDK gives up on this Builder instead
// of retrying or falling back to FetchTaskData(OUTPUT). A request whose own deadline is nearer
// waits for at most half the time left to it.
const MaxOutputReplicaWait = 10 * time.Second

// MaxSessionKeyCacheTTLBlocks caps ingress.session_key_cache_ttl_blocks: a revoked key may still pass
// request checks on this Builder for up to that many blocks.
const MaxSessionKeyCacheTTLBlocks = uint64(10)

// SessionGrantBlocks returns MaxSessionGrantBlocks, or the default when unset.
func (c IngressConfig) SessionGrantBlocks() uint64 {
	if c.MaxSessionGrantBlocks == 0 {
		return DefaultMaxSessionGrantBlocks
	}
	return c.MaxSessionGrantBlocks
}

// RequestTTL returns MaxRequestTTL, or the default when unset.
func (c IngressConfig) RequestTTL() time.Duration {
	if c.MaxRequestTTL == 0 {
		return DefaultMaxRequestTTL
	}
	return c.MaxRequestTTL
}

// ReplicaWait returns OutputReplicaWait, or the default when unset.
func (c IngressConfig) ReplicaWait() time.Duration {
	if c.OutputReplicaWait == 0 {
		return DefaultOutputReplicaWait
	}
	return c.OutputReplicaWait
}

// IngressTLSConfig is the TLS listener configuration of ingress.
//
// Enabled=false (default): plaintext h2c, behaviour exactly as before, for local integration.
// Enabled=true without certificates: the first start generates a self-signed certificate under
// <data_dir>/tls/ and reuses it afterwards; the sha256 of the certificate public key is written into
// the on-chain service descriptor as tls_pubkey_hash and clients check the server identity against it,
// so a Builder does not need a certificate from a certificate authority.
// Enabled=true with certificates: the given PEM files are used (relative paths resolve against the
// directory holding the YAML file).
type IngressTLSConfig struct {
	Enabled  bool   `yaml:"enabled"`
	CertFile string `yaml:"cert_file"` // PEM certificate chain; paired with key_file
	KeyFile  string `yaml:"key_file"`  // PEM private key; paired with cert_file
}

// Validate only checks field combinations: certificate and private key must be set together, and when
// disabled no certificate path may be left behind, otherwise operators would believe TLS is already on.
func (c IngressTLSConfig) Validate() error {
	hasCert, hasKey := strings.TrimSpace(c.CertFile) != "", strings.TrimSpace(c.KeyFile) != ""
	switch {
	case hasCert != hasKey:
		return fmt.Errorf("ingress.tls: cert_file and key_file must be set together")
	case !c.Enabled && (hasCert || hasKey):
		return fmt.Errorf("ingress.tls: cert_file/key_file are set but enabled=false; set enabled=true or remove them")
	}
	return nil
}

// ValidateTransport checks that the listener mode and the public address agree: when ingress terminates
// TLS itself, the on-chain descriptor must not point clients at plaintext http.
func (c Config) ValidateTransport() error {
	if err := c.Ingress.DiffusionTimeout.Validate(); err != nil {
		return err
	}
	if err := c.Ingress.TLS.Validate(); err != nil {
		return err
	}
	if n := c.Ingress.SessionGrantBlocks(); n > MaxSessionGrantBlocksLimit {
		return fmt.Errorf("ingress.max_session_grant_blocks %d is above the limit %d", n, MaxSessionGrantBlocksLimit)
	}
	if d := c.Ingress.RequestTTL(); d < MinMaxRequestTTL || d > MaxMaxRequestTTL {
		return fmt.Errorf("ingress.max_request_ttl %v must be between %v and %v", d, MinMaxRequestTTL, MaxMaxRequestTTL)
	}
	if n := c.Ingress.ReplayCacheMaxEntries; n < 0 {
		return fmt.Errorf("ingress.replay_cache_max_entries %d must not be negative", n)
	}
	if n := c.Ingress.SessionKeyCacheTTLBlocks; n > MaxSessionKeyCacheTTLBlocks {
		return fmt.Errorf("ingress.session_key_cache_ttl_blocks %d is above the limit %d", n, MaxSessionKeyCacheTTLBlocks)
	}
	if w := c.Ingress.ReplicaWait(); w <= 0 || w >= MaxOutputReplicaWait {
		return fmt.Errorf("ingress.output_replica_wait %v must be above 0 and below %v", w, MaxOutputReplicaWait)
	}
	endpoint := strings.TrimSpace(c.Identity.PublicEndpoint)
	if !c.Ingress.TLS.Enabled || endpoint == "" {
		return nil
	}
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return fmt.Errorf("identity.public_endpoint %q: %w", endpoint, err)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https", "grpcs":
		return nil
	default:
		return fmt.Errorf("identity.public_endpoint %q must use https when ingress.tls.enabled=true", endpoint)
	}
}

// SecurityMode switches the production security checks on or off.
type SecurityMode string

const (
	// SecurityDev performs no hardening checks; behaviour is the same as before the switch existed, for local integration.
	SecurityDev SecurityMode = "dev"
	// SecurityProduction rejects plaintext chain connections, inline private keys and passphrases in the config, and ingress without TLS.
	SecurityProduction SecurityMode = "production"
)

type SecurityConfig struct {
	Mode SecurityMode `yaml:"mode"` // dev | production, defaults to dev
}

// ValidateSecurity checks the configuration according to security.mode. dev only validates the value;
// production rejects item by item:
//   - chain.grpc_addr / hub.grpc_addr must be https:// or grpcs:// unless they are loopback addresses;
//   - identity must not carry private_key_hex / private_key / keystore_password / service_keystore_password,
//     private keys and passphrases always go through files;
//   - ingress.tls.enabled must be true.
func (c Config) ValidateSecurity() error {
	switch c.Security.Mode {
	case "", SecurityDev: // no security block = dev, behaviour unchanged
		return nil
	case SecurityProduction:
	default:
		return fmt.Errorf("security.mode %q is not one of dev, production", c.Security.Mode)
	}
	var problems []string
	if err := requireTLSUnlessLoopback("chain.grpc_addr", c.Chain.GRPCAddr); err != nil {
		problems = append(problems, err.Error())
	}
	for i, b := range c.Chain.Backups {
		for _, e := range [][2]string{{"grpc_addr", b.GRPCAddr}, {"comet_rpc", b.CometRPC}} {
			if err := requireTLSUnlessLoopback(fmt.Sprintf("chain.backups[%d].%s", i, e[0]), e[1]); err != nil {
				problems = append(problems, err.Error())
			}
		}
	}
	if c.Hub.Enabled {
		if err := requireTLSUnlessLoopback("hub.grpc_addr", c.Hub.GRPCAddr); err != nil {
			problems = append(problems, err.Error())
		}
	}
	if strings.TrimSpace(c.Identity.PrivateKeyHex) != "" {
		problems = append(problems, "identity.private_key_hex is not allowed in production; use keystore_file + keystore_password_file")
	}
	if strings.TrimSpace(c.SubLease.PrivateKeyHex) != "" {
		problems = append(problems, "sublease.private_key_hex is not allowed in production; use identity keystore or sublease.private_key_file")
	}
	if strings.TrimSpace(c.Identity.PrivateKey) != "" {
		problems = append(problems, "identity.private_key is not allowed in production; use private_key_file or keystore_file")
	}
	if c.Identity.KeystorePassword != "" {
		problems = append(problems, "identity.keystore_password is not allowed in production; use keystore_password_file")
	}
	if c.Identity.ServiceKeystorePassword != "" {
		problems = append(problems, "identity.service_keystore_password is not allowed in production; use service_keystore_password_file")
	}
	if !c.Ingress.TLS.Enabled {
		problems = append(problems, "ingress.tls.enabled must be true in production")
	}
	if c.FastTrack.Enabled && c.FastTrack.AllowAnonymousDevOnly {
		problems = append(problems, "fast_track.allow_anonymous_dev_only is not allowed in production")
	}
	if strings.TrimSpace(c.Diffusion.LoraStore.Dir) != "" &&
		strings.TrimSpace(c.Diffusion.LoraStore.MasterKeyHex) == "" &&
		strings.TrimSpace(c.Diffusion.LoraStore.MasterKeyFile) == "" {
		problems = append(problems, "diffusion.lora_store requires master_key_hex (NEXUS_CAS_MASTER_KEY) or master_key_file in production")
	}
	if len(problems) == 0 {
		return nil
	}
	return fmt.Errorf("security.mode=production: %s", strings.Join(problems, "; "))
}

// requireTLSUnlessLoopback: when the node port runs TLS, clients
// write https://; plaintext over loopback on the same host as node is a deployment choice and is allowed.
func requireTLSUnlessLoopback(field, addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	lower := strings.ToLower(addr)
	if strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "grpcs://") {
		return nil
	}
	host := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(lower, "http://"), "grpc://"), "tcp://")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" || host == "::1" || strings.HasPrefix(host, "127.") {
		return nil
	}
	return fmt.Errorf("%s %q must use https:// (or grpcs://) in production unless it is a loopback address", field, addr)
}

// ChainBackupConfig is one of chain.backups. Its certificate is verified, host name included,
// against ca_file, or against the system roots when that is empty.
type ChainBackupConfig struct {
	GRPCAddr string `yaml:"grpc_addr"`
	CometRPC string `yaml:"comet_rpc"`
	CAFile   string `yaml:"ca_file"`
}

// DefaultSwitchLagBlocks is chain.switch_lag_blocks when it is zero.
const DefaultSwitchLagBlocks = 15

// ValidateBackups checks chain.backups.
func (c ChainConfig) ValidateBackups() error {
	if len(c.Backups) == 0 {
		return nil
	}
	if strings.TrimSpace(c.CometRPC) == "" {
		return fmt.Errorf("chain.backups needs chain.comet_rpc")
	}
	if c.ReturnAfter < 0 {
		return fmt.Errorf("chain.return_after must not be negative")
	}
	seen := map[string]bool{strings.TrimSpace(c.GRPCAddr): true}
	for i, b := range c.Backups {
		addr, rpc := strings.TrimSpace(b.GRPCAddr), strings.TrimSpace(b.CometRPC)
		if addr == "" || rpc == "" {
			return fmt.Errorf("chain.backups[%d] needs grpc_addr and comet_rpc", i)
		}
		if seen[addr] {
			return fmt.Errorf("chain.backups[%d].grpc_addr %q is configured twice", i, addr)
		}
		seen[addr] = true
	}
	return nil
}

type ChainConfig struct {
	GRPCAddr string `yaml:"grpc_addr"` // local node gRPC :9090
	ChainID  string `yaml:"chain_id"`
	// CometRPC is the CometBFT RPC endpoint (e.g. http://127.0.0.1:26657) the V1 event bus reads
	// block_results from (package v1events). Empty leaves the bus off; v1.events.enabled needs it.
	CometRPC string `yaml:"comet_rpc"`
	// Backups are other nodes of the same chain, in order of preference. With any set (comet_rpc
	// is then required), the node above is left when it stops answering or falls more than
	// SwitchLagBlocks behind the best of them, and used again once it has kept up for ReturnAfter.
	// One node serves every query, event stream and transaction at any moment.
	Backups         []ChainBackupConfig `yaml:"backups"`
	SwitchLagBlocks uint64              `yaml:"switch_lag_blocks"` // default 15
	ReturnAfter     time.Duration       `yaml:"return_after"`      // default 2m
	// Transport, set at start when Backups are configured, carries every request to the node; nil:
	// each client dials GRPCAddr or CometRPC itself.
	Transport http.RoundTripper `yaml:"-" json:"-"`

	// Transaction envelope parameters (used when signing and broadcasting).
	GasLimit  uint64 `yaml:"gas_limit"`  // gas limit per Tx (fixed value until gas estimation is wired in)
	FeeDenom  string `yaml:"fee_denom"`  // fee denom; empty = no fee (zero-fee devnet)
	FeeAmount string `yaml:"fee_amount"` // fee amount (big integer as string)
	// GasPrice, a decimal amount of fee_denom per unit of gas (e.g. "0.025"), is the least price a
	// transaction pays. Every transaction pays its gas limit × max(gas_price, the node's
	// minimum-gas-prices read from cosmos.base.node.v1beta1.Service/Config), rounded up; at a
	// price of 0 it pays nothing (I3 item 2). fee_amount is paid only while the node's price has
	// never been read and gas_price is empty or 0.
	GasPrice string `yaml:"gas_price"`

	// DeadlineSweep decides whether this Builder actively submits MsgSweepDeadline.
	DeadlineSweep DeadlineSweepConfig `yaml:"deadline_sweep"`
	// TxConfirm bounds how long a Verifier commit or result relay waits for its block result.
	TxConfirm TxConfirmConfig `yaml:"tx_confirm"`
	// HeightPollInterval is how often the Task node's latest height is polled to drive new-block
	// events (record packing, dispatch head, verifier proposal flush, reconcile). Keep it about the
	// block interval: a longer poll skips heights, so records and proposals go out later. Zero
	// takes DefaultHeightPollInterval.
	HeightPollInterval time.Duration `yaml:"height_poll_interval"`
}

// DefaultHeightPollInterval is about one block at 0.5 s blocks.
const DefaultHeightPollInterval = 500 * time.Millisecond

// Bounds of a non-zero chain.height_poll_interval; values outside them are taken as a unit mistake.
const (
	MinHeightPollInterval = 100 * time.Millisecond
	MaxHeightPollInterval = 10 * time.Second
)

// HeightPoll returns the effective height poll interval: HeightPollInterval, or the default when
// it is zero.
func (c ChainConfig) HeightPoll() time.Duration {
	if c.HeightPollInterval == 0 {
		return DefaultHeightPollInterval
	}
	return c.HeightPollInterval
}

// ValidateHeightPoll checks chain.height_poll_interval: zero (the default) or within
// [MinHeightPollInterval, MaxHeightPollInterval].
func (c ChainConfig) ValidateHeightPoll() error {
	v := c.HeightPollInterval
	if v < 0 {
		return fmt.Errorf("chain.height_poll_interval must not be negative")
	}
	if v != 0 && (v < MinHeightPollInterval || v > MaxHeightPollInterval) {
		return fmt.Errorf("chain.height_poll_interval %s must be between %s and %s (0 takes the default %s)", v, MinHeightPollInterval, MaxHeightPollInterval, DefaultHeightPollInterval)
	}
	return nil
}

// gasPricePattern is a plain non-negative decimal.
var gasPricePattern = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)

// gasPrice returns gas_price, nil when it is unset or zero (or does not parse; ValidateFee
// reports that).
func (c ChainConfig) gasPrice() *big.Rat {
	price := strings.TrimSpace(c.GasPrice)
	if !gasPricePattern.MatchString(price) {
		return nil
	}
	r, ok := new(big.Rat).SetString(price)
	if !ok || r.Sign() == 0 {
		return nil
	}
	return r
}

// ValidateFee checks gas_price: a plain non-negative decimal, and fee_denom set when it is
// positive.
func (c ChainConfig) ValidateFee() error {
	price := strings.TrimSpace(c.GasPrice)
	if price == "" {
		return nil
	}
	if !gasPricePattern.MatchString(price) {
		return fmt.Errorf("chain gas_price %q must be a non-negative decimal amount of fee_denom per gas", c.GasPrice)
	}
	if c.gasPrice() != nil && strings.TrimSpace(c.FeeDenom) == "" {
		return fmt.Errorf("chain gas_price %q needs fee_denom", c.GasPrice)
	}
	return nil
}

// TxFee is the fee amount, in fee_denom, of a transaction with gasLimit when the chain's price is
// not known: gasLimit × gas_price rounded up while gas_price is set and positive, fee_amount
// otherwise. See TxFeeAt.
func (c ChainConfig) TxFee(gasLimit uint64) string {
	return c.TxFeeAt(gasLimit, nil, false)
}

// TxFeeAt is the fee amount, in fee_denom, of a transaction with gasLimit given the chain's
// minimum gas price (chainKnown false when it has not been read): gasLimit × max(gas_price,
// chainPrice) rounded up; "0" when the chain's price is known and neither is above 0 (I3 item 2:
// a chain whose price is 0 is paid nothing); fee_amount when neither price is known.
func (c ChainConfig) TxFeeAt(gasLimit uint64, chainPrice *big.Rat, chainKnown bool) string {
	price := c.gasPrice()
	if chainKnown && chainPrice != nil && chainPrice.Sign() > 0 && (price == nil || chainPrice.Cmp(price) > 0) {
		price = chainPrice
	}
	if price == nil {
		if chainKnown {
			return "0"
		}
		return c.FeeAmount
	}
	fee := new(big.Rat).Mul(new(big.Rat).SetUint64(gasLimit), price)
	q, m := new(big.Int).QuoRem(fee.Num(), fee.Denom(), new(big.Int))
	if m.Sign() != 0 {
		q.Add(q, big.NewInt(1))
	}
	return q.String()
}

// MaxTxConfirmWait caps block_interval × wait_blocks. The wait sits inside a Cortex relay call,
// whose HTTP client gives up after 60 s; 20 s leaves room for the broadcast and one chain lookup.
const MaxTxConfirmWait = 20 * time.Second

// Defaults of TxConfirmConfig: 30 blocks of about 0.5 s, 15 s in all. The first result query
// goes out one block interval after the broadcast.
const (
	DefaultTxConfirmBlockInterval        = 500 * time.Millisecond
	DefaultTxConfirmWaitBlocks    uint64 = 30
)

// TxConfirmConfig is the block result wait of a Verifier commit or result relay: the relay
// answers the Verifier only once its transaction has executed in a block, or after WaitBlocks
// block intervals without a result (then as a temporary failure the Verifier retries). Zero
// fields take the defaults.
type TxConfirmConfig struct {
	// BlockInterval is the expected time between blocks; the result is queried at this spacing.
	BlockInterval time.Duration `yaml:"block_interval"`
	// WaitBlocks is how many block intervals to wait.
	WaitBlocks uint64 `yaml:"wait_blocks"`
}

// Effective returns the block interval and wait blocks in use: a zero field takes its default
// (a negative interval too; Validate rejects it). Every user of the wait reads it through here.
func (c TxConfirmConfig) Effective() (time.Duration, uint64) {
	interval, blocks := c.BlockInterval, c.WaitBlocks
	if interval <= 0 {
		interval = DefaultTxConfirmBlockInterval
	}
	if blocks == 0 {
		blocks = DefaultTxConfirmWaitBlocks
	}
	return interval, blocks
}

// Validate rejects a negative block_interval and an effective block_interval × wait_blocks above
// MaxTxConfirmWait. Setting only block_interval keeps the default wait_blocks, so both fields
// should be changed together.
func (c TxConfirmConfig) Validate() error {
	if c.BlockInterval < 0 {
		return fmt.Errorf("chain.tx_confirm block_interval must not be negative")
	}
	interval, blocks := c.Effective()
	if blocks > uint64(MaxTxConfirmWait/interval) {
		total := "more than " + MaxTxConfirmWait.String()
		if blocks <= uint64(math.MaxInt64/int64(interval)) {
			total = (interval * time.Duration(blocks)).String()
		}
		return fmt.Errorf("chain.tx_confirm block_interval %s × wait_blocks %d = %s must not exceed %s (an unset field takes its default)",
			interval, blocks, total, MaxTxConfirmWait)
	}
	return nil
}

// DeadlineSweepConfig controls the public deadline runner (MsgSweepDeadline).
//
// MsgSweepDeadline can be submitted by any account and the runner pays its own gas, so this is an
// operational choice rather than a protocol obligation: disabled by default, with Nexus only observing
// DEADLINE_SWEPT events. Once enabled, Nexus only sweeps verify-stage deadlines whose height the chain
// itself stated, and only for tasks it is already tracking, never indiscriminately across the network.
type DeadlineSweepConfig struct {
	Enabled bool `yaml:"enabled"`
	// GraceBlocks is the grace period in blocks after a deadline expires during which others (including
	// EndBlock) get to sweep first.
	// 0 means sweeping as soon as it expires, which makes multi-Builder deployments collide at the same
	// height; staggering by rank is recommended.
	GraceBlocks uint64 `yaml:"grace_blocks"`
}

// HubConfig is the configuration of the registry chain for network-wide shared state. Enabled=false keeps single-chain compatibility mode only.
type HubConfig struct {
	Enabled   bool   `yaml:"enabled"`
	GRPCAddr  string `yaml:"grpc_addr"`
	ChainID   string `yaml:"chain_id"`
	GasLimit  uint64 `yaml:"gas_limit"`
	FeeDenom  string `yaml:"fee_denom"`
	FeeAmount string `yaml:"fee_amount"`
}

type AuthorityMode string

const (
	AuthorityHub           AuthorityMode = "hub"
	AuthorityCompatibility AuthorityMode = "single-chain-compatibility"
)

// BuilderAuthority is the single target chain for Builder identity, stake and unbond transactions.
type BuilderAuthority struct {
	Mode          AuthorityMode
	Chain         ChainConfig
	LegacyChainID string
}

// BuilderAuthority returns the registry chain for global Builder state. Once Hub is enabled a
// configuration error must fail explicitly; silently falling back to the Task Chain is forbidden.
func (c Config) BuilderAuthority() (BuilderAuthority, error) {
	if !c.Hub.Enabled {
		return BuilderAuthority{
			Mode:          AuthorityCompatibility,
			Chain:         c.Chain,
			LegacyChainID: c.Chain.ChainID,
		}, nil
	}
	if strings.TrimSpace(c.Hub.GRPCAddr) == "" || strings.TrimSpace(c.Hub.ChainID) == "" {
		return BuilderAuthority{}, fmt.Errorf("enabled hub requires grpc_addr and chain_id")
	}
	return BuilderAuthority{
		Mode:          AuthorityHub,
		LegacyChainID: c.Chain.ChainID,
		Chain: ChainConfig{
			GRPCAddr:  c.Hub.GRPCAddr,
			ChainID:   c.Hub.ChainID,
			GasLimit:  c.Hub.GasLimit,
			FeeDenom:  c.Hub.FeeDenom,
			FeeAmount: c.Hub.FeeAmount,
		},
	}, nil
}

// Load reads the configuration from defaults and environment variables, for compatibility callers that do not select a YAML file.
func Load() Config {
	cfg := defaults()
	applyEnv(&cfg)
	return cfg
}

func defaults() Config {
	return Config{
		DataDir:  "./data",
		Security: SecurityConfig{Mode: SecurityDev},
		Log: LogConfig{
			Level:      "info",
			Format:     "text",
			MaxSizeMB:  100,
			MaxBackups: 7,
			MaxAgeDays: 28,
			Compress:   true,
		},
		Ingress: IngressConfig{
			ListenAddr: ":8080",
		},
		PayloadStorage: PayloadStorageConfig{MaxBytes: 16 << 20},
		OutputDelivery: OutputDeliveryConfig{
			MaxBytes:      1 << 20,
			PlaintextTTL:  4 * time.Hour,
			TombstoneTTL:  24 * time.Hour,
			SweepInterval: time.Minute,
		},
		TaskData: TaskDataConfig{
			InlineMaxBytes:             1 << 20,
			ChunkSizeBytes:             256 << 10,
			MaxRangeBytes:              8 << 20,
			MaxBlobBytes:               1 << 30,
			SpoolReservationBytes:      4 << 30,
			DiskAcceptWatermarkPercent: 85,
			RequestTTLBlocks:           120,
			UserRequestsPerMinute:      600,
			RetentionLeaseBlocks:       1000,
			SweepInterval:              time.Minute,
			SweepSecond:                30,
			CleanupRecheckInterval:     10 * time.Minute,
			TombstoneRetentionBlocks:   120960,
			OutputStream: OutputStreamConfig{
				Enabled: true, MaxAttachmentBytes: 65536, SubscriberBufferFrames: 256, MaxStreamBytes: DefaultOutputStreamMaxBytes,
			},
		},
		Chain: ChainConfig{
			GRPCAddr:  "localhost:9090",
			ChainID:   "trueopen-localnet-1",
			GasLimit:  200000,
			TxConfirm: TxConfirmConfig{BlockInterval: DefaultTxConfirmBlockInterval, WaitBlocks: DefaultTxConfirmWaitBlocks},

			HeightPollInterval: DefaultHeightPollInterval,
		},
		Hub: HubConfig{
			GasLimit: 200000,
		},
		Dispatch:      defaultDispatch(),
		SupportRelay:  defaultSupportRelay(),
		ShieldRelay:   defaultShieldRelay(),
		NodeInventory: defaultNodeInventory(),
		FastTrack:     defaultFastTrack(),
		Identity: IdentityConfig{
			Bech32Prefix:                "trueopen",
			DescriptorValidityBlocks:    100000,
			DescriptorRenewBeforeBlocks: 10000,
		},
		TEE: defaultTEEConfig(),
	}
}

func applyEnv(cfg *Config) {
	cfg.DataDir = env("NEXUS_DATA_DIR", cfg.DataDir)
	cfg.Log.Level = env("NEXUS_LOG_LEVEL", cfg.Log.Level)
	cfg.Log.Format = env("NEXUS_LOG_FORMAT", cfg.Log.Format)
	cfg.Log.File = env("NEXUS_LOG_FILE", cfg.Log.File)
	cfg.Log.MaxSizeMB = envInt("NEXUS_LOG_MAX_SIZE_MB", cfg.Log.MaxSizeMB)
	cfg.Log.MaxBackups = envInt("NEXUS_LOG_MAX_BACKUPS", cfg.Log.MaxBackups)
	cfg.Log.MaxAgeDays = envInt("NEXUS_LOG_MAX_AGE_DAYS", cfg.Log.MaxAgeDays)
	cfg.Log.Compress = envBool("NEXUS_LOG_COMPRESS", cfg.Log.Compress)
	cfg.Ingress.ListenAddr = env("NEXUS_INGRESS_ADDR", cfg.Ingress.ListenAddr)
	cfg.Ingress.RequireSDKEnvelope = envBool("NEXUS_REQUIRE_SDK_ENVELOPE", cfg.Ingress.RequireSDKEnvelope)
	cfg.Ingress.TLS.Enabled = envBool("NEXUS_INGRESS_TLS_ENABLED", cfg.Ingress.TLS.Enabled)
	cfg.Ingress.TLS.CertFile = env("NEXUS_INGRESS_TLS_CERT_FILE", cfg.Ingress.TLS.CertFile)
	cfg.Ingress.TLS.KeyFile = env("NEXUS_INGRESS_TLS_KEY_FILE", cfg.Ingress.TLS.KeyFile)
	cfg.PayloadStorage.MaxBytes = envInt("NEXUS_PAYLOAD_MAX_BYTES", cfg.PayloadStorage.MaxBytes)
	cfg.OutputDelivery.RequirePlaintextOutput = envBool("NEXUS_OUTPUT_REQUIRE_PLAINTEXT", cfg.OutputDelivery.RequirePlaintextOutput)
	cfg.OutputDelivery.MaxBytes = envInt("NEXUS_OUTPUT_MAX_BYTES", cfg.OutputDelivery.MaxBytes)
	cfg.OutputDelivery.PlaintextTTL = envDuration("NEXUS_OUTPUT_PLAINTEXT_TTL", cfg.OutputDelivery.PlaintextTTL)
	cfg.OutputDelivery.TombstoneTTL = envDuration("NEXUS_OUTPUT_TOMBSTONE_TTL", cfg.OutputDelivery.TombstoneTTL)
	cfg.OutputDelivery.SweepInterval = envDuration("NEXUS_OUTPUT_SWEEP_INTERVAL", cfg.OutputDelivery.SweepInterval)
	cfg.TaskData.InlineMaxBytes = envUint64("NEXUS_TASK_DATA_INLINE_MAX_BYTES", cfg.TaskData.InlineMaxBytes)
	cfg.TaskData.ChunkSizeBytes = envUint64("NEXUS_TASK_DATA_CHUNK_SIZE_BYTES", cfg.TaskData.ChunkSizeBytes)
	cfg.TaskData.MaxRangeBytes = envUint64("NEXUS_TASK_DATA_MAX_RANGE_BYTES", cfg.TaskData.MaxRangeBytes)
	cfg.TaskData.MaxBlobBytes = envUint64("NEXUS_TASK_DATA_MAX_BLOB_BYTES", cfg.TaskData.MaxBlobBytes)
	cfg.TaskData.OutputStream.MaxStreamBytes = envUint64("NEXUS_TASK_DATA_OUTPUT_STREAM_MAX_STREAM_BYTES", cfg.TaskData.OutputStream.MaxStreamBytes)
	cfg.TaskData.SpoolReservationBytes = envUint64("NEXUS_TASK_DATA_SPOOL_RESERVATION_BYTES", cfg.TaskData.SpoolReservationBytes)
	cfg.TaskData.DiskAcceptWatermarkPercent = envUint32("NEXUS_TASK_DATA_DISK_ACCEPT_WATERMARK_PERCENT", cfg.TaskData.DiskAcceptWatermarkPercent)
	cfg.TaskData.RequestTTLBlocks = envUint64("NEXUS_TASK_DATA_REQUEST_TTL_BLOCKS", cfg.TaskData.RequestTTLBlocks)
	cfg.TaskData.UserRequestsPerMinute = envUint32("NEXUS_TASK_DATA_USER_REQUESTS_PER_MINUTE", cfg.TaskData.UserRequestsPerMinute)
	cfg.TaskData.RetentionLeaseBlocks = envUint64("NEXUS_TASK_DATA_RETENTION_LEASE_BLOCKS", cfg.TaskData.RetentionLeaseBlocks)
	cfg.TaskData.TombstoneRetentionBlocks = envUint64("NEXUS_TASK_DATA_TOMBSTONE_RETENTION_BLOCKS", cfg.TaskData.TombstoneRetentionBlocks)
	cfg.TaskData.SweepInterval = envDuration("NEXUS_TASK_DATA_SWEEP_INTERVAL", cfg.TaskData.SweepInterval)
	cfg.TaskData.CleanupRecheckInterval = envDurationOrZero("NEXUS_TASK_DATA_CLEANUP_RECHECK_INTERVAL", cfg.TaskData.CleanupRecheckInterval)
	cfg.TaskData.OutputStream.Enabled = envBool("NEXUS_TASK_DATA_OUTPUT_STREAM_ENABLED", cfg.TaskData.OutputStream.Enabled)
	cfg.TaskData.OutputStream.MaxOutputMMRLeaves = envUint64("NEXUS_TASK_DATA_OUTPUT_STREAM_MAX_LEAVES", cfg.TaskData.OutputStream.MaxOutputMMRLeaves)
	cfg.TaskData.OutputStream.MinFrameBytes = envUint64("NEXUS_TASK_DATA_OUTPUT_STREAM_MIN_FRAME_BYTES", cfg.TaskData.OutputStream.MinFrameBytes)
	cfg.TaskData.OutputStream.MaxAttachmentBytes = envUint64("NEXUS_TASK_DATA_OUTPUT_STREAM_MAX_ATTACHMENT_BYTES", cfg.TaskData.OutputStream.MaxAttachmentBytes)
	cfg.TaskData.OutputStream.SubscriberBufferFrames = envUint32("NEXUS_TASK_DATA_OUTPUT_STREAM_SUBSCRIBER_BUFFER_FRAMES", cfg.TaskData.OutputStream.SubscriberBufferFrames)
	cfg.Diffusion.LoraStore.MasterKeyHex = env("NEXUS_CAS_MASTER_KEY", env("NEXUS_CAS_MASTER_KEY_HEX", cfg.Diffusion.LoraStore.MasterKeyHex))
	cfg.Diffusion.LoraStore.MasterKeyFile = env("NEXUS_CAS_MASTER_KEY_FILE", cfg.Diffusion.LoraStore.MasterKeyFile)
	if value, ok := nonEmptyEnv("NEXUS_CAS_ALLOWED_HOSTS"); ok {
		cfg.Diffusion.LoraStore.AllowedHosts = splitNonEmpty(value)
	}
	cfg.Diffusion.LoraStore.DisableCASAuthV1 = envBool("NEXUS_CAS_DISABLE_AUTH_V1", cfg.Diffusion.LoraStore.DisableCASAuthV1)
	applyDispatchEnv(&cfg.Dispatch)
	applySupportRelayEnv(&cfg.SupportRelay)
	applyShieldRelayEnv(&cfg.ShieldRelay)
	applyNodeInventoryEnv(&cfg.NodeInventory)
	applyFastTrackEnv(&cfg.FastTrack)
	applyADR0047Env(cfg)
	applyTEEEnv(&cfg.TEE)
	cfg.BillingCheck.Enabled = envBool("NEXUS_BILLING_CHECK_ENABLED", cfg.BillingCheck.Enabled)
	cfg.BillingCheck.Workers = envInt("NEXUS_BILLING_CHECK_WORKERS", cfg.BillingCheck.Workers)
	cfg.BillingCheck.QueueSize = envInt("NEXUS_BILLING_CHECK_QUEUE_SIZE", cfg.BillingCheck.QueueSize)
	cfg.BillingCheck.AudioDurationToleranceBps = envUint64("NEXUS_BILLING_AUDIO_DURATION_TOLERANCE_BPS", cfg.BillingCheck.AudioDurationToleranceBps)
	cfg.BillingCheck.PromptTemplateOverheadTokens = envUint64("NEXUS_BILLING_PROMPT_TEMPLATE_OVERHEAD_TOKENS", cfg.BillingCheck.PromptTemplateOverheadTokens)
	cfg.BillingCheck.SpecDir = env("NEXUS_BILLING_SPEC_DIR", cfg.BillingCheck.SpecDir)
	cfg.BillingCheck.HFHubCache = env("NEXUS_BILLING_HF_HUB_CACHE", cfg.BillingCheck.HFHubCache)
	cfg.BillingCheck.AudioStoreBaseURL = env("NEXUS_BILLING_AUDIO_STORE_BASE_URL", cfg.BillingCheck.AudioStoreBaseURL)
	cfg.InlineMedia.MaxOutputBytes = envUint64("NEXUS_INLINE_OUTPUT_MAX_BYTES", cfg.InlineMedia.MaxOutputBytes)
	cfg.InlineMedia.RetentionTTL = envDuration("NEXUS_INLINE_MEDIA_RETENTION_TTL", cfg.InlineMedia.RetentionTTL)
	cfg.InlineMedia.UploadTimeout = envDuration("NEXUS_INLINE_MEDIA_UPLOAD_TIMEOUT", cfg.InlineMedia.UploadTimeout)
	cfg.InlineMedia.MaxRetainedBytes = envUint64("NEXUS_INLINE_MEDIA_MAX_RETAINED_BYTES", cfg.InlineMedia.MaxRetainedBytes)
	cfg.InlineMedia.ConflictRetention = envDuration("NEXUS_INLINE_MEDIA_CONFLICT_RETENTION", cfg.InlineMedia.ConflictRetention)
	cfg.InlineMedia.RequireOutputChunkSignature = envBool("NEXUS_INLINE_REQUIRE_OUTPUT_CHUNK_SIGNATURE", cfg.InlineMedia.RequireOutputChunkSignature)
	if v, ok := os.LookupEnv("NEXUS_INLINE_ALLOWED_WORKERS"); ok {
		cfg.InlineMedia.AllowedWorkers = splitNonEmpty(v)
	}
	if value, ok := nonEmptyEnv("NEXUS_API_KEYS"); ok {
		cfg.Ingress.APIKeys = splitNonEmpty(value)
	}
	if value, ok := nonEmptyEnv("NEXUS_IP_WHITELIST"); ok {
		cfg.Ingress.IPWhitelist = splitNonEmpty(value)
	}
	cfg.Ingress.MaxSessionGrantBlocks = envUint64("NEXUS_INGRESS_MAX_SESSION_GRANT_BLOCKS", cfg.Ingress.MaxSessionGrantBlocks)
	cfg.Ingress.MaxRequestTTL = envDuration("NEXUS_INGRESS_MAX_REQUEST_TTL", cfg.Ingress.MaxRequestTTL)
	cfg.Ingress.SessionKeyCacheTTLBlocks = envUint64("NEXUS_INGRESS_SESSION_KEY_CACHE_TTL_BLOCKS", cfg.Ingress.SessionKeyCacheTTLBlocks)
	cfg.Ingress.SessionKeyLookupsPerSecond = envUint32("NEXUS_INGRESS_SESSION_KEY_LOOKUPS_PER_SECOND", cfg.Ingress.SessionKeyLookupsPerSecond)
	cfg.Ingress.BuilderSyncRequestsPerSecond = envUint32("NEXUS_INGRESS_BUILDER_SYNC_REQUESTS_PER_SECOND", cfg.Ingress.BuilderSyncRequestsPerSecond)
	cfg.Ingress.BuilderSyncBurst = envUint32("NEXUS_INGRESS_BUILDER_SYNC_BURST", cfg.Ingress.BuilderSyncBurst)
	cfg.Ingress.OutputReplicaWait = envDuration("NEXUS_INGRESS_OUTPUT_REPLICA_WAIT", cfg.Ingress.OutputReplicaWait)
	cfg.Security.Mode = SecurityMode(strings.ToLower(strings.TrimSpace(env("NEXUS_SECURITY_MODE", string(cfg.Security.Mode)))))
	cfg.Chain.GRPCAddr = env("NEXUS_CHAIN_GRPC", cfg.Chain.GRPCAddr)
	cfg.Chain.ChainID = env("NEXUS_CHAIN_ID", cfg.Chain.ChainID)
	cfg.Chain.GasLimit = uint64(envInt("NEXUS_TX_GAS_LIMIT", int(cfg.Chain.GasLimit)))
	cfg.Chain.FeeDenom = env("NEXUS_TX_FEE_DENOM", cfg.Chain.FeeDenom)
	cfg.Chain.FeeAmount = env("NEXUS_TX_FEE_AMOUNT", cfg.Chain.FeeAmount)
	cfg.Chain.GasPrice = env("NEXUS_TX_GAS_PRICE", cfg.Chain.GasPrice)
	cfg.Chain.DeadlineSweep.Enabled = envBool("NEXUS_DEADLINE_SWEEP_ENABLED", cfg.Chain.DeadlineSweep.Enabled)
	cfg.Chain.DeadlineSweep.GraceBlocks = envUint64("NEXUS_DEADLINE_SWEEP_GRACE_BLOCKS", cfg.Chain.DeadlineSweep.GraceBlocks)
	cfg.Chain.TxConfirm.BlockInterval = envDuration("NEXUS_TX_CONFIRM_BLOCK_INTERVAL", cfg.Chain.TxConfirm.BlockInterval)
	cfg.Chain.TxConfirm.WaitBlocks = envUint64("NEXUS_TX_CONFIRM_WAIT_BLOCKS", cfg.Chain.TxConfirm.WaitBlocks)
	cfg.Chain.HeightPollInterval = envDuration("NEXUS_CHAIN_HEIGHT_POLL_INTERVAL", cfg.Chain.HeightPollInterval)
	cfg.Hub.Enabled = envBool("NEXUS_HUB_ENABLED", cfg.Hub.Enabled)
	cfg.Hub.GRPCAddr = env("NEXUS_HUB_GRPC", cfg.Hub.GRPCAddr)
	cfg.Hub.ChainID = env("NEXUS_HUB_CHAIN_ID", cfg.Hub.ChainID)
	cfg.Hub.GasLimit = uint64(envInt("NEXUS_HUB_TX_GAS_LIMIT", int(cfg.Hub.GasLimit)))
	cfg.Hub.FeeDenom = env("NEXUS_HUB_TX_FEE_DENOM", cfg.Hub.FeeDenom)
	cfg.Hub.FeeAmount = env("NEXUS_HUB_TX_FEE_AMOUNT", cfg.Hub.FeeAmount)
	cfg.Identity.BuilderAddress = env("NEXUS_BUILDER_ADDRESS", cfg.Identity.BuilderAddress)
	cfg.Identity.Bech32Prefix = env("NEXUS_BECH32_PREFIX", cfg.Identity.Bech32Prefix)
	cfg.Identity.KeystoreFile = env("NEXUS_KEYSTORE_FILE", cfg.Identity.KeystoreFile)
	cfg.Identity.KeystorePassword = env("NEXUS_KEYSTORE_PASSWORD", cfg.Identity.KeystorePassword)
	cfg.Identity.KeystorePasswordFile = env("NEXUS_KEYSTORE_PASSWORD_FILE", cfg.Identity.KeystorePasswordFile)
	cfg.Identity.PrivateKey = env("NEXUS_PRIVATE_KEY", cfg.Identity.PrivateKey)
	cfg.Identity.PrivateKeyHex = env("NEXUS_PRIVATE_KEY_HEX", cfg.Identity.PrivateKeyHex)
	cfg.Identity.PrivateKeyFile = env("NEXUS_PRIVATE_KEY_FILE", cfg.Identity.PrivateKeyFile)
	cfg.Identity.ServiceKeystoreFile = env("NEXUS_SERVICE_KEYSTORE_FILE", cfg.Identity.ServiceKeystoreFile)
	cfg.Identity.ServiceKeystorePassword = env("NEXUS_SERVICE_KEYSTORE_PASSWORD", cfg.Identity.ServiceKeystorePassword)
	cfg.Identity.ServiceKeystorePasswordFile = env("NEXUS_SERVICE_KEYSTORE_PASSWORD_FILE", cfg.Identity.ServiceKeystorePasswordFile)
	cfg.Identity.NextServiceKeystoreFile = env("NEXUS_NEXT_SERVICE_KEYSTORE_FILE", cfg.Identity.NextServiceKeystoreFile)
	cfg.Identity.NextServiceKeystorePasswordFile = env("NEXUS_NEXT_SERVICE_KEYSTORE_PASSWORD_FILE", cfg.Identity.NextServiceKeystorePasswordFile)
	if v, ok := nonEmptyEnv("NEXUS_VRF_KEY_FILES"); ok {
		cfg.Identity.VRFKeyFiles = splitNonEmpty(v)
	}
	cfg.Identity.VRFKeyPasswordFile = env("NEXUS_VRF_KEY_PASSWORD_FILE", cfg.Identity.VRFKeyPasswordFile)
	cfg.Identity.PublicEndpoint = env("NEXUS_PUBLIC_ENDPOINT", cfg.Identity.PublicEndpoint)
	cfg.Identity.Moniker = env("NEXUS_BUILDER_MONIKER", cfg.Identity.Moniker)
	cfg.Identity.P2PHint = env("NEXUS_BUILDER_P2P_HINT", cfg.Identity.P2PHint)
	cfg.Identity.DescriptorValidityBlocks = envUint64("NEXUS_DESCRIPTOR_VALIDITY_BLOCKS", cfg.Identity.DescriptorValidityBlocks)
	cfg.Identity.DescriptorRenewBeforeBlocks = envUint64("NEXUS_DESCRIPTOR_RENEW_BEFORE_BLOCKS", cfg.Identity.DescriptorRenewBeforeBlocks)
}

func nonEmptyEnv(key string) (string, bool) {
	value, ok := os.LookupEnv(key)
	return value, ok && value != ""
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func envUint64(key string, def uint64) uint64 {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if n, err := strconv.ParseUint(v, 10, 64); err == nil {
			return n
		}
	}
	return def
}

func envUint32(key string, def uint32) uint32 {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if n, err := strconv.ParseUint(v, 10, 32); err == nil {
			return uint32(n)
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}

// envDurationOrZero is envDuration for a setting that 0 turns off.
func envDurationOrZero(key string, def time.Duration) time.Duration {
	if d, err := time.ParseDuration(os.Getenv(key)); err == nil && d == 0 {
		return 0
	}
	return envDuration(key, def)
}

func envDuration(key string, def time.Duration) time.Duration {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return def
	}
	return d
}

func splitNonEmpty(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
