package config

import (
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/TrueOpen/wire/dispatch"
)

// DispatchConfig holds the off-chain parameters of direct dispatch: standing handraises, handraise
// roots, accept timeouts and the local admission rules. They are not chain parameters, but every
// Builder of a network must use the same handraise timing and accept timeout tiers, because Cortex
// nodes keep one handraise schedule for all Builders they stream to. The handraise timing defaults
// match the shipped Cortex configuration; all defaults are placeholders until the network
// calibrates them.
type DispatchConfig struct {
	// HandraiseHeartbeatMs is how often a Cortex node re-signs an unchanged standing handraise.
	HandraiseHeartbeatMs uint64 `yaml:"handraise_heartbeat_ms"`
	// HandraiseTTLMs is how long a standing handraise stays current without a re-sign; it must
	// exceed the heartbeat plus network margin.
	HandraiseTTLMs uint64 `yaml:"handraise_ttl_ms"`
	// HandraiseMinChangeIntervalMs is the minimum spacing of re-signs caused by a state change
	// (free slots, profiles); not above the heartbeat.
	HandraiseMinChangeIntervalMs uint64 `yaml:"handraise_min_change_interval_ms"`
	// HandraiseRootIntervalMs is how often this Builder signs a new handraise root.
	HandraiseRootIntervalMs uint64 `yaml:"handraise_root_interval_ms"`
	// AcceptTimeoutMarginMs is the margin added to a candidate's measured RTT for the ticket's
	// accept/reject wait (wait = RTT + AcceptTimeoutMarginMs). When positive, it replaces the
	// legacy RTT tier table; every Builder of a network must use the same value.
	AcceptTimeoutMarginMs uint64 `yaml:"accept_timeout_margin_ms"`
	// AcceptTimeoutMsByRTTTier is the legacy accept timeout table by RTT tier, kept for
	// compatibility when AcceptTimeoutMarginMs is 0.
	AcceptTimeoutMsByRTTTier []RTTTierConfig `yaml:"accept_timeout_ms_by_rtt_tier"`
	// BuilderRTTAdmitMs is this Builder's public RTT admission threshold: a standing handraise whose
	// measured RTT exceeds it is not admitted and its root leaf carries the RTT. 0 admits every RTT.
	BuilderRTTAdmitMs uint64 `yaml:"builder_rtt_admit_ms"`
	// GPURejectRateThreshold is the share (0..1) of signed rejects among tickets a Worker received
	// above which this Builder stops admitting its handraise under weight rule 1; 0 disables the rule.
	GPURejectRateThreshold float64 `yaml:"gpu_reject_rate_threshold"`
	// GPURejectRateSuspensionBlocks is how many blocks such a Worker stays not admitted; it is also
	// the window the reject rate is measured over. 0 disables the rule.
	GPURejectRateSuspensionBlocks uint64 `yaml:"gpu_reject_rate_suspension_blocks"`
	// GPURejectRateMinSamples is the fewest tickets inside the measuring window before a reject
	// rate can suspend a Worker, so one early reject is not a 100% rate.
	GPURejectRateMinSamples uint64 `yaml:"gpu_reject_rate_min_samples"`
	// GPUHardBlockRejectRatePPM, GPUHardBlockMinSamples and GPUHardBlockMinCandidates govern the
	// hard-block fallback used under weight rule 2: a Worker whose 7-day on-chain reject rate in a
	// bucket exceeds GPUHardBlockRejectRatePPM (in parts per million, 0 disables) with at least
	// GPUHardBlockMinSamples dispatched attempts is not admitted (REJECT_RATE) only while at least
	// GPUHardBlockMinCandidates eligible candidates remain for the profile.
	GPUHardBlockRejectRatePPM uint32 `yaml:"gpu_hard_block_reject_rate_ppm"`
	GPUHardBlockMinSamples    uint32 `yaml:"gpu_hard_block_min_samples"`
	GPUHardBlockMinCandidates uint32 `yaml:"gpu_hard_block_min_candidates"`
	// RejectRateExemptOutputTokens and RejectRateExemptInputBytes bound what every Worker of the
	// network is expected to serve. A signed reject of an order whose max_output_tokens or
	// input_size_bytes is above the bound is left out of the Worker's reject rate (numerator and
	// denominator) and counted on its own in the public statistics: a Worker whose model service
	// runs with a shorter context than the registered model allows must refuse such an order, and
	// whoever sends them must not be able to get the Worker suspended. A Worker gains only the
	// freedom to pick among orders above the bound; below it every reject counts as before. 0
	// leaves the corresponding rule off. Every Builder of a network should run the same values.
	RejectRateExemptOutputTokens uint64 `yaml:"reject_rate_exempt_output_tokens"`
	RejectRateExemptInputBytes   uint64 `yaml:"reject_rate_exempt_input_bytes"`
	// RejectRateExemptByProfile sets the two bounds for one Profile version, keyed
	// "<model_id as 64 lowercase hex>@<profile_version>"; a version listed here does not use the
	// two values above, even where its own value is 0 (no exemption). One pair for every model is
	// either too high for a version served with a short context (orders between a Worker's limit
	// and the bound still count against it) or too low for the others (any Worker may refuse
	// every order above it at no cost), so the bound belongs to the Profile version: set it to
	// what the Workers of that version are required to serve, and have them configure limits
	// that are not below it. The bounds in effect are published in the public statistics.
	RejectRateExemptByProfile map[string]RejectRateExemptBounds `yaml:"reject_rate_exempt_by_profile"`
	// OfferInputMaxBytes is the largest order input this Builder serves to the Worker a ticket of
	// an image, video or speech order is out to, before that Worker answers (an offer-stage read,
	// wire PHASE1_CONTRACT "Offer-stage input read"): the Worker checks the input against its own
	// input rules and refuses an order it cannot build a request from with INVALID_TICKET instead
	// of accepting it and timing out. It must cover the largest input of the registered entries (a
	// reference PNG of 3,000,000 bytes is about 4 MB of JSON). 0 serves no offer-stage read.
	OfferInputMaxBytes uint64 `yaml:"offer_input_max_bytes"`
	// InlineInputMaxBytes is the largest order input (in bytes) this Builder sends inline in
	// DispatchOfferV1, with the ticket and the signed order, so the Worker starts without a
	// separate input read. 0, the default, sends none. The recommended value is 262144 (256 KiB,
	// wire dispatch.RecommendedInlineInputMaxBytes): the input travels inside the accept window
	// (RTT + accept_timeout_margin_ms), which does not grow with it, and 256 KiB crosses a
	// 100 Mbps link in about 20 ms. It may not exceed the protocol ceiling
	// (dispatch.MaxInlineInputBytes, 512 KiB). Whatever the value, inline input goes only to a
	// Cortex whose stream declared it decodes the field and never above what it declared, and only
	// for text orders (TEXT_GENERATION, CHAT); image, video, speech and multimodal inputs keep
	// the offer-stage and post-accept reads. A text prompt sent inline reaches every candidate the
	// order is offered to, not only the one that accepts.
	InlineInputMaxBytes uint64 `yaml:"inline_input_max_bytes"`
	// InlineBacklogMaxBytesPerCortex and InlineBacklogMaxBytesTotal bound the inline offer input
	// this Builder holds for Cortex nodes that have not acknowledged it yet (unacknowledged
	// offers plus offers being issued): per Cortex and over all of them. An offer that would
	// exceed either goes out without inline input and the Worker reads the input after its
	// accept. A Cortex acknowledges an offer within milliseconds, so only one that stopped
	// acknowledging reaches its bound. The memory held is at most twice the total (the stored
	// bytes of each offer and, until it is written, its queued frame) and the disk at most the
	// total. Defaults: 4 MiB (16 offers of the recommended bound) and 256 MiB; 0 takes the
	// default. Each must be at least inline_input_max_bytes, or no offer of the largest allowed
	// input could carry it, and the total at least the per-Cortex bound.
	InlineBacklogMaxBytesPerCortex uint64 `yaml:"inline_backlog_max_bytes_per_cortex"`
	InlineBacklogMaxBytesTotal     uint64 `yaml:"inline_backlog_max_bytes_total"`
	// InputRefusalLimit ends an order without a winner once Workers of this many distinct operators
	// read its input at the offer stage and refused it INVALID_TICKET: the input breaks the Workers'
	// rules, so offering it further only spends their accept windows. The order fails at once,
	// nothing reaches the chain and nothing is charged. Such a refusal is held on the order and
	// counts as one reject of its operator if another Worker accepts the order instead; an
	// INVALID_TICKET without an offer-stage read is an ordinary reject. 0 never ends an order for
	// this.
	InputRefusalLimit uint32 `yaml:"input_refusal_limit"`
	// WorkerQuotaRefreshMs is how long this Builder uses a Worker's order quota and pause state
	// read from the chain (hub.v1.Query/WorkerQuota) before reading it again. Before a ticket goes
	// out the Worker must not be paused for dispatch and its remaining quota of the settlement
	// period, less the value of this Builder's own orders still on the way to the chain, must
	// cover the order; otherwise the member's ticket times out unsent. The chain enforces the same
	// at record time, so the check only keeps orders from being accepted that could not be
	// recorded. 0 turns the check off. A chain that does not serve the query, or that has the
	// quota switched off, changes nothing either way.
	WorkerQuotaRefreshMs uint64 `yaml:"worker_quota_refresh_ms"`
	// HandraiseIssuedHeightToleranceBlocks is how far above this Builder's chain height a standing
	// handraise's issued_height may be: a Cortex that follows the chain more closely is not
	// refused for this Builder's lag.
	HandraiseIssuedHeightToleranceBlocks uint64 `yaml:"handraise_issued_height_tolerance_blocks"`
	// BuilderTimeoutRateThreshold is the share (0..1) of TIMEOUT skips among tickets above which the
	// public statistics flag this Builder; it is statistics only.
	BuilderTimeoutRateThreshold float64 `yaml:"builder_timeout_rate_threshold"`
	// RecordGasBase, RecordGasPerEntry and RecordGasPerByte give a MsgRecordDispatch transaction
	// its gas limit: RecordGasBase + RecordGasPerEntry for each entry it carries +
	// RecordGasPerByte for each encoded byte of the Msg (the chain charges most of a record per
	// byte it stores). 0 per byte leaves the size out.
	RecordGasBase     uint64 `yaml:"record_gas_base"`
	RecordGasPerEntry uint64 `yaml:"record_gas_per_entry"`
	RecordGasPerByte  uint64 `yaml:"record_gas_per_byte"`
	// RecordGasMax caps the gas limit of a record transaction, also once out-of-gas refusals
	// raised it: it bounds what one record transaction can cost with chain.gas_price. A batch
	// still out of gas at the cap is split. 0 is DefaultRecordGasMax (RecordGasCap).
	RecordGasMax uint64 `yaml:"record_gas_max"`
	// RecordBatchIntervalMs is how often the Recorder proactively packs and broadcasts waiting
	// dispatch entries into MsgRecordDispatch transactions without waiting for a new-block event;
	// 0 takes DefaultRecordBatchIntervalMs (200 ms).
	RecordBatchIntervalMs uint64 `yaml:"record_batch_interval_ms"`
	// RecordIdleFlush sends a dispatch entry accepted while the Recorder is idle (no batch sent
	// and nothing left waiting for a whole record_batch_interval_ms) at once instead of at the
	// next timer tick; the timer restarts with it, so a burst is still batched. Off by default.
	RecordIdleFlush bool `yaml:"record_idle_flush"`
	// MaxOffersOutPerWorker bounds the offers this Builder has out to one Worker at a time: an
	// order whose candidate already has that many unanswered offers waits, and its ticket (and
	// with it the accept window) is stamped once one of them is answered or times out. A Worker
	// answers its offers one after the other, so without the bound a burst of orders spends the
	// later offers' windows queued at the Worker and they time out although the Worker has room.
	// 0 takes DefaultMaxOffersOutPerWorker; a negative value turns the bound off.
	MaxOffersOutPerWorker int `yaml:"max_offers_out_per_worker"`
	// MaxOfferGateWaitMs bounds how long an order waits for its candidate's offers out to be
	// answered (max_offers_out_per_worker). Past it the candidate is passed over like a member
	// whose ticket timed out unsent, and the walk goes on to the next member or fails
	// NO_CAPACITY, so an order never waits at the gate until its record deadline. Waiting orders
	// are offered in the order they arrived. 0 takes DefaultMaxOfferGateWaitMs.
	MaxOfferGateWaitMs uint64 `yaml:"max_offer_gate_wait_ms"`
	// ChannelPriority orders the orders waiting for one Worker (max_offers_out_per_worker) by the
	// stake tier of their channel. Off by default: they are offered in the order they arrived.
	ChannelPriority ChannelPriorityConfig `yaml:"channel_priority"`
	// RecordBatchMaxEntries caps the entries packed into one MsgRecordDispatch transaction (0 uses
	// the chain's max_dispatch_entries_per_record; when positive, min(this, chain limit) applies,
	// and reaching the cap wakes the Recorder immediately before the timer tick).
	RecordBatchMaxEntries uint32 `yaml:"record_batch_max_entries"`
	// RecordBatchMaxBytes caps the encoded bytes of one MsgRecordDispatch transaction (0 uses the
	// chain's max_dispatch_record_bytes; when positive, min(this, chain limit) applies, and
	// reaching the cap wakes the Recorder immediately before the timer tick).
	RecordBatchMaxBytes uint64 `yaml:"record_batch_max_bytes"`
	// EnableNonblockingSticky turns on experimental zero-wait same-session stickiness resolution.
	// Default false: must stay off until on-chain task C7 updates MsgChallengeDispatchDraw and
	// validateDispatchSticky, because non-blocking new-run fallback and busy-worker skipping
	// otherwise produce dispatch records challengeable under current chain rules.
	EnableNonblockingSticky bool `yaml:"enable_nonblocking_sticky"`
	// EnablePrefixAffinity turns on experimental prefix cache affinity promotion in formal VRF
	// dispatch. Default false: must stay off until on-chain task C7 updates MsgChallengeDispatchDraw,
	// because promoting a non-sticky cache-warm candidate ahead of VRF rank 0 is otherwise
	// challengeable under current chain rules.
	EnablePrefixAffinity bool `yaml:"enable_prefix_affinity"`
	// QuotaEstimate configures experimental output-token estimation for in-memory session and Worker
	// quota pre-reservation. Disabled by default (Enabled=false) so Nexus reserves 100% full MaxFee
	// and OrderValue matching current on-chain admission until chain task C7 lands.
	QuotaEstimate QuotaEstimateConfig `yaml:"quota_estimate"`
	// BillingDemotion configures the V1 C6 binomial anomaly-rate Worker demotion, the model-level
	// rule breaker and the cross-restart pending-withdrawal snapshot check. The billing check
	// itself (the D5 service) is Config.BillingCheck. Disabled by default (Enabled=false), so
	// dispatch is unchanged until V1 protocol activation.
	BillingDemotion BillingDemotionConfig `yaml:"billing_demotion"`
	// AnswerGasBase and AnswerGasPerByte give a compensation rebuttal or dispatch challenge
	// response its gas limit: AnswerGasBase + AnswerGasPerByte for each encoded byte of the Msg
	// (it carries a whole record or roster). An answer that runs out of gas goes again with more.
	AnswerGasBase    uint64 `yaml:"answer_gas_base"`
	AnswerGasPerByte uint64 `yaml:"answer_gas_per_byte"`
	// FailedOrderRetention is how long an order this Builder acknowledged and then dropped before
	// it reached the chain (NO_CAPACITY, RECORD_REJECTED, ASSIGN_TIMEOUT, an ended takeover) keeps
	// its owner and event journal readable through GetTaskEvents and GetTaskStatus. It is a local
	// record for the user, measured in wall time, and must be positive.
	FailedOrderRetention time.Duration `yaml:"failed_order_retention"`
}

// RTTTierConfig is one accept timeout tier: candidates whose RTT is at most MaxRTTMs wait
// AcceptTimeoutMs.
type RTTTierConfig struct {
	MaxRTTMs        uint64 `yaml:"max_rtt_ms"`
	AcceptTimeoutMs uint64 `yaml:"accept_timeout_ms"`
}

// DefaultOfferInputMaxBytes and DefaultInputRefusalLimit are the offer-stage input read defaults.
// DefaultInlineInputMaxBytes is 0: inline offer input is off until the operator sets
// dispatch.inline_input_max_bytes (RecommendedInlineInputMaxBytes), after the Cortex nodes it
// dispatches to were upgraded.
const (
	DefaultOfferInputMaxBytes  = 8 << 20
	DefaultInlineInputMaxBytes = 0
	// DefaultInlineBacklogMaxBytesPerCortex and DefaultInlineBacklogMaxBytesTotal are the inline
	// backlog bounds (dispatchstream.DefaultMaxPendingInlineBytes and ...Total; a test in the app
	// package keeps the two pairs equal). maxInlineBacklogBytes caps both at 64 GiB.
	DefaultInlineBacklogMaxBytesPerCortex = 4 << 20
	DefaultInlineBacklogMaxBytesTotal     = 256 << 20
	maxInlineBacklogBytes                 = 64 << 30
	RecommendedInlineInputMaxBytes        = dispatch.RecommendedInlineInputMaxBytes
	DefaultInputRefusalLimit              = 2
	maxOfferInputBytes                    = 64 << 20
	maxInlineInputBytes                   = dispatch.MaxInlineInputBytes

	// DefaultMaxOffersOutPerWorker is the default dispatch.max_offers_out_per_worker: one offer
	// out per Worker, so every offer reaches a Worker that has answered the one before it.
	DefaultMaxOffersOutPerWorker = 1
	// DefaultMaxOfferGateWaitMs is the default dispatch.max_offer_gate_wait_ms: a few accept
	// windows, and well inside a gateway's admission wait.
	DefaultMaxOfferGateWaitMs = 3000
	// DefaultRecordBatchIntervalMs is the default 200 ms timer interval for Recorder batch packing.
	DefaultRecordBatchIntervalMs = 200
	// MinRecordBatchIntervalMs bounds non-zero RecordBatchIntervalMs so a misconfigured sub-20ms
	// interval cannot spin-loop transaction packing and mempool checks.
	MinRecordBatchIntervalMs = 20

	// DefaultQuotaEstimateOutputTokens, DefaultQuotaEstimateMinTokens,
	// DefaultQuotaEstimateSafetyFactorBps and DefaultQuotaEstimateWindowSamples are the default
	// in-memory quota estimation parameters when quota_estimate.enabled is explicitly turned on.
	DefaultQuotaEstimateOutputTokens    = 512
	DefaultQuotaEstimateMinTokens       = 64
	DefaultQuotaEstimateSafetyFactorBps = 12500
	DefaultQuotaEstimateWindowSamples   = 64

	// DefaultBillingAnomalyMinSamples, DefaultBillingAnomalyWindowOrders and related constants are
	// the C6 §2.3 / §3.3 recommended off-chain billing check and binomial demotion parameters when
	// dispatch.billing_demotion.enabled is turned on.
	DefaultBillingAnomalyMinSamples      = uint32(100)
	DefaultBillingAnomalyWindowOrders    = uint32(500)
	DefaultBillingModelBreakerMinWorkers = uint32(3)
	DefaultBillingModelBreakerShareBps   = uint32(2500)
)

// ChannelPriorityConfig configures the dispatch queues P0 (tier 3 channels) to P3 (no channel, or
// above a channel's quota). The highest class waiting for a Worker goes first, within the shares
// below, in basis points of the places a Worker gives while several classes wait for it.
type ChannelPriorityConfig struct {
	Enabled bool `yaml:"enabled"`
	// P0MaxShareBps is the most P0 takes while any other class waits; 0 takes
	// DefaultP0MaxShareBps, 10000 is no cap (the minimum shares still hold).
	P0MaxShareBps uint32 `yaml:"p0_max_share_bps"`
	// P1MinShareBps and P2MinShareBps are the least share of a waiting class; 0 is none.
	P1MinShareBps uint32 `yaml:"p1_min_share_bps"`
	P2MinShareBps uint32 `yaml:"p2_min_share_bps"`
	// P3MinShareBps is the same for the standard queue, which always has one: 0 takes
	// DefaultP3MinShareBps.
	P3MinShareBps uint32 `yaml:"p3_min_share_bps"`
}

// Defaults of ChannelPriorityConfig. P2 has a minimum share too, so that a paying channel is not
// worse off than the standard queue while P0 and P1 are busy.
const (
	DefaultP0MaxShareBps = 8_000
	DefaultP2MinShareBps = 1_000
	DefaultP3MinShareBps = 1_000
)

// P0MaxShare is the P0 cap in force.
func (c ChannelPriorityConfig) P0MaxShare() uint32 {
	if c.P0MaxShareBps == 0 {
		return DefaultP0MaxShareBps
	}
	return c.P0MaxShareBps
}

// P3MinShare is the standard queue's minimum share in force.
func (c ChannelPriorityConfig) P3MinShare() uint32 {
	if c.P3MinShareBps == 0 {
		return DefaultP3MinShareBps
	}
	return c.P3MinShareBps
}

func (c ChannelPriorityConfig) validate(offersOut int) error {
	if c.P0MaxShareBps > 10_000 {
		return fmt.Errorf("dispatch channel_priority.p0_max_share_bps must not exceed 10000")
	}
	if sum := uint64(c.P1MinShareBps) + uint64(c.P2MinShareBps) + uint64(c.P3MinShare()); sum >= 10_000 {
		return fmt.Errorf("dispatch channel_priority minimum shares add up to %d bps; they must stay below 10000", sum)
	}
	if c.Enabled && offersOut == 0 {
		return fmt.Errorf("dispatch channel_priority needs max_offers_out_per_worker: without that bound no order waits")
	}
	return nil
}

// BillingDemotionConfig configures the C6 binomial anomaly-rate Worker demotion and model-level
// rule circuit breaking, fed by the D5 billing check outcomes. Disabled by default
// (Enabled=false) so baseline behavior is byte-identical when V1 is off.
type BillingDemotionConfig struct {
	Enabled                bool   `yaml:"enabled"`
	AnomalyMinSamples      uint32 `yaml:"billing_anomaly_min_samples"`
	WindowOrders           uint32 `yaml:"window_orders"`
	ModelBreakerMinWorkers uint32 `yaml:"model_breaker_min_workers"`
	ModelBreakerShareBps   uint32 `yaml:"model_breaker_share_bps"`
}

func defaultBillingDemotion() BillingDemotionConfig {
	return BillingDemotionConfig{
		AnomalyMinSamples:      DefaultBillingAnomalyMinSamples,
		WindowOrders:           DefaultBillingAnomalyWindowOrders,
		ModelBreakerMinWorkers: DefaultBillingModelBreakerMinWorkers,
		ModelBreakerShareBps:   DefaultBillingModelBreakerShareBps,
	}
}

// QuotaEstimateConfig configures experimental in-memory session and Worker quota pre-reservation
// estimation. Disabled by default (Enabled=false) because current on-chain admission freezes full
// MaxFee and reserves full OrderValue; must not be enabled until on-chain task C7 lands.
type QuotaEstimateConfig struct {
	// Enabled turns on estimated in-memory reservation; false (default) reserves full MaxFee and
	// full OrderValue matching current on-chain admission rules.
	Enabled bool `yaml:"enabled"`
	// DefaultOutputTokens is the initial estimated output token count before runtime samples arrive
	// (0 takes DefaultQuotaEstimateOutputTokens = 512), always clamped to the order's max_output_tokens.
	DefaultOutputTokens uint64 `yaml:"default_output_tokens"`
	// MinOutputTokens is the floor applied to the rolling sample estimate (0 takes
	// DefaultQuotaEstimateMinTokens = 64), still clamped to the order's max_output_tokens.
	MinOutputTokens uint64 `yaml:"min_output_tokens"`
	// SafetyFactorBps scales the observed rolling mean output tokens in basis points (10000 = 1.0x;
	// 0 takes DefaultQuotaEstimateSafetyFactorBps = 12500 = 1.25x).
	SafetyFactorBps uint32 `yaml:"safety_factor_bps"`
	// WindowSamples is the per-(model, profile) rolling window capacity of completed orders
	// (0 takes DefaultQuotaEstimateWindowSamples = 64).
	WindowSamples uint32 `yaml:"window_samples"`
}

func defaultQuotaEstimate() QuotaEstimateConfig {
	return QuotaEstimateConfig{
		DefaultOutputTokens: DefaultQuotaEstimateOutputTokens,
		MinOutputTokens:     DefaultQuotaEstimateMinTokens,
		SafetyFactorBps:     DefaultQuotaEstimateSafetyFactorBps,
		WindowSamples:       DefaultQuotaEstimateWindowSamples,
	}
}

// InlineBacklogPerCortex and InlineBacklogTotal are the inline backlog bounds in force: the
// configured values, or the defaults where a value is 0.
func (c DispatchConfig) InlineBacklogPerCortex() uint64 {
	if c.InlineBacklogMaxBytesPerCortex == 0 {
		return DefaultInlineBacklogMaxBytesPerCortex
	}
	return c.InlineBacklogMaxBytesPerCortex
}

func (c DispatchConfig) InlineBacklogTotal() uint64 {
	if c.InlineBacklogMaxBytesTotal == 0 {
		return DefaultInlineBacklogMaxBytesTotal
	}
	return c.InlineBacklogMaxBytesTotal
}

func defaultDispatch() DispatchConfig {
	return DispatchConfig{
		HandraiseHeartbeatMs:         10000,
		HandraiseTTLMs:               30000,
		HandraiseMinChangeIntervalMs: 500,
		HandraiseRootIntervalMs:      500,
		AcceptTimeoutMarginMs:        500,
		AcceptTimeoutMsByRTTTier: []RTTTierConfig{
			{MaxRTTMs: 50, AcceptTimeoutMs: 1500},
			{MaxRTTMs: 150, AcceptTimeoutMs: 2000},
			{MaxRTTMs: 300, AcceptTimeoutMs: 2500},
		},
		BuilderRTTAdmitMs:             300,
		GPURejectRateThreshold:        0.5,
		GPURejectRateSuspensionBlocks: 720,
		GPURejectRateMinSamples:       10,
		GPUHardBlockRejectRatePPM:     500_000,
		GPUHardBlockMinSamples:        20,
		GPUHardBlockMinCandidates:     10,
		BuilderTimeoutRateThreshold:   0.2,
		WorkerQuotaRefreshMs:          2000,
		InlineInputMaxBytes:           DefaultInlineInputMaxBytes,

		InlineBacklogMaxBytesPerCortex: DefaultInlineBacklogMaxBytesPerCortex,
		InlineBacklogMaxBytesTotal:     DefaultInlineBacklogMaxBytesTotal,

		HandraiseIssuedHeightToleranceBlocks: 3,
		RecordGasBase:                        200_000,
		RecordGasPerEntry:                    150_000,
		RecordGasPerByte:                     DefaultRecordGasPerByte,
		RecordGasMax:                         DefaultRecordGasMax,
		RecordBatchIntervalMs:                DefaultRecordBatchIntervalMs,
		QuotaEstimate:                        defaultQuotaEstimate(),
		BillingDemotion:                      defaultBillingDemotion(),
		ChannelPriority:                      ChannelPriorityConfig{P0MaxShareBps: DefaultP0MaxShareBps, P2MinShareBps: DefaultP2MinShareBps, P3MinShareBps: DefaultP3MinShareBps},
		AnswerGasBase:                        300_000,
		AnswerGasPerByte:                     30,
		FailedOrderRetention:                 DefaultFailedOrderRetention,
	}
}

// DefaultFailedOrderRetention is the default dispatch.failed_order_retention.
const DefaultFailedOrderRetention = 24 * time.Hour

// maxFailedOrderRetention bounds dispatch.failed_order_retention.
const maxFailedOrderRetention = 30 * 24 * time.Hour

// DefaultRecordGasPerByte is the default dispatch.record_gas_per_byte (I5 item 4). With 150 the
// formula fell short of what records use: I4 Run A had record transactions out of gas and sent
// again at twice the gas (one entry of about 2,200 bytes: 853,456 wanted, 856,785 used), and the
// I5 measurement run (37 records, 1 to 4 entries of about 2,050 bytes each) used up to 1.24 times
// the formula (4 entries, 8,130 bytes: 3,132,246 used, formula 2,524,375). 270 puts the formula of
// one entry at about 1.13 M (1.3 times the largest single entry seen) and of four at about 3.75 M
// (1.2 times; a batch's simulation, raised by 1.3, covers the rest).
const DefaultRecordGasPerByte = 270

// DefaultRecordGasMax is the record transaction gas cap when dispatch.record_gas_max is unset or 0.
const DefaultRecordGasMax = 20_000_000

// RecordGasCap returns the record transaction gas cap: RecordGasMax, or DefaultRecordGasMax when
// it is 0.
func (c DispatchConfig) RecordGasCap() uint64 {
	if c.RecordGasMax == 0 {
		return DefaultRecordGasMax
	}
	return c.RecordGasMax
}

// OffersOutPerWorker returns the bound on the offers out to one Worker: MaxOffersOutPerWorker,
// DefaultMaxOffersOutPerWorker when 0, and 0 (no bound) when negative.
func (c DispatchConfig) OffersOutPerWorker() int {
	switch {
	case c.MaxOffersOutPerWorker < 0:
		return 0
	case c.MaxOffersOutPerWorker == 0:
		return DefaultMaxOffersOutPerWorker
	default:
		return c.MaxOffersOutPerWorker
	}
}

// OfferGateWait returns the longest an order waits at the offer gate: MaxOfferGateWaitMs, or
// DefaultMaxOfferGateWaitMs when 0.
func (c DispatchConfig) OfferGateWait() time.Duration {
	if c.MaxOfferGateWaitMs == 0 {
		return DefaultMaxOfferGateWaitMs * time.Millisecond
	}
	return time.Duration(c.MaxOfferGateWaitMs) * time.Millisecond
}

// RecordBatchInterval returns the Recorder batch timer interval: RecordBatchIntervalMs, or
// DefaultRecordBatchIntervalMs (200 ms) when 0.
func (c DispatchConfig) RecordBatchInterval() time.Duration {
	ms := c.RecordBatchIntervalMs
	if ms == 0 {
		ms = DefaultRecordBatchIntervalMs
	}
	return time.Duration(ms) * time.Millisecond
}

// Upper bounds of the dispatch windows: a value beyond them is a unit mistake (seconds for
// milliseconds, a height for a block count), not a deliberate choice.
const (
	maxDispatchIntervalMs       = 3_600_000 // one hour
	maxDispatchWindowBlocks     = 1_000_000
	maxIssuedHeightTolerance    = 100
	maxRejectRateMinSamples     = 100_000
	maxBuilderRTTAdmitMs        = 60_000
	maxAcceptTimeoutMsByRTTTier = 60_000
	maxRecordGas                = 100_000_000
	maxRecordGasPerByte         = 100_000
	maxRecordBatchBytes         = 4 << 20
	maxSafetyFactorBps          = 100_000
	maxEstimateWindowSamples    = 16_384
)

// RejectRateExemptBounds are the reject-rate exemption bounds of one Profile version; 0 leaves
// the corresponding rule off.
type RejectRateExemptBounds struct {
	OutputTokens uint64 `yaml:"output_tokens" json:"output_tokens"`
	InputBytes   uint64 `yaml:"input_bytes" json:"input_bytes"`
	// SequenceTokens bounds the longest sequence an order allows, the sum a Worker of a Profile
	// with the anchor commitment refuses on: ceil(input_size_bytes / InputBytesPerToken) +
	// max_output_tokens. InputBytesPerToken 0 is 1, the Worker's default. Without it an order
	// under both per-field bounds whose sum is above a Worker's sequence limit still counts.
	SequenceTokens     uint64 `yaml:"sequence_tokens" json:"sequence_tokens"`
	InputBytesPerToken uint64 `yaml:"input_bytes_per_token" json:"input_bytes_per_token"`
}

// Exempts reports whether an order with these terms is above any bound that is set.
func (b RejectRateExemptBounds) Exempts(maxOutputTokens, inputSizeBytes uint64) bool {
	if b.OutputTokens != 0 && maxOutputTokens > b.OutputTokens {
		return true
	}
	if b.InputBytes != 0 && inputSizeBytes > b.InputBytes {
		return true
	}
	if b.SequenceTokens == 0 {
		return false
	}
	per := b.InputBytesPerToken
	if per == 0 {
		per = 1
	}
	prompt := inputSizeBytes / per
	if inputSizeBytes%per != 0 {
		prompt++
	}
	total := prompt + maxOutputTokens
	return total < prompt || total > b.SequenceTokens
}

// RejectRateExemptKey is the RejectRateExemptByProfile key of a Profile version.
func RejectRateExemptKey(modelID []byte, profileVersion uint32) string {
	return fmt.Sprintf("%x@%d", modelID, profileVersion)
}

// RejectRateExempt returns the exemption bounds for orders of a Profile version: its own entry
// when it has one, otherwise the two values for every version.
func (c DispatchConfig) RejectRateExempt(modelID []byte, profileVersion uint32) RejectRateExemptBounds {
	if b, ok := c.RejectRateExemptByProfile[RejectRateExemptKey(modelID, profileVersion)]; ok {
		return b
	}
	return RejectRateExemptBounds{OutputTokens: c.RejectRateExemptOutputTokens, InputBytes: c.RejectRateExemptInputBytes}
}

func validRejectRateExemptKey(key string) bool {
	model, version, ok := strings.Cut(key, "@")
	if !ok || len(model) != 64 || strings.ToLower(model) != model {
		return false
	}
	if _, err := hex.DecodeString(model); err != nil {
		return false
	}
	v, err := strconv.ParseUint(version, 10, 32)
	return err == nil && v != 0 && strconv.FormatUint(v, 10) == version
}

func (c DispatchConfig) Validate() error {
	for key := range c.RejectRateExemptByProfile {
		if !validRejectRateExemptKey(key) {
			return fmt.Errorf("dispatch reject_rate_exempt_by_profile key %q must be <model_id as 64 lowercase hex>@<profile_version>", key)
		}
	}
	switch {
	case c.HandraiseHeartbeatMs == 0 || c.HandraiseRootIntervalMs == 0:
		return fmt.Errorf("dispatch handraise_heartbeat_ms and handraise_root_interval_ms must be positive")
	case c.HandraiseTTLMs <= c.HandraiseHeartbeatMs:
		return fmt.Errorf("dispatch handraise_ttl_ms must exceed handraise_heartbeat_ms")
	case c.HandraiseMinChangeIntervalMs > c.HandraiseHeartbeatMs:
		return fmt.Errorf("dispatch handraise_min_change_interval_ms must not exceed handraise_heartbeat_ms")
	case !isShare(c.GPURejectRateThreshold) || !isShare(c.BuilderTimeoutRateThreshold):
		return fmt.Errorf("dispatch gpu_reject_rate_threshold and builder_timeout_rate_threshold must be between 0 and 1")
	case c.AcceptTimeoutMarginMs == 0 && len(c.AcceptTimeoutMsByRTTTier) == 0:
		return fmt.Errorf("dispatch accept_timeout_margin_ms must be positive or accept_timeout_ms_by_rtt_tier must have at least one tier")
	case c.AcceptTimeoutMarginMs > maxAcceptTimeoutMsByRTTTier:
		return fmt.Errorf("dispatch accept_timeout_margin_ms must not exceed %d", maxAcceptTimeoutMsByRTTTier)
	case c.GPUHardBlockRejectRatePPM > 1_000_000:
		return fmt.Errorf("dispatch gpu_hard_block_reject_rate_ppm must not exceed 1000000")
	case c.GPUHardBlockMinSamples > maxRejectRateMinSamples || c.GPUHardBlockMinCandidates > maxRejectRateMinSamples:
		return fmt.Errorf("dispatch gpu_hard_block_min_samples and gpu_hard_block_min_candidates must not exceed %d", maxRejectRateMinSamples)
	case c.HandraiseHeartbeatMs > maxDispatchIntervalMs || c.HandraiseTTLMs > maxDispatchIntervalMs ||
		c.HandraiseRootIntervalMs > maxDispatchIntervalMs:
		return fmt.Errorf("dispatch handraise heartbeat, ttl and root interval must not exceed %d ms", maxDispatchIntervalMs)
	case c.BuilderRTTAdmitMs > maxBuilderRTTAdmitMs:
		return fmt.Errorf("dispatch builder_rtt_admit_ms must not exceed %d", maxBuilderRTTAdmitMs)
	case c.GPURejectRateSuspensionBlocks > maxDispatchWindowBlocks:
		return fmt.Errorf("dispatch gpu_reject_rate_suspension_blocks must not exceed %d", maxDispatchWindowBlocks)
	case c.GPURejectRateMinSamples == 0 || c.GPURejectRateMinSamples > maxRejectRateMinSamples:
		return fmt.Errorf("dispatch gpu_reject_rate_min_samples must be between 1 and %d", maxRejectRateMinSamples)
	case c.HandraiseIssuedHeightToleranceBlocks > maxIssuedHeightTolerance:
		return fmt.Errorf("dispatch handraise_issued_height_tolerance_blocks must not exceed %d", maxIssuedHeightTolerance)
	case c.RecordGasBase == 0 || c.RecordGasBase > maxRecordGas || c.RecordGasPerEntry == 0 || c.RecordGasPerEntry > maxRecordGas:
		return fmt.Errorf("dispatch record_gas_base and record_gas_per_entry must be between 1 and %d", maxRecordGas)
	case c.RecordGasPerByte > maxRecordGasPerByte:
		return fmt.Errorf("dispatch record_gas_per_byte must not exceed %d", maxRecordGasPerByte)
	case c.RecordGasMax != 0 && (c.RecordGasMax < c.RecordGasBase+c.RecordGasPerEntry || c.RecordGasMax > maxRecordGas):
		return fmt.Errorf("dispatch record_gas_max must be between record_gas_base + record_gas_per_entry (%d) and %d",
			c.RecordGasBase+c.RecordGasPerEntry, maxRecordGas)
	case c.AnswerGasBase == 0 || c.AnswerGasBase > maxRecordGas || c.AnswerGasPerByte == 0 || c.AnswerGasPerByte > maxRecordGas:
		return fmt.Errorf("dispatch answer_gas_base and answer_gas_per_byte must be between 1 and %d", maxRecordGas)
	case c.OfferInputMaxBytes > maxOfferInputBytes:
		return fmt.Errorf("dispatch offer_input_max_bytes must not exceed %d", maxOfferInputBytes)
	case c.RecordBatchIntervalMs != 0 && (c.RecordBatchIntervalMs < MinRecordBatchIntervalMs || c.RecordBatchIntervalMs > maxDispatchIntervalMs):
		return fmt.Errorf("dispatch record_batch_interval_ms must be 0 or between %d and %d", MinRecordBatchIntervalMs, maxDispatchIntervalMs)
	case c.RecordBatchMaxBytes > maxRecordBatchBytes:
		return fmt.Errorf("dispatch record_batch_max_bytes must not exceed %d", maxRecordBatchBytes)
	case c.QuotaEstimate.SafetyFactorBps != 0 && (c.QuotaEstimate.SafetyFactorBps < 10_000 || c.QuotaEstimate.SafetyFactorBps > maxSafetyFactorBps):
		return fmt.Errorf("dispatch quota_estimate.safety_factor_bps must be between 10000 and %d (0 = %d)", maxSafetyFactorBps, DefaultQuotaEstimateSafetyFactorBps)
	case c.QuotaEstimate.WindowSamples > maxEstimateWindowSamples:
		return fmt.Errorf("dispatch quota_estimate.window_samples must not exceed %d", maxEstimateWindowSamples)
	case c.QuotaEstimate.DefaultOutputTokens != 0 && c.QuotaEstimate.MinOutputTokens > c.QuotaEstimate.DefaultOutputTokens:
		return fmt.Errorf("dispatch quota_estimate.min_output_tokens %d must not exceed default_output_tokens %d",
			c.QuotaEstimate.MinOutputTokens, c.QuotaEstimate.DefaultOutputTokens)
	case c.BillingDemotion.WindowOrders != 0 && c.BillingDemotion.WindowOrders > maxEstimateWindowSamples:
		return fmt.Errorf("dispatch billing_demotion.window_orders must not exceed %d", maxEstimateWindowSamples)
	case c.BillingDemotion.WindowOrders != 0 && c.BillingDemotion.AnomalyMinSamples > c.BillingDemotion.WindowOrders:
		return fmt.Errorf("dispatch billing_demotion.billing_anomaly_min_samples %d must not exceed window_orders %d",
			c.BillingDemotion.AnomalyMinSamples, c.BillingDemotion.WindowOrders)
	case c.BillingDemotion.ModelBreakerShareBps > 10_000:
		return fmt.Errorf("dispatch billing_demotion.model_breaker_share_bps must not exceed 10000")
	case c.InlineInputMaxBytes > maxInlineInputBytes:
		return fmt.Errorf("dispatch inline_input_max_bytes must not exceed %d", maxInlineInputBytes)
	case c.InlineBacklogPerCortex() < c.InlineInputMaxBytes:
		return fmt.Errorf("dispatch inline_backlog_max_bytes_per_cortex must be at least inline_input_max_bytes (%d); 0 takes the default %d",
			c.InlineInputMaxBytes, uint64(DefaultInlineBacklogMaxBytesPerCortex))
	case c.InlineBacklogTotal() < c.InlineBacklogPerCortex():
		return fmt.Errorf("dispatch inline_backlog_max_bytes_total must be at least inline_backlog_max_bytes_per_cortex (%d); 0 takes the default %d",
			c.InlineBacklogPerCortex(), uint64(DefaultInlineBacklogMaxBytesTotal))
	case c.InlineBacklogMaxBytesTotal > maxInlineBacklogBytes:
		return fmt.Errorf("dispatch inline_backlog_max_bytes_total must not exceed %d", uint64(maxInlineBacklogBytes))
	case c.FailedOrderRetention <= 0 || c.FailedOrderRetention > maxFailedOrderRetention:
		return fmt.Errorf("dispatch failed_order_retention must be positive and not exceed %s", maxFailedOrderRetention)
	}
	if err := c.ChannelPriority.validate(c.OffersOutPerWorker()); err != nil {
		return err
	}
	for i, tier := range c.AcceptTimeoutMsByRTTTier {
		if tier.AcceptTimeoutMs == 0 || tier.AcceptTimeoutMs > maxAcceptTimeoutMsByRTTTier {
			return fmt.Errorf("dispatch accept_timeout_ms_by_rtt_tier[%d] accept_timeout_ms must be between 1 and %d", i, maxAcceptTimeoutMsByRTTTier)
		}
		if i == 0 {
			continue
		}
		prev := c.AcceptTimeoutMsByRTTTier[i-1]
		if tier.MaxRTTMs <= prev.MaxRTTMs || tier.AcceptTimeoutMs <= prev.AcceptTimeoutMs {
			return fmt.Errorf("dispatch accept_timeout_ms_by_rtt_tier must increase in max_rtt_ms and accept_timeout_ms (tier %d)", i)
		}
	}
	return nil
}

// AcceptTimeoutWaitMs returns the actual accept/reject wait in milliseconds applied to a
// candidate whose measured RTT is rttMs (measured=false when no RTT has been measured yet).
// When AcceptTimeoutMarginMs is positive, the wait is RTT + AcceptTimeoutMarginMs (using
// BuilderRTTAdmitMs, the last legacy tier's max RTT, or 300 ms when unmeasured), capped at
// maxAcceptTimeoutMsByRTTTier. When AcceptTimeoutMarginMs is 0, the legacy RTT tier table applies.
func (c DispatchConfig) AcceptTimeoutWaitMs(rttMs uint64, measured bool) uint64 {
	if c.AcceptTimeoutMarginMs > 0 {
		base := rttMs
		if !measured {
			switch {
			case c.BuilderRTTAdmitMs > 0:
				base = c.BuilderRTTAdmitMs
			case len(c.AcceptTimeoutMsByRTTTier) > 0:
				base = c.AcceptTimeoutMsByRTTTier[len(c.AcceptTimeoutMsByRTTTier)-1].MaxRTTMs
			default:
				base = 300
			}
		}
		if base >= maxAcceptTimeoutMsByRTTTier || c.AcceptTimeoutMarginMs >= maxAcceptTimeoutMsByRTTTier-base {
			return maxAcceptTimeoutMsByRTTTier
		}
		return base + c.AcceptTimeoutMarginMs
	}
	if !measured {
		rttMs = ^uint64(0)
	}
	_, ms := c.AcceptTimeoutTier(rttMs)
	return ms
}

// AcceptTimeoutMs returns the accept timeout of the first tier covering rttMs, or of the last tier
// when rttMs is above all of them. It returns 0 when no tier is configured.
func (c DispatchConfig) AcceptTimeoutMs(rttMs uint64) uint64 {
	_, ms := c.AcceptTimeoutTier(rttMs)
	return ms
}

// AcceptTimeoutTier returns the tier AcceptTimeoutMs takes for rttMs, numbered from 1 in
// configuration order (a dispatch record's timeout_tier_or_zero), and its accept timeout. Both are
// 0 when no tier is configured.
//
// An RTT above the last tier takes the last tier. When builder_rtt_admit_ms admits RTTs above that
// tier's max_rtt_ms, its timeout grows by the round trip the tier did not count, up to the
// admission threshold: the tiers budget the Worker's evaluation of the offer on top of the round
// trip, and an operator who raises the threshold alone would otherwise admit Workers whose longer
// round trip is taken out of that budget, so they time out on offers they would have accepted.
// With admission off (0) the last tier applies unchanged; add a tier for the RTTs to be served.
func (c DispatchConfig) AcceptTimeoutTier(rttMs uint64) (uint32, uint64) {
	for i, tier := range c.AcceptTimeoutMsByRTTTier {
		if rttMs <= tier.MaxRTTMs {
			return uint32(i + 1), tier.AcceptTimeoutMs
		}
	}
	n := len(c.AcceptTimeoutMsByRTTTier)
	if n == 0 {
		return 0, 0
	}
	last := c.AcceptTimeoutMsByRTTTier[n-1]
	timeout := last.AcceptTimeoutMs
	if c.BuilderRTTAdmitMs > last.MaxRTTMs {
		timeout += min(rttMs, c.BuilderRTTAdmitMs) - last.MaxRTTMs
	}
	return uint32(n), min(timeout, maxAcceptTimeoutMsByRTTTier)
}

func isShare(v float64) bool { return !math.IsNaN(v) && v >= 0 && v <= 1 }

func applyDispatchEnv(c *DispatchConfig) {
	c.HandraiseHeartbeatMs = envUint64("NEXUS_DISPATCH_HANDRAISE_HEARTBEAT_MS", c.HandraiseHeartbeatMs)
	c.HandraiseTTLMs = envUint64("NEXUS_DISPATCH_HANDRAISE_TTL_MS", c.HandraiseTTLMs)
	c.HandraiseMinChangeIntervalMs = envUint64("NEXUS_DISPATCH_HANDRAISE_MIN_CHANGE_INTERVAL_MS", c.HandraiseMinChangeIntervalMs)
	c.HandraiseRootIntervalMs = envUint64("NEXUS_DISPATCH_HANDRAISE_ROOT_INTERVAL_MS", c.HandraiseRootIntervalMs)
	c.AcceptTimeoutMarginMs = envUint64("NEXUS_DISPATCH_ACCEPT_TIMEOUT_MARGIN_MS", c.AcceptTimeoutMarginMs)
	c.BuilderRTTAdmitMs = envUint64("NEXUS_DISPATCH_BUILDER_RTT_ADMIT_MS", c.BuilderRTTAdmitMs)
	c.GPURejectRateThreshold = envFloat64("NEXUS_DISPATCH_GPU_REJECT_RATE_THRESHOLD", c.GPURejectRateThreshold)
	c.GPURejectRateSuspensionBlocks = envUint64("NEXUS_DISPATCH_GPU_REJECT_RATE_SUSPENSION_BLOCKS", c.GPURejectRateSuspensionBlocks)
	c.GPURejectRateMinSamples = envUint64("NEXUS_DISPATCH_GPU_REJECT_RATE_MIN_SAMPLES", c.GPURejectRateMinSamples)
	c.GPUHardBlockRejectRatePPM = envUint32Clamped("NEXUS_DISPATCH_GPU_HARD_BLOCK_REJECT_RATE_PPM", c.GPUHardBlockRejectRatePPM)
	c.GPUHardBlockMinSamples = envUint32Clamped("NEXUS_DISPATCH_GPU_HARD_BLOCK_MIN_SAMPLES", c.GPUHardBlockMinSamples)
	c.GPUHardBlockMinCandidates = envUint32Clamped("NEXUS_DISPATCH_GPU_HARD_BLOCK_MIN_CANDIDATES", c.GPUHardBlockMinCandidates)
	c.RejectRateExemptOutputTokens = envUint64("NEXUS_DISPATCH_REJECT_RATE_EXEMPT_OUTPUT_TOKENS", c.RejectRateExemptOutputTokens)
	c.RejectRateExemptInputBytes = envUint64("NEXUS_DISPATCH_REJECT_RATE_EXEMPT_INPUT_BYTES", c.RejectRateExemptInputBytes)
	c.BuilderTimeoutRateThreshold = envFloat64("NEXUS_DISPATCH_BUILDER_TIMEOUT_RATE_THRESHOLD", c.BuilderTimeoutRateThreshold)
	c.WorkerQuotaRefreshMs = envUint64("NEXUS_DISPATCH_WORKER_QUOTA_REFRESH_MS", c.WorkerQuotaRefreshMs)
	c.OfferInputMaxBytes = envUint64("NEXUS_DISPATCH_OFFER_INPUT_MAX_BYTES", c.OfferInputMaxBytes)
	c.InlineInputMaxBytes = envUint64("NEXUS_DISPATCH_INLINE_INPUT_MAX_BYTES", c.InlineInputMaxBytes)
	c.InlineBacklogMaxBytesPerCortex = envUint64("NEXUS_DISPATCH_INLINE_BACKLOG_MAX_BYTES_PER_CORTEX", c.InlineBacklogMaxBytesPerCortex)
	c.InlineBacklogMaxBytesTotal = envUint64("NEXUS_DISPATCH_INLINE_BACKLOG_MAX_BYTES_TOTAL", c.InlineBacklogMaxBytesTotal)
	c.InputRefusalLimit = envUint32Clamped("NEXUS_DISPATCH_INPUT_REFUSAL_LIMIT", c.InputRefusalLimit)
	c.HandraiseIssuedHeightToleranceBlocks = envUint64("NEXUS_DISPATCH_HANDRAISE_ISSUED_HEIGHT_TOLERANCE_BLOCKS", c.HandraiseIssuedHeightToleranceBlocks)
	c.RecordBatchIntervalMs = envUint64("NEXUS_DISPATCH_RECORD_BATCH_INTERVAL_MS", c.RecordBatchIntervalMs)
	c.RecordIdleFlush = envBool("NEXUS_DISPATCH_RECORD_IDLE_FLUSH", c.RecordIdleFlush)
	c.RecordBatchMaxEntries = envUint32Clamped("NEXUS_DISPATCH_RECORD_BATCH_MAX_ENTRIES", c.RecordBatchMaxEntries)
	c.RecordBatchMaxBytes = envUint64("NEXUS_DISPATCH_RECORD_BATCH_MAX_BYTES", c.RecordBatchMaxBytes)
	c.EnableNonblockingSticky = envBool("NEXUS_DISPATCH_ENABLE_NONBLOCKING_STICKY", c.EnableNonblockingSticky)
	c.EnablePrefixAffinity = envBool("NEXUS_DISPATCH_ENABLE_PREFIX_AFFINITY", c.EnablePrefixAffinity)
	c.QuotaEstimate.Enabled = envBool("NEXUS_DISPATCH_QUOTA_ESTIMATE_ENABLED", c.QuotaEstimate.Enabled)
	c.QuotaEstimate.DefaultOutputTokens = envUint64("NEXUS_DISPATCH_QUOTA_ESTIMATE_DEFAULT_TOKENS", c.QuotaEstimate.DefaultOutputTokens)
	c.QuotaEstimate.MinOutputTokens = envUint64("NEXUS_DISPATCH_QUOTA_ESTIMATE_MIN_TOKENS", c.QuotaEstimate.MinOutputTokens)
	c.QuotaEstimate.SafetyFactorBps = envUint32Clamped("NEXUS_DISPATCH_QUOTA_ESTIMATE_SAFETY_FACTOR_BPS", c.QuotaEstimate.SafetyFactorBps)
	c.QuotaEstimate.WindowSamples = envUint32Clamped("NEXUS_DISPATCH_QUOTA_ESTIMATE_WINDOW_SAMPLES", c.QuotaEstimate.WindowSamples)
	c.ChannelPriority.Enabled = envBool("NEXUS_DISPATCH_CHANNEL_PRIORITY_ENABLED", c.ChannelPriority.Enabled)
	c.ChannelPriority.P0MaxShareBps = envUint32Clamped("NEXUS_DISPATCH_CHANNEL_PRIORITY_P0_MAX_SHARE_BPS", c.ChannelPriority.P0MaxShareBps)
	c.ChannelPriority.P1MinShareBps = envUint32Clamped("NEXUS_DISPATCH_CHANNEL_PRIORITY_P1_MIN_SHARE_BPS", c.ChannelPriority.P1MinShareBps)
	c.ChannelPriority.P2MinShareBps = envUint32Clamped("NEXUS_DISPATCH_CHANNEL_PRIORITY_P2_MIN_SHARE_BPS", c.ChannelPriority.P2MinShareBps)
	c.ChannelPriority.P3MinShareBps = envUint32Clamped("NEXUS_DISPATCH_CHANNEL_PRIORITY_P3_MIN_SHARE_BPS", c.ChannelPriority.P3MinShareBps)
	c.BillingDemotion.Enabled = envBool("NEXUS_DISPATCH_BILLING_DEMOTION_ENABLED", c.BillingDemotion.Enabled)
	c.BillingDemotion.AnomalyMinSamples = envUint32Clamped("NEXUS_DISPATCH_BILLING_ANOMALY_MIN_SAMPLES", c.BillingDemotion.AnomalyMinSamples)
	c.BillingDemotion.WindowOrders = envUint32Clamped("NEXUS_DISPATCH_BILLING_WINDOW_ORDERS", c.BillingDemotion.WindowOrders)
	c.BillingDemotion.ModelBreakerMinWorkers = envUint32Clamped("NEXUS_DISPATCH_BILLING_MODEL_BREAKER_MIN_WORKERS", c.BillingDemotion.ModelBreakerMinWorkers)
	c.BillingDemotion.ModelBreakerShareBps = envUint32Clamped("NEXUS_DISPATCH_BILLING_MODEL_BREAKER_SHARE_BPS", c.BillingDemotion.ModelBreakerShareBps)
}

func envFloat64(key string, def float64) float64 {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return def
}

// envUint32Clamped parses an unsigned integer env var, saturating values above MaxUint32 so
// Validate rejects out-of-range inputs instead of silently truncating them.
func envUint32Clamped(key string, def uint32) uint32 {
	v := envUint64(key, uint64(def))
	if v > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(v)
}
