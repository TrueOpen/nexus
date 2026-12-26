package c4heartbeat

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// Defaults of the sender (C4 §2.1 第 3 条, §2.3).
const (
	DefaultIntervalBlocks   = 15
	MaxChainLagBlocks       = 5
	ProbeFreshness          = 3 * time.Second
	OutboxPendingLimit      = 15 * time.Second
	OutageDurationBlocks    = 600
	OutageRetroactiveMax    = 300 // C1 V1OutageRetroactiveMaxBlocks
	OutageReasonConfirmRPC  = "CONFIRM_UPLOAD_RPC_DEGRADED"
	OutageReasonS3Probe     = "S3_PROBE_FAIL"
	OutageReasonChainLag    = "CHAIN_RPC_FAIL"
	OutageReasonOutboxStall = "RECEIPT_OUTBOX_STALLED"
	// ReasonStorageKeys is a mistake in this Builder's own configuration. It stops the heartbeats
	// but is never declared: an outage declaration pauses the audit windows of the whole network.
	ReasonStorageKeys = "STORAGE_KEYS_REFUSED"
	// renewBefore re-declares a still-running outage this many blocks before
	// the previous declaration expires.
	renewBefore = 60
)

// ChainView is the chain as the Builder's node sees it.
type ChainView interface {
	// Head is the local node's latest height and how many blocks it is
	// behind the network (the highest height other nodes report, or more
	// than MaxChainLagBlocks while the node is catching up; 0 when in sync).
	// It is never inferred from how long the head has not moved.
	Head(ctx context.Context) (height, lagBlocks uint64, err error)
	// HeartbeatIntervalBlocks is builder_heartbeat_interval_blocks of the
	// task parameters in force; 0 when unset.
	HeartbeatIntervalBlocks(ctx context.Context) (uint64, error)
	// ManualOutage reads the chain's manual outage at the latest height as
	// declarer sees it (task.v1.Query/V1OutageClock): the aggregate switch and
	// declarer's own declaration row (package B 第 10 项).
	ManualOutage(ctx context.Context, declarer string) (OutageState, error)
	// OutageExtensionMaxBlocks is outage_extension_max_blocks of the task
	// parameters in force: the chain refuses a declaration whose
	// max_duration_blocks exceeds it. 0 when unset.
	OutageExtensionMaxBlocks(ctx context.Context) (uint64, error)
}

// OutageState is the chain's manual outage as one declarer sees it.
//
// Since package B 第 10 项 the chain keeps one declaration row per declarer
// (the Task Builder's operator address): a Builder lifts only its own row, so
// another Builder's recovery no longer ends this one's outage, and this one
// renews by its own row's expiry, never by the aggregate
// manual_outage_expires_height (which may be another Builder's).
type OutageState struct {
	// InForce is the aggregate switch: some declaration row is in force.
	InForce bool
	// Rows is the number of declaration rows the query listed. A chain that
	// predates the per-declarer rows lists none even while the aggregate is in
	// force; there the aggregate is all a Builder can go by.
	Rows int
	// OwnExpires is the expiry height of the declarer's own row; 0 when it has
	// none (never declared, lifted by x/gov, evicted, or expired).
	OwnExpires uint64
}

// perDeclarer reports whether the chain keeps per-declarer rows (on such a
// chain the aggregate is in force only while some row is).
func (o OutageState) perDeclarer() bool { return o.Rows > 0 || !o.InForce }

// ownInForce reports whether the declarer's own declaration is in force at
// head. On a chain without per-declarer rows it is the aggregate switch.
func (o OutageState) ownInForce(head uint64) bool {
	if !o.perDeclarer() {
		return o.InForce
	}
	return o.OwnExpires > head
}

// TxSender submits the two Builder transactions. Both are signed by the
// Builder's account signer whose address is BuilderAddress.
type TxSender interface {
	BuilderAddress() string
	SendHeartbeat(ctx context.Context, msg *taskv1.MsgBuilderHeartbeat) error
	SendInfraOutage(ctx context.Context, msg *taskv1.MsgSetInfraOutage) error
}

// Health is what the material plane reports; nil when the plane is off, in
// which case only the chain gate applies.
type Health interface {
	// DCProbeHealthy reports whether at least one data center answered its
	// read/write probe within ProbeFreshness.
	DCProbeHealthy(now time.Time) bool
	// StorageKeysRefused reports that the storage refuses the keys this Builder
	// is configured with, so that it takes no material.
	StorageKeysRefused() bool
	// OldestOutboxPending is the age of the oldest receipt not yet attested on
	// chain (0 when the outbox is empty).
	OldestOutboxPending(now time.Time) time.Duration
	// Confirm returns the confirmation window statistics.
	Confirm(head uint64, now time.Time) WindowStats
}

// Digester signs the runlog line with the Builder's service key.
type Digester interface {
	SignDigest(digest [32]byte) ([]byte, error)
}

// Config of the sender.
type Config struct {
	// FallbackIntervalBlocks is used when the chain parameter is unset.
	FallbackIntervalBlocks uint64
	// RunlogPath is the append-only outage runlog; empty disables it.
	RunlogPath string
	// DCID names this Builder's primary data center in the runlog.
	DCID string
	// Declarer is the Task Builder's operator address: the chain keys a
	// declaration row by it (not by the signing service address). Empty uses
	// the TxSender's BuilderAddress.
	Declarer string
}

// Sender is the heartbeat loop. Tick is called once per poll (the app runs it
// every second); everything it decides is a function of the chain height, so
// tests drive it with a fake chain and clock.
type Sender struct {
	cfg    Config
	chain  ChainView
	tx     TxSender
	health Health
	sign   Digester
	log    *slog.Logger

	mu            sync.Mutex
	lastHeartbeat uint64 // height of the last heartbeat this process sent
	unhealthy     bool
	firstBad      uint64 // height the current unhealthy period began
	reason        string
	declaredAt    uint64 // height of the last outage declaration (0 none)
	// checkedAt is the last height the chain's manual outage was read while
	// this Builder was in its own outage.
	checkedAt uint64
	// ownExpires is the expiry of this Builder's own declaration row as last
	// read from the chain (0 unknown).
	ownExpires uint64
	// duration is max_duration_blocks of the last declaration sent.
	duration uint64
	// maxDuration is the last outage_extension_max_blocks read (0 none yet);
	// used while the parameter cannot be read (round-01 L3).
	maxDuration uint64
	// liftPending is set when the Builder recovered while an outage it
	// declared may still be in force; liftTriedAt is the last attempt, and
	// liftSent is set while a lift the node took has not been seen on chain.
	liftPending bool
	liftTriedAt uint64
	liftSent    bool
	stats       Stats
}

// Stats are counters for tests and the operator status.
type Stats struct {
	Heartbeats, HeartbeatErrors, Outages, OutageErrors, Lifts, LiftErrors int
	// Redeclares counts declarations sent because the chain showed this
	// Builder's own declaration no longer in force (lifted by x/gov, evicted,
	// or, on a chain without per-declarer rows, lifted by another Builder)
	// while this one was still down.
	Redeclares int
	// Renewals counts declarations sent to renew this Builder's own row
	// before its expiry.
	Renewals   int
	Healthy    bool
	LastReason string
}

// New builds a sender. health may be nil.
func New(cfg Config, chain ChainView, tx TxSender, health Health, sign Digester, log *slog.Logger) *Sender {
	if cfg.FallbackIntervalBlocks == 0 {
		cfg.FallbackIntervalBlocks = DefaultIntervalBlocks
	}
	if log == nil {
		log = slog.Default()
	}
	return &Sender{cfg: cfg, chain: chain, tx: tx, health: health, sign: sign, log: log}
}

func (s *Sender) declarer() string {
	if s.cfg.Declarer != "" {
		return s.cfg.Declarer
	}
	return s.tx.BuilderAddress()
}

// Stats returns a copy of the counters.
func (s *Sender) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// evaluate runs the five gates; it returns the failing reason or "".
func (s *Sender) evaluate(head, lag uint64, now time.Time) (string, uint64) {
	if lag > MaxChainLagBlocks {
		return OutageReasonChainLag, head
	}
	if s.health == nil {
		return "", 0
	}
	if s.health.StorageKeysRefused() {
		return ReasonStorageKeys, head
	}
	if !s.health.DCProbeHealthy(now) {
		return OutageReasonS3Probe, head
	}
	if s.health.OldestOutboxPending(now) > OutboxPendingLimit {
		return OutageReasonOutboxStall, head
	}
	st := s.health.Confirm(head, now)
	if bad, _ := st.Degraded(); bad {
		first := st.FirstBadHeight
		if first == 0 {
			first = head
		}
		return OutageReasonConfirmRPC, first
	}
	return "", 0
}

// Tick runs one decision. It never blocks longer than the context allows.
func (s *Sender) Tick(ctx context.Context, now time.Time) error {
	head, lag, err := s.chain.Head(ctx)
	if err != nil {
		// Without a head nothing can be sent; the chain's silent rule takes
		// over, which only ever pauses Worker windows.
		s.mu.Lock()
		s.stats.Healthy = false
		s.stats.LastReason = OutageReasonChainLag
		s.mu.Unlock()
		return fmt.Errorf("heartbeat: chain head: %w", err)
	}
	interval, err := s.chain.HeartbeatIntervalBlocks(ctx)
	if err != nil || interval == 0 {
		interval = s.cfg.FallbackIntervalBlocks
	}
	reason, firstBad := s.evaluate(head, lag, now)

	s.mu.Lock()
	defer s.mu.Unlock()
	if reason == ReasonStorageKeys {
		if s.reason != reason {
			s.log.Error("the audit storage refuses this Builder's keys; heartbeats stop and no outage is declared", "height", head)
		}
		s.withdrawLocked(head)
		s.unhealthy, s.reason = true, reason
		s.stats.Healthy, s.stats.LastReason = false, reason
		s.liftLocked(ctx, head)
		return nil
	}
	if reason != "" {
		s.liftPending = false
		if !s.unhealthy || s.reason == ReasonStorageKeys {
			s.unhealthy, s.firstBad, s.reason = true, firstBad, reason
			s.log.Warn("builder self-check failed; heartbeats stop", "reason", reason, "first_bad_height", firstBad, "height", head)
		}
		s.stats.Healthy, s.stats.LastReason = false, reason
		if s.declaredAt == 0 {
			s.declareLocked(ctx, head, now)
			return nil
		}
		// Renew by this Builder's own declaration row (package B 第 10 项):
		// the chain's row when it was read, else the local lower bound (the
		// chain counts the duration from the inclusion height, never before the
		// height the declaration was sent at).
		expires := s.declaredAt + s.durationLocked()
		if st, read := s.readOutageLocked(ctx, head); read {
			if !st.ownInForce(head) {
				// Safety net (C4 code audit round 2 N2, kept by package B):
				// the declaration is gone while this Builder is still down.
				s.log.Warn("this Builder's manual outage is no longer in force on chain while it is still down; declaring again",
					"reason", s.reason, "first_bad_height", s.firstBad, "height", head, "own_expires", st.OwnExpires, "aggregate_in_force", st.InForce)
				s.stats.Redeclares++
				s.declareLocked(ctx, head, now)
				return nil
			}
			if st.perDeclarer() {
				expires = st.OwnExpires
			}
		}
		if head+min(renewBefore, s.durationLocked()/2) >= expires {
			s.stats.Renewals++
			s.declareLocked(ctx, head, now)
		}
		return nil
	}
	if s.unhealthy {
		s.log.Info("builder self-checks pass again; heartbeats resume", "height", head)
	}
	s.withdrawLocked(head)
	s.stats.Healthy, s.stats.LastReason = true, ""
	// The heartbeat goes first: both share the time ctx allows, and a lift whose
	// chain query hangs must not use up the heartbeat's share.
	err = s.heartbeatLocked(ctx, head, interval)
	s.liftLocked(ctx, head)
	return err
}

// withdrawLocked forgets the current unhealthy period and arranges the lift of an outage this
// Builder declared in it that is still in force.
func (s *Sender) withdrawLocked(head uint64) {
	if s.declaredAt != 0 && head < max(s.declaredAt+s.durationLocked(), s.ownExpires) {
		s.liftPending, s.liftTriedAt, s.liftSent = true, 0, false
	}
	s.unhealthy, s.firstBad, s.reason, s.declaredAt, s.checkedAt, s.ownExpires = false, 0, "", 0, 0, 0
}

// liftRetryBlocks spaces the retries of a failed lift.
const liftRetryBlocks = 5

// inclusionBlocks is how long a declaration is given to land before the
// chain's switch is trusted to reflect it.
const inclusionBlocks = 2

// readOutageLocked reads the chain's manual outage once per block while this
// Builder is in an outage it declared. A declaration this Builder just sent is
// given inclusionBlocks to land, and declarations are at least liftRetryBlocks
// apart, so nothing is read before that. read is false when nothing was read
// (too early, already read this block, or a failed query): a failed read never
// triggers a declaration by itself; the caller falls back to the local renewal
// point and the read is tried again on the next block.
func (s *Sender) readOutageLocked(ctx context.Context, head uint64) (OutageState, bool) {
	if head <= s.checkedAt || head < s.declaredAt+max(inclusionBlocks, liftRetryBlocks) {
		return OutageState{}, false
	}
	s.checkedAt = head
	st, err := s.chain.ManualOutage(ctx, s.declarer())
	if err != nil {
		s.log.Debug("manual outage not read", "error", err)
		return OutageState{}, false
	}
	if st.perDeclarer() {
		s.ownExpires = st.OwnExpires
	}
	return st, true
}

// liftLocked sends MsgSetInfraOutage(active=false) once the Builder that
// declared the outage is healthy again (C4 code audit H3), so that the pause
// it started does not run on to its expiry. The lift is not done until the
// chain shows this Builder's row gone (or expired): the node can refuse the
// transaction, or take it and still lose it. The row is read every
// liftRetryBlocks blocks and the lift is sent again while it is in force.
func (s *Sender) liftLocked(ctx context.Context, head uint64) {
	if !s.liftPending || (s.liftTriedAt != 0 && head < s.liftTriedAt+liftRetryBlocks) {
		return
	}
	retry := s.liftTriedAt != 0
	s.liftTriedAt = head
	if retry {
		st, err := s.chain.ManualOutage(ctx, s.declarer())
		if err != nil {
			s.log.Debug("manual outage not read after the lift; reading again", "error", err)
			return
		}
		// A chain without per-declarer rows shows only the aggregate, which
		// may be another Builder's: a lift the node took stands as sent.
		if !st.ownInForce(head) || (s.liftSent && !st.perDeclarer()) {
			s.liftPending, s.liftSent = false, false
			return
		}
		s.log.Warn("the outage lift is not on chain; sending it again", "height", head, "own_expires", st.OwnExpires)
	}
	msg := &taskv1.MsgSetInfraOutage{Active: false, Reason: "RECOVERED", SubmitterAddress: s.tx.BuilderAddress()}
	if err := s.tx.SendInfraOutage(ctx, msg); err != nil {
		s.stats.LiftErrors++
		s.log.Warn("infra outage lift failed; retrying", "error", err)
		return
	}
	s.liftSent = true
	s.stats.Lifts++
}

func (s *Sender) heartbeatLocked(ctx context.Context, head, interval uint64) error {
	// Chain rules (C1 BuilderHeartbeat): client_height <= block height,
	// block height - client_height <= 2*interval, and at least half an
	// interval after this Builder's previous heartbeat. Send every
	// interval-2 blocks so that the chain sees one within its interval.
	every := interval
	if every > 2 {
		every -= 2
	}
	spacing := (interval + 1) / 2
	every = max(every, spacing)
	if s.lastHeartbeat != 0 && head < s.lastHeartbeat+every {
		return nil
	}
	msg := &taskv1.MsgBuilderHeartbeat{BuilderAddress: s.tx.BuilderAddress(), ClientHeight: head}
	if err := s.tx.SendHeartbeat(ctx, msg); err != nil {
		s.stats.HeartbeatErrors++
		return fmt.Errorf("heartbeat: send: %w", err)
	}
	s.lastHeartbeat = head
	s.stats.Heartbeats++
	return nil
}

func (s *Sender) declareLocked(ctx context.Context, head uint64, now time.Time) {
	from := s.firstBad
	if from >= head {
		from = 0 // the chain counts from the current block
	} else if head-from > OutageRetroactiveMax {
		from = head - OutageRetroactiveMax
	}
	// The chain refuses a duration above outage_extension_max_blocks.
	duration := uint64(OutageDurationBlocks)
	if limit, err := s.chain.OutageExtensionMaxBlocks(ctx); err == nil && limit > 0 {
		s.maxDuration = limit
	}
	if s.maxDuration > 0 && s.maxDuration < duration {
		duration = s.maxDuration
	}
	s.duration = duration
	msg := &taskv1.MsgSetInfraOutage{
		Active: true, Reason: OutageReasonConfirmRPC, RetroactiveFromHeight: from,
		MaxDurationBlocks: duration, SubmitterAddress: s.tx.BuilderAddress(),
	}
	if s.reason != OutageReasonConfirmRPC {
		msg.Reason = s.reason
	}
	s.writeRunlog(head, from, duration, now)
	if err := s.tx.SendInfraOutage(ctx, msg); err != nil {
		// Even if the declaration does not land, the stopped heartbeats make
		// the chain pause after its silent threshold.
		s.stats.OutageErrors++
		s.log.Warn("infra outage declaration failed; relying on the silent-outage rule", "error", err)
		s.declaredAt = head // retry at the renewal point, not every tick
		return
	}
	s.stats.Outages++
	s.declaredAt = head
}

// RunlogLine is the TRUEOPEN_OUTAGE_RUNLOG_V1 record of C4 §3.1.
type RunlogLine struct {
	Schema                string `json:"schema"`
	IncidentID            string `json:"incident_id"`
	DCID                  string `json:"dc_id"`
	Trigger               string `json:"trigger"`
	TargetEndpoint        string `json:"target_endpoint"`
	HTTPStatusOrErrno     int    `json:"http_status_or_errno"`
	ConsecutiveFailures   int    `json:"consecutive_failures"`
	FirstFailUnixMs       int64  `json:"first_fail_unix_ms"`
	DetectedChainHeight   uint64 `json:"detected_chain_height"`
	RetroactiveFromHeight uint64 `json:"retroactive_from_height"`
	MaxDurationBlocks     uint64 `json:"max_duration_blocks"`
	AffectedTaskCount     int    `json:"affected_task_count"`
	SetOutageTxHash       string `json:"set_outage_tx_hash"`
	ClearOutageTxHash     string `json:"clear_outage_tx_hash"`
	BuilderOperator       string `json:"builder_operator"`
	BuilderSig            string `json:"builder_sig"`
}

func runlogTrigger(reason string) string {
	switch reason {
	case OutageReasonS3Probe:
		return "S3_PROBE_FAIL"
	case OutageReasonChainLag:
		return "CHAIN_RPC_FAIL"
	default:
		return "CONFIRM_RPC_FAIL"
	}
}

// durationLocked is the duration of the last declaration (the default before
// any).
func (s *Sender) durationLocked() uint64 {
	if s.duration == 0 {
		return OutageDurationBlocks
	}
	return s.duration
}

func (s *Sender) writeRunlog(head, from, duration uint64, now time.Time) {
	if s.cfg.RunlogPath == "" {
		return
	}
	line := RunlogLine{
		Schema: "TRUEOPEN_OUTAGE_RUNLOG_V1", IncidentID: fmt.Sprintf("%s-%d", s.tx.BuilderAddress(), s.firstBad),
		DCID: s.cfg.DCID, Trigger: runlogTrigger(s.reason), TargetEndpoint: "ConfirmAuditMaterialUpload",
		ConsecutiveFailures: 1, FirstFailUnixMs: now.UnixMilli(), DetectedChainHeight: head,
		RetroactiveFromHeight: from, MaxDurationBlocks: duration, BuilderOperator: s.tx.BuilderAddress(),
	}
	if err := appendRunlog(s.cfg.RunlogPath, line, s.sign); err != nil {
		s.log.Warn("outage runlog append failed", "error", err)
	}
}

// appendRunlog writes one signed JSON line: builder_sig is the service-key
// signature over SHA-256 of the line serialized with an empty builder_sig.
func appendRunlog(path string, line RunlogLine, sign Digester) error {
	line.BuilderSig = ""
	unsigned, err := json.Marshal(line)
	if err != nil {
		return err
	}
	if sign != nil {
		sig, err := sign.SignDigest(sha256.Sum256(unsigned))
		if err != nil {
			return err
		}
		line.BuilderSig = hex.EncodeToString(sig)
	}
	body, err := json.Marshal(line)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(body, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// Run calls Tick every period until ctx ends.
func (s *Sender) Run(ctx context.Context, period time.Duration) {
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			tickCtx, cancel := context.WithTimeout(ctx, period*4)
			if err := s.Tick(tickCtx, now); err != nil {
				s.log.Debug("heartbeat tick", "error", err)
			}
			cancel()
		}
	}
}
