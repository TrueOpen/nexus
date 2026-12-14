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
	// ManualOutageInForce reports whether the chain's single manual outage
	// switch is on at the latest height (C4 code audit round 2 N2).
	ManualOutageInForce(ctx context.Context) (bool, error)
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
	// checkedAt is the last height the chain's manual outage switch was read
	// while this Builder was in its own outage.
	checkedAt uint64
	// liftPending is set when the Builder recovered while an outage it
	// declared may still be in force; liftTriedAt is the last attempt.
	liftPending bool
	liftTriedAt uint64
	stats       Stats
}

// Stats are counters for tests and the operator status.
type Stats struct {
	Heartbeats, HeartbeatErrors, Outages, OutageErrors, Lifts, LiftErrors int
	// Redeclares counts declarations sent because the chain showed the
	// manual outage lifted (by another Builder) while this one was down.
	Redeclares int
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
	if reason != "" {
		s.liftPending = false
		if !s.unhealthy {
			s.unhealthy, s.firstBad, s.reason = true, firstBad, reason
			s.log.Warn("builder self-check failed; heartbeats stop", "reason", reason, "first_bad_height", firstBad, "height", head)
		}
		s.stats.Healthy, s.stats.LastReason = false, reason
		if s.declaredAt == 0 || head+renewBefore >= s.declaredAt+OutageDurationBlocks {
			s.declareLocked(ctx, head, now)
			return nil
		}
		if s.liftedElsewhereLocked(ctx, head) {
			s.log.Warn("the chain's manual outage was lifted while this Builder is still down; declaring again",
				"reason", s.reason, "first_bad_height", s.firstBad, "height", head)
			s.stats.Redeclares++
			s.declareLocked(ctx, head, now)
		}
		return nil
	}
	if s.unhealthy {
		s.log.Info("builder self-checks pass again; heartbeats resume", "height", head)
	}
	if s.declaredAt != 0 && head < s.declaredAt+OutageDurationBlocks {
		// The outage this Builder declared is still in force: lift it.
		s.liftPending, s.liftTriedAt = true, 0
	}
	s.unhealthy, s.firstBad, s.reason, s.declaredAt, s.checkedAt = false, 0, "", 0, 0
	s.stats.Healthy, s.stats.LastReason = true, ""
	s.liftLocked(ctx, head)
	return s.heartbeatLocked(ctx, head, interval)
}

// liftRetryBlocks spaces the retries of a failed lift.
const liftRetryBlocks = 5

// inclusionBlocks is how long a declaration is given to land before the
// chain's switch is trusted to reflect it.
const inclusionBlocks = 2

// liftedElsewhereLocked reads the chain's manual outage switch once per block
// while this Builder is in an outage it declared (C4 code audit round 2 N2).
// The switch is global: another Builder that recovers lifts it for everyone.
// When the chain shows it off, the caller declares again at once, with
// retroactive_from = firstBad, so that the blocks since the lift are paused
// too. A failed read never triggers a declaration; it is tried again on the
// next block. A declaration this Builder just sent is given inclusionBlocks
// to land, and declarations are at least liftRetryBlocks apart.
func (s *Sender) liftedElsewhereLocked(ctx context.Context, head uint64) bool {
	if head <= s.checkedAt || head < s.declaredAt+max(inclusionBlocks, liftRetryBlocks) {
		return false
	}
	s.checkedAt = head
	inForce, err := s.chain.ManualOutageInForce(ctx)
	if err != nil {
		s.log.Debug("manual outage switch not read", "error", err)
		return false
	}
	return !inForce
}

// liftLocked sends MsgSetInfraOutage(active=false) once the Builder that
// declared the outage is healthy again (C4 code audit H3), so that the pause
// it started does not run on to its expiry. A failed send is retried every
// liftRetryBlocks blocks.
func (s *Sender) liftLocked(ctx context.Context, head uint64) {
	if !s.liftPending || (s.liftTriedAt != 0 && head < s.liftTriedAt+liftRetryBlocks) {
		return
	}
	s.liftTriedAt = head
	msg := &taskv1.MsgSetInfraOutage{Active: false, Reason: "RECOVERED", SubmitterAddress: s.tx.BuilderAddress()}
	if err := s.tx.SendInfraOutage(ctx, msg); err != nil {
		s.stats.LiftErrors++
		s.log.Warn("infra outage lift failed; retrying", "error", err)
		return
	}
	s.liftPending = false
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
	msg := &taskv1.MsgSetInfraOutage{
		Active: true, Reason: OutageReasonConfirmRPC, RetroactiveFromHeight: from,
		MaxDurationBlocks: OutageDurationBlocks, SubmitterAddress: s.tx.BuilderAddress(),
	}
	if s.reason != OutageReasonConfirmRPC {
		msg.Reason = s.reason
	}
	s.writeRunlog(head, from, now)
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

func (s *Sender) writeRunlog(head, from uint64, now time.Time) {
	if s.cfg.RunlogPath == "" {
		return
	}
	line := RunlogLine{
		Schema: "TRUEOPEN_OUTAGE_RUNLOG_V1", IncidentID: fmt.Sprintf("%s-%d", s.tx.BuilderAddress(), s.firstBad),
		DCID: s.cfg.DCID, Trigger: runlogTrigger(s.reason), TargetEndpoint: "ConfirmAuditMaterialUpload",
		ConsecutiveFailures: 1, FirstFailUnixMs: now.UnixMilli(), DetectedChainHeight: head,
		RetroactiveFromHeight: from, MaxDurationBlocks: OutageDurationBlocks, BuilderOperator: s.tx.BuilderAddress(),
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
