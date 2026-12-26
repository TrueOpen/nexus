package c4heartbeat

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

type fakeChain struct {
	head, lag, interval uint64
	err                 error
	// The chain's manual outage declaration rows (package B 第 10 项):
	// declarer -> expiry height. A row is in force while head < expiry.
	rows map[string]uint64
	// legacy is a chain that predates the rows: the query lists none and the
	// aggregate is all it shows.
	legacy      bool
	switchErr   error
	switchReads int
	// switchHangs makes the outage query use up the caller's time.
	switchHangs bool
	asked       []string
	// maxDuration is outage_extension_max_blocks (0 unset).
	maxDuration uint64
	maxErr      error
}

func (c *fakeChain) OutageExtensionMaxBlocks(context.Context) (uint64, error) {
	if c.maxErr != nil {
		return 0, c.maxErr
	}
	return c.maxDuration, nil
}

func (c *fakeChain) Head(context.Context) (uint64, uint64, error) { return c.head, c.lag, c.err }
func (c *fakeChain) HeartbeatIntervalBlocks(context.Context) (uint64, error) {
	return c.interval, nil
}
func (c *fakeChain) ManualOutage(ctx context.Context, declarer string) (OutageState, error) {
	c.switchReads++
	if c.switchHangs {
		<-ctx.Done()
		return OutageState{}, ctx.Err()
	}
	c.asked = append(c.asked, declarer)
	if c.switchErr != nil {
		return OutageState{}, c.switchErr
	}
	var st OutageState
	for _, expires := range c.rows {
		if c.head < expires {
			st.InForce = true
			st.Rows++
		}
	}
	if expires := c.rows[declarer]; c.head < expires {
		st.OwnExpires = expires
	}
	if c.legacy {
		st.Rows, st.OwnExpires = 0, 0
	}
	return st, nil
}

// lift removes a declarer's row (its own lift, or every row for x/gov).
func (c *fakeChain) lift(declarer string) {
	if declarer == "" {
		c.rows = map[string]uint64{}
		return
	}
	delete(c.rows, declarer)
}

type fakeTx struct {
	beats   []*taskv1.MsgBuilderHeartbeat
	outages []*taskv1.MsgSetInfraOutage
	failTx  bool
	// loseLifts is how many lifts the node takes and then loses.
	loseLifts int
	chain     *fakeChain
	// operator is the operator address the chain maps the signer to (the
	// declaration row's key); empty is the signer itself.
	operator string
}

func (t *fakeTx) BuilderAddress() string { return "trueopen1builder" }
func (t *fakeTx) SendHeartbeat(ctx context.Context, m *taskv1.MsgBuilderHeartbeat) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.failTx {
		return errors.New("broadcast failed")
	}
	t.beats = append(t.beats, m)
	return nil
}
func (t *fakeTx) SendInfraOutage(_ context.Context, m *taskv1.MsgSetInfraOutage) error {
	if t.failTx {
		return errors.New("broadcast failed")
	}
	t.outages = append(t.outages, m)
	if !m.GetActive() && t.loseLifts > 0 {
		t.loseLifts--
		return nil
	}
	if t.chain != nil {
		declarer := t.operator
		if declarer == "" {
			declarer = t.BuilderAddress()
		}
		if t.chain.rows == nil {
			t.chain.rows = map[string]uint64{}
		}
		if m.GetActive() {
			t.chain.rows[declarer] = t.chain.head + 1 + m.GetMaxDurationBlocks()
		} else {
			delete(t.chain.rows, declarer)
		}
	}
	return nil
}

type fakeHealth struct {
	probe   bool
	refused bool
	outbox  time.Duration
	monitor *Monitor
}

func (h *fakeHealth) DCProbeHealthy(time.Time) bool               { return h.probe }
func (h *fakeHealth) StorageKeysRefused() bool                    { return h.refused }
func (h *fakeHealth) OldestOutboxPending(time.Time) time.Duration { return h.outbox }
func (h *fakeHealth) Confirm(head uint64, now time.Time) WindowStats {
	return h.monitor.Stats(head, now)
}

type rig struct {
	chain  *fakeChain
	tx     *fakeTx
	health *fakeHealth
	s      *Sender
	now    time.Time
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{chain: &fakeChain{head: 100, interval: 15}, tx: &fakeTx{}, health: &fakeHealth{probe: true, monitor: NewMonitor()}, now: time.Unix(1_765_700_000, 0)}
	r.tx.chain = r.chain
	r.s = New(Config{}, r.chain, r.tx, r.health, nil, nil)
	return r
}

// advance moves the chain one block (0.5 s) and ticks.
func (r *rig) advance(t *testing.T, blocks int) {
	t.Helper()
	for i := 0; i < blocks; i++ {
		r.chain.head++
		r.now = r.now.Add(500 * time.Millisecond)
		_ = r.s.Tick(context.Background(), r.now)
	}
}

func TestSteadyHeartbeatsSatisfyTheChainRules(t *testing.T) {
	r := newRig(t)
	r.advance(t, 200)
	if len(r.tx.beats) < 200/13 {
		t.Fatalf("only %d heartbeats in 200 blocks", len(r.tx.beats))
	}
	prev := uint64(0)
	for _, b := range r.tx.beats {
		if b.GetBuilderAddress() != "trueopen1builder" {
			t.Fatal("heartbeat must carry the Builder's signing address")
		}
		if prev != 0 {
			gap := b.GetClientHeight() - prev
			if 2*gap < r.chain.interval || gap > r.chain.interval-2 {
				t.Fatalf("heartbeat gap %d breaks the spacing rules for interval %d", gap, r.chain.interval)
			}
		}
		prev = b.GetClientHeight()
	}
	if len(r.tx.outages) != 0 {
		t.Fatal("a healthy Builder declares no outage")
	}
}

func TestChainParameterUnsetFallsBackToFifteen(t *testing.T) {
	r := newRig(t)
	r.chain.interval = 0
	r.advance(t, 60)
	if len(r.tx.beats) < 4 {
		t.Fatalf("fallback interval not used: %d beats", len(r.tx.beats))
	}
}

func beatsAfter(r *rig, h uint64) int {
	n := 0
	for _, b := range r.tx.beats {
		if b.GetClientHeight() > h {
			n++
		}
	}
	return n
}

func TestEveryGateStopsHeartbeatsAndDeclaresAnOutage(t *testing.T) {
	gates := map[string]func(r *rig){
		"chain lag":    func(r *rig) { r.chain.lag = MaxChainLagBlocks + 1 },
		"s3 probe":     func(r *rig) { r.health.probe = false },
		"outbox stall": func(r *rig) { r.health.outbox = OutboxPendingLimit + time.Millisecond },
		"signer error": func(r *rig) { r.health.monitor.Record(r.chain.head, OutcomeSigner) },
		"internal rate": func(r *rig) {
			for i := 0; i < 3; i++ {
				r.health.monitor.Record(r.chain.head, OutcomeInternal)
			}
		},
		"pending confirm": func(r *rig) { r.health.monitor.Begin(r.now.Add(-ConfirmLatencyLimit - time.Millisecond)) },
	}
	for name, trip := range gates {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.advance(t, 20)
			trip(r)
			tripped := r.chain.head
			// The confirmation gates look at the last WindowBlocks blocks; stay
			// inside that window (the other gates hold until cleared).
			r.advance(t, WindowBlocks-1)
			if n := beatsAfter(r, tripped); n != 0 {
				t.Fatalf("%d heartbeats after the gate tripped", n)
			}
			if len(r.tx.outages) != 1 {
				t.Fatalf("%d outage declarations, want 1", len(r.tx.outages))
			}
			o := r.tx.outages[0]
			if !o.GetActive() || o.GetMaxDurationBlocks() != OutageDurationBlocks || o.GetSubmitterAddress() != "trueopen1builder" {
				t.Fatalf("bad declaration %v", o)
			}
			if o.GetRetroactiveFromHeight() >= r.chain.head {
				t.Fatal("retroactive height must be below the block height")
			}
			if r.s.Stats().Healthy {
				t.Fatal("stats must show unhealthy")
			}
		})
	}
}

func TestConfirmDegradationUsesTheConfirmReasonAndBackdates(t *testing.T) {
	r := newRig(t)
	r.advance(t, 20)
	first := r.chain.head
	r.health.monitor.Record(first, OutcomeSigner)
	r.advance(t, 1)
	if len(r.tx.outages) != 1 || r.tx.outages[0].GetReason() != OutageReasonConfirmRPC {
		t.Fatalf("declaration %v", r.tx.outages)
	}
	if got := r.tx.outages[0].GetRetroactiveFromHeight(); got != first {
		t.Fatalf("retroactive_from_height %d, want first error height %d", got, first)
	}
}

func TestInternalErrorThresholdsAtTheLimits(t *testing.T) {
	cases := []struct {
		ok, internal, business int
		degraded               bool
	}{
		{ok: 100, internal: 2, degraded: false},               // fewer than 3
		{ok: 12, internal: 3, degraded: true},                 // 3/15 = 20 %
		{ok: 13, internal: 3, degraded: false},                // 3/16 < 20 %
		{ok: 12, internal: 3, business: 1000, degraded: true}, // business not counted
		{ok: 0, internal: 0, business: 1000, degraded: false}, // only Worker faults
	}
	for _, c := range cases {
		m := NewMonitor()
		for i := 0; i < c.ok; i++ {
			m.Record(100, OutcomeOK)
		}
		for i := 0; i < c.internal; i++ {
			m.Record(100, OutcomeInternal)
		}
		for i := 0; i < c.business; i++ {
			m.Record(100, OutcomeBusiness)
		}
		if got, _ := m.Stats(100, time.Now()).Degraded(); got != c.degraded {
			t.Fatalf("%+v: degraded %v", c, got)
		}
	}
}

func TestLatencyGateAtTheLimit(t *testing.T) {
	// A single outlier in 100 is above the P99 and does not trip.
	single := NewMonitor()
	base := time.Unix(1000, 0)
	for i := 0; i < 99; i++ {
		id := single.Begin(base)
		single.End(id, base.Add(time.Millisecond), 100, OutcomeOK)
	}
	id := single.Begin(base)
	single.End(id, base.Add(time.Minute), 100, OutcomeOK)
	if got, _ := single.Stats(100, base).Degraded(); got {
		t.Fatal("one outlier in 100 tripped the P99 gate")
	}
	now := time.Unix(1000, 0)
	for _, c := range []struct {
		latency  time.Duration
		degraded bool
	}{{ConfirmLatencyLimit, false}, {ConfirmLatencyLimit + time.Millisecond, true}} {
		m := NewMonitor()
		for i := 0; i < 98; i++ {
			id := m.Begin(now)
			m.End(id, now.Add(10*time.Millisecond), 100, OutcomeOK)
		}
		// Two slow confirmations in 100: the P99 (the 99th value) is slow.
		for i := 0; i < 2; i++ {
			id := m.Begin(now)
			m.End(id, now.Add(c.latency), 100, OutcomeOK)
		}
		if got, why := m.Stats(100, now).Degraded(); got != c.degraded {
			t.Fatalf("latency %v: degraded %v (%s)", c.latency, got, why)
		}
	}
	// A slow business reject never counts.
	m := NewMonitor()
	id = m.Begin(now)
	m.End(id, now.Add(time.Minute), 100, OutcomeBusiness)
	if got, _ := m.Stats(100, now).Degraded(); got {
		t.Fatal("a business reject tripped the latency gate")
	}
}

func TestErrorsAgeOutOfTheWindowAndHeartbeatsResume(t *testing.T) {
	r := newRig(t)
	r.advance(t, 20)
	r.health.monitor.Record(r.chain.head, OutcomeSigner)
	r.advance(t, WindowBlocks-1)
	if len(r.tx.beats) != beatsAfter(r, 0) || beatsAfter(r, r.chain.head-uint64(WindowBlocks-1)) != 0 {
		t.Fatal("heartbeats sent while the error is in the window")
	}
	r.advance(t, 30)
	if beatsAfter(r, r.chain.head-30) == 0 {
		t.Fatal("heartbeats did not resume after the error aged out")
	}
	if !r.s.Stats().Healthy {
		t.Fatal("stats still unhealthy")
	}
}

func TestLongOutageIsRenewedBeforeExpiry(t *testing.T) {
	r := newRig(t)
	r.health.probe = false
	r.advance(t, OutageDurationBlocks*2)
	if len(r.tx.outages) < 3 {
		t.Fatalf("outage not renewed: %d declarations over %d blocks", len(r.tx.outages), OutageDurationBlocks*2)
	}
	for i := 1; i < len(r.tx.outages); i++ {
		if r.tx.outages[i].GetRetroactiveFromHeight() == 0 && i == 0 {
			t.Fatal("unexpected")
		}
	}
}

func TestBroadcastFailureStillStopsHeartbeats(t *testing.T) {
	r := newRig(t)
	r.advance(t, 20)
	r.tx.failTx = true
	r.health.probe = false
	r.advance(t, 50)
	if r.s.Stats().OutageErrors == 0 {
		t.Fatal("failed declaration not counted")
	}
	// The chain shows no outage in force, so the declaration is retried, but
	// only every liftRetryBlocks blocks, never every tick.
	if n := r.s.Stats().OutageErrors; n < 2 || n > 50/liftRetryBlocks+1 {
		t.Fatalf("failed declaration retried %d times in 50 blocks", n)
	}
}

func TestNoHealthMeansOnlyTheChainGate(t *testing.T) {
	chain := &fakeChain{head: 1, interval: 15}
	tx := &fakeTx{}
	s := New(Config{}, chain, tx, nil, nil, nil)
	for i := 0; i < 50; i++ {
		chain.head++
		_ = s.Tick(context.Background(), time.Unix(int64(i), 0))
	}
	if len(tx.beats) == 0 {
		t.Fatal("no heartbeat without a material plane")
	}
}

type keySigner struct{ priv *secp256k1.PrivateKey }

func (k keySigner) SignDigest(d [32]byte) ([]byte, error) {
	sig := ecdsa.Sign(k.priv, d[:])
	r, s := sig.R(), sig.S()
	rb, sb := r.Bytes(), s.Bytes()
	return append(rb[:], sb[:]...), nil
}

func TestRunlogLinesAreSignedAndAppendOnly(t *testing.T) {
	priv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "outage_runlog.jsonl")
	r := newRig(t)
	r.s = New(Config{RunlogPath: path, DCID: "eu-ams-dc1"}, r.chain, r.tx, r.health, keySigner{priv}, nil)
	r.health.probe = false
	r.advance(t, OutageDurationBlocks)
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, _ := f.Stat()
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("runlog mode %v", info.Mode().Perm())
	}
	lines := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var line RunlogLine
		if err := json.Unmarshal(sc.Bytes(), &line); err != nil {
			t.Fatal(err)
		}
		if line.Schema != "TRUEOPEN_OUTAGE_RUNLOG_V1" || line.Trigger != "S3_PROBE_FAIL" || line.DCID != "eu-ams-dc1" {
			t.Fatalf("bad line %+v", line)
		}
		sig, err := hex.DecodeString(line.BuilderSig)
		if err != nil || len(sig) != 64 {
			t.Fatal("signature missing")
		}
		line.BuilderSig = ""
		unsigned, _ := json.Marshal(line)
		digest := sha256.Sum256(unsigned)
		var rr, ss secp256k1.ModNScalar
		rr.SetByteSlice(sig[:32])
		ss.SetByteSlice(sig[32:])
		if !ecdsa.NewSignature(&rr, &ss).Verify(digest[:], priv.PubKey()) {
			t.Fatal("runlog signature does not verify")
		}
		lines++
	}
	if lines < 1 {
		t.Fatal("no runlog line")
	}
}

// H3: once the Builder is healthy again it lifts the outage it declared, so
// the pause does not run on to its expiry; a failed lift is retried.
func TestRecoveryLiftsTheDeclaredOutage(t *testing.T) {
	r := newRig(t)
	r.advance(t, 20)
	r.health.probe = false
	r.advance(t, 10)
	if len(r.tx.outages) != 1 || !r.tx.outages[0].GetActive() {
		t.Fatalf("declarations %v", r.tx.outages)
	}
	r.health.probe = true
	r.tx.failTx = true
	r.advance(t, 1)
	if st := r.s.Stats(); st.LiftErrors != 1 || st.Lifts != 0 {
		t.Fatalf("stats %+v", st)
	}
	r.tx.failTx = false
	r.advance(t, liftRetryBlocks)
	last := r.tx.outages[len(r.tx.outages)-1]
	if last.GetActive() || last.GetSubmitterAddress() != "trueopen1builder" || last.GetRetroactiveFromHeight() != 0 || last.GetMaxDurationBlocks() != 0 {
		t.Fatalf("lift %v", last)
	}
	if st := r.s.Stats(); st.Lifts != 1 {
		t.Fatalf("stats %+v", st)
	}
	n := len(r.tx.outages)
	r.advance(t, 50)
	if len(r.tx.outages) != n {
		t.Fatal("lifted more than once")
	}
	if beatsAfter(r, r.chain.head-50) == 0 {
		t.Fatal("heartbeats did not resume")
	}
}

// A Builder that never declared an outage never lifts one, and an outage
// that already expired is not lifted.
func TestNoLiftWithoutALiveDeclaration(t *testing.T) {
	r := newRig(t)
	r.advance(t, 100)
	for _, o := range r.tx.outages {
		if !o.GetActive() {
			t.Fatal("lift without a declaration")
		}
	}
	r.health.probe = false
	r.advance(t, 1)
	r.s.mu.Lock()
	r.s.declaredAt = r.chain.head - OutageDurationBlocks // expired
	r.s.mu.Unlock()
	r.health.probe = true
	r.advance(t, 1)
	if r.s.Stats().Lifts != 0 {
		t.Fatal("an expired declaration was lifted")
	}
}

// H3: slow blocks (the head stands still, the network is not ahead) never
// trip the chain gate.
func TestSlowBlocksDoNotTripTheChainGate(t *testing.T) {
	r := newRig(t)
	r.advance(t, 20)
	for i := 0; i < 120; i++ { // two minutes without a new block
		r.now = r.now.Add(time.Second)
		_ = r.s.Tick(context.Background(), r.now)
	}
	if len(r.tx.outages) != 0 || !r.s.Stats().Healthy {
		t.Fatalf("slow blocks tripped the gate: %v", r.tx.outages)
	}
}

// Package B 第 10 项: another Builder's lift ends only its own row. This
// Builder's declaration stays in force and is neither declared again nor
// renewed early.
func TestAnotherBuildersLiftLeavesThisOutageInForce(t *testing.T) {
	r := newRig(t)
	r.chain.rows = map[string]uint64{"trueopen1other": r.chain.head + 1 + OutageDurationBlocks}
	r.advance(t, 20)
	r.health.probe = false
	r.advance(t, 10)
	if len(r.tx.outages) != 1 || !r.tx.outages[0].GetActive() {
		t.Fatalf("declarations %v", r.tx.outages)
	}
	r.chain.lift("trueopen1other")
	r.advance(t, 30)
	if len(r.tx.outages) != 1 {
		t.Fatalf("declared again after another Builder lifted its own row: %v", r.tx.outages)
	}
	if st := r.s.Stats(); st.Redeclares != 0 || st.Healthy {
		t.Fatalf("stats %+v", st)
	}
}

// The safety net (C4 code audit round 2 N2, kept by package B): when this
// Builder's own row is gone while it is still down (x/gov lifted every row,
// or it was evicted), it declares again on the next block, back to the height
// its own outage began (within the chain's retroactive limit). A failed read
// never declares.
func TestOwnDeclarationGoneIsDeclaredAgainAtOnce(t *testing.T) {
	r := newRig(t)
	r.advance(t, 20)
	r.health.probe = false
	r.advance(t, 10)
	if len(r.tx.outages) != 1 || !r.tx.outages[0].GetActive() {
		t.Fatalf("declarations %v", r.tx.outages)
	}
	r.s.mu.Lock()
	firstBad := r.s.firstBad
	r.s.mu.Unlock()
	r.advance(t, 10)
	if len(r.tx.outages) != 1 {
		t.Fatal("declared again while its row is in force")
	}

	// x/gov lifts every row.
	r.chain.lift("")
	r.advance(t, 1)
	if len(r.tx.outages) != 2 {
		t.Fatalf("not declared again after its row was lifted: %d declarations", len(r.tx.outages))
	}
	again := r.tx.outages[1]
	if !again.GetActive() || again.GetRetroactiveFromHeight() != firstBad || again.GetMaxDurationBlocks() != OutageDurationBlocks {
		t.Fatalf("re-declaration %v (first bad %d)", again, firstBad)
	}
	if st := r.s.Stats(); st.Redeclares != 1 || st.Healthy {
		t.Fatalf("stats %+v", st)
	}
	r.advance(t, 30)
	if len(r.tx.outages) != 2 {
		t.Fatal("declared again while its row is back in force")
	}

	// Long after the outage began, the retroactive start is clipped to the
	// chain's limit.
	r.advance(t, OutageRetroactiveMax)
	r.chain.lift("trueopen1builder")
	r.advance(t, 1)
	last := r.tx.outages[len(r.tx.outages)-1]
	if !last.GetActive() || last.GetRetroactiveFromHeight() != r.chain.head-OutageRetroactiveMax {
		t.Fatalf("clipped re-declaration %v at %d", last, r.chain.head)
	}

	// A failed read never declares.
	n := len(r.tx.outages)
	r.chain.lift("")
	r.chain.switchErr = errors.New("rpc down")
	r.advance(t, liftRetryBlocks+3)
	if len(r.tx.outages) != n {
		t.Fatal("declared on a failed read")
	}
	r.chain.switchErr = nil
	r.advance(t, 1)
	if len(r.tx.outages) != n+1 {
		t.Fatal("not declared once the read works again")
	}
}

// Package B: the renewal follows this Builder's own row, never the aggregate.
// Another Builder's row that runs far longer must not delay the renewal (the
// pause would end at this Builder's own expiry and its Workers would be
// charged late), and the renewal lands before the own row expires.
func TestRenewalFollowsTheOwnRowNotTheAggregate(t *testing.T) {
	r := newRig(t)
	r.health.probe = false
	r.advance(t, 1)
	own := r.chain.rows["trueopen1builder"]
	r.chain.rows["trueopen1other"] = own + 10*OutageDurationBlocks
	// The chain counts the duration from the inclusion height; make the own
	// row expire earlier than the local estimate, as a late inclusion would
	// not, to show the chain's row is what counts.
	r.chain.rows["trueopen1builder"] = own - 40
	own -= 40
	for r.chain.head+1 < own {
		r.advance(t, 1)
		if r.chain.rows["trueopen1builder"] != own {
			break
		}
	}
	if st := r.s.Stats(); st.Renewals != 1 || st.Redeclares != 0 {
		t.Fatalf("stats %+v", st)
	}
	// The local estimate (declaration height + duration) would renew 40
	// blocks later; the aggregate would not renew at all.
	if renewedAt := r.chain.head; renewedAt != own-renewBefore {
		t.Fatalf("renewed at %d, want %d (%d blocks before the own expiry %d)", renewedAt, own-renewBefore, renewBefore, own)
	}
	if r.chain.rows["trueopen1builder"] <= own {
		t.Fatal("own row not extended")
	}
	for _, who := range r.chain.asked {
		if who != "trueopen1builder" {
			t.Fatalf("asked for %q's row", who)
		}
	}
}

// The chain keys a declaration row by the Task Builder's operator address,
// not by the service address that signs: the sender reads the operator's row.
func TestTheOwnRowIsTheOperatorsRow(t *testing.T) {
	r := newRig(t)
	r.tx.operator = "trueopen1operator"
	r.s = New(Config{Declarer: "trueopen1operator"}, r.chain, r.tx, r.health, nil, nil)
	r.advance(t, 5)
	r.health.probe = false
	r.advance(t, 40)
	if len(r.tx.outages) != 1 || r.s.Stats().Redeclares != 0 {
		t.Fatalf("declarations %v stats %+v", r.tx.outages, r.s.Stats())
	}
	for _, who := range r.chain.asked {
		if who != "trueopen1operator" {
			t.Fatalf("asked for %q's row", who)
		}
	}
}

// The chain refuses a declaration longer than outage_extension_max_blocks:
// the declaration is clipped to it, renewed before its own row expires, and a
// lift carries no duration and no retroactive height.
func TestTheDeclarationRespectsTheChainsMaximumDuration(t *testing.T) {
	r := newRig(t)
	r.chain.maxDuration = 100
	r.health.probe = false
	r.advance(t, 400)
	if len(r.tx.outages) < 4 {
		t.Fatalf("%d declarations over 400 blocks of a 100-block maximum", len(r.tx.outages))
	}
	for _, o := range r.tx.outages {
		if o.GetMaxDurationBlocks() != 100 {
			t.Fatalf("declaration %v exceeds the chain's maximum", o)
		}
	}
	if st := r.s.Stats(); st.Redeclares != 0 {
		t.Fatalf("the own row lapsed before its renewal: %+v", st)
	}
	r.health.probe = true
	r.advance(t, 1)
	last := r.tx.outages[len(r.tx.outages)-1]
	if last.GetActive() || last.GetMaxDurationBlocks() != 0 || last.GetRetroactiveFromHeight() != 0 {
		t.Fatalf("lift %v", last)
	}
	// round-01 L3: while the parameter cannot be read, the last value read
	// still bounds the declaration.
	r.chain.maxErr = errors.New("params unavailable")
	r.health.probe = false
	r.advance(t, 10)
	if last := r.tx.outages[len(r.tx.outages)-1]; !last.GetActive() || last.GetMaxDurationBlocks() != 100 {
		t.Fatalf("declaration with the parameter unreadable: %v", last)
	}
}

// A chain without per-declarer rows shows only the aggregate switch: there the
// old rule holds (the switch off while this Builder is down means declare
// again), and the renewal falls back to the local estimate.
func TestAChainWithoutRowsKeepsTheAggregateRule(t *testing.T) {
	r := newRig(t)
	r.chain.legacy = true
	r.health.probe = false
	r.advance(t, 10)
	if len(r.tx.outages) != 1 {
		t.Fatalf("declarations %v", r.tx.outages)
	}
	r.advance(t, 10)
	if len(r.tx.outages) != 1 {
		t.Fatal("declared again while the aggregate is in force")
	}
	r.chain.lift("")
	r.advance(t, 1)
	if len(r.tx.outages) != 2 || r.s.Stats().Redeclares != 1 {
		t.Fatalf("declarations %d stats %+v", len(r.tx.outages), r.s.Stats())
	}
	r.advance(t, OutageDurationBlocks)
	if r.s.Stats().Renewals == 0 {
		t.Fatal("no renewal by the local estimate")
	}
}

// A healthy Builder never reads the switch, and a Builder that is down reads
// it at most once per block.
func TestSwitchIsReadOnlyWhileDownAndOncePerBlock(t *testing.T) {
	r := newRig(t)
	r.advance(t, 50)
	if r.chain.switchReads != 0 {
		t.Fatal("a healthy Builder read the switch")
	}
	r.health.probe = false
	r.advance(t, 20)
	reads := r.chain.switchReads
	if reads == 0 || reads > 20 {
		t.Fatalf("%d switch reads over 20 blocks", reads)
	}
	_ = r.s.Tick(context.Background(), r.now) // same block again
	if r.chain.switchReads != reads {
		t.Fatal("switch read twice in one block")
	}
}

// N4: a confirmation is judged by its latency less an allowance for its
// envelope size, so the largest media bundle (6.2-6.5 s measured for 250 MiB)
// does not trip the gate, while a slow small one still does.
func TestLatencyGateAllowsForTheEnvelopeSize(t *testing.T) {
	if ConfirmAllowance(0) != 0 || ConfirmAllowance(1) != ConfirmLatencyPerMiB || ConfirmAllowance(1<<20) != ConfirmLatencyPerMiB ||
		ConfirmAllowance(1<<20+1) != 2*ConfirmLatencyPerMiB {
		t.Fatal("allowance rounds MiB up")
	}
	now := time.Unix(1000, 0)
	big := uint64(256 << 20)
	for _, c := range []struct {
		name     string
		bytes    uint64
		took     time.Duration
		degraded bool
	}{
		{"256 MiB in 6.5 s (measured 250 MiB)", big, 6500 * time.Millisecond, false},
		{"256 MiB at the scaled limit", big, ConfirmLatencyLimit + ConfirmAllowance(big), false},
		{"256 MiB past the scaled limit", big, ConfirmLatencyLimit + ConfirmAllowance(big) + time.Millisecond, true},
		{"1 MiB in 6.5 s", 1 << 20, 6500 * time.Millisecond, true},
		{"size unknown (ticket not found) in 6 s", 0, 6 * time.Second, true},
	} {
		m := NewMonitor()
		id := m.Begin(now)
		if c.bytes != 0 {
			m.Sized(id, c.bytes)
		}
		// While it runs, the pending gate uses the same allowance.
		if got, _ := m.Stats(100, now.Add(c.took)).Degraded(); got != c.degraded {
			t.Fatalf("%s pending: degraded %v", c.name, got)
		}
		m.End(id, now.Add(c.took), 100, OutcomeOK)
		if got, _ := m.Stats(100, now.Add(c.took)).Degraded(); got != c.degraded {
			t.Fatalf("%s: degraded %v", c.name, got)
		}
	}
}

// R3: the time a confirmation waits for memory behind other confirmations is
// not counted, neither while it waits nor once it ends.
func TestLatencyGateDoesNotCountTheMemoryWait(t *testing.T) {
	now := time.Unix(1000, 0)
	m := NewMonitor()
	id := m.Begin(now)
	m.Sized(id, 1<<20)
	m.Waiting(id, now.Add(time.Second))
	if bad, _ := m.Stats(100, now.Add(time.Minute)).Degraded(); bad {
		t.Fatal("a confirmation waiting for memory tripped the pending gate")
	}
	m.Waited(id, time.Minute-time.Second)
	m.End(id, now.Add(time.Minute+2*time.Second), 100, OutcomeOK)
	if st := m.Stats(100, now.Add(time.Minute+2*time.Second)); st.ConfirmP99 > 3*time.Second {
		t.Fatalf("counted latency %v includes the wait", st.ConfirmP99)
	}
	// Without the wait the same confirmation trips.
	id = m.Begin(now)
	m.Sized(id, 1<<20)
	if bad, _ := m.Stats(100, now.Add(time.Minute)).Degraded(); !bad {
		t.Fatal("a slow confirmation that did not wait was not counted")
	}
}

// A lift the node took but that never reached a block is sent again until the
// chain shows the row gone; nothing is sent or read after that.
func TestALostLiftIsSentAgain(t *testing.T) {
	r := newRig(t)
	r.advance(t, 20)
	r.health.probe = false
	r.advance(t, 10)
	r.health.probe = true
	r.tx.loseLifts = 2
	r.advance(t, 1)
	if len(r.chain.rows) != 1 {
		t.Fatal("the first lift was meant to be lost")
	}
	// The row cannot be read for a while: neither done nor sent again.
	r.chain.switchErr = errors.New("query failed")
	r.advance(t, 2*liftRetryBlocks)
	if st := r.s.Stats(); st.Lifts != 1 {
		t.Fatalf("a failed read sent a lift: %+v", st)
	}
	r.chain.switchErr = nil
	r.advance(t, 3*liftRetryBlocks)
	if len(r.chain.rows) != 0 {
		t.Fatalf("the outage is still in force: %v", r.chain.rows)
	}
	if st := r.s.Stats(); st.Lifts != 3 || st.Outages != 1 {
		t.Fatalf("stats %+v, want 3 lifts of 1 declaration", st)
	}
	reads, sent := r.chain.switchReads, len(r.tx.outages)
	r.advance(t, 50)
	if r.chain.switchReads != reads || len(r.tx.outages) != sent {
		t.Fatalf("%d reads and %d sends after the lift was seen", r.chain.switchReads-reads, len(r.tx.outages)-sent)
	}
}

// Another Builder's outage in force does not keep this one's lift going.
func TestALiftEndsWhileAnotherBuildersOutageIsInForce(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		r := newRig(t)
		r.chain.legacy = legacy
		r.advance(t, 20)
		r.health.probe = false
		r.advance(t, 10)
		r.chain.rows["trueopen1other"] = r.chain.head + 10_000
		r.health.probe = true
		r.advance(t, 60)
		if st := r.s.Stats(); st.Lifts != 1 {
			t.Fatalf("legacy=%v: %d lifts, want 1", legacy, st.Lifts)
		}
	}
}

// A lift the node keeps refusing is given up once the declaration has expired.
func TestARefusedLiftStopsWhenTheDeclarationExpires(t *testing.T) {
	r := newRig(t)
	r.advance(t, 20)
	r.health.probe = false
	r.advance(t, 10)
	r.health.probe = true
	r.tx.failTx = true
	r.advance(t, 5*liftRetryBlocks)
	if st := r.s.Stats(); st.LiftErrors != 5 {
		t.Fatalf("%d refused lifts in %d blocks, want 5", st.LiftErrors, 5*liftRetryBlocks)
	}
	r.advance(t, OutageDurationBlocks)
	refused, reads := r.s.Stats().LiftErrors, r.chain.switchReads
	r.advance(t, 50)
	if st := r.s.Stats(); st.LiftErrors != refused || r.chain.switchReads != reads {
		t.Fatalf("%d more lifts and %d more reads after the expiry", st.LiftErrors-refused, r.chain.switchReads-reads)
	}
}

// While the query that confirms a lift hangs, every tick uses up its time and
// the next one is due for a query again; heartbeats still go out.
func TestAHangingLiftQueryDoesNotStopHeartbeats(t *testing.T) {
	r := newRig(t)
	r.advance(t, 20)
	r.health.probe = false
	r.advance(t, 10)
	r.health.probe = true
	r.tx.loseLifts = 1
	r.advance(t, 1)
	r.chain.switchHangs = true
	from, reads := r.chain.head, r.chain.switchReads
	for range 10 {
		r.chain.head += 9
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		_ = r.s.Tick(ctx, r.now)
		cancel()
	}
	if r.chain.switchReads-reads != 10 {
		t.Fatalf("%d hanging queries, want one per tick", r.chain.switchReads-reads)
	}
	if n := beatsAfter(r, from); n != 5 {
		t.Fatalf("%d heartbeats in 90 blocks, want 5", n)
	}
}

// Refused storage keys are this Builder's own mistake. An outage declaration would pause the audit
// windows of the whole network, so the heartbeats stop and nothing is declared.
func TestRefusedStorageKeysAreNotDeclared(t *testing.T) {
	r := newRig(t)
	r.advance(t, 20)
	r.health.refused, r.health.probe = true, false
	beats := len(r.tx.beats)
	r.advance(t, 700)
	if len(r.tx.outages) != 0 || len(r.tx.beats) != beats {
		t.Fatalf("%d outage messages, %d heartbeats while the keys are refused", len(r.tx.outages), len(r.tx.beats)-beats)
	}
	if st := r.s.Stats(); st.Healthy || st.LastReason != ReasonStorageKeys {
		t.Fatalf("stats %+v", st)
	}
	r.health.refused, r.health.probe = false, true
	r.advance(t, 20)
	if len(r.tx.beats) == beats || len(r.tx.outages) != 0 {
		t.Fatalf("%d heartbeats, %d outage messages after the repair", len(r.tx.beats)-beats, len(r.tx.outages))
	}
}

// A storage outage that turns into a refusal: the declaration is lifted, once. A refusal that turns
// into an outage is declared.
func TestRefusedStorageKeysEndADeclaredOutage(t *testing.T) {
	r := newRig(t)
	r.advance(t, 20)
	r.health.probe = false
	r.advance(t, 10)
	if len(r.chain.rows) != 1 {
		t.Fatal("no declaration to lift")
	}
	r.health.refused = true
	r.advance(t, 700)
	if len(r.chain.rows) != 0 {
		t.Fatalf("still declared: %v", r.chain.rows)
	}
	if st := r.s.Stats(); st.Outages != 1 || st.Lifts != 1 {
		t.Fatalf("stats %+v", st)
	}
	r.health.refused = false
	r.advance(t, 2)
	if st := r.s.Stats(); st.Outages != 2 || st.LastReason != OutageReasonS3Probe {
		t.Fatalf("stats %+v", st)
	}
	if from := r.tx.outages[len(r.tx.outages)-1].GetRetroactiveFromHeight(); from != 0 {
		t.Fatalf("backdated to %d, into the refusal", from)
	}
}
