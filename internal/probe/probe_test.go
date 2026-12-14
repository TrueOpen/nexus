package probe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/wirefixture"
)

// detReader is a deterministic io.Reader for tests.
type detReader struct{ r *rand.ChaCha8 }

func newDet(seed byte) *detReader {
	var s [32]byte
	s[0] = seed
	return &detReader{r: rand.NewChaCha8(s)}
}

func (d *detReader) Read(p []byte) (int, error) { return d.r.Read(p) }

func h32(t *testing.T, s string) Hash32 {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("bad hash32 %q", s)
	}
	var out Hash32
	copy(out[:], b)
	return out
}

// The probe commitment of this package reproduces the published wire vectors
// (testdata/v1/task/probe_commitment_v1.json of the pinned wire module), the
// same file the Task Keeper's real producers are checked against.
func TestProbeCommitmentMatchesTheWireVectors(t *testing.T) {
	raw := wirefixture.ReadFile(t, "testdata/v1/task/probe_commitment_v1.json")
	var fixture struct {
		Vectors []struct {
			Name   string `json:"name"`
			Domain string `json:"domain"`
			Fields []struct {
				Name  string `json:"name"`
				Hex   string `json:"hex"`
				UTF8  string `json:"utf8"`
				Value uint64 `json:"value"`
			} `json:"fields"`
			DigestHex string `json:"digest_hex"`
		} `json:"vectors"`
		ProbeTree struct {
			Leaves []string   `json:"leaf_digests_hex"`
			Root   string     `json:"probe_root_hex"`
			Proofs [][]string `json:"proofs_hex"`
		} `json:"probe_tree"`
		EmptyRoot struct {
			ChainID string `json:"chain_id"`
			Slot    uint64 `json:"slot_height"`
			Nonce   string `json:"blinding_nonce_hex"`
			Want    string `json:"expected_hex"`
		} `json:"empty_root"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, v := range fixture.Vectors {
		f := map[string]int{}
		for i, field := range v.Fields {
			f[field.Name] = i
		}
		var got Hash32
		switch v.Domain {
		case LeafDomain:
			var err error
			got, err = Leaf(LeafInput{
				ChainID: v.Fields[f["chain_id"]].UTF8, Salt: h32(t, v.Fields[f["probe_salt"]].Hex), InputHash: h32(t, v.Fields[f["input_hash"]].Hex),
				TargetWorker: v.Fields[f["target_worker"]].UTF8, ModelID: h32(t, v.Fields[f["model_id"]].Hex), Kind: Kind(v.Fields[f["probe_kind"]].Value),
			})
			if err != nil {
				t.Fatal(err)
			}
		case NodeDomain:
			got = Node(h32(t, v.Fields[f["upper_child"]].Hex), h32(t, v.Fields[f["lower_child"]].Hex))
		case BatchSetDomain:
			// The batch set vector is checked through its tree below.
			seen[v.Domain] = true
			continue
		default:
			t.Fatalf("unexpected domain %s", v.Domain)
		}
		if hex.EncodeToString(got[:]) != v.DigestHex {
			t.Fatalf("%s: got %x, want %s", v.Name, got, v.DigestHex)
		}
		seen[v.Domain] = true
	}
	if len(seen) != 3 {
		t.Fatalf("domains covered: %v", seen)
	}
	leaves := make([]Hash32, len(fixture.ProbeTree.Leaves))
	for i, l := range fixture.ProbeTree.Leaves {
		leaves[i] = h32(t, l)
	}
	tree, err := NewTree(leaves)
	if err != nil {
		t.Fatal(err)
	}
	root := tree.Root()
	if hex.EncodeToString(root[:]) != fixture.ProbeTree.Root {
		t.Fatalf("tree root %x", root)
	}
	for i := range leaves {
		path, err := tree.Path(i)
		if err != nil {
			t.Fatal(err)
		}
		if len(path) != len(fixture.ProbeTree.Proofs[i]) {
			t.Fatalf("path %d length", i)
		}
		for j, sibling := range path {
			if hex.EncodeToString(sibling[:]) != fixture.ProbeTree.Proofs[i][j] {
				t.Fatalf("path %d sibling %d differs", i, j)
			}
		}
		if Fold(leaves[i], path) != root {
			t.Fatalf("path %d does not fold", i)
		}
	}
	empty := EmptyRoot(fixture.EmptyRoot.ChainID, fixture.EmptyRoot.Slot, h32(t, fixture.EmptyRoot.Nonce))
	if hex.EncodeToString(empty[:]) != fixture.EmptyRoot.Want {
		t.Fatalf("empty root %x", empty)
	}
	// The published batch set: leaves 0 and 4 (GRAY_REVIEW), batch_ref 7.
	var setWant string
	for _, v := range fixture.Vectors {
		if v.Domain == BatchSetDomain {
			setWant = v.DigestHex
		}
	}
	model := sha256.Sum256([]byte("trueopen wire test vector: probe model"))
	set, err := BatchSetRoot("trueopen-wire-vectors-1", "trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz", model, KindGrayReview, 7, []Hash32{leaves[0], leaves[4]})
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(set[:]) != setWant {
		t.Fatalf("batch set %x, want %s", set, setWant)
	}
}

func leafInput(i int, worker string, kind Kind) LeafInput {
	return LeafInput{
		ChainID: "c5-test", Salt: sha256.Sum256([]byte(fmt.Sprintf("salt %d", i))), InputHash: sha256.Sum256([]byte(fmt.Sprintf("input %d", i))),
		TargetWorker: worker, ModelID: sha256.Sum256([]byte("model")), Kind: kind,
	}
}

func TestRootSchedulerKeepsTheCadenceWithBlindedEmptyRoots(t *testing.T) {
	if _, err := NewRootScheduler("c5-test", 6, 0, nil); err == nil {
		t.Fatal("a cadence above 5 blocks is refused")
	}
	if _, err := NewRootScheduler("c5-test", 0, 0, nil); err == nil {
		t.Fatal("a zero cadence is refused")
	}
	s, err := NewRootScheduler("c5-test", 5, 0, newDet(1))
	if err != nil {
		t.Fatal(err)
	}
	var roots []*RootCommit
	for h := uint64(100); h < 150; h++ {
		if h == 117 {
			if _, err := s.Add("p1", leafInput(1, "w1", KindGrayReview)); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Add("p2", leafInput(2, "w2", KindGrayWatch)); err != nil {
				t.Fatal(err)
			}
		}
		c, err := s.Tick(h)
		if err != nil {
			t.Fatal(err)
		}
		if c != nil {
			roots = append(roots, c)
		}
	}
	if len(roots) != 10 {
		t.Fatalf("one root every 5 blocks, got %d", len(roots))
	}
	seen := map[Hash32]bool{}
	for i, c := range roots {
		if c.Slot != 100+uint64(i)*5 {
			t.Fatalf("slot %d at %d", c.Slot, i)
		}
		if seen[c.Root] {
			t.Fatal("two roots are equal: empty roots must be blinded")
		}
		seen[c.Root] = true
		wantEmpty := c.Slot != 120
		if c.Empty != wantEmpty {
			t.Fatalf("slot %d empty=%v", c.Slot, c.Empty)
		}
	}
	leaves, err := s.Committed(120, 9, 121, 721)
	if err != nil || len(leaves) != 2 {
		t.Fatalf("committed leaves: %v %d", err, len(leaves))
	}
	for _, l := range leaves {
		if Fold(l.Leaf, l.Path) != roots[4].Root {
			t.Fatal("a committed leaf does not fold to its root")
		}
		if l.Issuable(120) || !l.Issuable(121) || !l.Issuable(721) || l.Issuable(722) {
			t.Fatal("a leaf is issuable only inside its root's validity")
		}
	}
	// A root that failed gives its probes back to the next slot.
	if _, err := s.Add("p3", leafInput(3, "w1", KindEscalation)); err != nil {
		t.Fatal(err)
	}
	c, _ := s.Tick(150)
	if c == nil || c.Leaves() != 1 {
		t.Fatal("p3 goes in the next root")
	}
	s.Failed(150)
	if s.Pending() != 1 {
		t.Fatal("the failed root's probe is pending again")
	}
}

func batchOf(t *testing.T, kind Kind, conclusions []Conclusion) *Batch {
	t.Helper()
	b := &Batch{Worker: "w1", ModelID: sha256.Sum256([]byte("model")), Kind: kind, BatchRef: 7, StartHeight: 1000}
	for i, c := range conclusions {
		in := leafInput(i, "w1", kind)
		leaf, err := Leaf(in)
		if err != nil {
			t.Fatal(err)
		}
		b.Probes = append(b.Probes, Probe{ID: fmt.Sprint(i), TaskID: sha256.Sum256([]byte{byte(i)}), Leaf: CommittedLeaf{Input: in, Leaf: leaf, RootID: uint64(i)}, Conclusion: c})
	}
	return b
}

func TestBatchSettlementRevealsOnlyAbnormalProbes(t *testing.T) {
	rules := BatchRules{ChainID: "c5-test", Size: 20, SettlementPeriod: 172_800, WatchDelayMin: 3_600, WatchDelayMax: 14_400}
	var conclusions []Conclusion
	for i := 0; i < 16; i++ {
		conclusions = append(conclusions, ConclusionPass)
	}
	conclusions = append(conclusions, ConclusionGray, ConclusionGray, ConclusionGray, ConclusionHardReject)
	b := batchOf(t, KindGrayReview, conclusions)
	s, err := b.Settle(rules, 2_000, newDet(2))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Reveals) != 4 || s.Declare.DeclaredTotal != 20 {
		t.Fatalf("reveals %d, declared %d", len(s.Reveals), s.Declare.DeclaredTotal)
	}
	for _, r := range s.Reveals {
		for _, p := range b.Probes {
			if p.TaskID == r.TaskID && p.Conclusion == ConclusionPass {
				t.Fatal("a passed probe is revealed")
			}
		}
	}
	// One probe still open: not ready. A no-fault close is left out.
	open := batchOf(t, KindGrayReview, append(append([]Conclusion(nil), conclusions[:19]...), ConclusionPending))
	if _, err := open.Settle(rules, 2_000, nil); !errors.Is(err, ErrBatchOpen) {
		t.Fatal("a batch with an open probe waits")
	}
	partial := batchOf(t, KindGrayReview, append(append([]Conclusion(nil), conclusions[:11]...), ConclusionNoFault, ConclusionGray))
	if _, err := partial.Settle(rules, 1000+172_799, nil); !errors.Is(err, ErrBatchOpen) {
		t.Fatal("12 probes before a whole settlement period wait")
	}
	s, err = partial.Settle(rules, 1000+172_800, nil)
	if err != nil || s.Declare.DeclaredTotal != 12 || len(s.Reveals) != 1 {
		t.Fatalf("a partial batch after a period: %v %+v", err, s)
	}
	// A gray watch batch waits a random 3,600..14,400 blocks after completion.
	w := batchOf(t, KindGrayWatch, conclusions)
	s, err = w.Settle(rules, 5_000, newDet(3))
	if !errors.Is(err, ErrBatchOpen) || s.NotBefore < 5_000+3_600 || s.NotBefore > 5_000+14_400 {
		t.Fatalf("watch delay: %v %d", err, s.NotBefore)
	}
	if _, err := w.Settle(rules, s.NotBefore, nil); err != nil {
		t.Fatal("the watch batch settles after its delay")
	}
	// Escalation: only a HARD_REJECT is revealed; routine never.
	if _, ok := EscalationReveal(Probe{Conclusion: ConclusionGray}); ok {
		t.Fatal("an escalation GRAY is not revealed")
	}
	if _, ok := EscalationReveal(Probe{Conclusion: ConclusionHardReject}); !ok {
		t.Fatal("an escalation HARD_REJECT is revealed")
	}
	if _, ok := RoutineReveal(Probe{Conclusion: ConclusionHardReject}); ok {
		t.Fatal("a routine probe is never revealed")
	}
	if _, err := batchOf(t, KindEscalation, conclusions).Settle(rules, 2_000, nil); err == nil {
		t.Fatal("escalation probes are not declared in batches")
	}
}

func TestRefusalFilterCountsOnlyDeliveredInvalidTicketRejects(t *testing.T) {
	good := RejectObservation{Reason: RejectInvalidTicket, Signed: true, InputChecked: true, RoundZeroRankZero: true, TicketCheckedAtIssue: true,
		Delivery: Delivery{InputRequested: true, ChunksTotal: 3, ChunksWritten: 3}}
	if !JudgeReject(good).Report {
		t.Fatal("a delivered INVALID_TICKET reject is reported")
	}
	inline := good
	inline.Delivery = Delivery{InlineOffer: true}
	if !JudgeReject(inline).Report {
		t.Fatal("an inline-offer input counts as delivered")
	}
	cases := map[string]func(o *RejectObservation){
		"no capacity":                  func(o *RejectObservation) { o.Reason = RejectNoCapacity },
		"profile unavailable":          func(o *RejectObservation) { o.Reason = RejectProfileUnavailable },
		"liability exhausted":          func(o *RejectObservation) { o.Reason = RejectLiabilityExhausted },
		"expired":                      func(o *RejectObservation) { o.Reason = RejectExpired },
		"unsigned":                     func(o *RejectObservation) { o.Signed = false },
		"chunk missing":                func(o *RejectObservation) { o.Delivery.ChunksWritten = 2 },
		"never requested":              func(o *RejectObservation) { o.Delivery.InputRequested = false },
		"write error":                  func(o *RejectObservation) { o.Delivery.WriteError = true },
		"connection lost":              func(o *RejectObservation) { o.Delivery.ConnectionLost = true },
		"input not prechecked":         func(o *RejectObservation) { o.InputChecked = false },
		"backup ticket":                func(o *RejectObservation) { o.RoundZeroRankZero = false },
		"outage":                       func(o *RejectObservation) { o.Outage = true },
		"ticket not checked at issue":  func(o *RejectObservation) { o.TicketCheckedAtIssue = false },
		"input refused by another one": func(o *RejectObservation) { o.SameInputRejectedElsewhere = true },
	}
	for name, mutate := range cases {
		o := good
		mutate(&o)
		if JudgeReject(o).Report {
			t.Fatalf("%s must count zero", name)
		}
	}
	w := NewRefusalWindow(172_800, 3)
	if n, hit := w.Note("w1", 100); n != 1 || hit {
		t.Fatal("one refusal")
	}
	if n, hit := w.Note("w1", 200_000); n != 1 || hit {
		t.Fatal("the first left the window")
	}
	w.Note("w1", 200_010)
	if n, hit := w.Note("w1", 200_020); n != 3 || !hit {
		t.Fatal("three inside the window reach the threshold")
	}
	if n, _ := w.Note("w1", 200_030); n != 1 {
		t.Fatal("the count starts again after the threshold")
	}
}

// promptWriter writes a different prompt every call, or repeats on demand.
type promptWriter struct {
	n      int
	repeat int
}

func (w *promptWriter) Write(_ context.Context, seed StyleSeed, attempt int) (string, error) {
	w.n++
	if w.repeat > 0 {
		w.repeat--
		return "You are the assistant of a fixed shop.", nil
	}
	return fmt.Sprintf("You are the %s assistant of company %d, %s tone, %s layout.", seed.Industry, w.n, seed.Tone, seed.Structure), nil
}

func seeds(n int) []StyleSeed {
	out := make([]StyleSeed, n)
	for i := range out {
		out[i] = StyleSeed{ID: fmt.Sprintf("s%d", i), FamilyID: fmt.Sprintf("f%d", i/10), Industry: "retail", Tone: "formal", Structure: "bullets"}
	}
	return out
}

func realTraffic(random *rand.Rand, n int) *Traffic {
	tr := NewTraffic(8192)
	for i := 0; i < n; i++ {
		tr.Params.Observe(Params{
			MaxOutputTokens: uint32(64 << random.IntN(6)), TemperatureMilli: uint32(random.IntN(1500)), TopPPpm: uint32(800_000 + random.IntN(200_000)),
			StopCount: random.IntN(3), InputTokens: uint32(100 + random.IntN(20_000)),
		})
		tr.Depth.Observe(1 + random.IntN(12))
		tr.GapBlocks.Observe(uint64(5 + random.IntN(200)))
		tr.GatewayHit.Observe(random.IntN(10) < 7)
	}
	return tr
}

func TestGeneratorWritesAFreshSystemPromptPerChain(t *testing.T) {
	if _, err := NewSeedPool(seeds(499)); err == nil {
		t.Fatal("a pool under 500 seeds is refused")
	}
	pool, err := NewSeedPool(seeds(500))
	if err != nil {
		t.Fatal(err)
	}
	writer := &promptWriter{}
	g := &Generator{Seeds: pool, Writer: writer, Used: NewMinerUsedFilter(), Random: newDet(4)}
	model := sha256.Sum256([]byte("model"))
	if _, err := g.Plan(context.Background(), "w1", model, KindGrayReview, NewTraffic(16)); !errors.Is(err, ErrNoTraffic) {
		t.Fatal("no probe without real traffic to imitate")
	}
	tr := realTraffic(rand.New(rand.NewPCG(1, 2)), 5000)
	prompts := map[[32]byte]bool{}
	for i := 0; i < 1000; i++ {
		plan, err := g.Plan(context.Background(), "w1", model, KindGrayReview, tr)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256([]byte(plan.SystemPrompt))
		if prompts[sum] {
			t.Fatal("a system prompt was sent twice")
		}
		prompts[sum] = true
		if plan.Turns < MinChainTurns || plan.Turns > MaxChainTurns || len(plan.Gaps) != plan.Turns-1 {
			t.Fatalf("chain depth %d gaps %d", plan.Turns, len(plan.Gaps))
		}
		if plan.Params.InputTokens > MaxProbeInputTokens {
			t.Fatal("probe input above 16,384 tokens")
		}
	}
	// A writer that repeats a prompt the Worker already got is asked again.
	writer.repeat = 1
	if _, err := g.Plan(context.Background(), "w2", model, KindGrayReview, tr); err != nil {
		t.Fatal(err)
	}
	writer.repeat = 2
	before := writer.n
	if _, err := g.Plan(context.Background(), "w2", model, KindGrayReview, tr); err != nil {
		t.Fatal(err)
	}
	if writer.n-before != 3 {
		t.Fatalf("a used prompt is rewritten: %d calls", writer.n-before)
	}
	writer.repeat = 100
	if _, err := g.Plan(context.Background(), "w3", model, KindGrayReview, tr); !errors.Is(err, ErrNoFreshPrompt) {
		t.Fatal("a writer stuck on used prompts stops")
	}
	// A convicted seed retires its whole family.
	active := pool.Active()
	pool.Retire("s0")
	if pool.Active() != active-10 {
		t.Fatalf("family retirement: %d -> %d", active, pool.Active())
	}
	for i := 0; i < 2000; i++ {
		seed, err := pool.Pick(newDet(byte(i)))
		if err != nil {
			t.Fatal(err)
		}
		if seed.FamilyID == "f0" {
			t.Fatal("a retired family was drawn")
		}
	}
}

// The feature coverage test: every feature group of C5 §2.2 is covered, and
// the features the generator draws from real traffic match it (PSI < 0.05,
// the blind-test line), and the issue offset inside a root slot is uniform.
func TestProbeFeatureCoverage(t *testing.T) {
	groups := map[string]int{}
	for _, f := range FeatureCoverage {
		if f.Name == "" || f.Coverage == 0 || f.How == "" {
			t.Fatalf("feature row incomplete: %+v", f)
		}
		groups[f.Group]++
	}
	for _, g := range []string{"A", "B", "C", "D", "E"} {
		if groups[g] == 0 {
			t.Fatalf("group %s not covered", g)
		}
	}
	pool, _ := NewSeedPool(seeds(600))
	g := &Generator{Seeds: pool, Writer: &promptWriter{}, Used: NewMinerUsedFilter(), Random: newDet(5)}
	random := rand.New(rand.NewPCG(3, 4))
	tr := realTraffic(random, 8192)
	model := sha256.Sum256([]byte("model"))
	var realTemp, probeTemp, realOut, probeOut, realGap, probeGap, realGateway, probeGateway []float64
	// The real side is the observed traffic itself.
	for i := 0; i < len(tr.Params.ring); i++ {
		p := tr.Params.ring[i]
		realTemp = append(realTemp, float64(p.TemperatureMilli))
		realOut = append(realOut, float64(p.MaxOutputTokens))
		realGap = append(realGap, float64(tr.GapBlocks.ring[i]))
		realGateway = append(realGateway, b2f(tr.GatewayHit.ring[i]))
	}
	for i := 0; i < 4000; i++ {
		plan, err := g.Plan(context.Background(), fmt.Sprintf("w%d", i%50), model, KindGrayWatch, tr)
		if err != nil {
			t.Fatal(err)
		}
		probeTemp = append(probeTemp, float64(plan.Params.TemperatureMilli))
		probeOut = append(probeOut, float64(plan.Params.MaxOutputTokens))
		for _, gap := range plan.Gaps {
			probeGap = append(probeGap, float64(gap))
		}
		probeGateway = append(probeGateway, b2f(plan.Gateway))
	}
	check := func(name string, real, probe, edges []float64) {
		if psi := PSI(Histogram(real, edges), Histogram(probe, edges)); psi >= 0.05 {
			t.Fatalf("%s: PSI %.4f >= 0.05", name, psi)
		}
	}
	check("temperature_milli", realTemp, probeTemp, []float64{250, 500, 750, 1000, 1250})
	check("max_output_tokens", realOut, probeOut, []float64{64, 128, 256, 512, 1024})
	check("inter_turn_gap_blocks", realGap, probeGap, []float64{25, 50, 100, 150})
	check("is_isolated_eoa_session", realGateway, probeGateway, []float64{0.5})
	counts := make([]float64, 5)
	r := newDet(6)
	for i := 0; i < 50_000; i++ {
		counts[IssueOffset(5, r)]++
	}
	if psi := PSI([]float64{1, 1, 1, 1, 1}, counts); psi >= 0.001 {
		t.Fatalf("delta_h_root is not uniform: PSI %.5f", psi)
	}
}

func b2f(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func TestSessionPoolsAndSubledger(t *testing.T) {
	gateway := []Session{{ID: "g1", Kind: SessionGateway}}
	direct := make([]Session, MinDirectSessions)
	for i := range direct {
		direct[i] = Session{ID: fmt.Sprintf("d%d", i), Kind: SessionDirect}
	}
	if _, err := NewSessionPool(gateway, direct[:63]); err == nil {
		t.Fatal("fewer than 64 direct sessions are refused")
	}
	pool, err := NewSessionPool(gateway, direct)
	if err != nil {
		t.Fatal(err)
	}
	if pool.Pick(true, newDet(7)).Kind != SessionGateway || pool.Pick(false, newDet(7)).Kind != SessionDirect {
		t.Fatal("pool by plan")
	}

	// 20 GRAY_REVIEW probes: 15 PASS, 3 GRAY, 2 HARD_REJECT (T-C5-05).
	var l Subledger
	l.Grant(10_000_000)
	if err := l.Fund(5_000_000); err != nil {
		t.Fatal(err)
	}
	spend := PassSpend{WorkerNet: 70_000, MaintenancePool: 5_000, MaintenanceTreas: 5_000, VerifierUserShare: 8_000, RouteFee: 4_000, ModelFee: 3_000, Gas: 250}
	for i := 0; i < 20; i++ {
		if err := l.Freeze(150_000); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 20; i++ {
		if err := l.Settle(150_000, i < 15, spend); err != nil {
			t.Fatal(err)
		}
		if err := l.Check(); err != nil {
			t.Fatal(err)
		}
	}
	if l.PassSpent != 15*spend.Total() || l.InFlightFrozen != 0 {
		t.Fatal("only the 15 passes cost the subledger")
	}
	if err := l.Settle(1, true, spend); err == nil {
		t.Fatal("settling more than frozen is refused")
	}
	if th := ThrottleFor(30, 100, 500); th.Routine || !th.GrayWatch || !th.ForceAuditHalf {
		t.Fatalf("under 40%%: %+v", th)
	}
	if th := ThrottleFor(3, 100, 500); th.GrayWatch {
		t.Fatalf("under 5%%: %+v", th)
	}
	if th := ThrottleFor(10, 100, 500); th.GrayWatchBps >= 500 || th.GrayWatchBps < 100 {
		t.Fatalf("between 5%% and 20%%: %+v", th)
	}
}

func TestDownvotesOnlyAlert(t *testing.T) {
	m := NewDownvoteMonitor()
	at := time.Unix(1_000_000, 0)
	if _, ok := m.Record("w1", "t1", true, at); ok {
		t.Fatal("one tenant")
	}
	m.Record("w1", "t1", true, at.Add(time.Minute)) // same tenant, one vote
	m.Record("w1", "t2", false, at.Add(2*time.Minute))
	if _, ok := m.Record("w1", "t3", true, at.Add(20*time.Minute)); ok {
		t.Fatal("two qualified tenants are not enough")
	}
	alert, ok := m.Record("w1", "t4", true, at.Add(40*time.Minute))
	if !ok || alert.Tenants != 3 {
		t.Fatalf("three qualified tenants in 40 minutes alert: %+v", alert)
	}
	if _, ok := m.Record("w1", "t5", true, at.Add(41*time.Minute)); ok {
		t.Fatal("one alert per hour")
	}
	b := ForceAuditBudget{PeriodCap: 200_000_000}
	if !b.Approve(1, 150_000_000, 2000, true) || b.Approve(1, 60_000_000, 2000, true) {
		t.Fatal("the period cap holds")
	}
	if b.Approve(2, 1, 1000, true) || b.Approve(2, 1, 2000, false) {
		t.Fatal("low verify capacity or a reference queue suspends manual audits")
	}
}

func TestGrayRateCalibration(t *testing.T) {
	if _, err := RegisteredGrayRateBps(10, 1999); err == nil {
		t.Fatal("fewer than 2,000 samples")
	}
	// 1% measured: max(150, 200) = 200 bps.
	if rate, _ := RegisteredGrayRateBps(20, 2000); rate != 200 {
		t.Fatalf("1%%: %d", rate)
	}
	// 4% measured: max(600, 500) = 600 bps.
	if rate, _ := RegisteredGrayRateBps(80, 2000); rate != 600 {
		t.Fatalf("4%%: %d", rate)
	}
	if pause, _ := DriftGuard(0.16, 0, 600); !pause {
		t.Fatal("PSI above 0.15 pauses")
	}
	if pause, _ := DriftGuard(0.1, 451, 600); !pause {
		t.Fatal("canary above 75% pauses")
	}
	if pause, _ := DriftGuard(0.1, 450, 600); pause {
		t.Fatal("at 75% it keeps running")
	}
}

func TestSettlementMessagesRevealBeforeTheyDeclare(t *testing.T) {
	rules := BatchRules{ChainID: "c5-test", Size: 3, SettlementPeriod: 100}
	b := batchOf(t, KindGrayReview, []Conclusion{ConclusionPass, ConclusionGray, ConclusionHardReject})
	s, err := b.Settle(rules, 2_000, nil)
	if err != nil {
		t.Fatal(err)
	}
	msgs, err := SettlementMsgs(s, "builder")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{typeReveal, typeReveal, typeDeclare}
	if len(msgs) != len(want) {
		t.Fatalf("%d messages", len(msgs))
	}
	for i, m := range msgs {
		if m.TypeUrl != want[i] {
			t.Fatalf("message %d is %s, want %s", i, m.TypeUrl, want[i])
		}
	}
	declare := DeclareBatchMsg(s.Declare, "builder")
	if declare.DeclaredTotal != 3 || len(declare.LeafSetRoot) != 32 || declare.ProbeKind != 2 {
		t.Fatalf("declare: %+v", declare)
	}
	reveal := RevealProbeMsg(s.Reveals[0], "builder")
	if len(reveal.Salt) != 32 || reveal.ProbeKind != 2 {
		t.Fatalf("reveal: %+v", reveal)
	}
	commit := CommitRootMsg(&RootCommit{Slot: 9, Root: Hash32{1}}, "builder")
	if commit.SlotHeight != 9 || len(commit.CommitmentRoot) != 32 {
		t.Fatal("commit message")
	}
}

type retirer struct {
	retired []string
	fail    bool
}

func (r *retirer) Retire(s Session) error {
	if r.fail {
		return errors.New("wallet still funded")
	}
	r.retired = append(r.retired, s.ID)
	return nil
}

func TestRefusalReportsRetireTheSessionFirstAndSkipDisputedInputs(t *testing.T) {
	stats := NewRejectStats()
	if stats.Note("template-1", "w1", "v1.2") {
		t.Fatal("the first refusal of an input is not disputed")
	}
	if !stats.Note("template-1", "w2", "v1.3") {
		t.Fatal("a second Worker refusing the same input marks it disputed")
	}
	if stats.Note("template-2", "w1", "v1.2") || stats.ByVersion("v1.2") != 2 || stats.ByVersion("v1.3") != 1 {
		t.Fatal("per-version counts")
	}
	r := &retirer{}
	msg, err := RetireThenReport(r, Session{ID: "d7", Kind: SessionDirect}, RefusalReport{Leaf: CommittedLeaf{Input: leafInput(1, "w1", KindGrayReview), RootID: 3}}, "builder")
	if err != nil || msg == nil || len(r.retired) != 1 || r.retired[0] != "d7" {
		t.Fatalf("retire then report: %v %v", err, r.retired)
	}
	if _, err := RetireThenReport(&retirer{fail: true}, Session{ID: "d8"}, RefusalReport{}, "builder"); !errors.Is(err, ErrNotRetired) {
		t.Fatal("no report without a retired session")
	}
	if _, err := RetireThenReport(nil, Session{ID: "d9"}, RefusalReport{}, "builder"); !errors.Is(err, ErrNotRetired) {
		t.Fatal("no report without a retirer")
	}
}
