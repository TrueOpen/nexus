package sublease

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/TrueOpen/wire/dispatch"
	"github.com/cosmos/btcutil/bech32"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func testKey(seed byte) *secp256k1.PrivateKey {
	h := sha256.Sum256([]byte{'s', 'u', 'b', seed})
	return secp256k1.PrivKeyFromBytes(h[:])
}

func testAddr(t *testing.T, seed byte) string {
	t.Helper()
	h := sha256.Sum256([]byte{'b', 'e', 'c', 'h', seed})
	conv, err := bech32.ConvertBits(h[:20], 8, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := bech32.Encode("trueopen", conv)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

type sinkRecorder struct {
	mu     sync.Mutex
	leaves []dispatch.MSTLeaf2D
}

func (s *sinkRecorder) EnqueueSegmentLeaf(leaf dispatch.MSTLeaf2D, _ dispatch.SubStreamSegmentHeader) {
	s.mu.Lock()
	s.leaves = append(s.leaves, leaf)
	s.mu.Unlock()
}

func TestSubLeaseDrainingAtomicCapSegmentChainAnd2DMSTVoucher(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	sessionPriv := testKey(1)
	nexusPriv := testKey(2)
	workerPriv := testKey(3)
	nexusAddr := testAddr(t, 2)
	workerAddr := testAddr(t, 3)

	sink := &sinkRecorder{}
	mgr, err := NewManager(Config{
		ChainID:       chainID,
		NexusOperator: nexusAddr,
		NexusPrivKey:  nexusPriv,
		SegmentSink:   sink,
	})
	if err != nil {
		t.Fatal(err)
	}

	sessionID := sha256.Sum256([]byte("session-alpha"))
	cert := dispatch.SubLeaseCert{
		ChainID:       chainID,
		SessionID:     sessionID,
		NexusOperator: nexusAddr,
		EpochStart:    10,
		EpochEnd:      12,
		SubLeaseSeq:   1,
		MaxCapMicro:   1_000_000, // $1.00
	}
	if err := cert.Sign(sessionPriv); err != nil {
		t.Fatal(err)
	}

	// Out-of-window epoch must be rejected.
	if _, err := mgr.AdmitSubLeaseCert(cert, sessionPriv.PubKey().SerializeCompressed(), 13, 100, nil, 5_000_000); !errors.Is(err, ErrSubLeaseEpochOutOfRange) {
		t.Fatalf("expected ErrSubLeaseEpochOutOfRange, got %v", err)
	}

	certDigest, err := mgr.AdmitSubLeaseCert(cert, sessionPriv.PubKey().SerializeCompressed(), 10, 100, nil, 5_000_000)
	if err != nil {
		t.Fatal(err)
	}

	// Issue PreDispatchTicket #1 reserving 400,000 micro.
	task1 := sha256.Sum256([]byte("task-stream-1"))
	ticket1, _, err := mgr.IssuePreDispatchTicket(IssueTicketRequest{
		CertDigest:         certDigest,
		TaskID:             task1,
		WorkerOperator:     workerAddr,
		MaxFeeMicro:        400_000,
		MaxAuditWorkTokens: 1024,
		CurrentEpoch:       10,
		CurrentHeight:      101,
		ExpiryHeight:       150,
		InputPromptHash:    sha256.Sum256([]byte("prompt-1")),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ticket1.Verify(mgr.NexusPubKeyCompressed()); err != nil {
		t.Fatalf("PreDispatchTicket signature invalid: %v", err)
	}
	if !mgr.HasActivePreDispatchTicket(hex.EncodeToString(task1[:]), workerAddr) {
		t.Fatal("expected HasActivePreDispatchTicket true for winner worker")
	}

	// Co-sign TokenBoundaryAttestation.
	att := dispatch.TokenBoundaryAttestation{
		TaskID:              task1,
		UncachedPrefillToks: 256,
		CachedPrefillToks:   512,
		DecodeToks:          128,
		FeeMicro:            320_000,
		PromptTokensHash:    sha256.Sum256([]byte("ptoks")),
		OutputTokensMMRRoot: sha256.Sum256([]byte("outmmr")),
	}
	workerBoundarySig := dispatch.SignDigest(workerPriv, att.Digest())
	coBoundary, err := mgr.CoSignTokenBoundary(att, workerPriv.PubKey().SerializeCompressed(), workerBoundarySig)
	if err != nil {
		t.Fatal(err)
	}
	if err := coBoundary.Verify(mgr.NexusPubKeyCompressed(), workerPriv.PubKey().SerializeCompressed()); err != nil {
		t.Fatal(err)
	}

	// Enter DRAINING at height 110: new orders at height 110..139 MUST fail with ErrSubLeaseDraining,
	// and at height 140 (>= 110+30) MUST fail with ErrSubLeaseReleased!
	if err := mgr.MarkSubLeaseDraining(certDigest, 110); err != nil {
		t.Fatal(err)
	}
	_, _, err = mgr.IssuePreDispatchTicket(IssueTicketRequest{
		CertDigest:         certDigest,
		TaskID:             sha256.Sum256([]byte("task-during-drain")),
		WorkerOperator:     workerAddr,
		MaxFeeMicro:        100_000,
		MaxAuditWorkTokens: 256,
		CurrentEpoch:       10,
		CurrentHeight:      125, // inside [110, 140) DRAINING window
		ExpiryHeight:       160,
	})
	if !errors.Is(err, ErrSubLeaseDraining) {
		t.Fatalf("expected ErrSubLeaseDraining during 30-block freeze, got %v", err)
	}
	_, _, err = mgr.IssuePreDispatchTicket(IssueTicketRequest{
		CertDigest:         certDigest,
		TaskID:             sha256.Sum256([]byte("task-after-drain")),
		WorkerOperator:     workerAddr,
		MaxFeeMicro:        100_000,
		MaxAuditWorkTokens: 256,
		CurrentEpoch:       10,
		CurrentHeight:      140, // >= 110 + 30 => RELEASED
		ExpiryHeight:       180,
	})
	if !errors.Is(err, ErrSubLeaseReleased) {
		t.Fatalf("expected ErrSubLeaseReleased after 30-block freeze, got %v", err)
	}

	// Meanwhile, in-flight task1 (issued at height 101 BEFORE DRAINING) MUST still stream segments and settle!
	gdn1 := sha256.Sum256([]byte("gdn-after-256"))
	conv1 := sha256.Sum256([]byte("conv-after-256"))
	seg0 := dispatch.SubStreamSegmentHeader{
		TaskID:              task1,
		SegmentIndex:        0,
		IsPrefill:           true,
		StartTokenPos:       0,
		EndTokenPos:         256,
		FeeMicro:            20_000,
		AuditWorkTokens:     256,
		BoundaryCapsuleRoot: sha256.Sum256([]byte("capsule-0")),
		SegmentMerkleRoot:   sha256.Sum256([]byte("seg-root-0")),
		StartGDNCkptHash:    dispatch.ZeroGDNStateHash,
		EndGDNCkptHash:      gdn1,
		StartConvTailHash:   dispatch.ZeroConvTailHash,
		EndConvTailHash:     conv1,
		CumKVMMRRoot:        sha256.Sum256([]byte("kv-0")),
	}
	workerVoucherSigner := func(d [32]byte) ([]byte, error) {
		return dispatch.SignDigest(workerPriv, d), nil
	}

	v1, proof0, err := mgr.IngestSegmentAndCoSignVoucher(10, seg0, workerPriv.PubKey().SerializeCompressed(), workerVoucherSigner)
	if err != nil {
		t.Fatalf("seg0 failed: %v", err)
	}
	if ok, _ := dispatch.VerifyMST2DProof(dispatch.DomainMST2DV1, v1.EpochMSTRoot, seg0.ToMSTLeaf(), 0, v1.LeafCount, proof0); !ok {
		t.Fatal("seg0 2D MST proof failed")
	}

	// Forged GDN checkpoint continuity on segment 1 MUST be rejected in real time!
	forgedSeg1 := dispatch.SubStreamSegmentHeader{
		TaskID:              task1,
		SegmentIndex:        1,
		IsPrefill:           false,
		StartTokenPos:       256,
		EndTokenPos:         384,
		FeeMicro:            300_000,
		AuditWorkTokens:     128,
		BoundaryCapsuleRoot: sha256.Sum256([]byte("capsule-1")),
		SegmentMerkleRoot:   sha256.Sum256([]byte("seg-root-1")),
		PrevSegHash:         seg0.Digest(),
		StartGDNCkptHash:    sha256.Sum256([]byte("FORGED_GDN_STATE")),
		EndGDNCkptHash:      sha256.Sum256([]byte("gdn-end")),
		StartConvTailHash:   conv1,
		EndConvTailHash:     sha256.Sum256([]byte("conv-end")),
		CumKVMMRRoot:        sha256.Sum256([]byte("kv-1")),
		HasEOS:              true,
	}
	if _, _, err := mgr.IngestSegmentAndCoSignVoucher(10, forgedSeg1, workerPriv.PubKey().SerializeCompressed(), workerVoucherSigner); !errors.Is(err, ErrBrokenSegmentChain) {
		t.Fatalf("expected ErrBrokenSegmentChain for forged GDN state, got %v", err)
	}

	// Honest segment 1 succeeds and produces conserved 2D MST high-water DualSignedCumulativeVoucher.
	honestSeg1 := forgedSeg1
	honestSeg1.StartGDNCkptHash = gdn1
	v2, proof1, err := mgr.IngestSegmentAndCoSignVoucher(10, honestSeg1, workerPriv.PubKey().SerializeCompressed(), workerVoucherSigner)
	if err != nil {
		t.Fatalf("honest seg1 failed: %v", err)
	}
	if v2.CumulativeFeeMicro != 320_000 || v2.CumulativeAuditWorkTokens != 384 || v2.LeafCount != 2 {
		t.Fatalf("unexpected cumulative voucher totals: %+v", v2)
	}
	if err := dispatch.AssertVoucherMSTConservation(0, v2.CumulativeFeeMicro, v2.EpochMSTRoot.FeeMicro); err != nil {
		t.Fatal(err)
	}
	if err := v2.VerifyDual(mgr.NexusPubKeyCompressed(), workerPriv.PubKey().SerializeCompressed()); err != nil {
		t.Fatal(err)
	}
	if ok, workBefore := dispatch.VerifyMST2DProof(dispatch.DomainMST2DV1, v2.EpochMSTRoot, honestSeg1.ToMSTLeaf(), 1, v2.LeafCount, proof1); !ok || workBefore != 256 {
		t.Fatalf("seg1 2D MST proof failed: ok=%v workBefore=%d", ok, workBefore)
	}

	snap, err := mgr.SnapshotSubLease(certDigest, 140)
	if err != nil {
		t.Fatal(err)
	}
	if snap.SettledMicro != 320_000 || snap.ReservedMicro != 0 {
		t.Fatalf("unexpected sublease accounting after EOS: %+v", snap)
	}
	sink.mu.Lock()
	sinkCount := len(sink.leaves)
	sink.mu.Unlock()
	if sinkCount != 2 {
		t.Fatalf("expected 2 verified segment leaves forwarded to microbatch sink, got %d", sinkCount)
	}
}

const (
	capRaceMaxCapMicro = 1_000_000 // SubLeaseCert cap
	capRaceTicketMicro = 100_000   // reserved per order
	capRaceFeeMicro    = 75_000    // actually charged per order; EOS returns the other 25,000 to the cap
	capRaceWorkTokens  = 128
	capRaceRequests    = 40
)

// capRaceFixture drives one Manager with a single SubLeaseCert and a single Worker.
type capRaceFixture struct {
	mgr        *Manager
	certDigest [32]byte
	workerAddr string
	workerPriv *secp256k1.PrivateKey
}

func newCapRaceFixture(t *testing.T) *capRaceFixture {
	t.Helper()
	const chainID = "trueopen-devnet-1"
	sessionPriv := testKey(11)
	nexusAddr := testAddr(t, 12)
	mgr, err := NewManager(Config{
		ChainID:       chainID,
		NexusOperator: nexusAddr,
		NexusPrivKey:  testKey(12),
	})
	if err != nil {
		t.Fatal(err)
	}
	cert := dispatch.SubLeaseCert{
		ChainID:       chainID,
		SessionID:     sha256.Sum256([]byte("session-race")),
		NexusOperator: nexusAddr,
		EpochStart:    5,
		EpochEnd:      7,
		SubLeaseSeq:   1,
		MaxCapMicro:   capRaceMaxCapMicro,
	}
	if err := cert.Sign(sessionPriv); err != nil {
		t.Fatal(err)
	}
	certDigest, err := mgr.AdmitSubLeaseCert(cert, sessionPriv.PubKey().SerializeCompressed(), 5, 50, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	return &capRaceFixture{mgr: mgr, certDigest: certDigest, workerAddr: testAddr(t, 13), workerPriv: testKey(13)}
}

func capRaceTaskID(idx int) [32]byte {
	return sha256.Sum256([]byte(fmt.Sprintf("race-task-%d", idx)))
}

// reserve asks for one PreDispatchTicket and reports whether the cap admitted it.
func (f *capRaceFixture) reserve(t *testing.T, idx int) bool {
	t.Helper()
	_, _, err := f.mgr.IssuePreDispatchTicket(IssueTicketRequest{
		CertDigest:         f.certDigest,
		TaskID:             capRaceTaskID(idx),
		WorkerOperator:     f.workerAddr,
		MaxFeeMicro:        capRaceTicketMicro,
		MaxAuditWorkTokens: 256,
		CurrentEpoch:       5,
		CurrentHeight:      55,
		ExpiryHeight:       90,
	})
	if err != nil && !errors.Is(err, ErrInsufficientSubLeaseCap) {
		t.Errorf("reserve %d: unexpected error: %v", idx, err)
	}
	return err == nil
}

// finish streams the single EOS segment of an admitted order.
func (f *capRaceFixture) finish(t *testing.T, idx int) {
	t.Helper()
	seg := dispatch.SubStreamSegmentHeader{
		TaskID:            capRaceTaskID(idx),
		SegmentIndex:      0,
		IsPrefill:         false,
		StartTokenPos:     0,
		EndTokenPos:       capRaceWorkTokens,
		FeeMicro:          capRaceFeeMicro,
		AuditWorkTokens:   capRaceWorkTokens,
		StartGDNCkptHash:  dispatch.ZeroGDNStateHash,
		EndGDNCkptHash:    sha256.Sum256([]byte("gdn")),
		StartConvTailHash: dispatch.ZeroConvTailHash,
		EndConvTailHash:   sha256.Sum256([]byte("conv")),
		HasEOS:            true,
	}
	_, _, err := f.mgr.IngestSegmentAndCoSignVoucher(5, seg, f.workerPriv.PubKey().SerializeCompressed(), func(d [32]byte) ([]byte, error) {
		return dispatch.SignDigest(f.workerPriv, d), nil
	})
	if err != nil {
		t.Errorf("finish %d: segment ingest failed: %v", idx, err)
	}
}

// checkBudget asserts that no micro is created or lost: settled + reserved + remaining == cap.
func (f *capRaceFixture) checkBudget(t *testing.T) SubLeaseSnapshot {
	t.Helper()
	snap, err := f.mgr.SnapshotSubLease(f.certDigest, 56)
	if err != nil {
		t.Errorf("snapshot: %v", err)
		return snap
	}
	if snap.SettledMicro+snap.ReservedMicro+snap.RemainingCapMicro != capRaceMaxCapMicro {
		t.Errorf("budget identity broken: settled=%d reserved=%d remaining=%d cap=%d",
			snap.SettledMicro, snap.ReservedMicro, snap.RemainingCapMicro, capRaceMaxCapMicro)
	}
	return snap
}

// watchBudget checks the budget identity continuously until the returned stop function is called.
func (f *capRaceFixture) watchBudget(t *testing.T) (stop func()) {
	t.Helper()
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for !t.Failed() {
			f.checkBudget(t)
			select {
			case <-quit:
				return
			default:
				runtime.Gosched()
			}
		}
	}()
	return func() {
		close(quit)
		<-done
	}
}

// checkSettled asserts the Worker's voucher and the lease both account for exactly n finished orders.
func (f *capRaceFixture) checkSettled(t *testing.T, n uint64) {
	t.Helper()
	hw, ok := f.mgr.HighWaterVoucher(f.certDigest, f.workerAddr, 5)
	if !ok {
		t.Fatal("missing high-water voucher")
	}
	if hw.LeafCount != n || hw.CumulativeFeeMicro != n*capRaceFeeMicro || hw.CumulativeAuditWorkTokens != n*capRaceWorkTokens {
		t.Fatalf("unexpected high-water voucher for %d orders: %+v", n, hw)
	}
	snap := f.checkBudget(t)
	if snap.SettledMicro != n*capRaceFeeMicro || snap.ReservedMicro != 0 || snap.RemainingCapMicro != capRaceMaxCapMicro-n*capRaceFeeMicro {
		t.Fatalf("unexpected sublease balance for %d orders: %+v", n, snap)
	}
}

// Finishing an order returns its unused reservation to the cap, so how many orders fit depends on
// when orders finish. The test therefore runs in two phases: every request is answered before any
// admitted order finishes, which makes "exactly 10 of 40" a property of the cap and not of the
// scheduler.
func TestSubLeaseConcurrentCapReservationAndVoucherRace(t *testing.T) {
	f := newCapRaceFixture(t)
	stopWatch := f.watchBudget(t)

	// Phase 1: 40 concurrent reservations of 100,000 against a 1,000,000 cap.
	var admitted [capRaceRequests]bool
	var wg sync.WaitGroup
	for i := 0; i < capRaceRequests; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			admitted[idx] = f.reserve(t, idx)
		}(i)
	}
	wg.Wait()

	var n uint64
	for _, ok := range admitted {
		if ok {
			n++
		}
	}
	reserved := f.checkBudget(t)

	// Phase 2: the admitted orders finish concurrently into the same Worker-Epoch 2D MST.
	for i, ok := range admitted {
		if !ok {
			continue
		}
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			f.finish(t, idx)
		}(i)
	}
	wg.Wait()
	stopWatch()

	if n != 10 {
		t.Fatalf("expected 10 of %d requests admitted, got %d", capRaceRequests, n)
	}
	if reserved.ReservedMicro != capRaceMaxCapMicro || reserved.RemainingCapMicro != 0 {
		t.Fatalf("cap should be fully reserved between the phases: %+v", reserved)
	}
	f.checkSettled(t, n)
}

// One order at a time: each finished order gives 25,000 back, so 13 orders fit into the same cap.
// After 12 orders 100,000 is left, which is exactly one more ticket; after 13 only 25,000 is left.
func TestSubLeaseUnusedReservationIsReusable(t *testing.T) {
	f := newCapRaceFixture(t)
	var n uint64
	for i := 0; i < capRaceRequests; i++ {
		if f.reserve(t, i) {
			n++
			f.checkBudget(t)
			f.finish(t, i)
		}
		f.checkBudget(t)
	}
	if n != 13 {
		t.Fatalf("expected 13 of %d sequential requests admitted, got %d", capRaceRequests, n)
	}
	f.checkSettled(t, n)
}

func TestSameEpochIncrementalAndCrossEpochRollingVoucherConservation(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	sessionPriv := testKey(21)
	nexusPriv := testKey(22)
	workerPriv := testKey(23)
	nexusAddr := testAddr(t, 22)
	workerAddr := testAddr(t, 23)
	workerPub := workerPriv.PubKey().SerializeCompressed()

	sink := &sinkRecorder{}
	mgr, err := NewManager(Config{
		ChainID:       chainID,
		NexusOperator: nexusAddr,
		NexusPrivKey:  nexusPriv,
		SegmentSink:   sink,
	})
	if err != nil {
		t.Fatal(err)
	}

	cert := dispatch.SubLeaseCert{
		ChainID:       chainID,
		SessionID:     sha256.Sum256([]byte("session-cross-epoch")),
		NexusOperator: nexusAddr,
		EpochStart:    10,
		EpochEnd:      12,
		SubLeaseSeq:   1,
		MaxCapMicro:   250, // Total spending across Epoch 10 & 11 will be 200 <= 250
	}
	if err := cert.Sign(sessionPriv); err != nil {
		t.Fatal(err)
	}
	certDigest, err := mgr.AdmitSubLeaseCert(cert, sessionPriv.PubKey().SerializeCompressed(), 10, 100, nil, 1000)
	if err != nil {
		t.Fatal(err)
	}

	// Simulated L5 chain per-(SubLeaseDigest, Worker, Epoch) settlement cursor & lease cap tracker.
	type chainEpochKey struct {
		cert   [32]byte
		worker string
		epoch  uint64
	}
	chainEpochFeeCursor := map[chainEpochKey]uint64{}
	chainEpochSeqCursor := map[chainEpochKey]uint64{}
	var chainTotalSettled uint64

	settleOnSimulatedChain := func(v dispatch.DualSignedCumulativeVoucher) uint64 {
		t.Helper()
		if err := v.VerifyDual(mgr.NexusPubKeyCompressed(), workerPub); err != nil {
			t.Fatalf("VerifyDual failed: %v", err)
		}
		// Exact per-Epoch MST conservation invariant required by L5 SettleCumulativeVoucher:
		if v.CumulativeFeeMicro != v.EpochMSTRoot.FeeMicro {
			t.Fatalf("epoch %d seq %d: CumulativeFeeMicro=%d != EpochMSTRoot.FeeMicro=%d",
				v.Epoch, v.VoucherSeq, v.CumulativeFeeMicro, v.EpochMSTRoot.FeeMicro)
		}
		if v.CumulativeAuditWorkTokens != v.EpochMSTRoot.AuditWorkTokens {
			t.Fatalf("epoch %d seq %d: CumulativeAuditWorkTokens=%d != EpochMSTRoot.AuditWorkTokens=%d",
				v.Epoch, v.VoucherSeq, v.CumulativeAuditWorkTokens, v.EpochMSTRoot.AuditWorkTokens)
		}
		if err := dispatch.AssertVoucherMSTConservation(0, v.CumulativeFeeMicro, v.EpochMSTRoot.FeeMicro); err != nil {
			t.Fatalf("AssertVoucherMSTConservation failed: %v", err)
		}
		k := chainEpochKey{cert: v.SubLeaseDigest, worker: v.WorkerOperator, epoch: v.Epoch}
		if v.VoucherSeq <= chainEpochSeqCursor[k] {
			t.Fatalf("stale voucher_seq %d <= %d", v.VoucherSeq, chainEpochSeqCursor[k])
		}
		prevFee := chainEpochFeeCursor[k]
		if v.CumulativeFeeMicro < prevFee {
			t.Fatalf("non-monotonic epoch fee %d < %d", v.CumulativeFeeMicro, prevFee)
		}
		delta := v.CumulativeFeeMicro - prevFee
		if chainTotalSettled+delta > cert.MaxCapMicro {
			t.Fatalf("exceeded cert.MaxCapMicro: %d + %d > %d", chainTotalSettled, delta, cert.MaxCapMicro)
		}
		chainEpochSeqCursor[k] = v.VoucherSeq
		chainEpochFeeCursor[k] = v.CumulativeFeeMicro
		chainTotalSettled += delta
		return delta
	}

	workerSigner := func(d [32]byte) ([]byte, error) {
		return dispatch.SignDigest(workerPriv, d), nil
	}

	// Issue task in Epoch 10 reserving 150 micro (two segments: 100 + 50).
	taskEp10 := sha256.Sum256([]byte("task-epoch-10"))
	if _, _, err := mgr.IssuePreDispatchTicket(IssueTicketRequest{
		CertDigest:         certDigest,
		TaskID:             taskEp10,
		WorkerOperator:     workerAddr,
		MaxFeeMicro:        150,
		MaxAuditWorkTokens: 512,
		CurrentEpoch:       10,
		CurrentHeight:      100,
		ExpiryHeight:       140,
	}); err != nil {
		t.Fatal(err)
	}

	gdn1 := sha256.Sum256([]byte("ep10-gdn-1"))
	conv1 := sha256.Sum256([]byte("ep10-conv-1"))
	segEp10A := dispatch.SubStreamSegmentHeader{
		TaskID:            taskEp10,
		SegmentIndex:      0,
		IsPrefill:         true,
		StartTokenPos:     0,
		EndTokenPos:       256,
		FeeMicro:          100,
		AuditWorkTokens:   256,
		StartGDNCkptHash:  dispatch.ZeroGDNStateHash,
		EndGDNCkptHash:    gdn1,
		StartConvTailHash: dispatch.ZeroConvTailHash,
		EndConvTailHash:   conv1,
	}
	vEp10Seq1, _, err := mgr.IngestSegmentAndCoSignVoucher(10, segEp10A, workerPub, workerSigner)
	if err != nil {
		t.Fatalf("epoch 10 seq=1 failed: %v", err)
	}
	if vEp10Seq1.Epoch != 10 || vEp10Seq1.VoucherSeq != 1 || vEp10Seq1.CumulativeFeeMicro != 100 || vEp10Seq1.EpochMSTRoot.FeeMicro != 100 {
		t.Fatalf("unexpected epoch 10 seq=1 voucher: %+v", vEp10Seq1)
	}
	if delta := settleOnSimulatedChain(vEp10Seq1); delta != 100 {
		t.Fatalf("epoch 10 seq=1 chain delta = %d, want 100", delta)
	}

	segEp10B := dispatch.SubStreamSegmentHeader{
		TaskID:            taskEp10,
		SegmentIndex:      1,
		IsPrefill:         false,
		StartTokenPos:     256,
		EndTokenPos:       384,
		FeeMicro:          50,
		AuditWorkTokens:   128,
		PrevSegHash:       segEp10A.Digest(),
		StartGDNCkptHash:  gdn1,
		EndGDNCkptHash:    sha256.Sum256([]byte("ep10-gdn-2")),
		StartConvTailHash: conv1,
		EndConvTailHash:   sha256.Sum256([]byte("ep10-conv-2")),
		HasEOS:            true,
	}
	vEp10Seq2, _, err := mgr.IngestSegmentAndCoSignVoucher(10, segEp10B, workerPub, workerSigner)
	if err != nil {
		t.Fatalf("epoch 10 seq=2 failed: %v", err)
	}
	if vEp10Seq2.Epoch != 10 || vEp10Seq2.VoucherSeq != 2 || vEp10Seq2.CumulativeFeeMicro != 150 || vEp10Seq2.EpochMSTRoot.FeeMicro != 150 {
		t.Fatalf("unexpected epoch 10 seq=2 voucher: %+v", vEp10Seq2)
	}
	if delta := settleOnSimulatedChain(vEp10Seq2); delta != 50 {
		t.Fatalf("epoch 10 seq=2 chain delta = %d, want 50 (150-100)", delta)
	}

	// Roll into Epoch 11 under the same (SubLeaseDigest, Worker): issue ticket & ingest fee=50 segment!
	taskEp11 := sha256.Sum256([]byte("task-epoch-11"))
	if _, _, err := mgr.IssuePreDispatchTicket(IssueTicketRequest{
		CertDigest:         certDigest,
		TaskID:             taskEp11,
		WorkerOperator:     workerAddr,
		MaxFeeMicro:        50,
		MaxAuditWorkTokens: 256,
		CurrentEpoch:       11,
		CurrentHeight:      160,
		ExpiryHeight:       200,
	}); err != nil {
		t.Fatal(err)
	}
	segEp11A := dispatch.SubStreamSegmentHeader{
		TaskID:            taskEp11,
		SegmentIndex:      0,
		IsPrefill:         false,
		StartTokenPos:     0,
		EndTokenPos:       128,
		FeeMicro:          50,
		AuditWorkTokens:   128,
		StartGDNCkptHash:  dispatch.ZeroGDNStateHash,
		EndGDNCkptHash:    sha256.Sum256([]byte("ep11-gdn-1")),
		StartConvTailHash: dispatch.ZeroConvTailHash,
		EndConvTailHash:   sha256.Sum256([]byte("ep11-conv-1")),
		HasEOS:            true,
	}
	vEp11Seq1, _, err := mgr.IngestSegmentAndCoSignVoucher(11, segEp11A, workerPub, workerSigner)
	if err != nil {
		t.Fatalf("epoch 11 seq=1 failed: %v", err)
	}
	if vEp11Seq1.Epoch != 11 || vEp11Seq1.VoucherSeq != 1 || vEp11Seq1.CumulativeFeeMicro != 50 || vEp11Seq1.EpochMSTRoot.FeeMicro != 50 {
		t.Fatalf("unexpected epoch 11 seq=1 voucher: %+v", vEp11Seq1)
	}
	if delta := settleOnSimulatedChain(vEp11Seq1); delta != 50 {
		t.Fatalf("epoch 11 seq=1 chain delta = %d, want 50 (50-0)", delta)
	}

	// Verify total spending across Epoch 10 + Epoch 11 is 200 <= MaxCapMicro (250) and remaining cap is 50!
	if chainTotalSettled != 200 {
		t.Fatalf("chainTotalSettled = %d, want 200", chainTotalSettled)
	}
	snap, err := mgr.SnapshotSubLease(certDigest, 165)
	if err != nil {
		t.Fatal(err)
	}
	if snap.LeaseTotalUsedMicro != 200 || snap.SettledMicro != 200 || snap.RemainingCapMicro != 50 || snap.ReservedMicro != 0 {
		t.Fatalf("unexpected cross-epoch SubLeaseSnapshot: %+v", snap)
	}
	// Attempting to reserve 60 micro (> remaining 50) in Epoch 11 MUST fail with ErrInsufficientSubLeaseCap!
	if _, _, err := mgr.IssuePreDispatchTicket(IssueTicketRequest{
		CertDigest:         certDigest,
		TaskID:             sha256.Sum256([]byte("task-epoch-11-overcap")),
		WorkerOperator:     workerAddr,
		MaxFeeMicro:        60,
		MaxAuditWorkTokens: 256,
		CurrentEpoch:       11,
		CurrentHeight:      166,
		ExpiryHeight:       200,
	}); !errors.Is(err, ErrInsufficientSubLeaseCap) {
		t.Fatalf("expected ErrInsufficientSubLeaseCap when exceeding cross-epoch MaxCapMicro, got %v", err)
	}
}

type explodeOnRead struct {
	called atomic.Bool
}

func (e *explodeOnRead) Read(_ []byte) (int, error) {
	e.called.Store(true)
	return 0, errors.New("body must not be read by disabled ADR-0047 endpoint")
}

func TestSubLeaseSegmentAndVoucherHTTPEndpoints(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	nexusPriv := testKey(32)
	nexusAddr := testAddr(t, 32)

	mgr, err := NewManager(Config{
		ChainID:       chainID,
		NexusOperator: nexusAddr,
		NexusPrivKey:  nexusPriv,
	})
	if err != nil {
		t.Fatal(err)
	}

	handler := mgr.Handler(func() uint64 { return 10 })
	srv := httptest.NewServer(handler)
	defer srv.Close()

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, RouteSubLeaseSegment},
		{http.MethodPost, RouteSubLeaseVoucher},
		{http.MethodGet, RouteSubLeaseVoucher + "?epoch=10"},
		{http.MethodPost, RouteSubLeaseVerify},
		{http.MethodGet, "/v1/sublease/any-subroute"},
	} {
		// Verify directly against handler that server never reads r.Body before returning 503.
		probeBody := &explodeOnRead{}
		recReq := httptest.NewRequest(tc.method, tc.path, probeBody)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, recReq)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("direct %s %s: status=%d, want 503", tc.method, tc.path, rec.Code)
		}
		if probeBody.called.Load() {
			t.Fatalf("%s %s read request body before returning 503 %s", tc.method, tc.path, DisabledErrorCode)
		}

		// Also verify over real TCP HTTP listener.
		req, err := http.NewRequest(tc.method, srv.URL+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]string
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("%s %s decode: %v", tc.method, tc.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable || out["error"] != DisabledErrorCode {
			t.Fatalf("%s %s: status=%d body=%v, want 503 %q", tc.method, tc.path, resp.StatusCode, out, DisabledErrorCode)
		}
	}
}
