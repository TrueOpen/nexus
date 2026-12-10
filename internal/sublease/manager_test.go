package sublease

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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

func TestSubLeaseConcurrentCapReservationAndVoucherRace(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	sessionPriv := testKey(11)
	nexusPriv := testKey(12)
	workerPriv := testKey(13)
	nexusAddr := testAddr(t, 12)
	workerAddr := testAddr(t, 13)

	mgr, err := NewManager(Config{
		ChainID:       chainID,
		NexusOperator: nexusAddr,
		NexusPrivKey:  nexusPriv,
	})
	if err != nil {
		t.Fatal(err)
	}

	// SubLeaseCert cap = 1,000,000 micro. Launch 40 goroutines each trying to reserve 100,000 micro:
	// strictly 10 must succeed and 30 must fail with ErrInsufficientSubLeaseCap!
	cert := dispatch.SubLeaseCert{
		ChainID:       chainID,
		SessionID:     sha256.Sum256([]byte("session-race")),
		NexusOperator: nexusAddr,
		EpochStart:    5,
		EpochEnd:      7,
		SubLeaseSeq:   1,
		MaxCapMicro:   1_000_000,
	}
	if err := cert.Sign(sessionPriv); err != nil {
		t.Fatal(err)
	}
	certDigest, err := mgr.AdmitSubLeaseCert(cert, sessionPriv.PubKey().SerializeCompressed(), 5, 50, nil, 0)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var admitted atomic.Uint64
	var denied atomic.Uint64

	for g := 0; g < 40; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tid := sha256.Sum256([]byte(fmt.Sprintf("race-task-%d", idx)))
			_, _, tErr := mgr.IssuePreDispatchTicket(IssueTicketRequest{
				CertDigest:         certDigest,
				TaskID:             tid,
				WorkerOperator:     workerAddr,
				MaxFeeMicro:        100_000,
				MaxAuditWorkTokens: 256,
				CurrentEpoch:       5,
				CurrentHeight:      55,
				ExpiryHeight:       90,
			})
			if tErr != nil {
				if errors.Is(tErr, ErrInsufficientSubLeaseCap) {
					denied.Add(1)
					return
				}
				t.Errorf("unexpected error: %v", tErr)
				return
			}
			admitted.Add(1)

			// Stream 1 EOS segment per admitted task concurrently into the same Worker-Epoch 2D MST!
			seg := dispatch.SubStreamSegmentHeader{
				TaskID:            tid,
				SegmentIndex:      0,
				IsPrefill:         false,
				StartTokenPos:     0,
				EndTokenPos:       128,
				FeeMicro:          75_000,
				AuditWorkTokens:   128,
				StartGDNCkptHash:  dispatch.ZeroGDNStateHash,
				EndGDNCkptHash:    sha256.Sum256([]byte("gdn")),
				StartConvTailHash: dispatch.ZeroConvTailHash,
				EndConvTailHash:   sha256.Sum256([]byte("conv")),
				HasEOS:            true,
			}
			_, _, sErr := mgr.IngestSegmentAndCoSignVoucher(5, seg, workerPriv.PubKey().SerializeCompressed(), func(d [32]byte) ([]byte, error) {
				return dispatch.SignDigest(workerPriv, d), nil
			})
			if sErr != nil {
				t.Errorf("concurrent segment ingest failed: %v", sErr)
			}
		}(g)
	}
	wg.Wait()

	if admitted.Load() != 10 || denied.Load() != 30 {
		t.Fatalf("expected 10 admitted and 30 denied, got admitted=%d denied=%d", admitted.Load(), denied.Load())
	}
	hw, ok := mgr.HighWaterVoucher(certDigest, workerAddr, 5)
	if !ok {
		t.Fatal("missing high-water voucher")
	}
	// 10 tasks * 75,000 fee = 750,000 micro; 10 tasks * 128 work = 1,280 tokens; 10 leaves!
	if hw.LeafCount != 10 || hw.CumulativeFeeMicro != 750_000 || hw.CumulativeAuditWorkTokens != 1280 {
		t.Fatalf("unexpected concurrent high-water voucher: %+v", hw)
	}
	// Each of the 10 completed tasks refunded 25,000 unused micro -> RemainingCapMicro = 250,000!
	snap, _ := mgr.SnapshotSubLease(certDigest, 56)
	if snap.SettledMicro != 750_000 || snap.RemainingCapMicro != 250_000 || snap.ReservedMicro != 0 {
		t.Fatalf("unexpected sublease balance conservation: %+v", snap)
	}
}
