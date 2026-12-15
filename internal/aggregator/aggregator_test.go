package aggregator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/TrueOpen/nexus/internal/microbatch"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/cosmos/btcutil/bech32"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func testPriv(seed byte) *secp256k1.PrivateKey {
	h := sha256.Sum256([]byte{'a', 'g', 'g', seed})
	return secp256k1.PrivKeyFromBytes(h[:])
}

func testOperatorAddr(t *testing.T, seed byte) string {
	t.Helper()
	addr20, err := dispatch.PubkeyToAddr20(testPriv(seed).PubKey().SerializeCompressed())
	if err != nil {
		t.Fatal(err)
	}
	conv, err := bech32.ConvertBits(addr20[:], 8, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := bech32.Encode("trueopen", conv)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

// simulatedL5Chain implements both GlobalChainBridge (for M=5 L4 Aggregators)
// and microbatch.ShardChainBridge (for Edge Nexus 6-block escape hatch), enforcing
// full signature and chain_acc_k continuity verification just like x/task on L5.
type simulatedL5Chain struct {
	mu           sync.Mutex
	chainID      string
	nexusKeys    *StaticNexusRegistry
	aggPubs      [dispatch.AggregatorCommitteeSize][]byte
	cursors      map[[20]byte]ShardChainCursor
	slotAnchored map[uint64]bool
	globalTxs    []GlobalMicrobatchAnchor
	escapeTxs    []microbatch.ShardMicrobatchRangeBundle
}

func newSimulatedL5Chain(chainID string, nexusKeys *StaticNexusRegistry, aggPubs [dispatch.AggregatorCommitteeSize][]byte) *simulatedL5Chain {
	return &simulatedL5Chain{
		chainID:      chainID,
		nexusKeys:    nexusKeys,
		aggPubs:      aggPubs,
		cursors:      make(map[[20]byte]ShardChainCursor),
		slotAnchored: make(map[uint64]bool),
	}
}

func (c *simulatedL5Chain) QueryGlobalChainState(_ context.Context) (GlobalChainState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cursors := make(map[[20]byte]ShardChainCursor, len(c.cursors))
	for k, v := range c.cursors {
		cursors[k] = v
	}
	slots := make(map[uint64]bool, len(c.slotAnchored))
	for k, v := range c.slotAnchored {
		slots[k] = v
	}
	return GlobalChainState{
		ShardCursors: cursors,
		SlotAnchored: slots,
	}, nil
}

func (c *simulatedL5Chain) SubmitGlobalMicrobatchAnchor(_ context.Context, anchor GlobalMicrobatchAnchor) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if anchor.AggregatorIndex < 0 || anchor.AggregatorIndex >= dispatch.AggregatorCommitteeSize {
		return errors.New("invalid aggregator index")
	}
	d := anchor.Digest()
	if err := dispatch.VerifyDigestSignature(c.aggPubs[anchor.AggregatorIndex], d[:], anchor.AggregatorSig); err != nil {
		return fmt.Errorf("invalid aggregator signature: %w", err)
	}
	primaryIdx, backupIdx, backupEligible := dispatch.RotatingAggregatorLeader(anchor.AnchorHeight, dispatch.AggregatorCommitteeSize)
	if anchor.AggregatorIndex != primaryIdx && !(anchor.AggregatorIndex == backupIdx && backupEligible) {
		return fmt.Errorf("aggregator %d not authorized at height %d", anchor.AggregatorIndex, anchor.AnchorHeight)
	}
	if c.slotAnchored[anchor.Slot] {
		return fmt.Errorf("slot %d already anchored", anchor.Slot)
	}

	expectedRoot, _, err := dispatch.BuildGlobalMicrobatchMST2D(anchor.ShardHeaders)
	if err != nil {
		return fmt.Errorf("build expected global mst2d: %w", err)
	}
	if anchor.GlobalMSTRoot != expectedRoot {
		return fmt.Errorf("global MST2D root mismatch: got %+v, want %+v", anchor.GlobalMSTRoot, expectedRoot)
	}

	for _, sh := range anchor.ShardHeaders {
		pub, ok := c.nexusKeys.LookupNexusPubKey(sh.NexusAddr20)
		if !ok {
			return ErrUnknownNexusShard
		}
		sd := sh.SigningDigest(c.chainID)
		if err := dispatch.VerifyDigestSignature(pub, sd[:], sh.NexusSig[:]); err != nil {
			return err
		}
		cur := c.cursors[sh.NexusAddr20]
		if sh.MBSeq <= cur.LastAnchoredMBSeq {
			continue // idempotent dedup if escape hatch landed concurrently
		}
		if err := sh.ValidateContinuity(cur.LastAnchoredMBSeq, cur.LastChainAcc); err != nil {
			return err
		}
		c.cursors[sh.NexusAddr20] = ShardChainCursor{
			LastAnchoredMBSeq: sh.MBSeq,
			LastChainAcc:      sh.ChainAcc,
		}
	}

	c.slotAnchored[anchor.Slot] = true
	c.globalTxs = append(c.globalTxs, anchor)
	return nil
}

func (c *simulatedL5Chain) QueryShardAnchorState(_ context.Context, nexusAddr20 [20]byte) (uint64, [32]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := c.cursors[nexusAddr20]
	return cur.LastAnchoredMBSeq, cur.LastChainAcc, nil
}

func (c *simulatedL5Chain) SubmitShardEscapeHatchBundle(_ context.Context, bundle microbatch.ShardMicrobatchRangeBundle) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	cur := c.cursors[bundle.NexusAddr20]
	applied, finalAcc, err := dispatch.ValidateShardEscapeHatchBundle(
		c.chainID,
		bundle.NexusPubCompressed,
		cur.LastAnchoredMBSeq,
		cur.LastChainAcc,
		bundle.Headers,
	)
	if err != nil {
		return err
	}
	if len(applied) > 0 {
		c.cursors[bundle.NexusAddr20] = ShardChainCursor{
			LastAnchoredMBSeq: applied[len(applied)-1].MBSeq,
			LastChainAcc:      finalAcc,
		}
	}
	c.escapeTxs = append(c.escapeTxs, bundle)
	return nil
}

func TestM5RotatingAggregatorBackupTakeoverAnd6BlockEscapeHatch(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	ctx := context.Background()

	nexusReg := NewStaticNexusRegistry()
	nexusAPriv := testPriv(1)
	nexusAAddr := testOperatorAddr(t, 1)
	nexusBPriv := testPriv(2)
	nexusBAddr := testOperatorAddr(t, 2)

	var aggPrivs [5]*secp256k1.PrivateKey
	var aggPubs [5][]byte
	var aggAddrs [5]string
	for i := 0; i < 5; i++ {
		aggPrivs[i] = testPriv(byte(20 + i))
		aggPubs[i] = aggPrivs[i].PubKey().SerializeCompressed()
		aggAddrs[i] = testOperatorAddr(t, byte(20+i))
	}

	chain := newSimulatedL5Chain(chainID, nexusReg, aggPubs)

	// Spin up all M=5 L4 Rotating Aggregators using direct in-process MulticastPeer while
	// verifying that every HTTP /v1/aggregator/* endpoint is hard-disabled (503 adr0047_sublease_disabled).
	var aggServices [5]*Service
	var aggServers [5]*httptest.Server
	peers := make([]microbatch.MulticastPeer, 5)
	for i := 0; i < 5; i++ {
		svc, err := NewService(Config{
			ChainID:         chainID,
			CommitteeSize:   5,
			SelfIndex:       i,
			OperatorAddress: aggAddrs[i],
			PrivKey:         aggPrivs[i],
			NexusKeys:       nexusReg,
			ChainBridge:     chain,
		})
		if err != nil {
			t.Fatal(err)
		}
		aggServices[i] = svc
		srv := httptest.NewServer(svc.Handler())
		t.Cleanup(srv.Close)
		aggServers[i] = srv
		peers[i] = svc

		for _, path := range []string{microbatch.RouteAggregatorMicrobatch, "/v1/aggregator/status"} {
			resp, hErr := http.Post(srv.URL+path, "application/octet-stream", bytes.NewReader(make([]byte, 220)))
			if hErr != nil {
				t.Fatal(hErr)
			}
			var errOut map[string]string
			if decErr := json.NewDecoder(resp.Body).Decode(&errOut); decErr != nil {
				t.Fatal(decErr)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusServiceUnavailable || errOut["error"] != DisabledErrorCode {
				t.Fatalf("HTTP POST %s status=%d out=%v, want 503 %s", path, resp.StatusCode, errOut, DisabledErrorCode)
			}
		}
	}

	prodA, err := microbatch.NewProducer(microbatch.ProducerConfig{
		ChainID:       chainID,
		NexusOperator: nexusAAddr,
		NexusPrivKey:  nexusAPriv,
		Peers:         peers,
		ChainBridge:   chain,
	})
	if err != nil {
		t.Fatal(err)
	}
	prodB, err := microbatch.NewProducer(microbatch.ProducerConfig{
		ChainID:       chainID,
		NexusOperator: nexusBAddr,
		NexusPrivKey:  nexusBPriv,
		Peers:         peers,
		ChainBridge:   chain,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nexusReg.Register(nexusAAddr, prodA.NexusPubKeyCompressed()); err != nil {
		t.Fatal(err)
	}
	if _, err := nexusReg.Register(nexusBAddr, prodB.NexusPubKeyCompressed()); err != nil {
		t.Fatal(err)
	}

	// =========================================================================
	// Phase 1: Normal 0.5 TPS Global Aggregation at height=4 (slot=1 => primary=1, backup=2)
	// =========================================================================
	prodA.EnqueueLeaf(dispatch.MSTLeaf2D{PayloadHash: sha256.Sum256([]byte("a-seg-1")), FeeMicro: 1500, AuditWorkTokens: 256})
	prodB.EnqueueLeaf(dispatch.MSTLeaf2D{PayloadHash: sha256.Sum256([]byte("b-seg-1")), FeeMicro: 2500, AuditWorkTokens: 512})

	stA1, delivA, err := prodA.SealAndMulticast(ctx, 4, 1_700_000_002_000)
	if err != nil || stA1 == nil || delivA != 5 {
		t.Fatalf("prodA multicast failed: deliv=%d err=%v", delivA, err)
	}
	if len(stA1.Wire220) != 220 {
		t.Fatalf("expected 220-byte compact header, got %d", len(stA1.Wire220))
	}
	_, delivB, err := prodB.SealAndMulticast(ctx, 4, 1_700_000_002_000)
	if err != nil || delivB != 5 {
		t.Fatalf("prodB multicast failed: deliv=%d err=%v", delivB, err)
	}

	// All 5 aggregators observe block height 4..7 (one full 4-block / 2s slot):
	// strictly 1 GlobalMicrobatchAnchor transaction must hit L5 (0.5 TPS)!
	for h := uint64(4); h <= 7; h++ {
		for i := 0; i < 5; i++ {
			if _, err := aggServices[i].OnBlock(ctx, h); err != nil {
				t.Fatalf("height %d agg %d: %v", h, i, err)
			}
		}
	}
	chain.mu.Lock()
	if len(chain.globalTxs) != 1 || chain.globalTxs[0].AggregatorIndex != 1 || chain.globalTxs[0].IsBackupTakeover {
		t.Fatalf("expected exactly 1 primary global anchor by agg-1 in slot 1, got %+v", chain.globalTxs)
	}
	if chain.globalTxs[0].GlobalMSTRoot.FeeMicro != 4000 || chain.globalTxs[0].GlobalMSTRoot.AuditWorkTokens != 768 {
		t.Fatalf("global 2D MST sum conservation failed: %+v", chain.globalTxs[0].GlobalMSTRoot)
	}
	chain.mu.Unlock()

	// =========================================================================
	// Phase 2: Primary Aggregator CRASH at height=8 (slot=2 => primary=2, backup=3)
	// Primary #2 misses 2 blocks (heights 8 and 9); Backup #3 MUST take over seamlessly at height 10 (~1.0s)!
	// =========================================================================
	prodA.EnqueueLeaf(dispatch.MSTLeaf2D{PayloadHash: sha256.Sum256([]byte("a-seg-2")), FeeMicro: 900, AuditWorkTokens: 256})
	if _, _, err := prodA.SealAndMulticast(ctx, 8, 1_700_000_004_000); err != nil {
		t.Fatal(err)
	}

	// Heights 8 and 9: Primary #2 is crashed (skipped); Backup #3 must wait 2 blocks before takeover!
	for _, h := range []uint64{8, 9} {
		for i := 0; i < 5; i++ {
			if i == 2 {
				continue // simulate Primary #2 crash!
			}
			anchor, err := aggServices[i].OnBlock(ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			if anchor != nil {
				t.Fatalf("premature backup takeover at height %d by agg-%d", h, i)
			}
		}
	}

	// Height 10 (2 missed blocks = ~1.0s): Backup #3 becomes eligible and takes over automatically!
	var takeoverAnchor *GlobalMicrobatchAnchor
	for i := 0; i < 5; i++ {
		if i == 2 {
			continue // Primary #2 still crashed
		}
		anchor, err := aggServices[i].OnBlock(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		if anchor != nil {
			takeoverAnchor = anchor
		}
	}
	if takeoverAnchor == nil || takeoverAnchor.AggregatorIndex != 3 || !takeoverAnchor.IsBackupTakeover {
		t.Fatalf("expected Backup #3 seamless takeover at height 10, got %+v", takeoverAnchor)
	}
	seqA, _, _ := chain.QueryShardAnchorState(ctx, prodA.NexusAddr20())
	if seqA != 2 {
		t.Fatalf("expected shard A mb_seq=2 anchored via backup #3, got %d", seqA)
	}

	// =========================================================================
	// Phase 3: 6-block (~3.0s) Censorship triggers 4-batch Direct-Shard Escape Hatch + Idempotent Overlap!
	// =========================================================================
	// Cut off multicast peers (simulating all 5 aggregators censoring Shard A) and seal 5 local batches (mb_seq 3..7).
	prodA.SetPeers(nil)
	var sealed3 dispatch.ShardMicrobatchHeader
	for idx := 0; idx < 5; idx++ {
		prodA.EnqueueLeaf(dispatch.MSTLeaf2D{
			PayloadHash:     sha256.Sum256([]byte(fmt.Sprintf("censored-%d", idx))),
			FeeMicro:        100,
			AuditWorkTokens: 128,
		})
		st, _, sErr := prodA.SealAndMulticast(ctx, uint64(20+idx), uint64(1_700_000_010_000+idx*2000))
		if sErr != nil {
			t.Fatal(sErr)
		}
		if idx == 0 {
			sealed3 = st.Header // mb_seq = 3, CreatedHeight = 20
		}
	}

	// Unilateral timeout expiry MUST be forbidden while chain block timestamps progress normally (<= 20s)!
	if _, expErr := prodA.TryExpireOnChainHalt(1_700_000_010_000, 1_700_000_030_000); !errors.Is(expErr, microbatch.ErrChainHealthyCannotExpire) {
		t.Fatalf("expected ErrChainHealthyCannotExpire at 20.000s block delta, got %v", expErr)
	}

	// At height 25 (25 < 20 + 6), 6-block escape hatch threshold has NOT elapsed yet.
	if b, err := prodA.EvaluateEscapeHatch(ctx, 25); err != nil || b != nil {
		t.Fatalf("escape hatch fired before 6 blocks: bundle=%+v err=%v", b, err)
	}

	// At height 26 (20 + 6 blocks = 3.0s!), EvaluateEscapeHatch MUST pack max 4 consecutive batches (mb_seq 3..6)!
	bundle1, err := prodA.EvaluateEscapeHatch(ctx, 26)
	if err != nil || bundle1 == nil {
		t.Fatalf("expected 4-batch escape hatch bundle at height 26, got bundle=%v err=%v", bundle1, err)
	}
	if len(bundle1.Headers) != 4 || bundle1.StartMBSeq != 3 || bundle1.EndMBSeq != 6 {
		t.Fatalf("expected 4-batch bundle [3..6], got start=%d end=%d len=%d", bundle1.StartMBSeq, bundle1.EndMBSeq, len(bundle1.Headers))
	}

	// Verify idempotent overlap: replaying an overlapping bundle [3, 4] after 3..6 is already on chain succeeds with 0 error!
	overlapBundle := *bundle1
	overlapBundle.Headers = []dispatch.ShardMicrobatchHeader{sealed3, bundle1.Headers[1]}
	if err := chain.SubmitShardEscapeHatchBundle(ctx, overlapBundle); err != nil {
		t.Fatalf("idempotent overlapping escape-hatch bundle rejected: %v", err)
	}

	// Remaining 5th batch (mb_seq = 7, CreatedHeight = 24) anchors via escape hatch at height 30 (24 + 6)!
	bundle2, err := prodA.EvaluateEscapeHatch(ctx, 30)
	if err != nil || bundle2 == nil || bundle2.StartMBSeq != 7 || bundle2.EndMBSeq != 7 {
		t.Fatalf("expected final batch mb_seq=7 escape hatch at height 30, got %+v err=%v", bundle2, err)
	}
	seqAFinal, _, _ := chain.QueryShardAnchorState(ctx, prodA.NexusAddr20())
	if seqAFinal != 7 {
		t.Fatalf("expected shard A mb_seq=7 confirmed on chain, got %d", seqAFinal)
	}

	// =========================================================================
	// Phase 4: True Chain Halt (> 20s consensus stall) permits zero-fault EXPIRED_CHAIN_HALT refund
	// =========================================================================
	prodA.EnqueueLeaf(dispatch.MSTLeaf2D{PayloadHash: sha256.Sum256([]byte("during-halt")), FeeMicro: 500, AuditWorkTokens: 256})
	if _, _, err := prodA.SealAndMulticast(ctx, 40, 1_700_000_050_000); err != nil {
		t.Fatal(err)
	}
	refunds, err := prodA.TryExpireOnChainHalt(1_700_000_050_000, 1_700_000_070_001) // 20.001s > 20s!
	if err != nil || len(refunds) != 1 {
		t.Fatalf("expected 1 EXPIRED_CHAIN_HALT refund on >20s chain halt, got %+v err=%v", refunds, err)
	}
	if refunds[0].Status != "EXPIRED_CHAIN_HALT" || refunds[0].CustomerChargeMicro != 0 || refunds[0].VoucherDeltaMicro != 0 || refunds[0].WorkerSlashBps != 0 {
		t.Fatalf("expected bidirectional zero-loss refund, got %+v", refunds[0])
	}
}

func TestGlobalMicrobatchMST2DRootUsesToGlobalMSTLeafChainAccParity(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	ctx := context.Background()

	nexusReg := NewStaticNexusRegistry()
	nexusAPriv := testPriv(51)
	nexusAAddr := testOperatorAddr(t, 51)
	nexusBPriv := testPriv(52)
	nexusBAddr := testOperatorAddr(t, 52)

	var aggPubs [5][]byte
	aggPriv0 := testPriv(70)
	aggPubs[0] = aggPriv0.PubKey().SerializeCompressed()
	aggAddr0 := testOperatorAddr(t, 70)

	chain := newSimulatedL5Chain(chainID, nexusReg, aggPubs)
	svc, err := NewService(Config{
		ChainID:          chainID,
		CommitteeSize:    5,
		SelfIndex:        0,
		OperatorAddress:  aggAddr0,
		PubKeyCompressed: aggPubs[0],
		SignDigestFn: func(d [32]byte) ([]byte, error) {
			return dispatch.SignDigest(aggPriv0, d), nil
		},
		NexusKeys:   nexusReg,
		ChainBridge: chain,
	})
	if err != nil {
		t.Fatal(err)
	}

	peers := []microbatch.MulticastPeer{svc}
	prodA, err := microbatch.NewProducer(microbatch.ProducerConfig{
		ChainID:       chainID,
		NexusOperator: nexusAAddr,
		NexusPrivKey:  nexusAPriv,
		Peers:         peers,
	})
	if err != nil {
		t.Fatal(err)
	}
	prodB, err := microbatch.NewProducer(microbatch.ProducerConfig{
		ChainID:       chainID,
		NexusOperator: nexusBAddr,
		NexusPrivKey:  nexusBPriv,
		Peers:         peers,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nexusReg.Register(nexusAAddr, prodA.NexusPubKeyCompressed()); err != nil {
		t.Fatal(err)
	}
	if _, err := nexusReg.Register(nexusBAddr, prodB.NexusPubKeyCompressed()); err != nil {
		t.Fatal(err)
	}

	prodA.EnqueueLeaf(dispatch.MSTLeaf2D{PayloadHash: sha256.Sum256([]byte("leaf-a")), FeeMicro: 1200, AuditWorkTokens: 256})
	prodB.EnqueueLeaf(dispatch.MSTLeaf2D{PayloadHash: sha256.Sum256([]byte("leaf-b")), FeeMicro: 3400, AuditWorkTokens: 512})
	stA, _, err := prodA.SealAndMulticast(ctx, 1, 1_700_000_000_000)
	if err != nil {
		t.Fatal(err)
	}
	stB, _, err := prodB.SealAndMulticast(ctx, 1, 1_700_000_000_000)
	if err != nil {
		t.Fatal(err)
	}

	// Height 0 -> slot 0 -> primary leader = (0/4) mod 5 = 0.
	anchor, err := svc.OnBlock(ctx, 0)
	if err != nil || anchor == nil {
		t.Fatalf("OnBlock failed: anchor=%v err=%v", anchor, err)
	}

	// Must match dispatch.BuildGlobalMicrobatchMST2D byte-for-byte regardless of input shard order.
	wantRoot, wantSorted, err := dispatch.BuildGlobalMicrobatchMST2D([]dispatch.ShardMicrobatchHeader{stB.Header, stA.Header})
	if err != nil {
		t.Fatal(err)
	}
	if anchor.GlobalMSTRoot != wantRoot {
		t.Fatalf("GlobalMSTRoot = %+v, want %+v", anchor.GlobalMSTRoot, wantRoot)
	}
	for i, sh := range wantSorted {
		leaf := sh.ToGlobalMSTLeaf()
		if leaf.PayloadHash != sh.ChainAcc {
			t.Fatalf("ToGlobalMSTLeaf PayloadHash = %x, want ChainAcc %x", leaf.PayloadHash, sh.ChainAcc)
		}
		proof, pErr := dispatch.ProveMST2D(dispatch.DomainGlobalMicrobatchV1, []dispatch.MSTLeaf2D{
			wantSorted[0].ToGlobalMSTLeaf(),
			wantSorted[1].ToGlobalMSTLeaf(),
		}, uint64(i))
		if pErr != nil {
			t.Fatal(pErr)
		}
		if ok, _ := dispatch.VerifyMST2DProof(dispatch.DomainGlobalMicrobatchV1, anchor.GlobalMSTRoot, leaf, uint64(i), 2, proof); !ok {
			t.Fatalf("global MST2D inclusion proof failed for shard %d", i)
		}
	}

	// Explicitly verify it differs from the retired SigningDigest leaf payload hash.
	retiredRoot, _ := dispatch.BuildMST2D(dispatch.DomainGlobalMicrobatchV1, []dispatch.MSTLeaf2D{
		{PayloadHash: wantSorted[0].SigningDigest(chainID), FeeMicro: wantSorted[0].MSTRoot.FeeMicro, AuditWorkTokens: wantSorted[0].MSTRoot.AuditWorkTokens},
		{PayloadHash: wantSorted[1].SigningDigest(chainID), FeeMicro: wantSorted[1].MSTRoot.FeeMicro, AuditWorkTokens: wantSorted[1].MSTRoot.AuditWorkTokens},
	})
	if anchor.GlobalMSTRoot.Hash == retiredRoot.Hash {
		t.Fatal("GlobalMSTRoot unexpectedly matched retired SigningDigest payload hash")
	}
}
