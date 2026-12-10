package microbatch

import (
	"context"
	"crypto/sha256"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"github.com/cosmos/btcutil/bech32"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

type memPeer struct {
	id       string
	received atomic.Uint64
}

func (m *memPeer) ID() string { return m.id }

func (m *memPeer) SendCompact220(_ context.Context, wire220 [dispatch.ShardMicrobatchWireBytes]byte) error {
	if _, err := dispatch.UnmarshalShardMicrobatchCompact220(wire220[:]); err != nil {
		return err
	}
	m.received.Add(1)
	return nil
}

func TestMicrobatchProducerConcurrentEnqueueAnd2sTickerRace(t *testing.T) {
	rawKey := sha256.Sum256([]byte("mb-race-key"))
	priv := secp256k1.PrivKeyFromBytes(rawKey[:])
	addrHash := sha256.Sum256([]byte("mb-race-addr"))
	conv, err := bech32.ConvertBits(addrHash[:20], 8, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	nexusAddr, err := bech32.Encode("trueopen", conv)
	if err != nil {
		t.Fatal(err)
	}

	peers := make([]MulticastPeer, 5)
	memPeers := make([]*memPeer, 5)
	for i := 0; i < 5; i++ {
		mp := &memPeer{id: fmt.Sprintf("peer-%d", i)}
		memPeers[i] = mp
		peers[i] = mp
	}

	var height atomic.Uint64
	height.Store(100)

	prod, err := NewProducer(ProducerConfig{
		ChainID:           "trueopen-devnet-1",
		NexusOperator:     nexusAddr,
		NexusPrivKey:      priv,
		MulticastInterval: 15 * time.Millisecond,
		Peers:             peers,
		CurrentHeightFn:   func() uint64 { return height.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	prod.Start()

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				prod.EnqueueLeaf(dispatch.MSTLeaf2D{
					PayloadHash:     sha256.Sum256([]byte(fmt.Sprintf("%d-%d", gid, i))),
					FeeMicro:        10,
					AuditWorkTokens: 256,
				})
				if i%10 == 0 {
					time.Sleep(3 * time.Millisecond)
				}
			}
		}(g)
	}
	wg.Wait()
	time.Sleep(40 * time.Millisecond)
	prod.Stop()

	// Drain any trailing leaves after Stop.
	_, _, err = prod.SealAndMulticast(context.Background(), height.Load(), uint64(time.Now().UnixMilli()))
	if err != nil {
		t.Fatal(err)
	}

	lastSeq, unanchored, _ := prod.Stats()
	if lastSeq == 0 || int(lastSeq) != unanchored {
		t.Fatalf("gap in mb_seq: lastSeq=%d unanchored=%d", lastSeq, unanchored)
	}
	for i, mp := range memPeers {
		if mp.received.Load() != lastSeq {
			t.Fatalf("peer %d received %d frames, want %d", i, mp.received.Load(), lastSeq)
		}
	}
}
