package dispatchdraw

import (
	"context"
	"crypto/ed25519"
	"reflect"
	"testing"
)

// The pool of a new epoch is built before its first order, for profiles in use only, and the order
// drawn from it is the one a cold Drawer draws.
func TestWarmPoolsBuildsTheNextEpochsPool(t *testing.T) {
	ctx := context.Background()
	next, late := vectorEpoch, vectorEpoch
	next.Number, next.SnapshotID = vectorEpoch.Number+1, fill32(0x77)
	late.Number, late.SnapshotID = next.Number+warmEpochs+1, fill32(0x78)
	key := testKey(5)
	build := func() *Drawer {
		keys, err := NewVRFKeys([]ed25519.PrivateKey{key}, registryFor(map[uint64]ed25519.PrivateKey{1: key, next.Number: key}))
		if err != nil {
			t.Fatal(err)
		}
		d, err := NewDrawer(vectorChainID, &fakeEpochs{byHeight: map[uint64]Epoch{105: vectorEpoch, 205: next, 905: late}}, keys,
			NewPoolCache(vectorChainID, vectorPoolSource()))
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	d := build()
	if err := d.WarmPools(ctx, 205); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.CachedPool(next, vectorProfile); ok {
		t.Fatal("a pool was built for a profile no order used")
	}
	if _, err := d.Draw(ctx, fill32(0x5a), 7, 105, vectorProfile, 64); err != nil {
		t.Fatal(err)
	}
	if err := d.WarmPools(ctx, 205); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.CachedPool(next, vectorProfile); !ok {
		t.Fatal("the next epoch's pool was not built")
	}
	warm, err := d.Draw(ctx, fill32(0x5a), 8, 205, vectorProfile, 64)
	if err != nil {
		t.Fatal(err)
	}
	cold, err := build().Draw(ctx, fill32(0x5a), 8, 205, vectorProfile, 64)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(warm.Drawn, cold.Drawn) || warm.VRF.Output != cold.VRF.Output || warm.Epoch != cold.Epoch {
		t.Fatal("a pool built ahead changed the draw")
	}
	if err := d.WarmPools(ctx, 905); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.CachedPool(late, vectorProfile); ok || len(d.used) != 0 {
		t.Fatal("a profile without recent orders is still built ahead")
	}
	if err := d.WarmPools(ctx, 1); err != nil {
		t.Fatalf("with no profile in use the epoch is not read: %v", err)
	}
}
