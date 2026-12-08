package app

import (
	"context"
	"errors"
	"testing"
	"time"
)

// multipleChain is a floorChain that also serves worker_bond_order_value_multiple.
type multipleChain struct {
	*floorChain
	multiple      uint32
	multipleErr   error
	multipleReads int
}

func (c *multipleChain) QueryWorkerBondOrderValueMultiple(context.Context) (uint32, error) {
	c.multipleReads++
	return c.multiple, c.multipleErr
}

// The rule is the chain's: below when the bond in force < multiple x order value, the product
// taken without overflow. A multiple of 0 restricts nobody (known, without a bond read); an
// unreadable one is not known; a top-up counts from its effective epoch.
func TestWorkerBondMultipleFollowsTheChainRule(t *testing.T) {
	chain := &multipleChain{floorChain: &floorChain{epochLength: 100, bonds: map[string]bondRow{
		"low": bonded(39_999), "exact": bonded(40_000), "high": bonded(1 << 40),
		"topping": {active: 50_000, effective: 10_000, effectiveEpoch: 3},
	}}, multiple: 400}
	clock := &floorClock{t: time.Unix(1000, 0)}
	head := &floorHead{height: 250} // epoch 2
	f := newWorkerBondFloor(chain, nil, time.Second, clock.now, head.head)
	f.multiples = chain
	ctx := context.Background()

	for operator, want := range map[string]bool{"low": true, "exact": false, "high": false, "no-bond-row": true, "topping": true} {
		below, known, _, required := f.BelowMultiple(ctx, operator, 100)
		if !known || below != want || required != 40_000 {
			t.Fatalf("%s: below %v known %v required %d, want below %v at 40000", operator, below, known, required, want)
		}
	}
	head.height = 300 // epoch 3: the top-up is in force
	clock.t = clock.t.Add(2 * time.Second)
	if below, known, _, _ := f.BelowMultiple(ctx, "topping", 100); !known || below {
		t.Fatalf("after the top-up's epoch: below %v known %v", below, known)
	}
	if below, known, _, required := f.BelowMultiple(ctx, "high", ^uint64(0)); !known || !below || required != ^uint64(0) {
		t.Fatalf("overflowing product: below %v known %v required %d", below, known, required)
	}

	chain.multiple = 0
	clock.t = clock.t.Add(time.Minute)
	reads := chain.bondReads
	if below, known, _, _ := f.BelowMultiple(ctx, "low", 100); below || !known || chain.bondReads != reads {
		t.Fatalf("rule off: below %v known %v, bond reads %d", below, known, chain.bondReads-reads)
	}

	g := newWorkerBondFloor(chain, nil, time.Second, clock.now, head.head)
	g.multiples = &multipleChain{floorChain: chain.floorChain, multipleErr: errors.New("down")}
	if below, known, _, _ := g.BelowMultiple(ctx, "low", 100); below || known {
		t.Fatalf("unreadable multiple: below %v known %v", below, known)
	}
}
