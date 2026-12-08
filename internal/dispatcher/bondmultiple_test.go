package dispatcher

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/TrueOpen/nexus/internal/opsmetrics"
)

// fixedBondMultiple answers the bond multiple question from a table of bonds in force.
type fixedBondMultiple struct {
	multiple uint64
	bonds    map[string]uint64
	unknown  map[string]bool
	values   []uint64
}

func (f *fixedBondMultiple) BelowMultiple(_ context.Context, operator string, value uint64) (bool, bool, uint64, uint64) {
	f.values = append(f.values, value)
	if f.unknown[operator] {
		return false, false, 0, 0
	}
	if f.multiple == 0 {
		return false, true, 0, 0
	}
	required := f.multiple * value
	return f.bonds[operator] < required, true, f.bonds[operator], required
}

// A member whose bond in force is below worker_bond_order_value_multiple times the order's value
// gets a ticket that times out unsent and the walk goes on to a member bonded enough: the chain
// would refuse its record. The order's value is the exact one (worker_max + verify_max); the skip
// is no reject of the Worker and holds no quota. The rule applies under stakeless admission too.
func TestMemberBelowTheBondMultipleIsSkippedUnsent(t *testing.T) {
	for _, stakeless := range []bool{false, true} {
		e, _ := quotaEnv(t)
		e.d.cfg.Quota = nil
		if stakeless {
			e.drawer.epoch.StakelessAdmission = true
		}
		// W 1000 at 1 per W plus a 10% verify share: order value 1100, required 440,000 at 400.
		multiple := &fixedBondMultiple{multiple: 400, bonds: map[string]uint64{op7: 439_999, op1: 440_000, op3: 1 << 40}}
		e.d.cfg.BondMultiple = multiple
		s := e.session(0xaa, 0)
		e.dispatch(e.order(s, 0, 1)) // drawn op7, op1, op3
		operator, _, _ := e.lastOffer()
		if operator != op1 {
			t.Fatalf("stakeless %v: offered to %s, want op1 (op7 is below 400 x 1100, op1 exactly at it)", stakeless, operator)
		}
		if len(multiple.values) == 0 || multiple.values[0] != 1100 {
			t.Fatalf("order values asked = %v, want 1100", multiple.values)
		}
		if got := skips(e); !reflect.DeepEqual(got, map[string]uint64{opsmetrics.SkipWorkerBondMultiple: 1}) {
			t.Fatalf("skips = %v, want one worker_bond_order_multiple", got)
		}
		if w := e.metrics.Snapshot().Workers[op7]; w.Unsent != 1 || w.Received != 0 || w.Rejected != 0 {
			t.Fatalf("outcomes of the member below the multiple = %+v, want one unsent ticket only", w)
		}
		e.reject()
		e.reject() // op3 rejects; the walk ends
		failed := e.observer.snapshot().failed
		if len(failed) != 1 || !strings.Contains(failed[0].Error(), "with a bond below the order's value multiple") {
			t.Fatalf("failure = %v, want the skip named", failed)
		}
	}
}

// With the rule off nobody is skipped for it.
func TestBondMultipleOffSkipsNobody(t *testing.T) {
	e, _ := quotaEnv(t)
	e.d.cfg.Quota = nil
	e.d.cfg.BondMultiple = &fixedBondMultiple{multiple: 0}
	e.dispatch(e.order(e.session(0xaa, 0), 0, 1))
	if operator, _, _ := e.lastOffer(); operator != op7 {
		t.Fatalf("rule off: offered to %s", operator)
	}
}

// The rule fails closed. Without the Profile's verify ratio the order's value is not exact: the
// multiple is checked against the largest value the chain can derive (a verify share equal to the
// Worker share, at most max_fee): 2000 here, where the exact value is 1100. A member whose bond
// or the rule cannot be read gets no ticket and the skip says so.
func TestBondMultipleUnknownFailsClosed(t *testing.T) {
	e, _ := quotaEnv(t)
	e.d.cfg.Quota, e.d.cfg.Pricing = nil, nil
	// op7 covers 400 x 1100 but not 400 x 2000; op1 cannot be read; op3 covers 400 x 2000.
	m := &fixedBondMultiple{multiple: 400, bonds: map[string]uint64{op7: 440_000, op3: 800_000}, unknown: map[string]bool{op1: true}}
	e.d.cfg.BondMultiple = m
	e.dispatch(e.order(e.session(0xaa, 0), 0, 1))
	if operator, _, _ := e.lastOffer(); operator != op3 {
		t.Fatalf("value not exact: offered to %s, want op3", operator)
	}
	if len(m.values) == 0 || m.values[0] != 2000 {
		t.Fatalf("order values asked = %v, want the bound 2000", m.values)
	}
	want := map[string]uint64{opsmetrics.SkipWorkerBondMultiple: 1, opsmetrics.SkipWorkerBondUnknown: 1}
	if got := skips(e); !reflect.DeepEqual(got, want) {
		t.Fatalf("skips = %v, want %v", got, want)
	}
}
