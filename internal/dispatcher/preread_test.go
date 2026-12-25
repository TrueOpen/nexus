package dispatcher

import (
	"context"
	"reflect"
	"testing"

	"github.com/TrueOpen/nexus/internal/opsmetrics"
)

type prereadMark struct{}

// markedFloor records whether the bond check ran inside the reads started for its candidate.
type markedFloor struct {
	*fixedBondFloor
	marked map[string]bool
}

func (f *markedFloor) BelowFloor(ctx context.Context, operator string, model []byte, version uint32) (bool, bool, uint64, uint64) {
	f.marked[operator] = ctx.Value(prereadMark{}) == operator && ctx.Err() == nil
	return f.fixedBondFloor.BelowFloor(ctx, operator, model, version)
}

// The reads of a candidate start before its checks and end with them, whether it is refused or
// offered the order; a member refused before any chain read starts none. The skip reasons are
// those of the checks.
func TestPrereadCoversTheChecksOfEachCandidate(t *testing.T) {
	e, src := quotaEnv(t)
	floor := &markedFloor{&fixedBondFloor{floor: 1000, bonds: map[string]uint64{op7: 5000, op1: 999, op3: 5000}}, map[string]bool{}}
	e.d.cfg.BondFloor = floor
	for _, op := range []string{op7, op1, op3} {
		src.facts[op] = enforcedQuota(5000)
	}
	e.keys.pendCortex(op7, 1)
	var started []string
	var reads []context.Context
	e.d.cfg.Preread = func(ctx context.Context, r OfferReads) (context.Context, func()) {
		if len(r.ModelID) == 0 || r.Stakeless {
			t.Errorf("preread of %+v", r)
		}
		started = append(started, r.Operator)
		ctx, cancel := context.WithCancel(context.WithValue(ctx, prereadMark{}, r.Operator))
		reads = append(reads, ctx)
		return ctx, cancel
	}
	s := e.session(0xaa, 0)
	e.dispatch(e.order(s, 0, 1)) // drawn op7 (rotation pending), op1 (below the floor), op3
	if operator, _, _ := e.lastOffer(); operator != op3 {
		t.Fatalf("offered to %s, want op3", operator)
	}
	if want := []string{op7, op1, op3}; !reflect.DeepEqual(started, want) {
		t.Fatalf("reads started for %v, want %v", started, want)
	}
	for i, ctx := range reads {
		if ctx.Err() == nil {
			t.Fatalf("the reads of %s go on after its checks", started[i])
		}
	}
	if want := map[string]bool{op1: true, op3: true}; !reflect.DeepEqual(floor.marked, want) {
		t.Fatalf("bond checks inside the reads = %v, want %v", floor.marked, want)
	}
	if got, want := skips(e), map[string]uint64{opsmetrics.SkipRotationPending: 1, opsmetrics.SkipWorkerBondFloor: 1}; !reflect.DeepEqual(got, want) {
		t.Fatalf("skips = %v, want %v", got, want)
	}
}

// A member that is not connected is skipped without a chain read.
func TestUnreachableMemberStartsNoReads(t *testing.T) {
	e, src := quotaEnv(t)
	src.facts[op1] = enforcedQuota(5000)
	e.streams.disconnected[op7] = true
	var started []string
	e.d.cfg.Preread = func(ctx context.Context, r OfferReads) (context.Context, func()) {
		started = append(started, r.Operator)
		return ctx, func() {}
	}
	s := e.session(0xaa, 0)
	e.dispatch(e.order(s, 0, 1))
	if !reflect.DeepEqual(started, []string{op1}) {
		t.Fatalf("reads started for %v, want op1 only", started)
	}
}
