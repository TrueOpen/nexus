package handraise

import (
	"context"
	"errors"
	"testing"
	"time"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// rolePoolChain is poolChain that also answers service role locks.
type rolePoolChain struct {
	*poolChain
	roles map[string]hubv1.ServiceRoleLockV1
	err   error
	reads int
}

func (c *rolePoolChain) ServiceRoleLock(_ context.Context, operator string) (hubv1.ServiceRoleLockV1, error) {
	c.reads++
	if c.err != nil {
		return hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_UNSPECIFIED, c.err
	}
	return c.roles[operator], nil
}

// I3 item 4: a Verifier-locked operator (the chain refuses a dispatch record naming it) is no
// dispatch candidate: its handraise is not eligible, so no ticket is wasted on it and its
// NO_CAPACITY answers never eat an order's max_skips. A Worker-locked or unlocked operator is.
func TestI3VerifierLockedOperatorIsNoCandidate(t *testing.T) {
	inner := &poolChain{
		current: &hubv1.CandidatePoolSnapshotViewV1{Epoch: 3, SnapshotId: testSnapshot},
		views: map[string]*hubv1.CandidatePoolSnapshotMemberViewV1{
			"verifier/": {InPool: true, Slot: 1, SlotVersion: 1, WeightInputs: eligibleInputs()},
			"worker/":   {InPool: true, Slot: 2, SlotVersion: 1, WeightInputs: eligibleInputs()},
			"unlocked/": {InPool: true, Slot: 3, SlotVersion: 1, WeightInputs: eligibleInputs()},
		},
	}
	chain := &rolePoolChain{poolChain: inner, roles: map[string]hubv1.ServiceRoleLockV1{
		"verifier": hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_VERIFIER,
		"worker":   hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_WORKER,
	}}
	now := time.Unix(1_800_000_000, 0)
	pool := NewChainPool(chain)
	pool.now = func() time.Time { return now }
	member := func(op string, slot uint32) *taskv1.CandidateMemberRefV1 {
		return &taskv1.CandidateMemberRefV1{CandidatePoolSnapshotId: testSnapshot, Slot: slot, SlotVersion: 1, OperatorAddress: op}
	}
	if got, err := pool.IsEligibleMember(context.Background(), member("verifier", 1)); got || !errors.Is(err, ErrVerifierLocked) {
		t.Fatalf("Verifier-locked: eligible = %v, %v", got, err)
	}
	for _, op := range []struct {
		name string
		slot uint32
	}{{"worker", 2}, {"unlocked", 3}} {
		if got, err := pool.IsEligibleMember(context.Background(), member(op.name, op.slot)); !got || err != nil {
			t.Fatalf("%s: eligible = %v, %v", op.name, got, err)
		}
	}
	// The role is cached for roleLockTTL; a switch back to WORKER is seen after it.
	reads := chain.reads
	_, _ = pool.IsEligibleMember(context.Background(), member("verifier", 1))
	if chain.reads != reads {
		t.Fatal("role read again inside its TTL")
	}
	chain.roles["verifier"] = hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_WORKER
	now = now.Add(roleLockTTL)
	if got, err := pool.IsEligibleMember(context.Background(), member("verifier", 1)); !got || err != nil {
		t.Fatalf("switched back to WORKER: eligible = %v, %v", got, err)
	}
	// A failed read keeps the last role it knew, and admits an operator it never read.
	chain.roles["verifier"] = hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_VERIFIER
	now = now.Add(roleLockTTL)
	_, _ = pool.IsEligibleMember(context.Background(), member("verifier", 1))
	chain.err = errors.New("node down")
	now = now.Add(roleLockTTL)
	if got, err := pool.IsEligibleMember(context.Background(), member("verifier", 1)); got || !errors.Is(err, ErrVerifierLocked) {
		t.Fatalf("read failed, last known VERIFIER: eligible = %v, %v", got, err)
	}
	delete(pool.roles, "unlocked")
	if got, err := pool.IsEligibleMember(context.Background(), member("unlocked", 3)); !got || err != nil {
		t.Fatalf("read failed, never read: eligible = %v, %v", got, err)
	}
}
