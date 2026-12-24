package taskdata

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/chaincli"
)

// recheckPolicy is a policy with a 10 minute recheck, a settable clock and no jitter.
func recheckPolicy(t *testing.T, cleanup CleanupAuthority) (*RecoveryPolicy, *time.Time) {
	t.Helper()
	fx := newAuthorizerFixture(t)
	policy, err := NewRecoveryPolicy(fx.authority, cleanup, fx.authorizer, recoveryOrderState{accepted: true})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	policy.SetCleanupRecheck(10 * time.Minute)
	policy.now = func() time.Time { return now }
	policy.jitter = func(d time.Duration) time.Duration { return d }
	return policy, &now
}

func mustRetain(t *testing.T, policy *RecoveryPolicy, metadata Metadata, height uint64) RetentionDecision {
	t.Helper()
	decision, err := policy.Retention(context.Background(), metadata, height)
	if err != nil {
		t.Fatal(err)
	}
	return decision
}

func TestCleanupNotScheduledIsNotAskedAgainBeforeTheRecheck(t *testing.T) {
	cleanup := &fakeCleanup{status: chaincli.EvidenceCleanupNotScheduled}
	policy, now := recheckPolicy(t, cleanup)
	output := readyMetadata(ObjectKindOutput)
	for height := uint64(150); height < 160; height++ {
		if d := mustRetain(t, policy, output, height); d.Delete || d.RetainUntilHeight != output.RetainUntilHeight {
			t.Fatalf("decision at %d = %+v, want kept with its lease", height, d)
		}
		*now = now.Add(59 * time.Second)
	}
	if cleanup.calls != 1 {
		t.Fatalf("%d cleanup queries within the recheck interval, want 1", cleanup.calls)
	}

	// The chain has started since; the object goes at the first sweep past the recheck.
	cleanup.status = chaincli.EvidenceCleanupRunning
	if d := mustRetain(t, policy, output, 160); d.Delete || cleanup.calls != 1 {
		t.Fatalf("before the recheck: %+v after %d queries", d, cleanup.calls)
	}
	*now = now.Add(10 * time.Second)
	if d := mustRetain(t, policy, output, 161); !d.Delete || cleanup.calls != 2 {
		t.Fatalf("at the recheck: %+v after %d queries, want a delete on a fresh answer", d, cleanup.calls)
	}
	// A started cleanup is not remembered: every deletion is decided on its own read.
	if d := mustRetain(t, policy, readyMetadata(ObjectKindInput), 162); !d.Delete || cleanup.calls != 3 {
		t.Fatalf("second object: %+v after %d queries", d, cleanup.calls)
	}
}

func TestCleanupErrorsAreNotRemembered(t *testing.T) {
	for _, failure := range []error{errors.New("node offline"), chaincli.ErrNotFound} {
		cleanup := &fakeCleanup{err: failure}
		policy, _ := recheckPolicy(t, cleanup)
		for i := 0; i < 2; i++ {
			if _, err := policy.Retention(context.Background(), readyMetadata(ObjectKindOutput), 150); !errors.Is(err, ErrAuthorityUnavailable) {
				t.Fatalf("%v: decision error = %v", failure, err)
			}
		}
		if cleanup.calls != 2 || len(policy.cleanupPending) != 0 {
			t.Fatalf("%v: %d queries, %d remembered", failure, cleanup.calls, len(policy.cleanupPending))
		}
	}
}

func TestCleanupRecheckTimesAreSpread(t *testing.T) {
	const interval = 10 * time.Minute
	minute := map[int]int{}
	for i := 0; i < 5000; i++ {
		d := recheckJitter(interval)
		if d < interval/2 || d > interval {
			t.Fatalf("recheck after %s, want within [%s, %s]", d, interval/2, interval)
		}
		minute[int(d/time.Minute)]++
	}
	for m, n := range minute {
		if n > 1500 {
			t.Fatalf("%d of 5000 rechecks fall in minute %d", n, m)
		}
	}
	if d := recheckJitter(1); d < 0 || d > 1 {
		t.Fatalf("recheck of 1ns = %s", d)
	}
}

// The sweep drops the remembered answer with the task's last object, not before.
func TestSweepForgetsTasksWithoutObjects(t *testing.T) {
	store, _, _ := newTestStore(t, testStoreConfig())
	key := readyInput(t, store, []byte("abcdefgh"))
	cleanup := &fakeCleanup{status: chaincli.EvidenceCleanupNotScheduled}
	policy, now := recheckPolicy(t, cleanup)

	sweep := func(height uint64) {
		t.Helper()
		if err := store.Sweep(context.Background(), height, policy); err != nil {
			t.Fatal(err)
		}
	}
	sweep(150)
	sweep(151)
	if _, ok := policy.cleanupPending[key.TaskID]; !ok || cleanup.calls != 1 {
		t.Fatalf("held task: remembered %t after %d queries, want true after 1", ok, cleanup.calls)
	}
	policy.cleanupPending["gone"] = cleanupPending{recheckAt: now.Add(time.Hour)}
	sweep(152)
	if _, ok := policy.cleanupPending["gone"]; ok {
		t.Fatal("a task without objects is still remembered")
	}

	*now = now.Add(11 * time.Minute)
	cleanup.status = chaincli.EvidenceCleanupCompacted
	sweep(153)
	if metadata, err := store.Metadata(context.Background(), key); err != nil || metadata.RetentionStatus != RetentionDeleted {
		t.Fatalf("metadata after cleanup = %+v, %v; want deleted", metadata, err)
	}
	if len(policy.cleanupPending) != 0 {
		t.Fatalf("remembered after deletion: %v", policy.cleanupPending)
	}
}

// The sweep log says how much of a sweep was spent waiting for the chain.
func TestCleanupQueriesAreCounted(t *testing.T) {
	cleanup := &fakeCleanup{status: chaincli.EvidenceCleanupNotScheduled}
	policy, _ := recheckPolicy(t, cleanup)
	mustRetain(t, policy, readyMetadata(ObjectKindOutput), 150)
	mustRetain(t, policy, readyMetadata(ObjectKindOutput), 151) // remembered, not asked
	if s := policy.TakeCleanupQueryStats(); s.Count != 1 || s.Longest > s.Total {
		t.Fatalf("stats after one query = %+v", s)
	}
	if s := policy.TakeCleanupQueryStats(); s != (CleanupQueryStats{}) {
		t.Fatalf("stats were not reset: %+v", s)
	}
}
