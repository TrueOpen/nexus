package ingress

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/stagetiming"
)

// countingPanelParams is a chain whose panel params a test can change, counting the reads.
type countingPanelParams struct {
	mu     sync.Mutex
	params chaincli.AnchorPanelParams
	err    error
	reads  atomic.Int64
	gate   chan struct{} // when set, each read waits for it
}

func (c *countingPanelParams) QueryAnchorPanelParams(ctx context.Context) (chaincli.AnchorPanelParams, error) {
	c.reads.Add(1)
	if c.gate != nil {
		select {
		case <-c.gate:
		case <-ctx.Done():
			return chaincli.AnchorPanelParams{}, ctx.Err()
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.params, c.err
}

func (c *countingPanelParams) set(p chaincli.AnchorPanelParams, err error) {
	c.mu.Lock()
	c.params, c.err = p, err
	c.mu.Unlock()
}

// countingTimeouts serves the versions it holds and counts the reads.
type countingTimeouts struct {
	mu       sync.Mutex
	versions map[uint64][]chaincli.TimeoutBucketEntry
	reads    atomic.Int64
}

func (c *countingTimeouts) QueryTimeoutBucket(_ context.Context, bucketKey string, version, _ uint64) (chaincli.TimeoutBucketState, error) {
	c.reads.Add(1)
	c.mu.Lock()
	defer c.mu.Unlock()
	entries, ok := c.versions[version]
	if !ok || bucketKey != defaultTimeoutBucketKey {
		return chaincli.TimeoutBucketState{}, chaincli.ErrNotFound
	}
	return chaincli.TimeoutBucketState{BucketKey: bucketKey, Version: version, Entries: entries}, nil
}

func testPanelParams() chaincli.AnchorPanelParams {
	return chaincli.AnchorPanelParams{
		PanelSize: 3, PanelThreshold: 2, VoteWindowBlocks: 30, OpenWindowBlocks: 1800, ProofWindowBlocks: 1800,
		VerdictWindowBlocks: 7200, PublicationWindowBlocks: 100, LateWindowBlocks: 600, CandidateWindowDelayBlocks: 10,
		HandraiseWindowBlocks: 20, AssignmentDelayBlocks: 15, TaskTerminalSummaryRetentionBlocks: 60480,
		GenerationMaxOutputTokens: 100000,
	}
}

// newCachingTestChecker is an image checker whose panel params and timeout buckets come from the
// given counting fakes, through the caches NewDiffusionChecker sets up.
func newCachingTestChecker(t *testing.T, panel *countingPanelParams, timeouts *countingTimeouts) (*DiffusionChecker, []byte) {
	t.Helper()
	specs := []any{map[string]any{"width": 512, "height": 512, "steps": 20, "batch_cap": 1, "work_units": 20}}
	image := []sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION}
	base, modelID := newTestDiffusionChecker(t, "image", specs, image, testPanelParams(), nil)
	c := NewDiffusionChecker(base.profiles, panel, timeouts, base.loader)
	return c, modelID
}

func TestPanelParamsKeptAndRefreshedInBackground(t *testing.T) {
	panel := &countingPanelParams{params: testPanelParams()}
	timeouts := &countingTimeouts{versions: map[uint64][]chaincli.TimeoutBucketEntry{1: {{MaxWorkUnits: 100, TimeoutBlocks: 20}}}}
	c, modelID := newCachingTestChecker(t, panel, timeouts)
	now := time.Unix(1000, 0)
	var nowMu sync.Mutex
	c.panelCache.now = func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return now }
	advance := func(d time.Duration) { nowMu.Lock(); now = now.Add(d); nowMu.Unlock() }
	order := makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 20)

	// First order: one synchronous read of each, recorded as a chain stage.
	ctx, rec := stagetiming.With(context.Background())
	if ok, err := c.CheckHeader(ctx, order); err != nil || !ok {
		t.Fatalf("first CheckHeader = %v, %v", ok, err)
	}
	if panel.reads.Load() != 1 || timeouts.reads.Load() != 1 {
		t.Fatalf("first order read panel %d times, timeout bucket %d times; want 1 and 1", panel.reads.Load(), timeouts.reads.Load())
	}
	for _, stage := range []string{"diffusion_profile", "diffusion_registry", "chain_panel_params", "chain_timeout_bucket"} {
		if _, ok := rec.Total(stage); !ok {
			t.Fatalf("stage %s not recorded on the first order: %v", stage, rec.Attrs())
		}
	}

	// Second order within refreshAfter: no chain read at all, and no chain stage.
	advance(PanelParamsRefreshAfter / 2)
	ctx, rec = stagetiming.With(context.Background())
	if _, err := c.CheckHeader(ctx, order); err != nil {
		t.Fatal(err)
	}
	if panel.reads.Load() != 1 || timeouts.reads.Load() != 1 {
		t.Fatalf("kept facts were read again: panel %d, timeout bucket %d", panel.reads.Load(), timeouts.reads.Load())
	}
	for _, stage := range []string{"chain_panel_params", "chain_timeout_bucket"} {
		if _, ok := rec.Total(stage); ok {
			t.Fatalf("stage %s recorded although the fact was kept", stage)
		}
	}

	// Past refreshAfter: the order is answered from the kept params at once, and a background read
	// brings the chain's new params (a governance change) for the next order.
	tighter := testPanelParams()
	tighter.GenerationMaxOutputTokens = 10 // below this order's W = 20
	panel.set(tighter, nil)
	advance(PanelParamsRefreshAfter)
	if _, err := c.CheckHeader(context.Background(), order); err != nil {
		t.Fatalf("order judged on kept params within maxAge: %v", err)
	}
	waitForCache(t, func() bool { return panel.reads.Load() == 2 })
	waitForCache(t, func() bool {
		c.panelCache.mu.Lock()
		defer c.panelCache.mu.Unlock()
		return !c.panelCache.refreshing && c.panelCache.value.GenerationMaxOutputTokens == 10
	})
	if _, err := c.CheckHeader(context.Background(), order); err == nil || !strings.Contains(err.Error(), "max_output_tokens") {
		t.Fatalf("after the refresh the new governance params must apply, got %v", err)
	}
}

func TestPanelParamsNeverOlderThanMaxAge(t *testing.T) {
	panel := &countingPanelParams{params: testPanelParams()}
	timeouts := &countingTimeouts{versions: map[uint64][]chaincli.TimeoutBucketEntry{1: {{MaxWorkUnits: 100, TimeoutBlocks: 20}}}}
	c, modelID := newCachingTestChecker(t, panel, timeouts)
	now := time.Unix(1000, 0)
	c.panelCache.now = func() time.Time { return now }
	order := makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 20)
	if _, err := c.CheckHeader(context.Background(), order); err != nil {
		t.Fatal(err)
	}
	// The chain stops answering and the kept params age past maxAge: the order reads
	// synchronously and fails Unavailable, exactly as without the cache.
	panel.set(chaincli.AnchorPanelParams{}, errors.New("node down"))
	now = now.Add(PanelParamsMaxAge)
	_, err := c.CheckHeader(context.Background(), order)
	if err == nil || !strings.Contains(err.Error(), "query anchor panel params") {
		t.Fatalf("params older than maxAge were used, or the failure was not reported: %v", err)
	}
	if panel.reads.Load() != 2 {
		t.Fatalf("panel reads = %d, want 2 (one per order)", panel.reads.Load())
	}
}

func TestPanelParamsOrderDoesNotWaitForBackgroundRead(t *testing.T) {
	panel := &countingPanelParams{params: testPanelParams()}
	c, modelID := newCachingTestChecker(t, panel, &countingTimeouts{versions: map[uint64][]chaincli.TimeoutBucketEntry{1: {{MaxWorkUnits: 100, TimeoutBlocks: 20}}}})
	now := time.Unix(1000, 0)
	var nowMu sync.Mutex
	c.panelCache.now = func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return now }
	order := makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 20)
	if _, err := c.CheckHeader(context.Background(), order); err != nil {
		t.Fatal(err)
	}
	// The chain now hangs. Orders past refreshAfter start one background read and return.
	panel.gate = make(chan struct{})
	defer close(panel.gate)
	nowMu.Lock()
	now = now.Add(PanelParamsRefreshAfter + time.Second)
	nowMu.Unlock()
	start := time.Now()
	for i := 0; i < 5; i++ {
		if _, err := c.CheckHeader(context.Background(), order); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("orders waited %v for a hanging background read", d)
	}
	waitForCache(t, func() bool { return panel.reads.Load() == 2 }) // exactly one background read in flight
	time.Sleep(20 * time.Millisecond)
	if got := panel.reads.Load(); got != 2 {
		t.Fatalf("%d panel reads, want one background read for five orders", got)
	}
}

func TestTimeoutBucketVersionKeptButNotFoundIsNot(t *testing.T) {
	timeouts := &countingTimeouts{versions: map[uint64][]chaincli.TimeoutBucketEntry{}}
	c, modelID := newCachingTestChecker(t, &countingPanelParams{params: testPanelParams()}, timeouts)
	order := makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 20)
	if _, err := c.CheckHeader(context.Background(), order); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing version: %v", err)
	}
	// The version appears on chain (a new governance version): the next order finds it.
	timeouts.mu.Lock()
	timeouts.versions[1] = []chaincli.TimeoutBucketEntry{{MaxWorkUnits: 100, TimeoutBlocks: 20}}
	timeouts.mu.Unlock()
	for i := 0; i < 3; i++ {
		if _, err := c.CheckHeader(context.Background(), order); err != nil {
			t.Fatalf("order %d: %v", i, err)
		}
	}
	if got := timeouts.reads.Load(); got != 2 {
		t.Fatalf("timeout bucket reads = %d, want 2 (the miss, then one read of the found version)", got)
	}
	// Version 0 (the moving current pointer) is never kept.
	tc := newTimeoutBucketCache(timeouts)
	timeouts.versions[0] = []chaincli.TimeoutBucketEntry{{MaxWorkUnits: 1, TimeoutBlocks: 1}}
	for i := 0; i < 2; i++ {
		if _, err := tc.get(context.Background(), defaultTimeoutBucketKey, 0); err != nil {
			t.Fatal(err)
		}
	}
	if got := timeouts.reads.Load(); got != 4 {
		t.Fatalf("version 0 was kept: reads = %d, want 4", got)
	}
}

func TestDiffusionRunWarmKeepsParamsFresh(t *testing.T) {
	panel := &countingPanelParams{params: testPanelParams()}
	c, modelID := newCachingTestChecker(t, panel, &countingTimeouts{versions: map[uint64][]chaincli.TimeoutBucketEntry{1: {{MaxWorkUnits: 100, TimeoutBlocks: 20}}}})
	c.panelCache.refreshAfter = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = c.RunWarm(ctx) }()
	waitForCache(t, func() bool { return panel.reads.Load() >= 1 })
	order := makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 20)
	rctx, rec := stagetiming.With(context.Background())
	if _, err := c.CheckHeader(rctx, order); err != nil {
		t.Fatal(err)
	}
	if _, ok := rec.Total("chain_panel_params"); ok {
		t.Fatal("the order read panel params although the warm loop holds them")
	}
	// A governance change reaches orders within about one warm interval.
	tighter := testPanelParams()
	tighter.GenerationMaxOutputTokens = 10
	panel.set(tighter, nil)
	waitForCache(t, func() bool {
		_, err := c.CheckHeader(context.Background(), order)
		return err != nil && strings.Contains(err.Error(), "max_output_tokens")
	})
	cancel()
	<-done
	// A checker without a panel querier has nothing to warm.
	if err := (&DiffusionChecker{}).RunWarm(context.Background()); err != nil {
		t.Fatal(err)
	}
	var nilChecker *DiffusionChecker
	if err := nilChecker.RunWarm(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func waitForCache(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached within 5 s")
		}
		time.Sleep(2 * time.Millisecond)
	}
}
