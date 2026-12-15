package auditmat

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

func TestChainPanelAuthorizesSeatsAndTheReferenceStage(t *testing.T) {
	task := bytes.Repeat([]byte{7}, 32)
	view := &taskv1.V1AuditMaterialViewV1{TaskId: task, AuditKnown: true, Sampled: true,
		Panel: &taskv1.V1PanelAssignmentState{TaskId: task, PrimaryVerifiers: []string{"v1", "v2", "v3"},
			SeatOccupants: []string{"v1", "sub", ""}, BackupIndependentVerifiers: []string{"sub", "idle"}},
		ReferenceVerifiers: []string{"ref1", "ref2"}}
	chain := &fakeChain{views: map[string]*taskv1.V1AuditMaterialViewV1{hex.EncodeToString(task): view}}
	p := ChainPanel{Chain: chain}
	ctx := context.Background()
	may := func(who string) bool {
		ok, err := p.MayDownload(ctx, task, who, 1)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	for who, want := range map[string]bool{
		"v1": true, "sub": true, // seat occupants, the activated substitute included
		"v2":   false, // drawn but missed: no longer holds a seat
		"idle": false, // a substitute that was not activated
		"ref1": false, // a reference Verifier outside the reference stage
		"":     false, "stranger": false,
	} {
		if got := may(who); got != want {
			t.Fatalf("%q: may download %v, want %v", who, got, want)
		}
	}
	if stage, _ := p.InReferenceStage(ctx, task); stage {
		t.Fatal("reference stage reported while the panel is open")
	}
	view.Panel.AwaitingReferenceArb = true
	if !may("ref1") || !may("ref2") || may("ref3") || !may("v1") {
		t.Fatal("reference stage: only seat occupants and the registered reference Verifiers may download")
	}
	if stage, _ := p.InReferenceStage(ctx, task); !stage {
		t.Fatal("reference stage not reported")
	}
}

// No panel, another task's panel, or a failed query: no download, and the
// reference stage is reported open so that nothing is ruled against the Worker.
// A failed query refuses with ErrPanelUnknown (package B: the refusal is this
// Task Builder's, so a report that follows it is never ruled false).
func TestChainPanelFailsClosed(t *testing.T) {
	task := bytes.Repeat([]byte{8}, 32)
	cases := map[string]*fakeChain{
		"no view":  {views: map[string]*taskv1.V1AuditMaterialViewV1{}},
		"no panel": {views: map[string]*taskv1.V1AuditMaterialViewV1{hex.EncodeToString(task): {TaskId: task}}},
		"other task's panel": {views: map[string]*taskv1.V1AuditMaterialViewV1{hex.EncodeToString(task): {TaskId: task,
			Panel: &taskv1.V1PanelAssignmentState{TaskId: bytes.Repeat([]byte{9}, 32), SeatOccupants: []string{"v1"}}}}},
		"query error": {viewErr: errors.New("unavailable")},
	}
	for name, chain := range cases {
		for _, p := range []ChainPanel{{Chain: chain}, NewEventPanel(chain, 0, nil)} {
			ok, err := p.MayDownload(context.Background(), task, "v1", 1)
			if ok || (name == "query error") != errors.Is(err, ErrPanelUnknown) {
				t.Fatalf("%s: may download %v %v", name, ok, err)
			}
			if stage, err := p.InReferenceStage(context.Background(), task); !stage || err != nil {
				t.Fatalf("%s: reference stage %v %v", name, stage, err)
			}
		}
	}
}

// Package B (第 6 项): the event-driven cache serves a positive answer
// without a query; every refusal is checked against the chain; an
// invalidating event, the TTL and a conclusion drop an entry; a query that
// began before an event never overwrites what the event said.
func TestEventPanelCachesSeatsAndQueriesEveryRefusal(t *testing.T) {
	task := bytes.Repeat([]byte{6}, 32)
	view := &taskv1.V1AuditMaterialViewV1{TaskId: task, AuditKnown: true, Sampled: true,
		Panel:              &taskv1.V1PanelAssignmentState{TaskId: task, SeatOccupants: []string{"v1", "v2", "v3"}},
		ReferenceVerifiers: []string{"ref1"}}
	chain := &fakeChain{views: map[string]*taskv1.V1AuditMaterialViewV1{hex.EncodeToString(task): view}}
	now := time.Unix(1_765_700_000, 0)
	p := NewEventPanel(chain, 10*time.Second, func() time.Time { return now })
	ctx := context.Background()
	may := func(who string) bool {
		ok, err := p.MayDownload(ctx, task, who, 1)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	queries := func() uint64 { return p.CacheStats().Queries }

	// EventV1PanelAssigned fills the cache: the primaries download without a query.
	p.Assigned(task, []string{"v1", "v2", "v3"})
	if !may("v1") || !may("v3") || queries() != 0 {
		t.Fatalf("assigned seats not served from the cache (%d queries)", queries())
	}
	// A refusal is always the chain's answer.
	if may("stranger") || queries() != 1 {
		t.Fatalf("refusal not queried (%d queries)", queries())
	}
	// A substitute took v2's seat: until the event arrives the cache still
	// admits v2 (it held the material already), and the substitute is admitted
	// by the query fallback before any event.
	view.Panel.SeatOccupants = []string{"v1", "sub", "v3"}
	if !may("sub") {
		t.Fatal("an activated substitute was refused before its event arrived")
	}
	// The backup activation event invalidates; v2 is refused from then on.
	p.Invalidate(task)
	if may("v2") {
		t.Fatal("a vacated seat still downloads after the invalidating event")
	}
	// The reference stage: the event invalidates, the query names the
	// reference Verifiers, and they are then served from the cache.
	view.Panel.AwaitingReferenceArb = true
	p.Invalidate(task)
	if !may("ref1") {
		t.Fatal("reference Verifier refused in the reference stage")
	}
	before := queries()
	if !may("ref1") || queries() != before {
		t.Fatal("reference Verifier not served from the cache")
	}
	// The TTL ages an entry out.
	now = now.Add(11 * time.Second)
	if !may("ref1") || queries() != before+1 {
		t.Fatal("an aged entry was served without a query")
	}
	// The conclusion forgets the task; the chain no longer names a panel.
	view.Panel = nil
	p.Forget(task)
	if may("v1") || may("ref1") {
		t.Fatal("download admitted after the conclusion")
	}
	// The reference-stage question always reads the chain.
	if stage, _ := p.InReferenceStage(ctx, task); !stage {
		t.Fatal("no panel must read as the reference stage")
	}
}

// A query that began before an invalidating event does not store its
// (older) answer.
func TestEventPanelStaleQueryDoesNotOverwriteAnEvent(t *testing.T) {
	task := bytes.Repeat([]byte{5}, 32)
	key := hex.EncodeToString(task)
	p := NewEventPanel(&fakeChain{}, 0, nil)
	gen := p.cache.gen(key)
	p.Invalidate(task) // the event lands while the query is in flight
	p.cache.put(key, gen, &panelEntry{seats: []string{"old"}, at: time.Now()})
	if p.cache.allows(key, "old") {
		t.Fatal("a stale query overwrote the event")
	}
}

// The cache is bounded.
func TestEventPanelIsBounded(t *testing.T) {
	p := NewEventPanel(&fakeChain{}, 0, nil)
	for i := 0; i < DefaultPanelCacheEntries+10; i++ {
		id := make([]byte, 32)
		id[0], id[1], id[2] = byte(i), byte(i>>8), 1
		p.Assigned(id, []string{"v"})
	}
	if n := p.CacheStats().Entries; n > DefaultPanelCacheEntries {
		t.Fatalf("%d entries", n)
	}
}
