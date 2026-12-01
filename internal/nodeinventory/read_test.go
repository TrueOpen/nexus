package nodeinventory

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/handraise"
	"github.com/TrueOpen/nexus/internal/hash32text"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

type fakeStreams map[string]time.Time

func (f fakeStreams) ConnectedSince(operator string) (time.Time, bool) {
	since, ok := f[operator]
	return since, ok
}

type fakeHandraises map[string]handraise.LastStanding

func (f fakeHandraises) LastStanding(operator string) (handraise.LastStanding, bool) {
	last, ok := f[operator]
	return last, ok
}

// stored registers n operators (address bytes 0x01.., key byte 2) and stores one report each,
// returning them in address order.
func (e *env) stored(n int) []operator {
	e.t.Helper()
	ops := make([]operator, n)
	for i := range ops {
		ops[i] = newOperator(e.t, e.chain, bytes.Repeat([]byte{byte(i + 1)}, 20), 2, 5)
		if _, err := e.svc.Report(context.Background(), ops[i].report(e.t, 1)); err != nil {
			e.t.Fatal(err)
		}
	}
	sortOperators(ops)
	return ops
}

func sortOperators(ops []operator) {
	for i := range ops {
		for j := i + 1; j < len(ops); j++ {
			if ops[j].address < ops[i].address {
				ops[i], ops[j] = ops[j], ops[i]
			}
		}
	}
}

func TestListPagesInOperatorOrder(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	ops := e.stored(5)
	first, err := e.svc.List(ctx, 2, "", false)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	page := first
	for {
		if page.GetBuilderHeight() != testTip {
			t.Fatalf("builder_height = %d", page.GetBuilderHeight())
		}
		for _, entry := range page.GetEntries() {
			got = append(got, entry.GetReport().GetOperatorAddress())
		}
		if page.GetNextPageToken() == "" {
			break
		}
		if page, err = e.svc.List(ctx, 2, page.GetNextPageToken(), false); err != nil {
			t.Fatal(err)
		}
	}
	if len(got) != len(ops) {
		t.Fatalf("listed %v", got)
	}
	for i, op := range ops {
		if got[i] != op.address {
			t.Fatalf("listed %v, want address order", got)
		}
	}
	if len(first.GetEntries()) != 2 {
		t.Fatalf("first page has %d entries", len(first.GetEntries()))
	}
	all, err := e.svc.List(ctx, 0, "", false)
	if err != nil || len(all.GetEntries()) != 5 || all.GetNextPageToken() != "" {
		t.Fatalf("default page = %d entries, token %q, %v", len(all.GetEntries()), all.GetNextPageToken(), err)
	}
	exact, err := e.svc.List(ctx, 5, "", false)
	if err != nil || exact.GetNextPageToken() != "" {
		t.Fatalf("exact page token %q, %v", exact.GetNextPageToken(), err)
	}
	for _, bad := range []struct {
		size  uint32
		token string
	}{{MaxPageSize + 1, ""}, {1, "!!"}, {1, base64.RawURLEncoding.EncodeToString(nil) + "="}} {
		if _, err := e.svc.List(ctx, bad.size, bad.token, false); !errors.Is(err, ErrMalformed) {
			t.Fatalf("List(%d, %q) = %v, want ErrMalformed", bad.size, bad.token, err)
		}
	}
	if _, err := e.svc.List(ctx, MaxPageSize, "", false); err != nil {
		t.Fatal(err)
	}
}

func TestListSkipsExpiredUnlessAsked(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	ops := e.stored(2)
	e.chain.set(func(c *fakeChain) { c.height = testTip + 600 })
	if got, err := e.svc.List(ctx, 0, "", false); err != nil || len(got.GetEntries()) != 0 {
		t.Fatalf("expired listed: %v, %v", got, err)
	}
	got, err := e.svc.List(ctx, 0, "", true)
	if err != nil || len(got.GetEntries()) != 2 {
		t.Fatalf("include_expired = %v, %v", got, err)
	}
	if one, err := e.svc.Get(ctx, ops[0].address); err != nil || one.GetEntry() == nil {
		t.Fatalf("Get of an expired report = %v, %v", one, err)
	}
}

func TestGetAnswersTheStoredEntry(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	op := newOperator(t, e.chain, bytes.Repeat([]byte{0x21}, 20), 2, 5)
	report := op.report(t, 1)
	ack, err := e.svc.Report(ctx, report)
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.Get(ctx, op.address)
	if err != nil {
		t.Fatal(err)
	}
	entry := got.GetEntry()
	if !proto.Equal(entry.GetReport(), report) || entry.GetReportDigest() != hash32text.Encode(ack.Digest[:]) ||
		entry.GetReceivedUnixMs() != uint64(e.clock.Now().UnixMilli()) || got.GetBuilderHeight() != testTip ||
		entry.GetKeyStatus() != nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_CURRENT {
		t.Fatalf("entry = %v", got)
	}
	other := newOperator(t, e.chain, bytes.Repeat([]byte{0x22}, 20), 2, 5)
	if _, err := e.svc.Get(ctx, other.address); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get without a report = %v, want ErrNotFound", err)
	}
	for _, bad := range []string{"", "trueopen1xyz", "TRUEOPEN1" + op.address[len("trueopen1"):]} {
		if _, err := e.svc.Get(ctx, bad); !errors.Is(err, ErrMalformed) {
			t.Fatalf("Get(%q) = %v, want ErrMalformed", bad, err)
		}
	}
	e.chain.set(func(c *fakeChain) { c.heightErr = errors.New("node down") })
	if _, err := e.svc.Get(ctx, op.address); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Get without the chain height = %v, want ErrUnavailable", err)
	}
}

// key_status reads the report's nonce against the current binding: the same nonce is CURRENT
// while ACTIVE and REVOKED once revoked, an older one STALE_NONCE, and a failed read UNSPECIFIED.
func TestKeyStatus(t *testing.T) {
	ctx := context.Background()
	status := func(e *env, op operator) nexusv1.NodeInventoryKeyStatus {
		t.Helper()
		got, err := e.svc.Get(ctx, op.address)
		if err != nil {
			t.Fatal(err)
		}
		return got.GetEntry().GetKeyStatus()
	}
	for _, tc := range []struct {
		name string
		edit func(*env, operator)
		want nexusv1.NodeInventoryKeyStatus
	}{
		{"current", func(*env, operator) {}, nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_CURRENT},
		{"rotated", func(e *env, op operator) {
			op.nonce++
			op.register(e.chain, servicekey.StatusActive)
		}, nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_STALE_NONCE},
		{"revoked", func(e *env, op operator) { op.register(e.chain, servicekey.StatusRevoked) },
			nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_REVOKED},
		{"no binding", func(e *env, op operator) { e.chain.set(func(c *fakeChain) { delete(c.keys, op.address) }) },
			nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_UNSPECIFIED},
		{"chain read fails", func(e *env, _ operator) { e.chain.set(func(c *fakeChain) { c.keyErr = errors.New("node down") }) },
			nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_UNSPECIFIED},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			op := e.stored(1)[0]
			tc.edit(e, op)
			if got := status(e, op); got != tc.want {
				t.Fatalf("key_status = %v, want %v", got, tc.want)
			}
		})
	}
}

// key_status bindings are cached for KeyStatusTTL; one request reads at most
// MaxChainQueriesPerRead of them and answers UNSPECIFIED beyond, and concurrent requests share
// one read per operator.
func TestKeyStatusReadsAreBounded(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.cfg.MaxChainQueriesPerRead = 2
	e.svc = e.open()
	e.stored(5)
	_, before := e.chain.reads()
	page, err := e.svc.List(ctx, 0, "", false)
	if err != nil {
		t.Fatal(err)
	}
	counts := map[nexusv1.NodeInventoryKeyStatus]int{}
	for _, entry := range page.GetEntries() {
		counts[entry.GetKeyStatus()]++
	}
	if counts[nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_CURRENT] != 2 ||
		counts[nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_UNSPECIFIED] != 3 {
		t.Fatalf("key statuses = %v", counts)
	}
	if _, after := e.chain.reads(); after-before != 2 {
		t.Fatalf("key reads = %d, want 2", after-before)
	}
	// Cached bindings cost nothing, so each later request resolves two more.
	for range 2 {
		if _, err := e.svc.List(ctx, 0, "", false); err != nil {
			t.Fatal(err)
		}
	}
	page, _ = e.svc.List(ctx, 0, "", false)
	for _, entry := range page.GetEntries() {
		if entry.GetKeyStatus() != nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_CURRENT {
			t.Fatalf("key status after warming = %v", entry.GetKeyStatus())
		}
	}
	_, warmed := e.chain.reads()
	if warmed-before != 5 {
		t.Fatalf("key reads after warming = %d, want 5", warmed-before)
	}
	if _, err := e.svc.List(ctx, 0, "", false); err != nil {
		t.Fatal(err)
	}
	if _, again := e.chain.reads(); again != warmed {
		t.Fatal("cached bindings read again within the TTL")
	}
	e.clock.advance(30 * time.Second)
	if _, err := e.svc.List(ctx, 0, "", false); err != nil {
		t.Fatal(err)
	}
	if _, expired := e.chain.reads(); expired-warmed != 2 {
		t.Fatalf("key reads after the TTL = %d, want 2", expired-warmed)
	}
}

func TestKeyStatusReadsAreSharedBetweenRequests(t *testing.T) {
	e := newEnv(t)
	op := e.stored(1)[0]
	gate := make(chan struct{})
	_, before := e.chain.reads()
	e.chain.set(func(c *fakeChain) { c.keyGate = gate })
	const requests = 8
	var wg sync.WaitGroup
	statuses := make([]nexusv1.NodeInventoryKeyStatus, requests)
	for i := range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := e.svc.Get(context.Background(), op.address)
			if err == nil {
				statuses[i] = got.GetEntry().GetKeyStatus()
			}
		}()
	}
	for {
		if _, keys := e.chain.reads(); keys > before {
			break
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	close(gate)
	wg.Wait()
	if _, after := e.chain.reads(); after-before != 1 {
		t.Fatalf("key reads = %d for %d concurrent requests, want 1", after-before, requests)
	}
	for _, status := range statuses {
		if status != nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_CURRENT {
			t.Fatalf("statuses = %v", statuses)
		}
	}
}

// builder_view is this Builder's observation: the open stream and since when, and the last
// verified standing handraise. Without direct dispatch (no handraise registry) the handraise part
// stays zero.
func TestBuilderView(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	op := newOperator(t, e.chain, bytes.Repeat([]byte{0x31}, 20), 2, 5)
	since := time.UnixMilli(1_799_000_000_000)
	last := handraise.LastStanding{
		ReceivedAt:    time.UnixMilli(1_799_500_000_000),
		Profiles:      []*taskv1.DispatchProfileV1{{ModelId: bytes.Repeat([]byte{9}, 32), ProfileVersion: 1}},
		FreeSlotCount: 3,
	}
	e.deps.Streams = fakeStreams{op.address: since}
	e.deps.Handraises = fakeHandraises{op.address: last}
	e.svc = e.open()
	if _, err := e.svc.Report(ctx, op.report(t, 1)); err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.Get(ctx, op.address)
	if err != nil {
		t.Fatal(err)
	}
	want := &nexusv1.BuilderNodeViewV1{
		StreamConnected: true, StreamConnectedSinceUnixMs: uint64(since.UnixMilli()),
		LastStandingHandraiseUnixMs: uint64(last.ReceivedAt.UnixMilli()), LastHandraiseProfiles: last.Profiles, LastFreeSlotCount: 3,
	}
	if !proto.Equal(got.GetEntry().GetBuilderView(), want) {
		t.Fatalf("builder view = %v", got.GetEntry().GetBuilderView())
	}

	e.deps.Streams, e.deps.Handraises = fakeStreams{}, nil
	e.svc = e.open()
	got, err = e.svc.Get(ctx, op.address)
	if err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(got.GetEntry().GetBuilderView(), &nexusv1.BuilderNodeViewV1{}) {
		t.Fatalf("builder view of a disconnected node without direct dispatch = %v", got.GetEntry().GetBuilderView())
	}
}

// Pruning deletes reports that expired more than the retention ago and reports of operators the
// chain no longer holds; a failed chain read keeps the report.
func TestPrune(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	ops := e.stored(3)
	gone, old, kept := ops[0], ops[1], ops[2]
	e.chain.set(func(c *fakeChain) { delete(c.nodes, gone.address) })
	if dropped, err := e.svc.Prune(ctx); err != nil || dropped != 1 {
		t.Fatalf("Prune = %d, %v", dropped, err)
	}
	if _, err := e.svc.Get(ctx, gone.address); !errors.Is(err, ErrNotFound) {
		t.Fatalf("report of a deregistered operator kept: %v", err)
	}
	if _, ok := e.store.Get(kv.NSNodeInventory, testChainID+"|"+gone.address); ok {
		t.Fatal("deleted report still stored")
	}

	// Expired but received less than the retention ago: kept.
	e.chain.set(func(c *fakeChain) { c.height = testTip + 600 })
	e.clock.advance(e.cfg.Retention - time.Second)
	if dropped, err := e.svc.Prune(ctx); err != nil || dropped != 0 {
		t.Fatalf("Prune before the retention = %d, %v", dropped, err)
	}
	// A newer report of kept is received now and stays unexpired.
	kept.nonce++
	kept.register(e.chain, servicekey.StatusActive)
	r := kept.unsigned(2)
	r.IssuedHeight, r.ExpiryHeight = testTip+600, testTip+1200
	if _, err := e.svc.Report(ctx, sign(t, kept.key, r)); err != nil {
		t.Fatal(err)
	}
	e.clock.advance(time.Second)
	if dropped, err := e.svc.Prune(ctx); err != nil || dropped != 1 {
		t.Fatalf("Prune after the retention = %d, %v", dropped, err)
	}
	if _, err := e.svc.Get(ctx, old.address); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired report kept past the retention: %v", err)
	}
	if _, err := e.svc.Get(ctx, kept.address); err != nil {
		t.Fatalf("current report pruned: %v", err)
	}

	e.chain.set(func(c *fakeChain) { c.nodeErr = errors.New("node down") })
	if dropped, err := e.svc.Prune(ctx); !errors.Is(err, ErrUnavailable) || dropped != 0 {
		t.Fatalf("Prune without the chain = %d, %v", dropped, err)
	}
	if e.svc.Stored() != 1 {
		t.Fatalf("stored = %d", e.svc.Stored())
	}
	e.svc = e.open()
	if e.svc.Stored() != 1 {
		t.Fatalf("stored after restart = %d", e.svc.Stored())
	}
}

// Stop cancels a pruning pass waiting on a slow chain instead of waiting for its timeout.
func TestStopCancelsAPruningPass(t *testing.T) {
	e := newEnv(t)
	e.stored(1)
	before, _ := e.chain.reads()
	e.chain.set(func(c *fakeChain) { c.nodeGate = make(chan struct{}) })
	e.svc.pruneEvery = 10 * time.Millisecond
	if err := e.svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	for {
		if nodes, _ := e.chain.reads(); nodes > before {
			break
		}
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.svc.Stop(ctx); err != nil {
		t.Fatalf("Stop during a pruning pass = %v", err)
	}
	if e.svc.Stored() != 1 {
		t.Fatal("a cancelled pass dropped a report")
	}
}

func TestStartStop(t *testing.T) {
	e := newEnv(t)
	if err := e.svc.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// key_status follows key events at once, however long its cache keeps bindings: after a rotation
// the old report is STALE_NONCE and a report under the new nonce CURRENT, and after a revocation
// the report is REVOKED. The events go first to the shared service key cache and then to the
// node inventory, as the Builder delivers them.
func TestKeyStatusFollowsKeyEvents(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.cfg.KeyStatusTTL = 10 * time.Minute
	keys := servicekey.NewCache(e.chain, time.Minute)
	e.deps.Keys = keys
	e.svc = e.open()
	observe := func(code string, typed chaincli.TypedEvent) {
		ev := chaincli.ChainEvent{Type: chaincli.EventHubOperational, EventCode: code, Typed: typed}
		keys.ObserveEvent(ev)
		e.svc.ObserveEvent(ev)
	}
	op := newOperator(t, e.chain, bytes.Repeat([]byte{0x41}, 20), 2, 5)
	if _, err := e.svc.Report(ctx, op.report(t, 1)); err != nil {
		t.Fatal(err)
	}
	status := func(stage string, want nexusv1.NodeInventoryKeyStatus) {
		t.Helper()
		got, err := e.svc.Get(ctx, op.address)
		if err != nil {
			t.Fatal(err)
		}
		if got.GetEntry().GetKeyStatus() != want {
			t.Fatalf("%s: key_status = %v, want %v", stage, got.GetEntry().GetKeyStatus(), want)
		}
	}
	status("reported", nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_CURRENT)

	rotated := op
	rotated.nonce++
	rotated.register(e.chain, servicekey.StatusActive)
	observe("SERVICE_KEY_ROTATED", chaincli.ServiceKeyRotated{Operator: op.address})
	status("rotated", nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_STALE_NONCE)

	e.clock.advance(time.Minute)
	if _, err := e.svc.Report(ctx, rotated.report(t, 2)); err != nil {
		t.Fatal(err)
	}
	status("re-signed", nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_CURRENT)

	rotated.register(e.chain, servicekey.StatusRevoked)
	observe("SERVICE_KEY_REVOKED", chaincli.ServiceKeyRevoked{Operator: op.address})
	status("revoked", nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_REVOKED)

	// An event without a readable operator drops every cached binding.
	rotated.register(e.chain, servicekey.StatusActive)
	observe("SERVICE_KEY_ROTATED", nil)
	status("unreadable event", nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_CURRENT)
}

// Accepting a report drops the operator's cached binding, so a report under a nonce newer than the
// cached one shows CURRENT at once instead of UNSPECIFIED until the cache expires, even when no key
// event arrived.
func TestKeyStatusAfterANewerReportWithoutAnEvent(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	e.cfg.KeyStatusTTL = 10 * time.Minute
	e.svc = e.open()
	op := newOperator(t, e.chain, bytes.Repeat([]byte{0x42}, 20), 2, 5)
	if _, err := e.svc.Report(ctx, op.report(t, 1)); err != nil {
		t.Fatal(err)
	}
	if got, err := e.svc.Get(ctx, op.address); err != nil ||
		got.GetEntry().GetKeyStatus() != nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_CURRENT {
		t.Fatalf("first report = %v, %v", got, err)
	}
	op.nonce++
	op.register(e.chain, servicekey.StatusActive)
	e.clock.advance(time.Minute)
	if _, err := e.svc.Report(ctx, op.report(t, 2)); err != nil {
		t.Fatal(err)
	}
	if got, err := e.svc.Get(ctx, op.address); err != nil ||
		got.GetEntry().GetKeyStatus() != nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_CURRENT {
		t.Fatalf("report under the new nonce = %v, %v", got, err)
	}
}
