package v1events

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/kv"
)

const testChainID = "trueopen-v1events-test"

// sdkTypedEvent renders msg the way the Cosmos SDK's EmitTypedEvent does: the
// event type is the full proto name, one attribute per field, keyed by the
// proto field name, valued by the field's JSON fragment (defaults emitted).
func sdkTypedEvent(t testing.TB, msg proto.Message, extra ...rawAttribute) cometEvent {
	t.Helper()
	raw, err := protojson.MarshalOptions{UseProtoNames: true, EmitUnpopulated: true}.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	ev := cometEvent{Type: string(proto.MessageName(msg))}
	for k, v := range fields {
		ev.Attributes = append(ev.Attributes, rawAttribute{Key: k, Value: string(v)})
	}
	ev.Attributes = append(ev.Attributes, extra...)
	return ev
}

type fakeTx struct {
	code   uint32
	events []cometEvent
}

type fakeBlock struct {
	txs      []fakeTx
	finalize []cometEvent
}

// fakeChain serves /status and /block_results like a CometBFT 0.38 RPC. tip
// is the last height whose results are stored; like a real node, /status
// already reports tip+1, whose results are not there yet (500 "could not find
// results").
type fakeChain struct {
	mu      sync.Mutex
	chainID string
	tip     uint64
	// latestReads counts /block_results requests of the reported latest height.
	latestReads atomic.Int64
	blocks      map[uint64]fakeBlock
	// failHeight answers 500 for that height once per entry in failures.
	failHeight uint64
	failures   int
	reads      atomic.Int64
	// noHeader makes the node one that does not serve /header.
	noHeader bool
	statuses atomic.Int64
}

func newFakeChain() *fakeChain {
	return &fakeChain{chainID: testChainID, blocks: map[uint64]fakeBlock{}}
}

func (f *fakeChain) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/header":
		if f.noHeader {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"result":{"header":{"chain_id":%q,"height":"%d"}}}`, f.chainID, f.tip+1)
	case "/status":
		f.statuses.Add(1)
		fmt.Fprintf(w, `{"result":{"node_info":{"network":%q},"sync_info":{"latest_block_height":"%d"}}}`, f.chainID, f.tip+1)
	case "/block_results":
		h, _ := strconv.ParseUint(r.URL.Query().Get("height"), 10, 64)
		if h == f.tip+1 {
			f.latestReads.Add(1)
			http.Error(w, `{"jsonrpc":"2.0","id":-1,"error":{"code":-32603,"message":"Internal error","data":"could not find results for height"}}`, http.StatusInternalServerError)
			return
		}
		if h == 0 || h > f.tip {
			http.Error(w, `{"error":"height not available"}`, http.StatusInternalServerError)
			return
		}
		if h == f.failHeight && f.failures > 0 {
			f.failures--
			http.Error(w, `{"error":"transient"}`, http.StatusServiceUnavailable)
			return
		}
		f.reads.Add(1)
		b := f.blocks[h]
		type txr struct {
			Code   uint32       `json:"code"`
			Events []cometEvent `json:"events"`
		}
		res := struct {
			Height              string       `json:"height"`
			TxsResults          []txr        `json:"txs_results"`
			FinalizeBlockEvents []cometEvent `json:"finalize_block_events"`
		}{Height: strconv.FormatUint(h, 10), FinalizeBlockEvents: b.finalize}
		for _, tx := range b.txs {
			res.TxsResults = append(res.TxsResults, txr{Code: tx.code, Events: tx.events})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": res})
	default:
		http.NotFound(w, r)
	}
}

func concluded(task byte, units uint64) *taskv1.EventTaskAuditConcluded {
	id := make([]byte, 32)
	id[31] = task
	return &taskv1.EventTaskAuditConcluded{TaskId: id, Worker: "trueopen1worker", Conclusion: taskv1.AuditConclusionV1(1), SettledUnits: units}
}

func paused(reason uint32) *taskv1.EventModelEnvDispatchPaused {
	return &taskv1.EventModelEnvDispatchPaused{ModelId: make([]byte, 32), EnvClassId: "integ-cpu", Reason: reason, Height: 7}
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newTestBus(t testing.TB, store kv.Store, url string) *Bus {
	t.Helper()
	b, err := New(quietLog(), store, Config{RPCURL: url, ChainID: testChainID, PollInterval: 5 * time.Millisecond, MaxBlocksPerPage: 3, FetchConcurrency: 2})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

type seen struct {
	mu  sync.Mutex
	got []string
}

func (s *seen) add(v string) { s.mu.Lock(); s.got = append(s.got, v); s.mu.Unlock() }
func (s *seen) list() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.got...)
}

func TestRegisterRejectsUnknownAndNonEventTypes(t *testing.T) {
	b := newTestBus(t, kv.NewMemStore(), "http://127.0.0.1:1")
	// The wiring plan's checklist called it EventV1AuditConcluded; the chain's
	// event is EventTaskAuditConcluded. A misspelt name must fail at startup.
	if err := b.Register("task.v1.EventV1AuditConcluded", func(context.Context, Event) ([]kv.WriteOp, error) { return nil, nil }); err == nil {
		t.Fatal("unknown event type registered")
	}
	if err := b.Register("task.v1.MsgSubmitInferReceipt", func(context.Context, Event) ([]kv.WriteOp, error) { return nil, nil }); err == nil {
		t.Fatal("non-event message registered")
	}
	if err := b.Register("/task.v1.EventTaskAuditConcluded", func(context.Context, Event) ([]kv.WriteOp, error) { return nil, nil }); err != nil {
		t.Fatalf("leading slash refused: %v", err)
	}
	if !b.HasHandlers() {
		t.Fatal("HasHandlers false after Register")
	}
}

func TestDecodeSDKTypedEventWithSDKAttributes(t *testing.T) {
	ev := sdkTypedEvent(t, concluded(9, 1234), rawAttribute{Key: "msg_index", Value: "0"}, rawAttribute{Key: "mode", Value: "EndBlock"})
	mt, _, err := lookupEventType(ev.Type)
	if err != nil {
		t.Fatal(err)
	}
	msg, attrs, err := decodeTyped(mt, ev.Attributes)
	if err != nil {
		t.Fatal(err)
	}
	got := msg.(*taskv1.EventTaskAuditConcluded)
	if !proto.Equal(got, concluded(9, 1234)) {
		t.Fatalf("decoded %v", got)
	}
	if attrs["settled_units"] != `"1234"` || attrs["mode"] != "" {
		t.Fatalf("attributes %v", attrs)
	}
	// CometBFT 0.34 base64 attributes decode too.
	var b64 []rawAttribute
	for _, a := range ev.Attributes {
		b64 = append(b64, rawAttribute{Key: base64Std(a.Key), Value: base64Std(a.Value)})
	}
	msg, _, err = decodeTyped(mt, b64)
	if err != nil || !proto.Equal(msg, concluded(9, 1234)) {
		t.Fatalf("base64 decode: %v %v", msg, err)
	}
	// Garbage is reported, not panicked on.
	if _, _, err := decodeTyped(mt, []rawAttribute{{Key: "settled_units", Value: "not json"}}); err == nil {
		t.Fatal("garbage decoded")
	}
}

func TestBusDeliversRegisteredEventsInChainOrder(t *testing.T) {
	chain := newFakeChain()
	chain.blocks[2] = fakeBlock{
		txs: []fakeTx{
			{events: []cometEvent{{Type: "message"}, sdkTypedEvent(t, concluded(1, 10))}},
			{code: 5, events: []cometEvent{sdkTypedEvent(t, concluded(99, 99))}}, // failed tx: skipped
			{events: []cometEvent{sdkTypedEvent(t, paused(1)), sdkTypedEvent(t, concluded(2, 20))}},
		},
		finalize: []cometEvent{sdkTypedEvent(t, concluded(3, 30), rawAttribute{Key: "mode", Value: "EndBlock"})},
	}
	chain.blocks[5] = fakeBlock{finalize: []cometEvent{sdkTypedEvent(t, paused(2))}}
	chain.blocks[6] = fakeBlock{txs: []fakeTx{{events: []cometEvent{{Type: "transfer"}, sdkTypedEvent(t, concluded(4, 40))}}}}
	chain.tip = 7
	srv := httptest.NewServer(chain)
	defer srv.Close()

	store := kv.NewMemStore()
	b := newTestBus(t, store, srv.URL)
	var got seen
	must(t, b.Register("task.v1.EventTaskAuditConcluded", func(_ context.Context, ev Event) ([]kv.WriteOp, error) {
		m := ev.Msg.(*taskv1.EventTaskAuditConcluded)
		got.add(fmt.Sprintf("C%d@%s", m.GetSettledUnits(), ev.Position))
		return nil, nil
	}))
	must(t, b.Register("task.v1.EventModelEnvDispatchPaused", func(_ context.Context, ev Event) ([]kv.WriteOp, error) {
		got.add(fmt.Sprintf("P%d@%s", ev.Msg.(*taskv1.EventModelEnvDispatchPaused).GetReason(), ev.Position))
		return nil, nil
	}))
	must(t, b.Start(context.Background()))
	waitFor(t, "tip", func() bool { s := b.Stats(); return s.LagKnown && s.CursorHeight == 7 })
	must(t, b.Stop(context.Background()))
	want := []string{
		"C10@2:0:1", "P1@2:2:0", "C20@2:2:1",
		fmt.Sprintf("C30@2:%d:0", BlockEventsTxIndex),
		fmt.Sprintf("P2@5:%d:0", BlockEventsTxIndex),
		"C40@6:0:1",
	}
	if strings.Join(got.list(), " ") != strings.Join(want, " ") {
		t.Fatalf("delivered %v, want %v", got.list(), want)
	}
	if s := b.Stats(); s.LagBlocks != 0 || s.Delivered != 6 {
		t.Fatalf("stats %+v", s)
	}

	// A restart resumes from the cursor: nothing is delivered again, new
	// blocks are.
	chain.mu.Lock()
	chain.blocks[8] = fakeBlock{txs: []fakeTx{{events: []cometEvent{sdkTypedEvent(t, concluded(5, 50))}}}}
	chain.tip = 9
	chain.mu.Unlock()
	b2 := newTestBus(t, store, srv.URL)
	var again seen
	must(t, b2.Register("task.v1.EventTaskAuditConcluded", func(_ context.Context, ev Event) ([]kv.WriteOp, error) {
		again.add(fmt.Sprintf("C%d", ev.Msg.(*taskv1.EventTaskAuditConcluded).GetSettledUnits()))
		return nil, nil
	}))
	must(t, b2.Register("task.v1.EventModelEnvDispatchPaused", func(context.Context, Event) ([]kv.WriteOp, error) {
		again.add("P")
		return nil, nil
	}))
	must(t, b2.Start(context.Background()))
	waitFor(t, "tip after restart", func() bool { return b2.Stats().CursorHeight == 9 })
	must(t, b2.Stop(context.Background()))
	if strings.Join(again.list(), " ") != "C50" {
		t.Fatalf("after restart delivered %v, want [C50]", again.list())
	}
}

// Package B: the bus never asks for the results of the height CometBFT
// reports as the latest (they may not be stored yet); that block is read once
// a later one is reported.
func TestBusNeverReadsTheLatestHeight(t *testing.T) {
	chain := newFakeChain()
	chain.blocks[4] = fakeBlock{txs: []fakeTx{{events: []cometEvent{sdkTypedEvent(t, concluded(1, 4))}}}}
	chain.tip = 3
	srv := httptest.NewServer(chain)
	defer srv.Close()
	b := newTestBus(t, kv.NewMemStore(), srv.URL)
	var got seen
	must(t, b.Register("task.v1.EventTaskAuditConcluded", func(_ context.Context, ev Event) ([]kv.WriteOp, error) {
		got.add(strconv.FormatUint(ev.Position.Height, 10))
		return nil, nil
	}))
	must(t, b.Start(context.Background()))
	waitFor(t, "readable tip", func() bool { return b.Stats().CursorHeight == 3 })
	time.Sleep(50 * time.Millisecond)
	if len(got.list()) != 0 || b.Stats().LagBlocks != 0 {
		t.Fatalf("delivered %v from the latest height; stats %+v", got.list(), b.Stats())
	}
	chain.mu.Lock()
	chain.tip = 4 // block 4's results are stored, the node reports 5
	chain.mu.Unlock()
	waitFor(t, "block 4", func() bool { return b.Stats().CursorHeight == 4 })
	must(t, b.Stop(context.Background()))
	if strings.Join(got.list(), ",") != "4" {
		t.Fatalf("delivered %v, want block 4", got.list())
	}
	if n := chain.latestReads.Load(); n != 0 {
		t.Fatalf("%d reads of the latest height", n)
	}
	if s := b.Stats(); s.HandlerErrors != 0 || s.LastError != "" {
		t.Fatalf("stats %+v", s)
	}
}

func TestBusFirstStartLooksBackOnlyInitialLookback(t *testing.T) {
	chain := newFakeChain()
	chain.blocks[3] = fakeBlock{txs: []fakeTx{{events: []cometEvent{sdkTypedEvent(t, concluded(1, 1))}}}}
	chain.blocks[9] = fakeBlock{txs: []fakeTx{{events: []cometEvent{sdkTypedEvent(t, concluded(2, 2))}}}}
	chain.tip = 10
	srv := httptest.NewServer(chain)
	defer srv.Close()
	b, err := New(quietLog(), kv.NewMemStore(), Config{RPCURL: srv.URL, ChainID: testChainID, PollInterval: 5 * time.Millisecond, InitialLookbackBlocks: 4})
	must(t, err)
	var got seen
	must(t, b.Register("task.v1.EventTaskAuditConcluded", func(_ context.Context, ev Event) ([]kv.WriteOp, error) {
		got.add(strconv.FormatUint(ev.Msg.(*taskv1.EventTaskAuditConcluded).GetSettledUnits(), 10))
		return nil, nil
	}))
	must(t, b.Start(context.Background()))
	waitFor(t, "tip", func() bool { return b.Stats().CursorHeight == 10 })
	must(t, b.Stop(context.Background()))
	if strings.Join(got.list(), ",") != "2" {
		t.Fatalf("delivered %v, want only the event within the lookback", got.list())
	}
}

func TestBusHandlerErrorRetriesTheSameEventAndCommitsOpsOnce(t *testing.T) {
	chain := newFakeChain()
	chain.blocks[1] = fakeBlock{txs: []fakeTx{{events: []cometEvent{sdkTypedEvent(t, concluded(1, 1)), sdkTypedEvent(t, concluded(2, 2))}}}}
	chain.tip = 1
	srv := httptest.NewServer(chain)
	defer srv.Close()
	store := kv.NewMemStore()
	b := newTestBus(t, store, srv.URL)
	var firstCalls, secondCalls atomic.Int64
	var order seen
	// Two handlers on one type: the first must not run again while the second
	// keeps failing.
	must(t, b.Register("task.v1.EventTaskAuditConcluded", func(_ context.Context, ev Event) ([]kv.WriteOp, error) {
		firstCalls.Add(1)
		key := ev.Position.Key()
		return []kv.WriteOp{{NS: kv.NSOps, Key: "first/" + key, Val: []byte("1")}}, nil
	}))
	must(t, b.Register("task.v1.EventTaskAuditConcluded", func(_ context.Context, ev Event) ([]kv.WriteOp, error) {
		if secondCalls.Add(1) <= 3 {
			return nil, errors.New("transient")
		}
		order.add(strconv.FormatUint(ev.Msg.(*taskv1.EventTaskAuditConcluded).GetSettledUnits(), 10))
		return nil, nil
	}))
	must(t, b.Start(context.Background()))
	waitFor(t, "both events", func() bool { return len(order.list()) == 2 })
	must(t, b.Stop(context.Background()))
	if firstCalls.Load() != 2 {
		t.Fatalf("first handler ran %d times, want 2 (no rerun while the second failed)", firstCalls.Load())
	}
	if strings.Join(order.list(), ",") != "1,2" || b.Stats().HandlerErrors != 3 {
		t.Fatalf("order %v stats %+v", order.list(), b.Stats())
	}
	n := 0
	_ = store.Scan(kv.NSOps, func(string, []byte) bool { n++; return true })
	if n != 2 {
		t.Fatalf("committed ops %d, want 2", n)
	}
}

func TestBusTransientReadFailureKeepsThePrefix(t *testing.T) {
	chain := newFakeChain()
	for h := uint64(1); h <= 6; h++ {
		chain.blocks[h] = fakeBlock{txs: []fakeTx{{events: []cometEvent{sdkTypedEvent(t, concluded(byte(h), h))}}}}
	}
	chain.tip = 6
	chain.failHeight, chain.failures = 4, 3
	srv := httptest.NewServer(chain)
	defer srv.Close()
	b := newTestBus(t, kv.NewMemStore(), srv.URL)
	var got seen
	must(t, b.Register("task.v1.EventTaskAuditConcluded", func(_ context.Context, ev Event) ([]kv.WriteOp, error) {
		got.add(strconv.FormatUint(ev.Msg.(*taskv1.EventTaskAuditConcluded).GetSettledUnits(), 10))
		return nil, nil
	}))
	must(t, b.Start(context.Background()))
	waitFor(t, "tip", func() bool { return b.Stats().CursorHeight == 6 })
	must(t, b.Stop(context.Background()))
	if strings.Join(got.list(), ",") != "1,2,3,4,5,6" {
		t.Fatalf("delivered %v", got.list())
	}
}

func TestBusRefusesAnotherChain(t *testing.T) {
	chain := newFakeChain()
	chain.chainID = "some-other-chain"
	chain.tip = 3
	srv := httptest.NewServer(chain)
	defer srv.Close()
	b := newTestBus(t, kv.NewMemStore(), srv.URL)
	must(t, b.Register("task.v1.EventTaskAuditConcluded", func(context.Context, Event) ([]kv.WriteOp, error) { return nil, nil }))
	must(t, b.Start(context.Background()))
	waitFor(t, "error", func() bool { return strings.Contains(b.Stats().LastError, "does not match") })
	must(t, b.Stop(context.Background()))
	if chain.reads.Load() != 0 {
		t.Fatal("blocks read from the wrong chain")
	}
}

func TestBusDeliversUndecodableEventWithDecodeErr(t *testing.T) {
	chain := newFakeChain()
	chain.blocks[1] = fakeBlock{txs: []fakeTx{{events: []cometEvent{{Type: "task.v1.EventTaskAuditConcluded", Attributes: []rawAttribute{{Key: "settled_units", Value: "{broken"}}}}}}}
	chain.tip = 1
	srv := httptest.NewServer(chain)
	defer srv.Close()
	b := newTestBus(t, kv.NewMemStore(), srv.URL)
	var decodeErrs atomic.Int64
	must(t, b.Register("task.v1.EventTaskAuditConcluded", func(_ context.Context, ev Event) ([]kv.WriteOp, error) {
		if ev.Msg == nil && ev.DecodeErr != nil {
			decodeErrs.Add(1)
		}
		return nil, nil
	}))
	must(t, b.Start(context.Background()))
	waitFor(t, "tip", func() bool { return b.Stats().CursorHeight == 1 })
	must(t, b.Stop(context.Background()))
	if decodeErrs.Load() != 1 || b.Stats().DecodeErrors != 1 {
		t.Fatalf("decode errors %d stats %+v", decodeErrs.Load(), b.Stats())
	}
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func base64Std(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestTipComesFromHeaderAndFallsBackToStatus(t *testing.T) {
	for _, noHeader := range []bool{false, true} {
		chain := newFakeChain()
		chain.tip, chain.noHeader = 41, noHeader
		srv := httptest.NewServer(chain)
		c := &cometReader{rpcURL: srv.URL, http: srv.Client(), concurrency: 1}
		height, network, err := c.status(context.Background())
		srv.Close()
		if err != nil || height != 42 || network != testChainID {
			t.Fatalf("noHeader %v: %d %q %v", noHeader, height, network, err)
		}
		if got := chain.statuses.Load(); (got != 0) != noHeader {
			t.Fatalf("noHeader %v: %d /status", noHeader, got)
		}
		// An endpoint that does not answer is not asked twice.
		if _, _, err := c.status(context.Background()); err == nil {
			t.Fatal("no error from a closed endpoint")
		}
	}
}
