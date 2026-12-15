package recorder

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/dispatcher"
	"github.com/TrueOpen/nexus/internal/inflight"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
)

type timedBroadcast struct {
	at      time.Time
	entries int
	msg     *taskv1.MsgRecordDispatch
}

type timedSubmitter struct {
	fakeSubmitter
	mu     sync.Mutex
	events []timedBroadcast
	notify chan struct{}
}

func newTimedSubmitter() *timedSubmitter {
	return &timedSubmitter{notify: make(chan struct{}, 64)}
}

func (s *timedSubmitter) SubmitRecordDispatch(ctx context.Context, msg *taskv1.MsgRecordDispatch, gasLimit uint64, persist func([]byte) error) (chaincli.TxResult, error) {
	res, err := s.fakeSubmitter.SubmitRecordDispatch(ctx, msg, gasLimit, persist)
	if err == nil {
		s.mu.Lock()
		s.events = append(s.events, timedBroadcast{
			at:      time.Now(),
			entries: len(msg.GetEntries()),
			msg:     proto.Clone(msg).(*taskv1.MsgRecordDispatch),
		})
		s.mu.Unlock()
		select {
		case s.notify <- struct{}{}:
		default:
		}
	}
	return res, err
}

func (s *timedSubmitter) broadcasts() []timedBroadcast {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]timedBroadcast(nil), s.events...)
}

func newTimerEnv(t *testing.T, interval time.Duration, maxEntries uint32, maxBytes uint64) (*env, *timedSubmitter) {
	t.Helper()
	e := newEnv(t)
	ts := newTimedSubmitter()
	e.tx = &ts.fakeSubmitter
	e.params = Params{MaxEntries: 64, MaxBytes: 1 << 20, MinCompensation: big.NewInt(100)}
	e.gate = NewGate(GateConfig{Keys: e.keys, Builder: builder, Account: e.account.read, MinBalance: e.params.MinCompensation})
	_ = e.gate.Refresh(context.Background())

	r, err := New(Config{
		ChainID:         testChainID,
		Builder:         builder,
		Signer:          servicekey.Static(e.signer, testServiceNonce),
		Store:           kv.NewMemStore(),
		Ledger:          e.ledger,
		Chain:           e.chain,
		Tx:              ts,
		Tasks:           e.tasks,
		Attempts:        e.attempts,
		Streams:         e.streams,
		Gate:            e.gate,
		Evidence:        e.evidence,
		GasBase:         e.gasBase,
		GasPerEntry:     e.gasPerEntry,
		GasPerByte:      e.gasPerByte,
		BatchInterval:   interval,
		BatchMaxEntries: maxEntries,
		BatchMaxBytes:   maxBytes,
		Log:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, e.params)
	if err != nil {
		t.Fatal(err)
	}
	r.SetOrders(e.orders)
	r.ObserveHeight(10)
	e.r = r
	return e, ts
}

// Recorder packs and broadcasts waiting entries on its 200ms (configurable) timer without any
// EventNewBlock arriving, wakes immediately when BatchMaxEntries is reached before the tick, and
// flushes remaining entries on graceful Stop.
func TestRecorderProactiveTimerImmediateCapWakeAndGracefulStop(t *testing.T) {
	ctx := context.Background()

	// 1. Proactive timer flush without any EventNewBlock.
	e, ts := newTimerEnv(t, 50*time.Millisecond, 4, 0)
	if err := e.r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	if err := e.r.Record(ctx, bundle(0xaa, 0, 1, 50)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ts.notify:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for proactive timer pack without EventNewBlock")
	}
	bcs := ts.broadcasts()
	if len(bcs) != 1 || bcs[0].entries != 1 {
		t.Fatalf("timer broadcasts = %+v, want 1 batch of 1 entry", bcs)
	}
	if elapsed := bcs[0].at.Sub(t0); elapsed > 250*time.Millisecond {
		t.Fatalf("timer flush took %v, expected ~50ms", elapsed)
	}

	// 2. Immediate wake when BatchMaxEntries (4) is reached well before a long 5s timer tick.
	_ = e.r.Stop(ctx)
	e2, ts2 := newTimerEnv(t, 5*time.Second, 4, 0)
	if err := e2.r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	tCap := time.Now()
	for seq := uint64(0); seq < 4; seq++ {
		if err := e2.r.Record(ctx, bundle(0xbb, seq, byte(10+seq), 50)); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case <-ts2.notify:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("BatchMaxEntries cap did not wake pack immediately before 5s timer")
	}
	bcs2 := ts2.broadcasts()
	if len(bcs2) != 1 || bcs2[0].entries != 4 || bcs2[0].at.Sub(tCap) > 150*time.Millisecond {
		t.Fatalf("cap-wake broadcast = %+v (elapsed %v), want immediate 4-entry batch", bcs2, bcs2[0].at.Sub(tCap))
	}

	// 3. Graceful Stop flushes a partial batch immediately without waiting for the 5s tick.
	if err := e2.r.Record(ctx, bundle(0xcc, 0, 21, 50)); err != nil {
		t.Fatal(err)
	}
	if err := e2.r.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	bcs2 = ts2.broadcasts()
	if len(bcs2) != 2 || bcs2[1].entries != 1 {
		t.Fatalf("after graceful Stop: broadcasts = %+v, want final 1-entry flush", bcs2)
	}
}

// H1 Regression Test: A transient broadcast network error that leaves tx #1 in the node's mempool
// (while committed AccountInfo sequence is still 5) followed by 3 consecutive timer packing cycles
// within the same block height (returning sdk/32 sequence mismatch or sdk/20 mempool full, or even
// an unexplained module refusal) must NOT trigger the 10-block fatal stop, and recovers cleanly on
// the very next block once committed sequence advances.
func TestRecorderH1NetworkErrorFollowedByThreeTimerTicksInSameBlock(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)

	// Wire a real coordinator.RecordSubmitter over a simulated node client where broadcast #1
	// enters the node's mempool at sequence 5 but returns a network timeout error to the client.
	simNode := &h1MempoolNode{
		Client:       chaincli.NewStub(slog.New(slog.DiscardHandler), config.ChainConfig{ChainID: testChainID}),
		committedSeq: 5,
		mempoolSeq:   5,
		dropFirstNet: true,
	}
	sg, err := signer.NewFromBytes(bytes.Repeat([]byte{0x01}, 32), "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	realSub := coordinator.NewRecordSubmitter(
		slog.New(slog.DiscardHandler),
		simNode,
		sg,
		config.ChainConfig{ChainID: testChainID, GasLimit: 200_000, FeeDenom: "utrueopen", FeeAmount: "5000"},
		nil,
	)

	r, err := New(Config{
		ChainID:       testChainID,
		Builder:       builder,
		Signer:        servicekey.Static(sg, testServiceNonce),
		Store:         kv.NewMemStore(),
		Ledger:        e.ledger,
		Chain:         e.chain,
		Tx:            realSub,
		Tasks:         e.tasks,
		Attempts:      e.attempts,
		Streams:       e.streams,
		Gate:          e.gate,
		Evidence:      e.evidence,
		GasBase:       e.gasBase,
		GasPerEntry:   e.gasPerEntry,
		GasPerByte:    e.gasPerByte,
		BatchInterval: 40 * time.Millisecond,
		Log:           slog.New(slog.DiscardHandler),
	}, e.params)
	if err != nil {
		t.Fatal(err)
	}
	r.SetOrders(e.orders)
	r.ObserveHeight(10)

	// 1. Entry A triggers broadcast #1: enters mempool (mempoolSeq becomes 6, committedSeq stays 5)
	// while returning a network transport error!
	bA := bundle(0xaa, 0, 1, 50)
	if err := r.Record(ctx, bA); err != nil {
		t.Fatal(err)
	}
	r.pack(ctx, 10)

	// 2. Entry B arrives at the same block height 10, followed by 3 consecutive timer ticks at
	// height 10! Each tick refreshes AccountInfo (still committedSeq=5) and hits CheckTx sdk/32
	// ("account sequence mismatch, expected 6, got 5").
	bB := bundle(0xbb, 0, 2, 50)
	if err := r.Record(ctx, bB); err != nil {
		t.Fatal(err)
	}
	for tick := 0; tick < 3; tick++ {
		r.pack(ctx, 10)
	}
	if until, why := r.stopped(10); until != 0 {
		t.Fatalf("H1 regression: Recorder stopped until %d (%s) after 3 ticks in same block height 10", until, why)
	}

	// Also test 3 consecutive sdk/20 ("mempool is full") ticks and 3 same-height unexplained
	// deterministic refusals ("task/1107") at height 10: neither may stop records!
	simNode.mu.Lock()
	simNode.forceMempoolFull = true
	simNode.mu.Unlock()
	for tick := 0; tick < 3; tick++ {
		r.pack(ctx, 10)
	}
	if until, why := r.stopped(10); until != 0 {
		t.Fatalf("mempool full stopped Recorder until %d (%s)", until, why)
	}
	simNode.mu.Lock()
	simNode.forceMempoolFull = false
	simNode.mu.Unlock()

	for tick := 0; tick < 4; tick++ {
		r.refused(chaincli.TxResult{Codespace: "task", Code: 1107, RawLog: "custom refusal"}, []string{"dummy"}, 1, 100_000, 10)
	}
	if until, why := r.stopped(10); until != 0 {
		t.Fatalf("same-height deterministic refusals were not deduplicated by block height: stopped until %d (%s)", until, why)
	}

	// 3. Block 11 commits tx #1 (committedSeq advances from 5 -> 6): Entry B packs and broadcasts
	// immediately at sequence 6 with zero stall!
	tx1Raw, tx1Msg := simNode.firstAccepted()
	e.chain.execute(tx1Raw, executed(t, tx1Msg, 11, ok()))
	simNode.advanceBlockCommit()
	r.onBlock(ctx, 11)

	acceptedCount, lastMsg := simNode.acceptedSummary()
	if acceptedCount != 2 || len(lastMsg.GetEntries()) != 1 {
		t.Fatalf("expected clean recovery on block 11 with 2nd tx accepted, got acceptedCount=%d", acceptedCount)
	}
}

type h1MempoolNode struct {
	chaincli.Client
	mu               sync.Mutex
	committedSeq     uint64
	mempoolSeq       uint64
	dropFirstNet     bool
	forceMempoolFull bool
	acceptedRaws     [][]byte
	acceptedMsgs     []*taskv1.MsgRecordDispatch
}

func (n *h1MempoolNode) AccountInfo(context.Context, string) (chaincli.AccountInfo, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return chaincli.AccountInfo{AccountNumber: 7, Sequence: n.committedSeq}, nil
}

func (n *h1MempoolNode) BroadcastTx(_ context.Context, raw []byte) (chaincli.TxResult, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.forceMempoolFull {
		return chaincli.TxResult{Codespace: "sdk", Code: 20, RawLog: "mempool is full"}, nil
	}
	txSeq, msg, err := decodeSignedRecordTx(raw)
	if err != nil {
		return chaincli.TxResult{}, err
	}
	if txSeq != n.mempoolSeq {
		return chaincli.TxResult{
			Codespace: "sdk",
			Code:      32,
			RawLog:    "account sequence mismatch, expected different sequence: incorrect account sequence",
		}, nil
	}
	n.mempoolSeq++
	n.acceptedRaws = append(n.acceptedRaws, bytes.Clone(raw))
	n.acceptedMsgs = append(n.acceptedMsgs, msg)
	if n.dropFirstNet {
		n.dropFirstNet = false
		return chaincli.TxResult{}, errors.New("rpc transport reset after mempool admission")
	}
	h := sha(raw)
	return chaincli.TxResult{Code: 0, TxHash: h[:]}, nil
}

func (n *h1MempoolNode) advanceBlockCommit() {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.committedSeq = n.mempoolSeq
}

func (n *h1MempoolNode) firstAccepted() ([]byte, *taskv1.MsgRecordDispatch) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.acceptedRaws[0], n.acceptedMsgs[0]
}

func (n *h1MempoolNode) acceptedSummary() (int, *taskv1.MsgRecordDispatch) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.acceptedMsgs) == 0 {
		return 0, nil
	}
	return len(n.acceptedMsgs), n.acceptedMsgs[len(n.acceptedMsgs)-1]
}

func decodeSignedRecordTx(raw []byte) (uint64, *taskv1.MsgRecordDispatch, error) {
	// Parse Cosmos TxRaw -> AuthInfo (sequence) & TxBody (MsgRecordDispatch).
	var txRaw struct {
		BodyBytes     []byte
		AuthInfoBytes []byte
	}
	// TxRaw field 1 = body_bytes, field 2 = auth_info_bytes.
	b := raw
	for len(b) > 0 {
		num, typ, n := protowireConsumeTag(b)
		if n < 0 {
			return 0, nil, errors.New("bad txraw tag")
		}
		b = b[n:]
		if typ != 2 {
			return 0, nil, errors.New("unexpected wire type in txraw")
		}
		v, m := protowireConsumeBytes(b)
		if m < 0 {
			return 0, nil, errors.New("bad txraw bytes")
		}
		b = b[m:]
		switch num {
		case 1:
			txRaw.BodyBytes = v
		case 2:
			txRaw.AuthInfoBytes = v
		}
	}
	// AuthInfo field 1 = repeated SignerInfo; SignerInfo field 3 = sequence (varint).
	var seq uint64
	ab := txRaw.AuthInfoBytes
	for len(ab) > 0 {
		num, typ, n := protowireConsumeTag(ab)
		if n < 0 {
			break
		}
		ab = ab[n:]
		if num == 1 && typ == 2 {
			si, m := protowireConsumeBytes(ab)
			ab = ab[m:]
			for len(si) > 0 {
				sNum, sTyp, sn := protowireConsumeTag(si)
				si = si[sn:]
				if sNum == 3 && sTyp == 0 {
					v, vm := protowireConsumeVarint(si)
					seq = v
					si = si[vm:]
				} else if sTyp == 2 {
					_, vm := protowireConsumeBytes(si)
					si = si[vm:]
				} else if sTyp == 0 {
					_, vm := protowireConsumeVarint(si)
					si = si[vm:]
				}
			}
		} else if typ == 2 {
			_, m := protowireConsumeBytes(ab)
			ab = ab[m:]
		} else if typ == 0 {
			_, m := protowireConsumeVarint(ab)
			ab = ab[m:]
		}
	}
	// TxBody field 1 = Any{type_url, value}.
	var msg taskv1.MsgRecordDispatch
	bb := txRaw.BodyBytes
	for len(bb) > 0 {
		num, typ, n := protowireConsumeTag(bb)
		bb = bb[n:]
		if num == 1 && typ == 2 {
			anyBytes, m := protowireConsumeBytes(bb)
			bb = bb[m:]
			for len(anyBytes) > 0 {
				aNum, aTyp, an := protowireConsumeTag(anyBytes)
				anyBytes = anyBytes[an:]
				if aNum == 2 && aTyp == 2 {
					val, vm := protowireConsumeBytes(anyBytes)
					_ = vm
					if err := proto.Unmarshal(val, &msg); err != nil {
						return 0, nil, err
					}
					return seq, &msg, nil
				} else if aTyp == 2 {
					_, vm := protowireConsumeBytes(anyBytes)
					anyBytes = anyBytes[vm:]
				}
			}
		} else if typ == 2 {
			_, m := protowireConsumeBytes(bb)
			bb = bb[m:]
		} else if typ == 0 {
			_, m := protowireConsumeVarint(bb)
			bb = bb[m:]
		}
	}
	return seq, &msg, nil
}

func protowireConsumeVarint(b []byte) (uint64, int) {
	var x uint64
	for i, c := range b {
		if i >= 10 {
			return 0, -1
		}
		x |= uint64(c&0x7f) << (7 * i)
		if c < 0x80 {
			return x, i + 1
		}
	}
	return 0, -1
}

func protowireConsumeTag(b []byte) (uint64, uint64, int) {
	v, n := protowireConsumeVarint(b)
	if n < 0 {
		return 0, 0, -1
	}
	return v >> 3, v & 7, n
}

func protowireConsumeBytes(b []byte) ([]byte, int) {
	l, n := protowireConsumeVarint(b)
	if n < 0 || uint64(len(b)-n) < l {
		return nil, -1
	}
	return b[n : n+int(l)], n + int(l)
}

// Medium-1 Regression Test: When later orders of the same session finish worker accept out of order
// before an earlier sequence of that session is ready, pack holds back the higher sequences instead
// of broadcasting them prematurely into SEQUENCE_NOT_NEXT, then packs the contiguous sequences
// together in strict sequence order as soon as the earlier sequence arrives.
func TestRecorderHoldsHigherSequenceUntilEarlierSequenceOfSessionIsReady(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)

	// Wire a real inflight.Ledger + Prechecker reserving sequences 0, 1, 2 on session 0xaa.
	inStore := kv.NewMemStore()
	realLedger, err := inflight.NewLedger(inStore)
	if err != nil {
		t.Fatal(err)
	}
	sid := sessionHex(0xaa)
	sessReader := &staticSessionChain{
		state: chaincli.SessionState{
			SessionID:            sid,
			Owner:                "trueopen1user",
			BoundBuilder:         builder,
			BoundChangeHeight:    1,
			NextExpectedSequence: 0,
			Balance:              "100000",
			FrozenTotal:          "0",
			FrozenDispatch: &taskv1.DispatchParamsV1{
				RecordDeadlineBlocks:   20,
				MaxOrderLifetimeBlocks: 200,
			},
		},
		height: 10,
	}
	cache, err := inflight.NewSessionCache(inflight.SessionCacheConfig{
		Read: sessReader.read, LatestHeight: sessReader.latest, Ledger: realLedger,
	})
	if err != nil {
		t.Fatal(err)
	}
	pre, err := inflight.NewPrechecker(inflight.PrecheckConfig{
		Builder:  builder,
		Params:   inflight.Params{OrderFreshnessMarginBlocks: 5, BuilderMaxInflightPerSession: 16, MaxPendingPerSession: 16},
		Sessions: cache,
		Ledger:   realLedger,
	})
	if err != nil {
		t.Fatal(err)
	}
	for seq := uint64(0); seq < 3; seq++ {
		res, err := pre.Reserve(ctx, inflight.Order{
			SessionID: sid, Sequence: seq, TaskID: taskIDOf(0xaa, seq), TaskHash: taskIDOf(0xaa, seq),
			User: "trueopen1user", MaxFee: 100, EarliestSubmitHeight: 10, ExpireHeight: 50,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := realLedger.Commit(res.Reservation); err != nil {
			t.Fatal(err)
		}
	}

	ts := newTimedSubmitter()
	r, err := New(Config{
		ChainID: testChainID, Builder: builder, Signer: servicekey.Static(e.signer, testServiceNonce),
		Store: kv.NewMemStore(), Ledger: realLedger, Chain: e.chain, Tx: ts,
		Tasks: e.tasks, Attempts: e.attempts, Streams: e.streams, Gate: e.gate, Evidence: e.evidence,
		GasBase: e.gasBase, GasPerEntry: e.gasPerEntry, GasPerByte: e.gasPerByte,
		BatchInterval: 5 * time.Second, Log: slog.New(slog.DiscardHandler),
	}, e.params)
	if err != nil {
		t.Fatal(err)
	}
	r.SetOrders(e.orders)

	// Sequences 2 and 1 finish worker accept FIRST while sequence 0 is still dispatching!
	// Meanwhile an independent session 0xbb sequence 0 is also ready.
	_ = realLedger.MarkAccepted(sid, 2)
	_ = realLedger.MarkAccepted(sid, 1)
	if err := r.Record(ctx, bundle(0xaa, 2, 12, 50)); err != nil {
		t.Fatal(err)
	}
	if err := r.Record(ctx, bundle(0xaa, 1, 11, 50)); err != nil {
		t.Fatal(err)
	}
	if err := r.Record(ctx, bundle(0xbb, 0, 20, 50)); err != nil {
		t.Fatal(err)
	}

	// Batch tick 1: session 0xbb/0 goes out immediately, while 0xaa/1 and 0xaa/2 stay held back in
	// the outbox (avoiding a guaranteed SEQUENCE_NOT_NEXT rejection and 1-block penalty!).
	r.pack(ctx, 10)
	bcs := ts.broadcasts()
	if len(bcs) != 1 || !reflect.DeepEqual(entriesOf(bcs[0].msg), []string{"bb/0"}) {
		t.Fatalf("tick 1 sent %v, want only [bb/0] while aa/0 is unready", entriesOf(bcs[0].msg))
	}

	// Now sequence 0 finishes worker accept and enters Recorder; tick 2 packs [aa/0, aa/1, aa/2]
	// together in strict sequence order in one MsgRecordDispatch!
	_ = realLedger.MarkAccepted(sid, 0)
	if err := r.Record(ctx, bundle(0xaa, 0, 10, 50)); err != nil {
		t.Fatal(err)
	}
	r.pack(ctx, 10)
	bcs = ts.broadcasts()
	if len(bcs) != 2 || !reflect.DeepEqual(entriesOf(bcs[1].msg), []string{"aa/0", "aa/1", "aa/2"}) {
		t.Fatalf("tick 2 sent %v, want [aa/0 aa/1 aa/2] in strict order", entriesOf(bcs[1].msg))
	}
}

type staticSessionChain struct {
	state  chaincli.SessionState
	height uint64
}

func (c *staticSessionChain) read(context.Context, string) (chaincli.SessionState, error) {
	return c.state, nil
}

func (c *staticSessionChain) latest(context.Context) (uint64, error) {
	return c.height, nil
}

// Low-1 & Low-2 Regression Test: Verifies O(1) waitingCount/waitingBytes maintenance across
// Record -> Withdraw -> pack -> requeue -> remove, and lograte throttling of repeated pack warnings.
func TestRecorderO1WaitingCountersAndLogRateLimiting(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	var logBuf bytes.Buffer
	e.account.set("10", nil) // below MinCompensation (100)
	_ = e.gate.Refresh(ctx)

	r, err := New(Config{
		ChainID: testChainID, Builder: builder, Signer: servicekey.Static(e.signer, testServiceNonce),
		Store: kv.NewMemStore(), Ledger: e.ledger, Chain: e.chain, Tx: e.tx,
		Tasks: e.tasks, Attempts: e.attempts, Streams: e.streams, Gate: e.gate, Evidence: e.evidence,
		GasBase: e.gasBase, GasPerEntry: e.gasPerEntry, GasPerByte: e.gasPerByte,
		Log: slog.New(slog.NewTextHandler(&logBuf, nil)),
	}, e.params)
	if err != nil {
		t.Fatal(err)
	}
	r.SetOrders(e.orders)

	b0 := bundle(0xaa, 0, 1, 50)
	b1 := bundle(0xbb, 0, 2, 50)
	if err := r.Record(ctx, b0); err != nil {
		t.Fatal(err)
	}
	if err := r.Record(ctx, b1); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	if r.waitingCount != 2 || r.waitingBytes == 0 {
		t.Fatalf("waitingCount=%d waitingBytes=%d, want 2 and >0", r.waitingCount, r.waitingBytes)
	}
	r.mu.Unlock()

	// 10 rapid 200ms ticks while below minimum compensation balance log only ONE warning!
	for i := 0; i < 10; i++ {
		r.pack(ctx, 10)
	}
	if lines := strings.Count(logBuf.String(), "below its minimum"); lines != 1 {
		t.Fatalf("below-minimum warning logged %d times across 10 rapid ticks, want 1", lines)
	}

	// Withdraw b0 -> waitingCount drops to 1 in O(1); restore balance and pack b1 -> waitingCount drops to 0.
	var tk0 [32]byte
	copy(tk0[:], b0.Entry.GetRecord().GetDispatchTicketHash())
	r.Withdraw(ctx, b0.SessionID, b0.Sequence, tk0)
	r.mu.Lock()
	if r.waitingCount != 1 {
		t.Fatalf("after Withdraw waitingCount=%d, want 1", r.waitingCount)
	}
	r.mu.Unlock()

	e.account.set("1000", nil)
	_ = e.gate.Refresh(ctx)
	r.pack(ctx, 10)
	r.mu.Lock()
	if r.waitingCount != 0 || r.waitingBytes != 0 {
		t.Fatalf("after pack broadcast waitingCount=%d waitingBytes=%d, want 0/0", r.waitingCount, r.waitingBytes)
	}
	r.mu.Unlock()
}

func percentileDuration(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// Simulated Unit Benchmark (NOT a real chain measurement — see real single-node noded benchmark for
// true on-chain commit latencies): measures real wall-clock Recorder checkout-to-broadcast timing
// under the 200ms timer and models checkout-to-block-boundary arrival under a simulated 1000ms
// block cadence.
func TestD2SimulatedRecordLatencyDistribution(t *testing.T) {
	const (
		blockInterval = 1000 * time.Millisecond
		batchInterval = 200 * time.Millisecond
		totalOrders   = 64
		testSpan      = 3200 * time.Millisecond
	)
	ctx := context.Background()
	rng := rand.New(rand.NewSource(20261212))
	offsets := make([]time.Duration, totalOrders)
	for i := range offsets {
		offsets[i] = time.Duration(rng.Int63n(int64(testSpan)))
	}
	sort.Slice(offsets, func(i, j int) bool { return offsets[i] < offsets[j] })

	eNew, tsNew := newTimerEnv(t, batchInterval, 32, 0)
	if err := eNew.r.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eNew.r.Stop(ctx) }()

	start := time.Now()
	queuedAt := make([]time.Time, totalOrders)
	bundles := make([]*dispatcher.Bundle, totalOrders)
	for i := range totalOrders {
		bundles[i] = bundle(byte(1+(i%32)), uint64(i/32), byte(1+(i%200)), 100)
	}
	for i, off := range offsets {
		if wait := start.Add(off).Sub(time.Now()); wait > 0 {
			time.Sleep(wait)
		}
		queuedAt[i] = time.Now()
		if err := eNew.r.Record(ctx, bundles[i]); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		sentCount := 0
		for _, bc := range tsNew.broadcasts() {
			sentCount += bc.entries
		}
		if sentCount >= totalOrders {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d/%d entries broadcast by 200ms timer", sentCount, totalOrders)
		}
		time.Sleep(10 * time.Millisecond)
	}

	broadcastByEntry := make(map[orderKey]time.Time, totalOrders)
	for _, bc := range tsNew.broadcasts() {
		for _, ent := range bc.msg.GetEntries() {
			ord := ent.GetDispatch().GetSignedOrder().GetOrder()
			k := orderKey{session: sessionHex(ord.GetSessionId()[0]), seq: ord.GetOrderSequence()}
			if _, exists := broadcastByEntry[k]; !exists {
				broadcastByEntry[k] = bc.at
			}
		}
	}

	nextBlockAfter := func(d time.Duration) time.Duration {
		n := int64(d/blockInterval) + 1
		return time.Duration(n) * blockInterval
	}

	var (
		newToBroadcast []time.Duration
		simNewToChain  []time.Duration
		simOldToChain  []time.Duration
	)
	for i := range totalOrders {
		k := orderKey{session: bundles[i].SessionID, seq: bundles[i].Sequence}
		bcAt, ok := broadcastByEntry[k]
		if !ok {
			t.Fatalf("missing broadcast for %+v", k)
		}
		qRel := queuedAt[i].Sub(start)
		bcRel := bcAt.Sub(start)
		newToBroadcast = append(newToBroadcast, bcAt.Sub(queuedAt[i]))
		simNewToChain = append(simNewToChain, nextBlockAfter(bcRel)-qRel)
		simOldToChain = append(simOldToChain, (nextBlockAfter(qRel)-qRel)+blockInterval)
	}

	sort.Slice(newToBroadcast, func(i, j int) bool { return newToBroadcast[i] < newToBroadcast[j] })
	sort.Slice(simNewToChain, func(i, j int) bool { return simNewToChain[i] < simNewToChain[j] })
	sort.Slice(simOldToChain, func(i, j int) bool { return simOldToChain[i] < simOldToChain[j] })

	t.Logf("D2_SIMULATED_RECORD_LATENCY orders=%d sim_block_interval=%v batch_interval=%v", totalOrders, blockInterval, batchInterval)
	t.Logf("  measured_200ms_checkout_to_broadcast: P50=%v P95=%v P99=%v Max=%v",
		percentileDuration(newToBroadcast, 0.50), percentileDuration(newToBroadcast, 0.95),
		percentileDuration(newToBroadcast, 0.99), newToBroadcast[len(newToBroadcast)-1])
	t.Logf("  simulated_legacy_checkout_to_block: P50=%v P95=%v P99=%v Max=%v",
		percentileDuration(simOldToChain, 0.50), percentileDuration(simOldToChain, 0.95),
		percentileDuration(simOldToChain, 0.99), simOldToChain[len(simOldToChain)-1])
	t.Logf("  simulated_200ms_checkout_to_block: P50=%v P95=%v P99=%v Max=%v",
		percentileDuration(simNewToChain, 0.50), percentileDuration(simNewToChain, 0.95),
		percentileDuration(simNewToChain, 0.99), simNewToChain[len(simNewToChain)-1])

	if p95 := percentileDuration(newToBroadcast, 0.95); p95 > 260*time.Millisecond {
		t.Fatalf("200ms timer P95 checkout-to-broadcast = %v, expected <= 260ms", p95)
	}
}

type fakeSessionSeqCache struct {
	mu   sync.Mutex
	seqs map[string]uint64
}

func (f *fakeSessionSeqCache) set(sessionID string, next uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.seqs == nil {
		f.seqs = make(map[string]uint64)
	}
	f.seqs[sessionID] = next
}

func (f *fakeSessionSeqCache) CachedNextExpectedSequence(sessionID string) (uint64, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.seqs[sessionID]
	return v, ok
}

// Round-02 N1 Regression Test: Verifies both escape hatches on same-session sequence hold-back:
//  1. Immediate release when the session cache's on-chain next_expected_sequence advances past an
//     earlier entry that is still unrecorded in the local ledger;
//  2. Bounded-block release after MaxSameSessionHoldBlocks (3 blocks) so a stuck earlier local
//     entry can never hold later sequences back past their RecordDeadline.
func TestRecorderSameSessionHoldReleasesOnChainSequenceAdvanceOrMaxHoldBlocks(t *testing.T) {
	ctx := context.Background()

	t.Run("cached_chain_sequence_advance_releases_immediately", func(t *testing.T) {
		e := newEnv(t)
		realLedger, err := inflight.NewLedger(kv.NewMemStore())
		if err != nil {
			t.Fatal(err)
		}
		sid := sessionHex(0xaa)
		sessReader := &staticSessionChain{
			state: chaincli.SessionState{
				SessionID: sid, Owner: "trueopen1user", BoundBuilder: builder, BoundChangeHeight: 1,
				NextExpectedSequence: 0, Balance: "100000", FrozenTotal: "0",
				FrozenDispatch: &taskv1.DispatchParamsV1{RecordDeadlineBlocks: 20, MaxOrderLifetimeBlocks: 200},
			},
			height: 10,
		}
		cache, err := inflight.NewSessionCache(inflight.SessionCacheConfig{
			Read: sessReader.read, LatestHeight: sessReader.latest, Ledger: realLedger,
		})
		if err != nil {
			t.Fatal(err)
		}
		pre, err := inflight.NewPrechecker(inflight.PrecheckConfig{
			Builder:  builder,
			Params:   inflight.Params{OrderFreshnessMarginBlocks: 5, BuilderMaxInflightPerSession: 16, MaxPendingPerSession: 16},
			Sessions: cache,
			Ledger:   realLedger,
		})
		if err != nil {
			t.Fatal(err)
		}
		for seq := uint64(0); seq < 2; seq++ {
			res, err := pre.Reserve(ctx, inflight.Order{
				SessionID: sid, Sequence: seq, TaskID: taskIDOf(0xaa, seq), TaskHash: taskIDOf(0xaa, seq),
				User: "trueopen1user", MaxFee: 100, EarliestSubmitHeight: 10, ExpireHeight: 50,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := realLedger.Commit(res.Reservation); err != nil {
				t.Fatal(err)
			}
		}

		seqCache := &fakeSessionSeqCache{}
		seqCache.set(sid, 0)
		ts := newTimedSubmitter()
		r, err := New(Config{
			ChainID: testChainID, Builder: builder, Signer: servicekey.Static(e.signer, testServiceNonce),
			Store: kv.NewMemStore(), Ledger: realLedger, Sessions: seqCache, Chain: e.chain, Tx: ts,
			Tasks: e.tasks, Attempts: e.attempts, Streams: e.streams, Gate: e.gate, Evidence: e.evidence,
			GasBase: e.gasBase, GasPerEntry: e.gasPerEntry, GasPerByte: e.gasPerByte,
			BatchInterval: 5 * time.Second, Log: slog.New(slog.DiscardHandler),
		}, e.params)
		if err != nil {
			t.Fatal(err)
		}
		r.SetOrders(e.orders)

		// Sequence 1 enters Recorder while sequence 0 remains stuck in StateDispatching in realLedger.
		_ = realLedger.MarkAccepted(sid, 1)
		if err := r.Record(ctx, bundle(0xaa, 1, 11, 50)); err != nil {
			t.Fatal(err)
		}
		r.pack(ctx, 10)
		if got := len(ts.broadcasts()); got != 0 {
			t.Fatalf("height 10 broadcast %d txs while chain next_expected_sequence=0, want 0", got)
		}

		// Session cache learns on-chain next_expected_sequence advanced to 1 (even though local ledger
		// has not cleared sequence 0 yet): next pack at height 11 releases aa/1 immediately (< 3 blocks).
		seqCache.set(sid, 1)
		r.pack(ctx, 11)
		bcs := ts.broadcasts()
		if len(bcs) != 1 || !reflect.DeepEqual(entriesOf(bcs[0].msg), []string{"aa/1"}) {
			t.Fatalf("height 11 after chain sequence advance sent %v, want [aa/1]", bcs)
		}
	})

	t.Run("max_hold_blocks_releases_before_deadline", func(t *testing.T) {
		e := newEnv(t)
		realLedger, err := inflight.NewLedger(kv.NewMemStore())
		if err != nil {
			t.Fatal(err)
		}
		sid := sessionHex(0xab)
		sessReader := &staticSessionChain{
			state: chaincli.SessionState{
				SessionID: sid, Owner: "trueopen1user", BoundBuilder: builder, BoundChangeHeight: 1,
				NextExpectedSequence: 0, Balance: "100000", FrozenTotal: "0",
				FrozenDispatch: &taskv1.DispatchParamsV1{RecordDeadlineBlocks: 20, MaxOrderLifetimeBlocks: 200},
			},
			height: 10,
		}
		cache, err := inflight.NewSessionCache(inflight.SessionCacheConfig{
			Read: sessReader.read, LatestHeight: sessReader.latest, Ledger: realLedger,
		})
		if err != nil {
			t.Fatal(err)
		}
		pre, err := inflight.NewPrechecker(inflight.PrecheckConfig{
			Builder:  builder,
			Params:   inflight.Params{OrderFreshnessMarginBlocks: 5, BuilderMaxInflightPerSession: 16, MaxPendingPerSession: 16},
			Sessions: cache,
			Ledger:   realLedger,
		})
		if err != nil {
			t.Fatal(err)
		}
		for seq := uint64(0); seq < 3; seq++ {
			res, err := pre.Reserve(ctx, inflight.Order{
				SessionID: sid, Sequence: seq, TaskID: taskIDOf(0xab, seq), TaskHash: taskIDOf(0xab, seq),
				User: "trueopen1user", MaxFee: 100, EarliestSubmitHeight: 10, ExpireHeight: 50,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := realLedger.Commit(res.Reservation); err != nil {
				t.Fatal(err)
			}
		}

		seqCache := &fakeSessionSeqCache{}
		seqCache.set(sid, 0)
		ts := newTimedSubmitter()
		r, err := New(Config{
			ChainID: testChainID, Builder: builder, Signer: servicekey.Static(e.signer, testServiceNonce),
			Store: kv.NewMemStore(), Ledger: realLedger, Sessions: seqCache, Chain: e.chain, Tx: ts,
			Tasks: e.tasks, Attempts: e.attempts, Streams: e.streams, Gate: e.gate, Evidence: e.evidence,
			GasBase: e.gasBase, GasPerEntry: e.gasPerEntry, GasPerByte: e.gasPerByte,
			BatchInterval: 5 * time.Second, Log: slog.New(slog.DiscardHandler),
		}, e.params)
		if err != nil {
			t.Fatal(err)
		}
		r.SetOrders(e.orders)

		// Sequences 1 and 2 enter Recorder at height 10 while sequence 0 stays stuck indefinitely.
		_ = realLedger.MarkAccepted(sid, 1)
		_ = realLedger.MarkAccepted(sid, 2)
		if err := r.Record(ctx, bundle(0xab, 2, 12, 50)); err != nil {
			t.Fatal(err)
		}
		if err := r.Record(ctx, bundle(0xab, 1, 11, 50)); err != nil {
			t.Fatal(err)
		}

		for _, h := range []uint64{10, 11, 12} {
			r.pack(ctx, h)
			if got := len(ts.broadcasts()); got != 0 {
				t.Fatalf("height %d broadcast %d txs before MaxSameSessionHoldBlocks (%d), want 0", h, got, MaxSameSessionHoldBlocks)
			}
		}

		// At height 10 + MaxSameSessionHoldBlocks (13), hold timeout fires and broadcasts [ab/1, ab/2].
		r.pack(ctx, 10+MaxSameSessionHoldBlocks)
		bcs := ts.broadcasts()
		if len(bcs) != 1 || !reflect.DeepEqual(entriesOf(bcs[0].msg), []string{"ab/1", "ab/2"}) {
			t.Fatalf("height %d after MaxSameSessionHoldBlocks sent %v, want [ab/1 ab/2]", 10+MaxSameSessionHoldBlocks, bcs)
		}
	})
}

// Round-02 N5 Regression Test: Governance raising max_dispatch_record_bytes via SetParams clears
// cached oversize marks so previously-oversize entries are retried automatically without restart.
func TestRecorderSetParamsClearsOversizeMarksAndRetries(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	ts := newTimedSubmitter()

	tightParams := e.params
	tightParams.MaxBytes = 80 // smaller than any single DispatchRecordEntryV1

	r, err := New(Config{
		ChainID: testChainID, Builder: builder, Signer: servicekey.Static(e.signer, testServiceNonce),
		Store: kv.NewMemStore(), Ledger: e.ledger, Chain: e.chain, Tx: ts,
		Tasks: e.tasks, Attempts: e.attempts, Streams: e.streams, Gate: e.gate, Evidence: e.evidence,
		GasBase: e.gasBase, GasPerEntry: e.gasPerEntry, GasPerByte: e.gasPerByte,
		BatchInterval: 5 * time.Second, Log: slog.New(slog.DiscardHandler),
	}, tightParams)
	if err != nil {
		t.Fatal(err)
	}
	r.SetOrders(e.orders)

	if err := r.Record(ctx, bundle(0xcc, 0, 10, 50)); err != nil {
		t.Fatal(err)
	}
	r.pack(ctx, 10)
	if got := len(ts.broadcasts()); got != 0 {
		t.Fatalf("tight MaxBytes broadcast %d txs, want 0", got)
	}
	r.mu.Lock()
	markedOversize := len(r.tooLarge)
	waitingWhileOversize := r.waitingCount
	r.mu.Unlock()
	if markedOversize != 1 || waitingWhileOversize != 0 {
		t.Fatalf("tooLarge=%d waitingCount=%d, want 1 and 0", markedOversize, waitingWhileOversize)
	}

	// Governance raises max_dispatch_record_bytes; SetParams clears tooLarge and restores waitingCount.
	r.SetParams(e.params)
	r.mu.Lock()
	clearedOversize := len(r.tooLarge)
	waitingAfterRefresh := r.waitingCount
	r.mu.Unlock()
	if clearedOversize != 0 || waitingAfterRefresh != 1 {
		t.Fatalf("after SetParams: tooLarge=%d waitingCount=%d, want 0 and 1", clearedOversize, waitingAfterRefresh)
	}

	r.pack(ctx, 11)
	bcs := ts.broadcasts()
	if len(bcs) != 1 || !reflect.DeepEqual(entriesOf(bcs[0].msg), []string{"cc/0"}) {
		t.Fatalf("pack after SetParams sent %v, want [cc/0]", bcs)
	}
}
