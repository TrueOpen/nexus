package coordinator

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/relay"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/types"
)

// safeFrozen is a concurrency-safe frozen parameter source whose answer can change.
type safeFrozen struct {
	mu  sync.Mutex
	v1  map[string]bool
	err error
}

func (f *safeFrozen) QueryTaskFrozenParams(_ context.Context, taskID string) (*taskv1.TaskParamsV1, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return v1Params(3, f.v1[taskID]), nil
}

type fakeV1Sink struct {
	mu    sync.Mutex
	items []V1ReceiptItem
	notes []V1ReceiptOnChain
	err   error
	// escalateFrom: EscalateUnknownMode answers true from this height (0: never).
	escalateFrom uint64
}

func (s *fakeV1Sink) EnqueueReceipt(item V1ReceiptItem) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.items = append(s.items, item)
	return nil
}

func (s *fakeV1Sink) NoteReceiptOnChain(n V1ReceiptOnChain) {
	s.mu.Lock()
	s.notes = append(s.notes, n)
	s.mu.Unlock()
}

func (s *fakeV1Sink) EscalateUnknownMode(inferDeadline, expiry, height uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.escalateFrom != 0 && height >= s.escalateFrom
}

func (s *fakeV1Sink) counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items), len(s.notes)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type v1Fixture struct {
	c       *Coordinator
	sub     *fakeSubmitter
	sink    *fakeV1Sink
	frozen  *safeFrozen
	session string
	task    string
	winner  string
	receipt types.InferReceiptSubmission
}

func newV1Fixture(t *testing.T, v1 bool, frozenErr ...error) *v1Fixture {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	c := New(log, chaincli.NewStub(log, config.ChainConfig{}), relay.NewMem(log), kv.NewMemStore(), testBuilderSelf, testChainID)
	enableTestBuilderMessages(c)
	f := &v1Fixture{c: c, sub: &fakeSubmitter{}, sink: &fakeV1Sink{}, session: "sess-v1", task: testTaskID("v1-task"),
		winner: testOperator("worker-v1")}
	f.frozen = &safeFrozen{v1: map[string]bool{f.task: v1}}
	if len(frozenErr) > 0 {
		f.frozen.err = frozenErr[0]
	}
	c.submit = f.sub
	c.SetResultReadiness(&fakeResultReadiness{ready: true})
	c.SetV1ModeSource(f.frozen)
	c.SetV1Receipts(f.sink)
	if err := trackTestOrder(c, testCurrentOrder(f.session, f.task, testUserAddress)); err != nil {
		t.Fatal(err)
	}
	recordTestWinner(c, f.session, f.task, f.winner, 101)
	out := sha256.Sum256([]byte("v1-output"))
	rh := sha256.Sum256([]byte("v1-receipt"))
	f.receipt = testInferReceipt(f.session, f.task, f.winner, out[:])
	f.receipt.InferReceiptHash = rh[:]
	f.receipt.GeneratedTokenCount = 12
	return f
}

func (f *v1Fixture) fsm(t *testing.T) *taskFSM {
	fsm, ok := f.c.getFSM(f.session, f.task)
	if !ok {
		t.Fatal("no fsm")
	}
	return fsm
}

// Defence 1 of the plan: a V1 task's receipt goes to the batch outbox and never out as a single
// MsgSubmitInferReceipt, and the pre-V1 flows the chain refuses for it are not run.
func TestV1TaskReceiptGoesToTheOutboxNeverAsASingleReceipt(t *testing.T) {
	f := newV1Fixture(t, true)
	if err := f.c.OnInferReceipt(context.Background(), f.receipt); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "receipt queued", func() bool { n, _ := f.sink.counts(); return n == 1 })
	f.sub.mu.Lock()
	single := len(f.sub.openVerify)
	f.sub.mu.Unlock()
	if single != 0 {
		t.Fatalf("a V1 receipt went out as MsgSubmitInferReceipt (%d)", single)
	}
	f.sink.mu.Lock()
	item := f.sink.items[0]
	f.sink.mu.Unlock()
	if item.TaskID != f.task || item.Worker != f.winner || item.Receipt.GetGeneratedTokenCount() != 12 || item.ModelID == "" {
		t.Fatalf("item %+v", item)
	}
	// Retries of every trigger do not queue it twice or send it single.
	fsm := f.fsm(t)
	for h := uint64(102); h < 106; h++ {
		fsm.onHeight(h)
	}
	if n, _ := f.sink.counts(); n != 1 {
		t.Fatalf("queued %d times", n)
	}
	// The chain took it: the outbox is told once; OPEN_VERIFY, hand-raise proposals and settle stay off.
	fsm.onInferReceiptAccepted()
	fsm.onInferReceiptAccepted()
	if _, notes := f.sink.counts(); notes != 1 {
		t.Fatalf("receipt-on-chain notes %d", notes)
	}
	fsm.mu.Lock()
	published := fsm.openVerifyPublished
	fsm.state = types.Verifying
	fsm.setSettleStageLocked(settleStage{ready: true, deadline: 500})
	fsm.trySettle()
	fsm.mu.Unlock()
	f.sub.mu.Lock()
	defer f.sub.mu.Unlock()
	if published || len(f.sub.settle) != 0 || len(f.sub.verifierHandraises) != 0 {
		t.Fatalf("pre-V1 flow ran for a V1 task: open_verify=%v settle=%d proposals=%d", published, len(f.sub.settle), len(f.sub.verifierHandraises))
	}
	// A Verifier relay for it is refused.
	fsm.mu.Lock()
	err := fsm.verifyRelayPreconditionsLocked(mustHex32(f.task), 1, testOperator("v"))
	fsm.mu.Unlock()
	if !errors.Is(err, types.ErrFailedPrecondition) {
		t.Fatalf("relay precondition: %v", err)
	}
}

func TestPreV1TaskKeepsTheSingleReceipt(t *testing.T) {
	f := newV1Fixture(t, false)
	if err := f.c.OnInferReceipt(context.Background(), f.receipt); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "single receipt", func() bool {
		f.sub.mu.Lock()
		defer f.sub.mu.Unlock()
		return len(f.sub.openVerify) == 1
	})
	if n, _ := f.sink.counts(); n != 0 {
		t.Fatal("a pre-V1 receipt went to the V1 outbox")
	}
}

// While the task's V1 mode cannot be read, its receipt waits: it is neither sent single nor
// guessed into the outbox; once the mode is read it goes on.
func TestUnreadableV1ModeHoldsTheReceipt(t *testing.T) {
	// The prefetch at the dispatch record fails too: no mode cached.
	f := newV1Fixture(t, true, errors.New("node unreachable"))
	if err := f.c.OnInferReceipt(context.Background(), f.receipt); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	fsm := f.fsm(t)
	fsm.onHeight(102)
	time.Sleep(50 * time.Millisecond)
	f.sub.mu.Lock()
	single := len(f.sub.openVerify)
	f.sub.mu.Unlock()
	if n, _ := f.sink.counts(); n != 0 || single != 0 {
		t.Fatalf("receipt moved with an unknown mode: outbox %d single %d", n, single)
	}
	f.frozen.mu.Lock()
	f.frozen.err = nil
	f.frozen.mu.Unlock()
	fsm.onHeight(103)
	waitFor(t, "queued once readable", func() bool { n, _ := f.sink.counts(); return n == 1 })
}

func TestOutboxRefusalIsRetriedOnTheNextBlock(t *testing.T) {
	f := newV1Fixture(t, true)
	f.sink.err = errors.New("disk full")
	if err := f.c.OnInferReceipt(context.Background(), f.receipt); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "mode known", func() bool {
		fsm := f.fsm(t)
		fsm.mu.Lock()
		defer fsm.mu.Unlock()
		return fsm.v1Mode == v1ModeOn
	})
	f.sink.mu.Lock()
	f.sink.err = nil
	f.sink.mu.Unlock()
	f.fsm(t).onHeight(150)
	waitFor(t, "queued on retry", func() bool { n, _ := f.sink.counts(); return n == 1 })
}

// The last line of defence 1: the shared submitter refuses MsgSubmitInferReceipt for a V1 task, or
// one whose mode is unreadable, whoever calls it.
func TestSingleReceiptGuardRefusesV1Tasks(t *testing.T) {
	sg, err := signer.NewFromHex(testKeyHex, "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	chain := &captureChain{acc: chaincli.AccountInfo{AccountNumber: 7, Sequence: 42}}
	sub := NewSignedSubmitter(slog.New(slog.NewTextHandler(io.Discard, nil)), chain, chain, sg, sg,
		config.ChainConfig{ChainID: "trueopen-localnet", GasLimit: 200000})
	c := &Coordinator{}
	v1Task, oldTask, unknownTask := testTaskID("guard-v1"), testTaskID("guard-old"), testTaskID("guard-unknown")
	src := &safeFrozen{v1: map[string]bool{v1Task: true, oldTask: false}}
	c.SetV1ModeSource(guardSource{src, unknownTask})
	var blocked []string
	sub.(SingleReceiptGuardSetter).SetSingleReceiptGuard(c.V1SingleReceiptGuard(func(id string, _ bool, _ error) { blocked = append(blocked, id) }))
	for _, tc := range []struct {
		task string
		ok   bool
	}{{v1Task, false}, {unknownTask, false}, {oldTask, true}} {
		_, err := sub.SubmitOpenVerify(context.Background(), chaincli.OpenVerifyTx{TaskID: tc.task,
			InferReceipt: testInferReceiptV1("trueopen1worker"), Submitter: sg.Address()})
		if tc.ok != (err == nil) {
			t.Fatalf("task %s: err = %v", tc.task, err)
		}
		if !tc.ok && !errors.Is(err, ErrV1SingleReceipt) {
			t.Fatalf("task %s: err = %v, want ErrV1SingleReceipt", tc.task, err)
		}
	}
	if len(chain.broadcast) != 1 || len(blocked) != 2 {
		t.Fatalf("broadcasts %d blocked %v", len(chain.broadcast), blocked)
	}
}

type guardSource struct {
	*safeFrozen
	failing string
}

func (g guardSource) QueryTaskFrozenParams(ctx context.Context, taskID string) (*taskv1.TaskParamsV1, error) {
	if taskID == g.failing {
		return nil, errors.New("unreadable")
	}
	return g.safeFrozen.QueryTaskFrozenParams(ctx, taskID)
}

// The receipt batch is signed with the gas asked for, the hash is stored before the broadcast,
// and it is the hash of the bytes broadcast.
func TestBatchReceiptSubmissionPersistsTheHashBeforeTheBroadcast(t *testing.T) {
	sg, err := signer.NewFromHex(testKeyHex, "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	chain := &captureChain{acc: chaincli.AccountInfo{AccountNumber: 7, Sequence: 42}}
	sub := NewSignedSubmitter(slog.New(slog.NewTextHandler(io.Discard, nil)), chain, chain, sg, sg,
		config.ChainConfig{ChainID: "trueopen-localnet", GasLimit: 200000}).(V1ReceiptSubmitter)
	msg := &taskv1.MsgBatchSubmitInferReceipts{SubmitterAddress: sg.Address(), Entries: []*taskv1.BatchReceiptEntryV1{{
		Receipt: testInferReceiptV1("trueopen1worker"), BillingStatus: taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING,
		BillingAnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED, AttestedBillingUnits: 3}}}
	var persisted []byte
	broadcastsAtPersist := -1
	if _, err := sub.SubmitBatchReceipts(context.Background(), msg, 777_000, func(h []byte) error {
		persisted = append([]byte(nil), h...)
		broadcastsAtPersist = len(chain.broadcast)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(chain.broadcast) != 1 || broadcastsAtPersist != 0 {
		t.Fatalf("persist must precede the broadcast: %d %d", len(chain.broadcast), broadcastsAtPersist)
	}
	sum := sha256.Sum256(chain.broadcast[0])
	if string(sum[:]) != string(persisted) {
		t.Fatal("persisted hash is not the broadcast transaction's")
	}
	body, auth := decodeBuilderTx(t, chain.broadcast[0])
	if auth.GetFee().GetGasLimit() != 777_000 || body.GetMessages()[0].GetTypeUrl() != chaincli.TypeURLMsgBatchSubmitInferReceipts {
		t.Fatalf("gas %d type %s", auth.GetFee().GetGasLimit(), body.GetMessages()[0].GetTypeUrl())
	}
	var got taskv1.MsgBatchSubmitInferReceipts
	if err := proto.Unmarshal(body.GetMessages()[0].GetValue(), &got); err != nil || len(got.GetEntries()) != 1 {
		t.Fatalf("decoded %v %v", &got, err)
	}
	// A persist failure broadcasts nothing.
	if _, err := sub.SubmitAttestSlowReceipts(context.Background(), &taskv1.MsgAttestSlowReceipts{SubmitterAddress: sg.Address(),
		Items: []*taskv1.SlowReceiptAttestationV1{{TaskId: make([]byte, 32)}}}, 300_000, func([]byte) error { return errors.New("disk") }); err == nil {
		t.Fatal("persist failure must fail the submission")
	}
	if len(chain.broadcast) != 1 {
		t.Fatal("broadcast despite the persist failure")
	}
}
