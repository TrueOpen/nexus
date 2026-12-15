package v1receipt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	abciv1beta1 "cosmossdk.io/api/cosmos/base/abci/v1beta1"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/billingcheck"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/v1events"
)

const testSigner = "trueopen1builder"

// fakeChain is a chain with V1 receipts: it executes the batches the fake submitter broadcasts
// with the node's rules that matter to the outbox (replay of a held receipt applies the
// attestation once; a slow receipt waits for its check), at the next block.
type fakeChain struct {
	mu        sync.Mutex
	height    uint64
	params    *taskv1.TaskParamsV1
	receipts  map[string]*chainTask // by task id hex
	txs       map[string]chaincli.TxResult
	pending   []pendingTx
	tasks     map[string]TaskFacts
	attestErr error
	// rejectTask refuses the entry of these tasks (REJECTED in the response).
	rejectTask map[string]bool
	// rejectChecked refuses, as REJECTED inside a batch that goes through (the CHAINFIX1 contract),
	// an entry or attestation of these tasks that carries anything but the fallback fields.
	rejectChecked map[string]bool
	// rejectAttest refuses every attestation of these tasks (a lasting refusal, audit round 2 N5).
	rejectAttest map[string]bool
	// failTx fails the next n transactions as a whole (DeliverTx code).
	failTx int
	// dropTx swallows the next n broadcasts (never included).
	dropTx int
	// queries counts BillingAttestation reads.
	queries int
	// hideTx executes the transactions but never shows their results (a node without tx index).
	hideTx bool
	// receiptReads counts InferReceipt reads.
	receiptReads int
}

type chainTask struct {
	units       uint64
	status      taskv1.BillingCheckStatusV1
	attested    bool
	fields      Fields
	opsForce    bool
	fromBuilder bool // the receipt itself came in a Builder batch
	evidence    []*taskv1.EvidenceCommitmentV1
	attestCount int
}

type pendingTx struct {
	hash  string
	typeU string
	msg   proto.Message
}

func newFakeChain() *fakeChain {
	return &fakeChain{height: 100, receipts: map[string]*chainTask{}, txs: map[string]chaincli.TxResult{},
		tasks: map[string]TaskFacts{}, rejectTask: map[string]bool{}, rejectChecked: map[string]bool{}, rejectAttest: map[string]bool{},
		params: &taskv1.TaskParamsV1{SchemaVersion: 3,
			Batch:        &taskv1.BatchParamsV1{MaxBatchReceiptItems: 128, MaxBatchReceiptBytes: 1 << 20},
			Deadlines:    &taskv1.TaskDeadlineParamsV1{SelfRescueMarginBlocks: 5},
			Verification: &taskv1.VerificationParamsV1{V1ProtocolEnabled: true, SlowReceiptCheckWindowBlocks: 20, BillingAttestMaxHoldBlocks: 200, BatchSettlementPeriodBlocks: 600, PausePropagationGraceBlocks: 2},
		}}
}

func (c *fakeChain) LatestHeight(context.Context) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.height, nil
}

func (c *fakeChain) Params(context.Context) (*taskv1.TaskParamsV1, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.params, nil
}

func (c *fakeChain) BillingAttestation(_ context.Context, taskID string) (*taskv1.QueryTaskBillingAttestationResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.queries++
	if c.attestErr != nil {
		return nil, c.attestErr
	}
	t, ok := c.receipts[taskID]
	if !ok {
		return nil, fmt.Errorf("x: %w", chaincli.ErrNotFound)
	}
	return &taskv1.QueryTaskBillingAttestationResponse{BillingCheckStatus: t.status, HasBuilderBillingAttestation: t.attested,
		BuilderAttestedBillingUnits: t.fields.Units, BillingAnomalyClass: t.fields.Class}, nil
}

func (c *fakeChain) InferReceipt(_ context.Context, taskID string) (*taskv1.InferReceiptState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.receiptReads++
	t, ok := c.receipts[taskID]
	if !ok {
		return nil, fmt.Errorf("x: %w", chaincli.ErrNotFound)
	}
	return &taskv1.InferReceiptState{InferReceiptHash: []byte("h"), GeneratedTokenCount: t.units, RequiredEvidenceCommitments: t.evidence}, nil
}

func (c *fakeChain) Task(_ context.Context, taskID string) (TaskFacts, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f, ok := c.tasks[taskID]
	if !ok {
		return TaskFacts{TaskType: sharedv1.TaskType_TASK_TYPE_TEXT_GENERATION, ModelID: strings.Repeat("ab", 32)}, nil
	}
	return f, nil
}

func (c *fakeChain) QueryTx(_ context.Context, hash []byte) (chaincli.TxResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.txs[hex.EncodeToString(hash)]
	if !ok {
		return chaincli.TxResult{}, fmt.Errorf("x: %w", chaincli.ErrNotFound)
	}
	return r, nil
}

// workerSelfSubmits files a receipt through the slow channel.
func (c *fakeChain) workerSelfSubmits(taskID string, units uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.receipts[taskID] = &chainTask{units: units, status: taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_UNCHECKED_SLOW}
}

// mine executes the pending transactions in a new block.
func (c *fakeChain) mine() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.height++
	for _, p := range c.pending {
		if c.failTx > 0 {
			c.failTx--
			c.txs[p.hash] = chaincli.TxResult{Code: 11, Codespace: "sdk", Height: int64(c.height), RawLog: "out of gas"}
			continue
		}
		var results []*taskv1.BatchItemResultV1
		var respAny *anypb.Any
		switch m := p.msg.(type) {
		case *taskv1.MsgBatchSubmitInferReceipts:
			for i, e := range m.GetEntries() {
				st := c.applyEntry(e)
				results = append(results, &taskv1.BatchItemResultV1{ItemIndex: uint32(i), Status: st})
			}
			respAny, _ = anypb.New(&taskv1.MsgBatchSubmitInferReceiptsResponse{Results: results})
		case *taskv1.MsgAttestSlowReceipts:
			for i, it := range m.GetItems() {
				st := c.applyAttest(it)
				results = append(results, &taskv1.BatchItemResultV1{ItemIndex: uint32(i), Status: st})
			}
			respAny, _ = anypb.New(&taskv1.MsgAttestSlowReceiptsResponse{Results: results})
		}
		respAny.TypeUrl = "/" + strings.TrimPrefix(respAny.TypeUrl, "type.googleapis.com/")
		data, _ := proto.Marshal(&abciv1beta1.TxMsgData{MsgResponses: []*anypb.Any{respAny}})
		raw, _ := hex.DecodeString(p.hash)
		if !c.hideTx {
			c.txs[p.hash] = chaincli.TxResult{TxHash: raw, Height: int64(c.height), Data: data}
		}
	}
	c.pending = nil
}

// isFallback: PENDING + RULE_UNCOVERED, the fields the chain always takes.
func isFallback(f Fields) bool {
	return f.Status == taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING &&
		f.Class == taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED
}

func fieldsOfEntry(status taskv1.BillingCheckStatusV1, units uint64, class taskv1.BillingAnomalyClassV1, digest []byte) Fields {
	return Fields{Status: status, Units: units, Class: class, Digest: digest}
}

func (c *fakeChain) applyEntry(e *taskv1.BatchReceiptEntryV1) sharedv1.MutationStatusV1 {
	id := hex.EncodeToString(e.GetReceipt().GetTaskId())
	if c.rejectTask[id] {
		return sharedv1.MutationStatusV1_MUTATION_STATUS_V1_REJECTED
	}
	f := fieldsOfEntry(e.GetBillingStatus(), e.GetAttestedBillingUnits(), e.GetBillingAnomalyClass(), e.GetAttestedBillingDigest())
	if c.rejectChecked[id] && !isFallback(f) {
		return sharedv1.MutationStatusV1_MUTATION_STATUS_V1_REJECTED
	}
	if t, ok := c.receipts[id]; ok {
		if t.attested {
			return sharedv1.MutationStatusV1_MUTATION_STATUS_V1_NOOP
		}
		t.attested, t.fields, t.opsForce = true, f, e.GetOpsForceAudit()
		t.attestCount++
		if t.status == taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_UNCHECKED_SLOW {
			t.status = f.Status
		}
		return sharedv1.MutationStatusV1_MUTATION_STATUS_V1_APPLIED
	}
	c.receipts[id] = &chainTask{units: e.GetReceipt().GetGeneratedTokenCount(), status: f.Status, attested: true, fields: f,
		opsForce: e.GetOpsForceAudit(), fromBuilder: true, attestCount: 1}
	return sharedv1.MutationStatusV1_MUTATION_STATUS_V1_APPLIED
}

func (c *fakeChain) applyAttest(it *taskv1.SlowReceiptAttestationV1) sharedv1.MutationStatusV1 {
	id := hex.EncodeToString(it.GetTaskId())
	t, ok := c.receipts[id]
	if !ok {
		return sharedv1.MutationStatusV1_MUTATION_STATUS_V1_REJECTED
	}
	if t.attested {
		return sharedv1.MutationStatusV1_MUTATION_STATUS_V1_NOOP
	}
	if c.rejectAttest[id] || (c.rejectChecked[id] && !isFallback(fieldsOfEntry(it.GetBillingStatus(), it.GetAttestedBillingUnits(), it.GetBillingAnomalyClass(), it.GetAttestedBillingDigest()))) {
		return sharedv1.MutationStatusV1_MUTATION_STATUS_V1_REJECTED
	}
	t.attested = true
	t.attestCount++
	t.fields = fieldsOfEntry(it.GetBillingStatus(), it.GetAttestedBillingUnits(), it.GetBillingAnomalyClass(), it.GetAttestedBillingDigest())
	t.opsForce = it.GetOpsForceAudit()
	if t.status == taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_UNCHECKED_SLOW {
		t.status = t.fields.Status
	}
	return sharedv1.MutationStatusV1_MUTATION_STATUS_V1_APPLIED
}

// fakeSubmitter simulates with the node's whole-batch rules (field rule per entry, limits) and
// queues broadcasts into the fake chain.
type fakeSubmitter struct {
	chain *fakeChain
	mu    sync.Mutex
	// batches are the receipt batch sizes broadcast; attests the attestation batch sizes.
	batches []int
	attests []int
	// sims counts simulations; simRefuseUnnamed refuses any batch holding one of these tasks
	// without naming it; gasPerEntry is the simulated gas of one entry.
	sims             int
	simRefuseUnnamed map[string]bool
	// simRefuseVerified names these tasks' entries as refused while they carry VERIFIED (a rule
	// change on chain the local check does not know).
	simRefuseVerified map[string]bool
	gasPerEntry       uint64
	// crashAfterPersist panics the caller's goroutine right after persist (a crash between the
	// write of the hash and the broadcast).
	stopAfterPersist bool
	broadcasts       []string
}

func newFakeSubmitter(c *fakeChain) *fakeSubmitter {
	return &fakeSubmitter{chain: c, simRefuseUnnamed: map[string]bool{}, simRefuseVerified: map[string]bool{}, gasPerEntry: 100_000}
}

func (s *fakeSubmitter) SignerAddress() string { return testSigner }

func (s *fakeSubmitter) simulate(n int, check func() (int, error), unnamed bool) (chaincli.SimResult, error) {
	s.mu.Lock()
	s.sims++
	s.mu.Unlock()
	if i, err := check(); err != nil {
		return chaincli.SimResult{Error: fmt.Sprintf("rpc error: code = InvalidArgument desc = entries[%d]: %v", i, err)}, nil
	}
	if unnamed {
		return chaincli.SimResult{Error: "receipt batch exceeds its item or byte limit"}, nil
	}
	return chaincli.SimResult{OK: true, GasEstimate: uint64(n) * s.gasPerEntry}, nil
}

func (s *fakeSubmitter) SimulateBatchReceipts(_ context.Context, msg *taskv1.MsgBatchSubmitInferReceipts) (chaincli.SimResult, error) {
	unnamed := false
	for _, e := range msg.GetEntries() {
		if s.simRefuseUnnamed[hex.EncodeToString(e.GetReceipt().GetTaskId())] && len(msg.GetEntries()) > 1 {
			unnamed = true
		}
	}
	return s.simulate(len(msg.GetEntries()), func() (int, error) {
		for i, e := range msg.GetEntries() {
			if s.simRefuseVerified[hex.EncodeToString(e.GetReceipt().GetTaskId())] && e.GetBillingStatus() == taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_VERIFIED {
				return i, fmt.Errorf("a verified billing check is refused for this task")
			}
			f := fieldsOfEntry(e.GetBillingStatus(), e.GetAttestedBillingUnits(), e.GetBillingAnomalyClass(), e.GetAttestedBillingDigest())
			if err := ValidateFields(f, e.GetReceipt().GetGeneratedTokenCount()); err != nil {
				return i, err
			}
		}
		return 0, nil
	}, unnamed)
}

func (s *fakeSubmitter) SimulateAttestSlowReceipts(_ context.Context, msg *taskv1.MsgAttestSlowReceipts) (chaincli.SimResult, error) {
	return s.simulate(len(msg.GetItems()), func() (int, error) { return 0, nil }, false)
}

func (s *fakeSubmitter) broadcast(typeURL string, msg proto.Message, persist func([]byte) error) (chaincli.TxResult, error) {
	raw, _ := proto.Marshal(msg)
	sum := sha256.Sum256(append([]byte(typeURL), raw...))
	if persist != nil {
		if err := persist(sum[:]); err != nil {
			return chaincli.TxResult{}, &coordinator.SubmissionError{Phase: coordinator.SubmissionPrepare, Err: err}
		}
	}
	s.mu.Lock()
	stop := s.stopAfterPersist
	s.mu.Unlock()
	if stop {
		return chaincli.TxResult{}, &coordinator.SubmissionError{Phase: coordinator.SubmissionBroadcast, Err: fmt.Errorf("process died")}
	}
	hx := hex.EncodeToString(sum[:])
	s.chain.mu.Lock()
	if s.chain.dropTx > 0 {
		s.chain.dropTx--
	} else {
		s.chain.pending = append(s.chain.pending, pendingTx{hash: hx, typeU: typeURL, msg: proto.Clone(msg)})
	}
	s.chain.mu.Unlock()
	s.mu.Lock()
	s.broadcasts = append(s.broadcasts, hx)
	s.mu.Unlock()
	return chaincli.TxResult{TxHash: sum[:]}, nil
}

func (s *fakeSubmitter) SubmitBatchReceipts(_ context.Context, msg *taskv1.MsgBatchSubmitInferReceipts, _ uint64, persist func([]byte) error) (chaincli.TxResult, error) {
	res, err := s.broadcast(chaincli.TypeURLMsgBatchSubmitInferReceipts, msg, persist)
	if err == nil {
		s.mu.Lock()
		s.batches = append(s.batches, len(msg.GetEntries()))
		s.mu.Unlock()
	}
	return res, err
}

func (s *fakeSubmitter) SubmitAttestSlowReceipts(_ context.Context, msg *taskv1.MsgAttestSlowReceipts, _ uint64, persist func([]byte) error) (chaincli.TxResult, error) {
	res, err := s.broadcast(chaincli.TypeURLMsgAttestSlowReceipts, msg, persist)
	if err == nil {
		s.mu.Lock()
		s.attests = append(s.attests, len(msg.GetItems()))
		s.mu.Unlock()
	}
	return res, err
}

func (s *fakeSubmitter) batchSizes() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int(nil), s.batches...)
}

// fakeCoord answers for the coordinator.
type fakeCoord struct {
	mu         sync.Mutex
	v1         bool
	selected   bool
	sessions   map[string]string
	dispatched map[string]bool
	reconciles []string
	models     map[string]string
	// selectReads counts the Task Builder membership reads.
	selectReads int
}

func newFakeCoord() *fakeCoord {
	return &fakeCoord{v1: true, selected: true, sessions: map[string]string{}, dispatched: map[string]bool{}, models: map[string]string{}}
}

func (c *fakeCoord) V1Mode(context.Context, string) (bool, error) { return c.v1, nil }
func (c *fakeCoord) V1SelectedTaskBuilder(context.Context, string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.selectReads++
	if c.selected {
		return nil
	}
	return coordinator.ErrNotSelectedTaskBuilder
}
func (c *fakeCoord) V1RequestTaskReconcile(taskID, _ string) {
	c.mu.Lock()
	c.reconciles = append(c.reconciles, taskID)
	c.mu.Unlock()
}
func (c *fakeCoord) V1TaskModel(taskID string) (string, bool) {
	m, ok := c.models[taskID]
	return m, ok
}
func (c *fakeCoord) V1DispatchedHere(taskID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dispatched[taskID]
}
func (c *fakeCoord) SessionForTask(_ context.Context, taskID string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.sessions[taskID]
	if !ok {
		return "", coordinator.ErrTaskNotFound
	}
	return s, nil
}

// fakeOutcomes is the D5 service.
type fakeOutcomes struct {
	mu      sync.Mutex
	enabled bool
	byTask  map[string]billingcheck.TaskBillingOutcome
}

func (o *fakeOutcomes) Enabled() bool { return o.enabled }
func (o *fakeOutcomes) LookupSessionTaskOutcome(_, taskID string) (billingcheck.TaskBillingOutcome, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	v, ok := o.byTask[taskID]
	return v, ok
}
func (o *fakeOutcomes) set(taskID string, v billingcheck.TaskBillingOutcome) {
	o.mu.Lock()
	o.byTask[taskID] = v
	o.mu.Unlock()
}

type harness struct {
	t     *testing.T
	store kv.Store
	chain *fakeChain
	sub   *fakeSubmitter
	coord *fakeCoord
	out   *fakeOutcomes
	svc   *Service
	cfg   Config
}

func newHarness(t *testing.T, store kv.Store) *harness {
	t.Helper()
	if store == nil {
		store = kv.NewMemStore()
	}
	chain := newFakeChain()
	h := &harness{t: t, store: store, chain: chain, sub: newFakeSubmitter(chain), coord: newFakeCoord(),
		out: &fakeOutcomes{byTask: map[string]billingcheck.TaskBillingOutcome{}},
		cfg: Config{BatchInterval: 200 * time.Millisecond, OutcomeWait: 300 * time.Millisecond, Tick: 5 * time.Millisecond, HeightPoll: 5 * time.Millisecond}}
	return h
}

func (h *harness) start() {
	h.t.Helper()
	h.svc = New(h.cfg, Deps{Store: h.store, Chain: h.chain, Submit: h.sub, Outcomes: h.out, Coord: h.coord,
		Pauses: NewPauseSet(nil, true)})
	if err := h.svc.Start(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = h.svc.Stop(context.Background()) })
}

func (h *harness) stop() { _ = h.svc.Stop(context.Background()) }

func taskIDOf(name string) string {
	sum := sha256.Sum256([]byte("task|" + name))
	return hex.EncodeToString(sum[:])
}

func testReceipt(taskID string, units uint64, expiry uint64) *taskv1.InferReceiptV3 {
	id, _ := hex.DecodeString(taskID)
	return &taskv1.InferReceiptV3{TaskId: id, GeneratedTokenCount: units, ExpiryHeight: expiry,
		RequiredEvidenceCommitments: []*taskv1.EvidenceCommitmentV1{{EvidenceKind: sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_VALUE_OPENING}}}
}

func (h *harness) enqueue(name string, units uint64, primary bool) string {
	h.t.Helper()
	id := taskIDOf(name)
	if err := h.svc.EnqueueReceipt(coordinator.V1ReceiptItem{SessionID: "s", TaskID: id, Receipt: testReceipt(id, units, 10_000),
		Worker: "w1", InferDeadlineHeight: 5_000, Primary: primary}); err != nil {
		h.t.Fatal(err)
	}
	return id
}

// eventually polls cond (mining a block between tries when mine is set).
func (h *harness) eventually(what string, mine bool, cond func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			h.t.Fatalf("timed out waiting for %s", what)
		}
		if mine {
			h.chain.mine()
		}
		time.Sleep(15 * time.Millisecond)
	}
}

func (h *harness) chainTask(id string) (chainTask, bool) {
	h.chain.mu.Lock()
	defer h.chain.mu.Unlock()
	t, ok := h.chain.receipts[id]
	if !ok {
		return chainTask{}, false
	}
	return *t, true
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func v1eventOf(name string, msg proto.Message, height uint64) v1events.Event {
	return v1events.Event{Name: name, Position: v1events.Position{Height: height}, Msg: msg}
}

// fakeEnvs is the CHAINFIX1 environment class source.
type fakeEnvs struct {
	mu      sync.Mutex
	classes map[string]string // operator|model hex -> class
	pauses  []PauseRow
	at      uint64 // the height the pause list is read at
	reads   int
}

func (e *fakeEnvs) OperatorEnvClass(_ context.Context, operator string, modelID []byte) (string, bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reads++
	c, ok := e.classes[operator+"|"+hex.EncodeToString(modelID)]
	return c, ok, nil
}

func (e *fakeEnvs) ModelEnvPauses(context.Context) ([]PauseRow, uint64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]PauseRow(nil), e.pauses...), e.at, nil
}

func protoMarshal(m proto.Message) ([]byte, error) { return proto.Marshal(m) }
