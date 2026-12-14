package coordinator

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/types"
)

// Audit round 1 #3: a receipt whose task's V1 mode stays unreadable is not held forever: near its
// deadline, with the chain running V1, it goes to the outbox.
func TestUnreadableModeEscalatesNearTheDeadline(t *testing.T) {
	f := newV1Fixture(t, true, errors.New("task has no parameter version binding"))
	if err := f.c.OnInferReceipt(context.Background(), f.receipt); err != nil {
		t.Fatal(err)
	}
	fsm := f.fsm(t)
	fsm.onHeight(150)
	time.Sleep(30 * time.Millisecond)
	if n, _ := f.sink.counts(); n != 0 {
		t.Fatal("queued before the escalation point")
	}
	f.sink.mu.Lock()
	f.sink.escalateFrom = 160
	f.sink.mu.Unlock()
	fsm.onHeight(161)
	waitFor(t, "escalated into the outbox", func() bool { n, _ := f.sink.counts(); return n == 1 })
	f.sub.mu.Lock()
	defer f.sub.mu.Unlock()
	if len(f.sub.openVerify) != 0 {
		t.Fatal("escalation must never produce a single receipt")
	}
	fsm.mu.Lock()
	defer fsm.mu.Unlock()
	if !fsm.v1ModeAlerted {
		t.Fatal("the unreadable-mode alert did not fire")
	}
}

// Audit round 1 #13: a non-dispatching Task Builder routes a V1 diffusion receipt to the outbox
// before it reads the task (a read the chain can fail for V1 tasks, CHAINFIX1 defect 2).
func TestExternalDiffusionReceiptRoutesBeforeTheTaskRead(t *testing.T) {
	ctx := context.Background()
	taskID := strings.Repeat("12", 32)
	chain := newExtRelayChainFake()
	chain.builders[taskID] = chaincli.TaskBuilderSelectionState{TaskID: taskID,
		SelectedBuilders: []string{testOperator("other-builder"), testBuilderSelf}, SelectedCount: 2, BodyStatus: "ACTIVE"}
	chain.taskErr = errors.New("rpc error: code = Internal desc = anchor-only verifier assignment carries a selection commitment")
	c, sub := newExternalRelayCoordinator(t, chain)
	sink := &fakeV1Sink{}
	c.SetV1Receipts(sink)
	c.SetV1ModeSource(&safeFrozen{v1: map[string]bool{taskID: true}})
	receipt := types.InferReceiptSubmission{
		SchemaVersion: nodecontract.InferReceiptSchemaVersionV3, ChainID: testChainID, SessionID: strings.Repeat("22", 32),
		TaskID: taskID, TaskHash: strings.Repeat("33", 32), WorkerAddress: testOperator("diff-worker"), ServiceAuthorizationNonce: 1,
		GenerationParamsDigest: bytes.Repeat([]byte{0x55}, 32), ExpiryHeight: 1200, OutputHash: bytes.Repeat([]byte{0x44}, 32),
		OutputSizeBytes: 128, OutputLeafCount: 1, GeneratedTokenCount: 420, DispatchTicketHash: bytes.Repeat([]byte{0x66}, 32),
		OutputKeyCommitment: make([]byte, 32), WorkerTokenKeyCommitment: make([]byte, 32), WorkerValueKeyCommitment: make([]byte, 32),
		CiphertextOutputRoot: make([]byte, 32), WorkerServiceSignature: make([]byte, 64), InferReceiptHash: bytes.Repeat([]byte{0x77}, 32),
		EvidenceCommitments: []types.EvidenceCommitment{{Kind: uint32(sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING),
			HashOrRoot: bytes.Repeat([]byte{0xaa}, 32), EncodedSizeBytes: 512}},
	}
	if err := c.OnDiffusionInferReceipt(ctx, receipt); err != nil {
		t.Fatalf("OnDiffusionInferReceipt: %v", err)
	}
	if n, _ := sink.counts(); n != 1 {
		t.Fatalf("outbox items %d", n)
	}
	sink.mu.Lock()
	item := sink.items[0]
	sink.mu.Unlock()
	if item.Primary || item.Receipt.GetGeneratedTokenCount() != 420 || item.InferDeadlineHeight != 0 {
		t.Fatalf("item %+v", item)
	}
	if len(sub.openVerify) != 0 {
		t.Fatalf("single receipts %d", len(sub.openVerify))
	}

	// Audit round 2 N4: with the task readable (CHAINFIX1), the winner is checked and the infer
	// deadline taken from the task.
	chain.mu.Lock()
	chain.taskErr = nil
	task := chaincli.OnChainTask{TaskID: taskID, SessionID: receipt.SessionID, Winner: testOperator("someone-else")}
	task.Assignment.InferDeadlineHeight = 777
	chain.tasks[taskID] = task
	chain.mu.Unlock()
	if err := c.OnDiffusionInferReceipt(ctx, receipt); !errors.Is(err, types.ErrUnauthorized) {
		t.Fatalf("a receipt of another worker: %v", err)
	}
	if n, _ := sink.counts(); n != 1 {
		t.Fatalf("a receipt of another worker was queued (%d)", n)
	}
	chain.mu.Lock()
	task.Winner = receipt.WorkerAddress
	chain.tasks[taskID] = task
	chain.mu.Unlock()
	if err := c.OnDiffusionInferReceipt(ctx, receipt); err != nil {
		t.Fatalf("winner's receipt: %v", err)
	}
	sink.mu.Lock()
	last := sink.items[len(sink.items)-1]
	sink.mu.Unlock()
	if last.InferDeadlineHeight != 777 {
		t.Fatalf("infer deadline %d, want 777 from the task", last.InferDeadlineHeight)
	}
}

// Audit round 1 #7: a V1 receipt send yields to a dispatch record waiting for the sequence lock.
func TestV1ReceiptSendsYieldToDispatchRecords(t *testing.T) {
	sg, err := signer.NewFromHex(testKeyHex, "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	chain := &captureChain{acc: chaincli.AccountInfo{AccountNumber: 7, Sequence: 42}}
	sub := NewSignedSubmitter(slog.New(slog.NewTextHandler(io.Discard, nil)), chain, chain, sg, sg,
		config.ChainConfig{ChainID: "trueopen-localnet", GasLimit: 200000}).(*defaultSubmitter)
	sub.recordWaiting.Add(1) // a record is queued for the lock
	go func() {
		time.Sleep(60 * time.Millisecond)
		sub.recordWaiting.Add(-1)
	}()
	start := time.Now()
	msg := &taskv1.MsgBatchSubmitInferReceipts{SubmitterAddress: sg.Address(), Entries: []*taskv1.BatchReceiptEntryV1{{
		Receipt: testInferReceiptV1("trueopen1worker"), BillingStatus: taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING,
		BillingAnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED, AttestedBillingUnits: 3}}}
	if _, err := sub.SubmitBatchReceipts(context.Background(), msg, 300_000, nil); err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(start); waited < 50*time.Millisecond {
		t.Fatalf("did not yield to the queued record (%s)", waited)
	}
	if st := sub.SeqLockStats(); st.V1Yields != 1 {
		t.Fatalf("lock stats %+v", st)
	}
}
