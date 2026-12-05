package coordinator

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/taskdata"
	"github.com/TrueOpen/nexus/internal/types"
)

type spyDiffusionOutputs struct {
	mu         sync.Mutex
	readyCalls []struct{ sessionID, taskID, outputHash string }
	discards   []struct{ sessionID, taskID, taskHash string }
}

func (s *spyDiffusionOutputs) MarkDiffusionOutputReady(_ context.Context, sessionID, taskID string, outputHash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.readyCalls = append(s.readyCalls, struct{ sessionID, taskID, outputHash string }{
		sessionID: sessionID, taskID: taskID, outputHash: hex.EncodeToString(outputHash),
	})
	return nil
}

func (s *spyDiffusionOutputs) DiscardUnacceptedDiffusionOutput(_ context.Context, sessionID, taskID, taskHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.discards = append(s.discards, struct{ sessionID, taskID, taskHash string }{
		sessionID: sessionID, taskID: taskID, taskHash: taskHash,
	})
	return nil
}

type notReadyStub struct{}

func (notReadyStub) ResultReady(context.Context, taskdata.ResultReadyQuery) (bool, error) {
	return false, nil
}

func TestDiffusionReceiptBypassesDataReadyHold(t *testing.T) {
	fsm := &taskFSM{
		resultReadiness: notReadyStub{},
		inferReceipt: types.InferReceiptSubmission{
			SchemaVersion: nodecontract.InferReceiptSchemaVersionV3,
			EvidenceCommitments: []types.EvidenceCommitment{{
				Kind:             uint32(sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING),
				HashOrRoot:       bytes.Repeat([]byte{0xaa}, 32),
				EncodedSizeBytes: 1024,
			}},
		},
	}
	if !fsm.diffusionReceiptLocked() {
		t.Fatal("expected single WORKER_ANCHOR_OPENING receipt to be classified as diffusion")
	}
	if fsm.receiptWaitsForDataReadyLocked() {
		t.Fatal("version-3 diffusion receipt must NOT wait for text FinalizeTaskResult data-ready")
	}

	// Text anchor receipt (3 commitments) still waits for data-ready.
	fsm.inferReceipt.EvidenceCommitments = append(fsm.inferReceipt.EvidenceCommitments,
		types.EvidenceCommitment{Kind: uint32(sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_TOKEN_OPENING)},
		types.EvidenceCommitment{Kind: uint32(sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_VALUE_OPENING)},
	)
	if fsm.diffusionReceiptLocked() {
		t.Fatal("3-commitment text receipt must not be classified as diffusion")
	}
	if !fsm.receiptWaitsForDataReadyLocked() {
		t.Fatal("3-commitment text receipt must still wait for data-ready")
	}
}

func TestOnDiffusionInferReceiptExternalTaskBuilderRelay(t *testing.T) {
	ctx := context.Background()
	taskID := strings.Repeat("11", 32)
	sessionID := strings.Repeat("22", 32)
	taskHash := strings.Repeat("33", 32)
	outputHash := bytes.Repeat([]byte{0x44}, 32)
	workerAddr := testOperator("diff-worker")

	chain := newExtRelayChainFake()
	chain.builders[taskID] = chaincli.TaskBuilderSelectionState{
		TaskID:           taskID,
		SelectedBuilders: []string{testOperator("other-builder"), testBuilderSelf},
		SelectedCount:    2,
		BodyStatus:       "ACTIVE",
	}
	chain.tasks[taskID] = chaincli.OnChainTask{
		SessionID:       sessionID,
		TaskID:          taskID,
		Winner:          workerAddr,
		ReceiptAccepted: false,
	}

	c, sub := newExternalRelayCoordinator(t, chain)

	receipt := types.InferReceiptSubmission{
		SchemaVersion:             nodecontract.InferReceiptSchemaVersionV3,
		ChainID:                   testChainID,
		SessionID:                 sessionID,
		TaskID:                    taskID,
		TaskHash:                  taskHash,
		WorkerAddress:             workerAddr,
		ServiceAuthorizationNonce: 1,
		GenerationParamsDigest:    bytes.Repeat([]byte{0x55}, 32),
		ExpiryHeight:              1200,
		OutputHash:                outputHash,
		OutputSizeBytes:           128,
		OutputLeafCount:           1,
		GeneratedTokenCount:       0,
		DispatchTicketHash:        bytes.Repeat([]byte{0x66}, 32),
		OutputKeyCommitment:       make([]byte, 32),
		WorkerTokenKeyCommitment:  make([]byte, 32),
		WorkerValueKeyCommitment:  make([]byte, 32),
		CiphertextOutputRoot:      make([]byte, 32),
		WorkerServiceSignature:    make([]byte, 64),
		InferReceiptHash:          bytes.Repeat([]byte{0x77}, 32),
		EvidenceCommitments: []types.EvidenceCommitment{{
			Kind:             uint32(sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING),
			HashOrRoot:       bytes.Repeat([]byte{0xaa}, 32),
			EncodedSizeBytes: 512,
		}},
	}

	// Non-dispatching selected Task Builder submits MsgSubmitInferReceipt directly.
	if err := c.OnDiffusionInferReceipt(ctx, receipt); err != nil {
		t.Fatalf("OnDiffusionInferReceipt selected Task Builder: %v", err)
	}
	if len(sub.openVerify) != 1 {
		t.Fatalf("openVerify submissions = %d, want 1", len(sub.openVerify))
	}

	// Once already accepted on chain, relay is a no-op.
	chain.tasks[taskID] = chaincli.OnChainTask{
		SessionID:       sessionID,
		TaskID:          taskID,
		Winner:          workerAddr,
		ReceiptAccepted: true,
		InferReceipt: chaincli.InferReceiptState{
			OutputHash: hex.EncodeToString(outputHash),
		},
	}
	if err := c.OnDiffusionInferReceipt(ctx, receipt); err != nil {
		t.Fatalf("OnDiffusionInferReceipt already accepted: %v", err)
	}
	if len(sub.openVerify) != 1 {
		t.Fatalf("expected no duplicate submission after chain acceptance, got %d", len(sub.openVerify))
	}

	// Non-selected Builder is rejected (use a fresh taskID so the positive Task Builder cache is not hit).
	otherTaskID := strings.Repeat("99", 32)
	chain.builders[otherTaskID] = chaincli.TaskBuilderSelectionState{
		TaskID:           otherTaskID,
		SelectedBuilders: []string{testOperator("other-builder")},
		SelectedCount:    1,
		BodyStatus:       "ACTIVE",
	}
	otherReceipt := receipt
	otherReceipt.TaskID = otherTaskID
	if err := c.OnDiffusionInferReceipt(ctx, otherReceipt); !errors.Is(err, types.ErrUnauthorized) {
		t.Fatalf("non-selected Builder err = %v, want ErrUnauthorized", err)
	}
}

func TestDiffusionOutputPromoteAndDiscardHooks(t *testing.T) {
	spy := &spyDiffusionOutputs{}
	chain := newExtRelayChainFake()
	c, _ := newExternalRelayCoordinator(t, chain, WithDiffusionOutputStore(spy))

	sessionID := strings.Repeat("22", 32)
	taskID := strings.Repeat("11", 32)
	taskHash := strings.Repeat("33", 32)
	outputHash := strings.Repeat("44", 32)

	fsm := &taskFSM{
		sessionID: sessionID,
		taskID:    taskID,
		order:     types.Order{TaskHash: taskHash},
	}
	c.promoteDiffusionOutput(fsm, chaincli.OnChainTask{
		SessionID:       sessionID,
		TaskID:          taskID,
		ReceiptAccepted: true,
		InferReceipt: chaincli.InferReceiptState{
			OutputHash: outputHash,
		},
	})
	if len(spy.readyCalls) != 1 || spy.readyCalls[0].outputHash != outputHash {
		t.Fatalf("readyCalls = %+v, want outputHash=%s", spy.readyCalls, outputHash)
	}

	c.discardDiffusionOutput(fsm)
	if len(spy.discards) != 1 || spy.discards[0].taskHash != taskHash {
		t.Fatalf("discards = %+v, want taskHash=%s", spy.discards, taskHash)
	}
}

func TestLocalTaskMetaPopulatesGenerationParamsDigest(t *testing.T) {
	chain := newExtRelayChainFake()
	c, _ := newExternalRelayCoordinator(t, chain)

	sessionID := strings.Repeat("22", 32)
	taskID := strings.Repeat("11", 32)
	modelID := bytes.Repeat([]byte{0x5a}, 32)
	order := &taskv1.TaskOrderV3{
		ModelId:            modelID,
		ProfileVersion:     3,
		TaskType:           sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
		OutputBudgetBucket: 1,
		GenerationParams: &taskv1.GenerationParamsV1{
			GenerationParamsSchemaVersion: 1,
			MaxOutputTokens:               20,
			MaxOutputDuration:             200,
			DecodingParams: &taskv1.DecodingParamsV1{
				TopPPpm:              1_000_000,
				RepetitionPenaltyPpm: 1_000_000,
			},
		},
	}
	wantDigest, err := nodecontract.GenerationParamsDigestHex(order)
	if err != nil {
		t.Fatalf("GenerationParamsDigestHex: %v", err)
	}
	rawSigned, err := proto.Marshal(&taskv1.SignedOrderV2{Order: order})
	if err != nil {
		t.Fatalf("marshal SignedOrderV2: %v", err)
	}
	c.mu.Lock()
	c.tasks[taskKey(sessionID, taskID)] = &taskFSM{
		sessionID: sessionID,
		taskID:    taskID,
		order:     types.Order{SignedOrder: rawSigned},
	}
	c.mu.Unlock()

	meta, ok := c.LocalTaskMeta(sessionID, taskID)
	if !ok {
		t.Fatal("LocalTaskMeta returned ok=false")
	}
	if meta.GenerationParamsDigest != wantDigest {
		t.Fatalf("LocalTaskMeta.GenerationParamsDigest = %q, want %q", meta.GenerationParamsDigest, wantDigest)
	}
	if meta.MaxOutputTokens != 20 || meta.TaskType != sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION {
		t.Fatalf("unexpected LocalTaskMeta: %+v", meta)
	}
}
