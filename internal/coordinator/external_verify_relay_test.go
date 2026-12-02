package coordinator

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/relay"
	"github.com/TrueOpen/nexus/internal/types"
)

type extRelayChainFake struct {
	mu sync.Mutex

	builders     map[string]chaincli.TaskBuilderSelectionState
	buildersErr  error
	buildersHits atomic.Int32

	tasks     map[string]chaincli.OnChainTask
	taskErr   error
	tasksHits atomic.Int32

	panels    map[string]chaincli.AnchorPanel
	panelErr  error
	panelHits atomic.Int32

	commits map[string]chaincli.AcceptedVerifyCommit
	results map[string]chaincli.AcceptedResultReceipt
}

func newExtRelayChainFake() *extRelayChainFake {
	return &extRelayChainFake{
		builders: make(map[string]chaincli.TaskBuilderSelectionState),
		tasks:    make(map[string]chaincli.OnChainTask),
		panels:   make(map[string]chaincli.AnchorPanel),
		commits:  make(map[string]chaincli.AcceptedVerifyCommit),
		results:  make(map[string]chaincli.AcceptedResultReceipt),
	}
}

func (f *extRelayChainFake) QueryTask(_ context.Context, key chaincli.TaskKey) (chaincli.OnChainTask, error) {
	return f.QueryTaskByID(context.Background(), key.TaskID)
}

func (f *extRelayChainFake) QueryTaskByID(_ context.Context, taskID string) (chaincli.OnChainTask, error) {
	f.tasksHits.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.taskErr != nil {
		return chaincli.OnChainTask{}, f.taskErr
	}
	task, ok := f.tasks[taskID]
	if !ok {
		return chaincli.OnChainTask{}, chaincli.ErrNotFound
	}
	return task, nil
}

func (f *extRelayChainFake) QueryTaskBuilders(_ context.Context, key chaincli.TaskKey) (chaincli.TaskBuilderSelectionState, error) {
	return f.QueryTaskBuildersByID(context.Background(), key.TaskID)
}

func (f *extRelayChainFake) QueryTaskBuildersByID(_ context.Context, taskID string) (chaincli.TaskBuilderSelectionState, error) {
	f.buildersHits.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.buildersErr != nil {
		return chaincli.TaskBuilderSelectionState{}, f.buildersErr
	}
	sel, ok := f.builders[taskID]
	if !ok {
		return chaincli.TaskBuilderSelectionState{}, chaincli.ErrNotFound
	}
	return sel, nil
}

func (f *extRelayChainFake) QuerySettlementBuilderGraceBlocks(context.Context) (uint64, error) {
	return 2, nil
}

func (f *extRelayChainFake) QueryAnchorPanel(_ context.Context, taskID string) (chaincli.AnchorPanel, error) {
	f.panelHits.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.panelErr != nil {
		return chaincli.AnchorPanel{}, f.panelErr
	}
	panel, ok := f.panels[taskID]
	if !ok {
		return chaincli.AnchorPanel{}, chaincli.ErrNotFound
	}
	return panel, nil
}

func extStateKey(taskID string, round uint32, verifier string) string {
	return fmt.Sprintf("%s/%d/%s", taskID, round, verifier)
}

func (f *extRelayChainFake) QueryVerifyCommit(_ context.Context, taskID string, round uint32, verifier string) (chaincli.AcceptedVerifyCommit, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	item, ok := f.commits[extStateKey(taskID, round, verifier)]
	if !ok {
		return chaincli.AcceptedVerifyCommit{}, chaincli.ErrNotFound
	}
	return item, nil
}

func (f *extRelayChainFake) QueryResultReceipt(_ context.Context, taskID string, round uint32, verifier string) (chaincli.AcceptedResultReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	item, ok := f.results[extStateKey(taskID, round, verifier)]
	if !ok {
		return chaincli.AcceptedResultReceipt{}, chaincli.ErrNotFound
	}
	return item, nil
}

func newExternalRelayCoordinator(t *testing.T, chain *extRelayChainFake, opts ...Option) (*Coordinator, *fakeSubmitter) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sub := &fakeSubmitter{}
	allOpts := append([]Option{
		WithTaskQuerier(chain),
		WithBuilderSelectionQuerier(chain),
	}, opts...)
	c := New(log, chaincli.NewStub(log, config.ChainConfig{}), relay.NewMem(log), kv.NewMemStore(),
		testBuilderSelf, testChainID, allOpts...)
	c.submit = sub
	return c, sub
}

func TestExternalVerifyRelayRound1CommitAndResult(t *testing.T) {
	const task = "8181818181818181818181818181818181818181818181818181818181818181"
	verifiers := []string{testOperator("ext-v1"), testOperator("ext-v2"), testOperator("ext-v3")}

	chain := newExtRelayChainFake()
	chain.builders[task] = chaincli.TaskBuilderSelectionState{
		TaskID:           task,
		SelectedBuilders: []string{testOperator("receiving-builder"), testBuilderSelf},
		SelectedCount:    2,
		BodyStatus:       "ACTIVE",
	}
	chain.tasks[task] = chaincli.OnChainTask{
		TaskID:    task,
		Status:    "COMMITTING",
		State:     types.Verifying,
		Verifiers: verifiers,
	}

	c, sub := newExternalRelayCoordinator(t, chain)
	ctx := context.Background()

	for i, verifier := range verifiers {
		commit := testVerifyCommit(task, verifier)
		ack, err := c.OnVerifyCommit(ctx, "", task, commit)
		if err != nil || ack.Idempotent || string(ack.TxHash) != "commit-tx" {
			t.Fatalf("verifier %d commit: ack=%+v err=%v", i, ack, err)
		}
		if len(sub.verifyCommits) != i+1 || sub.verifyCommits[i].Submitter != testBuilderSelf || !proto.Equal(sub.verifyCommits[i].Commit, commit) {
			t.Fatalf("verifier %d commit not relayed verbatim: %+v", i, sub.verifyCommits)
		}

		// Idempotent retry hits local dedup cache without extra chain reads or broadcasts.
		taskHitsBefore := chain.tasksHits.Load()
		ack, err = c.OnVerifyCommit(ctx, "", task, proto.Clone(commit).(*taskv1.VerifyCommitV1))
		if err != nil || !ack.Idempotent || len(sub.verifyCommits) != i+1 || chain.tasksHits.Load() != taskHitsBefore {
			t.Fatalf("verifier %d idempotent commit retry: ack=%+v err=%v txs=%d taskHits=%d/%d",
				i, ack, err, len(sub.verifyCommits), chain.tasksHits.Load(), taskHitsBefore)
		}
	}

	// Conflicting second commit is rejected immediately without broadcasting.
	changedCommit := testVerifyCommit(task, verifiers[0])
	changedCommit.CommitHash = bytes32(0xee)
	if _, err := c.OnVerifyCommit(ctx, "", task, changedCommit); !errors.Is(err, types.ErrInvalidArgument) {
		t.Fatalf("conflicting commit err = %v; want ErrInvalidArgument", err)
	}

	// Results for round 1 are relayed verbatim, idempotent on retry, and reject conflicts.
	for i, verifier := range verifiers {
		vr := testVerifyResult(task, verifier, [][]byte{[]byte("val")})
		ack, err := c.OnVerifyResult(ctx, "", task, vr)
		if err != nil || ack.Idempotent {
			t.Fatalf("verifier %d result: ack=%+v err=%v", i, ack, err)
		}
		if len(sub.verifyResults) != i+1 || sub.verifyResults[i].Submitter != testBuilderSelf || !proto.Equal(sub.verifyResults[i].Receipt, vr) {
			t.Fatalf("verifier %d result not relayed verbatim", i)
		}
		ack, err = c.OnVerifyResult(ctx, "", task, proto.Clone(vr).(*taskv1.ResultReceiptV3))
		if err != nil || !ack.Idempotent || len(sub.verifyResults) != i+1 {
			t.Fatalf("verifier %d idempotent result retry: ack=%+v err=%v txs=%d", i, ack, err, len(sub.verifyResults))
		}
	}

	changedResult := testVerifyResult(task, verifiers[0], [][]byte{[]byte("other")})
	changedResult.ExpiryHeight = 2000
	if _, err := c.OnVerifyResult(ctx, "", task, changedResult); !errors.Is(err, types.ErrInvalidArgument) {
		t.Fatalf("conflicting result err = %v; want ErrInvalidArgument", err)
	}

	// Task Builder selection was cached after the first query across all 6 commits/results.
	if hits := chain.buildersHits.Load(); hits != 1 {
		t.Fatalf("QueryTaskBuildersByID hits = %d; want 1", hits)
	}
}

func TestExternalVerifyRelayPanelRound(t *testing.T) {
	const task = "8282828282828282828282828282828282828282828282828282828282828282"
	members := panelMembers("ext-panel")

	chain := newExtRelayChainFake()
	chain.builders[task] = chaincli.TaskBuilderSelectionState{
		TaskID:           task,
		SelectedBuilders: []string{testOperator("receiving-builder"), testBuilderSelf},
		SelectedCount:    2,
		BodyStatus:       "ACTIVE",
	}
	chain.tasks[task] = chaincli.OnChainTask{
		TaskID: task,
		Status: "VERIFIER_ASSIGNED",
		State:  types.Verifying,
	}
	// Panel round 2 is open but not drawn yet: Unavailable so Cortex retries.
	chain.panels[task] = chaincli.AnchorPanel{
		AuditMode:  chaincli.AnchorAuditModePanel,
		Round:      2,
		Collecting: true,
		Rounds:     []chaincli.AnchorPanelRound{{Round: 2, Kind: panelKindInitial}},
	}

	c, sub := newExternalRelayCoordinator(t, chain)
	ctx := context.Background()

	if _, err := c.OnVerifyCommit(ctx, "", task, panelCommit(task, members[0], 2)); !errors.Is(err, types.ErrUnavailable) {
		t.Fatalf("undrawn panel round err = %v; want ErrUnavailable", err)
	}

	// Once drawn, drawn members succeed and non-members are rejected with ErrUnauthorized.
	chain.mu.Lock()
	chain.panels[task] = drawnPanel(drawnRound(2, panelKindInitial, 300, members...))
	chain.mu.Unlock()

	if _, err := c.OnVerifyCommit(ctx, "", task, panelCommit(task, testOperator("stranger"), 2)); !errors.Is(err, types.ErrUnauthorized) {
		t.Fatalf("non-member panel commit err = %v; want ErrUnauthorized", err)
	}

	// Panel result without proof_verdict is rejected.
	badPanelResult := testVerifyResult(task, members[0], nil)
	badPanelResult.VerifyRound = 2
	if _, err := c.OnVerifyResult(ctx, "", task, badPanelResult); !errors.Is(err, types.ErrInvalidArgument) {
		t.Fatalf("panel result without proof_verdict err = %v; want ErrInvalidArgument", err)
	}

	for i, member := range members {
		commit := panelCommit(task, member, 2)
		if ack, err := c.OnVerifyCommit(ctx, "", task, commit); err != nil || ack.Idempotent {
			t.Fatalf("panel commit %d: ack=%+v err=%v", i, ack, err)
		}
		res := panelResult(task, member, 2, taskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_PASS)
		if ack, err := c.OnVerifyResult(ctx, "", task, res); err != nil || ack.Idempotent {
			t.Fatalf("panel result %d: ack=%+v err=%v", i, ack, err)
		}
		if !proto.Equal(sub.verifyResults[i].Receipt, res) || sub.verifyResults[i].Receipt.GetMetricSummary() != nil {
			t.Fatalf("panel result %d was altered", i)
		}
	}
}

func TestExternalVerifyRelayHigherRoundRejections(t *testing.T) {
	const task = "8383838383838383838383838383838383838383838383838383838383838383"
	r1 := []string{testOperator("r1-a")}
	ctx := context.Background()

	t.Run("round 2 on ordinary round-1 task is InvalidArgument", func(t *testing.T) {
		chain := newExtRelayChainFake()
		chain.builders[task] = chaincli.TaskBuilderSelectionState{
			TaskID: task, SelectedBuilders: []string{testBuilderSelf}, SelectedCount: 1, BodyStatus: "ACTIVE",
		}
		chain.tasks[task] = chaincli.OnChainTask{
			TaskID: task, Status: "COMMITTING", State: types.Verifying, Verifiers: r1,
		}
		c, _ := newExternalRelayCoordinator(t, chain)
		commit := panelCommit(task, r1[0], 2)
		if _, err := c.OnVerifyCommit(ctx, "", task, commit); !errors.Is(err, types.ErrInvalidArgument) {
			t.Fatalf("err = %v; want ErrInvalidArgument", err)
		}
	})

	t.Run("out-of-range round 5 fails locally before chain reads", func(t *testing.T) {
		chain := newExtRelayChainFake()
		c, _ := newExternalRelayCoordinator(t, chain)
		commit := panelCommit(task, r1[0], 5)
		if _, err := c.OnVerifyCommit(ctx, "", task, commit); !errors.Is(err, types.ErrInvalidArgument) {
			t.Fatalf("err = %v; want ErrInvalidArgument", err)
		}
		if chain.buildersHits.Load() != 0 || chain.tasksHits.Load() != 0 {
			t.Fatalf("must fail before querying chain: builders=%d tasks=%d", chain.buildersHits.Load(), chain.tasksHits.Load())
		}
	})

	t.Run("non-panel audit mode is InvalidArgument", func(t *testing.T) {
		chain := newExtRelayChainFake()
		chain.builders[task] = chaincli.TaskBuilderSelectionState{
			TaskID: task, SelectedBuilders: []string{testBuilderSelf}, SelectedCount: 1, BodyStatus: "ACTIVE",
		}
		chain.tasks[task] = chaincli.OnChainTask{
			TaskID: task, Status: "VERIFIER_ASSIGNED", State: types.Verifying,
		}
		chain.panels[task] = chaincli.AnchorPanel{AuditMode: 1}
		c, _ := newExternalRelayCoordinator(t, chain)
		if _, err := c.OnVerifyCommit(ctx, "", task, panelCommit(task, r1[0], 2)); !errors.Is(err, types.ErrInvalidArgument) {
			t.Fatalf("err = %v; want ErrInvalidArgument", err)
		}
	})
}

func TestExternalVerifyRelayRejectionsAndErrors(t *testing.T) {
	const task = "8484848484848484848484848484848484848484848484848484848484848484"
	verifier := testOperator("err-v1")
	ctx := context.Background()

	t.Run("not a selected Task Builder", func(t *testing.T) {
		chain := newExtRelayChainFake()
		chain.builders[task] = chaincli.TaskBuilderSelectionState{
			TaskID:           task,
			SelectedBuilders: []string{testOperator("other-builder")},
			SelectedCount:    1,
			BodyStatus:       "ACTIVE",
		}
		c, sub := newExternalRelayCoordinator(t, chain)
		if _, err := c.OnVerifyCommit(ctx, "", task, testVerifyCommit(task, verifier)); !errors.Is(err, types.ErrUnauthorized) {
			t.Fatalf("err = %v; want ErrUnauthorized", err)
		}
		if len(sub.verifyCommits) != 0 || chain.tasksHits.Load() != 0 {
			t.Fatalf("should fail before querying task or submitting: txs=%d taskHits=%d", len(sub.verifyCommits), chain.tasksHits.Load())
		}
	})

	t.Run("pruned Task Builder selection", func(t *testing.T) {
		chain := newExtRelayChainFake()
		chain.builders[task] = chaincli.TaskBuilderSelectionState{
			TaskID: task, BodyStatus: "PRUNED",
		}
		c, _ := newExternalRelayCoordinator(t, chain)
		if _, err := c.OnVerifyCommit(ctx, "", task, testVerifyCommit(task, verifier)); !errors.Is(err, types.ErrFailedPrecondition) {
			t.Fatalf("err = %v; want ErrFailedPrecondition", err)
		}
	})

	t.Run("task missing on chain is cached briefly against repeat spam", func(t *testing.T) {
		chain := newExtRelayChainFake()
		c, _ := newExternalRelayCoordinator(t, chain)
		if _, err := c.OnVerifyCommit(ctx, "", task, testVerifyCommit(task, verifier)); !errors.Is(err, ErrTaskNotFound) {
			t.Fatalf("err = %v; want ErrTaskNotFound", err)
		}
		if _, err := c.OnVerifyCommit(ctx, "", task, testVerifyCommit(task, verifier)); !errors.Is(err, ErrTaskNotFound) {
			t.Fatalf("second err = %v; want ErrTaskNotFound", err)
		}
		if hits := chain.buildersHits.Load(); hits != 1 {
			t.Fatalf("QueryTaskBuildersByID hits = %d; want 1 (negative cache)", hits)
		}
	})

	t.Run("task not in verifying state", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			status string
			state  types.TaskState
			want   error
		}{
			{"assigned", "INFER_PENDING", types.Assigned, types.ErrFailedPrecondition},
			{"settled", "SETTLED", types.Settled, types.ErrFailedPrecondition},
			{"failed", "FAILED", types.Failed, types.ErrFailedPrecondition},
			{"receipt committed without verifiers", "RECEIPT_COMMITTED", types.Verifying, types.ErrUnavailable},
		} {
			t.Run(tc.name, func(t *testing.T) {
				chain := newExtRelayChainFake()
				chain.builders[task] = chaincli.TaskBuilderSelectionState{
					TaskID: task, SelectedBuilders: []string{testBuilderSelf}, BodyStatus: "ACTIVE",
				}
				chain.tasks[task] = chaincli.OnChainTask{TaskID: task, Status: tc.status, State: tc.state}
				c, _ := newExternalRelayCoordinator(t, chain)
				if _, err := c.OnVerifyCommit(ctx, "", task, testVerifyCommit(task, verifier)); !errors.Is(err, tc.want) {
					t.Fatalf("state %s err = %v; want %v", tc.name, err, tc.want)
				}
			})
		}
	})

	t.Run("transient chain query failures map to retryable errors", func(t *testing.T) {
		chain := newExtRelayChainFake()
		chain.buildersErr = errors.New("grpc unavailable")
		c, _ := newExternalRelayCoordinator(t, chain)
		_, err := c.OnVerifyCommit(ctx, "", task, testVerifyCommit(task, verifier))
		if err == nil || errors.Is(err, ErrTaskNotFound) || errors.Is(err, types.ErrUnauthorized) || errors.Is(err, types.ErrInvalidArgument) || errors.Is(err, types.ErrFailedPrecondition) {
			t.Fatalf("transient builders err = %v; want transient error", err)
		}

		chain.buildersErr = nil
		chain.builders[task] = chaincli.TaskBuilderSelectionState{
			TaskID: task, SelectedBuilders: []string{testBuilderSelf}, BodyStatus: "ACTIVE",
		}
		chain.taskErr = errors.New("node syncing")
		_, err = c.OnVerifyCommit(ctx, "", task, testVerifyCommit(task, verifier))
		if err == nil || errors.Is(err, ErrTaskNotFound) || errors.Is(err, types.ErrUnauthorized) || errors.Is(err, types.ErrInvalidArgument) || errors.Is(err, types.ErrFailedPrecondition) {
			t.Fatalf("transient task err = %v; want transient error", err)
		}
	})
}

type blockingVerifySubmitter struct {
	fakeSubmitter
	started chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func (b *blockingVerifySubmitter) SubmitVerifyCommit(ctx context.Context, tx chaincli.VerifyCommitTx) (chaincli.TxResult, error) {
	if b.calls.Add(1) == 1 {
		close(b.started)
	}
	<-b.release
	return b.fakeSubmitter.SubmitVerifyCommit(ctx, tx)
}

func TestExternalVerifyRelayCoalescesConcurrentFlights(t *testing.T) {
	const task = "8585858585858585858585858585858585858585858585858585858585858585"
	verifier := testOperator("flight-v1")

	chain := newExtRelayChainFake()
	chain.builders[task] = chaincli.TaskBuilderSelectionState{
		TaskID: task, SelectedBuilders: []string{testBuilderSelf}, BodyStatus: "ACTIVE",
	}
	chain.tasks[task] = chaincli.OnChainTask{
		TaskID: task, Status: "COMMITTING", State: types.Verifying, Verifiers: []string{verifier},
	}

	c, _ := newExternalRelayCoordinator(t, chain)
	blocker := &blockingVerifySubmitter{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	c.submit = blocker

	commit := testVerifyCommit(task, verifier)
	var wg sync.WaitGroup
	wg.Add(2)
	var ack1, ack2 types.VerifyRelayAck
	var err1, err2 error
	go func() {
		defer wg.Done()
		ack1, err1 = c.OnVerifyCommit(context.Background(), "", task, commit)
	}()
	<-blocker.started

	// Concurrent conflicting payload is rejected while first flight is running.
	conflict := testVerifyCommit(task, verifier)
	conflict.CommitHash = bytes32(0xaa)
	if _, err := c.OnVerifyCommit(context.Background(), "", task, conflict); !errors.Is(err, types.ErrInvalidArgument) {
		t.Fatalf("in-flight conflict err = %v; want ErrInvalidArgument", err)
	}

	// Concurrent identical payload joins the existing flight without a second broadcast.
	go func() {
		defer wg.Done()
		ack2, err2 = c.OnVerifyCommit(context.Background(), "", task, proto.Clone(commit).(*taskv1.VerifyCommitV1))
	}()
	time.Sleep(20 * time.Millisecond)
	close(blocker.release)
	wg.Wait()

	if err1 != nil || err2 != nil || string(ack1.TxHash) != "commit-tx" || string(ack2.TxHash) != "commit-tx" {
		t.Fatalf("coalesced results: (%+v, %v) / (%+v, %v)", ack1, err1, ack2, err2)
	}
	if calls := blocker.calls.Load(); calls != 1 {
		t.Fatalf("SubmitVerifyCommit calls = %d; want 1", calls)
	}
}

type fakeTxQuerier struct {
	res chaincli.TxResult
	err error
}

func (f fakeTxQuerier) QueryTx(context.Context, []byte) (chaincli.TxResult, error) {
	return f.res, f.err
}

func TestExternalVerifyRelayConfirmsOnChainReplay(t *testing.T) {
	const task = "8686868686868686868686868686868686868686868686868686868686868686"
	verifier := testOperator("replay-v1")

	chain := newExtRelayChainFake()
	chain.builders[task] = chaincli.TaskBuilderSelectionState{
		TaskID: task, SelectedBuilders: []string{testBuilderSelf}, BodyStatus: "ACTIVE",
	}
	chain.tasks[task] = chaincli.OnChainTask{
		TaskID: task, Status: "COMMITTING", State: types.Verifying, Verifiers: []string{verifier},
	}

	commit := testVerifyCommit(task, verifier)
	chain.commits[extStateKey(task, 1, verifier)] = chaincli.AcceptedVerifyCommit{
		CommitHash: append([]byte(nil), commit.GetCommitHash()...),
	}

	txQ := fakeTxQuerier{res: chaincli.TxResult{Code: 5, Codespace: "task", RawLog: "already committed"}}
	c, sub := newExternalRelayCoordinator(t, chain,
		WithTxQuerier(txQ),
		WithTxConfirmPolicy(TxConfirmPolicy{BlockInterval: time.Millisecond, WaitBlocks: 1}),
	)

	// Block execution refused, but on-chain lookup finds the same commit -> idempotent success.
	ack, err := c.OnVerifyCommit(context.Background(), "", task, commit)
	if err != nil || !ack.Idempotent {
		t.Fatalf("on-chain replay ack=%+v err=%v; want idempotent", ack, err)
	}
	if len(sub.verifyCommits) != 1 {
		t.Fatalf("submitted = %d; want 1", len(sub.verifyCommits))
	}

	// Same check for result receipt with a different signing digest on chain -> ErrInvalidArgument.
	vr := testVerifyResult(task, verifier, [][]byte{[]byte("v")})
	vr.AggregateProofHash = bytes32(0x11)
	vr.VerifierEvidenceKeyCommitment = make([]byte, 32)
	vr.Salt = bytes32(0x22)
	vr.VerifierValueRoot = bytes32(0x33)
	digest, err := nodecontract.ResultReceiptSigningDigest(vr)
	if err != nil {
		t.Fatal(err)
	}
	otherDigest := append([]byte(nil), digest[:]...)
	otherDigest[0] ^= 0xff
	chain.results[extStateKey(task, 1, verifier)] = chaincli.AcceptedResultReceipt{SigningDigest: otherDigest}
	if _, err := c.OnVerifyResult(context.Background(), "", task, vr); !errors.Is(err, types.ErrInvalidArgument) {
		t.Fatalf("conflicting on-chain result err = %v; want ErrInvalidArgument", err)
	}
}

func TestExternalVerifyRelayCacheBoundedEviction(t *testing.T) {
	r := newExternalVerifyRelay()
	r.maxEntries = 2
	now := time.Now()

	for i := 1; i <= 3; i++ {
		taskID := fmt.Sprintf("%064x", i)
		key := extVerifyKey{taskID: taskID, round: 1, verifier: "v1"}
		r.mu.Lock()
		r.putCommitLocked(key, testVerifyCommit(taskID, "v1"))
		r.putResultLocked(key, testVerifyResult(taskID, "v1", nil))
		r.putBuilderLocked(taskID, true, now.Add(time.Minute))
		r.putMissingTaskLocked(fmt.Sprintf("%064x", i+100), now.Add(time.Minute))
		r.mu.Unlock()
	}

	if len(r.commits) != 2 || len(r.results) != 2 || len(r.builders) != 2 || len(r.missingTasks) != 2 {
		t.Fatalf("cache sizes = commits:%d results:%d builders:%d missing:%d; want 2 each",
			len(r.commits), len(r.results), len(r.builders), len(r.missingTasks))
	}
	evictedTask := fmt.Sprintf("%064x", 1)
	r.mu.Lock()
	_, ok := r.lookupBuilderLocked(evictedTask, now)
	r.mu.Unlock()
	if ok {
		t.Fatal("oldest builder cache entry was not evicted")
	}
}

type panickingVerifySubmitter struct {
	fakeSubmitter
	started chan struct{}
	release chan struct{}
}

func (p *panickingVerifySubmitter) SubmitVerifyCommit(context.Context, chaincli.VerifyCommitTx) (chaincli.TxResult, error) {
	close(p.started)
	<-p.release
	panic("boom")
}

func TestExternalVerifyRelayPanicFailsJoinedWaiters(t *testing.T) {
	const task = "8888888888888888888888888888888888888888888888888888888888888888"
	verifier := testOperator("panic-v1")

	chain := newExtRelayChainFake()
	chain.builders[task] = chaincli.TaskBuilderSelectionState{
		TaskID: task, SelectedBuilders: []string{testBuilderSelf}, BodyStatus: "ACTIVE",
	}
	chain.tasks[task] = chaincli.OnChainTask{
		TaskID: task, Status: "COMMITTING", State: types.Verifying, Verifiers: []string{verifier},
	}

	c, _ := newExternalRelayCoordinator(t, chain)
	sub := &panickingVerifySubmitter{started: make(chan struct{}), release: make(chan struct{})}
	c.submit = sub

	commit := testVerifyCommit(task, verifier)
	var wg sync.WaitGroup
	wg.Add(2)
	var panicked atomic.Bool
	var waiterErr error
	go func() {
		defer wg.Done()
		defer func() {
			if recover() != nil {
				panicked.Store(true)
			}
		}()
		_, _ = c.OnVerifyCommit(context.Background(), "", task, commit)
	}()
	<-sub.started
	go func() {
		defer wg.Done()
		_, waiterErr = c.OnVerifyCommit(context.Background(), "", task, proto.Clone(commit).(*taskv1.VerifyCommitV1))
	}()
	time.Sleep(20 * time.Millisecond)
	close(sub.release)
	wg.Wait()

	if !panicked.Load() {
		t.Fatal("leader did not panic")
	}
	if waiterErr == nil {
		t.Fatal("joined waiter succeeded silently after leader panic; want error")
	}
	if len(c.extRelay.commitFlights) != 0 {
		t.Fatalf("commitFlights not cleaned up after panic: %d", len(c.extRelay.commitFlights))
	}
}

func TestOnVerifyCommitPrefersLocalFSMWhenSessionIDEmpty(t *testing.T) {
	const (
		session = "sess-local-wins"
		task    = "8787878787878787878787878787878787878787878787878787878787878787"
	)
	verifiers := []string{testOperator("local-v1"), testOperator("local-v2")}
	chain := newExtRelayChainFake() // empty on-chain fake: external path would fail with ErrTaskNotFound
	c, sub := newExternalRelayCoordinator(t, chain)
	enableTestBuilderMessages(c)
	verifyingTask(t, c, session, task, verifiers)

	// Passing empty sessionID still resolves local FSM via kv.NSTaskSession without touching external chain queries.
	commit := testVerifyCommit(task, verifiers[0])
	ack, err := c.OnVerifyCommit(context.Background(), "", task, commit)
	if err != nil || ack.Idempotent || len(sub.verifyCommits) != 1 {
		t.Fatalf("local FSM relay with empty sessionID: ack=%+v err=%v txs=%d", ack, err, len(sub.verifyCommits))
	}
	if chain.buildersHits.Load() != 0 || chain.tasksHits.Load() != 0 {
		t.Fatalf("local FSM path must not query external chain: builders=%d tasks=%d",
			chain.buildersHits.Load(), chain.tasksHits.Load())
	}
}
