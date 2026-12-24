package coordinator

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/types"
)

// Non-receiving Builder verification relay.
//
// Only the Builder that received OpenTask keeps a local taskFSM, but the chain accepts
// MsgBatchSubmitVerifyCommit and MsgBatchSubmitVerifyResult from any selected Task Builder's
// current service for the task. When a Verifier sends a commit or result to a selected Task
// Builder that has no local FSM for task_id, this path authorizes the request from on-chain
// state (TaskBuilders, Task, and AnchorAudit for panel rounds) and relays it through the same
// confirmation and on-chain idempotency rules as taskFSM.
//
// Round scope matches Ingress and taskFSM: round 1 is the logprob verification round, and rounds
// 2..4 are Verifier panel rounds of an anchor audit.

const (
	// maxExternalRelayCache bounds the in-memory dedup and Task Builder selection caches kept
	// for tasks without a local FSM so long-running non-receiving Builders stay bounded in memory.
	maxExternalRelayCache = 4096
	// externalBuilderCacheTTL bounds how long a task's immutable Task Builder membership decision
	// stays cached locally across commits and reveals of the same task.
	externalBuilderCacheTTL = 5 * time.Minute
	// externalMissingTaskTTL briefly caches NotFound responses from TaskBuilders in a separate
	// bounded map so repeated unknown task_id requests do not amplify chain queries or evict
	// active tasks.
	externalMissingTaskTTL = 10 * time.Second
	// maxExternalPanelRound is the highest anchor audit Verifier panel round the chain can open
	// (panel round 2, one late round, one re-audit round).
	maxExternalPanelRound = 4
)

// TaskByIDQuerier reads on-chain task state by task_id without a local session index.
type TaskByIDQuerier interface {
	QueryTaskByID(ctx context.Context, taskID string) (chaincli.OnChainTask, error)
}

// TaskBuildersByIDQuerier reads a task's frozen Task Builder selection by task_id.
type TaskBuildersByIDQuerier interface {
	QueryTaskBuildersByID(ctx context.Context, taskID string) (chaincli.TaskBuilderSelectionState, error)
}

type extVerifyKey struct {
	taskID   string
	round    uint32
	verifier string
}

type extBuilderDecision struct {
	selected  bool
	expiresAt time.Time
}

type builderLookupFlight struct {
	done chan struct{}
	err  error
}

// externalVerifyRelay holds bounded deduplication, in-flight coalescing, and Task Builder
// membership caches for tasks relayed purely from on-chain state. Its mutex is a leaf lock and
// is never held across chain queries or transaction broadcasts.
type externalVerifyRelay struct {
	mu             sync.Mutex
	commits        map[extVerifyKey]*taskv1.VerifyCommitV1
	commitOrder    []extVerifyKey
	results        map[extVerifyKey]*taskv1.ResultReceiptV3
	resultOrder    []extVerifyKey
	commitFlights  map[extVerifyKey]*relayFlight
	resultFlights  map[extVerifyKey]*relayFlight
	builders       map[string]extBuilderDecision
	builderOrder   []string
	missingTasks   map[string]time.Time
	missingOrder   []string
	builderFlights map[string]*builderLookupFlight
	maxEntries     int
}

func newExternalVerifyRelay() *externalVerifyRelay {
	return &externalVerifyRelay{
		commits:        make(map[extVerifyKey]*taskv1.VerifyCommitV1),
		results:        make(map[extVerifyKey]*taskv1.ResultReceiptV3),
		commitFlights:  make(map[extVerifyKey]*relayFlight),
		resultFlights:  make(map[extVerifyKey]*relayFlight),
		builders:       make(map[string]extBuilderDecision),
		missingTasks:   make(map[string]time.Time),
		builderFlights: make(map[string]*builderLookupFlight),
		maxEntries:     maxExternalRelayCache,
	}
}

func (r *externalVerifyRelay) cap() int {
	if r.maxEntries <= 0 {
		return maxExternalRelayCache
	}
	return r.maxEntries
}

func (r *externalVerifyRelay) putCommitLocked(key extVerifyKey, commit *taskv1.VerifyCommitV1) {
	if _, exists := r.commits[key]; !exists {
		if len(r.commitOrder) >= r.cap() {
			oldest := r.commitOrder[0]
			r.commitOrder[0] = extVerifyKey{}
			r.commitOrder = r.commitOrder[1:]
			delete(r.commits, oldest)
		}
		r.commitOrder = append(r.commitOrder, key)
	}
	r.commits[key] = proto.Clone(commit).(*taskv1.VerifyCommitV1)
}

func (r *externalVerifyRelay) putResultLocked(key extVerifyKey, receipt *taskv1.ResultReceiptV3) {
	if _, exists := r.results[key]; !exists {
		if len(r.resultOrder) >= r.cap() {
			oldest := r.resultOrder[0]
			r.resultOrder[0] = extVerifyKey{}
			r.resultOrder = r.resultOrder[1:]
			delete(r.results, oldest)
		}
		r.resultOrder = append(r.resultOrder, key)
	}
	r.results[key] = proto.Clone(receipt).(*taskv1.ResultReceiptV3)
}

func (r *externalVerifyRelay) lookupBuilderLocked(taskID string, now time.Time) (selected, ok bool) {
	entry, found := r.builders[taskID]
	if !found || !now.Before(entry.expiresAt) {
		return false, false
	}
	return entry.selected, true
}

func (r *externalVerifyRelay) putBuilderLocked(taskID string, selected bool, expiresAt time.Time) {
	if _, exists := r.builders[taskID]; !exists {
		if len(r.builderOrder) >= r.cap() {
			oldest := r.builderOrder[0]
			r.builderOrder[0] = ""
			r.builderOrder = r.builderOrder[1:]
			delete(r.builders, oldest)
		}
		r.builderOrder = append(r.builderOrder, taskID)
	}
	r.builders[taskID] = extBuilderDecision{selected: selected, expiresAt: expiresAt}
	delete(r.missingTasks, taskID)
}

func (r *externalVerifyRelay) isMissingTaskLocked(taskID string, now time.Time) bool {
	exp, found := r.missingTasks[taskID]
	return found && now.Before(exp)
}

func (r *externalVerifyRelay) putMissingTaskLocked(taskID string, expiresAt time.Time) {
	if _, exists := r.missingTasks[taskID]; !exists {
		if len(r.missingOrder) >= r.cap() {
			oldest := r.missingOrder[0]
			r.missingOrder[0] = ""
			r.missingOrder = r.missingOrder[1:]
			delete(r.missingTasks, oldest)
		}
		r.missingOrder = append(r.missingOrder, taskID)
	}
	r.missingTasks[taskID] = expiresAt
}

func validExternalVerifyRound(round uint32) error {
	switch {
	case round == 0:
		return fmt.Errorf("%w: verify_round is required", types.ErrInvalidArgument)
	case uint64(round) == nodecontract.SupportedVerifyRoundV1:
		return nil
	case round <= maxExternalPanelRound:
		return nil
	default:
		return fmt.Errorf("%w: verify_round %d is outside the supported range", types.ErrInvalidArgument, round)
	}
}

func (c *Coordinator) relayExternalVerifyCommit(ctx context.Context, taskID string, commit *taskv1.VerifyCommitV1) (types.VerifyRelayAck, error) {
	if c.extRelay == nil {
		return types.VerifyRelayAck{}, ErrTaskNotFound
	}
	rawTaskID, err := nodecontract.Hash32Bytes("task_id", taskID)
	if err != nil {
		return types.VerifyRelayAck{}, fmt.Errorf("%w: %v", types.ErrInvalidArgument, err)
	}
	round := commit.GetVerifyRound()
	if err := validExternalVerifyRound(round); err != nil {
		return types.VerifyRelayAck{}, err
	}
	verifier := commit.GetVerifierOperatorAddress()
	if verifier == "" {
		return types.VerifyRelayAck{}, fmt.Errorf("%w: verifier_operator_address is required", types.ErrInvalidArgument)
	}
	if !validVerifyCommitFields(c.log, c.chainID, taskID, commit) {
		return types.VerifyRelayAck{}, fmt.Errorf("%w: verify commit fails the frozen field checks", types.ErrInvalidArgument)
	}
	key := extVerifyKey{taskID: taskID, round: round, verifier: verifier}

	if bytes.Equal(commit.GetTaskId(), rawTaskID) {
		if ack, flight, err, done := c.checkExternalCommitCache(key, commit); done {
			return ack, err
		} else if flight != nil {
			return flight.join(commit, "verify commit")
		}
	}

	if c.submit == nil {
		return types.VerifyRelayAck{}, fmt.Errorf("verify commit relay: submitter is not configured")
	}
	if err := c.authorizeExternalVerifyRelay(ctx, taskID, round, verifier); err != nil {
		return types.VerifyRelayAck{}, err
	}
	if !bytes.Equal(commit.GetTaskId(), rawTaskID) {
		return types.VerifyRelayAck{}, fmt.Errorf("%w: task_id does not match this task", types.ErrInvalidArgument)
	}

	c.extRelay.mu.Lock()
	if existing, ok := c.extRelay.commits[key]; ok {
		c.extRelay.mu.Unlock()
		if proto.Equal(existing, commit) {
			return types.VerifyRelayAck{Idempotent: true}, nil
		}
		return types.VerifyRelayAck{}, fmt.Errorf("%w: a different verify commit from this verifier was already relayed", types.ErrInvalidArgument)
	}
	if flight, ok := c.extRelay.commitFlights[key]; ok {
		c.extRelay.mu.Unlock()
		return flight.join(commit, "verify commit")
	}
	flight := &relayFlight{msg: proto.Clone(commit), done: make(chan struct{})}
	c.extRelay.commitFlights[key] = flight
	confirm := c.newTxConfirm()
	self := c.active.self
	c.extRelay.mu.Unlock()

	var (
		ack       types.VerifyRelayAck
		onChain   bool
		relayErr  error
		completed bool
	)
	defer func() {
		if !completed && relayErr == nil {
			relayErr = errors.New("verify commit relay aborted unexpectedly")
		}
		c.extRelay.mu.Lock()
		if onChain {
			c.extRelay.putCommitLocked(key, commit)
		}
		if c.extRelay.commitFlights[key] == flight {
			delete(c.extRelay.commitFlights, key)
		}
		flight.ack, flight.err = ack, relayErr
		close(flight.done)
		c.extRelay.mu.Unlock()
	}()

	res, submitErr := c.submit.SubmitVerifyCommit(context.Background(), chaincli.VerifyCommitTx{Commit: commit, Submitter: submitterAddress(c.submit, self)})
	ack, onChain, relayErr = relayOutcomeFor(c.log, confirm, taskID, commitRelayItemFor(taskID, commit), res, submitErr)
	completed = true
	if onChain {
		c.log.Info("external verify commit relayed", "task_id", taskID, "verifier", verifier,
			"verify_round", round, "tx_hash", hex.EncodeToString(ack.TxHash), "idempotent", ack.Idempotent)
	}
	return ack, relayErr
}

func (c *Coordinator) relayExternalVerifyResult(ctx context.Context, taskID string, receipt *taskv1.ResultReceiptV3) (types.VerifyRelayAck, error) {
	if c.extRelay == nil {
		return types.VerifyRelayAck{}, ErrTaskNotFound
	}
	rawTaskID, err := nodecontract.Hash32Bytes("task_id", taskID)
	if err != nil {
		return types.VerifyRelayAck{}, fmt.Errorf("%w: %v", types.ErrInvalidArgument, err)
	}
	round := receipt.GetVerifyRound()
	if err := validExternalVerifyRound(round); err != nil {
		return types.VerifyRelayAck{}, err
	}
	verifier := receipt.GetVerifierOperatorAddress()
	if verifier == "" {
		return types.VerifyRelayAck{}, fmt.Errorf("%w: verifier_operator_address is required", types.ErrInvalidArgument)
	}
	panelRound := uint64(round) != nodecontract.SupportedVerifyRoundV1
	if !validVerifyResultFields(c.log, c.chainID, taskID, receipt, panelRound) {
		return types.VerifyRelayAck{}, fmt.Errorf("%w: result receipt fails the frozen field checks", types.ErrInvalidArgument)
	}
	key := extVerifyKey{taskID: taskID, round: round, verifier: verifier}

	if bytes.Equal(receipt.GetTaskId(), rawTaskID) {
		if ack, flight, err, done := c.checkExternalResultCache(key, receipt); done {
			return ack, err
		} else if flight != nil {
			return flight.join(receipt, "verify result")
		}
	}

	if c.submit == nil {
		return types.VerifyRelayAck{}, fmt.Errorf("verify result relay: submitter is not configured")
	}
	if err := c.authorizeExternalVerifyRelay(ctx, taskID, round, verifier); err != nil {
		return types.VerifyRelayAck{}, err
	}
	if !bytes.Equal(receipt.GetTaskId(), rawTaskID) {
		return types.VerifyRelayAck{}, fmt.Errorf("%w: task_id does not match this task", types.ErrInvalidArgument)
	}

	c.extRelay.mu.Lock()
	if existing, ok := c.extRelay.results[key]; ok {
		c.extRelay.mu.Unlock()
		if proto.Equal(existing, receipt) {
			return types.VerifyRelayAck{Idempotent: true}, nil
		}
		return types.VerifyRelayAck{}, fmt.Errorf("%w: a different verify result from this verifier was already relayed", types.ErrInvalidArgument)
	}
	if flight, ok := c.extRelay.resultFlights[key]; ok {
		c.extRelay.mu.Unlock()
		return flight.join(receipt, "verify result")
	}
	flight := &relayFlight{msg: proto.Clone(receipt), done: make(chan struct{})}
	c.extRelay.resultFlights[key] = flight
	confirm := c.newTxConfirm()
	self := c.active.self
	c.extRelay.mu.Unlock()

	var (
		ack       types.VerifyRelayAck
		onChain   bool
		relayErr  error
		completed bool
	)
	defer func() {
		if !completed && relayErr == nil {
			relayErr = errors.New("verify result relay aborted unexpectedly")
		}
		c.extRelay.mu.Lock()
		if onChain {
			c.extRelay.putResultLocked(key, receipt)
		}
		if c.extRelay.resultFlights[key] == flight {
			delete(c.extRelay.resultFlights, key)
		}
		flight.ack, flight.err = ack, relayErr
		close(flight.done)
		c.extRelay.mu.Unlock()
	}()

	res, submitErr := c.submit.SubmitVerifyResult(context.Background(), chaincli.VerifyResultTx{Receipt: receipt, Submitter: submitterAddress(c.submit, self)})
	ack, onChain, relayErr = relayOutcomeFor(c.log, confirm, taskID, resultRelayItemFor(taskID, receipt), res, submitErr)
	completed = true
	if onChain {
		c.log.Info("external verify result relayed", "task_id", taskID, "verifier", verifier,
			"verify_round", round, "tx_hash", hex.EncodeToString(ack.TxHash), "idempotent", ack.Idempotent)
	}
	return ack, relayErr
}

func (c *Coordinator) checkExternalCommitCache(key extVerifyKey, commit *taskv1.VerifyCommitV1) (types.VerifyRelayAck, *relayFlight, error, bool) {
	c.extRelay.mu.Lock()
	defer c.extRelay.mu.Unlock()
	if existing, ok := c.extRelay.commits[key]; ok {
		if proto.Equal(existing, commit) {
			return types.VerifyRelayAck{Idempotent: true}, nil, nil, true
		}
		return types.VerifyRelayAck{}, nil, fmt.Errorf("%w: a different verify commit from this verifier was already relayed", types.ErrInvalidArgument), true
	}
	if flight, ok := c.extRelay.commitFlights[key]; ok {
		return types.VerifyRelayAck{}, flight, nil, false
	}
	return types.VerifyRelayAck{}, nil, nil, false
}

func (c *Coordinator) checkExternalResultCache(key extVerifyKey, receipt *taskv1.ResultReceiptV3) (types.VerifyRelayAck, *relayFlight, error, bool) {
	c.extRelay.mu.Lock()
	defer c.extRelay.mu.Unlock()
	if existing, ok := c.extRelay.results[key]; ok {
		if proto.Equal(existing, receipt) {
			return types.VerifyRelayAck{Idempotent: true}, nil, nil, true
		}
		return types.VerifyRelayAck{}, nil, fmt.Errorf("%w: a different verify result from this verifier was already relayed", types.ErrInvalidArgument), true
	}
	if flight, ok := c.extRelay.resultFlights[key]; ok {
		return types.VerifyRelayAck{}, flight, nil, false
	}
	return types.VerifyRelayAck{}, nil, nil, false
}

// authorizeExternalVerifyRelay verifies against on-chain records that:
//  1. the task exists and this Builder is one of its active selected Task Builders;
//  2. the task is in the verify stage;
//  3. verifier is selected for round (round 1 VerifierAssignment, or a drawn Verifier panel
//     round of the task's anchor audit for rounds 2..4).
func (c *Coordinator) authorizeExternalVerifyRelay(ctx context.Context, taskID string, round uint32, verifier string) error {
	if c.taskByID == nil || c.taskBuildersByID == nil {
		return ErrTaskNotFound
	}
	if c.active.self == "" {
		return fmt.Errorf("%w: this Builder has no configured identity", types.ErrUnauthorized)
	}
	if err := c.requireSelectedTaskBuilder(ctx, taskID); err != nil {
		return err
	}
	queryCtx, cancel := context.WithTimeout(ctx, reconcileQueryTimeout)
	task, err := c.taskByID.QueryTaskByID(queryCtx, taskID)
	cancel()
	if err != nil {
		if errors.Is(err, chaincli.ErrNotFound) {
			return ErrTaskNotFound
		}
		return fmt.Errorf("query task %s: %w", taskID, err)
	}
	if task.State != types.Verifying {
		return fmt.Errorf("%w: task is not in the verify stage (state %s)", types.ErrFailedPrecondition, task.State)
	}
	if uint64(round) == nodecontract.SupportedVerifyRoundV1 {
		if task.Status == "RECEIPT_COMMITTED" && len(task.Verifiers) == 0 {
			// A Verifier can observe assignment before this Builder's node finishes executing that
			// block; answer Unavailable so the caller retries instead of abandoning this Builder.
			return fmt.Errorf("%w: verifier assignment is not finalized yet", types.ErrUnavailable)
		}
		if !containsString(task.Verifiers, verifier) {
			return fmt.Errorf("%w: verifier is not selected for this task", types.ErrUnauthorized)
		}
		return nil
	}
	return c.authorizeExternalPanelRound(ctx, taskID, task, round, verifier)
}

func (c *Coordinator) requireSelectedTaskBuilder(ctx context.Context, taskID string) error {
	now := c.now()
	c.extRelay.mu.Lock()
	if selected, ok := c.extRelay.lookupBuilderLocked(taskID, now); ok {
		c.extRelay.mu.Unlock()
		if !selected {
			return fmt.Errorf("%w: this Builder is not a selected Task Builder for this task", types.ErrUnauthorized)
		}
		return nil
	}
	if c.extRelay.isMissingTaskLocked(taskID, now) {
		c.extRelay.mu.Unlock()
		return ErrTaskNotFound
	}
	if flight, ok := c.extRelay.builderFlights[taskID]; ok {
		c.extRelay.mu.Unlock()
		select {
		case <-flight.done:
			return flight.err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	flight := &builderLookupFlight{done: make(chan struct{})}
	c.extRelay.builderFlights[taskID] = flight
	c.extRelay.mu.Unlock()

	var (
		lookupErr error
		completed bool
	)
	defer func() {
		if !completed && lookupErr == nil {
			lookupErr = errors.New("task builder selection lookup aborted unexpectedly")
		}
		c.extRelay.mu.Lock()
		if c.extRelay.builderFlights[taskID] == flight {
			delete(c.extRelay.builderFlights, taskID)
		}
		flight.err = lookupErr
		close(flight.done)
		c.extRelay.mu.Unlock()
	}()

	queryCtx, cancel := context.WithTimeout(ctx, reconcileQueryTimeout)
	selection, err := c.taskBuildersByID.QueryTaskBuildersByID(queryCtx, taskID)
	cancel()
	now = c.now()
	switch {
	case errors.Is(err, chaincli.ErrNotFound):
		c.extRelay.mu.Lock()
		c.extRelay.putMissingTaskLocked(taskID, now.Add(externalMissingTaskTTL))
		c.extRelay.mu.Unlock()
		lookupErr = ErrTaskNotFound
	case err != nil:
		lookupErr = fmt.Errorf("query task builders %s: %w", taskID, err)
	case selection.BodyStatus != "ACTIVE":
		lookupErr = fmt.Errorf("%w: task builder selection is not active (status %s)", types.ErrFailedPrecondition, selection.BodyStatus)
	default:
		selected := containsString(selection.SelectedBuilders, c.active.self)
		c.extRelay.mu.Lock()
		c.extRelay.putBuilderLocked(taskID, selected, now.Add(externalBuilderCacheTTL))
		c.extRelay.mu.Unlock()
		if !selected {
			lookupErr = fmt.Errorf("%w: this Builder is not a selected Task Builder for this task", types.ErrUnauthorized)
		}
	}
	completed = true
	return lookupErr
}

func (c *Coordinator) authorizeExternalPanelRound(ctx context.Context, taskID string, task chaincli.OnChainTask, round uint32, verifier string) error {
	if len(task.Verifiers) > 0 {
		// A task with Verifiers on round 1: this Builder relays round 1 only (matches taskFSM).
		return fmt.Errorf("%w: verify_round must be %d", types.ErrInvalidArgument, nodecontract.SupportedVerifyRoundV1)
	}
	if c.panels == nil || c.now().UnixNano() < c.panelsUnsupportedUntil.Load() {
		return fmt.Errorf("%w: anchor panel query is unavailable", types.ErrUnavailable)
	}
	queryCtx, cancel := context.WithTimeout(ctx, reconcileQueryTimeout)
	panel, err := c.panels.QueryAnchorPanel(queryCtx, taskID)
	cancel()
	switch {
	case errors.Is(err, chaincli.ErrAnchorPanelUnsupported):
		c.panelsUnsupportedUntil.Store(c.now().Add(panelUnsupportedRetryEvery).UnixNano())
		return fmt.Errorf("%w: anchor panel query is not supported on chain", types.ErrInvalidArgument)
	case errors.Is(err, chaincli.ErrNotFound):
		return fmt.Errorf("%w: verify round %d is not a drawn Verifier panel round of this task", types.ErrUnavailable, round)
	case err != nil:
		return fmt.Errorf("query anchor panel %s: %w", taskID, err)
	case panel.AuditMode != chaincli.AnchorAuditModePanel:
		return fmt.Errorf("%w: task is not audited by a Verifier panel", types.ErrInvalidArgument)
	}
	for _, candidate := range panel.Rounds {
		if candidate.Round != round {
			continue
		}
		if !candidate.Drawn() {
			return fmt.Errorf("%w: verify round %d is not a drawn Verifier panel round of this task", types.ErrUnavailable, round)
		}
		if !candidate.Member(verifier) {
			return fmt.Errorf("%w: verifier is not a member of panel round %d of this task", types.ErrUnauthorized, round)
		}
		return nil
	}
	return fmt.Errorf("%w: verify round %d is not a drawn Verifier panel round of this task", types.ErrUnavailable, round)
}
