package taskdata

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/TrueOpen/nexus/internal/chaincli"
)

type OrderRecoveryState interface {
	HasAcceptedOrder(context.Context, ObjectKey) (bool, error)
	// HasTerminatedOrder reports whether the order of an INPUT version ended on this Builder: its
	// task is terminal, or the version was dropped before it reached the chain.
	HasTerminatedOrder(context.Context, ObjectKey) (bool, error)
	// HasLiveTask reports whether this Builder still tracks a task for the INPUT's (session, task),
	// in memory or by its snapshot, whatever its version.
	HasLiveTask(context.Context, ObjectKey) (bool, error)
}

// preChainInputReleaseMarginBlocks is how far past its retention height the chain must be before
// an INPUT the chain does not know is released, whether a local end of its order was recorded or
// not. The retention height of such an INPUT is its order's expiry (or, for a group member's copy,
// the order's evidence retention, which is later), and the chain refuses to record an order past
// its expiry. The same version may still be recorded at the expiry block, by this Builder or by
// another one after a takeover ended here; the margin covers the height and the task query being
// read from nodes at different heights.
const preChainInputReleaseMarginBlocks = 100

// MemberCopies answers whether an INPUT version is a copy this Builder stored as a member of the
// task's Task Builders group (buildersync.Receiver).
type MemberCopies interface {
	HeldAsMember(context.Context, ObjectKey) (bool, error)
}

// CleanupAuthority reads the chain's evidence cleanup progress for a task.
type CleanupAuthority interface {
	QueryEvidenceCleanup(ctx context.Context, taskID string) (chaincli.EvidenceCleanupStatus, error)
}

// RecoveryPolicy rechecks current Task Chain facts before promoting or
// deleting durable objects after a restart.
type RecoveryPolicy struct {
	authorizer *Authorizer
	authority  Authority
	cleanup    CleanupAuthority
	orders     OrderRecoveryState
	members    MemberCopies

	// cleanupMu guards cleanupPending, the tasks whose evidence cleanup had not started when the
	// chain was last asked. Only that answer is remembered: a started cleanup is never taken from
	// memory, so an object is deleted only on an answer read for that decision, and a failed read
	// is retried on the next sweep. PruneCleanupCache bounds the map by the objects held.
	cleanupMu      sync.Mutex
	cleanupPending map[string]cleanupPending
	recheck        time.Duration
	now            func() time.Time
	jitter         func(time.Duration) time.Duration

	// memberReadsMu guards memberReads, the durations of the chain reads HeldAsMember made since
	// TakeMemberTaskReads was last called.
	memberReadsMu sync.Mutex
	memberReads   []time.Duration

	// queryStatsMu guards queryStats, the evidence-cleanup queries since TakeCleanupQueryStats was
	// last called.
	queryStatsMu sync.Mutex
	queryStats   CleanupQueryStats
}

// cleanupPending is one "not scheduled" answer: it holds for the height it was read at, so one
// sweep asks once per task rather than once per object, and until recheckAt.
type cleanupPending struct {
	height    uint64
	recheckAt time.Time
}

func NewRecoveryPolicy(authority Authority, cleanup CleanupAuthority, authorizer *Authorizer, orders OrderRecoveryState) (*RecoveryPolicy, error) {
	if authority == nil || cleanup == nil || orders == nil {
		return nil, fmt.Errorf("%w: recovery policy dependencies", ErrMalformed)
	}
	return &RecoveryPolicy{
		authorizer: authorizer, authority: authority, cleanup: cleanup, orders: orders,
		cleanupPending: map[string]cleanupPending{},
		now:            time.Now, jitter: recheckJitter,
	}, nil
}

func (p *RecoveryPolicy) HasAcceptedOrder(ctx context.Context, key ObjectKey) (bool, error) {
	return p.orders.HasAcceptedOrder(ctx, key)
}

// SetCleanupRecheck sets how long a task whose evidence cleanup has not started is left alone
// before the chain is asked again. 0, the default, asks at every new height. It is called before
// the policy is first used.
func (p *RecoveryPolicy) SetCleanupRecheck(interval time.Duration) { p.recheck = interval }

// recheckJitter draws a delay from [interval/2, interval], so tasks first read by the same sweep
// (all of them after a restart) do not all fall due in the same later one.
func recheckJitter(interval time.Duration) time.Duration {
	half := interval / 2
	return half + rand.N(interval-half+1)
}

// PruneCleanupCache forgets the tasks held does not name: their last object is gone.
func (p *RecoveryPolicy) PruneCleanupCache(held map[string]struct{}) {
	p.cleanupMu.Lock()
	defer p.cleanupMu.Unlock()
	for taskID := range p.cleanupPending {
		if _, ok := held[taskID]; !ok {
			delete(p.cleanupPending, taskID)
		}
	}
}

// SetMemberCopies wires the member side of the group sync, built after the policy. It is called
// before the policy is first used; without it HeldAsMember only asks the chain.
func (p *RecoveryPolicy) SetMemberCopies(members MemberCopies) { p.members = members }

// HeldAsMember reports whether key is an INPUT copy this Builder holds as a group member: one its
// member record of the task names, else, since member records are pruned before the copies they
// stored are released, the version the chain accepted for the task. A task the chain does not know
// holds no copy; any other failure is returned.
func (p *RecoveryPolicy) HeldAsMember(ctx context.Context, key ObjectKey) (bool, error) {
	if key.Kind != ObjectKindInput || key.SessionID == "" || key.TaskID == "" {
		return false, ErrMalformed
	}
	if p.members != nil {
		held, err := p.members.HeldAsMember(ctx, key)
		if err != nil || held {
			return held, err
		}
	}
	started := time.Now()
	task, err := p.authority.QueryTask(ctx, chaincli.TaskKey{SessionID: key.SessionID, TaskID: key.TaskID})
	p.memberReadsMu.Lock()
	p.memberReads = append(p.memberReads, time.Since(started))
	p.memberReadsMu.Unlock()
	if errors.Is(err, chaincli.ErrNotFound) {
		return false, nil
	}
	if err != nil || task.SessionID != key.SessionID || task.TaskID != key.TaskID {
		return false, fmt.Errorf("%w: current task", ErrAuthorityUnavailable)
	}
	accepted := task.Assignment
	return accepted.AcceptedTaskHash != "" && accepted.AcceptedTaskHash == key.TaskHash &&
		(accepted.AcceptedInputHash == "" || InputContentHash(accepted.AcceptedInputHash) == key.ContentHash), nil
}

func (p *RecoveryPolicy) noteCleanupQuery(took time.Duration) {
	p.queryStatsMu.Lock()
	defer p.queryStatsMu.Unlock()
	p.queryStats.Count++
	p.queryStats.Total += took
	p.queryStats.Longest = max(p.queryStats.Longest, took)
}

// TakeCleanupQueryStats returns the evidence-cleanup queries sent to the chain since the last call.
func (p *RecoveryPolicy) TakeCleanupQueryStats() CleanupQueryStats {
	p.queryStatsMu.Lock()
	defer p.queryStatsMu.Unlock()
	stats := p.queryStats
	p.queryStats = CleanupQueryStats{}
	return stats
}

// TakeMemberTaskReads returns how long each chain read of HeldAsMember took since the last call.
func (p *RecoveryPolicy) TakeMemberTaskReads() []time.Duration {
	p.memberReadsMu.Lock()
	defer p.memberReadsMu.Unlock()
	reads := p.memberReads
	p.memberReads = nil
	return reads
}

func (p *RecoveryPolicy) RevalidatePrepared(ctx context.Context, metadata Metadata) (bool, error) {
	if metadata.State != StatePrepared || metadata.Key.Kind == ObjectKindInput || !canonicalText(metadata.Uploader) {
		if metadata.State == StateQuarantined && metadata.Key.Kind != ObjectKindInput && canonicalText(metadata.Uploader) {
			// Quarantined records use the same authority checks on retry.
		} else {
			return false, fmt.Errorf("%w: prepared metadata", ErrUnauthorized)
		}
	}
	height, err := p.authority.LatestHeight(ctx)
	if err != nil || height == 0 {
		return false, fmt.Errorf("%w: latest height", ErrAuthorityUnavailable)
	}
	task, err := p.authority.QueryTask(ctx, chaincli.TaskKey{SessionID: metadata.Key.SessionID, TaskID: metadata.Key.TaskID})
	if err != nil || task.SessionID != metadata.Key.SessionID || task.TaskID != metadata.Key.TaskID {
		return false, fmt.Errorf("%w: current task", ErrAuthorityUnavailable)
	}
	permissions := permissionsFor(task, metadata.Uploader, height)
	if !permissions.canUpload(metadata.Key, metadata.Uploader) {
		return false, fmt.Errorf("%w: prepared uploader role", ErrUnauthorized)
	}
	if metadata.Key.Kind == ObjectKindOutput {
		if p.authorizer == nil {
			return false, fmt.Errorf("%w: output verifier unavailable", ErrServiceKeyUnavailable)
		}
		header := UploadHeader{
			Key: metadata.Key, Uploader: metadata.Uploader, SizeBytes: metadata.SizeBytes,
			SemanticHash: metadata.SemanticHash, MediaType: metadata.MediaType,
			Receipt: metadata.Receipt, AcceptedReceiptHash: metadata.AcceptedReceiptHash,
		}
		if err := p.authorizer.verifyOutputReceipt(ctx, task, header); err != nil {
			return false, err
		}
	}
	return true, nil
}

// Retention decides how long an object is kept. For a task on chain the only signal is the
// chain's own evidence cleanup: once the chain has started compacting the task
// (RUNNING or COMPACTED) the Builder deletes its copy; until then, or when the chain cannot be
// asked, the object is kept with its existing lease. The cleanup preconditions (task finality,
// no open round, max_evidence_retention_blocks) are not recomputed here.
//
// A task the chain does not know is only legitimate for an INPUT whose order never reached the
// chain; it is released once the chain is preChainInputReleaseMarginBlocks past its retention
// height, when its order ended here (terminal task or dropped version) or, with no local end of
// its order (stored before dropped orders were marked, a marker that was not written, or a group
// member's copy), when this Builder tracks no task for it.
func (p *RecoveryPolicy) Retention(ctx context.Context, metadata Metadata, height uint64) (RetentionDecision, error) {
	if height == 0 {
		return RetentionDecision{}, fmt.Errorf("%w: retention height", ErrMalformed)
	}
	if _, err := validateObjectKey(metadata.Key); err != nil {
		return RetentionDecision{}, err
	}
	started, err := p.taskCleanupStarted(ctx, metadata.Key.TaskID, height)
	if err == nil {
		if started {
			return RetentionDecision{Status: RetentionEligibleForCleanup, RetainUntilHeight: height, Delete: true}, nil
		}
		// Not scheduled: keep the object's existing retention height (the lease signed in the
		// storage confirmation). Returning 0 would let a later sweep erase a signed commitment.
		return RetentionDecision{Status: RetentionActive, RetainUntilHeight: metadata.RetainUntilHeight}, nil
	}
	isPreChainDiffusionOutput := metadata.Key.Kind == ObjectKindOutput &&
		metadata.State == StateStored &&
		metadata.Receipt != nil && IsDiffusionReceipt(*metadata.Receipt)
	if !errors.Is(err, chaincli.ErrNotFound) || (metadata.Key.Kind != ObjectKindInput && !isPreChainDiffusionOutput) {
		return RetentionDecision{}, fmt.Errorf("%w: retention cleanup query", ErrAuthorityUnavailable)
	}
	release := metadata.RetainUntilHeight + preChainInputReleaseMarginBlocks
	if metadata.RetainUntilHeight == 0 || release < metadata.RetainUntilHeight || height < release {
		return RetentionDecision{Status: RetentionActive}, nil
	}
	terminated, terminalErr := p.orders.HasTerminatedOrder(ctx, metadata.Key)
	if terminalErr != nil {
		return RetentionDecision{}, fmt.Errorf("%w: local order state", ErrAuthorityUnavailable)
	}
	if !terminated {
		live, liveErr := p.orders.HasLiveTask(ctx, metadata.Key)
		if liveErr != nil {
			return RetentionDecision{}, fmt.Errorf("%w: local task state", ErrAuthorityUnavailable)
		}
		if live {
			return RetentionDecision{Status: RetentionActive}, nil
		}
	}
	return RetentionDecision{
		Status: RetentionEligibleForCleanup, RetainUntilHeight: metadata.RetainUntilHeight, Delete: true,
	}, nil
}

// taskCleanupStarted asks the chain whether the task's evidence cleanup has started, unless a "not
// scheduled" answer is still fresh (cleanupPending). Errors are returned uncached, so an outage is
// retried on the next sweep.
func (p *RecoveryPolicy) taskCleanupStarted(ctx context.Context, taskID string, height uint64) (bool, error) {
	p.cleanupMu.Lock()
	pending, ok := p.cleanupPending[taskID]
	p.cleanupMu.Unlock()
	if ok && (pending.height == height || p.now().Before(pending.recheckAt)) {
		return false, nil
	}

	asked := time.Now()
	status, err := p.cleanup.QueryEvidenceCleanup(ctx, taskID)
	p.noteCleanupQuery(time.Since(asked))
	if err != nil {
		return false, err
	}
	p.cleanupMu.Lock()
	defer p.cleanupMu.Unlock()
	if status.Started() {
		delete(p.cleanupPending, taskID)
		return true, nil
	}
	pending = cleanupPending{height: height}
	if p.recheck > 0 {
		pending.recheckAt = p.now().Add(p.jitter(p.recheck))
	}
	p.cleanupPending[taskID] = pending
	return false, nil
}
