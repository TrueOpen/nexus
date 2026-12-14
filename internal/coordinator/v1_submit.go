package coordinator

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
)

// V1 receipt submissions (dev/V1_OFFCHAIN_WIRING_PLAN.md package A, item 3): the Task Builder's
// receipt batch (MsgBatchSubmitInferReceipts) and its billing check of slow-channel receipts
// (MsgAttestSlowReceipts). Both share the Builder account's sequence with the dispatch records,
// so the gas simulation runs outside seqMu (D8 round 2 low 3): a record transaction never waits
// for a receipt batch's simulation, only for its signature and broadcast.

// V1ReceiptSubmitter is what internal/v1receipt sends with. The production implementation is the
// shared signed submitter (*defaultSubmitter); app wiring finds it by type assertion.
type V1ReceiptSubmitter interface {
	SignerAddress() string
	SimulateBatchReceipts(ctx context.Context, msg *taskv1.MsgBatchSubmitInferReceipts) (chaincli.SimResult, error)
	SubmitBatchReceipts(ctx context.Context, msg *taskv1.MsgBatchSubmitInferReceipts, gasLimit uint64, persist func(txHash []byte) error) (chaincli.TxResult, error)
	SimulateAttestSlowReceipts(ctx context.Context, msg *taskv1.MsgAttestSlowReceipts) (chaincli.SimResult, error)
	SubmitAttestSlowReceipts(ctx context.Context, msg *taskv1.MsgAttestSlowReceipts, gasLimit uint64, persist func(txHash []byte) error) (chaincli.TxResult, error)
}

var _ V1ReceiptSubmitter = (*defaultSubmitter)(nil)

// v1SubmitTimeout bounds one signed broadcast of a V1 receipt transaction once seqMu is held.
const v1SubmitTimeout = 10 * time.Second

// SimulateBatchReceipts dry-runs a receipt batch without holding seqMu (see SimulateShieldBatch).
func (s *defaultSubmitter) SimulateBatchReceipts(ctx context.Context, msg *taskv1.MsgBatchSubmitInferReceipts) (chaincli.SimResult, error) {
	return s.simulateV1(ctx, "MsgBatchSubmitInferReceipts", chaincli.TypeURLMsgBatchSubmitInferReceipts, msg)
}

// SubmitBatchReceipts signs and broadcasts a receipt batch with gasLimit.
func (s *defaultSubmitter) SubmitBatchReceipts(ctx context.Context, msg *taskv1.MsgBatchSubmitInferReceipts, gasLimit uint64, persist func(txHash []byte) error) (chaincli.TxResult, error) {
	if msg == nil || len(msg.GetEntries()) == 0 {
		return chaincli.TxResult{}, prepareSubmissionError("MsgBatchSubmitInferReceipts: empty batch")
	}
	return s.submitV1(ctx, "MsgBatchSubmitInferReceipts", chaincli.TypeURLMsgBatchSubmitInferReceipts, msg, msg.GetSubmitterAddress(), gasLimit, persist)
}

// SimulateAttestSlowReceipts dry-runs an attestation batch without holding seqMu.
func (s *defaultSubmitter) SimulateAttestSlowReceipts(ctx context.Context, msg *taskv1.MsgAttestSlowReceipts) (chaincli.SimResult, error) {
	return s.simulateV1(ctx, "MsgAttestSlowReceipts", chaincli.TypeURLMsgAttestSlowReceipts, msg)
}

// SubmitAttestSlowReceipts signs and broadcasts an attestation batch with gasLimit.
func (s *defaultSubmitter) SubmitAttestSlowReceipts(ctx context.Context, msg *taskv1.MsgAttestSlowReceipts, gasLimit uint64, persist func(txHash []byte) error) (chaincli.TxResult, error) {
	if msg == nil || len(msg.GetItems()) == 0 {
		return chaincli.TxResult{}, prepareSubmissionError("MsgAttestSlowReceipts: empty batch")
	}
	return s.submitV1(ctx, "MsgAttestSlowReceipts", chaincli.TypeURLMsgAttestSlowReceipts, msg, msg.GetSubmitterAddress(), gasLimit, persist)
}

func (s *defaultSubmitter) simulateV1(ctx context.Context, kind, typeURL string, msg proto.Message) (chaincli.SimResult, error) {
	if s.signer == nil {
		return chaincli.SimResult{}, fmt.Errorf("simulate %s: account signer is required", kind)
	}
	// SimulateShieldBatch reads the cached sequence under seqMu only for the read, never across
	// the RPC, and never writes the cache back.
	return s.SimulateShieldBatch(ctx, []chaincli.ShieldBatchMsg{{Kind: kind, TypeURL: typeURL, Msg: msg}}, s.chainCfg.GasLimit)
}

// submitV1 signs msg at the cached sequence with gasLimit and broadcasts it. persist gets the hash
// of every signed transaction before it is broadcast (a sequence refresh signs again, and the
// later hash replaces the earlier one); a persist failure broadcasts nothing.
func (s *defaultSubmitter) submitV1(ctx context.Context, kind, typeURL string, msg proto.Message, submitter string, gasLimit uint64, persist func(txHash []byte) error) (chaincli.TxResult, error) {
	if s.signer == nil {
		return chaincli.TxResult{}, prepareSubmissionError("%s: account signer is required", kind)
	}
	if submitter == "" || submitter != s.signer.Address() {
		return chaincli.TxResult{}, prepareSubmissionError("%s: submitter_address must be the Cosmos signer", kind)
	}
	msgAny, err := chaincli.PackAny(typeURL, msg)
	if err != nil {
		return chaincli.TxResult{}, &SubmissionError{Phase: SubmissionPrepare, Definitive: true, Err: err}
	}
	// The caller sizes gasLimit from its own simulation; like every other simulated transaction of
	// this account (gasFromSimulation, D9) it is never signed below chain.gas_limit, so a V1
	// receipt or attestation is not the one transaction that can still run out of gas.
	gasLimit = max(gasLimit, s.chainCfg.GasLimit)
	build := func(p chaincli.TxParams) ([]byte, error) {
		return chaincli.BuildSignedTx(s.signer, s.withGas(p, gasLimit), msgAny)
	}
	var persistRaw func([]byte) error
	if persist != nil {
		persistRaw = func(raw []byte) error {
			sum := sha256.Sum256(raw)
			return persist(sum[:])
		}
	}
	s.yieldToRecords()
	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	if err := ctx.Err(); err != nil {
		return chaincli.TxResult{}, &SubmissionError{Phase: SubmissionPrepare, Err: err}
	}
	// Caller cancellation after the lock is taken must not leave the sequence cache uncertain.
	submitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), v1SubmitTimeout)
	defer cancel()
	return s.submitBuiltLocked(submitCtx, kind, typeURL, build, persistRaw)
}

// ---- The single-receipt guard (plan section 3, defence 1) ----

// ErrV1SingleReceipt refuses MsgSubmitInferReceipt for a task that runs under the V1 protocol, or
// whose mode cannot be told: such a receipt takes the Worker's slow-channel quota, and an image or
// video receipt is refused by the chain outright.
var ErrV1SingleReceipt = errors.New("a V1 task's receipt goes through MsgBatchSubmitInferReceipts, never MsgSubmitInferReceipt")

// SingleReceiptGuard answers whether a single MsgSubmitInferReceipt may be sent for a task: nil to
// allow, an error to refuse (a V1 task, or a mode that could not be read).
type SingleReceiptGuard func(ctx context.Context, taskID string) error

// SingleReceiptGuardSetter is implemented by the shared signed submitter.
type SingleReceiptGuardSetter interface {
	SetSingleReceiptGuard(SingleReceiptGuard)
}

var _ SingleReceiptGuardSetter = (*defaultSubmitter)(nil)

// SetSingleReceiptGuard installs the guard SubmitOpenVerify consults before it builds anything.
func (s *defaultSubmitter) SetSingleReceiptGuard(g SingleReceiptGuard) {
	if g == nil {
		s.singleReceiptGuard.Store(nil)
		return
	}
	s.singleReceiptGuard.Store(&g)
}

func (s *defaultSubmitter) checkSingleReceipt(ctx context.Context, taskID string) error {
	gp := s.singleReceiptGuard.Load()
	if gp == nil {
		return nil
	}
	g := *gp
	if err := g(ctx, taskID); err != nil {
		return fmt.Errorf("%w: task %s: %v", ErrV1SingleReceipt, taskID, err)
	}
	return nil
}

// V1SingleReceiptGuard is the guard of a node that runs package A: it refuses a task the chain
// froze under the V1 protocol and a task whose frozen parameters cannot be read (fail closed;
// the receipt path retries the read). onBlocked is told of each refusal (metric and alert).
func (c *Coordinator) V1SingleReceiptGuard(onBlocked func(taskID string, v1 bool, err error)) SingleReceiptGuard {
	return func(ctx context.Context, taskID string) error {
		qctx, cancel := context.WithTimeout(ctx, reconcileQueryTimeout)
		v1, err := c.V1Mode(qctx, taskID)
		cancel()
		switch {
		case err != nil:
			if onBlocked != nil {
				onBlocked(taskID, false, err)
			}
			return fmt.Errorf("V1 mode unreadable: %w", err)
		case v1:
			if onBlocked != nil {
				onBlocked(taskID, true, nil)
			}
			return errors.New("the task runs under the V1 protocol")
		}
		return nil
	}
}

// ---- Dispatch records first (audit round 1 #7) ----

// recordYieldMax bounds how long a V1 receipt send waits for queued dispatch records: receipts
// have blocks of slack, a dispatch record has the user's first token behind it.
const recordYieldMax = 250 * time.Millisecond

// yieldToRecords waits, outside seqMu, while dispatch records are queued for it.
func (s *defaultSubmitter) yieldToRecords() {
	if s.recordWaiting.Load() == 0 {
		return
	}
	start := time.Now()
	for s.recordWaiting.Load() > 0 && time.Since(start) < recordYieldMax {
		time.Sleep(time.Millisecond)
	}
	s.lockStats.noteV1Yield(time.Since(start))
}

// SeqLockStats is the sequence lock accounting of the shared submitter.
type SeqLockStats struct {
	// RecordWaits / RecordWaitMs: dispatch records that waited for the lock more than 1 ms.
	RecordWaits, RecordWaitMs uint64
	// V1Yields / V1YieldMs: V1 receipt sends that waited for queued dispatch records.
	V1Yields, V1YieldMs uint64
}

type seqLockCounters struct {
	recordWaits, recordWaitUs, v1Yields, v1YieldUs atomic.Uint64
}

func (c *seqLockCounters) noteRecordWait(d time.Duration) {
	if d > time.Millisecond {
		c.recordWaits.Add(1)
		c.recordWaitUs.Add(uint64(d / time.Microsecond))
	}
}

func (c *seqLockCounters) noteV1Yield(d time.Duration) {
	c.v1Yields.Add(1)
	c.v1YieldUs.Add(uint64(d / time.Microsecond))
}

// SeqLockStats reports the sequence lock accounting.
func (s *defaultSubmitter) SeqLockStats() SeqLockStats {
	return SeqLockStats{RecordWaits: s.lockStats.recordWaits.Load(), RecordWaitMs: s.lockStats.recordWaitUs.Load() / 1000,
		V1Yields: s.lockStats.v1Yields.Load(), V1YieldMs: s.lockStats.v1YieldUs.Load() / 1000}
}
