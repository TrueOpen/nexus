package coordinator

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/stagetiming"
)

// Submitter is the submission seam for the task-lifecycle on-chain Txs: it encodes, signs and
// broadcasts the typed Tx assembled by nexus. It is an interface in order to:
//   - isolate Tx wrapping/signing (the orchestration state machine does not care about chain encoding);
//   - let the orchestration state machine use a fake submitter for deterministic unit tests.
//
// A successful submit only means "broadcast", not state progress -- truth still comes from chain events.
// The method set mirrors the Task Msg surface of the chain:
//   - SubmitOpenVerify      -> MsgSubmitInferReceipt
//   - SubmitVerifierHandraises -> MsgSubmitVerifierHandraises
//   - SubmitVerifyCommit    -> MsgBatchSubmitVerifyCommit (one per batch)
//   - SubmitVerifyResult    -> MsgBatchSubmitVerifyResult (one per batch)
//   - SubmitSettle          -> MsgSettleTask
//   - SubmitSweepDeadline   -> MsgSweepDeadline
//
// There is no Worker reveal method: the chain registers no such Msg and keeps
// Worker metric evidence off chain.
//
// Verifier commits and results arrive complete and Verifier-signed through the ingress relay RPCs
// and are forwarded verbatim. MsgSubmitFullResultReveal is not relayed.
// MsgReportDataUnavailable must not be relayed (see the chaincli/txbuild.go comment).
type Submitter interface {
	SubmitOpenVerify(ctx context.Context, tx chaincli.OpenVerifyTx) (chaincli.TxResult, error)
	SubmitVerifierHandraises(ctx context.Context, tx chaincli.OpenVerifyTx) (ProposalResult, error)
	SubmitVerifyCommit(ctx context.Context, tx chaincli.VerifyCommitTx) (chaincli.TxResult, error)
	SubmitVerifyResult(ctx context.Context, tx chaincli.VerifyResultTx) (chaincli.TxResult, error)
	SubmitSettle(ctx context.Context, tx chaincli.SettleTx) (chaincli.TxResult, error)
	SubmitSweepDeadline(ctx context.Context, tx chaincli.SweepDeadlineTx) (chaincli.TxResult, error)
}

// BuilderSubmitter covers the two transactions Builder identity maintenance sends. In Phase 0 BuilderBond is fixed
// at zero and creates no bonded stake record; the wire has no Builder
// bond / unbond messages, so neither does this interface.
type BuilderSubmitter interface {
	SubmitRegisterBuilder(ctx context.Context, tx chaincli.RegisterBuilderTx) (chaincli.TxResult, error)
	SubmitUpdateServiceDescriptor(ctx context.Context, tx chaincli.UpdateServiceDescriptorTx) (chaincli.TxResult, error)
}

type SubmissionPhase string

const (
	SubmissionPrepare   SubmissionPhase = "prepare"
	SubmissionBroadcast SubmissionPhase = "broadcast"
)

// SubmissionError tells financial workflows whether a transaction reached the
// broadcast boundary and whether the node returned a definitive result.
type SubmissionError struct {
	Phase      SubmissionPhase
	Definitive bool
	Result     chaincli.TxResult
	Err        error
}

func (e *SubmissionError) Error() string { return e.Err.Error() }
func (e *SubmissionError) Unwrap() error { return e.Err }

// defaultSubmitter: proto Msg -> Any -> query account_number/sequence ->
// SIGN_MODE_DIRECT signature (chaincli.BuildSignedTx) -> BroadcastTx.
//
// With signer == nil it fails closed: no account sequence query, no broadcast of an unsigned Tx.
type defaultSubmitter struct {
	// settleSims keeps, per task, the last successful SimulateSettle result, so SubmitSettle signs
	// with the gas that simulation measured instead of simulating again (guarded by seqMu).
	settleSims    map[string]chaincli.SimResult
	log           *slog.Logger
	chain         chaincli.Client // source of truth for transactions and Task queries
	hub           chaincli.Client // source of truth for Builder selection and Profile
	signer        chaincli.TxSigner
	serviceSigner signer.Signer
	paidFallback  *defaultSubmitter
	chainCfg      config.ChainConfig
	// recordGasCap bounds the gas a record transaction is raised to by its simulation
	// (dispatch.record_gas_max; 0: estimatedGasCap). Set with SetRecordGasCap.
	recordGasCap uint64

	// Local sequence cache: avoids querying the account per Tx and sequence races under concurrent submits.
	// seqMu serializes signed submissions (the sequence of one account is inherently a serial resource).
	seqMu    sync.Mutex
	accNum   uint64
	sequence uint64
	seqValid bool // false = refresh from chain before the next submit
	// seqAddr is the account the cache was read for: a service key cutover changes the signer's
	// account, and the next submit reads the new one.
	seqAddr string
	// lastSign / lastBroadcast time the latest signAndBroadcast, for the CheckTx log line (guarded by seqMu).
	lastSign      time.Duration
	lastBroadcast time.Duration

	simulate simulateCounters

	// singleReceiptGuard, when set (package A, v1_submit.go), refuses MsgSubmitInferReceipt for a
	// V1 task. Read atomically: the check never takes the sequence lock.
	singleReceiptGuard atomic.Pointer[SingleReceiptGuard]
	// recordWaiting counts dispatch records queued for seqMu: V1 receipt sends yield to them
	// (v1_submit.go). lockStats accounts both.
	recordWaiting atomic.Int32
	lockStats     seqLockCounters
	// zeroFee makes txFee sign no fee: set by signAndBroadcastFee while it signs a V1 protocol
	// transaction the chain may exempt (atomic: SimulateShieldBatch reads txFee without seqMu).
	zeroFee atomic.Bool
	// feeExempt counts the V1 protocol transactions signed with no fee and those the chain
	// refused for their fee and that went out again paying (feeFallbacks).
	feeExempt, feeFallbacks atomic.Uint64
}

// newDefaultSubmitter is the unsigned skeleton submitter (default of coordinator.New).
func newDefaultSubmitter(log *slog.Logger, chain chaincli.Client) Submitter {
	return &defaultSubmitter{log: log, chain: chain}
}

// NewSignedSubmitter is the submitter with real signing (injected at app wiring).
func NewSignedSubmitter(log *slog.Logger, taskChain, hubChain chaincli.Client, accountSigner chaincli.TxSigner, serviceSigner signer.Signer, chainCfg config.ChainConfig) Submitter {
	return &defaultSubmitter{log: log, chain: taskChain, hub: hubChain, signer: accountSigner, serviceSigner: serviceSigner, chainCfg: chainCfg}
}

// SetPaidAccountFallback attaches an optional paid operator account submitter for non-exempt
// public maintenance messages (MsgSweepDeadline) when the primary protocol submitter signs with a
// distinct hot service key.
func SetPaidAccountFallback(sub Submitter, log *slog.Logger, taskChain chaincli.Client, accountSigner chaincli.TxSigner, chainCfg config.ChainConfig) {
	if accountSigner == nil {
		return
	}
	s, ok := sub.(*defaultSubmitter)
	if !ok || s.signer == nil || s.signer.Address() == accountSigner.Address() {
		return
	}
	s.paidFallback = &defaultSubmitter{log: log, chain: taskChain, signer: accountSigner, chainCfg: chainCfg}
}

func submitterAddress(submit Submitter, fallback string) string {
	if s, ok := submit.(interface{ SignerAddress() string }); ok {
		if addr := s.SignerAddress(); addr != "" {
			return addr
		}
	}
	return fallback
}

func sweepSubmitterAddress(submit Submitter, fallback string) string {
	if s, ok := submit.(*defaultSubmitter); ok && s.paidFallback != nil {
		if addr := s.paidFallback.SignerAddress(); addr != "" {
			return addr
		}
	}
	return submitterAddress(submit, fallback)
}

// NewBuilderSubmitter constructs the Builder register/unbond submitter.
func NewBuilderSubmitter(log *slog.Logger, chain chaincli.Client, s chaincli.TxSigner, chainCfg config.ChainConfig) BuilderSubmitter {
	return &defaultSubmitter{log: log, chain: chain, hub: chain, signer: s, chainCfg: chainCfg}
}

// SubmitOpenVerify relays the Worker-signed receipt as MsgSubmitInferReceipt.
// The Verifier window, legal set, selected Verifier set
// and every deadline are derived by the Keeper in the same transaction, so the
// old MsgOpenVerify request copies (selected verifiers, window proof, builder
// rank/proof, work unit, token count) are gone.
func (s *defaultSubmitter) SubmitOpenVerify(ctx context.Context, tx chaincli.OpenVerifyTx) (chaincli.TxResult, error) {
	if s.signer == nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgSubmitInferReceipt: account signer is required")
	}
	if tx.Submitter == "" || tx.Submitter != s.signer.Address() {
		return chaincli.TxResult{}, prepareSubmissionError("MsgSubmitInferReceipt: submitter_address must be the Cosmos signer")
	}
	if err := validateInferReceipt(tx.InferReceipt); err != nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgSubmitInferReceipt: %v", err)
	}
	// Last line of defence 1 of the V1 wiring plan: a V1 task's receipt never leaves as a single
	// MsgSubmitInferReceipt, whichever caller built it.
	if err := s.checkSingleReceipt(ctx, tx.TaskID); err != nil {
		return chaincli.TxResult{}, &SubmissionError{Phase: SubmissionPrepare, Definitive: true, Err: err}
	}
	msgAny, err := chaincli.PackAny(chaincli.TypeURLMsgSubmitInferReceipt, &taskv1.MsgSubmitInferReceipt{
		Receipt:          tx.InferReceipt,
		SubmitterAddress: tx.Submitter,
	})
	if err != nil {
		return chaincli.TxResult{}, &SubmissionError{Phase: SubmissionPrepare, Definitive: true, Err: err}
	}
	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	if s.sequenceStale() {
		if err := s.refreshSequence(ctx); err != nil {
			return chaincli.TxResult{}, &SubmissionError{Phase: SubmissionPrepare, Err: fmt.Errorf("submit MsgSubmitInferReceipt: account info: %w", err)}
		}
	}
	gas := s.estimateGasLocked(ctx, "MsgSubmitInferReceipt", msgAny)
	build := func(p chaincli.TxParams) ([]byte, error) {
		return chaincli.BuildSignedTx(s.signer, s.withGas(p, gas), msgAny)
	}
	return s.submitBuiltLocked(ctx, "MsgSubmitInferReceipt", chaincli.TypeURLMsgSubmitInferReceipt, build, nil)
}

// Gas estimation for a message whose cost depends on its content (an InferReceipt's cost grows
// with its output frames): the chain's simulation, times estimatedGasMargin plus
// estimatedGasHeadroom, never above estimatedGasCap. chain.gas_limit is the gas of a message that
// cannot be simulated; since I3 it no longer floors a simulated one, whose fee is its gas × the
// chain's price (txFee). A fixed
// chain.gas_limit (200000 by default) ran out on a 32-token receipt (200356 used); the chain then
// refuses it on every try and the order never settles.
const (
	estimatedGasMargin   = 1.3
	estimatedGasHeadroom = 20_000
	estimatedGasCap      = 20_000_000
	// simulateGasTimeout bounds the simulation made only to size the gas (estimateGasLocked).
	simulateGasTimeout = 2 * time.Second
)

// estimateGasLocked is the gas limit to sign msgAny with: chain.gas_limit when the simulation
// cannot be run or refuses the message (the broadcast then fails or passes exactly as it did
// before), otherwise the simulated gas with margin. Caller must hold seqMu.
func (s *defaultSubmitter) estimateGasLocked(ctx context.Context, kind string, msgAny *anypb.Any) uint64 {
	// The simulation runs under seqMu, which record transactions also need: a slow or stuck node
	// must not hold them up for the gRPC timeout. Past simulateGasTimeout the configured limit is
	// used, as when the node cannot simulate.
	simCtx, cancel := context.WithTimeout(ctx, simulateGasTimeout)
	defer cancel()
	sim, err := s.simulateRetryingSequenceLocked(simCtx, msgAny)
	if err != nil {
		if s.log != nil {
			s.log.Debug("gas estimate unavailable; signing with chain.gas_limit", "kind", kind, "gas_limit", s.chainCfg.GasLimit, "err", err)
		}
		return max(s.chainCfg.GasLimit, unsimulatedFloor(kind))
	}
	return s.gasFromSimulation(kind, sim)
}

// unsimulatedFloor is the least gas a kind with a reserve is signed with when it cannot be
// simulated: the measured cost of its closing path (291,124 / 201,832) with the margin, so a node
// that cannot simulate does not run the last Verifier answer of a round out of gas.
func unsimulatedFloor(kind string) uint64 {
	switch kind {
	case "MsgBatchSubmitVerifyResult":
		return 400_000
	case "MsgBatchSubmitVerifyCommit":
		return 280_000
	default:
		return 0
	}
}

// Gas a message may spend on chain beyond what its simulation measured, because what it does
// depends on transactions the simulation cannot see. The Verifiers of a round answer at about the
// same time and their commits and results are relayed one after the other, each simulated against
// the last committed state: none of the simulations sees the others, but the one the block
// executes last also starts the reveal phase (commits: allSelectedVerifierCommitsAccepted ->
// startRevealPhaseFromAssignment) or closes the round (results: AcceptedResultCount ==
// SelectedVerifierCount -> closeRoundOnce). Measured with three Verifiers (D9, local chain,
// gas_audit.py): a result 169,460 gas, the result that closes the round 291,124 (+121,664); a
// commit 141,840, the commit that starts the reveal 201,832 (+59,992). The 200,000 a result was
// signed with ran the last one out of gas (GPU1: 200,066 at Delete; D9 before: 82 results and
// 129 commits refused), and the relay then failed the Verifier's submission. The reserves are
// about 1.6 times the measured extra cost (more Verifiers in a round, a longer close), added to
// the simulated gas before the margin.
const (
	verifyResultCloseGasReserve  = 200_000
	verifyCommitRevealGasReserve = 100_000
)

// heartbeatClockGasReserve is the reserve of MsgBuilderHeartbeat (I5). A heartbeat's cost depends
// on the V1 outage clock its block executes on: the one that clears an automatic infrastructure
// outage (v1NoteBuilderTx: clock rewrite and EventAutoInfraOutageCleared) costs more than its
// simulation on a state where the clock was already noted. I5 Run A: both Task Builders'
// heartbeats of one block out of gas, simulated at about 43,100 gas, 76,167 / 78,560 used
// (+33,073 beyond the simulation); about 1.3 times that.
const heartbeatClockGasReserve = 45_000

// attestMaterialGasReserve is the reserve of MsgBatchAttestMaterialReceipts (I5). An attestation
// locks material and its cost follows the panel and clock state of the block it runs in, which
// its simulation on the last committed state does not see: an attestation simulated at about
// 43,000-45,000 gas can take a path about 115,000-137,000 gas dearer (I5 runs: 76,228 / 182,080
// used against about 43,200 / 122,800 simulated, then, with an 80,000 reserve, 181,940 and
// 180,357 used out of gas against about 44,500 simulated). I5 final Run A then saw a gap of
// 164,010 (43,094 simulated, 207,105 used; not out of gas at 180,000). The reserve is the
// largest gap seen (164,010) plus 30%, rounded up (I7).
const attestMaterialGasReserve = 213_300

// unsimulatedGasReserve is the reserve of kind (see above); 0 for a message whose simulation
// covers what it does.
func unsimulatedGasReserve(kind string) uint64 {
	switch kind {
	case "MsgBatchSubmitVerifyResult":
		return verifyResultCloseGasReserve
	case "MsgBatchSubmitVerifyCommit":
		return verifyCommitRevealGasReserve
	case "MsgBuilderHeartbeat":
		return heartbeatClockGasReserve
	case "MsgBatchAttestMaterialReceipts":
		return attestMaterialGasReserve
	default:
		return 0
	}
}

// gasFromSimulation is the gas limit for a message whose simulation returned sim: chain.gas_limit
// when it was refused or reported nothing, otherwise the simulated gas plus the kind's reserve for
// what the simulation could not see (unsimulatedGasReserve) with margin, never above
// estimatedGasCap. A simulated message is signed with that gas even below chain.gas_limit: its
// fee is gas × price, and a fixed floor made every transaction pay for chain.gas_limit (I3).
func (s *defaultSubmitter) gasFromSimulation(kind string, sim chaincli.SimResult) uint64 {
	configured := s.chainCfg.GasLimit
	if !sim.OK || sim.GasEstimate == 0 {
		return max(configured, unsimulatedFloor(kind))
	}
	estimate := uint64(float64(sim.GasEstimate+unsimulatedGasReserve(kind))*estimatedGasMargin) + estimatedGasHeadroom
	estimate = min(estimate, uint64(estimatedGasCap))
	if s.log != nil {
		s.log.Debug("gas estimated", "kind", kind, "simulated", sim.GasEstimate, "estimate", estimate, "gas_limit", configured)
	}
	return estimate
}

// SubmitVerifierHandraises relays a Verifier-duty handraise proposal as
// MsgSubmitVerifierHandraises.
//
// It is a separate stage on purpose: the chain only opens the Builder proposal window
// at `h_window`, after the InferReceipt transaction froze the eligibility source
// and the whole clock. Submitting handraises inside the receipt transaction would
// be rejected as out-of-window.
func (s *defaultSubmitter) SubmitVerifierHandraises(ctx context.Context, tx chaincli.OpenVerifyTx) (ProposalResult, error) {
	if s.signer == nil {
		return ProposalResult{}, prepareSubmissionError("MsgSubmitVerifierHandraises: account signer is required")
	}
	if tx.Submitter == "" || tx.Submitter != s.signer.Address() {
		return ProposalResult{}, prepareSubmissionError("MsgSubmitVerifierHandraises: submitter_address must be the Cosmos signer")
	}
	taskID, err := nodecontract.Hash32Bytes("task_id", tx.TaskID)
	if err != nil {
		return ProposalResult{}, prepareSubmissionError("MsgSubmitVerifierHandraises: %v", err)
	}
	if err := validateVerifierHandraises(tx.VerifierHandraises, taskID); err != nil {
		return ProposalResult{}, prepareSubmissionError("MsgSubmitVerifierHandraises: %v", err)
	}
	operators := make([]string, len(tx.VerifierHandraises))
	for i, hr := range tx.VerifierHandraises {
		operators[i] = hr.GetMember().GetOperatorAddress()
	}
	return s.submitHandraiseProposal(ctx, handraiseProposal{
		kind: "MsgSubmitVerifierHandraises", typeURL: chaincli.TypeURLMsgSubmitVerifierHandraises, operators: operators,
		build: func(keep []int) proto.Message {
			subset := &taskv1.MsgSubmitVerifierHandraises{TaskId: taskID, SubmitterAddress: tx.Submitter,
				Handraises: make([]*taskv1.VerifierHandraiseV1, 0, len(keep))}
			for _, i := range keep {
				subset.Handraises = append(subset.Handraises, tx.VerifierHandraises[i])
			}
			return subset
		},
	})
}

// SubmitVerifyResult relays a Verifier-signed result receipt as
// MsgSubmitVerifyResult. Receipt bytes are passed through verbatim.
// SubmitVerifyCommit relays one Verifier-signed VerifyCommitV1 via MsgBatchSubmitVerifyCommit.
//
// Why batch: the single MsgSubmitVerifyCommit only accepts the Verifier's own current service address
// as submitter (direct-submission path); Builder relay must go through batch, whose outer signer must be the
// selected Builder's current service address. The initial implementation sends one per message as soon as it arrives, no batching.
func (s *defaultSubmitter) SubmitVerifyCommit(ctx context.Context, tx chaincli.VerifyCommitTx) (chaincli.TxResult, error) {
	if s.signer == nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgBatchSubmitVerifyCommit: account signer is required")
	}
	if tx.Submitter == "" || tx.Submitter != s.signer.Address() {
		return chaincli.TxResult{}, prepareSubmissionError("MsgBatchSubmitVerifyCommit: submitter_address must be the Cosmos signer")
	}
	if tx.Commit == nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgBatchSubmitVerifyCommit: commit is required")
	}
	return s.submitMsg(ctx, "MsgBatchSubmitVerifyCommit", chaincli.TypeURLMsgBatchSubmitVerifyCommit, &taskv1.MsgBatchSubmitVerifyCommit{
		Commits:          []*taskv1.VerifyCommitV1{tx.Commit},
		SubmitterAddress: tx.Submitter,
	})
}

// SubmitVerifyResult relays one Verifier-signed ResultReceiptV2 via MsgBatchSubmitVerifyResult.
// The single MsgSubmitVerifyResult likewise only accepts the Verifier
// itself as submitter; Builder relay must use batch (the single form was previously rejected by the chain).
func (s *defaultSubmitter) SubmitVerifyResult(ctx context.Context, tx chaincli.VerifyResultTx) (chaincli.TxResult, error) {
	if s.signer == nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgBatchSubmitVerifyResult: account signer is required")
	}
	if tx.Submitter == "" || tx.Submitter != s.signer.Address() {
		return chaincli.TxResult{}, prepareSubmissionError("MsgBatchSubmitVerifyResult: submitter_address must be the Cosmos signer")
	}
	if tx.Receipt == nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgBatchSubmitVerifyResult: receipt is required")
	}
	return s.submitMsg(ctx, "MsgBatchSubmitVerifyResult", chaincli.TypeURLMsgBatchSubmitVerifyResult, &taskv1.MsgBatchSubmitVerifyResult{
		Receipts:         []*taskv1.ResultReceiptV3{tx.Receipt},
		SubmitterAddress: tx.Submitter,
	})
}

// SubmitSettle triggers normal settlement as MsgSettleTask.
// The public request is exactly
// `1=task_id:Hash32,2=submitter_address:Address`: the Keeper derives verdict,
// consensus cluster, receipt refs, evidence root, facts hash, cutoff height,
// challenge close height and the settlement duty Builder from authoritative
// state, and a funded Task still fails closed until the settlement encoding is frozen.
func (s *defaultSubmitter) SubmitSettle(ctx context.Context, tx chaincli.SettleTx) (chaincli.TxResult, error) {
	if s.signer == nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgSettleTask: account signer is required")
	}
	if tx.Submitter == "" || tx.Submitter != s.signer.Address() {
		return chaincli.TxResult{}, prepareSubmissionError("MsgSettleTask: submitter_address must be the Cosmos signer")
	}
	taskID, err := nodecontract.Hash32Bytes("task_id", tx.TaskID)
	if err != nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgSettleTask: %v", err)
	}
	msgAny, err := chaincli.PackAny(chaincli.TypeURLMsgSettleTask, &taskv1.MsgSettleTask{
		TaskId:           taskID,
		SubmitterAddress: tx.Submitter,
	})
	if err != nil {
		return chaincli.TxResult{}, &SubmissionError{Phase: SubmissionPrepare, Definitive: true, Err: err}
	}
	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	// The settlement was simulated right before (settlePassesSimulationLocked): sign with the gas
	// that simulation measured. Without one (a caller that did not simulate), estimate as usual.
	sim, simulated := s.settleSims[tx.TaskID]
	delete(s.settleSims, tx.TaskID)
	if !simulated {
		return s.submitAnyLocked(ctx, "MsgSettleTask", chaincli.TypeURLMsgSettleTask, msgAny)
	}
	gas := s.gasFromSimulation("MsgSettleTask", sim)
	build := func(p chaincli.TxParams) ([]byte, error) {
		return chaincli.BuildSignedTx(s.signer, s.withGas(p, gas), msgAny)
	}
	return s.submitBuiltLocked(ctx, "MsgSettleTask", chaincli.TypeURLMsgSettleTask, build, nil)
}

// SettleSimulator dry-runs MsgSettleTask against the chain's current state: nothing is
// broadcast and no fee is paid. A refusal comes back as SimResult{OK: false}; an error means the
// settlement could not be simulated.
type SettleSimulator interface {
	SimulateSettle(ctx context.Context, tx chaincli.SettleTx) (chaincli.SimResult, error)
}

// SimulateSettle simulates the MsgSettleTask that SubmitSettle would broadcast.
func (s *defaultSubmitter) SimulateSettle(ctx context.Context, tx chaincli.SettleTx) (chaincli.SimResult, error) {
	if s.signer == nil {
		return chaincli.SimResult{}, fmt.Errorf("simulate MsgSettleTask: account signer is required")
	}
	if tx.Submitter == "" || tx.Submitter != s.signer.Address() {
		return chaincli.SimResult{}, fmt.Errorf("simulate MsgSettleTask: submitter_address must be the Cosmos signer")
	}
	taskID, err := nodecontract.Hash32Bytes("task_id", tx.TaskID)
	if err != nil {
		return chaincli.SimResult{}, fmt.Errorf("simulate MsgSettleTask: %w", err)
	}
	msgAny, err := chaincli.PackAny(chaincli.TypeURLMsgSettleTask, &taskv1.MsgSettleTask{
		TaskId: taskID, SubmitterAddress: tx.Submitter,
	})
	if err != nil {
		return chaincli.SimResult{}, err
	}
	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	if s.sequenceStale() {
		if err := s.refreshSequence(ctx); err != nil {
			return chaincli.SimResult{}, fmt.Errorf("simulate MsgSettleTask: account info: %w", err)
		}
	}
	result, err := s.simulateRetryingSequenceLocked(ctx, msgAny)
	if err == nil && result.OK {
		if s.settleSims == nil {
			s.settleSims = map[string]chaincli.SimResult{}
		}
		// Bounded: one entry per task between its simulation and its settle; a task that is not
		// settled after a passing simulation leaves one small entry until the next simulation of it.
		s.settleSims[tx.TaskID] = result
	}
	return result, err
}

// SubmitSweepDeadline runs one bounded deadline sweep as MsgSweepDeadline.
//
// This is not a relay: MsgSweepDeadline is the only public deadline runner in V1; the public runner and
// EndBlock share one internal executor, any account may submit it and pays its own gas, so the Cosmos Tx
// signer is Nexus's own account and no external detached signature is needed.
//
// Only the task branch of DeadlineLocatorV1 is exposed. challenge / evidence_request and the four kinds
// EVIDENCE_REQUEST / CHALLENGE_RESOLVE / CHALLENGE_CLOSE / EVIDENCE_CLEANUP are not active yet --
// no ACTIVE writer can create the corresponding objects, so the sweep executor must reject them --
// so we fail closed here rather than broadcast a Tx that is certain to be rejected and burn gas for nothing.
func (s *defaultSubmitter) SubmitSweepDeadline(ctx context.Context, tx chaincli.SweepDeadlineTx) (chaincli.TxResult, error) {
	if s.paidFallback != nil && tx.Submitter == s.paidFallback.SignerAddress() {
		return s.paidFallback.SubmitSweepDeadline(ctx, tx)
	}
	if s.signer == nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgSweepDeadline: account signer is required")
	}
	if tx.Submitter == "" || tx.Submitter != s.signer.Address() {
		return chaincli.TxResult{}, prepareSubmissionError("MsgSweepDeadline: submitter_address must be the Cosmos signer")
	}
	if err := validateTaskDeadlineKind(tx.DeadlineKind); err != nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgSweepDeadline: %v", err)
	}
	taskID, err := nodecontract.Hash32Bytes("task_id", tx.TaskID)
	if err != nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgSweepDeadline: %v", err)
	}
	return s.submitMsg(ctx, "MsgSweepDeadline", chaincli.TypeURLMsgSweepDeadline, &taskv1.MsgSweepDeadline{
		Locator: &taskv1.DeadlineLocatorV1{
			Locator: &taskv1.DeadlineLocatorV1_Task{
				Task: &taskv1.TaskDeadlineLocator{TaskId: taskID, DeadlineKind: tx.DeadlineKind},
			},
		},
		SubmitterAddress: tx.Submitter,
	})
}

// validateTaskDeadlineKind admits only kinds that belong to TaskDeadlineLocator and
// are registered in the V1 handler surface.
func validateTaskDeadlineKind(kind taskv1.DeadlineKindV1) error {
	switch kind {
	case taskv1.DeadlineKindV1_DEADLINE_KIND_V1_TASK_FINALITY,
		taskv1.DeadlineKindV1_DEADLINE_KIND_V1_TASK_SETTLEMENT,
		taskv1.DeadlineKindV1_DEADLINE_KIND_V1_VERIFY_REVEAL,
		taskv1.DeadlineKindV1_DEADLINE_KIND_V1_VERIFY_COMMIT,
		taskv1.DeadlineKindV1_DEADLINE_KIND_V1_VERIFY_OPEN,
		taskv1.DeadlineKindV1_DEADLINE_KIND_V1_WORKER_INFER,
		taskv1.DeadlineKindV1_DEADLINE_KIND_V1_VERIFY_FINAL:
		return nil
	case taskv1.DeadlineKindV1_DEADLINE_KIND_V1_VERIFY_ROUND_CLOSE,
		taskv1.DeadlineKindV1_DEADLINE_KIND_V1_CHALLENGE_WINDOW_CLOSE,
		taskv1.DeadlineKindV1_DEADLINE_KIND_V1_EVIDENCE_CLEANUP,
		taskv1.DeadlineKindV1_DEADLINE_KIND_V1_VERIFIER_VALUE_EVIDENCE_WINDOW_CLOSE:
		// Challenge/evidence kinds: Phase 0 does not activate challenge rounds, and Nexus keeps no
		// verifier value-evidence window either; with no corresponding local object to sweep, leave
		// them to the chain's own EndBlock.
		return fmt.Errorf("deadline_kind %s is not swept by the Builder in Phase 0", kind.String())
	case taskv1.DeadlineKindV1_DEADLINE_KIND_V1_SESSION_LIFECYCLE:
		return fmt.Errorf("deadline_kind SESSION_LIFECYCLE belongs to the session_lifecycle locator, not a task locator")
	default:
		return fmt.Errorf("deadline_kind must be a task-scoped deadline kind")
	}
}

// hash32Len is the raw consensus length of every Hash32 field.
const hash32Len = 32

// signature64Len is the raw length of a compact secp256k1 service signature.
// User order signatures are recoverable 65-byte R||S||V instead; see
// nodecontract.ValidateSignedOrderEnvelopeV2.
const signature64Len = 64

func validateVerifierHandraises(handraises []*taskv1.VerifierHandraiseV1, taskID []byte) error {
	if len(handraises) == 0 {
		return fmt.Errorf("handraises must not be empty")
	}
	previousSlot := -1
	for i, handraise := range handraises {
		if handraise == nil {
			return fmt.Errorf("handraise %d is nil", i)
		}
		if handraise.GetDuty() != sharedv1.Duty_DUTY_VERIFIER {
			return fmt.Errorf("handraise %d duty must be VERIFIER", i)
		}
		if handraise.GetSchemaVersion() == 0 || handraise.GetChainId() == "" || len(handraise.GetModelId()) != hash32Len ||
			handraise.GetProfileVersion() == 0 || handraise.GetServiceAuthorizationNonce() == 0 ||
			handraise.GetExpiryHeight() == 0 {
			return fmt.Errorf("handraise %d is incomplete", i)
		}
		if !bytes.Equal(handraise.GetTaskId(), taskID) {
			return fmt.Errorf("handraise %d task_id does not match the request locator", i)
		}
		if len(handraise.GetInferReceiptHash()) != hash32Len || len(handraise.GetOutputHash()) != hash32Len {
			return fmt.Errorf("handraise %d infer_receipt_hash and output_hash must be 32 raw bytes", i)
		}
		if len(handraise.GetServiceSignature()) != signature64Len {
			return fmt.Errorf("handraise %d service_signature must be 64 raw bytes", i)
		}
		if len(handraise.GetRecipientPubkey()) != 0 {
			return fmt.Errorf("handraise %d carries a recipient_pubkey while encryption is inactive", i)
		}
		slot, err := validateCandidateMember(handraise.GetMember(), i, previousSlot)
		if err != nil {
			return err
		}
		previousSlot = slot
	}
	return nil
}

func validateCandidateMember(member *taskv1.CandidateMemberRefV1, index, previousSlot int) (int, error) {
	if member == nil {
		return 0, fmt.Errorf("handraise %d member is required", index)
	}
	if len(member.GetCandidatePoolSnapshotId()) != hash32Len {
		return 0, fmt.Errorf("handraise %d candidate_pool_snapshot_id must be 32 raw bytes", index)
	}
	if member.GetSlotVersion() == 0 || member.GetOperatorAddress() == "" {
		return 0, fmt.Errorf("handraise %d slot binding is incomplete", index)
	}
	slot := int(member.GetSlot())
	if slot <= previousSlot {
		return 0, fmt.Errorf("handraises must ascend by slot with unique slots")
	}
	return slot, nil
}

// validateInferReceipt enforces the caller-side structure of InferReceipt: the receipt
// is Worker-signed, carries the ordered required evidence commitments and never
// carries a caller-asserted receipt hash, evidence commitments hash or
// work-unit field (the latter stays blocked until the settlement encoding is frozen).
func validateInferReceipt(receipt *taskv1.InferReceiptV3) error {
	if receipt == nil {
		return fmt.Errorf("receipt is required")
	}
	if receipt.GetSchemaVersion() == 0 || receipt.GetChainId() == "" ||
		receipt.GetWorkerOperatorAddress() == "" || receipt.GetServiceAuthorizationNonce() == 0 ||
		receipt.GetOutputSizeBytes() == 0 || receipt.GetExpiryHeight() == 0 {
		return fmt.Errorf("receipt is incomplete")
	}
	for field, value := range map[string][]byte{
		"task_id":                  receipt.GetTaskId(),
		"task_hash":                receipt.GetTaskHash(),
		"generation_params_digest": receipt.GetGenerationParamsDigest(),
		"output_hash":              receipt.GetOutputHash(),
	} {
		if len(value) != hash32Len {
			return fmt.Errorf("receipt %s must be 32 raw bytes", field)
		}
	}
	if len(receipt.GetServiceSignature()) != signature64Len {
		return fmt.Errorf("receipt service_signature must be 64 raw bytes")
	}
	commitments := receipt.GetRequiredEvidenceCommitments()
	if len(commitments) == 0 {
		return fmt.Errorf("receipt required_evidence_commitments must not be empty")
	}
	previousKind := sharedv1.EvidenceKind_EVIDENCE_KIND_UNSPECIFIED
	for i, commitment := range commitments {
		if commitment == nil {
			return fmt.Errorf("receipt evidence commitment %d is nil", i)
		}
		if commitment.GetEvidenceKind() <= previousKind {
			return fmt.Errorf("receipt evidence commitments must ascend by evidence_kind with unique kinds")
		}
		if len(commitment.GetEvidenceHashOrRoot()) != hash32Len {
			return fmt.Errorf("receipt evidence commitment %d hash must be 32 raw bytes", i)
		}
		previousKind = commitment.GetEvidenceKind()
	}
	return nil
}

func prepareSubmissionError(format string, args ...any) error {
	return &SubmissionError{
		Phase: SubmissionPrepare, Definitive: true,
		Err: fmt.Errorf(format, args...),
	}
}

// SubmitRegisterBuilder submits MsgRegisterBuilder.
//
// wire has only (service_pubkey, service_key_proof, descriptor, builder_operator_address):
// builder_status / descriptor_version / bond / term are all Keeper-derived, and the descriptor is
// the endpoints list itself -- descriptor URI + hash commitment were removed from the wire.
func (s *defaultSubmitter) SubmitRegisterBuilder(ctx context.Context, tx chaincli.RegisterBuilderTx) (chaincli.TxResult, error) {
	if tx.Builder == "" {
		return chaincli.TxResult{}, fmt.Errorf("RegisterBuilderTx: empty builder")
	}
	if tx.ServicePubKey == "" || tx.ServiceKeyProof == "" || tx.AuthorizationNonce == 0 {
		return chaincli.TxResult{}, fmt.Errorf("RegisterBuilderTx: incomplete service key proof-of-possession")
	}
	pubKey, err := hex.DecodeString(tx.ServicePubKey)
	if err != nil || len(pubKey) != 33 || hex.EncodeToString(pubKey) != tx.ServicePubKey {
		return chaincli.TxResult{}, prepareSubmissionError(
			"MsgRegisterBuilder: service_pubkey must be canonical lowercase 66-hex compressed secp256k1")
	}
	proof, err := nodecontract.Signature64Bytes("RegisterBuilderTx service_key_proof", tx.ServiceKeyProof)
	if err != nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgRegisterBuilder: %v", err)
	}
	descriptor, err := serviceDescriptorMessage(tx.Endpoints)
	if err != nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgRegisterBuilder: %v", err)
	}
	return s.submitMsg(ctx, "MsgRegisterBuilder", chaincli.TypeURLMsgRegisterBuilder, &hubv1.MsgRegisterBuilder{
		ServicePubkey:          pubKey,
		ServiceKeyProof:        proof,
		Descriptor_:            descriptor,
		BuilderOperatorAddress: tx.Builder,
	})
}

// serviceDescriptorMessage normalizes nexus-side endpoints into the ServiceDescriptorV1 submission shape:
// ascending by (endpoint_kind, uri bytes), unique kind, URI/protocol_version field-by-field compliant.
// Normalization failures are always definitive, since retrying would only produce the same Keeper-rejected message.
func serviceDescriptorMessage(endpoints []chaincli.ServiceEndpoint) (*hubv1.ServiceDescriptorV1, error) {
	canonical, err := nodecontract.CanonicalServiceEndpoints(endpoints, nodecontract.DefaultServiceEndpointLimits())
	if err != nil {
		return nil, err
	}
	wire := make([]*hubv1.ServiceEndpointV1, len(canonical))
	for i, endpoint := range canonical {
		wire[i] = &hubv1.ServiceEndpointV1{
			EndpointKind:    endpoint.Kind,
			Uri:             endpoint.URI,
			ProtocolVersion: endpoint.ProtocolVersion,
		}
		if endpoint.TLSPubKeyHash != "" {
			// optional field: set only when the config really provides a fingerprint; absent and present-empty
			// are two different encodings in H_FIELDS_V1.
			raw, err := nodecontract.Hash32Bytes("service endpoint tls_pubkey_hash", endpoint.TLSPubKeyHash)
			if err != nil {
				return nil, err
			}
			wire[i].TlsPubkeyHash = raw
		}
	}
	return &hubv1.ServiceDescriptorV1{Endpoints: wire}, nil
}

// SubmitUpdateServiceDescriptor submits MsgUpdateServiceDescriptor.
//
// expected_descriptor_version is the **current** on-chain version: the Keeper asserts equality, writes current+1
// and recomputes descriptor_hash itself. Hence no hash, no activation/expiry heights and no
// controller_signature here -- authorization is the Cosmos account signature of this Tx.
func (s *defaultSubmitter) SubmitUpdateServiceDescriptor(ctx context.Context, tx chaincli.UpdateServiceDescriptorTx) (chaincli.TxResult, error) {
	if tx.OperatorAddress == "" || tx.ParticipantType == "" {
		return chaincli.TxResult{}, fmt.Errorf("UpdateServiceDescriptorTx: incomplete participant identity")
	}
	if tx.ExpectedDescriptorVersion == 0 {
		return chaincli.TxResult{}, fmt.Errorf("UpdateServiceDescriptorTx: expected_descriptor_version must be the current on-chain version")
	}
	participantType, ok := sharedv1.ParticipantType_value["PARTICIPANT_TYPE_"+tx.ParticipantType]
	if !ok || sharedv1.ParticipantType(participantType) == sharedv1.ParticipantType_PARTICIPANT_TYPE_UNSPECIFIED {
		return chaincli.TxResult{}, prepareSubmissionError(
			"MsgUpdateServiceDescriptor: participant type %q is not a hub.v1.ParticipantType value", tx.ParticipantType)
	}
	descriptor, err := serviceDescriptorMessage(tx.Endpoints)
	if err != nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgUpdateServiceDescriptor: %v", err)
	}
	return s.submitMsg(ctx, "MsgUpdateServiceDescriptor", chaincli.TypeURLMsgUpdateServiceDescriptor, &hubv1.MsgUpdateServiceDescriptor{
		ParticipantType:           sharedv1.ParticipantType(participantType),
		ExpectedDescriptorVersion: tx.ExpectedDescriptorVersion,
		Descriptor_:               descriptor,
		OperatorAddress:           tx.OperatorAddress,
	})
}

// atomicAmount converts a local uint64 amount into the public chain wire shared.v1.Amount
// (decimal atomic_units string, see shared/v1/amount.proto).
func atomicAmount(units uint64) *sharedv1.Amount {
	return &sharedv1.Amount{AtomicUnits: strconv.FormatUint(units, 10)}
}

func (s *defaultSubmitter) submitterAddress() string {
	if s.signer != nil {
		return s.signer.Address()
	}
	return ""
}

// submitMsg is the unified wrap + sign + broadcast path.
func (s *defaultSubmitter) submitMsg(ctx context.Context, kind, typeURL string, msg proto.Message) (chaincli.TxResult, error) {
	msgAny, err := chaincli.PackAny(typeURL, msg)
	if err != nil {
		return chaincli.TxResult{}, &SubmissionError{Phase: SubmissionPrepare, Definitive: true, Err: err}
	}

	if s.signer == nil {
		return chaincli.TxResult{}, prepareSubmissionError("submit %s: account signer is required", kind)
	}

	// sequence cache: serial submits per account; increment on success,
	// refresh and retry once on sequence mismatch, mark dirty on network uncertainty for the next refresh.
	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	return s.submitAnyLocked(ctx, kind, typeURL, msgAny)
}

// submitLocked is submitMsg for a caller that already holds seqMu.
func (s *defaultSubmitter) submitLocked(ctx context.Context, kind, typeURL string, msg proto.Message) (chaincli.TxResult, error) {
	msgAny, err := chaincli.PackAny(typeURL, msg)
	if err != nil {
		return chaincli.TxResult{}, &SubmissionError{Phase: SubmissionPrepare, Definitive: true, Err: err}
	}
	return s.submitAnyLocked(ctx, kind, typeURL, msgAny)
}

// submitAnyLocked signs msgAny with the gas its simulation calls for (estimateGasLocked; the fixed
// chain.gas_limit ran Verifier handraise proposals and receipts out of gas) and broadcasts it.
func (s *defaultSubmitter) submitAnyLocked(ctx context.Context, kind, typeURL string, msgAny *anypb.Any) (chaincli.TxResult, error) {
	if s.sequenceStale() {
		if err := s.refreshSequence(ctx); err != nil {
			return chaincli.TxResult{}, &SubmissionError{Phase: SubmissionPrepare, Err: fmt.Errorf("submit %s: account info: %w", kind, err)}
		}
	}
	gas := s.estimateGasLocked(ctx, kind, msgAny)
	build := func(p chaincli.TxParams) ([]byte, error) {
		return chaincli.BuildSignedTx(s.signer, s.withGas(p, gas), msgAny)
	}
	return s.submitBuiltLocked(ctx, kind, typeURL, build, nil)
}

// submitBuiltLocked signs with build at the cached sequence and broadcasts, refreshing the sequence
// and signing once more on a sequence mismatch. persist, when set, gets every signed transaction
// before it is broadcast; one it fails is not broadcast. Caller must hold seqMu.
func (s *defaultSubmitter) submitBuiltLocked(ctx context.Context, kind, typeURL string, build func(chaincli.TxParams) ([]byte, error), persist func([]byte) error) (chaincli.TxResult, error) {
	if s.sequenceStale() {
		if err := s.refreshSequence(ctx); err != nil {
			return chaincli.TxResult{}, &SubmissionError{Phase: SubmissionPrepare, Err: fmt.Errorf("submit %s: account info: %w", kind, err)}
		}
	}

	res, err := s.signAndBroadcastFee(ctx, kind, typeURL, build, persist)
	if err != nil {
		// Broadcast failure (network/node unreachable): unknown whether the sequence was consumed -> mark dirty.
		// A failure before the broadcast (signing refused, e.g. a revoked service key, or the
		// signed bytes not persisted) sent nothing and consumed nothing: the cache stays valid.
		if reachedBroadcast(err) {
			s.seqValid = false
		}
		return res, err
	}
	if res.Code == 0 {
		s.sequence++ // CheckTx passed: sequence consumed
		s.logBroadcastAccepted(kind, typeURL, res)
		return res, nil
	}
	if !isSequenceMismatch(res) {
		// Other CheckTx rejections (incl. idempotent rejection because this stage was already submitted by someone else):
		// sequence not consumed, cache still valid. Must be raised as error -- the caller (state machine) only looks at
		// err to decide whether to reset the per-stage dedup flag; returning silently would make it think the broadcast succeeded and wait forever for a chain event.
		return res, definitiveSubmissionError(kind, res, "rejected by CheckTx")
	}

	// Sequence mismatch (e.g. an external tool sent a Tx from the same account): refresh -> re-sign -> rebroadcast once.
	s.log.Warn("tx rejected: sequence mismatch, refreshing and retrying once",
		"kind", kind, "stale_sequence", s.sequence, "raw_log", res.RawLog)
	if err := s.refreshSequence(ctx); err != nil {
		return res, &SubmissionError{Phase: SubmissionPrepare, Result: res, Err: fmt.Errorf("submit %s: refresh sequence: %w", kind, err)}
	}
	res, err = s.signAndBroadcastFee(ctx, kind, typeURL, build, persist)
	if err != nil {
		if reachedBroadcast(err) {
			s.seqValid = false
		}
		return res, err
	}
	if res.Code != 0 {
		if isSequenceMismatch(res) {
			s.seqValid = false
		}
		return res, definitiveSubmissionError(kind, res, "rejected after sequence refresh")
	}
	s.sequence++
	s.logBroadcastAccepted(kind, typeURL, res)
	return res, nil
}

// logBroadcastAccepted records "this Tx passed CheckTx" along with its tx_hash.
//
// It is the single success exit for all on-chain Txs -- both success paths of submitMsg (first attempt and
// after a sequence-mismatch retry) go through it, so all nine Msgs are covered without logging in every Submit*.
//
// tx_hash is the starting point for troubleshooting: CheckTx code=0 only means it entered the mempool; the
// DeliverTx outcome is only known by QueryTx with this hash (which is exactly what the coordinator's periodic
// reconciliation does). Previously the success path logged nothing, so operators only saw the
// "rejected by DeliverTx" line on failure and had no hash to look the Tx up on-chain themselves.
//
// Level Info: at most nine Txs per Task, bounded by task count, so it does not flood; and during
// integration "did this Tx actually go out" is the most frequently asked question.
func (s *defaultSubmitter) logBroadcastAccepted(kind, typeURL string, res chaincli.TxResult) {
	if s.log == nil {
		return
	}
	s.log.Info("tx broadcast accepted by CheckTx",
		"kind", kind,
		"type_url", typeURL,
		"tx_hash", hex.EncodeToString(res.TxHash),
		"code", res.Code,
		"height", res.Height,
		"signer", s.signer.Address(),
		"sequence", s.sequence-1, // already incremented above; report the one actually used
		"sign_ms", stagetiming.Millis(s.lastSign),
		"broadcast_ms", stagetiming.Millis(s.lastBroadcast),
	)
}

// sequenceStale reports whether the cached sequence must be read again: it was invalidated, or
// it is another account's than the signer's now. Caller must hold seqMu.
func (s *defaultSubmitter) sequenceStale() bool {
	return !s.seqValid || s.seqAddr != s.signer.Address()
}

// refreshSequence queries the account from the chain and resets the local cache. Caller must hold seqMu.
func (s *defaultSubmitter) refreshSequence(ctx context.Context) error {
	address := s.signer.Address()
	acc, err := s.chain.AccountInfo(ctx, address)
	if err != nil {
		s.seqValid = false
		return err
	}
	s.accNum = acc.AccountNumber
	s.sequence = acc.Sequence
	s.seqValid, s.seqAddr = true, address
	return nil
}

// txParams are the signing parameters with the currently cached sequence. Caller must hold seqMu.
func (s *defaultSubmitter) txParams() chaincli.TxParams {
	return chaincli.TxParams{
		ChainID:       s.chainCfg.ChainID,
		AccountNumber: s.accNum,
		Sequence:      s.sequence,
		GasLimit:      s.chainCfg.GasLimit,
		FeeDenom:      s.chainCfg.FeeDenom,
		FeeAmount:     s.txFee(s.chainCfg.GasLimit),
	}
}

// signAndBroadcastFee is signAndBroadcast with the V1 protocol fee exemption (product decision
// 2026-12-15): on a chain that charges fees, a Task Builder V1 protocol transaction
// (chaincli.ProtocolFeeExempt) is signed with no fee. A node that refuses it for its fee
// (insufficient fee: the chain does not exempt this signer or message, the Builder is past its
// per-block allowance, or the chain predates the exemption) consumed no sequence; the transaction
// is signed again at the same sequence with gas × price and sent, and a warning is logged. Any
// other transaction pays as before. Caller must hold seqMu.
func (s *defaultSubmitter) signAndBroadcastFee(ctx context.Context, kind, typeURL string, build func(chaincli.TxParams) ([]byte, error), persist func([]byte) error) (chaincli.TxResult, error) {
	if !chaincli.ProtocolFeeExempt(typeURL) || !s.chargesFee() {
		return s.signAndBroadcast(ctx, kind, typeURL, build, persist)
	}
	s.zeroFee.Store(true)
	res, err := s.signAndBroadcast(ctx, kind, typeURL, build, persist)
	s.zeroFee.Store(false)
	if err != nil || !chaincli.InsufficientFee(res) {
		if err == nil && res.Code == 0 {
			s.feeExempt.Add(1)
		}
		return res, err
	}
	s.feeFallbacks.Add(1)
	if s.log != nil {
		s.log.Warn("zero-fee protocol transaction refused for its fee; signing it again with the fee",
			"kind", kind, "type_url", typeURL, "signer", s.signer.Address(), "sequence", s.sequence,
			"code", res.Code, "codespace", res.Codespace, "raw_log", res.RawLog)
	}
	return s.signAndBroadcast(ctx, kind, typeURL, build, persist)
}

// chargesFee reports whether a transaction would pay a fee at all (the chain's price, or
// chain.gas_price, above 0, or the fixed fee_amount while the price was never read).
func (s *defaultSubmitter) chargesFee() bool {
	return strings.Trim(strings.TrimSpace(s.txFee(1_000_000)), "0") != ""
}

// FeeExemptionStats reports how many V1 protocol transactions went out with no fee and how many
// the chain refused for their fee and were sent again paying.
func (s *defaultSubmitter) FeeExemptionStats() (exempt, fallbacks uint64) {
	return s.feeExempt.Load(), s.feeFallbacks.Load()
}

// signAndBroadcast signs with build at the currently cached sequence, hands the bytes to persist
// (when set) and broadcasts them. Caller must hold seqMu.
func (s *defaultSubmitter) signAndBroadcast(ctx context.Context, kind, typeURL string, build func(chaincli.TxParams) ([]byte, error), persist func([]byte) error) (chaincli.TxResult, error) {
	signStart := time.Now()
	raw, err := build(s.txParams())
	s.lastSign = time.Since(signStart)
	if err != nil {
		return chaincli.TxResult{}, &SubmissionError{Phase: SubmissionPrepare, Definitive: true, Err: fmt.Errorf("submit %s: %w", kind, err)}
	}
	if s.log != nil {
		s.log.Debug("submit tx signed", "kind", kind, "type_url", typeURL,
			"signer", s.signer.Address(), "sequence", s.sequence, "bytes", len(raw))
	}
	if persist != nil {
		if err := persist(raw); err != nil {
			return chaincli.TxResult{}, &SubmissionError{Phase: SubmissionPrepare, Err: fmt.Errorf("submit %s: persist signed tx: %w", kind, err)}
		}
	}
	broadcastStart := time.Now()
	res, err := s.chain.BroadcastTx(ctx, raw)
	s.lastBroadcast = time.Since(broadcastStart)
	if err != nil {
		return res, &SubmissionError{Phase: SubmissionBroadcast, Result: res, Err: fmt.Errorf("submit %s: broadcast: %w", kind, err)}
	}
	return res, nil
}

// reachedBroadcast reports whether a signAndBroadcast error came from the broadcast, after which
// the sequence may have been consumed, rather than from preparing the transaction.
func reachedBroadcast(err error) bool {
	var submission *SubmissionError
	return !errors.As(err, &submission) || submission.Phase != SubmissionPrepare
}

func definitiveSubmissionError(kind string, res chaincli.TxResult, reason string) error {
	return &SubmissionError{
		Phase:      SubmissionBroadcast,
		Definitive: true,
		Result:     res,
		Err:        fmt.Errorf("submit %s: %s (code %d): %s", kind, reason, res.Code, res.RawLog),
	}
}

// isSequenceMismatch detects cosmos-sdk's sequence mismatch rejection (sdkerrors.ErrWrongSequence code=32).
func isSequenceMismatch(res chaincli.TxResult) bool {
	return res.Code == 32 || strings.Contains(res.RawLog, "account sequence mismatch")
}
