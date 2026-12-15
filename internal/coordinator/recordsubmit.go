package coordinator

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
)

// RecordSubmitter sends MsgRecordDispatch transactions from the Builder service account: the
// chain takes a record only with the dispatching Builder's current service address as
// submitter_address and Cosmos signer.
type RecordSubmitter interface {
	// SubmitRecordDispatch signs msg at the account's next sequence with gasLimit (0 keeps the
	// chain config's) and broadcasts it. Every signed transaction goes to persist first and is
	// broadcast only once persist succeeded; a sequence mismatch signs, persists and broadcasts
	// once more at the chain's sequence.
	SubmitRecordDispatch(ctx context.Context, msg *taskv1.MsgRecordDispatch, gasLimit uint64, persist func(raw []byte) error) (chaincli.TxResult, error)
	// BroadcastTx sends signed transaction bytes again, unchanged.
	BroadcastTx(ctx context.Context, raw []byte) (chaincli.TxResult, error)
	// SubmitRebutDispatchCompensation signs and broadcasts, with gasLimit (0 keeps the chain
	// config's), a rebuttal of a compensation claim on one of this Builder's tickets;
	// responder_address must be the service account.
	SubmitRebutDispatchCompensation(ctx context.Context, msg *taskv1.MsgRebutDispatchCompensation, gasLimit uint64) (chaincli.TxResult, error)
	// SubmitRespondDispatchChallenge signs and broadcasts, with gasLimit (0 keeps the chain
	// config's), the answer to a dispatch challenge; responder_address must be the service account.
	SubmitRespondDispatchChallenge(ctx context.Context, msg *taskv1.MsgRespondDispatchChallenge, gasLimit uint64) (chaincli.TxResult, error)
}

// NewRecordSubmitter builds the RecordSubmitter of serviceSigner. When shared is the signed task
// submitter of the same account (the service key is the account key) it is reused, so both keep
// one sequence.
func NewRecordSubmitter(log *slog.Logger, chain chaincli.Client, serviceSigner chaincli.TxSigner, chainCfg config.ChainConfig, shared Submitter) RecordSubmitter {
	if s, ok := shared.(*defaultSubmitter); ok && s.signer != nil && s.signer.Address() == serviceSigner.Address() {
		return s
	}
	return &defaultSubmitter{log: log, chain: chain, signer: serviceSigner, chainCfg: chainCfg}
}

// SubmitRecordDispatch implements RecordSubmitter.
func (s *defaultSubmitter) SubmitRecordDispatch(ctx context.Context, msg *taskv1.MsgRecordDispatch, gasLimit uint64, persist func(raw []byte) error) (chaincli.TxResult, error) {
	if s.signer == nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgRecordDispatch: service signer is required")
	}
	if msg.GetSubmitterAddress() != s.signer.Address() {
		return chaincli.TxResult{}, prepareSubmissionError("MsgRecordDispatch: submitter_address must be the service account %s", s.signer.Address())
	}
	// Dispatch records go first (package A, audit round 1 #7): V1 receipt sends yield while one
	// waits. D9 takes the lock before the simulation, so the wait ends (and the count drops) once
	// the lock is held, before the simulation runs.
	s.recordWaiting.Add(1)
	waitStart := time.Now()
	s.seqMu.Lock()
	s.recordWaiting.Add(-1)
	s.lockStats.noteRecordWait(time.Since(waitStart))
	defer s.seqMu.Unlock()
	formula := gasLimit
	gasLimit = s.formulaGasLocked(ctx, "MsgRecordDispatch", gasLimit, func(p chaincli.TxParams) ([]byte, error) {
		return chaincli.BuildRecordDispatchTx(s.signer, p, msg)
	})
	if s.recordGasCap != 0 && gasLimit > s.recordGasCap {
		// The simulation raises a record up to dispatch.record_gas_max, not past it; a caller's
		// own formula is kept (D9 round-01 #10). The Recorder reads the gas each signed
		// transaction carries from its bytes.
		gasLimit = max(s.recordGasCap, formula)
	}
	build := func(p chaincli.TxParams) ([]byte, error) {
		return chaincli.BuildRecordDispatchTx(s.signer, s.withGas(p, gasLimit), msg)
	}
	return s.submitBuiltLocked(ctx, "MsgRecordDispatch", chaincli.TypeURLMsgRecordDispatch, build, persist)
}

// SetRecordGasCap bounds the gas a record transaction of r is raised to by its simulation
// (dispatch.record_gas_max). r built by NewRecordSubmitter; others are left as they are.
func SetRecordGasCap(r RecordSubmitter, cap uint64) {
	if s, ok := r.(*defaultSubmitter); ok {
		s.seqMu.Lock()
		s.recordGasCap = cap
		s.seqMu.Unlock()
	}
}

// SubmitRebutDispatchCompensation implements RecordSubmitter.
func (s *defaultSubmitter) SubmitRebutDispatchCompensation(ctx context.Context, msg *taskv1.MsgRebutDispatchCompensation, gasLimit uint64) (chaincli.TxResult, error) {
	if s.signer == nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgRebutDispatchCompensation: service signer is required")
	}
	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	gasLimit = s.formulaGasLocked(ctx, "MsgRebutDispatchCompensation", gasLimit, func(p chaincli.TxParams) ([]byte, error) {
		return chaincli.BuildRebutDispatchCompensationTx(s.signer, p, msg)
	})
	build := func(p chaincli.TxParams) ([]byte, error) {
		return chaincli.BuildRebutDispatchCompensationTx(s.signer, s.withGas(p, gasLimit), msg)
	}
	return s.submitBuiltLocked(ctx, "MsgRebutDispatchCompensation", chaincli.TypeURLMsgRebutDispatchCompensation, build, nil)
}

// SubmitRespondDispatchChallenge implements RecordSubmitter.
func (s *defaultSubmitter) SubmitRespondDispatchChallenge(ctx context.Context, msg *taskv1.MsgRespondDispatchChallenge, gasLimit uint64) (chaincli.TxResult, error) {
	if s.signer == nil {
		return chaincli.TxResult{}, prepareSubmissionError("MsgRespondDispatchChallenge: service signer is required")
	}
	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	gasLimit = s.formulaGasLocked(ctx, "MsgRespondDispatchChallenge", gasLimit, func(p chaincli.TxParams) ([]byte, error) {
		return chaincli.BuildRespondDispatchChallengeTx(s.signer, p, msg)
	})
	build := func(p chaincli.TxParams) ([]byte, error) {
		return chaincli.BuildRespondDispatchChallengeTx(s.signer, s.withGas(p, gasLimit), msg)
	}
	return s.submitBuiltLocked(ctx, "MsgRespondDispatchChallenge", chaincli.TypeURLMsgRespondDispatchChallenge, build, nil)
}

// formulaGasLocked is the gas to sign a message whose caller sized it by a formula (formula, 0 =
// chain.gas_limit) with: the formula, raised to the message's simulated gas with the usual margin
// when the simulation asks for more. A formula fitted on one chain state falls short on another
// (V1 records, longer histories: GPU1 and the PA run had record transactions out of gas and resent
// at twice the gas, a block later each time); the simulation sizes the message on the state it
// will execute on. A simulation that cannot run, is refused, or takes longer than
// simulateGasTimeout leaves the formula, and the caller's own out-of-gas handling, as before.
// Caller holds seqMu.
func (s *defaultSubmitter) formulaGasLocked(ctx context.Context, kind string, formula uint64, build func(chaincli.TxParams) ([]byte, error)) uint64 {
	if formula == 0 {
		formula = s.chainCfg.GasLimit
	}
	if s.sequenceStale() {
		if err := s.refreshSequence(ctx); err != nil {
			return formula
		}
	}
	raw, err := build(s.withGas(s.txParams(), formula))
	if err != nil {
		return formula
	}
	simCtx, cancel := context.WithTimeout(ctx, simulateGasTimeout)
	defer cancel()
	sim, err := s.chain.Simulate(simCtx, raw)
	if err == nil && !sim.OK && strings.Contains(sim.Error, "account sequence mismatch") && s.refreshSequence(simCtx) == nil {
		// Our cached sequence was behind the node's: once more at the refreshed one.
		if raw, err = build(s.withGas(s.txParams(), formula)); err != nil {
			return formula
		}
		sim, err = s.chain.Simulate(simCtx, raw)
	}
	if err != nil || !sim.OK || sim.GasEstimate == 0 {
		if s.log != nil {
			s.log.Debug("gas simulation unavailable; signing with the formula", "kind", kind, "formula", formula, "err", err, "sim_error", sim.Error)
		}
		return formula
	}
	estimate := min(uint64(float64(sim.GasEstimate+unsimulatedGasReserve(kind))*estimatedGasMargin)+estimatedGasHeadroom, uint64(estimatedGasCap))
	if estimate > formula {
		if s.log != nil {
			s.log.Debug("gas raised to the simulation", "kind", kind, "formula", formula, "simulated", sim.GasEstimate, "estimate", estimate)
		}
		return estimate
	}
	return formula
}

// withGas sets gasLimit on p unless it is 0, with the fee for it (txFee).
func (s *defaultSubmitter) withGas(p chaincli.TxParams, gasLimit uint64) chaincli.TxParams {
	if gasLimit != 0 {
		p.GasLimit = gasLimit
		p.FeeAmount = s.txFee(gasLimit)
	}
	return p
}

// txFee is the fee of a transaction with gasLimit: gasLimit × max(chain.gas_price, the node's
// minimum gas price), 0 when that is 0 (I3 item 2: V1 transactions paid the fixed fee_amount on
// a chain whose price is 0). The node's price is cached by the chain client (a minute). "0" while
// signAndBroadcastFee signs a V1 protocol transaction the chain may exempt.
func (s *defaultSubmitter) txFee(gasLimit uint64) string {
	if s.zeroFee.Load() {
		return "0"
	}
	if pricer, ok := s.chain.(chaincli.ChainGasPricer); ok {
		price, known := pricer.ChainGasPrice(context.Background(), s.chainCfg.FeeDenom)
		return s.chainCfg.TxFeeAt(gasLimit, price, known)
	}
	return s.chainCfg.TxFee(gasLimit)
}

// BroadcastTx implements RecordSubmitter.
func (s *defaultSubmitter) BroadcastTx(ctx context.Context, raw []byte) (chaincli.TxResult, error) {
	res, err := s.chain.BroadcastTx(ctx, raw)
	if err != nil {
		return res, &SubmissionError{Phase: SubmissionBroadcast, Result: res, Err: fmt.Errorf("rebroadcast tx: %w", err)}
	}
	return res, nil
}
