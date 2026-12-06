package coordinator

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
)

const shieldSubmitTimeout = 10 * time.Second

// ShieldSubmitter simulates and submits shielded pool relay transactions using
// the Builder's sequence-locked Cosmos account signer.
type ShieldSubmitter interface {
	SimulateShieldMsg(ctx context.Context, kind, typeURL string, msg proto.Message, gasLimit uint64) (chaincli.SimResult, error)
	SubmitShieldMsg(ctx context.Context, kind, typeURL string, msg proto.Message, gasLimit uint64) (chaincli.TxResult, error)
}

// NewShieldSubmitter reuses shared's sequence lock whenever the Builder account
// and chain client match, preventing sequence races with Assign/Settle txs.
func NewShieldSubmitter(
	log *slog.Logger,
	chain chaincli.Client,
	accountSigner chaincli.TxSigner,
	chainCfg config.ChainConfig,
	shared Submitter,
) ShieldSubmitter {
	if s, ok := shared.(*defaultSubmitter); ok && s.signer != nil && s.chain == chain && s.signer.Address() == accountSigner.Address() {
		return s
	}
	return &defaultSubmitter{log: log, chain: chain, hub: chain, signer: accountSigner, chainCfg: chainCfg}
}

func (s *defaultSubmitter) snapshotShieldTxParams(ctx context.Context, forceRefresh bool) (chaincli.TxParams, error) {
	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	if forceRefresh || s.sequenceStale() {
		refreshCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shieldSubmitTimeout)
		defer cancel()
		if err := s.refreshSequence(refreshCtx); err != nil {
			return chaincli.TxParams{}, err
		}
	}
	return s.txParams(), nil
}

// SimulateShieldMsg dry-runs a shielded pool relay transaction via Cosmos
// Simulate WITHOUT holding seqMu during gRPC/pairing execution, preventing
// invalid proofs or business-logic errors from burning Builder gas or stalling
// core Assign/Settle broadcasts.
func (s *defaultSubmitter) SimulateShieldMsg(ctx context.Context, kind, typeURL string, msg proto.Message, gasLimit uint64) (chaincli.SimResult, error) {
	if s.signer == nil {
		return chaincli.SimResult{}, fmt.Errorf("simulate %s: account signer is required", kind)
	}
	params, err := s.snapshotShieldTxParams(ctx, false)
	if err != nil {
		return chaincli.SimResult{}, fmt.Errorf("simulate %s: account info: %w", kind, err)
	}
	raw, err := chaincli.BuildShieldMsgTx(s.signer, s.withGas(params, gasLimit), typeURL, msg)
	if err != nil {
		return chaincli.SimResult{}, fmt.Errorf("simulate %s: build tx: %w", kind, err)
	}
	sim, err := s.chain.Simulate(ctx, raw)
	if err != nil || sim.OK || !strings.Contains(sim.Error, "account sequence mismatch") {
		return sim, err
	}
	params, err = s.snapshotShieldTxParams(ctx, true)
	if err != nil {
		return chaincli.SimResult{}, fmt.Errorf("simulate %s: refresh account info: %w", kind, err)
	}
	raw, err = chaincli.BuildShieldMsgTx(s.signer, s.withGas(params, gasLimit), typeURL, msg)
	if err != nil {
		return chaincli.SimResult{}, fmt.Errorf("simulate %s: rebuild tx: %w", kind, err)
	}
	return s.chain.Simulate(ctx, raw)
}

// SubmitShieldMsg signs and broadcasts one shielded pool relay Msg.
// Inside seqMu it detaches caller cancellation with a bounded timeout so an
// anonymous client disconnecting mid-broadcast cannot poison seqValid and
// disrupt core Builder Assign/Settle transactions, and avoids INFO tx_hash logs
// that could correlate client timing with on-chain transactions.
func (s *defaultSubmitter) SubmitShieldMsg(ctx context.Context, kind, typeURL string, msg proto.Message, gasLimit uint64) (chaincli.TxResult, error) {
	if s.signer == nil {
		return chaincli.TxResult{}, prepareSubmissionError("%s: account signer is required", kind)
	}
	build := func(p chaincli.TxParams) ([]byte, error) {
		return chaincli.BuildShieldMsgTx(s.signer, s.withGas(p, gasLimit), typeURL, msg)
	}
	submitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shieldSubmitTimeout)
	defer cancel()

	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	if s.sequenceStale() {
		if err := s.refreshSequence(submitCtx); err != nil {
			return chaincli.TxResult{}, &SubmissionError{Phase: SubmissionPrepare, Err: fmt.Errorf("submit %s: account info: %w", kind, err)}
		}
	}
	res, err := s.signAndBroadcast(submitCtx, kind, typeURL, build, nil)
	if err != nil {
		if reachedBroadcast(err) {
			s.seqValid = false
		}
		return res, err
	}
	if res.Code == 0 {
		s.sequence++
		if s.log != nil {
			s.log.Debug("shield relay tx accepted by CheckTx", "kind", kind, "code", res.Code)
		}
		return res, nil
	}
	if !isSequenceMismatch(res) {
		return res, definitiveSubmissionError(kind, res, "rejected by CheckTx")
	}
	if err := s.refreshSequence(submitCtx); err != nil {
		return res, &SubmissionError{Phase: SubmissionPrepare, Result: res, Err: fmt.Errorf("submit %s: refresh sequence: %w", kind, err)}
	}
	res, err = s.signAndBroadcast(submitCtx, kind, typeURL, build, nil)
	if err != nil {
		if reachedBroadcast(err) {
			s.seqValid = false
		}
		return res, err
	}
	if res.Code != 0 {
		return res, definitiveSubmissionError(kind, res, "rejected after sequence refresh")
	}
	s.sequence++
	if s.log != nil {
		s.log.Debug("shield relay tx accepted by CheckTx", "kind", kind, "code", res.Code)
	}
	return res, nil
}
