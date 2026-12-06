package coordinator

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
)

const shieldSubmitTimeout = 10 * time.Second

var reExpectedSequence = regexp.MustCompile(`expected\s+([0-9]+)`)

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

func (s *defaultSubmitter) readCachedSequence() (chaincli.TxParams, bool) {
	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	if s.sequenceStale() {
		return chaincli.TxParams{}, false
	}
	return s.txParams(), true
}

func parseExpectedSequence(errText string) (uint64, bool) {
	m := reExpectedSequence.FindStringSubmatch(errText)
	if len(m) != 2 {
		return 0, false
	}
	v, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// SimulateShieldMsg dry-runs a shielded pool relay transaction via Cosmos
// Simulate WITHOUT holding seqMu during any network RPC and WITHOUT ever
// mutating shared s.sequence / s.seqValid. BaseApp.Simulate runs against
// checkState (including mempool sequence increments) while AccountInfo reads
// committed state, so retrying sequence mismatches strictly in local params
// prevents anonymous relay traffic from rewinding or blocking Assign/Settle.
func (s *defaultSubmitter) SimulateShieldMsg(ctx context.Context, kind, typeURL string, msg proto.Message, gasLimit uint64) (chaincli.SimResult, error) {
	if s.signer == nil {
		return chaincli.SimResult{}, fmt.Errorf("simulate %s: account signer is required", kind)
	}
	params, ok := s.readCachedSequence()
	if !ok {
		acc, err := s.chain.AccountInfo(ctx, s.signer.Address())
		if err != nil {
			return chaincli.SimResult{}, fmt.Errorf("simulate %s: account info: %w", kind, err)
		}
		params = chaincli.TxParams{
			ChainID:       s.chainCfg.ChainID,
			AccountNumber: acc.AccountNumber,
			Sequence:      acc.Sequence,
			GasLimit:      s.chainCfg.GasLimit,
			FeeDenom:      s.chainCfg.FeeDenom,
			FeeAmount:     s.chainCfg.TxFee(s.chainCfg.GasLimit),
		}
	}
	raw, err := chaincli.BuildShieldMsgTx(s.signer, s.withGas(params, gasLimit), typeURL, msg)
	if err != nil {
		return chaincli.SimResult{}, fmt.Errorf("simulate %s: build tx: %w", kind, err)
	}
	sim, err := s.chain.Simulate(ctx, raw)
	if err != nil || sim.OK || !strings.Contains(sim.Error, "account sequence mismatch") {
		return sim, err
	}

	// Retry once using a local-only sequence update (never writing back to s.sequence).
	retrySeq := params.Sequence
	if expected, parsed := parseExpectedSequence(sim.Error); parsed && expected != params.Sequence {
		retrySeq = expected
	} else if latest, valid := s.readCachedSequence(); valid && latest.Sequence != params.Sequence {
		retrySeq = latest.Sequence
	} else {
		return sim, nil
	}
	params.Sequence = retrySeq
	raw, err = chaincli.BuildShieldMsgTx(s.signer, s.withGas(params, gasLimit), typeURL, msg)
	if err != nil {
		return chaincli.SimResult{}, fmt.Errorf("simulate %s: rebuild tx: %w", kind, err)
	}
	return s.chain.Simulate(ctx, raw)
}

// SubmitShieldMsg signs and broadcasts one shielded pool relay Msg.
// It acquires seqMu first, exits cleanly without touching seqValid if the caller
// already cancelled while queued, and then detaches caller cancellation with a
// bounded timeout so mid-broadcast disconnects cannot poison shared sequence state.
func (s *defaultSubmitter) SubmitShieldMsg(ctx context.Context, kind, typeURL string, msg proto.Message, gasLimit uint64) (chaincli.TxResult, error) {
	if s.signer == nil {
		return chaincli.TxResult{}, prepareSubmissionError("%s: account signer is required", kind)
	}
	build := func(p chaincli.TxParams) ([]byte, error) {
		return chaincli.BuildShieldMsgTx(s.signer, s.withGas(p, gasLimit), typeURL, msg)
	}

	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	if err := ctx.Err(); err != nil {
		return chaincli.TxResult{}, &SubmissionError{Phase: SubmissionPrepare, Err: err}
	}
	submitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shieldSubmitTimeout)
	defer cancel()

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
