package coordinator

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/TrueOpen/nexus/internal/chaincli"
)

// ProposalResult is the outcome of a handraise proposal: the broadcast result and the
// handraises left out because the chain refused them on their own.
type ProposalResult struct {
	chaincli.TxResult
	Excluded []ExcludedHandraise
	// SimulateTime is the time spent in the Simulations simulate calls made before the broadcast.
	SimulateTime time.Duration
	Simulations  int
	// NoNewMember is set, with an error, when the chain refused the proposal and each of its
	// handraises alone for adding no member to the registered union: each is recorded already
	// (another proposer relayed it), is not applicable to this round (its slot is not in the
	// round's window, or it is expired, out of scope, not bound to the member's current service
	// key, or short of the eligibility or bond conditions), or the union is full. Nothing was
	// broadcast, and proposing the same handraises again gets the same answer.
	NoNewMember bool
}

// chainNoNewMemberRefusal is how the chain words its refusal of a handraise proposal none of whose
// handraises adds a member to the registered union. A handraise already there is skipped, not
// refused, and so is one that is not applicable to the round (slot outside the round's window,
// expired, out of scope, not bound to the current service key, eligibility or bond conditions
// not met); a proposal is refused this way when every one of its handraises is skipped, or when
// the union is at its cap. The chain gives all of these the same error and the same code as
// every other refusal of a proposal, and a simulation returns only the text, so the text is
// what is matched. The refusal therefore does not say that the handraises are on chain.
const chainNoNewMemberRefusal = "verifier proposal adds no member or exceeds the registered union cap"

// ExcludedHandraise is one handraise the chain refused when simulated alone.
type ExcludedHandraise struct {
	Operator string
	Reason   string
}

// simulateCounters tell on a running node whether proposals are really simulated before
// they are broadcast; they appear in the proposal log lines.
type simulateCounters struct {
	unavailable atomic.Uint64
	excluded    atomic.Uint64
}

// handraiseProposal is one MsgSubmitVerifierHandraises in the making: build returns the
// message carrying the handraises at the given indexes, in the order given.
type handraiseProposal struct {
	kind      string
	typeURL   string
	operators []string
	build     func(keep []int) proto.Message
}

// submitHandraiseProposal simulates a handraise proposal before broadcasting it and leaves
// out the handraises the chain refuses.
//
// The Keeper rejects the whole proposal when any one handraise fails its candidate checks, and
// CheckTx does not run those checks, so a single ineligible handraise -- a Cortex that raised its
// hand too early, or one doing it on purpose -- would otherwise fail the Verifier proposal of the
// task on every Builder. The chain's own rules decide which handraise is at fault; nexus does not
// restate them.
//
//  1. The whole proposal is simulated. If the chain takes it, it is broadcast as is.
//  2. If the chain refuses it, each handraise is simulated alone. Those refused alone are left
//     out, the rest keep their order (the Keeper wants strictly increasing slots).
//  3. The remaining proposal is simulated again, since handraises that pass one by one need
//     not pass together. Only a proposal the chain takes is broadcast; otherwise nothing is.
//
// A node that cannot simulate at all leaves the proposal to be broadcast unfiltered, as
// before, and each such proposal is counted in the log.
func (s *defaultSubmitter) submitHandraiseProposal(ctx context.Context, p handraiseProposal) (result ProposalResult, err error) {
	var simulateTime time.Duration
	simulations := 0
	defer func() { result.SimulateTime, result.Simulations = simulateTime, simulations }()
	simulate := func(keep []int) (chaincli.SimResult, error) {
		start := time.Now()
		defer func() { simulateTime += time.Since(start); simulations++ }()
		return s.simulateLocked(ctx, p, keep)
	}
	if s.signer == nil {
		return ProposalResult{}, prepareSubmissionError("submit %s: account signer is required", p.kind)
	}
	all := make([]int, len(p.operators))
	for i := range all {
		all[i] = i
	}
	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	if s.sequenceStale() {
		if err := s.refreshSequence(ctx); err != nil {
			return ProposalResult{}, &SubmissionError{Phase: SubmissionPrepare, Err: fmt.Errorf("submit %s: account info: %w", p.kind, err)}
		}
	}

	whole, err := simulate(all)
	if err != nil {
		count := s.simulate.unavailable.Add(1)
		s.log.Warn("handraise proposal broadcast without simulation: the node cannot simulate",
			"kind", p.kind, "handraises", len(all), "unsimulated_total", count, "err", err)
		return s.broadcastProposalLocked(ctx, p, all, nil, chaincli.SimResult{})
	}
	if whole.OK {
		return s.broadcastProposalLocked(ctx, p, all, nil, whole)
	}

	var kept []int
	var excluded []ExcludedHandraise
	for _, i := range all {
		alone, err := simulate([]int{i})
		if err != nil {
			return ProposalResult{}, &SubmissionError{Phase: SubmissionPrepare,
				Err: fmt.Errorf("submit %s: simulate handraise of %s: %w", p.kind, p.operators[i], err)}
		}
		if alone.OK {
			kept = append(kept, i)
			continue
		}
		excluded = append(excluded, ExcludedHandraise{Operator: p.operators[i], Reason: alone.Error})
	}
	if len(kept) == 0 {
		// No handraise passes alone: the fault is not in one of them (a window not open yet,
		// the task in another state). Nothing is broadcast; the caller retries as before,
		// unless every one of them is refused for adding no member.
		noNewMember := strings.Contains(whole.Error, chainNoNewMemberRefusal)
		for _, e := range excluded {
			noNewMember = noNewMember && strings.Contains(e.Reason, chainNoNewMemberRefusal)
		}
		return ProposalResult{NoNewMember: noNewMember}, &SubmissionError{Phase: SubmissionPrepare, Definitive: true,
			Err: fmt.Errorf("submit %s: the chain refuses the proposal and every handraise in it: %s", p.kind, whole.Error)}
	}
	for _, e := range excluded {
		count := s.simulate.excluded.Add(1)
		s.log.Warn("handraise left out of the proposal: the chain refuses it",
			"kind", p.kind, "operator", e.Operator, "reason", e.Reason, "excluded_total", count)
	}
	if len(excluded) == 0 {
		// Every handraise passes alone but not all together: there is no single one to blame.
		return ProposalResult{}, &SubmissionError{Phase: SubmissionPrepare, Definitive: true,
			Err: fmt.Errorf("submit %s: the chain refuses the proposal although each handraise passes alone: %s", p.kind, whole.Error)}
	}
	remaining, err := simulate(kept)
	if err != nil {
		return ProposalResult{}, &SubmissionError{Phase: SubmissionPrepare, Err: fmt.Errorf("submit %s: simulate remaining handraises: %w", p.kind, err)}
	}
	if !remaining.OK {
		return ProposalResult{Excluded: excluded}, &SubmissionError{Phase: SubmissionPrepare, Definitive: true,
			Err: fmt.Errorf("submit %s: the chain refuses the proposal without the excluded handraises: %s", p.kind, remaining.Error)}
	}
	return s.broadcastProposalLocked(ctx, p, kept, excluded, remaining)
}

// simulateLocked signs the proposal with the cached sequence and simulates it. The node checks
// the sequence even when simulating, so a mismatch refreshes it and simulates once more. The
// caller holds seqMu.
func (s *defaultSubmitter) simulateLocked(ctx context.Context, p handraiseProposal, keep []int) (chaincli.SimResult, error) {
	msgAny, err := chaincli.PackAny(p.typeURL, p.build(keep))
	if err != nil {
		return chaincli.SimResult{}, err
	}
	return s.simulateRetryingSequenceLocked(ctx, msgAny)
}

// simulateRetryingSequenceLocked simulates a message, refreshing the sequence and simulating once
// more on a mismatch. The caller holds seqMu.
func (s *defaultSubmitter) simulateRetryingSequenceLocked(ctx context.Context, msgAny *anypb.Any) (chaincli.SimResult, error) {
	result, err := s.simulateAnyLocked(ctx, msgAny)
	if err != nil || result.OK || !strings.Contains(result.Error, "account sequence mismatch") {
		return result, err
	}
	// The simulate response carries no ABCI code, only the node's message; this match is
	// limited to our own sequence bookkeeping.
	if err := s.refreshSequence(ctx); err != nil {
		return chaincli.SimResult{}, err
	}
	return s.simulateAnyLocked(ctx, msgAny)
}

func (s *defaultSubmitter) simulateAnyLocked(ctx context.Context, msgAny *anypb.Any) (chaincli.SimResult, error) {
	raw, err := chaincli.BuildSignedTx(s.signer, s.txParams(), msgAny)
	if err != nil {
		return chaincli.SimResult{}, err
	}
	return s.chain.Simulate(ctx, raw)
}

// broadcastProposalLocked signs and broadcasts the proposal of the kept handraises, with the gas
// its simulation (sim, of exactly this set) calls for (gasFromSimulation); without a simulation,
// chain.gas_limit. A three-handraise proposal used 200090 gas, so the 200000 default ran it out of
// gas on chain: no Verifier set formed and every order ended VERIFY_UNAVAILABLE, fully refunded.
func (s *defaultSubmitter) broadcastProposalLocked(ctx context.Context, p handraiseProposal, keep []int, excluded []ExcludedHandraise, sim chaincli.SimResult) (ProposalResult, error) {
	msgAny, err := chaincli.PackAny(p.typeURL, p.build(keep))
	if err != nil {
		return ProposalResult{Excluded: excluded}, &SubmissionError{Phase: SubmissionPrepare, Definitive: true, Err: err}
	}
	gas := s.gasFromSimulation(p.kind, sim)
	build := func(tp chaincli.TxParams) ([]byte, error) {
		return chaincli.BuildSignedTx(s.signer, s.withGas(tp, gas), msgAny)
	}
	res, err := s.submitBuiltLocked(ctx, p.kind, p.typeURL, build, nil)
	return ProposalResult{TxResult: res, Excluded: excluded}, err
}
