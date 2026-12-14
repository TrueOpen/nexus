package dispatcher

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/dispatchevidence"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
)

// phase is where an order's dispatch stands.
type phase string

const (
	// phaseDispatching: tickets are being offered, or the order waits to offer the next one.
	phaseDispatching phase = "DISPATCHING"
	// phaseAccepted: a Worker accepted a ticket; the dispatch entry went to the Recorder.
	phaseAccepted phase = "ACCEPTED"
	// phaseFailed: the attempt ended without a winner. The state stays so that a retry of the
	// sequence in the same epoch continues the order as a new round.
	phaseFailed phase = "FAILED"
)

// attemptState is one ticket of an order: the exact signed bytes offered and what came of it.
type attemptState struct {
	// Ticket is the signed DispatchTicketV1; it is never signed again.
	Ticket []byte `json:"ticket"`
	Hash   []byte `json:"hash"`
	Rank   uint32 `json:"rank"`
	// Operator is the target's operator address.
	Operator   string `json:"operator"`
	DeadlineMs uint64 `json:"deadline_ms"`
	Tier       uint32 `json:"tier"`
	// WaitMs is the actual accept wait applied in milliseconds (recorded in timeout_tier_or_zero
	// for TIMEOUT attempts). Zero only in state stored before WaitMs was persisted.
	WaitMs uint32 `json:"wait_ms,omitempty"`
	// Sent is false for a ticket whose target could not be reached when it was issued: it was
	// never offered and timed out at once.
	Sent bool `json:"sent"`
	// HadFreeSlot records whether the Worker had a local free slot right before this ticket was
	// dispatched (before decrementing its local slot count on dispatch). Nil in state stored before
	// this field existed. SlotIssued / SlotNonce identify the handraise generation whose local slot
	// was reserved so reject/timeout can release it without releasing an accepted slot.
	HadFreeSlot *bool  `json:"had_free_slot,omitempty"`
	SlotIssued  uint64 `json:"slot_issued,omitempty"`
	SlotNonce   uint64 `json:"slot_nonce,omitempty"`
	// Skip is why a ticket that was never offered was not: an opsmetrics skip reason. Empty for
	// a ticket that was offered or whose send failed, and in states stored before it was kept.
	Skip string `json:"skip,omitempty"`
	// InputReads counts the offer-stage reads of the order's input served to the Worker while
	// the ticket was out (at most maxOfferInputReads).
	InputReads uint32 `json:"input_reads,omitempty"`
	// InlineInput records that the order's input bytes were pushed inline in DispatchOfferV1. A
	// late accept of such a ticket is answered with a revoke (lateAcceptRevoke).
	InlineInput bool `json:"inline_input,omitempty"`
	// Outcome is UNSPECIFIED while the ticket is out.
	Outcome taskv1.DispatchAttemptOutcomeV1 `json:"outcome"`
	// Reject is the signed DispatchRejectV1 of a REJECTED attempt as received, RejectDigest its
	// dispatch_reject_digest and RejectReason the Worker's signed reject reason copied into the
	// dispatch record; the Builder shows Reject when a skip is challenged.
	Reject       []byte                        `json:"reject,omitempty"`
	RejectDigest []byte                        `json:"reject_digest,omitempty"`
	RejectReason taskv1.DispatchRejectReasonV1 `json:"reject_reason,omitempty"`
	// LateAccept is the signed DispatchAcceptV1 of a VOIDED attempt as received: the Worker
	// accepted within the ticket's accept deadline, but the order could no longer be recorded in
	// time, or this Builder's service key was revoked and can sign no record. LateAcceptDigest
	// is its dispatch_accept_digest; a compensation claim on the ticket is matched against them.
	LateAccept       []byte `json:"late_accept,omitempty"`
	LateAcceptDigest []byte `json:"late_accept_digest,omitempty"`
}

// rebuttable reports whether the attempt may rebut a compensation claimed on its ticket
// (dispatchevidence.Rebuttable): only a ticket that reached the Worker and ended REJECTED,
// TIMEOUT or REVOKED.
func (a *attemptState) rebuttable() bool { return dispatchevidence.Rebuttable(a.Sent, a.Outcome) }

// timeoutValue returns the non-zero wait in milliseconds written to DispatchAttemptV1.timeout_tier_or_zero
// for TIMEOUT attempts, falling back to the legacy Tier for pre-upgrade persisted state.
func (a *attemptState) timeoutValue() uint32 {
	if a.WaitMs != 0 {
		return a.WaitMs
	}
	return a.Tier
}

// roundState is one dispatch round: the handraise root its tickets bind, its frozen roster and
// its attempts. A round is stored once its first ticket is issued.
type roundState struct {
	Number uint32 `json:"number"`
	// Pass is the dispatch pass of the round when stakeless admission is active (1 = bonded with
	// quota left, 2 = bonded with quota used up, 3 = unbonded), or 0 otherwise.
	Pass uint32 `json:"pass,omitempty"`
	// EarliestSubmitHeight is the earliest_submit_height of the order version the round's first
	// ticket was issued for: a re-signed retry continues the rounds of a failed version under a
	// later one. 0 in state stored before rounds recorded it.
	EarliestSubmitHeight uint64         `json:"earliest_submit_height,omitempty"`
	RootDigest           []byte         `json:"root_digest"`
	Roster               []byte         `json:"roster"` // DispatchRosterV1
	Attempts             []attemptState `json:"attempts"`
}

// epochState is the randomness context shared by every ticket of the order.
type epochState struct {
	Number             uint64 `json:"number"`
	ReferenceHeight    uint64 `json:"reference_height"`
	SnapshotID         []byte `json:"snapshot_id"`
	VRFOutput          []byte `json:"vrf_output"`
	VRFProof           []byte `json:"vrf_proof"`
	WeightRuleVersion  uint32 `json:"weight_rule_version,omitempty"`
	StakelessAdmission bool   `json:"stakeless_admission,omitempty"`
}

// orderState is the persisted dispatch state of one order (session, sequence).
type orderState struct {
	SessionID string `json:"session_id"`
	Sequence  uint64 `json:"sequence"`
	TaskID    string `json:"task_id"`
	TaskHash  string `json:"task_hash"`
	// SignedOrder is the SignedOrderV2 of the version being dispatched.
	SignedOrder []byte `json:"signed_order"`
	// InputTokens is the user's signed OrderInputTokensAttestationV1 received with the order, if
	// any; it goes to the chain with the order's record.
	InputTokens []byte `json:"input_tokens_attestation,omitempty"`
	Phase       phase  `json:"phase"`
	FailReason  string `json:"fail_reason,omitempty"`

	// Epoch and Members are set once the order is drawn; Members is the complete order (after
	// any sticky promotion), whose index is the ticket rank.
	Epoch         *epochState             `json:"epoch,omitempty"`
	Members       []dispatch.RosterMember `json:"members,omitempty"`
	BondedCount   uint32                  `json:"bonded_count,omitempty"`
	StickyApplied bool                    `json:"sticky_applied,omitempty"`
	StickyRank    uint32                  `json:"sticky_rank,omitempty"`
	StickyAnchor  uint64                  `json:"sticky_anchor,omitempty"`
	StickyRun     uint32                  `json:"sticky_run,omitempty"`
	// Pass is the active dispatch pass under stakeless admission (1 = bonded with quota left,
	// 2 = bonded with quota used up, 3 = unbonded), or 0 when stakeless admission is off.
	Pass uint32 `json:"pass,omitempty"`
	// InputRefusals counts the distinct operators (InputRefusers) whose Worker read the order's
	// input at the offer stage and rejected it INVALID_TICKET (an input refusal); at
	// dispatch.input_refusal_limit the order fails. Both belong to one signed order: a failed
	// sequence sent again with another task_hash (another input) starts from zero.
	InputRefusals uint32   `json:"input_refusals,omitempty"`
	InputRefusers []string `json:"input_refusers,omitempty"`
	// HeldRefusers are the operators of InputRefusers whose refusal is held until the order ends:
	// each is charged one reject in its reject rate if the order is then accepted, and dropped if
	// it fails.
	HeldRefusers []string `json:"held_input_refusers,omitempty"`
	// Cursor is the first rank not considered yet in the current pass; Skips counts REJECTED and TIMEOUT attempts.
	Cursor uint32 `json:"cursor"`
	Skips  uint32 `json:"skips"`
	// BoundChangeHeight is the session's bound_change_height the current round's tickets commit.
	BoundChangeHeight uint64 `json:"bound_change_height"`
	// NewRound is set when the next ticket must open a new round (a retry or a voiding binding
	// change); otherwise the last stored round goes on.
	NewRound bool         `json:"new_round,omitempty"`
	Rounds   []roundState `json:"rounds,omitempty"`

	// Windows are the claim, rebuttal and challenge windows of the params the session froze, as
	// read when the order was taken; its evidence is kept through them.
	Windows *dispatchevidence.Params `json:"windows,omitempty"`

	// Accept is the winner's signed DispatchAcceptV1 as received, AcceptDigest its
	// dispatch_accept_digest; Record the signed DispatchRecordV1 built from it.
	Accept       []byte `json:"accept,omitempty"`
	AcceptDigest []byte `json:"accept_digest,omitempty"`
	Record       []byte `json:"record,omitempty"`
}

// addInputRefusal notes an input refusal of operator and returns the order's refusal tally: the
// distinct operators that refused it. A Worker refusing the same order again (a later epoch's
// walk, another identity of its operator) is not another operator.
func (s *orderState) addInputRefusal(operator string) uint32 {
	if !slices.Contains(s.InputRefusers, operator) {
		s.InputRefusers = append(s.InputRefusers, operator)
	}
	if !slices.Contains(s.HeldRefusers, operator) {
		s.HeldRefusers = append(s.HeldRefusers, operator)
	}
	s.InputRefusals = uint32(len(s.InputRefusers))
	return s.InputRefusals
}

// takeHeldRefusers returns the operators whose input refusal is held and releases them.
func (s *orderState) takeHeldRefusers() []string {
	held := s.HeldRefusers
	s.HeldRefusers = nil
	return held
}

// pending returns the attempt whose ticket is out, if any.
func (s *orderState) pending() *attemptState {
	if len(s.Rounds) == 0 {
		return nil
	}
	r := &s.Rounds[len(s.Rounds)-1]
	if n := len(r.Attempts); n > 0 && r.Attempts[n-1].Outcome == taskv1.DispatchAttemptOutcomeV1_DISPATCH_ATTEMPT_OUTCOME_V1_UNSPECIFIED {
		return &r.Attempts[n-1]
	}
	return nil
}

// winner returns the ACCEPTED attempt of the last round, if any.
func (s *orderState) winner() *attemptState {
	if len(s.Rounds) == 0 {
		return nil
	}
	r := &s.Rounds[len(s.Rounds)-1]
	if n := len(r.Attempts); n > 0 && r.Attempts[n-1].Outcome == taskv1.DispatchAttemptOutcomeV1_DISPATCH_ATTEMPT_OUTCOME_V1_ACCEPTED {
		return &r.Attempts[n-1]
	}
	return nil
}

// skipSummary tells how the order's skipped attempts ended, for a failure reason: a caller
// must be able to tell an order nobody answered in time from one the Workers rejected.
// Unreachable counts the tickets that were never offered because the member could not be reached.
// A ticket never offered because of a chain rule on the Worker (paused, below the bond floor, no
// order quota left) is counted under that rule, and named only when there is one: waiting for the
// member to come back does not help such an order.
func (s *orderState) skipSummary() string {
	var timedOut, unreachable, rejected, paused, bondFloor, bondMultiple, bondUnknown, quota, gateWaits int
	for i := range s.Rounds {
		for j := range s.Rounds[i].Attempts {
			switch a := &s.Rounds[i].Attempts[j]; {
			case a.Outcome == outcomeRejected:
				rejected++
			case a.Outcome == outcomeTimeout && a.Sent:
				timedOut++
			case a.Outcome != outcomeTimeout:
			case a.Skip == opsmetrics.SkipWorkerPaused:
				paused++
			case a.Skip == opsmetrics.SkipWorkerBondFloor:
				bondFloor++
			case a.Skip == opsmetrics.SkipWorkerBondMultiple:
				bondMultiple++
			case a.Skip == opsmetrics.SkipWorkerBondUnknown:
				bondUnknown++
			case a.Skip == opsmetrics.SkipWorkerQuota:
				quota++
			case a.Skip == opsmetrics.SkipOfferGateWait:
				gateWaits++
			default:
				unreachable++
			}
		}
	}
	summary := fmt.Sprintf("attempts: %d timed out, %d unreachable, %d rejected", timedOut, unreachable, rejected)
	for _, rule := range []struct {
		count int
		name  string
	}{{paused, "paused on chain"}, {bondFloor, "below the Worker bond floor"}, {bondMultiple, "with a bond below the order's value multiple"}, {bondUnknown, "with a bond the chain did not answer"}, {quota, "without order quota"}, {gateWaits, "busy past the offer gate wait"}} {
		if rule.count != 0 {
			summary += fmt.Sprintf(", %d %s", rule.count, rule.name)
		}
	}
	return summary
}

// attemptByHash finds the attempt of a ticket hash.
func (s *orderState) attemptByHash(hash []byte) *attemptState {
	for i := range s.Rounds {
		for j := range s.Rounds[i].Attempts {
			if string(s.Rounds[i].Attempts[j].Hash) == string(hash) {
				return &s.Rounds[i].Attempts[j]
			}
		}
	}
	return nil
}

func (s *orderState) stakeless() bool {
	return s.Epoch != nil && s.Epoch.StakelessAdmission
}

func (s *orderState) weightRule2() bool {
	return s.Epoch != nil && s.Epoch.WeightRuleVersion == 2
}

// triedRank reports whether rank already has an attempt in any round of this order.
func (s *orderState) triedRank(rank uint32) bool {
	for i := range s.Rounds {
		for j := range s.Rounds[i].Attempts {
			if s.Rounds[i].Attempts[j].Rank == rank {
				return true
			}
		}
	}
	return false
}

func (s *orderState) signedOrder() (*taskv1.SignedOrderV2, error) {
	var signed taskv1.SignedOrderV2
	if err := proto.Unmarshal(s.SignedOrder, &signed); err != nil {
		return nil, fmt.Errorf("decode stored signed order: %w", err)
	}
	return &signed, nil
}

// Keys of kv.NSDispatch: "order/<session>/<zero-padded sequence>".
const orderPrefix = "order/"

func stateKey(sessionID string, seq uint64) string {
	return fmt.Sprintf("%s%s/%020d", orderPrefix, sessionID, seq)
}

func saveState(store kv.Store, s *orderState) error {
	op, err := saveStateOp(s)
	if err != nil {
		return err
	}
	if err := store.Set(op.NS, op.Key, op.Val); err != nil {
		return fmt.Errorf("write dispatch state: %w", err)
	}
	return nil
}

// saveStateDeferred writes s without waiting for the disk (kv.WriteDeferred); the caller makes a
// synced write before anything outside the process can rely on it.
func saveStateDeferred(store kv.Store, s *orderState) error {
	op, err := saveStateOp(s)
	if err != nil {
		return err
	}
	if err := kv.WriteDeferred(store, op); err != nil {
		return fmt.Errorf("write dispatch state: %w", err)
	}
	return nil
}

func saveStateOp(s *orderState) (kv.WriteOp, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return kv.WriteOp{}, fmt.Errorf("encode dispatch state: %w", err)
	}
	return kv.WriteOp{NS: kv.NSDispatch, Key: stateKey(s.SessionID, s.Sequence), Val: raw}, nil
}

func deleteState(store kv.Store, sessionID string, seq uint64) error {
	return store.Delete(kv.NSDispatch, stateKey(sessionID, seq))
}

func deleteStateOp(sessionID string, seq uint64) kv.WriteOp {
	return kv.WriteOp{NS: kv.NSDispatch, Key: stateKey(sessionID, seq), Delete: true}
}

// loadStates reads every stored dispatch state. A state that does not parse fails the load: its
// tickets may be out and must not be signed again differently.
func loadStates(store kv.Store) ([]*orderState, error) {
	var out []*orderState
	var loadErr error
	err := store.Scan(kv.NSDispatch, func(key string, val []byte) bool {
		if !strings.HasPrefix(key, orderPrefix) {
			return true
		}
		var s orderState
		if err := json.Unmarshal(val, &s); err != nil || stateKey(s.SessionID, s.Sequence) != key {
			loadErr = fmt.Errorf("dispatch state %q is malformed", key)
			return false
		}
		out = append(out, &s)
		return true
	})
	if err != nil {
		return nil, fmt.Errorf("scan dispatch states: %w", err)
	}
	return out, loadErr
}
