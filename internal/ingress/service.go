package ingress

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/nexus/v1/nexusv1connect"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/billingcheck"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
	"github.com/TrueOpen/nexus/internal/hash32text"
	"github.com/TrueOpen/nexus/internal/inflight"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/payloadstore"
	"github.com/TrueOpen/nexus/internal/sdkauth"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/takeover"
	"github.com/TrueOpen/nexus/internal/taskgroup"
	"github.com/TrueOpen/nexus/internal/types"
)

// Handler is the application-level implementation behind IngressAPI, satisfied by the Coordinator.
// Every task-level entry point carries the composite key session_id + task_id.
type Handler interface {
	// CheckOrder refuses, without changing state, an order that OnOrder would refuse (this Builder
	// cannot dispatch, or no Worker can take the order now). OpenTask calls it before storing the
	// input; which version of an order may be dispatched is the in-flight precheck's decision.
	CheckOrder(ctx context.Context, o types.Order) error
	OnOrder(ctx context.Context, o types.Order) error
	// DispatchResult returns the signed dispatch result header of an order a Worker accepted and
	// the chain has not recorded yet.
	DispatchResult(ctx context.Context, sessionID, taskID string) (*nexusv1.DispatchResultHeaderV1, bool)
	// OnInferReceipt accepts the selected Worker's signed InferReceipt.
	// Acceptance means the Builder commits to relaying it; it does not wait for output/evidence upload and does not mean on-chain accepted.
	// SessionForTask looks up session_id by task_id: wire relay requests carry only the on-chain
	// message body, and the on-chain task_id contains no session.
	SessionForTask(ctx context.Context, taskID string) (string, error)
	OnInferReceipt(ctx context.Context, receipt types.InferReceiptSubmission) error
	// OnVerifyCommit / OnVerifyResult relay the selected Verifier's signed commit / result
	// (the initial relay implementation trusts the Builder). Return only means broadcast, not on-chain accepted.
	OnVerifyCommit(ctx context.Context, sessionID, taskID string, commit *taskv1.VerifyCommitV1) (types.VerifyRelayAck, error)
	OnVerifyResult(ctx context.Context, sessionID, taskID string, receipt *taskv1.ResultReceiptV3) (types.VerifyRelayAck, error)
	// TaskOwner returns the ordering user's address (authorization for streaming subscribe / ACK);
	// returns types.ErrTaskNotFound for an unknown task.
	TaskOwner(ctx context.Context, sessionID, taskID string) (string, error)
	// IsTaskTerminal reports whether the task is no longer in flight here: finished, failed or
	// dropped.
	IsTaskTerminal(sessionID, taskID string) bool
	TaskStatus(ctx context.Context, sessionID, taskID string) (types.TaskStatus, error)
	// TaskEvents subscribes to the event stream: replay after cursor + live channel + unsubscribe.
	TaskEvents(ctx context.Context, sessionID, taskID string, fromCursor uint64) ([]types.TaskEvent, <-chan types.TaskEvent, func(), error)
	// PrepareChallenge assembles challenge inputs without submitting a verdict.
	PrepareChallenge(ctx context.Context, sessionID, taskID, kind string) (types.ChallengePlan, error)
}

type ServiceKeyResolver interface {
	QueryCurrentServiceKey(context.Context, string, string) (chaincli.ServiceKeyState, error)
}

// AuthParams is the SDK envelope verification environment.
// RequireEnvelope=false (default lenient, devnet): an envelope, if present, must verify; absent ones pass;
// RequireEnvelope=true (production): every SDK request must carry a valid envelope.
type AuthParams struct {
	ChainID         string
	BuilderAddress  string
	Bech32Prefix    string
	RequireEnvelope bool
	ServiceKeys     ServiceKeyResolver
	// Chain answers the reads request verification needs: the current height (session grant
	// windows) and the public key an account holds on chain.
	Chain sdkauth.Chain
	// MaxSessionGrantBlocks bounds a session grant's expiry above the current height. Every Task
	// Builder of a network must use the same value.
	MaxSessionGrantBlocks uint64
	// MaxRequestTTLMS and MaxRequestTTLBlocks bound a request expiry above now and above the current
	// height (sdkauth.VerifyOpts.MaxTTLMS and MaxTTLBlocks); 0 takes the sdkauth defaults.
	MaxRequestTTLMS     int64
	MaxRequestTTLBlocks uint64
	// SessionKeys, when set, admits requests and OpenTask orders signed by the key an owner
	// registered on the session's StreamState; FeeDenom (hub business_denom) is then the feeDenom
	// of the order signing domain. Unset, such requests are invalid signatures and orders are not
	// prechecked.
	SessionKeys sdkauth.SessionKeys
	FeeDenom    string
	// Head, when set, returns the newest height this Builder has seen committed, 0 for none,
	// without reading the chain. With SessionKeys it lets an OpenTask read the session's state
	// beside the current height.
	Head func() uint64
	// Precheck, when set, is the dispatching Builder's OpenTask precheck (inflight.Prechecker): it
	// replaces the registered-key order precheck above and also judges expiry, binding,
	// freshness, sequence, in-flight limits and funds. FeeDenom must then be set.
	Precheck OrderPrechecker
	// Takeovers, when set with Precheck, takes the orders of sessions bound to another Builder
	// (takeover.Manager): such an order registers a takeover instead of being refused.
	Takeovers TakeoverIntake
	// Rotation, when set with Precheck, reads this Builder's own pending service key rotation
	// (handraise.ChainServiceKeys). While one is registered and not active, every new order, a
	// takeover included, is refused with NEXUS_INGRESS_BUILDER_KEY_ROTATING before any other
	// precheck; only an order this Builder already holds is answered.
	Rotation BuilderRotation
}

// BuilderRotation reads the effective height of this Builder's registered service key
// replacement, 0 when none is pending; handraise.ChainServiceKeys implements it from the chain
// binding, so a restart during the wait still sees it.
type BuilderRotation interface {
	BuilderRotation(ctx context.Context) (uint64, error)
}

// TakeoverIntake takes the OpenTask orders of sessions bound to another Builder;
// takeover.Manager implements it. Held answers an exact resend of an order held for a takeover
// before any precheck; Admit decides an order the precheck found bound elsewhere and reserves the
// session's takeover for it; Submit takes it once its input is stored, and Release undoes an
// admission whose order failed before that.
type TakeoverIntake interface {
	Held(sessionID string, sequence uint64, taskHash string) (takeover.Admission, bool)
	Admit(ctx context.Context, o types.Order, pre inflight.Order) (takeover.Admission, error)
	Submit(ctx context.Context, o types.Order) error
	Release(sessionID, taskHash string)
}

// OrderPrechecker is the OpenTask precheck of the dispatching Builder; inflight.Prechecker
// implements it. Reserve enters an admitted order in the in-flight ledger right after the header
// is validated, so concurrent orders of the session are judged with it while its input uploads;
// Commit marks it handed over once the coordinator took the order, and Release undoes the
// reservation when the order fails before that. Holds is the local idempotency alone: whether
// this Builder already holds the same order.
type OrderPrechecker interface {
	Holds(sessionID string, sequence uint64, taskHash string) bool
	Reserve(ctx context.Context, o inflight.Order) (inflight.Result, error)
	Commit(r *inflight.Reservation) error
	Release(r *inflight.Reservation) error
}

// service implements nexusv1connect.IngressAPIHandler, forwarding Connect requests to Handler.
type service struct {
	nexusv1connect.UnimplementedIngressAPIHandler
	log      *slog.Logger
	h        Handler
	auth     AuthParams
	replay   sdkauth.ReplayCache
	taskData taskDataAPI
	// outputStream non-nil means the streaming OUTPUT data plane is enabled (task_data.output_stream.enabled).
	outputStream *outputStreamRuntime
	// dispatchStream serves the Cortex dispatch streams (nil = Unimplemented).
	dispatchStream dispatchStreamServer
	// dispatchRosters serves GetDispatchRoster (nil = Unimplemented).
	dispatchRosters DispatchRosters
	// supportRelay serves SubmitModelSupportConfirmation (nil = Unimplemented).
	supportRelay SupportRelay
	// nodeInventory serves the node inventory RPCs (nil = Unimplemented).
	nodeInventory *nodeInventoryAPI
	// memberReplicas holds the tasks this Builder keeps as a Task Builders group member (nil =
	// none); taskRecords confirms from the chain which tasks are recorded with this Builder in
	// their group, and replicaWait bounds the wait for a replica of one to catch up.
	memberReplicas MemberReplicas
	taskRecords    *taskRecords
	replicaWait    time.Duration
	// metrics times the precheck and first output frames (nil = none).
	metrics *opsmetrics.Registry
	// diffusion checks diffusion orders (work units W, fixed params, input JSON) before dispatch.
	diffusion *DiffusionChecker
	// billingCheck performs optional D5 async off-chain token/audio billing verification (nil = off).
	billingCheck *billingcheck.Service
	// committedOutputs is told the content hash of every diffusion output committed with its
	// receipt, so the inline media relay can notice a Worker that delivered a different file
	// inline (nil = inline media off).
	committedOutputs committedOutputObserver
}

// committedOutputObserver is the inline media relay's view of committed diffusion outputs.
type committedOutputObserver interface {
	ObserveCommittedOutput(sessionID, taskID, contentHash string)
}

func withCommittedOutputObserver(o committedOutputObserver) serviceOption {
	return func(s *service) { s.committedOutputs = o }
}

type serviceOption func(*service)

func withBillingCheck(bc *billingcheck.Service) serviceOption {
	return func(s *service) { s.billingCheck = bc }
}

func withTaskDataAPI(api taskDataAPI) serviceOption {
	return func(s *service) { s.taskData = api }
}

func withServiceLogger(log *slog.Logger) serviceOption {
	return func(s *service) {
		if log != nil {
			s.log = log
		}
	}
}

func withReplayCache(cache sdkauth.ReplayCache) serviceOption {
	return func(s *service) {
		if cache != nil {
			s.replay = cache
		}
	}
}

func newService(h Handler, auth AuthParams, options ...serviceOption) *service {
	s := &service{
		log:    slog.New(slog.DiscardHandler),
		h:      h,
		auth:   auth,
		replay: sdkauth.NewMemoryReplayCache(),
	}
	for _, option := range options {
		option(s)
	}
	return s
}

// envelopeFromPB converts the transport envelope; the deprecated signer_pubkey is dropped unread.
func envelopeFromPB(pb *nexusv1.SDKRequestEnvelopeV2) *sdkauth.Envelope {
	e := &sdkauth.Envelope{
		RequestDomain:      pb.GetRequestDomain(),
		ChainID:            pb.GetChainId(),
		Method:             pb.GetMethod(),
		Endpoint:           pb.GetEndpoint(),
		SessionID:          pb.GetSessionId(),
		TaskID:             pb.GetTaskId(),
		RequestNonce:       pb.GetRequestNonce(),
		ExpiryHeightOrTime: pb.GetExpiryHeightOrTime(),
		BodyDigest:         pb.GetBodyDigest(),
		SignerAddress:      pb.GetSignerAddress(),
		Signature:          pb.GetSignature(),
		SignatureChainID:   pb.GetSignatureChainId(),
	}
	e.SessionGrant = sessionGrantFromPB(pb.GetSessionGrant())
	return e
}

// sessionGrantFromPB converts an optional SessionGrantV1 (nil when absent).
func sessionGrantFromPB(pb *nexusv1.SessionGrantV1) *sdkauth.SessionGrant {
	if pb == nil {
		return nil
	}
	return &sdkauth.SessionGrant{
		ChainID: pb.GetChainId(), User: pb.GetUser(), SessionKey: pb.GetSessionKey(),
		ExpiryHeight: pb.GetExpiryHeight(), GrantNonce: pb.GetGrantNonce(), UserSignature: pb.GetUserSignature(),
		SignatureChainID: pb.GetSignatureChainId(),
	}
}

// envelopeCheck names what a method's envelope must satisfy.
type envelopeCheck struct {
	method string
	body   [32]byte
	// sessionAllowed lets a session key sign the request under a grant.
	sessionAllowed bool
	// orderUser (OpenTask only) is the SignedOrder user a grant must be for.
	orderUser string
	// heightExpiry and replay: see sdkauth.VerifyOpts. OpenTask leaves its height expiry and
	// nonce to the taskdata Authorizer and so passes no replay cache.
	heightExpiry bool
	replay       sdkauth.ReplayCache
	// height, when non-zero, is the current height the caller already read (sdkauth.VerifyOpts.Height).
	height            uint64
	deferHeightExpiry bool
}

// verifyEnvelope runs sdkauth.Verify and maps its result to a connect error. It returns the user the
// request acts for.
func (s *service) verifyEnvelope(ctx context.Context, pb *nexusv1.SDKRequestEnvelopeV2, c envelopeCheck) (string, error) {
	e := envelopeFromPB(pb)
	err := sdkauth.Verify(ctx, e, sdkauth.VerifyOpts{
		ChainID:               s.auth.ChainID,
		Method:                c.method,
		NowMS:                 time.Now().UnixMilli(),
		Body:                  c.body,
		Bech32Prefix:          s.auth.Bech32Prefix,
		ReplayCache:           c.replay,
		HeightExpiry:          c.heightExpiry,
		DeferHeightExpiry:     c.deferHeightExpiry,
		SessionAllowed:        c.sessionAllowed,
		OrderUser:             c.orderUser,
		Chain:                 s.auth.Chain,
		MaxSessionGrantBlocks: s.auth.MaxSessionGrantBlocks,
		MaxTTLMS:              s.auth.MaxRequestTTLMS,
		MaxTTLBlocks:          s.auth.MaxRequestTTLBlocks,
		SessionKeys:           s.auth.SessionKeys,
		Height:                c.height,
	})
	if err != nil {
		return "", mapEnvelopeErr(err)
	}
	return e.SignerAddress, nil
}

func mapEnvelopeErr(err error) error {
	switch {
	case errors.Is(err, sdkauth.ErrMalformed):
		return connect.NewError(connect.CodeInvalidArgument, err)
	case errors.Is(err, sdkauth.ErrSessionMethodNotAllowed):
		return connect.NewError(connect.CodePermissionDenied, err)
	case errors.Is(err, sdkauth.ErrSessionGrantExpired), errors.Is(err, sdkauth.ErrExpired):
		return connect.NewError(connect.CodeDeadlineExceeded, err)
	case errors.Is(err, sdkauth.ErrSessionKeySpendCapExceeded):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, sdkauth.ErrReplayCacheSaturated):
		return connect.NewError(connect.CodeResourceExhausted, err)
	case errors.Is(err, sdkauth.ErrUnavailable):
		return connect.NewError(connect.CodeUnavailable, err)
	case errors.Is(err, sdkauth.ErrMisconfigured):
		return connect.NewError(connect.CodeInternal, err)
	default: // invalid signature, invalid grant, replay
		return connect.NewError(connect.CodeUnauthenticated, err)
	}
}

// bodyErr reports a request body that cannot be projected into its body domain.
func bodyErr(err error) error {
	return connect.NewError(connect.CodeInvalidArgument, err)
}

// taskIDs is a request's session_id and task_id: as the client sent them, for the envelope binding,
// and in the internal spelling, for lookups.
type taskIDs struct {
	wireSession, wireTask string
	session, task         string
}

// parseTaskIDs reads a request's session_id and task_id; each must be 0x followed by 64 lowercase
// hex characters.
func parseTaskIDs(sessionID, taskID string) (taskIDs, error) {
	session, sessionOK := hash32text.ToInternal(sessionID)
	task, taskOK := hash32text.ToInternal(taskID)
	if !sessionOK || !taskOK {
		return taskIDs{}, connect.NewError(connect.CodeInvalidArgument, errors.New(
			"NEXUS_INGRESS_MALFORMED: session_id and task_id must be 0x followed by 64 lowercase hex characters"))
	}
	return taskIDs{wireSession: sessionID, wireTask: taskID, session: session, task: task}, nil
}

// checkOptionalOwnerEnvelope verifies a task-bound envelope where lenient mode lets it be absent. A
// present envelope must be bound to this session and task and act for the user who ordered it.
func (s *service) checkOptionalOwnerEnvelope(
	ctx context.Context, pb *nexusv1.SDKRequestEnvelopeV2, ids taskIDs, c envelopeCheck,
) error {
	if pb == nil {
		if s.auth.RequireEnvelope {
			return connect.NewError(connect.CodeUnauthenticated,
				errors.New("SDK_AUTH_INVALID_SIGNATURE: request_envelope required"))
		}
		return nil
	}
	requester, err := s.checkTaskEnvelope(ctx, pb, ids.wireSession, ids.wireTask, c)
	if err != nil {
		return err
	}
	return s.requireTaskOwner(ctx, ids.session, ids.task, requester)
}

// checkTaskEnvelope verifies a required envelope bound to one session and task.
func (s *service) checkTaskEnvelope(
	ctx context.Context, pb *nexusv1.SDKRequestEnvelopeV2, sessionID, taskID string, c envelopeCheck,
) (string, error) {
	if pb == nil {
		return "", connect.NewError(connect.CodeUnauthenticated,
			errors.New("SDK_AUTH_INVALID_SIGNATURE: request_envelope required"))
	}
	if pb.GetSessionId() != sessionID || pb.GetTaskId() != taskID {
		return "", connect.NewError(connect.CodeInvalidArgument,
			errors.New("NEXUS_INGRESS_MALFORMED: envelope binding mismatch"))
	}
	return s.verifyEnvelope(ctx, pb, c)
}

func (s *service) GetTaskStatus(ctx context.Context, req *connect.Request[nexusv1.GetTaskStatusRequest]) (*connect.Response[nexusv1.GetTaskStatusResponse], error) {
	ids, err := parseTaskIDs(req.Msg.GetSessionId(), req.Msg.GetTaskId())
	if err != nil {
		return nil, err
	}
	st, err := s.h.TaskStatus(ctx, ids.session, ids.task)
	if err != nil {
		return nil, connect.NewError(connect.CodeNotFound, err)
	}
	return connect.NewResponse(&nexusv1.GetTaskStatusResponse{
		State:     st.State,
		TaskPhase: st.TaskPhase,
		Stage:     st.Stage,
		SetId:     st.SetID,
		UpdatedAt: st.UpdatedAt,
	}), nil
}

// SubscribeOutput and AckOutput serve only the streaming OUTPUT data plane: output is delivered as
// Worker-signed stream frames, so with task_data.output_stream off both answer Unimplemented.
func (s *service) SubscribeOutput(
	ctx context.Context,
	req *connect.Request[nexusv1.SubscribeOutputRequest],
	stream *connect.ServerStream[nexusv1.SubscribeOutputResponse],
) error {
	if s.outputStream == nil {
		return errOutputStreamDisabled
	}
	return s.subscribeOutputStream(ctx, req, stream)
}

func (s *service) AckOutput(
	ctx context.Context,
	req *connect.Request[nexusv1.AckOutputRequest],
) (*connect.Response[nexusv1.AckOutputResponse], error) {
	if s.outputStream == nil {
		return nil, errOutputStreamDisabled
	}
	return s.ackOutputStream(ctx, req)
}

// GetTaskEvents is the SDK event stream (server streaming): replays history after cursor, then pushes live events
// until the client disconnects. The event stream is only for UX hints; on-chain state is authoritative via chain query.
func (s *service) GetTaskEvents(ctx context.Context, req *connect.Request[nexusv1.GetTaskEventsRequest], stream *connect.ServerStream[nexusv1.GetTaskEventsResponse]) error {
	m := req.Msg
	ids, err := parseTaskIDs(m.GetSessionId(), m.GetTaskId())
	if err != nil {
		return err
	}
	body, err := sdkauth.GetTaskEventsBody(m.GetSessionId(), m.GetTaskId(), m.GetFromCursor())
	if err != nil {
		if m.GetRequestEnvelope() != nil || s.auth.RequireEnvelope {
			return bodyErr(err)
		}
	}
	if err := s.checkOptionalOwnerEnvelope(ctx, m.GetRequestEnvelope(), ids, envelopeCheck{
		method: "GetTaskEvents", body: body, sessionAllowed: true, replay: s.replay,
	}); err != nil {
		return err
	}
	var fromCursor uint64
	if c := m.GetFromCursor(); c != "" {
		v, err := strconv.ParseUint(c, 10, 64)
		if err != nil {
			return connect.NewError(connect.CodeInvalidArgument, errors.New("bad from_cursor"))
		}
		fromCursor = v
	}
	replay, live, cancel, err := s.h.TaskEvents(ctx, ids.session, ids.task, fromCursor)
	if err != nil {
		return connect.NewError(connect.CodeNotFound, err)
	}
	defer cancel()

	for _, ev := range replay {
		if err := stream.Send(eventToPB(ev)); err != nil {
			return err
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil // client disconnected: normal end; reconnect with cursor to resume
		case ev, ok := <-live:
			if !ok {
				return nil
			}
			if err := stream.Send(eventToPB(ev)); err != nil {
				return err
			}
		}
	}
}

func (s *service) PrepareChallenge(ctx context.Context, req *connect.Request[nexusv1.PrepareChallengeRequest]) (*connect.Response[nexusv1.PrepareChallengeResponse], error) {
	m := req.Msg
	ids, err := parseTaskIDs(m.GetSessionId(), m.GetTaskId())
	if err != nil {
		return nil, err
	}
	body, err := sdkauth.PrepareChallengeBody(m.GetSessionId(), m.GetTaskId(), m.GetChallengeKind(), m.GetLocalEvidenceDigest())
	if err != nil {
		if m.GetRequestEnvelope() != nil || s.auth.RequireEnvelope {
			return nil, bodyErr(err)
		}
	}
	if err := s.checkOptionalOwnerEnvelope(ctx, m.GetRequestEnvelope(), ids, envelopeCheck{
		method: "PrepareChallenge", body: body, sessionAllowed: true, replay: s.replay,
	}); err != nil {
		return nil, err
	}
	plan, err := s.h.PrepareChallenge(ctx, ids.session, ids.task, m.GetChallengeKind())
	if err != nil {
		return nil, mapPrepareChallengeErr(err)
	}
	return connect.NewResponse(&nexusv1.PrepareChallengeResponse{
		ChallengeOpen:        plan.ChallengeOpen,
		ChallengeCloseHeight: plan.ChallengeCloseHeight,
		RequiredEvidence:     plan.RequiredEvidence,
		EstimatedBond:        &nexusv1.Coin{Denom: plan.EstimatedBond.Denom, Amount: plan.EstimatedBond.Amount},
		EstimatedGas:         plan.EstimatedGas,
	}), nil
}

func mapPrepareChallengeErr(err error) error {
	switch {
	case errors.Is(err, types.ErrTaskNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, types.ErrChainStateUnavailable):
		return connect.NewError(connect.CodeUnavailable, err)
	default:
		return connect.NewError(connect.CodeInternal, err)
	}
}

// ---- error mapping (aligned with the SDK error code semantics) ----

// ---- pb <-> types conversion ----

func eventToPB(ev types.TaskEvent) *nexusv1.GetTaskEventsResponse {
	return &nexusv1.GetTaskEventsResponse{
		Cursor:      strconv.FormatUint(ev.Seq, 10),
		State:       ev.State,
		TaskPhase:   ev.TaskPhase,
		EventCode:   ev.EventCode,
		ChainHeight: ev.ChainHeight,
		Detail:      eventDetailToPB(ev.Detail),
	}
}

// eventDetailToPB is an event's detail with only the facts it has present; nil when it has none.
func eventDetailToPB(d *types.TaskEventDetail) *nexusv1.TaskEventDetailV1 {
	if d == nil || *d == (types.TaskEventDetail{}) {
		return nil
	}
	text := func(s string) *string {
		if s == "" {
			return nil
		}
		return &s
	}
	hash := func(s string) []byte {
		if s == "" {
			return nil
		}
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			return nil
		}
		return b
	}
	out := &nexusv1.TaskEventDetailV1{
		BoundBuilder: text(d.BoundBuilder), RecordingBuilder: text(d.RecordingBuilder), RecordedTaskId: hash(d.RecordedTaskID),
		CandidateBuilder: text(d.CandidateBuilder), DispatchTicketHash: hash(d.DispatchTicketHash),
		WorkerOperatorAddress: text(d.WorkerOperatorAddress),
	}
	if d.TakeoverActivationHeight != 0 {
		out.TakeoverActivationHeight = &d.TakeoverActivationHeight
	}
	if d.RejectCode != 0 {
		code := taskv1.DispatchRejectCodeV1(d.RejectCode)
		out.RejectCode = &code
	}
	return out
}

// parseSignedOrderEnvelope parses the SignedOrderV2 carrier of a TaskOrderV3.
// The user signature covers the order-domain EIP-712 digest of TaskOrderV3; Nexus only validates structure and shape and forwards as is,
// never reconstructs the order and never verifies the signature (the Keeper verifies with the on-chain account public key).
func parseSignedOrderEnvelope(raw []byte) (types.Order, error) {
	var signed taskv1.SignedOrderV2
	if err := proto.Unmarshal(raw, &signed); err != nil {
		return types.Order{}, fmt.Errorf("order_envelope is neither canonical json nor a SignedOrderV2: %w", err)
	}
	order := signed.GetOrder()
	if order == nil || len(order.GetModelId()) != 32 || order.GetProfileVersion() == 0 {
		return types.Order{}, errors.New("signed_order requires a 32-byte order.model_id and order.profile_version")
	}
	// Encryption is not active on chain: only plaintext orders are admitted.
	if err := nodecontract.ValidatePlaintextOrderV3(order); err != nil {
		return types.Order{}, fmt.Errorf("signed_order: %w", err)
	}
	// Signed order envelope: scheme is byte-for-byte "eip712"; signature is 65 bytes R||S||V, V in {27,28}, low-S;
	// signature_chain_id in 1..MaxInt64. The legacy "secp256k1" + 64 bytes is the V1 envelope and is not accepted for V2.
	if err := nodecontract.ValidateSignedOrderEnvelopeV2(
		signed.GetSignatureScheme(), signed.GetUserSignature(), signed.GetSignatureChainId()); err != nil {
		return types.Order{}, err
	}
	// Reject unknown fields at any level. Before submitting on-chain Nexus re-encodes this message with its own mirror,
	// and unknown fields would be silently dropped -- what gets forwarded would no longer be the order the SDK sent. Better to
	// fail at the entry point than silently rewrite what the user signed.
	var pruned taskv1.SignedOrderV2
	if err := (proto.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(raw, &pruned); err != nil {
		return types.Order{}, fmt.Errorf("signed_order re-decode: %w", err)
	}
	if !proto.Equal(&signed, &pruned) {
		return types.Order{}, errors.New("signed_order carries unknown fields; SDK and nexus mirrors are out of sync")
	}
	// task_hash is derived from the TaskOrderV3 the user actually signed: it is the taskHash field of the
	// order-domain EIP-712 typed data, and the Keeper verifies it with the on-chain account public key at admission.
	// An order it cannot be computed for is certain to be rejected on-chain too, so it is rejected here outright
	// rather than carried on with an empty identity.
	//
	// Note that sha256(order_envelope) is **no longer** computed here. That value changes with the envelope encoding (the same
	// order re-signed gives a different value); using it as the Task identity is exactly the mistake this avoids.
	taskHash, err := nodecontract.TaskOrderHashHexV3(order)
	if err != nil {
		return types.Order{}, fmt.Errorf("signed_order has no canonical task_hash: %w", err)
	}
	return types.Order{
		ModelID: hex.EncodeToString(order.GetModelId()), ProfileVersion: order.GetProfileVersion(),
		TaskType: enumTaskType(order.GetTaskType()),
		Deadline: int64(order.GetOrderExpireHeight()),
		// OrderEnvelope keeps the hex form only for readable logs and snapshots; the authoritative carrier is SignedOrder.
		OrderEnvelope: hex.EncodeToString(raw), TaskHash: taskHash,
		SignatureScheme:  signed.GetSignatureScheme(),
		UserSignature:    hex.EncodeToString(signed.GetUserSignature()),
		ValidAfterHeight: order.GetEarliestSubmitHeight(), DeadlineHeight: order.GetOrderExpireHeight(),
		PayloadHash: hex.EncodeToString(order.GetInputHash()),
		SignedOrder: append([]byte(nil), raw...),
	}, nil
}

func enumTaskType(t sharedv1.TaskType) string {
	return strings.ToLower(strings.TrimPrefix(t.String(), "TASK_TYPE_"))
}

// verifyParticipantRoleSignature verifies Cortex's role signature. The presented key may be the
// operator key self-signing, or that operator's current service key under the CORTEX domain --
// the latter is the norm; a Cortex Node need not keep the operator private key online.
//
// participantType accepts only the current service key query domain (CORTEX); do not pass
// sender_role's WORKER / VERIFIER: that is the Task duty in the message, not a query domain,
// and passing it never finds a key.
//
// nil means pass; an error wrapping errServiceKeyAuthority means **undecidable**
// (chain query failed, malformed query domain) and the caller must report Unavailable; any other error is a
// decided invalid signature. Collapsing both into one boolean would misreport a chain-side fault as an auth failure.
// verifyParticipantRoleDigest verifies the on-chain message's own service_signature: wire
// relay requests no longer wrap a request envelope, so this signature is the authorization. The public key is not presented
// by the caller but fetched from the chain as the current service key by (participantType, operator) -- an old key is invalid immediately after rotation.
func (s *service) verifyParticipantRoleDigest(
	ctx context.Context, participantType, operatorAddress string, digest, sig []byte,
) error {
	if operatorAddress == "" || len(sig) != 64 {
		return types.ErrInvalidSignature
	}
	publicKey, _, err := servicekey.Current(
		ctx, s.auth.ServiceKeys, s.auth.Bech32Prefix, participantType, operatorAddress)
	if err != nil {
		if errors.Is(err, servicekey.ErrAuthority) {
			return fmt.Errorf("%w: %v", errServiceKeyAuthority, err)
		}
		return types.ErrInvalidSignature
	}
	if !signer.VerifyDigestSig(publicKey, digest, sig) {
		return types.ErrInvalidSignature
	}
	return nil
}

// errServiceKeyAuthority is synonymous with taskdata.ErrAuthorityUnavailable, only raised on the ingress
// role signature path: the on-chain current service key cannot be looked up, so neither authorized nor
// unauthorized can be decided; it must map to Unavailable (retryable), not Unauthenticated (decided rejection).
var errServiceKeyAuthority = errors.New("NEXUS_INGRESS_SERVICE_KEY_AUTHORITY_UNAVAILABLE")

// mapRoleSignatureErr maps role signature verification failures to Connect error codes.
func mapRoleSignatureErr(err error) error {
	if errors.Is(err, errServiceKeyAuthority) {
		return connect.NewError(connect.CodeUnavailable, err)
	}
	return connect.NewError(connect.CodeUnauthenticated, types.ErrInvalidSignature)
}

func u64be(v uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	return b[:]
}

func u32be(v uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	return b[:]
}

func mapPayloadErr(err error) error {
	switch {
	case errors.Is(err, types.ErrUnauthorized):
		return connect.NewError(connect.CodePermissionDenied, err)
	case errors.Is(err, types.ErrTaskNotFound), errors.Is(err, payloadstore.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, payloadstore.ErrExpired):
		return connect.NewError(connect.CodeDeadlineExceeded, err)
	case errors.Is(err, payloadstore.ErrTooLarge):
		return connect.NewError(connect.CodeResourceExhausted, err)
	case errors.Is(err, payloadstore.ErrInvalid), errors.Is(err, payloadstore.ErrHashMismatch),
		errors.Is(err, payloadstore.ErrRefMismatch), errors.Is(err, payloadstore.ErrConflict):
		return connect.NewError(connect.CodeInvalidArgument, err)
	default:
		return connect.NewError(connect.CodeInternal, err)
	}
}

// mapOrderErr maps a refusal of a new order. An order that cannot dispatch yet
// (NEXUS_INGRESS_DISPATCH_NOT_READY) is Unavailable like a state that could not be read: the SDK
// waits and retries this Builder. When the height to retry at is known it is the
// OpenTaskResponse detail's dispatch_available_height, and the message ends with it too.
// NEXUS_INGRESS_NO_CAPACITY refusing a retry of a sequence whose draw is used up in its epoch
// carries the first height of the next epoch the same way: from it a re-signed retry is drawn
// afresh. NEXUS_INGRESS_BUILDER_KEY_ROTATING is mapped by mapKeyRotating.
func mapOrderErr(err error) error {
	var notReady *dispatchdraw.NotReadyError
	var exhausted *dispatchdraw.EpochExhaustedError
	switch {
	case errors.Is(err, inflight.ErrBuilderKeyRotating):
		return mapKeyRotating(err)
	case errors.As(err, &notReady) && notReady.DispatchableHeight != 0:
		height := notReady.DispatchableHeight
		return withOpenTaskDetail(connect.NewError(connect.CodeUnavailable, err), &nexusv1.OpenTaskResponse{DispatchAvailableHeight: &height})
	case errors.As(err, &exhausted) && exhausted.RetryHeight != 0:
		height := exhausted.RetryHeight
		return withOpenTaskDetail(connect.NewError(connect.CodeFailedPrecondition, err), &nexusv1.OpenTaskResponse{DispatchAvailableHeight: &height})
	case errors.Is(err, coordinator.ErrDispatchUnavailable), errors.Is(err, inflight.ErrUnavailable),
		errors.Is(err, dispatchdraw.ErrDispatchNotReady):
		return connect.NewError(connect.CodeUnavailable, err)
	case errors.Is(err, dispatchdraw.ErrNoCapacity), errors.Is(err, inflight.ErrOrderReplacementUnsupported),
		errors.Is(err, taskgroup.ErrBuilderSetStale):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	default:
		return mapPayloadErr(err)
	}
}
