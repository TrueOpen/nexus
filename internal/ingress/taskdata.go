package ingress

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"google.golang.org/protobuf/proto"
	"io"
	"math"
	"strings"
	"time"

	"connectrpc.com/connect"

	"github.com/TrueOpen/wire/dispatch"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/billingcheck"
	"github.com/TrueOpen/nexus/internal/diffusion"
	"github.com/TrueOpen/nexus/internal/hash32text"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/payloadstore"
	"github.com/TrueOpen/nexus/internal/sdkauth"
	"github.com/TrueOpen/nexus/internal/stagetiming"
	"github.com/TrueOpen/nexus/internal/taskdata"
	"github.com/TrueOpen/nexus/internal/types"
)

type taskDataUpload interface {
	WriteChunk([]byte) error
	Abort() error
	Idempotent() bool
}

type taskDataAPI interface {
	AuthorizeOpenTaskRequest(ctx context.Context, requester string, nonce []byte, expiry, orderExpireHeight, knownHeight uint64) error
	GetMetadata(context.Context, taskdata.RequestAuth) (taskdata.Metadata, bool, error)
	OpenFetch(context.Context, taskdata.RequestAuth, *taskdata.ByteRange) (io.ReadCloser, taskdata.ByteRange, taskdata.Metadata, error)
	BeginUpload(context.Context, taskdata.RequestAuth, taskdata.UploadHeader) (taskDataUpload, error)
	CommitUpload(context.Context, taskDataUpload) (taskdata.Metadata, error)
	CommitDiffusionUpload(context.Context, taskDataUpload) (taskdata.Metadata, taskdata.StorageConfirmation, bool, error)
	ChunkSize() uint64
	BeginInput(context.Context, taskdata.UploadHeader) (taskDataUpload, error)
	PrepareInput(context.Context, taskDataUpload) (taskdata.Metadata, error)
	MarkInputReady(context.Context, taskdata.ObjectKey) (taskdata.Metadata, error)
	RollbackInput(context.Context, taskdata.ObjectKey) error
	FinalizeTaskResult(context.Context, taskdata.FinalizeResultRequest) (taskdata.FinalizeResultOutcome, error)
	FinalizeVerifierEvidence(context.Context, taskdata.FinalizeVerifierRequest) (taskdata.FinalizeVerifierOutcome, error)
	OutputFin(context.Context, taskdata.ObjectKey) (taskdata.OutputFin, bool, error)
}

type taskDataRuntime struct{ service *taskdata.Service }

func (r taskDataRuntime) AuthorizeOpenTaskRequest(ctx context.Context, requester string, nonce []byte, expiry, orderExpireHeight, knownHeight uint64) error {
	return r.service.AuthorizeOpenTaskRequest(ctx, requester, nonce, expiry, orderExpireHeight, knownHeight)
}

func (r taskDataRuntime) GetMetadata(ctx context.Context, request taskdata.RequestAuth) (taskdata.Metadata, bool, error) {
	return r.service.GetMetadata(ctx, request)
}

func (r taskDataRuntime) OpenFetch(
	ctx context.Context, request taskdata.RequestAuth, byteRange *taskdata.ByteRange,
) (io.ReadCloser, taskdata.ByteRange, taskdata.Metadata, error) {
	return r.service.OpenFetch(ctx, request, byteRange)
}

func (r taskDataRuntime) BeginUpload(ctx context.Context, request taskdata.RequestAuth, header taskdata.UploadHeader) (taskDataUpload, error) {
	return r.service.BeginUpload(ctx, request, header)
}

func (r taskDataRuntime) CommitUpload(ctx context.Context, upload taskDataUpload) (taskdata.Metadata, error) {
	concrete, ok := upload.(*taskdata.Upload)
	if !ok {
		return taskdata.Metadata{}, taskdata.ErrMalformed
	}
	return r.service.CommitUpload(ctx, concrete)
}

func (r taskDataRuntime) CommitDiffusionUpload(ctx context.Context, upload taskDataUpload) (taskdata.Metadata, taskdata.StorageConfirmation, bool, error) {
	concrete, ok := upload.(*taskdata.Upload)
	if !ok {
		return taskdata.Metadata{}, taskdata.StorageConfirmation{}, false, taskdata.ErrMalformed
	}
	return r.service.CommitDiffusionUpload(ctx, concrete)
}

func (r taskDataRuntime) ChunkSize() uint64 { return r.service.ChunkSize() }

func (r taskDataRuntime) BeginInput(ctx context.Context, header taskdata.UploadHeader) (taskDataUpload, error) {
	return r.service.BeginInput(ctx, header)
}

func (r taskDataRuntime) PrepareInput(ctx context.Context, upload taskDataUpload) (taskdata.Metadata, error) {
	concrete, ok := upload.(*taskdata.Upload)
	if !ok {
		return taskdata.Metadata{}, taskdata.ErrMalformed
	}
	return r.service.PrepareInput(ctx, concrete)
}

func (r taskDataRuntime) MarkInputReady(ctx context.Context, key taskdata.ObjectKey) (taskdata.Metadata, error) {
	return r.service.MarkInputReady(ctx, key)
}

func (r taskDataRuntime) RollbackInput(ctx context.Context, key taskdata.ObjectKey) error {
	return r.service.RollbackInput(ctx, key)
}

func (r taskDataRuntime) OutputFin(ctx context.Context, key taskdata.ObjectKey) (taskdata.OutputFin, bool, error) {
	return r.service.OutputFin(ctx, key)
}

func (r taskDataRuntime) FinalizeTaskResult(
	ctx context.Context, request taskdata.FinalizeResultRequest,
) (taskdata.FinalizeResultOutcome, error) {
	return r.service.FinalizeTaskResult(ctx, request)
}

func (r taskDataRuntime) FinalizeVerifierEvidence(
	ctx context.Context, request taskdata.FinalizeVerifierRequest,
) (taskdata.FinalizeVerifierOutcome, error) {
	return r.service.FinalizeVerifierEvidence(ctx, request)
}

// OpenTask logs one "open task intake timing" line per request whose header parsed, with the time
// of each stage as *_ms fields (see openTask) and the stages the layers below add to the request's
// stagetiming.Recorder. Client-paced time is kept apart: header_frame_wait_ms is the wait for the
// first frame, input_stream_ms the whole chunk loop including the client's sending, of which
// input_write_ms is the local writing. Server time is total_ms minus header_frame_wait_ms minus
// (input_stream_ms - input_write_ms). Some stages nest: header_validate contains envelope and,
// with registered session keys enabled, order_precheck. chain_*_ms are chain reads made inside
// those stages (chain_account_key_ms in envelope, chain_session_state_ms in envelope or
// order_precheck). An image, video or speech order adds diffusion_header_ms (profile, registry
// entry, panel params and timeout bucket; it contains diffusion_profile_ms, diffusion_registry_ms
// and, when they were not kept, chain_panel_params_ms and chain_timeout_bucket_ms) and
// diffusion_input_ms (the strict input check; with LoRA files it may read the timeout bucket too).
func (s *service) OpenTask(ctx context.Context, stream *connect.ClientStream[nexusv1.OpenTaskRequest]) (*connect.Response[nexusv1.OpenTaskResponse], error) {
	ctx, timing := stagetiming.With(ctx)
	var order types.Order
	response, err := s.openTask(ctx, stream, &order)
	if order.TaskID != "" {
		outcome := "accepted"
		if err != nil {
			outcome = connect.CodeOf(err).String()
		}
		attrs := append([]any{"session_id", order.SessionID, "task_id", order.TaskID, "outcome", outcome}, timing.Attrs()...)
		s.log.Info("open task intake timing", attrs...)
	}
	if d, ok := timing.Total("order_precheck"); ok {
		s.metrics.ObserveStage(opsmetrics.StagePrecheck, d)
	}
	return response, err
}

// openTask handles OpenTask, timing its stages into ctx's Recorder; it sets *timedOrder once the
// header has parsed so the caller can name the order in the timing line.
func (s *service) openTask(
	ctx context.Context, stream *connect.ClientStream[nexusv1.OpenTaskRequest], timedOrder *types.Order,
) (*connect.Response[nexusv1.OpenTaskResponse], error) {
	timing := stagetiming.From(ctx)
	if s.taskData == nil {
		return nil, mapTaskDataError(taskdata.ErrServiceKeyUnavailable)
	}
	stageStart := time.Now()
	if !stream.Receive() {
		if err := stream.Err(); err != nil {
			return nil, err
		}
		return nil, mapTaskDataError(fmt.Errorf("%w: OpenTask header required", taskdata.ErrMalformed))
	}
	timing.Since("header_frame_wait", stageStart)
	headerPB := stream.Msg().GetHeader()
	if headerPB == nil {
		return nil, mapTaskDataError(fmt.Errorf("%w: first OpenTask frame must be header", taskdata.ErrMalformed))
	}
	stageStart = time.Now()
	order, uploadHeader, precheck, err := s.validateOpenTaskHeader(ctx, headerPB)
	timing.Since("header_validate", stageStart)
	if err != nil {
		// Even with an invalid header, drain the remaining client frames before returning: leaving without
		// reading may block the peer's Send forever on a stream nobody receives.
		for stream.Receive() {
		}
		return nil, err
	}
	// The precheck reserved the order's sequence and funds; every failure before the coordinator
	// takes the order releases them. A failed release leaves the uncommitted entry until the next
	// start drops it, refusing resends of the order as still uploading meanwhile.
	dispatched := false
	if r := precheck.Reservation; r != nil {
		defer func() {
			if dispatched {
				return
			}
			if err := s.auth.Precheck.Release(r); err != nil {
				s.log.Error("release in-flight reservation", "session_id", r.SessionID, "order_sequence", r.Sequence, "err", err)
			}
		}()
	}
	takeover := precheck.Takeover
	if takeover != nil && !takeover.Existing {
		defer func() {
			if !dispatched {
				s.auth.Takeovers.Release(order.SessionID, order.TaskHash)
			}
		}()
	}
	// Step 5 (expiry window, the order's own expiry, then the nonce) comes before any storage, so a
	// replayed OpenTask is SDK_AUTH_REPLAY rather than a conflict with the stored input, and an
	// expired order is never stored.
	*timedOrder = order
	envelope := headerPB.GetRequestEnvelope()
	stageStart = time.Now()
	err = s.taskData.AuthorizeOpenTaskRequest(
		ctx, envelope.GetSignerAddress(), envelope.GetRequestNonce(), uint64(envelope.GetExpiryHeightOrTime()),
		order.DeadlineHeight, precheck.recentHeight(),
	)
	timing.Since("authorize", stageStart)
	if err != nil {
		for stream.Receive() {
		}
		return nil, mapOpenTaskRequestErr(err)
	}
	// This Builder already holds the same order for a takeover: nothing is stored again.
	if takeover != nil && takeover.Existing {
		for stream.Receive() {
		}
		return connect.NewResponse(s.takeoverResponse(order, takeover)), nil
	}
	// This Builder already dispatches, dispatched or recorded the same order: it is not dispatched
	// again and its input is not stored again; the SDK follows the task by its task_id.
	if existing := precheck.Existing; existing != nil {
		for stream.Receive() {
		}
		resp := &nexusv1.OpenTaskResponse{
			SessionId: hash32text.FromInternal(order.SessionID), TaskId: hash32text.FromInternal(order.TaskID),
			Accepted: true, Status: existing.State.OpenTaskStatus(),
		}
		if header, ok := s.h.DispatchResult(ctx, order.SessionID, order.TaskID); ok {
			resp.DispatchResult = header
		}
		return connect.NewResponse(resp), nil
	}
	// Refuse an order no Worker can take before storing anything.
	stageStart = time.Now()
	err = s.h.CheckOrder(ctx, order)
	timing.Since("check_order", stageStart)
	if err != nil {
		for stream.Receive() {
		}
		return nil, mapOrderErr(err)
	}
	isDiffusionOrder := false
	var signed taskv1.SignedOrderV2
	if s.diffusion != nil {
		if err := proto.Unmarshal(order.SignedOrder, &signed); err != nil {
			for stream.Receive() {
			}
			return nil, mapTaskDataError(fmt.Errorf("%w: order_envelope: %v", taskdata.ErrRequestMalformed, err))
		}
		stageStart = time.Now()
		isDiffusionOrder, err = s.diffusion.CheckHeader(ctx, signed.GetOrder())
		timing.Since("diffusion_header", stageStart)
		if err != nil {
			for stream.Receive() {
			}
			return nil, mapDiffusionErr(err)
		}
		if isDiffusionOrder && uploadHeader.SizeBytes > diffusion.MaxDiffusionInputBytes {
			for stream.Receive() {
			}
			return nil, mapTaskDataError(fmt.Errorf("%w: diffusion order input exceeds %d bytes", taskdata.ErrRequestMalformed, diffusion.MaxDiffusionInputBytes))
		}
	}
	stageStart = time.Now()
	upload, err := s.taskData.BeginInput(ctx, uploadHeader)
	timing.Since("input_begin", stageStart)
	if err != nil {
		return nil, mapTaskDataError(err)
	}
	prepared := false
	coordinatorAccepted := false
	defer func() {
		if !prepared {
			_ = upload.Abort()
		} else if !coordinatorAccepted {
			_ = s.taskData.RollbackInput(context.Background(), uploadHeader.Key)
		}
	}()
	var diffusionInputBuf []byte
	if isDiffusionOrder {
		diffusionInputBuf = make([]byte, 0, int(uploadHeader.SizeBytes))
	}
	captureBillingInput := !isDiffusionOrder && s.billingCheck != nil && s.billingCheck.Enabled() && uploadHeader.SizeBytes <= 2<<20
	var billingInputBuf []byte
	if captureBillingInput {
		billingInputBuf = make([]byte, 0, int(uploadHeader.SizeBytes))
	}
	var mediaMarkers billingcheck.MultimodalMarkerScanner
	chunks := 0
	streamStart := time.Now()
	for stream.Receive() {
		chunkFrame, ok := stream.Msg().GetFrame().(*nexusv1.OpenTaskRequest_Chunk)
		if !ok || len(chunkFrame.Chunk) == 0 || uint64(len(chunkFrame.Chunk)) > s.taskData.ChunkSize() {
			return nil, mapTaskDataError(fmt.Errorf("%w: OpenTask chunk frame", taskdata.ErrMalformed))
		}
		writeStart := time.Now()
		err := upload.WriteChunk(chunkFrame.Chunk)
		timing.Since("input_write", writeStart)
		if err != nil {
			return nil, mapTaskDataError(err)
		}
		if isDiffusionOrder {
			diffusionInputBuf = append(diffusionInputBuf, chunkFrame.Chunk...)
		} else if captureBillingInput {
			billingInputBuf = append(billingInputBuf, chunkFrame.Chunk...)
		} else if s.billingCheck != nil && s.billingCheck.Enabled() {
			mediaMarkers.Feed(chunkFrame.Chunk)
		}
		chunks++
	}
	timing.Since("input_stream", streamStart)
	if err := stream.Err(); err != nil {
		return nil, err
	}
	if chunks == 0 {
		return nil, mapTaskDataError(fmt.Errorf("%w: OpenTask chunks required", taskdata.ErrMalformed))
	}
	stageStart = time.Now()
	_, err = s.taskData.PrepareInput(ctx, upload)
	timing.Since("input_prepare", stageStart)
	if err != nil {
		return nil, mapTaskDataError(err)
	}
	prepared = true
	if isDiffusionOrder {
		stageStart = time.Now()
		err := s.diffusion.CheckOrderInputFor(ctx, signed.GetOrder(), diffusionInputBuf, order.SessionID, order.TaskID)
		timing.Since("diffusion_input", stageStart)
		if err != nil {
			return nil, mapDiffusionErr(err)
		}
	}
	stageStart = time.Now()
	if takeover != nil {
		// The order waits for the takeover; the takeover dispatches it once it took effect.
		err = s.auth.Takeovers.Submit(ctx, order)
	} else {
		err = s.h.OnOrder(ctx, order)
	}
	timing.Since("on_order", stageStart)
	if err != nil {
		return nil, mapOrderErr(err)
	}
	coordinatorAccepted = true
	dispatched = true
	if r := precheck.Reservation; r != nil {
		// From now on an exact resend is the existing order. A failed commit leaves the entry
		// uncommitted: resends are told to retry and a restart releases it.
		if err := s.auth.Precheck.Commit(r); err != nil {
			s.log.Error("commit in-flight reservation", "session_id", r.SessionID, "order_sequence", r.Sequence, "err", err)
		}
	}
	stageStart = time.Now()
	ready, err := s.taskData.MarkInputReady(ctx, uploadHeader.Key)
	timing.Since("input_ready", stageStart)
	if err != nil {
		return nil, mapTaskDataError(err)
	}
	if s.billingCheck != nil {
		// Images, uncounted media and tool definitions / tool-call history of the order input, with
		// the tool JSON's byte length (the whole input's when only scanned) for the prompt bound's
		// tool hard bound (D5 round 5, new 4).
		media := mediaMarkers.Summary()
		if len(billingInputBuf) > 0 {
			media = billingcheck.SummarizeOrderInput(billingInputBuf)
		}
		s.billingCheck.ObserveOrderInputMedia(order.SessionID, order.TaskID, uploadHeader.SizeBytes, media)
	}
	if takeover != nil {
		resp := s.takeoverResponse(order, takeover)
		resp.InputMetadata = metadataToPB(ready, true)
		return connect.NewResponse(resp), nil
	}
	return connect.NewResponse(&nexusv1.OpenTaskResponse{
		SessionId: hash32text.FromInternal(order.SessionID), TaskId: hash32text.FromInternal(order.TaskID), Accepted: true, InputMetadata: metadataToPB(ready, true),
		Status: nexusv1.OpenTaskStatusV1_OPEN_TASK_STATUS_V1_DISPATCHING,
	}), nil
}

// validateOpenTaskHeader checks the OpenTask header, the request envelope and the order; with
// AuthParams.Precheck set it also runs the dispatching Builder's precheck, which reserves an
// admitted new order (or a takeover of a session bound elsewhere), and returns its result.
func (s *service) validateOpenTaskHeader(
	ctx context.Context, header *nexusv1.OpenTaskHeader,
) (types.Order, taskdata.UploadHeader, orderAdmission, error) {
	// OpenTask is a user request: a header that fails the format step is NEXUS_INGRESS_MALFORMED.
	malformed := func(format string, args ...any) error {
		return mapTaskDataError(fmt.Errorf("%w: %s", taskdata.ErrRequestMalformed, fmt.Sprintf(format, args...)))
	}

	// order_sequence is not among the required-field checks: 0 is the valid first value of every
	// on-chain session, not "unset".
	if header == nil || header.GetSessionId() == "" || header.GetUserAddress() == "" ||
		header.GetInputSizeBytes() == 0 || header.GetInputHash() == "" || header.GetInputMediaType() == "" ||
		header.GetPayloadRef() == "" || len(header.GetOrderEnvelope()) == 0 {
		return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, malformed("OpenTask header")
	}
	if err := sdkauth.CheckUserAddress("user_address", header.GetUserAddress(), s.auth.Bech32Prefix); err != nil {
		return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, bodyErr(err)
	}
	sessionID, ok := hash32text.ToInternal(header.GetSessionId())
	if !ok {
		return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, malformed("OpenTask session_id must be 0x followed by 64 lowercase hex characters")
	}
	inputHash, ok := hash32text.ToInternal(header.GetInputHash())
	if !ok {
		return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, malformed("OpenTask input_hash must be 0x followed by 64 lowercase hex characters")
	}
	// There is no outer order signature: the order is authorized only by the SignedOrder's EIP-712
	// signature, made by the user's wallet or the session's registered key, which the chain verifies.
	// order_envelope carries the SignedOrderV2 protobuf bytes; the legacy JSON envelope is not accepted.
	order, err := parseSignedOrderEnvelope(header.GetOrderEnvelope())
	if err != nil {
		return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, malformed("%v", err)
	}
	var signed taskv1.SignedOrderV2
	if err := proto.Unmarshal(header.GetOrderEnvelope(), &signed); err != nil {
		return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, malformed("order_envelope: %v", err)
	}
	signedOrder := signed.GetOrder()
	if signedOrder.GetUserAddress() != header.GetUserAddress() ||
		signedOrder.GetInputSizeBytes() != header.GetInputSizeBytes() ||
		hex.EncodeToString(signedOrder.GetSessionId()) != sessionID ||
		signedOrder.GetOrderSequence() != header.GetOrderSequence() {
		return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, malformed(
			"OpenTask user_address, input_size_bytes, session_id and order_sequence must equal the signed order's")
	}
	order.SessionID = sessionID
	order.OrderSequence = header.GetOrderSequence()
	order.TaskID, err = deriveTaskID(order.SessionID, order.OrderSequence)
	if err != nil {
		return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, malformed("%v", err)
	}
	order.User = header.GetUserAddress()
	// The header names the INPUT object being uploaded; its hash must be the content hash the
	// order's input_hash implies.
	inputContentHash := taskdata.InputContentHash(order.PayloadHash)
	if inputHash != inputContentHash {
		return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, malformed("OpenTask input hash")
	}
	// payload_ref is not in the signed body; it is a transport check against input_hash.
	order.PayloadCID = payloadstore.RefForHash(inputHash)
	if order.PayloadCID == "" || header.GetPayloadRef() != order.PayloadCID || order.DeadlineHeight == 0 {
		return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, malformed("OpenTask input commitment")
	}
	// task_hash enters the body recomputed from the order, never from the caller.
	rawTaskHash, err := nodecontract.Hash32Bytes("task_hash", order.TaskHash)
	if err != nil {
		return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, malformed("order task_hash: %v", err)
	}
	var taskHash [32]byte
	copy(taskHash[:], rawTaskHash)
	// The input token count is a statement the user signs beside the order; it is forwarded to
	// the chain with the order's dispatch record. Only its form and its binding to this order are
	// checked here: the chain verifies the signature.
	if order.InputTokensAttestation, err = checkInputTokensAttestation(header.GetInputTokensAttestation(), &signed, rawTaskHash); err != nil {
		return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, malformed("%v", err)
	}
	body, err := sdkauth.OpenTaskBody(taskHash, header.GetSessionId(), order.OrderSequence, order.User,
		header.GetInputSizeBytes(), header.GetInputHash(), header.GetInputMediaType(), header.GetIdempotencyKey())
	if err != nil {
		return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, bodyErr(err)
	}
	// The order is signed by its user's wallet, which the Keeper verifies, or by the key the user
	// registered on the session, which is prechecked here against the session's latest state, before
	// the nonce is used or the input stored. A registered-key order reads the current height once;
	// the envelope is judged at the same height. With AuthParams.Precheck the dispatching Builder's
	// precheck judges the order instead, for either signer.
	precheck := sdkauth.OrderPrecheck{Wallet: true}
	var heightAt time.Time
	if s.auth.SessionKeys != nil || s.auth.Precheck != nil {
		precheckStart := time.Now()
		heightAt = precheckStart
		precheck, err = sdkauth.BeginOrderPrecheck(ctx, &signed, s.auth.FeeDenom, s.auth.Chain, s.readSessionBeside(ctx, order.SessionID))
		stagetiming.From(ctx).Since("order_precheck", precheckStart)
		if err != nil {
			return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, mapEnvelopeErr(err)
		}
	}
	// OpenTask is signed by the order user's wallet, by a session key under a grant whose user is
	// the order user, or by the session's registered key. Its height expiry and nonce are checked
	// by the taskdata Authorizer against the chain, so no replay cache here.
	wireTaskID := hash32text.FromInternal(order.TaskID)
	envelopeStart := time.Now()
	requester, err := s.checkTaskEnvelope(ctx, header.GetRequestEnvelope(), header.GetSessionId(), wireTaskID, envelopeCheck{
		method: "OpenTask", body: body, heightExpiry: true, deferHeightExpiry: true, sessionAllowed: true, orderUser: order.User,
		height: precheck.Height,
	})
	stagetiming.From(ctx).Since("envelope", envelopeStart)
	if err != nil {
		return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, err
	}
	if requester != order.User {
		return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, connect.NewError(connect.CodeUnauthenticated, fmt.Errorf(
			"%w: request envelope signer %q is not the order user %q", sdkauth.ErrInvalidSignature, requester, order.User))
	}
	var result orderAdmission
	precheckStart := time.Now()
	if s.auth.Precheck != nil {
		result, err = s.precheckOrder(ctx, order, signedOrder, precheck)
		stagetiming.From(ctx).Since("order_precheck", precheckStart)
		if err != nil {
			return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, err
		}
	} else {
		err = precheck.Check(ctx, s.auth.SessionKeys, order.SessionID, signedOrder)
		if !precheck.Wallet {
			stagetiming.From(ctx).Since("order_precheck", precheckStart)
		}
		if err != nil {
			return types.Order{}, taskdata.UploadHeader{}, orderAdmission{}, mapEnvelopeErr(err)
		}
	}
	result.height, result.heightAt = precheck.Height, heightAt
	// Full object ref for INPUT: task_hash is the order identity, content_hash the INPUT content
	// hash checked above -- the same bytes can have only one identity.
	key := taskdata.ObjectKey{
		TaskHash: order.TaskHash, SessionID: order.SessionID, TaskID: order.TaskID,
		Kind: taskdata.ObjectKindInput, ContentHash: inputContentHash,
	}
	uploadHeader := taskdata.UploadHeader{
		Key: key, SizeBytes: header.GetInputSizeBytes(), SemanticHash: inputHash,
		MediaType: header.GetInputMediaType(), RetainUntilHeight: order.DeadlineHeight,
	}
	return order, uploadHeader, result, nil
}

func (s *service) GetTaskDataMetadata(ctx context.Context, req *connect.Request[nexusv1.GetTaskDataMetadataRequest]) (*connect.Response[nexusv1.GetTaskDataMetadataResponse], error) {
	if s.taskData == nil {
		return nil, mapTaskDataError(taskdata.ErrServiceKeyUnavailable)
	}
	ref, err := objectRefFromPB(req.Msg.GetObjectRef())
	if err != nil {
		return nil, mapTaskDataError(userFormatErr(req.Msg.GetRequestAuth(), err))
	}
	request, err := requestAuthFromPB(req.Msg.GetRequestAuth(), ref)
	if err != nil {
		return nil, mapTaskDataError(userFormatErr(req.Msg.GetRequestAuth(), err))
	}
	metadata, exists, err := s.taskData.GetMetadata(ctx, request)
	if err != nil {
		return nil, mapTaskDataError(err)
	}
	// Return only boundary metadata, never content, Builder-internal locators or download authorization.
	// metadata is nil when the object does not exist: the current wire expresses this via field absence, there is no object_exists bit.
	response := &nexusv1.GetTaskDataMetadataResponse{
		Metadata:          metadataToPB(metadata, exists),
		EvidenceBundle:    evidenceBundleToPB(metadata, exists),
		RetainUntilHeight: metadata.RetainUntilHeight,
	}
	// infer_receipt is only a convenience copy, persisted alongside OUTPUT at FinalizeTaskResult;
	// callers must compare it with the on-chain accepted receipt before trusting it.
	if exists && metadata.Key.Kind == taskdata.ObjectKindOutput && metadata.Receipt != nil {
		response.InferReceipt = signedInferReceiptToPB(*metadata.Receipt)
	}
	// A stored OUTPUT carries the Worker's signed Fin, the same frame subscribers get, so a caller that
	// only fetches can still tell a finished generation from one cut off by its budget.
	if exists && metadata.Key.Kind == taskdata.ObjectKindOutput &&
		(metadata.State == taskdata.StateStored || metadata.State == taskdata.StateReady) {
		fin, found, err := s.taskData.OutputFin(ctx, metadata.Key)
		if err != nil {
			return nil, mapTaskDataError(err)
		}
		if found {
			response.Metadata.Fin = outputFinToPB(fin)
		}
	}
	return connect.NewResponse(response), nil
}

// FetchTaskData streams Task data by signed range (SDK and Cortex callers,
// formerly DownloadTaskData). Authorization looks only at on-chain duties
// (internal/taskdata.rolePermissions.canDownload); the requester signature over the range binds
// requester, Task, data_kind, range, validity and anti-replay nonce; there are no pre-signed download credentials anymore.
func (s *service) FetchTaskData(
	ctx context.Context,
	req *connect.Request[nexusv1.FetchTaskDataRequest],
	stream *connect.ServerStream[nexusv1.FetchTaskDataResponse],
) error {
	if s.taskData == nil {
		return mapTaskDataError(taskdata.ErrServiceKeyUnavailable)
	}
	ref, err := objectRefFromPB(req.Msg.GetObjectRef())
	if err != nil {
		return mapTaskDataError(userFormatErr(req.Msg.GetRequestAuth(), err))
	}
	byteRange, err := rangeFromPB(req.Msg.GetRange())
	if err != nil {
		return mapTaskDataError(err)
	}
	request, err := requestAuthFromPB(req.Msg.GetRequestAuth(), ref)
	if err != nil {
		return mapTaskDataError(userFormatErr(req.Msg.GetRequestAuth(), err))
	}
	reader, served, stored, err := s.taskData.OpenFetch(ctx, request, byteRange)
	if err != nil {
		return mapTaskDataError(err)
	}
	length := served.Length
	defer reader.Close()
	if length == 0 || s.taskData.ChunkSize() == 0 || s.taskData.ChunkSize() > uint64(math.MaxInt) {
		return mapTaskDataError(taskdata.ErrRangeInvalid)
	}
	// The first frame must be the header: binds object ref, total size, media type and the actual returned range.
	// The codec of EVIDENCE_ARTIFACT is defined solely by the evidence schema; media_type must be empty.
	mediaType := stored.MediaType
	if ref.Kind == taskdata.ObjectKindEvidenceArtifact {
		mediaType = ""
	}
	if err := stream.Send(&nexusv1.FetchTaskDataResponse{Frame: &nexusv1.FetchTaskDataResponse_Header{
		Header: &nexusv1.FetchTaskDataHeaderV1{
			ObjectRef: objectRefToPB(ref), TotalSizeBytes: stored.SizeBytes, MediaType: mediaType,
			ServedRange: &nexusv1.ByteRangeV1{Offset: served.Offset, Length: served.Length},
		},
	}}); err != nil {
		return err
	}
	chunkSize := s.taskData.ChunkSize()
	remaining := length
	offset := served.Offset
	for remaining > 0 {
		want := chunkSize
		if remaining < want {
			want = remaining
		}
		chunk := make([]byte, int(want))
		if _, err := io.ReadFull(reader, chunk); err != nil {
			return mapTaskDataError(fmt.Errorf("%w: read authorized range", taskdata.ErrStorage))
		}
		remaining -= want
		if err := stream.Send(&nexusv1.FetchTaskDataResponse{
			Frame: &nexusv1.FetchTaskDataResponse_Chunk{Chunk: &nexusv1.FetchTaskDataChunkV1{
				// offset is the absolute offset from the start of the full object, not relative to this range.
				Offset: offset, Data: chunk, Eof: remaining == 0,
			}},
		}); err != nil {
			return err
		}
		offset += want
	}
	return nil
}

// UploadTaskResultData: the selected Worker uploads OUTPUT or EVIDENCE in chunks.
// OUTPUT / EVIDENCE are uploaded and stored separately; only after the complete data is persisted and size,
// hash/root and the Worker role signature all verify is the current Builder's signed storage confirmation returned.
// A single RPC represents only the current Builder and cannot claim a cross-Builder 2/3 confirmation.
func (s *service) UploadTaskResultObject(
	ctx context.Context, stream *connect.ClientStream[nexusv1.UploadTaskResultObjectRequest],
) (*connect.Response[nexusv1.UploadTaskResultObjectResponse], error) {
	if s.taskData == nil {
		return nil, mapTaskDataError(taskdata.ErrServiceKeyUnavailable)
	}
	if !stream.Receive() {
		if err := stream.Err(); err != nil {
			return nil, err
		}
		return nil, mapTaskDataError(fmt.Errorf("%w: upload header required", taskdata.ErrMalformed))
	}
	headerPB := stream.Msg().GetHeader()
	if headerPB == nil {
		return nil, mapTaskDataError(fmt.Errorf("%w: first upload frame must be header", taskdata.ErrMalformed))
	}
	header, request, err := uploadHeaderFromPB(headerPB, s.auth.ChainID)
	if err != nil {
		return nil, mapTaskDataError(userFormatErr(headerPB.GetRequestAuth(), err))
	}
	upload, err := s.taskData.BeginUpload(ctx, request, header)
	if err != nil {
		return nil, mapTaskDataError(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = upload.Abort()
		}
	}()
	var reportedAudioDurMS uint64
	var captureTranscriptJSON bool
	var transcriptBuf []byte
	if s.billingCheck != nil && s.billingCheck.Enabled() {
		if dur, ok := dispatch.ParseUint64Header(stream.RequestHeader().Get(dispatch.BillingAudioDurationMSHeader)); ok && dur > 0 {
			reportedAudioDurMS = dur
		}
		if header.MediaType == "application/json" && header.SizeBytes > 0 && header.SizeBytes <= 256<<10 {
			captureTranscriptJSON = true
			transcriptBuf = make([]byte, 0, int(header.SizeBytes))
		}
	}
	chunks := 0
	for stream.Receive() {
		frame := stream.Msg()
		chunkFrame, ok := frame.GetFrame().(*nexusv1.UploadTaskResultObjectRequest_Chunk)
		if !ok || len(chunkFrame.Chunk) == 0 || uint64(len(chunkFrame.Chunk)) > s.taskData.ChunkSize() {
			return nil, mapTaskDataError(fmt.Errorf("%w: upload chunk frame", taskdata.ErrMalformed))
		}
		if err := upload.WriteChunk(chunkFrame.Chunk); err != nil {
			return nil, mapTaskDataError(err)
		}
		if captureTranscriptJSON {
			transcriptBuf = append(transcriptBuf, chunkFrame.Chunk...)
		}
		chunks++
	}
	if err := stream.Err(); err != nil {
		return nil, err
	}
	if chunks == 0 {
		return nil, mapTaskDataError(fmt.Errorf("%w: upload chunks required", taskdata.ErrMalformed))
	}
	if taskdata.IsDiffusionUploadHeader(header) {
		metadata, confirmation, idempotent, err := s.taskData.CommitDiffusionUpload(ctx, upload)
		if err != nil {
			return nil, mapTaskDataError(err)
		}
		committed = true
		if s.committedOutputs != nil {
			// Never refuses the upload: a mismatch with the inline delivery is recorded as evidence.
			s.committedOutputs.ObserveCommittedOutput(header.Key.SessionID, header.Key.TaskID, header.Key.ContentHash)
		}
		if s.billingCheck != nil && s.billingCheck.Enabled() {
			switch header.MediaType {
			case "audio/wav":
				var shaPtr *[32]byte
				if parsedSHA, pErr := dispatch.ParseHexHash32(header.Key.ContentHash); pErr == nil {
					shaPtr = &parsedSHA
				}
				s.billingCheck.ObserveAudioBilling(billingcheck.AudioVerifyJob{
					SessionID:          header.Key.SessionID,
					TaskID:             header.Key.TaskID,
					MinerReportedMS:    reportedAudioDurMS,
					RemoteURI:          billingcheck.FormatTaskDataOutputURI(header.Key.TaskHash, header.Key.SessionID, header.Key.TaskID, header.Key.ContentHash),
					ExpectedTotalBytes: int64(metadata.SizeBytes),
					KnownContentSHA256: shaPtr,
				})
			case "application/json":
				if baseURL := s.billingCheck.AudioStoreBaseURL(); baseURL != "" && len(transcriptBuf) > 0 {
					var tr struct {
						AudioSHA256 string `json:"audio_sha256"`
					}
					if jErr := json.Unmarshal(transcriptBuf, &tr); jErr == nil {
						if audioSHA, pErr := dispatch.ParseHexHash32(tr.AudioSHA256); pErr == nil {
							s.billingCheck.ObserveAudioBilling(billingcheck.AudioVerifyJob{
								SessionID:          header.Key.SessionID,
								TaskID:             header.Key.TaskID,
								MinerReportedMS:    reportedAudioDurMS,
								RemoteURI:          baseURL + "/audio-in/" + strings.ToLower(strings.TrimPrefix(strings.TrimSpace(tr.AudioSHA256), "0x")),
								KnownContentSHA256: &audioSHA,
							})
						}
					}
				}
			}
		}
		if relayer, ok := s.h.(DiffusionReceiptRelayer); ok {
			submission, subErr := diffusionReceiptSubmission(header.Key.SessionID, headerPB.GetInferReceipt(), s.auth.ChainID)
			if subErr != nil {
				return nil, mapTaskDataError(subErr)
			}
			if relayErr := relayer.OnDiffusionInferReceipt(ctx, submission); relayErr != nil {
				// The file and confirmation are already durably persisted. Surface hard protocol
				// rejections (conflict/stale attempt/unauthorized) and log transient relay errors
				// so the Worker still receives its delivery confirmation.
				if errors.Is(relayErr, types.ErrInvalidArgument) ||
					errors.Is(relayErr, types.ErrUnauthorized) ||
					errors.Is(relayErr, types.ErrReceiptDispatchMismatch) {
					return nil, mapInferReceiptErr(relayErr)
				}
				s.log.Warn("diffusion infer receipt relay deferred after storage confirmation",
					"task_id", header.Key.TaskID, "err", relayErr)
			}
		}
		return connect.NewResponse(&nexusv1.UploadTaskResultObjectResponse{
			Accepted:           true,
			Idempotent:         idempotent || upload.Idempotent(),
			Metadata:           metadataToPB(metadata, true),
			OutputConfirmation: confirmationToPB(confirmation),
		}), nil
	}
	metadata, err := s.taskData.CommitUpload(ctx, upload)
	if err != nil {
		return nil, mapTaskDataError(err)
	}
	committed = true
	// The receipt only proves a single object is fully stored as STORED, not that the whole Task Result is complete,
	// and it does not issue the final StorageConfirmation -- that is FinalizeTaskResult's job.
	return connect.NewResponse(&nexusv1.UploadTaskResultObjectResponse{
		Accepted: true, Idempotent: upload.Idempotent(), Metadata: metadataToPB(metadata, true),
	}), nil
}

// objectRefFromPB converts the wire TaskDataObjectRefV1 to the internal ref. All shape rules live in
// taskdata.CanonicalObjectRefFrame (non-evidence must not carry the producer fields or an evidence
// kind, evidence must carry a producer kind and one of its bundle kinds); this only converts encoding and lets it validate once.
func objectRefFromPB(pb *nexusv1.TaskDataObjectRefV1) (taskdata.ObjectRef, error) {
	if pb == nil {
		return taskdata.ObjectRef{}, fmt.Errorf("%w: object_ref required", taskdata.ErrMalformed)
	}
	kind, err := objectKindFromPB(pb.GetObjectKind())
	if err != nil {
		return taskdata.ObjectRef{}, err
	}
	producerKind, err := producerKindFromPB(pb.GetEvidenceProducerKind())
	if err != nil {
		return taskdata.ObjectRef{}, err
	}
	var hashes [4]string
	for i, f := range []struct{ name, value string }{
		{"task_hash", pb.GetTaskHash()}, {"session_id", pb.GetSessionId()},
		{"task_id", pb.GetTaskId()}, {"content_hash", pb.GetContentHash()},
	} {
		if hashes[i], err = taskDataHash32(f.name, f.value); err != nil {
			return taskdata.ObjectRef{}, err
		}
	}
	ref := taskdata.ObjectRef{
		TaskHash: hashes[0], SessionID: hashes[1], TaskID: hashes[2],
		Kind: kind, ContentHash: hashes[3],
		EvidenceProducerKind: producerKind, VerifyRound: pb.GetVerifyRound(),
		ProducerOperator: pb.GetProducerOperator(), EvidenceKind: taskdata.EvidenceKind(pb.GetEvidenceKind()),
	}
	if _, err := taskdata.CanonicalObjectRefFrame(ref); err != nil {
		return taskdata.ObjectRef{}, err
	}
	return ref, nil
}

// taskDataHash32 converts a Hash32 string of a Task data request to the internal spelling.
func taskDataHash32(field, value string) (string, error) {
	internal, ok := hash32text.ToInternal(value)
	if !ok {
		return "", fmt.Errorf("%w: %s must be 0x followed by 64 lowercase hex characters", taskdata.ErrMalformed, field)
	}
	return internal, nil
}

func objectRefToPB(ref taskdata.ObjectRef) *nexusv1.TaskDataObjectRefV1 {
	pb := &nexusv1.TaskDataObjectRefV1{
		TaskHash:   hash32text.FromInternal(ref.TaskHash),
		SessionId:  hash32text.FromInternal(ref.SessionID),
		TaskId:     hash32text.FromInternal(ref.TaskID),
		ObjectKind: objectKindToPB(ref.Kind), ContentHash: hash32text.FromInternal(ref.ContentHash),
		EvidenceProducerKind: producerKindToPB(ref.EvidenceProducerKind),
		VerifyRound:          ref.VerifyRound,
		EvidenceKind:         sharedv1.EvidenceKind(ref.EvidenceKind),
	}
	if ref.ProducerOperator != "" {
		operator := ref.ProducerOperator
		pb.ProducerOperator = &operator
	}
	return pb
}

func objectKindFromPB(kind nexusv1.TaskDataObjectKind) (taskdata.ObjectKind, error) {
	switch kind {
	case nexusv1.TaskDataObjectKind_TASK_DATA_OBJECT_KIND_INPUT:
		return taskdata.ObjectKindInput, nil
	case nexusv1.TaskDataObjectKind_TASK_DATA_OBJECT_KIND_OUTPUT:
		return taskdata.ObjectKindOutput, nil
	case nexusv1.TaskDataObjectKind_TASK_DATA_OBJECT_KIND_EVIDENCE_MANIFEST:
		return taskdata.ObjectKindEvidenceManifest, nil
	case nexusv1.TaskDataObjectKind_TASK_DATA_OBJECT_KIND_EVIDENCE_ARTIFACT:
		return taskdata.ObjectKindEvidenceArtifact, nil
	default:
		return 0, fmt.Errorf("%w: object_kind", taskdata.ErrMalformed)
	}
}

func objectKindToPB(kind taskdata.ObjectKind) nexusv1.TaskDataObjectKind {
	switch kind {
	case taskdata.ObjectKindInput:
		return nexusv1.TaskDataObjectKind_TASK_DATA_OBJECT_KIND_INPUT
	case taskdata.ObjectKindOutput:
		return nexusv1.TaskDataObjectKind_TASK_DATA_OBJECT_KIND_OUTPUT
	case taskdata.ObjectKindEvidenceManifest:
		return nexusv1.TaskDataObjectKind_TASK_DATA_OBJECT_KIND_EVIDENCE_MANIFEST
	case taskdata.ObjectKindEvidenceArtifact:
		return nexusv1.TaskDataObjectKind_TASK_DATA_OBJECT_KIND_EVIDENCE_ARTIFACT
	default:
		return nexusv1.TaskDataObjectKind_TASK_DATA_OBJECT_KIND_UNSPECIFIED
	}
}

func producerKindFromPB(kind nexusv1.EvidenceProducerKindV1) (taskdata.EvidenceProducerKind, error) {
	switch kind {
	case nexusv1.EvidenceProducerKindV1_EVIDENCE_PRODUCER_KIND_V1_UNSPECIFIED:
		return taskdata.EvidenceProducerUnspecified, nil
	case nexusv1.EvidenceProducerKindV1_EVIDENCE_PRODUCER_KIND_V1_WORKER:
		return taskdata.EvidenceProducerWorker, nil
	case nexusv1.EvidenceProducerKindV1_EVIDENCE_PRODUCER_KIND_V1_VERIFIER:
		return taskdata.EvidenceProducerVerifier, nil
	default:
		return 0, fmt.Errorf("%w: evidence_producer_kind", taskdata.ErrMalformed)
	}
}

func producerKindToPB(kind taskdata.EvidenceProducerKind) nexusv1.EvidenceProducerKindV1 {
	switch kind {
	case taskdata.EvidenceProducerWorker:
		return nexusv1.EvidenceProducerKindV1_EVIDENCE_PRODUCER_KIND_V1_WORKER
	case taskdata.EvidenceProducerVerifier:
		return nexusv1.EvidenceProducerKindV1_EVIDENCE_PRODUCER_KIND_V1_VERIFIER
	default:
		return nexusv1.EvidenceProducerKindV1_EVIDENCE_PRODUCER_KIND_V1_UNSPECIFIED
	}
}

func requesterKindFromPB(kind nexusv1.TaskDataRequesterKindV1) (taskdata.RequesterKind, error) {
	switch kind {
	case nexusv1.TaskDataRequesterKindV1_TASK_DATA_REQUESTER_KIND_V1_USER:
		return taskdata.RequesterKindUser, nil
	case nexusv1.TaskDataRequesterKindV1_TASK_DATA_REQUESTER_KIND_V1_CORTEX_SERVICE:
		return taskdata.RequesterKindCortexService, nil
	default:
		return 0, fmt.Errorf("%w: requester_kind", taskdata.ErrMalformed)
	}
}

// userFormatErr reports a malformed USER Task data request under NEXUS_INGRESS_MALFORMED, the code of
// the format step; CORTEX_SERVICE requests keep NEXUS_DATA_MALFORMED.
func userFormatErr(auth *nexusv1.TaskDataRequestAuthV1, err error) error {
	return taskdata.UserFormatErr(
		auth.GetRequesterKind() == nexusv1.TaskDataRequesterKindV1_TASK_DATA_REQUESTER_KIND_V1_USER, err)
}

// requestAuthFromPB converts the wire TaskDataRequestAuthV1 to the internal form. The body digest is computed
// by the caller for its own body domain -- the body_digest in auth is what the caller claims and must equal
// ours byte for byte; that comparison happens in the authorizer.
// requestAuthFromPB only converts encoding. body_digest is carried through in the internal spelling --
// taskdata recomputes it per request and compares; nothing is filled in or altered here.
func requestAuthFromPB(
	pb *nexusv1.TaskDataRequestAuthV1, ref taskdata.ObjectRef,
) (taskdata.RequestAuth, error) {
	if pb == nil {
		return taskdata.RequestAuth{}, fmt.Errorf("%w: request_auth required", taskdata.ErrMalformed)
	}
	kind, err := requesterKindFromPB(pb.GetRequesterKind())
	if err != nil {
		return taskdata.RequestAuth{}, err
	}
	bodyDigest, err := taskDataHash32("body_digest", pb.GetBodyDigest())
	if err != nil {
		return taskdata.RequestAuth{}, err
	}
	return taskdata.RequestAuth{
		SchemaVersion:             pb.GetSchemaVersion(),
		ChainID:                   pb.GetChainId(),
		BuilderOperatorAddress:    pb.GetBuilderOperatorAddress(),
		RPCMethod:                 pb.GetRpcMethod(),
		BodyDigest:                bodyDigest,
		RequesterKind:             kind,
		RequesterAddress:          pb.GetRequesterAddress(),
		ServiceAuthorizationNonce: pb.GetServiceAuthorizationNonce(),
		RequestNonce:              append([]byte(nil), pb.GetRequestNonce()...),
		ExpiryHeight:              pb.GetExpiryHeight(),
		Signature:                 append([]byte(nil), pb.GetSignature()...),
		SessionGrant:              sessionGrantFromPB(pb.GetSessionGrant()),
		SignatureChainID:          pb.GetSignatureChainId(),
		Key:                       ref,
	}, nil
}

// rangeFromPB preserves the distinction between "whole read" and "range read": an absent range and a present range
// with offset/length both zero are two different signed commitments and must not be rewritten into each other.
func rangeFromPB(pb *nexusv1.ByteRangeV1) (*taskdata.ByteRange, error) {
	if pb == nil {
		return nil, nil
	}
	if pb.GetLength() == 0 {
		return nil, fmt.Errorf("%w: present range must have a positive length", taskdata.ErrRangeInvalid)
	}
	return &taskdata.ByteRange{Offset: pb.GetOffset(), Length: pb.GetLength()}, nil
}

func uploadHeaderFromPB(pb *nexusv1.UploadTaskResultObjectHeaderV1, chainID string) (taskdata.UploadHeader, taskdata.RequestAuth, error) {
	ref, err := objectRefFromPB(pb.GetObjectRef())
	if err != nil {
		return taskdata.UploadHeader{}, taskdata.RequestAuth{}, err
	}
	header := taskdata.UploadHeader{
		Key: ref, SizeBytes: pb.GetSizeBytes(), SemanticHash: ref.ContentHash, MediaType: pb.GetMediaType(),
	}
	hasReceipt := pb.GetInferReceipt() != nil
	hasPath := len(pb.GetOutputFilePath()) > 0
	if hasReceipt || hasPath {
		if ref.Kind != taskdata.ObjectKindOutput {
			return taskdata.UploadHeader{}, taskdata.RequestAuth{}, fmt.Errorf("%w: infer_receipt and output_file_path are allowed only for OUTPUT uploads", taskdata.ErrMalformed)
		}
		if !hasReceipt || !hasPath {
			return taskdata.UploadHeader{}, taskdata.RequestAuth{}, fmt.Errorf("%w: version-3 diffusion OUTPUT upload requires both infer_receipt and output_file_path", taskdata.ErrMalformed)
		}
		if len(pb.GetOutputFilePath()) > diffusion.MaxAuditPathLen {
			return taskdata.UploadHeader{}, taskdata.RequestAuth{}, fmt.Errorf("%w: output_file_path exceeds %d siblings", taskdata.ErrMalformed, diffusion.MaxAuditPathLen)
		}
		if err := nodecontract.ValidateDiffusionInferReceiptV3(pb.GetInferReceipt()); err != nil {
			return taskdata.UploadHeader{}, taskdata.RequestAuth{}, fmt.Errorf("%w: %v", taskdata.ErrMalformed, err)
		}
		receipt, err := signedInferReceiptFromPB(pb.GetInferReceipt(), chainID)
		if err != nil {
			return taskdata.UploadHeader{}, taskdata.RequestAuth{}, fmt.Errorf("%w: %v", taskdata.ErrMalformed, err)
		}
		path := make([][]byte, len(pb.GetOutputFilePath()))
		for i, sib := range pb.GetOutputFilePath() {
			if len(sib) != 32 {
				return taskdata.UploadHeader{}, taskdata.RequestAuth{}, fmt.Errorf("%w: output_file_path[%d] must be 32 bytes", taskdata.ErrMalformed, i)
			}
			path[i] = append([]byte(nil), sib...)
		}
		header.Receipt = &receipt
		header.OutputFilePath = path
		header.OutputLeafCount = 1
	}
	request, err := requestAuthFromPB(pb.GetRequestAuth(), ref)
	return header, request, err
}

func metadataToPB(metadata taskdata.Metadata, exists bool) *nexusv1.TaskDataObjectMetadataV1 {
	if !exists {
		return nil
	}
	pb := &nexusv1.TaskDataObjectMetadataV1{
		ObjectRef: objectRefToPB(metadata.Key),
		SizeBytes: metadata.SizeBytes,
		MediaType: metadata.MediaType,
		Readiness: readinessToPB(metadata.State),
	}
	if metadata.Key.Kind == taskdata.ObjectKindOutput && metadata.OutputLeafCount > 0 &&
		metadata.State == taskdata.StateReady {
		// Return chunk boundaries and leaf count only for READY streaming OUTPUT.
		pb.ChunkLengths = append([]uint32(nil), metadata.ChunkLengths...)
		pb.OutputLeafCount = metadata.OutputLeafCount
	}
	// The codec of EVIDENCE_ARTIFACT is defined solely by the evidence schema; media_type must be empty.
	if metadata.Key.Kind == taskdata.ObjectKindEvidenceArtifact {
		pb.MediaType = ""
	}
	return pb
}

// signedInferReceiptToPB is the inverse of finalize.go signedInferReceiptFromPB: hex fields are
// restored to raw 32/64 bytes. Invalid hex can only come from a locally corrupted record; it is returned as empty
// bytes, and the caller's comparison against the chain naturally rejects it.
func signedInferReceiptToPB(r taskdata.SignedInferReceipt) *taskv1.InferReceiptV3 {
	fromHex := func(v string) []byte { raw, _ := hex.DecodeString(v); return raw }
	commitments := make([]*taskv1.EvidenceCommitmentV1, 0, len(r.EvidenceCommitments))
	for _, c := range r.EvidenceCommitments {
		commitments = append(commitments, &taskv1.EvidenceCommitmentV1{
			EvidenceKind: sharedv1.EvidenceKind(c.Kind), EvidenceHashOrRoot: fromHex(c.HashOrRoot), EncodedSizeBytes: c.EncodedSizeBytes,
		})
	}
	return &taskv1.InferReceiptV3{
		SchemaVersion: r.SchemaVersion, ChainId: r.ChainID,
		TaskId: fromHex(r.TaskID), TaskHash: fromHex(r.TaskHash),
		WorkerOperatorAddress:       r.WorkerOperatorAddress,
		ServiceAuthorizationNonce:   r.ServiceAuthorizationNonce,
		GenerationParamsDigest:      fromHex(r.GenerationParamsDigest),
		OutputHash:                  fromHex(r.OutputHash),
		OutputSizeBytes:             r.OutputSizeBytes,
		RequiredEvidenceCommitments: commitments,
		ExpiryHeight:                r.ExpiryHeight,
		ServiceSignature:            fromHex(r.ServiceSignature),
		GeneratedTokenCount:         r.GeneratedTokenCount,
		OutputLeafCount:             r.OutputLeafCount,
		OutputKeyCommitment:         fromHex(r.OutputKeyCommitment),
		WorkerTokenKeyCommitment:    fromHex(r.WorkerTokenKeyCommitment),
		WorkerValueKeyCommitment:    fromHex(r.WorkerValueKeyCommitment),
		CiphertextOutputRoot:        fromHex(r.CiphertextOutputRoot),
		DispatchTicketHash:          fromHex(r.DispatchTicketHash),
	}
}

// evidenceBundleToPB returns the bundle summary only for EVIDENCE_MANIFEST.
// evidence_bundle_hash is the H_V1 of the manifest bytes; the Worker manifest's ref content_hash is the
// receipt's evidence_hash_or_root, and the Verifier checks the fetched bytes against the value here.
func evidenceBundleToPB(metadata taskdata.Metadata, exists bool) *nexusv1.EvidenceBundleSummaryV1 {
	if !exists || metadata.Key.Kind != taskdata.ObjectKindEvidenceManifest {
		return nil
	}
	bundleHash := metadata.EvidenceBundleHash
	if bundleHash == "" {
		// Record persisted before EvidenceBundleHash existed: back then content_hash was the byte hash.
		bundleHash = metadata.Key.ContentHash
	}
	return &nexusv1.EvidenceBundleSummaryV1{
		EvidenceManifestHash:   hash32text.FromInternal(bundleHash),
		EvidenceSchemaHash:     hash32text.FromInternal(metadata.EvidenceSchemaHash),
		ArtifactCount:          uint32(len(metadata.Artifacts)),
		ArtifactTotalSizeBytes: metadata.ArtifactTotalSizeBytes,
		ManifestSizeBytes:      metadata.SizeBytes,
	}
}

func readinessToPB(state taskdata.State) nexusv1.TaskDataObjectReadinessV1 {
	switch state {
	case taskdata.StateReady:
		return nexusv1.TaskDataObjectReadinessV1_TASK_DATA_OBJECT_READINESS_V1_READY
	case taskdata.StateStored:
		return nexusv1.TaskDataObjectReadinessV1_TASK_DATA_OBJECT_READINESS_V1_STORED
	default:
		// PREPARED is STAGING (bytes still being written) and QUARANTINED is a bad object; neither should be
		// visible externally. Only STORED and READY are externally visible.
		return nexusv1.TaskDataObjectReadinessV1_TASK_DATA_OBJECT_READINESS_V1_UNSPECIFIED
	}
}

// mapOpenTaskRequestErr reports step 5 of OpenTask under the SDK request codes: a height expiry
// outside [current_height, current_height + request_ttl_blocks] is SDK_AUTH_EXPIRED and a used nonce
// SDK_AUTH_REPLAY.
func mapOpenTaskRequestErr(err error) error {
	switch {
	case errors.Is(err, taskdata.ErrExpired):
		return mapEnvelopeErr(fmt.Errorf("%w: %v", sdkauth.ErrExpired, err))
	case errors.Is(err, taskdata.ErrReplay):
		return mapEnvelopeErr(fmt.Errorf("%w: %v", sdkauth.ErrReplay, err))
	case errors.Is(err, taskdata.ErrOrderExpired):
		// FailedPrecondition, not DeadlineExceeded: a new request cannot fix an expired order.
		return connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("%v; do not retry", err))
	default:
		return mapTaskDataError(err)
	}
}

func mapTaskDataError(err error) error {
	var code connect.Code
	switch {
	case errors.Is(err, taskdata.ErrMalformed), errors.Is(err, taskdata.ErrRequestMalformed):
		code = connect.CodeInvalidArgument
	case errors.Is(err, taskdata.ErrReplay):
		code = connect.CodeUnauthenticated
	case errors.Is(err, taskdata.ErrRetentionExpired):
		code = connect.CodeNotFound
	case errors.Is(err, taskdata.ErrSessionMethodNotAllowed):
		code = connect.CodePermissionDenied
	case errors.Is(err, taskdata.ErrSessionGrantInvalid), errors.Is(err, taskdata.ErrInvalidSignature):
		code = connect.CodeUnauthenticated
	case errors.Is(err, taskdata.ErrDenied):
		code = connect.CodePermissionDenied
	case errors.Is(err, taskdata.ErrSessionGrantExpired):
		code = connect.CodeDeadlineExceeded
	case errors.Is(err, taskdata.ErrUnauthorized):
		code = connect.CodePermissionDenied
	case errors.Is(err, taskdata.ErrNotFound):
		code = connect.CodeNotFound
	case errors.Is(err, taskdata.ErrConflict):
		code = connect.CodeAlreadyExists
	case errors.Is(err, taskdata.ErrExpired):
		code = connect.CodeDeadlineExceeded
	case errors.Is(err, taskdata.ErrCapacity):
		code = connect.CodeResourceExhausted
	case errors.Is(err, taskdata.ErrHashMismatch):
		code = connect.CodeDataLoss
	case errors.Is(err, taskdata.ErrRangeInvalid):
		code = connect.CodeOutOfRange
	case errors.Is(err, taskdata.ErrServiceKeyUnavailable):
		code = connect.CodeUnavailable
	case errors.Is(err, taskdata.ErrAuthorityUnavailable):
		code = connect.CodeUnavailable
	case errors.Is(err, taskdata.ErrAttemptStale), errors.Is(err, taskdata.ErrReceiptDispatchMismatch):
		code = connect.CodeFailedPrecondition
	case errors.Is(err, taskdata.ErrNotReady):
		// Retryable against the same Builder; the message keeps the NEXUS_DATA_NOT_READY prefix.
		code = connect.CodeUnavailable
	default:
		code = connect.CodeInternal
	}
	return connect.NewError(code, err)
}
