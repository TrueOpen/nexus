// Real node-transport implementation of Client. Three transports:
//
//   - QueryTask     : task.v1.Query/Task over connectrpc gRPC (h2c).
//   - BroadcastTx   : cosmos.tx.v1beta1.Service/BroadcastTx over the same
//     gRPC endpoint (cfg.Chain.GRPCAddr).
//   - Events        : task.v1.TaskEventService streams plus height polling.
//
// BroadcastTx sends already-signed bytes through the node gRPC tx service.
// Offline tolerance: New() never dials; Start() launches the event loop in a
// goroutine that retries with backoff. A down node must NOT block or fail Start.
package chaincli

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	ethsecp256k1 "github.com/TrueOpen/nexus/gen/cosmosevm/crypto/v1/ethsecp256k1"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/dispatch"
	"golang.org/x/net/http2"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	authv1beta1 "cosmossdk.io/api/cosmos/auth/v1beta1"
	cmtv1beta1 "cosmossdk.io/api/cosmos/base/tendermint/v1beta1"
	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/hub/v1/hubv1connect"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/task/v1/taskv1connect"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/types"
)

type client struct {
	log *slog.Logger
	cfg config.ChainConfig

	// gRPC query/broadcast path (connectrpc over h2c).
	taskQuery   taskv1connect.QueryClient
	hubQuery    hubv1connect.QueryClient
	auth        authQueryClient // cosmos.auth.v1beta1.Query (account_number/sequence)
	tx          txServiceClient // cosmos.tx.v1beta1.Service (BroadcastTx)
	latestBlock latestBlockClient
	cometInfo   cometInfoClient
	nodeConfig  nodeConfigClient // cosmos.base.node.v1beta1.Service (minimum-gas-prices)
	gasPrice    minGasPriceCache

	taskEvents  taskv1connect.TaskEventServiceClient
	hubEvents   hubv1connect.HubEventServiceClient
	cursorStore eventCursorStore
	// poolEpochs is created on first use, after the options set the store.
	poolEpochsOnce sync.Once
	poolEpochs     *poolEpochTable

	events    chan ChainEvent
	observers []func(ChainEvent)

	sessionMu            sync.Mutex
	sessions             map[string]*sessionSubscription
	started              bool
	heightEventsInterval time.Duration
	heightCancel         context.CancelFunc
	protocolEvents       bool
	protocolCancel       context.CancelFunc
	roleOperator         string
	roleCancel           context.CancelFunc
	sessionObserver      SessionStreamObserver

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// New returns the REAL chain client. It does NOT dial the node — construction
// always succeeds so the service can boot offline. The node is contacted lazily
// (per QueryTask/BroadcastTx call) and by the background event loop started in
// Start(), which retries with capped backoff when the node is unreachable.
func New(log *slog.Logger, cfg config.ChainConfig, options ...Option) Client {
	grpcBase := grpcBaseURL(cfg.GRPCAddr)
	// http:// uses h2c (plaintext HTTP/2 prior-knowledge, node's default plaintext gRPC port);
	// https:// uses TLS verified against the system CA roots (write
	// https once the node port has TLS enabled).
	h2cTransport := nodeTransport(cfg, grpcBase)
	grpcHTTP := &http.Client{Transport: h2cTransport, Timeout: 15 * time.Second}

	tq := taskv1connect.NewQueryClient(grpcHTTP, grpcBase, connect.WithGRPC())
	hq := hubv1connect.NewQueryClient(grpcHTTP, grpcBase, connect.WithGRPC())
	a := newCosmosAuthClient(grpcHTTP, grpcBase, connect.WithGRPC())
	tx := newCosmosTxClient(grpcHTTP, grpcBase, connect.WithGRPC())
	latestBlock := newCosmosLatestBlockClient(grpcHTTP, grpcBase, connect.WithGRPC())
	cometInfo := newCosmosCometInfoClient(grpcHTTP, grpcBase, connect.WithGRPC())
	nodeConfig := newCosmosNodeConfigClient(grpcHTTP, grpcBase, connect.WithGRPC())

	// Event streams are long-lived connections: no client Timeout; the lifetime is controlled by ctx.
	streamHTTP := &http.Client{Transport: h2cTransport}
	taskEvents := taskv1connect.NewTaskEventServiceClient(streamHTTP, grpcBase, connect.WithGRPC())
	// Non-Task protocol events (BuilderSet rotation etc.) go through hub.v1.HubEventService.
	hubEvents := hubv1connect.NewHubEventServiceClient(streamHTTP, grpcBase, connect.WithGRPC())

	c := &client{
		log:         log,
		cfg:         cfg,
		taskQuery:   tq,
		hubQuery:    hq,
		auth:        a,
		tx:          tx,
		latestBlock: latestBlock,
		cometInfo:   cometInfo,
		nodeConfig:  nodeConfig,
		taskEvents:  taskEvents,
		hubEvents:   hubEvents,
		events:      make(chan ChainEvent, 256),
		sessions:    make(map[string]*sessionSubscription),
		stopCh:      make(chan struct{}),
	}
	for _, option := range options {
		if option != nil {
			option(c)
		}
	}
	return c
}

func (c *client) Start(_ context.Context) error {
	c.log.Info("chaincli started (real transport)",
		"grpc", configuredLabel(c.cfg.GRPCAddr),
		"chain_id", configuredLabel(c.cfg.ChainID))
	c.sessionMu.Lock()
	if !c.started {
		c.started = true
		for sessionID, session := range c.sessions {
			c.startTaskSessionLocked(sessionID, session)
		}
		c.startHeightEventsLocked()
		c.startProtocolEventsLocked()
		c.startRoleEventsLocked()
	}
	c.sessionMu.Unlock()
	return nil
}

func (c *client) Stop(_ context.Context) error {
	stopped := false
	c.stopOnce.Do(func() {
		close(c.stopCh)
		c.sessionMu.Lock()
		c.started = false
		for _, session := range c.sessions {
			if session.cancel != nil {
				session.cancel()
				session.cancel = nil
			}
		}
		if c.heightCancel != nil {
			c.heightCancel()
			c.heightCancel = nil
		}
		if c.protocolCancel != nil {
			c.protocolCancel()
			c.protocolCancel = nil
		}
		if c.roleCancel != nil {
			c.roleCancel()
			c.roleCancel = nil
		}
		c.sessionMu.Unlock()
		stopped = true
	})
	if stopped {
		c.wg.Wait()
		close(c.events)
	}
	return nil
}

func (c *client) Events() <-chan ChainEvent { return c.events }

// QueryBuilderSetAtHeight fetches the authoritative BuilderSet at the given height
// via the height selector.
//
// Why only the height branch is exposed: term is the *result* of the query, not an
// input. The current Node BuilderState no longer publishes active_term, so the caller
// has no trusted term to fill in; the only correct way to ask "which term is it now"
// is "which one is at this height". The term and builder_set_id branches belong to
// historical replay and are not exposed on the startup/admission path.
func (c *client) QueryBuilderSetAtHeight(ctx context.Context, height uint64) (BuilderSet, error) {
	if height == 0 {
		return BuilderSet{}, fmt.Errorf("query builder set: height must be greater than zero")
	}
	resp, err := c.hubQuery.BuilderSet(ctx, connect.NewRequest(&hubv1.QueryBuilderSetRequest{
		Selector: &hubv1.QueryBuilderSetRequest_Height{Height: height},
	}))
	if err != nil {
		return BuilderSet{}, applicationQueryError("builder set", err)
	}
	set := resp.Msg.GetSet()
	if set == nil || set.GetBuilderSetVersion() == 0 {
		return BuilderSet{}, ErrNotFound
	}
	// body_status must be checked first: wire requires that when PRUNED, active_builders
	// is empty but active_builder_count is retained, and "an empty array must not be
	// interpreted as an empty BuilderSet". Parsing members before checking the status
	// would already have read a pruned body as an empty set.
	switch set.GetBodyStatus() {
	case sharedv1.StoredBodyStatus_STORED_BODY_STATUS_ACTIVE:
	case sharedv1.StoredBodyStatus_STORED_BODY_STATUS_PRUNED:
		return BuilderSet{}, fmt.Errorf(
			"query builder set: version %d member body is PRUNED at height %d (active_builder_count %d retained); the authoritative membership is unavailable",
			set.GetBuilderSetVersion(), height, set.GetActiveBuilderCount())
	default:
		return BuilderSet{}, fmt.Errorf("query builder set: version %d has invalid body_status %s",
			set.GetBuilderSetVersion(), set.GetBodyStatus())
	}
	// The commitment is a raw Hash32: a wrong length is not a commitment, do not hex it
	// and treat it as real. The set hash is not recomputed here: the view does not
	// publish builder_set_members_hash, so any local recomputation would just be a
	// different formula and the comparison would fail deterministically. The
	// shape-checked on-chain hash is authoritative.
	rawSetHash := set.GetBuilderSetHash()
	if len(rawSetHash) != 32 {
		return BuilderSet{}, fmt.Errorf("query builder set: version %d builder_set_hash is %d bytes, want 32",
			set.GetBuilderSetVersion(), len(rawSetHash))
	}
	addresses, err := parseCanonicalMemberList("builder set", set.GetActiveBuilders())
	if err != nil {
		return BuilderSet{}, err
	}
	if len(addresses) == 0 {
		return BuilderSet{}, fmt.Errorf("query builder set: version %d has no members", set.GetBuilderSetVersion())
	}
	if uint64(len(addresses)) != uint64(set.GetActiveBuilderCount()) {
		return BuilderSet{}, fmt.Errorf("query builder set: version %d returned %d members but active_builder_count is %d",
			set.GetBuilderSetVersion(), len(addresses), set.GetActiveBuilderCount())
	}
	members := make([]types.BuilderRef, len(addresses))
	for i, address := range addresses {
		members[i] = types.BuilderRef{Address: address, Rank: i + 1}
	}
	// The endpoint is not on BuilderSetViewV1 (field 6 carries only Address), so the
	// on-chain descriptor must be queried per member. A single member's resolve
	// failure only degrades its endpoint; membership and rank stay intact. Rank is a
	// consensus fact and must not be reordered because one peer's descriptor is missing.
	for i := range members {
		endpoint, version, resolveErr := c.resolveBuilderEndpoint(ctx, members[i].Address)
		if resolveErr != nil {
			if c.log != nil {
				c.log.Warn("chaincli: builder endpoint resolution failed",
					"builder", members[i].Address, "descriptor_version", version,
					"err", redactSensitiveText(resolveErr.Error()))
			}
			continue
		}
		members[i].Endpoint = endpoint
	}
	updatedHeight, err := uint64ToInt64("builder set effective height", set.GetEffectiveHeight())
	if err != nil {
		return BuilderSet{}, err
	}
	return BuilderSet{
		Epoch: set.GetBuilderSetVersion(), BuilderSetID: set.GetBuilderSetId(),
		Members: members, SetHash: hex.EncodeToString(rawSetHash),
		ActiveBuilderCount: set.GetActiveBuilderCount(),
		BodyStatus:         enumShortName("STORED_BODY_STATUS_", set.GetBodyStatus()),
		UpdatedHeight:      updatedHeight,
	}, nil
}

// QueryTaskBuilders reads the task's frozen Task Builder selection (task.v1.Query/TaskBuilders). The old hub.v1.Query/StageBuilderSelection does
// not exist on chain; settlement submission rights rotate in
// selected_task_builders order, and this is the only read path.
func (c *client) QueryTaskBuilders(ctx context.Context, key TaskKey) (TaskBuilderSelectionState, error) {
	if err := key.Validate(); err != nil {
		return TaskBuilderSelectionState{}, err
	}
	return c.QueryTaskBuildersByID(ctx, key.TaskID)
}

// QueryTaskBuildersByID reads the task's frozen Task Builder selection by task_id without
// requiring a local session_id.
func (c *client) QueryTaskBuildersByID(ctx context.Context, taskIDHex string) (TaskBuilderSelectionState, error) {
	taskID, err := nodecontract.Hash32Bytes("task_id", taskIDHex)
	if err != nil {
		return TaskBuilderSelectionState{}, fmt.Errorf("query task builders task=%q: %w", taskIDHex, err)
	}
	resp, err := c.taskQuery.TaskBuilders(ctx, connect.NewRequest(&taskv1.QueryTaskBuildersRequest{TaskId: taskID}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return TaskBuilderSelectionState{}, ErrNotFound
		}
		return TaskBuilderSelectionState{}, applicationQueryError("task builders", err)
	}
	selection := resp.Msg.GetSelection()
	if selection == nil || len(selection.GetTaskId()) == 0 {
		return TaskBuilderSelectionState{}, ErrNotFound
	}
	if hex.EncodeToString(selection.GetTaskId()) != taskIDHex {
		return TaskBuilderSelectionState{}, fmt.Errorf("query task builders: response task_id does not match request")
	}
	builders := make([]string, 0, len(selection.GetSelectedTaskBuilders()))
	seen := make(map[string]struct{}, len(selection.GetSelectedTaskBuilders()))
	for _, builder := range selection.GetSelectedTaskBuilders() {
		if builder == "" || strings.TrimSpace(builder) != builder {
			return TaskBuilderSelectionState{}, fmt.Errorf("query task builders: selected_task_builders contains an invalid address")
		}
		if _, dup := seen[builder]; dup {
			return TaskBuilderSelectionState{}, fmt.Errorf("query task builders: selected_task_builders contains duplicate %q", builder)
		}
		seen[builder] = struct{}{}
		builders = append(builders, builder)
	}
	return TaskBuilderSelectionState{
		TaskID:           taskIDHex,
		SelectedBuilders: builders,
		SelectedCount:    selection.GetSelectedTaskBuilderCount(),
		CreatedHeight:    selection.GetCreatedHeight(),
		BodyStatus:       enumShortName("STORED_BODY_STATUS_", selection.GetBodyStatus()),
	}, nil
}

// QuerySettlementBuilderGraceBlocks reads the Hub parameter builder.settlement_builder_grace_blocks:
// after the reveal deadline, rank i has exclusive rights in (reveal+(i-1)·g, reveal+i·g];
// only after all windows pass may anyone submit.
func (c *client) QuerySettlementBuilderGraceBlocks(ctx context.Context) (uint64, error) {
	resp, err := c.hubQuery.Params(ctx, connect.NewRequest(&hubv1.QueryHubParamsRequest{}))
	if err != nil {
		return 0, applicationQueryError("hub params", err)
	}
	grace := resp.Msg.GetParams().GetBuilder().GetSettlementBuilderGraceBlocks()
	if grace == 0 {
		return 0, fmt.Errorf("query hub params: settlement_builder_grace_blocks is zero")
	}
	return grace, nil
}

// defaultEpochLengthBlocks is the Hub's epoch length when epoch.epoch_length_blocks is zero
// (node x/hub/keeper/epoch_runtime.go normalizedEpochLengthBlocks, types.DefaultEpochLengthBlocks).
const defaultEpochLengthBlocks uint64 = 60_480

// QueryEpochLengthBlocks reads the Hub's epoch length, zero read as the Hub's default.
func (c *client) QueryEpochLengthBlocks(ctx context.Context) (uint64, error) {
	resp, err := c.hubQuery.Params(ctx, connect.NewRequest(&hubv1.QueryHubParamsRequest{}))
	if err != nil {
		return 0, applicationQueryError("hub params", err)
	}
	if length := resp.Msg.GetParams().GetEpoch().GetEpochLengthBlocks(); length != 0 {
		return length, nil
	}
	return defaultEpochLengthBlocks, nil
}

// QueryServiceMaterialExpiryBlocks reads the Hub parameter service.max_service_material_expiry_blocks.
// 0 is treated as unconfigured.
func (c *client) QueryServiceMaterialExpiryBlocks(ctx context.Context) (uint64, error) {
	resp, err := c.hubQuery.Params(ctx, connect.NewRequest(&hubv1.QueryHubParamsRequest{}))
	if err != nil {
		return 0, applicationQueryError("hub params", err)
	}
	blocks := resp.Msg.GetParams().GetService().GetMaxServiceMaterialExpiryBlocks()
	if blocks == 0 {
		return 0, fmt.Errorf("query hub params: service.max_service_material_expiry_blocks is zero")
	}
	return blocks, nil
}

// QueryEvidenceCleanup reads whether the chain has started compacting a task's evidence
// (task.v1.Query/EvidenceCleanup). A task the chain does not know returns ErrNotFound.
func (c *client) QueryEvidenceCleanup(ctx context.Context, taskID string) (EvidenceCleanupStatus, error) {
	id, err := nodecontract.Hash32Bytes("task_id", taskID)
	if err != nil {
		return "", fmt.Errorf("query evidence cleanup task=%q: %w", taskID, err)
	}
	resp, err := c.taskQuery.EvidenceCleanup(ctx, connect.NewRequest(&taskv1.QueryEvidenceCleanupRequest{TaskId: id}))
	if err != nil {
		return "", applicationQueryError("evidence cleanup", err)
	}
	cleanup := resp.Msg.GetCleanup()
	if cleanup == nil || !bytes.Equal(cleanup.GetTaskId(), id) {
		return "", fmt.Errorf("query evidence cleanup: response task does not match request")
	}
	switch cleanup.GetStatus() {
	case taskv1.TaskCleanupStatus_TASK_CLEANUP_STATUS_NOT_SCHEDULED:
		return EvidenceCleanupNotScheduled, nil
	case taskv1.TaskCleanupStatus_TASK_CLEANUP_STATUS_RUNNING:
		return EvidenceCleanupRunning, nil
	case taskv1.TaskCleanupStatus_TASK_CLEANUP_STATUS_COMPACTED:
		return EvidenceCleanupCompacted, nil
	default:
		return "", fmt.Errorf("query evidence cleanup: unknown status %s", cleanup.GetStatus())
	}
}

// QueryTaskMaxVerifyRound reads challenge.max_verify_round from the parameter version the task
// bound when it was accepted (task.v1.Query/TaskFrozenParams): the highest verification round
// this task may reach, so a challenge round can open only while max_closed_round is below it.
// Current parameters can differ from the task's and are never substituted. A task the chain no
// longer keeps (compacted or unknown) returns ErrNotFound.
func (c *client) QueryTaskMaxVerifyRound(ctx context.Context, taskID string) (uint32, error) {
	id, err := nodecontract.Hash32Bytes("task_id", taskID)
	if err != nil {
		return 0, fmt.Errorf("query task frozen params task=%q: %w", taskID, err)
	}
	resp, err := c.taskQuery.TaskFrozenParams(ctx, connect.NewRequest(&taskv1.QueryTaskFrozenParamsRequest{TaskId: id}))
	if err != nil {
		return 0, applicationQueryError("task frozen params", err)
	}
	limit := resp.Msg.GetParams().GetChallenge().GetMaxVerifyRound()
	if limit == 0 {
		return 0, fmt.Errorf("query task frozen params: challenge.max_verify_round is zero")
	}
	return limit, nil
}

// QueryOutputStreamLimits reads task params evidence.max_output_mmr_leaves and
// evidence.min_output_stream_frame_bytes: the limits every Nexus and Worker apply to an output
// stream. Both are genesis-only, so one read at startup stays valid for the life of the chain.
// Zero is refused for either: no stream could satisfy it.
func (c *client) QueryOutputStreamLimits(ctx context.Context) (OutputStreamLimits, error) {
	resp, err := c.taskQuery.Params(ctx, connect.NewRequest(&taskv1.QueryTaskParamsRequest{}))
	if err != nil {
		return OutputStreamLimits{}, applicationQueryError("task params", err)
	}
	evidence := resp.Msg.GetParams().GetEvidence()
	limits := OutputStreamLimits{
		MaxOutputMMRLeaves:        evidence.GetMaxOutputMmrLeaves(),
		MinFrameBytes:             uint64(evidence.GetMinOutputStreamFrameBytes()),
		GenerationMaxOutputTokens: uint64(resp.Msg.GetParams().GetGeneration().GetMaxOutputTokens()),
	}
	switch {
	case limits.MaxOutputMMRLeaves == 0:
		return OutputStreamLimits{}, fmt.Errorf("query task params: evidence.max_output_mmr_leaves is zero")
	case limits.MinFrameBytes == 0:
		return OutputStreamLimits{}, fmt.Errorf("query task params: evidence.min_output_stream_frame_bytes is zero")
	}
	return limits, nil
}

// QueryAudioDurationToleranceBps reads VerificationParamsV1.audio_duration_header_tolerance_bps
// (protobuf field number 126, clamped to 10..2000 bps per C6/D5). Supports both regenerated
// proto descriptors containing field 126 and pre-merge descriptors via unknown-field varint scan.
func (c *client) QueryAudioDurationToleranceBps(ctx context.Context) (uint64, error) {
	resp, err := c.taskQuery.Params(ctx, connect.NewRequest(&taskv1.QueryTaskParamsRequest{}))
	if err != nil {
		return 0, applicationQueryError("task params", err)
	}
	verif := resp.Msg.GetParams().GetVerification()
	val := extractVerificationParam126(verif)
	if val == 0 {
		return dispatch.RecommendedAudioDurationToleranceBps, nil
	}
	return dispatch.ClampAudioDurationToleranceBps(val), nil
}

func extractVerificationParam126(verif *taskv1.VerificationParamsV1) uint64 {
	if verif == nil {
		return 0
	}
	mr := verif.ProtoReflect()
	if fd := mr.Descriptor().Fields().ByNumber(protoreflect.FieldNumber(126)); fd != nil {
		v := mr.Get(fd)
		switch fd.Kind() {
		case protoreflect.Uint32Kind, protoreflect.Uint64Kind:
			return v.Uint()
		case protoreflect.Int32Kind, protoreflect.Int64Kind:
			if v.Int() > 0 {
				return uint64(v.Int())
			}
		}
	}
	raw := mr.GetUnknown()
	var last uint64
	for len(raw) > 0 {
		num, typ, n := protowire.ConsumeTag(raw)
		if n < 0 {
			break
		}
		raw = raw[n:]
		if num == 126 && typ == protowire.VarintType {
			v, vn := protowire.ConsumeVarint(raw)
			if vn < 0 {
				break
			}
			last = v
			raw = raw[vn:]
			continue
		}
		skip := protowire.ConsumeFieldValue(num, typ, raw)
		if skip < 0 {
			break
		}
		raw = raw[skip:]
	}
	return last
}

// QueryInferReceipt reads the output_hash and infer_receipt_hash of the task's accepted
// InferReceipt. A task without an accepted receipt returns ErrNotFound.
func (c *client) QueryInferReceipt(ctx context.Context, taskID string) (AcceptedInferReceipt, error) {
	id, err := nodecontract.Hash32Bytes("task_id", taskID)
	if err != nil {
		return AcceptedInferReceipt{}, fmt.Errorf("query infer receipt task=%q: %w", taskID, err)
	}
	resp, err := c.taskQuery.InferReceipt(ctx, connect.NewRequest(&taskv1.QueryInferReceiptRequest{TaskId: id}))
	if err != nil {
		return AcceptedInferReceipt{}, applicationQueryError("infer receipt", err)
	}
	receipt := resp.Msg.GetReceipt()
	if receipt == nil || !bytes.Equal(receipt.GetTaskId(), id) {
		return AcceptedInferReceipt{}, fmt.Errorf("query infer receipt: response task does not match request")
	}
	if len(receipt.GetOutputHash()) != 32 || len(receipt.GetInferReceiptHash()) != 32 {
		return AcceptedInferReceipt{}, fmt.Errorf("query infer receipt: output_hash and infer_receipt_hash must be 32 bytes")
	}
	return AcceptedInferReceipt{
		OutputHash:       bytes.Clone(receipt.GetOutputHash()),
		InferReceiptHash: bytes.Clone(receipt.GetInferReceiptHash()),
	}, nil
}

// QueryVerifyCommit reads the commit the chain accepted from one Verifier in one round
// (task.v1.Query/VerifyCommit). A Verifier without an accepted commit returns ErrNotFound.
func (c *client) QueryVerifyCommit(ctx context.Context, taskID string, verifyRound uint32, verifier string) (AcceptedVerifyCommit, error) {
	id, err := verifierItemKey("verify commit", taskID, verifyRound, verifier)
	if err != nil {
		return AcceptedVerifyCommit{}, err
	}
	resp, err := c.taskQuery.VerifyCommit(ctx, connect.NewRequest(&taskv1.QueryVerifyCommitRequest{
		TaskId: id, VerifyRound: verifyRound, VerifierOperatorAddress: verifier,
	}))
	if err != nil {
		return AcceptedVerifyCommit{}, verifyRoundQueryError("verify commit", verifyRound, err)
	}
	commit := resp.Msg.GetCommit()
	if commit == nil || !bytes.Equal(commit.GetTaskId(), id) || commit.GetVerifyRound() != verifyRound ||
		commit.GetVerifierOperatorAddress() != verifier {
		return AcceptedVerifyCommit{}, fmt.Errorf("query verify commit: response does not match request")
	}
	if len(commit.GetCommitHash()) != 32 {
		return AcceptedVerifyCommit{}, fmt.Errorf("query verify commit: commit_hash must be 32 bytes")
	}
	return AcceptedVerifyCommit{
		CommitHash:      bytes.Clone(commit.GetCommitHash()),
		SignatureDigest: bytes.Clone(commit.GetSignatureDigest()),
		CommitHeight:    commit.GetCommitHeight(),
	}, nil
}

// QueryResultReceipt reads the result receipt the chain accepted from one Verifier in one round
// (task.v1.Query/ResultReceipt). A Verifier without an accepted receipt returns ErrNotFound.
func (c *client) QueryResultReceipt(ctx context.Context, taskID string, verifyRound uint32, verifier string) (AcceptedResultReceipt, error) {
	id, err := verifierItemKey("result receipt", taskID, verifyRound, verifier)
	if err != nil {
		return AcceptedResultReceipt{}, err
	}
	resp, err := c.taskQuery.ResultReceipt(ctx, connect.NewRequest(&taskv1.QueryResultReceiptRequest{
		TaskId: id, VerifyRound: verifyRound, VerifierOperatorAddress: verifier,
	}))
	if err != nil {
		return AcceptedResultReceipt{}, verifyRoundQueryError("result receipt", verifyRound, err)
	}
	receipt := resp.Msg.GetReceipt()
	if receipt == nil || !bytes.Equal(receipt.GetTaskId(), id) || receipt.GetVerifyRound() != verifyRound ||
		receipt.GetVerifierOperatorAddress() != verifier {
		return AcceptedResultReceipt{}, fmt.Errorf("query result receipt: response does not match request")
	}
	if len(receipt.GetResultReceiptSigningDigest()) != 32 {
		return AcceptedResultReceipt{}, fmt.Errorf("query result receipt: result_receipt_signing_digest must be 32 bytes")
	}
	return AcceptedResultReceipt{
		SigningDigest:   bytes.Clone(receipt.GetResultReceiptSigningDigest()),
		SignatureDigest: bytes.Clone(receipt.GetSignatureDigest()),
		AcceptedHeight:  receipt.GetAcceptedHeight(),
	}, nil
}

func verifierItemKey(kind, taskID string, verifyRound uint32, verifier string) ([]byte, error) {
	id, err := nodecontract.Hash32Bytes("task_id", taskID)
	if err != nil {
		return nil, fmt.Errorf("query %s task=%q: %w", kind, taskID, err)
	}
	if verifyRound == 0 || verifier == "" {
		return nil, fmt.Errorf("query %s: verify_round and verifier are required", kind)
	}
	return id, nil
}

// QueryTaskStage reads task.v1.Query/TaskStage. A task the chain does not know returns ErrNotFound.
func (c *client) QueryTaskStage(ctx context.Context, taskID string) (TaskStage, error) {
	id, err := nodecontract.Hash32Bytes("task_id", taskID)
	if err != nil {
		return TaskStage{}, fmt.Errorf("query task stage task=%q: %w", taskID, err)
	}
	resp, err := c.taskQuery.TaskStage(ctx, connect.NewRequest(&taskv1.QueryTaskStageRequest{TaskId: id}))
	if err != nil {
		return TaskStage{}, applicationQueryError("task stage", err)
	}
	stage := resp.Msg.GetStage()
	if stage == nil || !bytes.Equal(stage.GetTaskId(), id) {
		return TaskStage{}, fmt.Errorf("query task stage: response task does not match request")
	}
	result := TaskStage{
		TaskPhase:        enumShortName("TASK_PHASE_", stage.GetTaskPhase()),
		SettlementStatus: settlementStatusName(stage.GetSettlementStatus()),
		FinalityStatus:   finalityStatusName(stage.GetFinalityStatus()),
	}
	if kind := stage.GetNextDeadlineKind(); kind != taskv1.DeadlineKindV1_DEADLINE_KIND_V1_UNSPECIFIED {
		result.NextDeadlineKind = enumShortName("DEADLINE_KIND_V1_", kind)
		result.NextDeadlineHeight = stage.GetNextDeadlineHeight()
	}
	return result, nil
}

// QueryVerifierCandidateWindow reads the header of one round's verifier candidate window
// (task.v1.Query/VerifierCandidateWindow). A window the chain does not have returns ErrNotFound.
// The member list in the response is not used.
func (c *client) QueryVerifierCandidateWindow(ctx context.Context, taskID string, verifyRound uint32) (VerifierWindow, error) {
	id, err := nodecontract.Hash32Bytes("task_id", taskID)
	if err != nil || verifyRound == 0 {
		return VerifierWindow{}, fmt.Errorf("query verifier window task=%q round=%d: task_id and verify_round are required", taskID, verifyRound)
	}
	resp, err := c.taskQuery.VerifierCandidateWindow(ctx, connect.NewRequest(&taskv1.QueryVerifierCandidateWindowRequest{
		TaskId: id, VerifyRound: verifyRound,
	}))
	if err != nil {
		return VerifierWindow{}, verifierWindowQueryError(err)
	}
	window := resp.Msg.GetWindow()
	if window == nil || len(window.GetTaskId()) == 0 {
		return VerifierWindow{}, ErrNotFound
	}
	if !bytes.Equal(window.GetTaskId(), id) || window.GetVerifyRound() != verifyRound {
		return VerifierWindow{}, fmt.Errorf("query verifier window: response key does not match request")
	}
	ready := window.GetStatus() == taskv1.VerifierCandidateWindowStatusV1_VERIFIER_CANDIDATE_WINDOW_STATUS_V1_READY
	return VerifierWindow{
		WindowRandomnessHeight:     window.GetWindowRandomnessHeight(),
		BuilderProposalCloseHeight: window.GetBuilderProposalCloseHeight(),
		HandraiseCloseHeight:       window.GetHandraiseCloseHeight(),
		GeneratedHeight:            window.GetGeneratedHeight(),
		Ready:                      ready,
		AnchorOnly:                 ready && window.GetWindowSize() == 0,
	}, nil
}

func (c *client) QueryProfile(ctx context.Context, modelID string, profileVersion uint32) (ProfileState, error) {
	rawModelID, err := nodecontract.Hash32Bytes("model_id", modelID)
	if err != nil || profileVersion == 0 {
		return ProfileState{}, fmt.Errorf("query profile: model_id and profile_version are required and canonical")
	}
	resp, err := c.hubQuery.Profile(ctx, connect.NewRequest(&hubv1.QueryProfileRequest{
		ModelId: rawModelID, ProfileVersion: profileVersion,
	}))
	if err != nil {
		return ProfileState{}, applicationQueryError("profile", err)
	}
	profile := resp.Msg.GetProfile()
	if profile == nil || len(profile.GetModelId()) == 0 {
		return ProfileState{}, ErrNotFound
	}
	if !bytes.Equal(profile.GetModelId(), rawModelID) || profile.GetProfileVersion() != profileVersion {
		return ProfileState{}, fmt.Errorf("query profile: response key does not match request")
	}
	state := ProfileState{
		ModelID: modelID, ProfileVersion: profile.GetProfileVersion(), Status: profile.GetStatus().String(),
		ChallengeOpenWindowBlocks: profile.GetChallengeOpenWindowBlocks(),
		EvidenceSchemaHash:        hex.EncodeToString(profile.GetVerificationProfile().GetEvidenceSchemaHash()),
		VerifyRatioBps:            profile.GetPricingProfile().GetVerifyRatioBps(),
		ResourceTier:              profile.GetResourceTier(),
		RuntimeClass:              profile.GetRuntimeClass(),
		ManifestURI:               profile.GetManifestUri(),
		ManifestHash:              hex.EncodeToString(profile.GetManifestHash()),
		TaskTypes:                 append([]sharedv1.TaskType(nil), profile.GetTaskTypes()...),
	}
	for _, req := range profile.GetVerificationProfile().GetEvidenceSchema().GetRequiredInferEvidence() {
		if req.GetEvidenceKind() == sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING {
			state.AnchorCommitmentSchemaVersion = req.GetCommitmentSchemaVersion()
			state.AnchorMaxEncodedSizeBytes = req.GetMaxEncodedSizeBytes()
			if len(req.GetRegistrationHash()) > 0 {
				state.AnchorRegistrationHash = hex.EncodeToString(req.GetRegistrationHash())
			}
			break
		}
	}
	return state, nil
}

func (c *client) QueryBuilder(ctx context.Context, address string) (BuilderState, error) {
	resp, err := c.hubQuery.Builder(ctx, connect.NewRequest(&hubv1.QueryBuilderRequest{BuilderAddress: address}))
	if err != nil {
		return BuilderState{}, applicationQueryError("builder", err)
	}
	b := resp.Msg.GetBuilder()
	if b == nil || b.GetBuilderAddress() == "" {
		return BuilderState{}, ErrNotFound
	}
	return BuilderState{
		Address: b.GetBuilderAddress(), CurrentServiceAddress: b.GetCurrentServiceAddress(),
		ServiceKeyStatus:          enumShortName("SERVICE_KEY_STATUS_", b.GetCurrentServiceKeyStatus()),
		ServiceAuthorizationNonce: b.GetServiceAuthorizationNonce(),
		RegisteredHeight:          b.GetRegisteredHeight(), CurrentDescriptorVersion: b.GetCurrentDescriptorVersion(),
	}, nil
}

func (c *client) QueryCurrentServiceKey(ctx context.Context, participantType, operatorAddress string) (ServiceKeyState, error) {
	domain, err := parseParticipantType(participantType)
	if err != nil {
		return ServiceKeyState{}, fmt.Errorf("query current service key: %w", err)
	}
	resp, err := c.hubQuery.CurrentServiceKey(ctx, connect.NewRequest(&hubv1.QueryCurrentServiceKeyRequest{
		ParticipantType: domain, OperatorAddress: operatorAddress,
	}))
	if err != nil {
		return ServiceKeyState{}, applicationQueryError("current service key", err)
	}
	b := resp.Msg.GetBinding()
	if b == nil || b.GetOperatorAddress() == "" {
		return ServiceKeyState{}, ErrNotFound
	}
	// The current wire replaced the binding with CurrentServiceKeyViewV1: service_pubkey
	// is bytes, authorization_nonce was renamed service_authorization_nonce, the status
	// became a oneof selected by participant_type, and updated_height was removed from the wire.
	state := ServiceKeyState{
		ParticipantType: enumShortName("PARTICIPANT_TYPE_", b.GetParticipantType()),
		OperatorAddress: b.GetOperatorAddress(), ServiceAddress: b.GetServiceAddress(),
		ServicePubKey:      hex.EncodeToString(b.GetServicePubkey()),
		AuthorizationNonce: b.GetServiceAuthorizationNonce(),
		Status:             currentServiceKeyStatus(b),
	}
	if revoked := b.RevokedHeight; revoked != nil {
		if *revoked == 0 || state.Status != "REVOKED" {
			return ServiceKeyState{}, fmt.Errorf("query current service key: revoked_height %d on a %s binding: %w", *revoked, state.Status, ErrMalformedBinding)
		}
		state.RevokedHeight = *revoked
	}
	if pending := b.GetPendingRotation(); pending != nil {
		if pending.GetParticipantType() != b.GetParticipantType() || pending.GetOperatorAddress() != b.GetOperatorAddress() ||
			pending.GetCurrentServiceAuthorizationNonce() != b.GetServiceAuthorizationNonce() ||
			pending.GetNextServiceAuthorizationNonce() <= b.GetServiceAuthorizationNonce() {
			return ServiceKeyState{}, fmt.Errorf("query current service key: pending rotation does not match the current binding: %w", ErrMalformedBinding)
		}
		if len(pending.GetNewServicePubkey()) != 33 {
			return ServiceKeyState{}, fmt.Errorf("query current service key: pending rotation new_service_pubkey is %d bytes, want 33: %w",
				len(pending.GetNewServicePubkey()), ErrMalformedBinding)
		}
		// The next key activates at a later epoch start than the registration.
		if pending.GetEffectiveHeight() <= pending.GetRegisteredHeight() {
			return ServiceKeyState{}, fmt.Errorf("query current service key: pending rotation effective height %d is not after its registration %d: %w",
				pending.GetEffectiveHeight(), pending.GetRegisteredHeight(), ErrMalformedBinding)
		}
		state.PendingRotation = &PendingServiceKeyRotation{
			NextServicePubKey:      hex.EncodeToString(pending.GetNewServicePubkey()),
			NextAuthorizationNonce: pending.GetNextServiceAuthorizationNonce(),
			RegisteredHeight:       pending.GetRegisteredHeight(),
			EffectiveHeight:        pending.GetEffectiveHeight(),
		}
	}
	previous, err := previousServiceKey(b)
	if err != nil {
		return ServiceKeyState{}, fmt.Errorf("query current service key: %w: %w", err, ErrMalformedBinding)
	}
	state.Previous = previous
	return state, nil
}

// previousServiceKey reads the retained previous generation of a binding: its three fields are
// present together, the key is 33 bytes and differs from the current one, the nonce is positive
// and older than the current one, and the retirement height is positive.
func previousServiceKey(b *hubv1.CurrentServiceKeyViewV1) (*PreviousServiceKey, error) {
	pub, nonce, retired := b.PreviousServicePubkey, b.PreviousServiceAuthorizationNonce, b.PreviousRetiredHeight
	if pub == nil && nonce == nil && retired == nil {
		return nil, nil
	}
	switch {
	case pub == nil || nonce == nil || retired == nil:
		return nil, fmt.Errorf("previous service key fields are not present together")
	case len(pub) != 33 || bytes.Equal(pub, b.GetServicePubkey()):
		return nil, fmt.Errorf("previous_service_pubkey must be a 33-byte key other than the current one")
	case *nonce == 0 || *nonce >= b.GetServiceAuthorizationNonce():
		return nil, fmt.Errorf("previous_service_authorization_nonce %d is not below the current %d", *nonce, b.GetServiceAuthorizationNonce())
	case *retired == 0:
		return nil, fmt.Errorf("previous_retired_height must be positive")
	}
	return &PreviousServiceKey{ServicePubKey: hex.EncodeToString(pub), AuthorizationNonce: *nonce, RetiredHeight: *retired}, nil
}

// currentServiceKeyStatus reads the status only from the oneof branch matching
// binding.participant_type.
//
// The wire hub.v1 query_registry.proto requires "Exactly one status matching
// participant_type is set". Both branches are ServiceKeyStatus, but the
// branch is still selected by participant_type: reading across domains would admit on the
// wrong domain's status. Returns an empty string when the branch is missing or
// mismatched, so the ACTIVE assertion in servicekey fails closed.
func currentServiceKeyStatus(b *hubv1.CurrentServiceKeyViewV1) string {
	switch b.GetParticipantType() {
	case sharedv1.ParticipantType_PARTICIPANT_TYPE_CORTEX:
		if status, ok := b.GetParticipantStatus().(*hubv1.CurrentServiceKeyViewV1_CortexServiceKeyStatus); ok {
			return enumShortName("SERVICE_KEY_STATUS_", status.CortexServiceKeyStatus)
		}
	case sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER:
		if status, ok := b.GetParticipantStatus().(*hubv1.CurrentServiceKeyViewV1_BuilderServiceKeyStatus); ok {
			return enumShortName("SERVICE_KEY_STATUS_", status.BuilderServiceKeyStatus)
		}
	}
	return ""
}

// QueryCortexNode reads the Cortex stable identity row (hub.v1.Query/CortexNode).
// This row comes from the same table as the CORTEX branch of QueryCurrentServiceKey; the
// auth callback service only uses it to confirm "this operator is registered as a
// Cortex". A missing row (including an empty row with empty operator_address) is always
// ErrNotFound; zero values must not admit.
func (c *client) QueryCortexNode(ctx context.Context, operatorAddress string) (CortexNodeState, error) {
	resp, err := c.hubQuery.CortexNode(ctx, connect.NewRequest(&hubv1.QueryCortexNodeRequest{OperatorAddress: operatorAddress}))
	if err != nil {
		return CortexNodeState{}, applicationQueryError("cortex node", err)
	}
	node := resp.Msg.GetNode()
	if node == nil || node.GetOperatorAddress() == "" {
		return CortexNodeState{}, ErrNotFound
	}
	if node.GetOperatorAddress() != operatorAddress {
		return CortexNodeState{}, fmt.Errorf("query cortex node: response key does not match request")
	}
	return CortexNodeState{
		OperatorAddress:           node.GetOperatorAddress(),
		CurrentServiceAddress:     node.GetCurrentServiceAddress(),
		CurrentServicePubKey:      hex.EncodeToString(node.GetCurrentServicePubkey()),
		ServiceAuthorizationNonce: node.GetServiceAuthorizationNonce(),
		ServiceKeyStatus:          enumShortName("SERVICE_KEY_STATUS_", node.GetServiceKeyStatus()),
		RegisteredHeight:          node.GetRegisteredHeight(),
		UpdatedHeight:             node.GetUpdatedHeight(),
		ActiveTaskLiabilityCount:  node.GetActiveTaskLiabilityCount(),
	}, nil
}

func (c *client) QueryServiceDescriptor(ctx context.Context, participantType, operatorAddress string, descriptorVersion uint64) (ServiceDescriptorState, error) {
	domain, err := parseParticipantType(participantType)
	if err != nil {
		return ServiceDescriptorState{}, fmt.Errorf("query service descriptor: %w", err)
	}
	// The wire QueryServiceDescriptorRequest has only (participant_type,
	// operator_address): descriptor_version is no longer a query key, so we can only
	// assert consistency against the returned current version.
	resp, err := c.hubQuery.ServiceDescriptor(ctx, connect.NewRequest(&hubv1.QueryServiceDescriptorRequest{
		ParticipantType: domain, OperatorAddress: operatorAddress,
	}))
	if err != nil {
		return ServiceDescriptorState{}, applicationQueryError("service descriptor", err)
	}
	d := resp.Msg.GetDescriptor_()
	if d == nil || d.GetOperatorAddress() == "" {
		return ServiceDescriptorState{}, ErrNotFound
	}
	if descriptorVersion != 0 && d.GetDescriptorVersion() != descriptorVersion {
		return ServiceDescriptorState{}, ErrNotFound
	}
	// descriptor_uri / descriptor_schema_version / effective_height /
	// expires_height were replaced by repeated ServiceEndpointV1 endpoints: the descriptor
	// content now lives entirely on chain and maps over directly.
	return ServiceDescriptorState{
		ParticipantType: enumShortName("PARTICIPANT_TYPE_", d.GetParticipantType()),
		OperatorAddress: d.GetOperatorAddress(), DescriptorVersion: d.GetDescriptorVersion(),
		Endpoints:      mapServiceEndpoints(d.GetEndpoints()),
		DescriptorHash: hex.EncodeToString(d.GetDescriptorHash()), UpdatedHeight: d.GetUpdatedHeight(),
	}, nil
}

// mapServiceEndpoints copies the wire endpoints into value types. An absent optional
// tls_pubkey_hash is left as an empty string. Empty and present-empty are distinct in
// the H_FIELDS_V1 canonical encoding, but "absent" on the wire is nil, and we do not fabricate
// a present value here.
func mapServiceEndpoints(wire []*hubv1.ServiceEndpointV1) []ServiceEndpoint {
	if len(wire) == 0 {
		return nil
	}
	endpoints := make([]ServiceEndpoint, 0, len(wire))
	for _, endpoint := range wire {
		if endpoint == nil {
			continue
		}
		endpoints = append(endpoints, ServiceEndpoint{
			Kind:            endpoint.GetEndpointKind(),
			URI:             endpoint.GetUri(),
			ProtocolVersion: endpoint.GetProtocolVersion(),
			TLSPubKeyHash:   hex.EncodeToString(endpoint.GetTlsPubkeyHash()),
		})
	}
	return endpoints
}

// BlockHash returns the hash of the block at height. It fails when the node no longer keeps that
// block, as a pruned node does for early heights.
func (c *client) BlockHash(ctx context.Context, height int64) ([]byte, error) {
	if c.cometInfo == nil {
		return nil, fmt.Errorf("query block hash: gRPC client is not configured")
	}
	resp, err := c.cometInfo.GetBlockByHeight(ctx, connect.NewRequest(&cmtv1beta1.GetBlockByHeightRequest{Height: height}))
	if err != nil {
		return nil, fmt.Errorf("query block %d hash: %s", height, redactSensitiveText(err.Error()))
	}
	hash := resp.Msg.GetBlockId().GetHash()
	if len(hash) == 0 {
		return nil, fmt.Errorf("query block %d hash: GetBlockByHeight returned no block id", height)
	}
	if header := resp.Msg.GetBlock().GetHeader(); header != nil {
		if configured := strings.TrimSpace(c.cfg.ChainID); configured != "" && header.GetChainId() != "" && header.GetChainId() != configured {
			return nil, fmt.Errorf("query block %d hash: chain id %q does not match configured %q", height, header.GetChainId(), configured)
		}
	}
	return hash, nil
}

// Syncing reports whether the node is still catching up with the chain.
func (c *client) Syncing(ctx context.Context) (bool, error) {
	if c.cometInfo == nil {
		return false, fmt.Errorf("query syncing: gRPC client is not configured")
	}
	resp, err := c.cometInfo.GetSyncing(ctx, connect.NewRequest(&cmtv1beta1.GetSyncingRequest{}))
	if err != nil {
		return false, fmt.Errorf("query syncing: %s", redactSensitiveText(err.Error()))
	}
	return resp.Msg.GetSyncing(), nil
}

// LatestBlockHeader queries CometBFT GetLatestBlock and returns (chain_id, height).
func (c *client) LatestBlockHeader(ctx context.Context) (string, uint64, error) {
	if c.latestBlock == nil {
		return "", 0, fmt.Errorf("query latest height: latest-block gRPC client is not configured")
	}
	resp, err := c.latestBlock.GetLatestBlock(ctx, connect.NewRequest(&cmtv1beta1.GetLatestBlockRequest{}))
	if err != nil {
		return "", 0, fmt.Errorf("query latest height: %s", redactSensitiveText(err.Error()))
	}
	header := resp.Msg.GetBlock().GetHeader()
	if header == nil || header.GetHeight() <= 0 {
		return "", 0, fmt.Errorf("query latest height: GetLatestBlock returned an invalid header")
	}
	headerChainID := strings.TrimSpace(header.GetChainId())
	if configured := strings.TrimSpace(c.cfg.ChainID); configured != "" && headerChainID != "" && headerChainID != configured {
		return "", 0, fmt.Errorf("query latest height: chain id %q does not match configured %q", headerChainID, configured)
	}
	return headerChainID, uint64(header.GetHeight()), nil
}

func (c *client) LatestHeight(ctx context.Context) (uint64, error) {
	_, h, err := c.LatestBlockHeader(ctx)
	return h, err
}

// ErrVerifyRoundNotServed is the chain refusing to look up a commit or result row for a verify
// round its query does not serve. The query answers rounds 1 and 2 of any task and every Verifier
// panel round recorded in the task's audit row; a round above 2 that the answering node does not
// find in that row is refused with invalid-argument, which says nothing about whether the commit
// or result row exists.
var ErrVerifyRoundNotServed = errors.New("the chain's query does not serve this verify round")

// verifyRoundQueryError is applicationQueryError for the per-round commit and result lookups: an
// invalid-argument answer for a round above 2 is the query's round domain, not an outage.
func verifyRoundQueryError(kind string, verifyRound uint32, err error) error {
	if verifyRound > 2 && connect.CodeOf(err) == connect.CodeInvalidArgument {
		return fmt.Errorf("query %s round %d: %w", kind, verifyRound, ErrVerifyRoundNotServed)
	}
	return applicationQueryError(kind, err)
}

// ErrVerifierWindowNotReady is the chain declining to serve a verifier candidate window it has
// frozen but not generated yet: the window is generated from the beacon of its window randomness
// height, one or more blocks after the round opens, and the query answers failed-precondition
// until then. It is the normal state of a round just opened, not an outage.
var ErrVerifierWindowNotReady = errors.New("chaincli: the verifier candidate window is not generated yet")

// verifierWindowQueryError is applicationQueryError for the verifier candidate window lookup,
// which alone tells a window that is not generated yet (ErrVerifierWindowNotReady) apart.
func verifierWindowQueryError(err error) error {
	if connect.CodeOf(err) == connect.CodeFailedPrecondition {
		return fmt.Errorf("query verifier window: %w", ErrVerifierWindowNotReady)
	}
	return applicationQueryError("verifier window", err)
}

func applicationQueryError(kind string, err error) error {
	if connect.CodeOf(err) == connect.CodeNotFound {
		return fmt.Errorf("query %s: %w", kind, ErrNotFound)
	}
	return fmt.Errorf("query %s: endpoint unavailable: %s", kind, redactSensitiveText(err.Error()))
}

// AccountInfo queries cosmos.auth.v1beta1.Query/Account for the signer's
// account_number / sequence (used to assemble the SignDoc). The Any is decoded as BaseAccount.
func (c *client) AccountInfo(ctx context.Context, address string) (AccountInfo, error) {
	resp, err := c.auth.Account(ctx, connect.NewRequest(&authv1beta1.QueryAccountRequest{Address: address}))
	if err != nil {
		return AccountInfo{}, fmt.Errorf("query account %q: endpoint unavailable: %s", address, redactSensitiveText(err.Error()))
	}
	anyAcc := resp.Msg.GetAccount()
	if anyAcc == nil {
		return AccountInfo{}, fmt.Errorf("query account %q: empty response", address)
	}
	var base authv1beta1.BaseAccount
	if err := proto.Unmarshal(anyAcc.GetValue(), &base); err != nil {
		return AccountInfo{}, fmt.Errorf("query account %q: decode %s: %w", address, anyAcc.GetTypeUrl(), err)
	}
	return AccountInfo{AccountNumber: base.GetAccountNumber(), Sequence: base.GetSequence()}, nil
}

// ethSecp256k1PubKeyTypeURL is the only account key type user requests verify against: accounts are
// EVM-style, their address derived from the key with keccak.
const ethSecp256k1PubKeyTypeURL = "/cosmos.evm.crypto.v1.ethsecp256k1.PubKey"

// baseAccountTypeURL is the only account type that can sign user requests. Module accounts and
// vesting accounts are not user wallets.
const baseAccountTypeURL = "/cosmos.auth.v1beta1.BaseAccount"

// AccountPubKey returns the 33-byte compressed public key the account holds on chain. An account that
// does not exist, is not a plain BaseAccount, holds no key yet (it has not sent a transaction), or
// holds a key of another type or shape returns ErrNotFound; only a failed query returns another error.
func (c *client) AccountPubKey(ctx context.Context, address string) ([]byte, error) {
	resp, err := c.auth.Account(ctx, connect.NewRequest(&authv1beta1.QueryAccountRequest{Address: address}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return nil, fmt.Errorf("query account %q: %w", address, ErrNotFound)
		}
		return nil, fmt.Errorf("query account %q: endpoint unavailable: %s", address, redactSensitiveText(err.Error()))
	}
	anyAcc := resp.Msg.GetAccount()
	if anyAcc == nil {
		return nil, fmt.Errorf("query account %q: %w", address, ErrNotFound)
	}
	if anyAcc.GetTypeUrl() != baseAccountTypeURL {
		return nil, fmt.Errorf("query account %q: %s is not a user account: %w", address, anyAcc.GetTypeUrl(), ErrNotFound)
	}
	var base authv1beta1.BaseAccount
	if err := proto.Unmarshal(anyAcc.GetValue(), &base); err != nil {
		return nil, fmt.Errorf("query account %q: decode %s: %w", address, anyAcc.GetTypeUrl(), err)
	}
	if base.GetAddress() != address {
		return nil, fmt.Errorf("query account %q: response is for %q", address, base.GetAddress())
	}
	key := base.GetPubKey()
	if key == nil || key.GetTypeUrl() != ethSecp256k1PubKeyTypeURL {
		return nil, fmt.Errorf("query account %q: no %s public key: %w", address, ethSecp256k1PubKeyTypeURL, ErrNotFound)
	}
	var pub ethsecp256k1.PubKey
	if err := proto.Unmarshal(key.GetValue(), &pub); err != nil || len(pub.GetKey()) != 33 {
		return nil, fmt.Errorf("query account %q: public key is not a 33-byte compressed key: %w", address, ErrNotFound)
	}
	return append([]byte(nil), pub.GetKey()...), nil
}

func (c *client) QueryTask(ctx context.Context, key TaskKey) (OnChainTask, error) {
	if err := key.Validate(); err != nil {
		return OnChainTask{}, err
	}
	return c.queryTask(ctx, key)
}

// QueryTaskByID reads on-chain task state by task_id without requiring a local session_id.
func (c *client) QueryTaskByID(ctx context.Context, taskID string) (OnChainTask, error) {
	return c.queryTask(ctx, TaskKey{TaskID: taskID})
}

func (c *client) queryTask(ctx context.Context, key TaskKey) (OnChainTask, error) {
	// The wire QueryTaskRequest has only `1=task_id:Hash32`: session is no
	// longer a query key, so when key.SessionID is set we assert consistency against the returned core.session_id.
	taskID, err := nodecontract.Hash32Bytes("task_id", key.TaskID)
	if err != nil {
		return OnChainTask{}, fmt.Errorf("query task session=%q task=%q: %w", key.SessionID, key.TaskID, err)
	}
	resp, err := c.taskQuery.Task(ctx, connect.NewRequest(&taskv1.QueryTaskRequest{TaskId: taskID}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return OnChainTask{}, fmt.Errorf("query task session=%q task=%q: %w", key.SessionID, key.TaskID, ErrNotFound)
		}
		return OnChainTask{}, fmt.Errorf("query task session=%q task=%q: endpoint unavailable: %s", key.SessionID, key.TaskID, redactSensitiveText(err.Error()))
	}
	if resp.Msg == nil {
		return OnChainTask{}, fmt.Errorf("query task session=%q task=%q: empty response", key.SessionID, key.TaskID)
	}
	return c.mapTask(ctx, key, resp.Msg)
}

// QuerySettlementBuildFacts has no corresponding RPC in the current wire: no
// settlement-build/preview interface is registered, the chain explicitly forbids
// exposing SettlementFactsV1 as a submitted settlement, and QuerySettlement /
// QuerySettlementFinality may only be registered once the open settlement and
// finality blockers are resolved. This fails closed rather than assembling approximate facts
// from other Queries.
func (c *client) QuerySettlementBuildFacts(_ context.Context, key TaskKey) (SettlementBuildFacts, error) {
	if err := key.Validate(); err != nil {
		return SettlementBuildFacts{}, err
	}
	return SettlementBuildFacts{}, fmt.Errorf("query settlement build facts session=%q task=%q: %w",
		key.SessionID, key.TaskID, ErrNotSupportedOnChain)
}

func (c *client) QueryTimeoutBucket(ctx context.Context, bucketKey string, version, _ uint64) (TimeoutBucketState, error) {
	if strings.TrimSpace(bucketKey) == "" || strings.TrimSpace(bucketKey) != bucketKey {
		return TimeoutBucketState{}, fmt.Errorf("query timeout bucket: bucket_key is required and canonical")
	}
	// The current wire moved the timeout bucket query to hub.v1.Query; the request
	// has only (bucket_key, optional version) and height is no longer a query key. The
	// response became the generic ParameterBucketVersionViewV1 (BucketKind + entry table)
	// with no per-stage infer/verify/reveal/challenge timeout fields.
	request := &hubv1.QueryTimeoutBucketRequest{BucketKey: bucketKey}
	if version != 0 {
		request.Version = &version
	}
	resp, err := c.hubQuery.TimeoutBucket(ctx, connect.NewRequest(request))
	if err != nil {
		return TimeoutBucketState{}, applicationQueryError("timeout bucket", err)
	}
	bucket := resp.Msg.GetBucket()
	if bucket == nil || bucket.GetBucketKey() == "" {
		return TimeoutBucketState{}, ErrNotFound
	}
	if bucket.GetBucketKey() != bucketKey || (version != 0 && bucket.GetVersion() != version) {
		return TimeoutBucketState{}, fmt.Errorf("query timeout bucket: response key does not match request")
	}
	if bucket.GetBucketKind() != sharedv1.BucketKind_BUCKET_KIND_TIMEOUT {
		return TimeoutBucketState{}, fmt.Errorf("query timeout bucket: response bucket kind is %s",
			enumShortName("BUCKET_KIND_", bucket.GetBucketKind()))
	}
	// Infer/Verify/Reveal/ChallengeTimeoutBlocks, Source, CreatedHeight,
	// SupersededByVersion have no corresponding fields on the new wire (the entry table
	// gives timeout_blocks per work-unit upper bound); left zero until a follow-up rewires them.
	rawEntries := bucket.GetTimeoutEntries().GetEntries()
	entries := make([]TimeoutBucketEntry, 0, len(rawEntries))
	for _, e := range rawEntries {
		entries = append(entries, TimeoutBucketEntry{
			MaxWorkUnits:  e.GetUpperWorkUnitsInclusive(),
			TimeoutBlocks: e.GetTimeoutBlocks(),
		})
	}
	return TimeoutBucketState{
		BucketKey: bucket.GetBucketKey(), Version: bucket.GetVersion(), EffectiveHeight: bucket.GetEffectiveHeight(),
		Entries: entries,
	}, nil
}

// mapTask projects the wire TaskViewV1 back onto nexus's OnChainTask.
//
// The new wire differs from the old one by splitting rather than renaming: QueryTask
// returns only `TaskActiveBundleV1{core, assignment, verifier_assignment}`, while the
// infer receipt, settlement and failure class are carried by separate RPCs such as
// QueryInferReceipt / QueryTaskFailureClass. All status fields changed from
// free-form strings to closed enums and all IDs/hashes to bytes. Hence the InferReceipt /
// TaskVerdict / FailureClass / SampleSeed / AssignedSet sections of OnChainTask stay zero:
// they are not in the QueryTask response. Of Settlement only what TaskCoreState carries is
// filled: settlement status, finality status and task_finality_height.
//
// Once the chain has compacted a task the response carries the terminal summary instead,
// mapped by mapTerminalTask with Compacted set.
func (c *client) mapTask(ctx context.Context, key TaskKey, response *taskv1.QueryTaskResponse) (OnChainTask, error) {
	if terminal := response.GetTask().GetTerminal(); terminal != nil {
		return mapTerminalTask(key, terminal)
	}
	bundle := response.GetTask().GetActive()
	if bundle == nil {
		return OnChainTask{}, fmt.Errorf("query task: task view is empty")
	}
	core := bundle.GetCore()
	if core == nil || len(core.GetTaskId()) == 0 {
		return OnChainTask{}, fmt.Errorf("query task: core state is missing")
	}
	if hex.EncodeToString(core.GetTaskId()) != key.TaskID {
		return OnChainTask{}, fmt.Errorf("query task: core key does not match request")
	}
	sessionID := key.SessionID
	if len(core.GetSessionId()) != 0 {
		gotSession := hex.EncodeToString(core.GetSessionId())
		if sessionID != "" && gotSession != sessionID {
			return OnChainTask{}, fmt.Errorf("query task: core session does not match request")
		}
		sessionID = gotSession
	}
	state, err := mapTaskPhase(core.GetTaskPhase())
	if err != nil {
		return OnChainTask{}, err
	}
	result := OnChainTask{
		SessionID: sessionID, TaskID: key.TaskID,
		Status: enumShortName("TASK_PHASE_", core.GetTaskPhase()), State: state,
		ReceiptAccepted: core.GetReceiptStatus() == taskv1.ReceiptStatus_RECEIPT_STATUS_RECEIPT_ACCEPTED,
		Assignment: TaskAssignmentState{
			UserAddress: core.GetUserAddress(), OrderSequence: core.GetOrderSequence(),
			ModelID: hex.EncodeToString(core.GetModelId()), ProfileVersion: core.GetProfileVersion(),
			TaskType:          core.GetTaskType(),
			AcceptedTaskHash:  hex.EncodeToString(core.GetAcceptedTaskHash()),
			AcceptedInputHash: hex.EncodeToString(core.GetAcceptedInputHash()),
		},
		Settlement: TaskSettlementState{
			SettlementStatus:   settlementStatusName(core.GetSettlementStatus()),
			FinalityStatus:     finalityStatusName(core.GetFinalityStatus()),
			TaskFinalityHeight: core.GetTaskFinalityHeight(),
		},
	}

	if assignment := bundle.GetAssignment(); assignment != nil {
		if hex.EncodeToString(assignment.GetTaskId()) != key.TaskID {
			return OnChainTask{}, fmt.Errorf("query task: assignment key does not match request")
		}
		result.Winner = assignment.GetWinnerWorker()
		if digest := assignment.GetGenerationParamsDigest(); len(digest) != 0 {
			result.Assignment.GenerationParamsDigest = hex.EncodeToString(digest)
		}
		result.InferDeadline, err = uint64ToInt64("infer deadline height", assignment.GetInferDeadlineHeight())
		if err != nil {
			return OnChainTask{}, err
		}
		// BuilderRank / BuilderSelectionProof / WorkerHandraiseSet / fee fields and order
		// envelope fields were removed from the assignment wire (Keeper-derived or carried
		// by other Queries); only facts that actually exist on the new wire are filled here.
		result.Assignment.CandidateSnapshotID = hex.EncodeToString(assignment.GetCandidatePoolSnapshotId())
		result.Assignment.SelectedWorkerOperatorAddress = assignment.GetWinnerWorker()
		result.Assignment.InferDeadlineHeight = assignment.GetInferDeadlineHeight()
		result.Assignment.WinnerConfirmHeight = assignment.GetWinnerConfirmHeight()
	}

	// The bundle is published per round (round1 / round2). The coordinator
	// view (Verifiers, VerifierAssignment, Deadlines) is round 1 only; VerifierRounds carries
	// both rounds for task data authorization. The Keeper fills only round 1 in QueryTask, so
	// the challenge round's assignment is read on its own.
	round2, err := c.challengeRoundAssignment(ctx, core, bundle)
	if err != nil {
		return OnChainTask{}, err
	}
	for _, entry := range []struct {
		round        uint32
		verification *taskv1.VerifierAssignmentState
	}{
		{1, bundle.GetRound1VerifierAssignment()},
		{2, round2},
	} {
		verification := entry.verification
		if verification == nil {
			continue
		}
		if hex.EncodeToString(verification.GetTaskId()) != key.TaskID {
			return OnChainTask{}, fmt.Errorf("query task: verifier assignment key does not match request")
		}
		if verification.GetVerifyRound() != entry.round {
			return OnChainTask{}, fmt.Errorf("query task: round %d verifier assignment carries verify_round %d",
				entry.round, verification.GetVerifyRound())
		}
		round := VerifierRound{
			VerifyRound:          entry.round,
			CommitDeadlineHeight: verification.GetCommitDeadlineHeight(),
			RevealDeadlineHeight: verification.GetRevealDeadlineHeight(),
		}
		for _, verifier := range verification.GetSelectedVerifiers() {
			if address := verifier.GetOperatorAddress(); address != "" {
				round.Verifiers = append(round.Verifiers, address)
				round.Selected = append(round.Selected, selectedVerifier(verifier))
			}
		}
		result.VerifierRounds = append(result.VerifierRounds, round)
	}

	if verification := bundle.GetRound1VerifierAssignment(); verification != nil {
		for _, verifier := range verification.GetSelectedVerifiers() {
			if address := verifier.GetOperatorAddress(); address != "" {
				result.Verifiers = append(result.Verifiers, address)
				result.SelectedVerifiers = append(result.SelectedVerifiers, selectedVerifier(verifier))
			}
		}
		// VerificationSampleSeed / WorkerRevealDeadlineHeight /
		// SampleSeedReadyHeight / Stage3BuilderGraceBlocks / BuilderOperatorAddress
		// no longer exist on VerifierAssignmentState; left zero.
		result.VerifierAssignment = VerifierAssignmentState{
			CommitDeadlineHeight: verification.GetCommitDeadlineHeight(),
			RevealDeadlineHeight: verification.GetRevealDeadlineHeight(),
			VerifyDeadlineHeight: verification.GetVerifyDeadlineHeight(),
			OpenVerifyHeight:     verification.GetOpenVerifyHeight(),
		}
		result.Deadlines.Commit, err = uint64ToInt64("commit deadline height", verification.GetCommitDeadlineHeight())
		if err != nil {
			return OnChainTask{}, err
		}
		result.Deadlines.Reveal, err = uint64ToInt64("reveal deadline height", verification.GetRevealDeadlineHeight())
		if err != nil {
			return OnChainTask{}, err
		}
		result.Deadlines.Verify, err = uint64ToInt64("verify deadline height", verification.GetVerifyDeadlineHeight())
		if err != nil {
			return OnChainTask{}, err
		}
	}
	return result, nil
}

// mapTerminalTask maps the TaskTerminalSummaryState that QueryTask returns once the chain has
// compacted a task. Only a SETTLED or FAILED phase can be
// compacted; anything else is an inconsistent response.
func mapTerminalTask(key TaskKey, summary *taskv1.TaskTerminalSummaryState) (OnChainTask, error) {
	if hex.EncodeToString(summary.GetTaskId()) != key.TaskID {
		return OnChainTask{}, fmt.Errorf("query task: terminal summary key does not match request")
	}
	sessionID := key.SessionID
	if len(summary.GetSessionId()) != 0 {
		gotSession := hex.EncodeToString(summary.GetSessionId())
		if sessionID != "" && gotSession != sessionID {
			return OnChainTask{}, fmt.Errorf("query task: terminal summary session does not match request")
		}
		sessionID = gotSession
	}
	state, err := mapTaskPhase(summary.GetTerminalPhase())
	if err != nil {
		return OnChainTask{}, err
	}
	if state != types.Settled && state != types.Failed {
		return OnChainTask{}, fmt.Errorf("query task: terminal summary carries non-terminal phase %s", summary.GetTerminalPhase())
	}
	result := OnChainTask{
		SessionID: sessionID, TaskID: key.TaskID,
		Status: enumShortName("TASK_PHASE_", summary.GetTerminalPhase()), State: state,
		Winner:      summary.GetWinnerWorker(),
		TaskVerdict: mapTaskVerdict(summary.GetVerdict()),
		Compacted:   true,
		Assignment: TaskAssignmentState{
			OrderSequence: summary.GetOrderSequence(), ModelID: hex.EncodeToString(summary.GetModelId()),
			ProfileVersion: summary.GetProfileVersion(), SelectedWorkerOperatorAddress: summary.GetWinnerWorker(),
			AcceptedTaskHash: hex.EncodeToString(summary.GetTaskHash()),
		},
		Settlement: TaskSettlementState{
			SettlementHeight:   summary.GetSettlementHeight(),
			SettlementStatus:   settlementStatusName(summary.GetSettlementStatus()),
			FinalityStatus:     finalityStatusName(summary.GetFinalityStatus()),
			TaskFinalityHeight: summary.GetTaskFinalityHeight(),
		},
	}
	if class := summary.GetFailureClass(); class != taskv1.TaskFailureClass_TASK_FAILURE_CLASS_UNSPECIFIED {
		result.FailureClass = enumShortName("TASK_FAILURE_CLASS_", class)
	}
	return result, nil
}

// challengeRoundAssignment returns the round 2 (challenge round) verifier assignment. A challenge
// round can exist only after round 1 has closed: the Keeper sets effective_verify_round to 1 when
// one opens, and once the task is settling or terminal no round reads data any more.
// Otherwise it is read with task.v1.Query/VerifierAssignment; not found means no round 2 yet.
func (c *client) challengeRoundAssignment(ctx context.Context, core *taskv1.TaskCoreState, bundle *taskv1.TaskActiveBundleV1) (*taskv1.VerifierAssignmentState, error) {
	if round2 := bundle.GetRound2VerifierAssignment(); round2 != nil {
		return round2, nil
	}
	switch core.GetTaskPhase() {
	case taskv1.TaskPhase_TASK_PHASE_SETTLING, taskv1.TaskPhase_TASK_PHASE_SETTLED, taskv1.TaskPhase_TASK_PHASE_FAILED:
		return nil, nil
	}
	if core.GetEffectiveVerifyRound() < 1 {
		return nil, nil
	}
	resp, err := c.taskQuery.VerifierAssignment(ctx, connect.NewRequest(&taskv1.QueryVerifierAssignmentRequest{
		TaskId: core.GetTaskId(), VerifyRound: 2,
	}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeNotFound {
			return nil, nil
		}
		return nil, applicationQueryError("round 2 verifier assignment", err)
	}
	assignment := resp.Msg.GetAssignment()
	return assignment, nil
}

func settlementStatusName(status taskv1.SettlementStatus) string {
	if status == taskv1.SettlementStatus_SETTLEMENT_STATUS_UNSPECIFIED {
		return ""
	}
	return enumShortName("SETTLEMENT_STATUS_", status)
}

func finalityStatusName(status sharedv1.TaskFinalityStatusV1) string {
	if status == sharedv1.TaskFinalityStatusV1_TASK_FINALITY_STATUS_V1_UNSPECIFIED {
		return ""
	}
	return enumShortName("TASK_FINALITY_STATUS_V1_", status)
}

// mapTaskVerdict maps the chain verdict onto the local enum. Values the local enum does not
// carry (VERIFY_FAILED, SETTLEMENT_TIMEOUT) stay unspecified: the coordinator only records the
// verdict, it does not branch on these.
func mapTaskVerdict(verdict taskv1.TaskVerdict) types.TaskVerdict {
	switch verdict {
	case taskv1.TaskVerdict_TASK_VERDICT_PASS:
		return types.VerdictPass
	case taskv1.TaskVerdict_TASK_VERDICT_FAIL:
		return types.VerdictFail
	case taskv1.TaskVerdict_TASK_VERDICT_NO_CONSENSUS:
		return types.VerdictNoConsensus
	case taskv1.TaskVerdict_TASK_VERDICT_ASSIGN_TIMEOUT:
		return types.VerdictAssignTimeout
	case taskv1.TaskVerdict_TASK_VERDICT_WORKER_TIMEOUT:
		return types.VerdictWorkerTimeout
	case taskv1.TaskVerdict_TASK_VERDICT_VERIFY_UNAVAILABLE:
		return types.VerdictVerifyUnavailable
	default:
		return types.VerdictUnspecified
	}
}

// mapTaskPhase maps the wire TaskPhase enum to the local FSM state. The old
// ASSIGN_RANDOMNESS_PENDING / RECEIPT_ONLY_ACCEPTED / VERIFYING /
// VERIFY_FAILED string states were replaced by this enum.
func mapTaskPhase(phase taskv1.TaskPhase) (types.TaskState, error) {
	switch phase {
	case taskv1.TaskPhase_TASK_PHASE_INFER_PENDING:
		return types.Assigned, nil
	case taskv1.TaskPhase_TASK_PHASE_RECEIPT_COMMITTED,
		taskv1.TaskPhase_TASK_PHASE_VERIFIER_ASSIGNED,
		taskv1.TaskPhase_TASK_PHASE_COMMITTING,
		taskv1.TaskPhase_TASK_PHASE_REVEALING,
		taskv1.TaskPhase_TASK_PHASE_SETTLING:
		return types.Verifying, nil
	case taskv1.TaskPhase_TASK_PHASE_SETTLED:
		return types.Settled, nil
	case taskv1.TaskPhase_TASK_PHASE_FAILED:
		return types.Failed, nil
	default:
		return types.Pending, fmt.Errorf("query task: unknown task phase %s", phase)
	}
}

// enumShortName strips the type prefix from a protobuf enum value, yielding the short
// name nexus uses internally (SERVICE_KEY_STATUS_ACTIVE → ACTIVE). The current wire
// replaced all free-form string status fields with closed enums, while nexus's Go structs
// and downstream modules still compare short-name strings, so the conversion happens
// once at the chaincli layer and enum types are not propagated upward.
func enumShortName[E interface {
	~int32
	String() string
}](prefix string, value E) string {
	return strings.TrimPrefix(value.String(), prefix)
}

// parseParticipantType converts the participant type short name used inside nexus to the
// wire shared.v1.ParticipantType. enum and string are different protobuf
// wire types, so an unrecognized value must error rather than silently sending UNSPECIFIED.
func parseParticipantType(participantType string) (sharedv1.ParticipantType, error) {
	value, ok := sharedv1.ParticipantType_value["PARTICIPANT_TYPE_"+participantType]
	if !ok || sharedv1.ParticipantType(value) == sharedv1.ParticipantType_PARTICIPANT_TYPE_UNSPECIFIED {
		return sharedv1.ParticipantType_PARTICIPANT_TYPE_UNSPECIFIED,
			fmt.Errorf("participant type %q is not a hub.v1.ParticipantType value", participantType)
	}
	return sharedv1.ParticipantType(value), nil
}

// mapTaskVerdict / mapTaskStatus were removed together with the string task status /
// task_verdict wire: the current wire replaced them with the TaskPhase / TaskVerdict
// enums, and the verdict no longer appears in the QueryTask response (see mapTask).

// queryWorkerHandraise / parseWorkerHandraiseBuilders were removed together with the
// TaskAssignment worker_handraise_set string field: the current wire no longer puts
// the hand-raise set into Task state as a JSON string (raw hand-raises are never persisted).

func parseCanonicalList(field, value string, expected int) ([]string, error) {
	if value == "" || strings.TrimSpace(value) != value {
		return nil, fmt.Errorf("query %s: canonical comma-separated list is empty or padded", field)
	}
	parts := strings.Split(value, ",")
	if expected > 0 && len(parts) != expected {
		return nil, fmt.Errorf("query %s: expected %d entries, got %d", field, expected, len(parts))
	}
	seen := make(map[string]struct{}, len(parts))
	for _, part := range parts {
		if part == "" || strings.TrimSpace(part) != part {
			return nil, fmt.Errorf("query %s: list entry is empty or padded", field)
		}
		if _, ok := seen[part]; ok {
			return nil, fmt.Errorf("query %s: duplicate list entry %q", field, part)
		}
		seen[part] = struct{}{}
	}
	return parts, nil
}

// parseCanonicalMemberList validates a typed `repeated Address` member list.
//
// The difference from parseCanonicalList is not just "no split": in the delimited-string
// shape the member count is a parse result, in the typed list it is a wire fact, so the
// number of returned members can be reconciled directly against active_builder_count.
// Order is preserved as is: rank is decided by on-chain order, no local sorting.
func parseCanonicalMemberList(field string, values []string) ([]string, error) {
	seen := make(map[string]struct{}, len(values))
	members := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || strings.TrimSpace(value) != value {
			return nil, fmt.Errorf("query %s: member entry is empty or padded", field)
		}
		if _, ok := seen[value]; ok {
			return nil, fmt.Errorf("query %s: duplicate member entry %q", field, value)
		}
		seen[value] = struct{}{}
		members = append(members, value)
	}
	return members, nil
}

// uint64ToInt64 narrows an on-chain uint64 height into the local int64.
//
// Overflow is not "impossible": the chain stores heights as uint64, locally they are
// int64, and the upper bounds differ by a factor of two (9.22e18 vs 1.84e19). The
// keeper's overflow guard when computing deadlines only catches full uint64 overflow
// (checkedAddUint64 at node assignment_randomness.go:215), so a value between the two
// bounds is valid on chain and persisted normally, and only becomes unreadable here.
// A misconfigured governance parameter produces exactly such values (e.g. a timeout
// bucket entry's timeout_blocks set to MaxUint64).
//
// The error must therefore carry the *actual value*: without it, operators only know
// "some height exceeded int64", neither by how much nor which governance parameter is
// wrong, and would have to reverse-engineer it from node source.
func uint64ToInt64(field string, value uint64) (int64, error) {
	if value > math.MaxInt64 {
		return 0, fmt.Errorf("query task: %s = %d exceeds int64 max %d "+
			"(chain stores heights as uint64; a value this large means an on-chain "+
			"parameter is misconfigured, not a nexus decoding bug)",
			field, value, uint64(math.MaxInt64))
	}
	return int64(value), nil
}

// --- URL helpers -----------------------------------------------------------

// grpcBaseURL turns the configured gRPC address into a connectrpc base URL:
// "host:port" / "tcp://" / "http://" / "grpc://" → http:// (h2c),
// "https://" / "grpcs://" → https:// (TLS).
func grpcBaseURL(addr string) string {
	addr = strings.TrimSpace(addr)
	lower := strings.ToLower(addr)
	switch {
	case strings.HasPrefix(lower, "https://"):
		return "https://" + addr[len("https://"):]
	case strings.HasPrefix(lower, "grpcs://"):
		return "https://" + addr[len("grpcs://"):]
	}
	for _, prefix := range []string{"tcp://", "http://", "grpc://"} {
		if strings.HasPrefix(lower, prefix) {
			addr = addr[len(prefix):]
			break
		}
	}
	return "http://" + addr
}

// newGRPCTransport picks the transport by the base URL scheme: h2c for http, TLS with CA root verification for https.
func newGRPCTransport(base string) *http2.Transport {
	if strings.HasPrefix(strings.ToLower(base), "https://") {
		return &http2.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	}
	return &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		},
	}
}

func selectedVerifier(v *taskv1.SelectedVerifierV1) SelectedVerifier {
	return SelectedVerifier{Operator: v.GetOperatorAddress(), Slot: v.GetSlot(), SlotVersion: v.GetSlotVersion()}
}
