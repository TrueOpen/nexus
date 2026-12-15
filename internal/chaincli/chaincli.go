// Package chaincli is the only module that talks to the local node.
// gRPC :9090 query/simulate/broadcast + TaskEventService subscription (single endpoint).
// The real client lives in client.go / events.go; NewStub remains for offline runs: it does
// not connect to node and returns placeholder results.
package chaincli

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/config"
)

// ErrNotSupportedOnChain is retained for operations, such as simulation, that
// Nexus has not wired to the current Node API.
var ErrNotSupportedOnChain = errors.New("chaincli: operation is not wired to the current node api")

// ErrInvalidTaskKey means a task-scoped node request is missing the compound
// identity required by the chain: (session_id, task_id).
var ErrInvalidTaskKey = errors.New("chaincli: invalid task key")

// ErrNotFound is returned when an application Query has no state for its key.
var ErrNotFound = errors.New("chaincli: state not found")

// ErrMalformedBinding means the chain answered a service key binding that breaks its own rules
// (a pending rotation or previous generation that does not fit the current binding). Asking
// again gets the same answer: it is no outage.
var ErrMalformedBinding = errors.New("chaincli: malformed service key binding")

// ChainEvent combines TaskEventService notifications and monotonic height polls.
type ChainEvent struct {
	Type             string
	EventCode        string
	SessionID        string
	TaskID           string
	Height           int64
	Attrs            map[string]string
	TaskNotification bool
	// Typed is the decoded Phase 1 payload (dispatch_events.go); nil for every other event.
	Typed TypedEvent
}

// TxResult is the broadcast result.
type TxResult struct {
	TxHash []byte
	Code   uint32
	// Codespace is the module that registered Code ("task", "sdk", ...); a code means
	// nothing without it.
	Codespace string
	Height    int64
	RawLog    string
	// Data is the executed transaction's TxMsgData (hex-decoded TxResponse.data); only a QueryTx
	// result has it. DecodeMsgResponse reads the Msg responses from it.
	Data []byte
}

// OutputStreamLimits are the task params that decide whether an output stream is valid.
type OutputStreamLimits struct {
	// MaxOutputMMRLeaves is evidence.max_output_mmr_leaves: the maximum frame count.
	MaxOutputMMRLeaves uint64
	// MinFrameBytes is evidence.min_output_stream_frame_bytes: the minimum bytes per frame,
	// except for the last frame.
	MinFrameBytes uint64
	// GenerationMaxOutputTokens is generation.max_output_tokens: the most tokens any order may
	// ask for (governance can change it; this is the value at the time of the read).
	GenerationMaxOutputTokens uint64
}

// AccountInfo is the account information needed for signing (auth Query/Account).
type AccountInfo struct {
	AccountNumber uint64
	Sequence      uint64
}

// Client abstracts chain interaction (query / broadcast / subscribe).
type Client interface {
	Start(ctx context.Context) error
	Stop(ctx context.Context) error

	// --- Queries (gRPC :9090) ---
	// QueryBuilderSetAtHeight fetches the authoritative BuilderSet at the height via the
	// height selector; term is a result, not an input (the current Node BuilderState has no active_term).
	QueryBuilderSetAtHeight(ctx context.Context, height uint64) (BuilderSet, error)
	// QueryTaskBuilders reads the task's frozen Task Builder selection (task.v1.Query/TaskBuilders).
	QueryTaskBuilders(ctx context.Context, key TaskKey) (TaskBuilderSelectionState, error)
	// QuerySettlementBuilderGraceBlocks reads the Hub parameter settlement_builder_grace_blocks.
	QuerySettlementBuilderGraceBlocks(ctx context.Context) (uint64, error)
	// QueryEpochLengthBlocks reads the Hub epoch length (epoch.epoch_length_blocks).
	QueryEpochLengthBlocks(ctx context.Context) (uint64, error)
	// QueryServiceMaterialExpiryBlocks reads the Hub parameter
	// service.max_service_material_expiry_blocks: how far above the current height a Task data
	// request's expiry_height may lie.
	QueryServiceMaterialExpiryBlocks(ctx context.Context) (uint64, error)
	QueryBuilder(ctx context.Context, address string) (BuilderState, error)
	QueryCurrentServiceKey(ctx context.Context, participantType, operatorAddress string) (ServiceKeyState, error)
	// QueryCortexNode reads the Cortex stable identity row (hub.v1.Query/CortexNode); returns ErrNotFound when absent.
	QueryCortexNode(ctx context.Context, operatorAddress string) (CortexNodeState, error)
	QueryServiceDescriptor(ctx context.Context, participantType, operatorAddress string, descriptorVersion uint64) (ServiceDescriptorState, error)
	QueryProfile(ctx context.Context, modelID string, profileVersion uint32) (ProfileState, error)
	// QueryEvidenceCleanup reads whether the chain has started compacting a task.
	QueryEvidenceCleanup(ctx context.Context, taskID string) (EvidenceCleanupStatus, error)
	// QueryTaskMaxVerifyRound reads challenge.max_verify_round from the task's frozen parameters
	// (task.v1.Query/TaskFrozenParams); returns ErrNotFound when the task row is gone.
	QueryTaskMaxVerifyRound(ctx context.Context, taskID string) (uint32, error)
	// QueryOutputStreamLimits reads task params evidence.max_output_mmr_leaves and
	// evidence.min_output_stream_frame_bytes.
	QueryOutputStreamLimits(ctx context.Context) (OutputStreamLimits, error)
	// BlockHash returns the hash of the block at height.
	BlockHash(ctx context.Context, height int64) ([]byte, error)
	// QueryTaskStage reads a task's statuses and next deadline (task.v1.Query/TaskStage).
	QueryTaskStage(ctx context.Context, taskID string) (TaskStage, error)
	// QueryInferReceipt reads the hashes of the task's accepted InferReceipt (task.v1.Query/InferReceipt).
	QueryInferReceipt(ctx context.Context, taskID string) (AcceptedInferReceipt, error)
	// QueryVerifyCommit reads one Verifier's accepted commit in one round (task.v1.Query/VerifyCommit).
	QueryVerifyCommit(ctx context.Context, taskID string, verifyRound uint32, verifier string) (AcceptedVerifyCommit, error)
	// QueryResultReceipt reads one Verifier's accepted result receipt in one round (task.v1.Query/ResultReceipt).
	QueryResultReceipt(ctx context.Context, taskID string, verifyRound uint32, verifier string) (AcceptedResultReceipt, error)
	LatestHeight(ctx context.Context) (uint64, error)
	QueryTask(ctx context.Context, key TaskKey) (OnChainTask, error)
	QuerySettlementBuildFacts(ctx context.Context, key TaskKey) (SettlementBuildFacts, error)
	QueryTimeoutBucket(ctx context.Context, bucketKey string, version, height uint64) (TimeoutBucketState, error)
	Simulate(ctx context.Context, unsignedTx []byte) (SimResult, error)
	// AccountInfo queries the signer account's account_number / sequence (cosmos auth, used to assemble the SignDoc).
	AccountInfo(ctx context.Context, address string) (AccountInfo, error)
	// AccountPubKey returns the 33-byte compressed eth_secp256k1 public key the account holds on
	// chain; ErrNotFound when the account does not exist or holds no such key.
	AccountPubKey(ctx context.Context, address string) ([]byte, error)
	// QuerySession reads one session's StreamState; ErrNotFound when the chain has no such session.
	QuerySession(ctx context.Context, sessionID string) (SessionState, error)
	// QueryBusinessDenom reads hub params phase0.business_denom.
	QueryBusinessDenom(ctx context.Context) (string, error)

	// --- Model support relay queries (model_support.go) ---
	// QuerySupportParams reads the epoch length, the service material expiry window and the
	// support batch limits from one Hub params read.
	QuerySupportParams(ctx context.Context) (SupportParams, error)
	// QueryDailySupport reads the chain-accepted support confirmation of (operator, epoch);
	// ErrNotFound when there is none.
	QueryDailySupport(ctx context.Context, operator string, epoch uint64) (*hubv1.DailySupportState, error)
	// QueryServiceBond reads an operator's service bond; ErrNotFound when there is none.
	QueryServiceBond(ctx context.Context, operator string) (*hubv1.ServiceBondState, error)

	// --- Phase 1 dispatch queries (dispatch_query.go, pool_query.go) ---
	// QueryDispatchRecordByOrder reads the dispatch record admitted for (session_id, order_sequence).
	QueryDispatchRecordByOrder(ctx context.Context, sessionID string, orderSequence uint64) (*taskv1.DispatchRecordState, error)
	// QueryDispatchRecordByHash reads one dispatch record by dispatch_record_hash.
	QueryDispatchRecordByHash(ctx context.Context, recordHash []byte) (*taskv1.DispatchRecordState, error)
	// QueryDispatchCompensationClaim reads the compensation claim keyed by a dispatch ticket hash.
	QueryDispatchCompensationClaim(ctx context.Context, ticketHash []byte) (*taskv1.DispatchCompensationClaimState, error)
	// QueryDispatchWinnerIneligible reads the winner ineligibility marker of a dispatch ticket.
	QueryDispatchWinnerIneligible(ctx context.Context, ticketHash []byte) (*taskv1.DispatchWinnerIneligibleState, error)
	// QueryDispatchChallenge reads one dispatch challenge by challenge_id.
	QueryDispatchChallenge(ctx context.Context, challengeID []byte) (*taskv1.DispatchChallengeState, error)
	// QueryDispatchChallengesByBuilder reads one page of the open challenges against a Builder
	// (dispatch_open.go).
	QueryDispatchChallengesByBuilder(ctx context.Context, builder string, pageToken []byte) ([]*taskv1.DispatchChallengeState, []byte, error)
	// QueryDispatchCompensationClaimsByBuilder reads one page of the claims awaiting a Builder's
	// rebuttal.
	QueryDispatchCompensationClaimsByBuilder(ctx context.Context, builder string, pageToken []byte) ([]*taskv1.DispatchCompensationClaimState, []byte, error)
	// QueryDispatchParams reads task params dispatch.
	QueryDispatchParams(ctx context.Context) (*taskv1.DispatchParamsV1, error)
	// QueryCandidateWeightParams reads task params weights.
	QueryCandidateWeightParams(ctx context.Context) (*taskv1.CandidateWeightParamsV1, error)
	// QueryCandidatePoolSnapshotMember reads one operator's membership and weight in a pool snapshot.
	QueryCandidatePoolSnapshotMember(ctx context.Context, key CandidatePoolMemberKey) (*hubv1.CandidatePoolSnapshotMemberViewV1, error)
	// QueryCandidatePoolMembers reads one page of a pool snapshot's members in slot order.
	QueryCandidatePoolMembers(ctx context.Context, snapshotID, pageToken []byte) ([]*hubv1.CandidatePoolMemberViewV1, []byte, error)
	// CandidatePoolSnapshotOfEpoch returns the snapshot the protocol event stream announced as the
	// candidate pool of epoch; ErrNotFound when none was seen.
	CandidatePoolSnapshotOfEpoch(ctx context.Context, epoch uint64) ([]byte, error)
	// QueryCandidatePoolSnapshot reads the header of one pool snapshot.
	QueryCandidatePoolSnapshot(ctx context.Context, snapshotID []byte) (*hubv1.CandidatePoolSnapshotViewV1, error)
	// QueryCurrentCandidatePool reads the ACTIVE pool snapshot the chain currently points to.
	QueryCurrentCandidatePool(ctx context.Context) (*hubv1.CandidatePoolSnapshotViewV1, error)
	// QueryBuilderCompensationAccount reads a Builder's compensation account.
	QueryBuilderCompensationAccount(ctx context.Context, builder string) (*hubv1.BuilderCompensationAccountState, error)
	// QueryVrfKey reads an operator's VRF keys in one participant domain (BUILDER, CORTEX, VALIDATOR).
	QueryVrfKey(ctx context.Context, participantType, operator string) (VrfKey, error)
	// QueryBeacon reads the beacon recorded at one height.
	QueryBeacon(ctx context.Context, height uint64) (*hubv1.BeaconState, error)

	// --- Broadcast signed Tx (Assign / OpenVerify / WorkerReveal / Settle / Register / Unbond) ---
	BroadcastTx(ctx context.Context, tx []byte) (TxResult, error)

	// --- Subscribe to chain events (AssignAccepted / OpenVerifyAccepted / WorkerRevealReceiptAccepted /
	// SettleAccepted (with task_verdict) / BuilderSetUpdated ...) ---
	Events() <-chan ChainEvent
}

// TaskEventTracker lets the Coordinator declare which compound task keys need
// a resumable Node event stream without coupling the base Client interface to
// the real transport implementation.
type TaskEventTracker interface {
	TrackTaskEvents(TaskKey) error
	UntrackTaskEvents(TaskKey)
}

// SessionEventTracker follows sessions for their session-level events (EventSessionScoped), for
// example every session bound to this Builder, independently of task tracking.
type SessionEventTracker interface {
	TrackSessionEvents(sessionID string) error
	UntrackSessionEvents(sessionID string)
}

// AudioToleranceParamsReader reads VerificationParamsV1.audio_duration_header_tolerance_bps (tag 126)
// from task.v1.Query/Params when present on chain (dev/C6/DESIGN.md §2.3, Issue 3).
type AudioToleranceParamsReader interface {
	QueryAudioDurationToleranceBps(ctx context.Context) (uint64, error)
}

type stubClient struct {
	log      *slog.Logger
	cfg      config.ChainConfig
	events   chan ChainEvent
	stopOnce sync.Once
}

// NewStub returns the stub chain client.
func NewStub(log *slog.Logger, cfg config.ChainConfig) Client {
	return &stubClient{log: log, cfg: cfg, events: make(chan ChainEvent)}
}

func (c *stubClient) Start(_ context.Context) error {
	c.log.Warn("chaincli STUB mode: node client not implemented yet",
		"grpc", configuredLabel(c.cfg.GRPCAddr),
		"chain_id", configuredLabel(c.cfg.ChainID))
	return nil
}

func (c *stubClient) Stop(_ context.Context) error {
	c.stopOnce.Do(func() {
		close(c.events)
	})
	return nil
}

// QueryEpochLengthBlocks has no chain to read in stub mode.
func (c *stubClient) QueryEpochLengthBlocks(context.Context) (uint64, error) {
	return 0, ErrNotSupportedOnChain
}

// QueryBuilderSetAtHeight has no source of truth to query in stub mode: it returns ErrNotFound
// rather than a fake set with "term equals height". The old stub returned
// BuilderSet{Epoch: epoch} because the input was the term itself; now the input is a
// height, and copying that would invent a nonexistent term.
func (c *stubClient) QueryBuilderSetAtHeight(_ context.Context, height uint64) (BuilderSet, error) {
	c.log.Debug("query builder set at height (stub)", "height", height)
	return BuilderSet{}, ErrNotFound
}

func (c *stubClient) QueryTaskBuilders(_ context.Context, key TaskKey) (TaskBuilderSelectionState, error) {
	if err := key.Validate(); err != nil {
		return TaskBuilderSelectionState{}, err
	}
	return TaskBuilderSelectionState{TaskID: key.TaskID}, ErrNotFound
}

func (c *stubClient) QueryTaskBuildersByID(_ context.Context, taskID string) (TaskBuilderSelectionState, error) {
	if taskID == "" {
		return TaskBuilderSelectionState{}, ErrInvalidTaskKey
	}
	return TaskBuilderSelectionState{TaskID: taskID}, ErrNotFound
}

// QueryTaskMaxVerifyRound has no chain to ask in stub mode; callers fail closed.
func (c *stubClient) QueryTaskMaxVerifyRound(context.Context, string) (uint32, error) {
	return 0, ErrNotFound
}

// QueryInferReceipt has no chain to ask in stub mode.
func (c *stubClient) QueryInferReceipt(context.Context, string) (AcceptedInferReceipt, error) {
	return AcceptedInferReceipt{}, ErrNotFound
}

// QueryVerifyCommit has no chain to ask in stub mode.
func (c *stubClient) QueryVerifyCommit(context.Context, string, uint32, string) (AcceptedVerifyCommit, error) {
	return AcceptedVerifyCommit{}, ErrNotFound
}

// QueryResultReceipt has no chain to ask in stub mode.
func (c *stubClient) QueryResultReceipt(context.Context, string, uint32, string) (AcceptedResultReceipt, error) {
	return AcceptedResultReceipt{}, ErrNotFound
}

// QueryTaskStage has no chain to ask in stub mode; callers fail closed.
func (c *stubClient) QueryTaskStage(context.Context, string) (TaskStage, error) {
	return TaskStage{}, ErrNotFound
}

// QueryVerifierCandidateWindow has no chain to ask in stub mode; callers keep their default.
func (c *stubClient) QueryVerifierCandidateWindow(context.Context, string, uint32) (VerifierWindow, error) {
	return VerifierWindow{}, ErrNotFound
}

// QueryEvidenceCleanup has no chain to ask in stub mode; ErrNotFound keeps every object on the
// pre-chain retention path.
func (c *stubClient) QueryEvidenceCleanup(context.Context, string) (EvidenceCleanupStatus, error) {
	return "", ErrNotFound
}

func (c *stubClient) QuerySettlementBuilderGraceBlocks(context.Context) (uint64, error) {
	return 0, ErrNotFound
}

// AccountPubKey has no chain to ask in stub mode; callers fail closed.
func (c *stubClient) AccountPubKey(context.Context, string) ([]byte, error) {
	return nil, ErrNotSupportedOnChain
}

// QueryOutputStreamLimits has no chain to ask in stub mode; callers fail closed.
func (c *stubClient) QueryOutputStreamLimits(context.Context) (OutputStreamLimits, error) {
	return OutputStreamLimits{}, ErrNotSupportedOnChain
}

// BlockHash has no chain to ask in stub mode; callers fail closed.
func (c *stubClient) BlockHash(context.Context, int64) ([]byte, error) {
	return nil, ErrNotSupportedOnChain
}

func (c *stubClient) QueryServiceMaterialExpiryBlocks(context.Context) (uint64, error) {
	return 0, ErrNotFound
}

func (c *stubClient) QueryBuilder(_ context.Context, address string) (BuilderState, error) {
	return BuilderState{Address: address}, ErrNotFound
}

func (c *stubClient) QueryCurrentServiceKey(_ context.Context, participantType, operatorAddress string) (ServiceKeyState, error) {
	return ServiceKeyState{ParticipantType: participantType, OperatorAddress: operatorAddress}, ErrNotFound
}

func (c *stubClient) QueryCortexNode(_ context.Context, operatorAddress string) (CortexNodeState, error) {
	return CortexNodeState{OperatorAddress: operatorAddress}, ErrNotFound
}

func (c *stubClient) QueryServiceDescriptor(_ context.Context, participantType, operatorAddress string, descriptorVersion uint64) (ServiceDescriptorState, error) {
	return ServiceDescriptorState{ParticipantType: participantType, OperatorAddress: operatorAddress, DescriptorVersion: descriptorVersion}, ErrNotFound
}

func (c *stubClient) QueryProfile(_ context.Context, modelID string, profileVersion uint32) (ProfileState, error) {
	return ProfileState{ModelID: modelID, ProfileVersion: profileVersion}, ErrNotFound
}

func (c *stubClient) LatestHeight(context.Context) (uint64, error) { return 0, ErrNotSupportedOnChain }

func (c *stubClient) QueryTask(_ context.Context, key TaskKey) (OnChainTask, error) {
	if err := key.Validate(); err != nil {
		return OnChainTask{}, err
	}
	c.log.Debug("query task (stub)", "session_id", key.SessionID, "task_id", key.TaskID)
	return OnChainTask{SessionID: key.SessionID, TaskID: key.TaskID}, nil
}

func (c *stubClient) QueryTaskByID(_ context.Context, taskID string) (OnChainTask, error) {
	if taskID == "" {
		return OnChainTask{}, ErrInvalidTaskKey
	}
	return OnChainTask{TaskID: taskID}, ErrNotFound
}

func (c *stubClient) QuerySettlementBuildFacts(_ context.Context, key TaskKey) (SettlementBuildFacts, error) {
	if err := key.Validate(); err != nil {
		return SettlementBuildFacts{}, err
	}
	return SettlementBuildFacts{}, ErrNotFound
}

func (c *stubClient) QueryTimeoutBucket(_ context.Context, bucketKey string, version, _ uint64) (TimeoutBucketState, error) {
	return TimeoutBucketState{BucketKey: bucketKey, Version: version}, ErrNotFound
}

func (c *stubClient) Simulate(_ context.Context, tx []byte) (SimResult, error) {
	c.log.Debug("simulate tx (stub)", "bytes", len(tx))
	return SimResult{OK: true}, nil
}

func (c *stubClient) AccountInfo(_ context.Context, address string) (AccountInfo, error) {
	c.log.Debug("account info (stub)", "address", address)
	return AccountInfo{}, nil
}

func (c *stubClient) BroadcastTx(_ context.Context, tx []byte) (TxResult, error) {
	c.log.Debug("broadcast tx (stub)", "bytes", len(tx))
	return TxResult{Code: 0, RawLog: "stub: not broadcast"}, nil
}

func (c *stubClient) Events() <-chan ChainEvent { return c.events }
