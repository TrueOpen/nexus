package auditmat

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/wire/auditmaterial"
	"github.com/TrueOpen/wire/dispatch"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/c4heartbeat"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/s3lock"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

// ErrNotFound is a chain answer that the task (or row) does not exist. The
// Chain implementation wraps it so that the service can tell a caller's
// unknown task (a business reject) from a chain outage.
var ErrNotFound = errors.New("auditmat: not found on chain")

// Chain is what the material plane reads from the chain.
type Chain interface {
	LatestHeight(ctx context.Context) (uint64, error)
	// AuditMaterial is task.v1.Query/V1AuditMaterial.
	AuditMaterial(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error)
	// Facts are the task's order and receipt facts (see FactsFromChain).
	Facts(ctx context.Context, taskID []byte) (TaskFacts, error)
	// TaskBuilders is the task's frozen selected_task_builders.
	TaskBuilders(ctx context.Context, taskID []byte) ([]string, error)
}

// Keys verifies a caller's request signature against its current ACTIVE
// service key on chain.
type Keys interface {
	VerifyRequest(ctx context.Context, participantType, operator string, nonce uint64, digest [32]byte, signature []byte) error
}

// KeyTarget is the Worker's AuditKeyService as the signed confirmation named
// it (AuditUploadConfirmRequestV1 fields 10 and 11).
type KeyTarget struct {
	Worker     string
	Endpoint   string
	CertSHA256 []byte
}

// KeyFetcher calls the winner Worker's AuditKeyService over TLS pinned to
// the certificate hash of the target.
type KeyFetcher interface {
	FetchAuditKey(ctx context.Context, target KeyTarget, taskID []byte) (auditmaterial.Key, error)
}

// PanelView answers the C3 panel questions. C3 is not implemented on this
// branch; see DenyPanel.
type PanelView interface {
	// MayDownload reports whether verifier is a main Verifier of the task, an
	// activated substitute, or a reference machine while the reference stage
	// is open.
	MayDownload(ctx context.Context, taskID []byte, verifier string, round uint32) (bool, error)
	InReferenceStage(ctx context.Context, taskID []byte) (bool, error)
}

// DenyPanel refuses every download and reports no reference stage (the chain
// refuses a ruling against the Worker in the reference stage on its own).
type DenyPanel struct{}

// MayDownload refuses.
func (DenyPanel) MayDownload(context.Context, []byte, string, uint32) (bool, error) {
	return false, nil
}

// InReferenceStage reports false.
func (DenyPanel) InReferenceStage(context.Context, []byte) (bool, error) { return false, nil }

// DC is one data center's S3 gateway.
type DC struct {
	ID string
	S3 *s3lock.Client
}

// Config of the service.
type Config struct {
	ChainID string
	// BuilderOperator is this Builder's operator address (receipt field 10).
	BuilderOperator string
	AddressPrefix   string
	MaxBundleBytes  uint64
	TicketTTL       time.Duration
	ConfirmGrace    time.Duration
	DownloadTTL     time.Duration
	LockRetention   time.Duration
	ReplayWindow    time.Duration
	// HeightWait bounds how long a re-upload confirmation waits for the chain
	// to pass the re-upload request height (H2); HeightPoll is its poll step.
	HeightWait time.Duration
	HeightPoll time.Duration
	// KeyMirror keeps the per-object keys in ramfs across a restart (H5);
	// nil keeps them in memory only (tests).
	KeyMirror *KeyStore
	Now       func() time.Time

	// ConfirmMemoryBytes bounds the memory of the confirmations in progress
	// (C4 code audit round 3 R3): each holds about three times its envelope.
	ConfirmMemoryBytes uint64
}

func (c *Config) defaults() {
	if c.MaxBundleBytes == 0 {
		c.MaxBundleBytes = 256 << 20
	}
	if c.ConfirmMemoryBytes == 0 {
		c.ConfirmMemoryBytes = 1 << 30
	}
	if c.TicketTTL == 0 {
		c.TicketTTL = 90 * time.Second
	}
	if c.ConfirmGrace == 0 {
		c.ConfirmGrace = 5 * time.Minute
	}
	if c.DownloadTTL == 0 {
		c.DownloadTTL = 60 * time.Second
	}
	if c.LockRetention == 0 {
		c.LockRetention = 48 * time.Hour
	}
	if c.ReplayWindow == 0 {
		c.ReplayWindow = 2 * time.Minute
	}
	if c.HeightWait == 0 {
		c.HeightWait = 3 * time.Second
	}
	if c.HeightPoll == 0 {
		c.HeightPoll = 100 * time.Millisecond
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.AddressPrefix == "" {
		c.AddressPrefix = "trueopen"
	}
}

type ticket struct {
	nonce      string
	taskHex    string
	worker     string
	cipherHash [32]byte
	size       uint64
	isReupload bool
	dc         *DC
	stagingKey string
	expires    time.Time
	// replica: the bundle is already locked on chain; this upload only makes
	// a copy of it here (replica.go).
	replica bool
}

// dcState is the probe state of one data center (M6).
type dcState struct {
	fails  int
	lastOK time.Time
}

// Service is the Task Builder's AuditMaterialService and the material
// lifecycle behind it.
type Service struct {
	cfg     Config
	chain   Chain
	keys    Keys
	signer  servicekey.Signer
	fetcher KeyFetcher
	panel   PanelView
	store   *Store
	dcs     []*DC
	monitor *c4heartbeat.Monitor
	log     *slog.Logger
	started time.Time

	// commitMu serializes the compare-and-write of a phase record with the
	// signing of its receipt, so that one bundle has one stored receipt.
	commitMu sync.Mutex

	mu      sync.Mutex
	tickets map[string]*ticket
	// auditKeys are the per-object keys by keyID(task, bundle); mirrored in
	// cfg.KeyMirror when set.
	auditKeys map[string]*auditmaterial.Key
	dcState   map[string]*dcState
	// confirming holds the nonces of confirmations in progress; the sweep
	// leaves their ticket records alone (N6).
	confirming map[string]bool
	// confirmingLocked counts the confirmations in progress by the locked
	// key they copy to: the sweep never drops a locked copy one of them may
	// be about to record, whatever ticket it swept.
	confirmingLocked map[string]int
	// budget bounds the memory of the confirmations in progress (R3).
	budget *memoryBudget
	// observer learns the outcome of every authenticated download request
	// (package B); nil when none is set.
	observer ServeObserver
	// proxy streams the locked objects to the Verifiers (package B); nil
	// leaves the downloads to presigned storage addresses.
	proxy *downloadProxy
	// lastHeight is the last chain height read (round-01 D1-b).
	lastHeight atomic.Uint64
	// replicas is set by EnableReplicas (replica.go).
	replicas atomic.Pointer[replicaPlane]
}

// ServeOutcome is how this Task Builder answered one authenticated download
// request.
type ServeOutcome int

const (
	// ServeRefused: the chain's answer refused it (the caller holds no seat,
	// the material is not locked, another Task Builder holds it).
	ServeRefused ServeOutcome = iota
	// ServeFault: this Task Builder failed it (its panel view could not be
	// read, the chain view, its own record, the object, the key, the presign
	// or the proxy failed).
	ServeFault
	// ServeIssued: a download address (and the key) was returned.
	ServeIssued
	// ServeCancelled: the caller went away before the answer (its own
	// choice; not this Task Builder's fault).
	ServeCancelled
	// ServeOverQuota: the Verifier already holds its whole quota on the task
	// (streams or unused addresses, round-02 N1): its own refusal.
	ServeOverQuota
)

// ServeObserver learns how this Task Builder served each Verifier (package B,
// 第 6 项, LEAD_DECISIONS 第 1 条): every authenticated download request, and
// every complete delivery of the locked object through the download proxy
// (EnableDownloadProxy). The recheck rules a report false only when this Task
// Builder saw the reporter receive the whole object before the report (see
// internal/v1material). Called on the request goroutine; it must be quick.
type ServeObserver interface {
	ObserveServe(taskID []byte, verifier string, height uint64, outcome ServeOutcome, why string)
	// ObserveDelivered: the proxy wrote all bytes of the locked bundle
	// bundleHash (size bytes) to verifier.
	ObserveDelivered(taskID []byte, verifier string, height uint64, bundleHash []byte, size uint64)
}

// SetServeObserver sets the download observer (nil removes it).
func (s *Service) SetServeObserver(o ServeObserver) {
	s.mu.Lock()
	s.observer = o
	s.mu.Unlock()
}

func (s *Service) serveObserver() ServeObserver {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.observer
}

func (s *Service) observeServe(ctx context.Context, m *nexusv1.AuditDownloadRequestV1, outcome ServeOutcome, why string) {
	if outcome == ServeFault && ctx.Err() != nil {
		outcome = ServeCancelled
	}
	if o := s.serveObserver(); o != nil {
		o.ObserveServe(m.GetTaskId(), m.GetVerifierOperatorAddress(), s.height(context.WithoutCancel(ctx)), outcome, why)
	}
}

// New builds the service. panel may be nil (DenyPanel). Keys found in the
// ramfs mirror are loaded.
func New(cfg Config, chain Chain, keys Keys, signer servicekey.Signer, fetcher KeyFetcher, panel PanelView, store *Store, dcs []*DC, monitor *c4heartbeat.Monitor, log *slog.Logger) *Service {
	cfg.defaults()
	if panel == nil {
		panel = DenyPanel{}
	}
	if monitor == nil {
		monitor = c4heartbeat.NewMonitor()
	}
	if log == nil {
		log = slog.Default()
	}
	s := &Service{cfg: cfg, chain: chain, keys: keys, signer: signer, fetcher: fetcher, panel: panel, store: store, dcs: dcs,
		monitor: monitor, log: log, started: cfg.Now(), tickets: map[string]*ticket{}, auditKeys: map[string]*auditmaterial.Key{},
		dcState: map[string]*dcState{}, confirming: map[string]bool{}, confirmingLocked: map[string]int{}, budget: newMemoryBudget(int64(min(cfg.ConfirmMemoryBytes, 1<<62)))}
	if cfg.KeyMirror != nil {
		loaded, err := cfg.KeyMirror.Load()
		if err != nil {
			log.Warn("audit key mirror not loaded; keys are fetched back from the Workers", "error", err)
		}
		for id, k := range loaded {
			held := k
			s.auditKeys[id] = &held
		}
	}
	return s
}

// Monitor returns the confirmation monitor the heartbeat gates read.
func (s *Service) Monitor() *c4heartbeat.Monitor { return s.monitor }

func keyID(taskHex, bundleHex string) string { return taskHex + "-" + bundleHex }

// failure kinds: a business error is the caller's fault or a deterministic
// refusal (not counted), an internal error is the Builder's.
type rpcError struct {
	code     connect.Code
	business bool
	signer   bool
	err      error
}

func (e *rpcError) Error() string { return e.err.Error() }
func (e *rpcError) Unwrap() error { return e.err }

func business(code connect.Code, format string, args ...any) error {
	return &rpcError{code: code, business: true, err: fmt.Errorf(format, args...)}
}

// errStoredBytesDiffer answers a confirmation whose stored object is not the declared one. The
// Worker or the storage may be at fault, so no failed check is named: a Worker gives up on a bundle
// with a failed check, and takes this error to the next Task Builder.
var errStoredBytesDiffer = business(connect.CodeFailedPrecondition, "the stored object is not the declared bundle")

func internal(format string, args ...any) error {
	return &rpcError{code: connect.CodeUnavailable, err: fmt.Errorf(format, args...)}
}

// fault classifies an error of a dependency (chain, S3, service key lookup)
// for the heartbeat self-check (C4 code audit H1). Only a genuine local fault
// counts as internal: a chain or S3 outage (5xx, transport error, timeout of
// our own client). A caller that went away, an unknown task, an invalid
// argument, a conflict (412) or any other 4xx answer is a business reject.
func (s *Service) fault(ctx context.Context, what string, err error) error {
	var re *rpcError
	if errors.As(err, &re) {
		return err
	}
	if ctx.Err() != nil {
		return business(connect.CodeCanceled, "%s: the request ended: %v", what, err)
	}
	if errors.Is(err, ErrNotFound) {
		return business(connect.CodeNotFound, "%s: not found", what)
	}
	switch code := connect.CodeOf(err); code {
	case connect.CodeNotFound, connect.CodeInvalidArgument, connect.CodeFailedPrecondition, connect.CodeAlreadyExists,
		connect.CodePermissionDenied, connect.CodeUnauthenticated, connect.CodeOutOfRange, connect.CodeCanceled:
		return business(code, "%s: %v", what, err)
	}
	var se *s3lock.Error
	if errors.As(err, &se) && se.Status >= 400 && se.Status < 500 {
		return business(connect.CodeFailedPrecondition, "%s: %v", what, err)
	}
	return internal("%s: %v", what, err)
}

func outcomeOf(err error) c4heartbeat.Outcome {
	if err == nil {
		return c4heartbeat.OutcomeOK
	}
	var e *rpcError
	if errors.As(err, &e) {
		switch {
		case e.business:
			return c4heartbeat.OutcomeBusiness
		case e.signer:
			return c4heartbeat.OutcomeSigner
		}
	}
	return c4heartbeat.OutcomeInternal
}

func connectErr(err error) error {
	var e *rpcError
	if errors.As(err, &e) {
		return connect.NewError(e.code, e.err)
	}
	return connect.NewError(connect.CodeInternal, err)
}

// height is the chain height, or the last one read when the chain does not
// answer (0 only before the first answer).
func (s *Service) height(ctx context.Context) uint64 {
	h, err := s.chain.LatestHeight(ctx)
	if err != nil || h == 0 {
		return s.lastHeight.Load()
	}
	for {
		old := s.lastHeight.Load()
		if h <= old || s.lastHeight.CompareAndSwap(old, h) {
			return h
		}
	}
}

// checkAddress refuses an operator address that is not a canonical Bech32
// address of this chain's prefix before any chain lookup (H1: a garbage
// address must not turn into a failed key query).
func (s *Service) checkAddress(field, addr string) error {
	if _, err := nodecontract.CanonicalOperatorAddressBytes(field, addr); err != nil || !strings.HasPrefix(addr, s.cfg.AddressPrefix+"1") {
		return business(connect.CodeInvalidArgument, "UNAUTHORIZED: %s is not an address of this chain", field)
	}
	return nil
}

// authenticate checks schema, chain id, replay window and the signature of a
// signed request.
func (s *Service) authenticate(ctx context.Context, msg proto.Message, name, participant, operator, chainID string, schema uint32, issuedMs, nonce uint64, signature []byte) error {
	if schema != 1 || chainID != s.cfg.ChainID {
		return business(connect.CodeInvalidArgument, "schema_version or chain_id mismatch")
	}
	issued := time.UnixMilli(int64(issuedMs))
	if d := s.cfg.Now().Sub(issued); d > s.cfg.ReplayWindow || d < -s.cfg.ReplayWindow {
		return business(connect.CodePermissionDenied, "issued_unix_ms is outside the replay window")
	}
	if err := s.checkAddress("operator address", operator); err != nil {
		return err
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	if err != nil {
		return business(connect.CodeInvalidArgument, "request encoding: %v", err)
	}
	digest, err := dispatch.SigningDigest(name, raw)
	if err != nil {
		return business(connect.CodeInvalidArgument, "request projection: %v", err)
	}
	if err := s.keys.VerifyRequest(ctx, participant, operator, nonce, digest, signature); err != nil {
		if errors.Is(err, servicekey.ErrAuthority) && ctx.Err() == nil {
			return internal("service key lookup: %v", err)
		}
		return business(connect.CodeUnauthenticated, "UNAUTHORIZED: %v", err)
	}
	return nil
}

func phaseAwaits(view *taskv1.V1AuditMaterialViewV1, isReupload bool) bool {
	if view == nil || !view.GetAuditKnown() || !view.GetSampled() || !view.GetMaterialKnown() ||
		view.GetConclusion() != taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED {
		return false
	}
	lock := view.GetMaterial()
	switch lock.GetPhase() {
	case taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_UPLOAD:
		return !isReupload
	case taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_REUPLOAD:
		return isReupload
	case taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_LATE:
		return isReupload == lock.GetAwaitingReuploadReceipt()
	}
	return false
}

// awaitedPhase is the phase the chain awaits for an upload of the given kind.
func awaitedPhase(view *taskv1.V1AuditMaterialViewV1, isReupload bool) Phase {
	if !isReupload {
		return Phase{}
	}
	return Phase{IsReupload: true, RequestedHeight: view.GetMaterial().GetReuploadRequestedHeight()}
}

// selected checks that this Builder is one of the task's selected Task
// Builders (H2): a receipt of any other Builder is refused by the chain.
func (s *Service) selected(ctx context.Context, taskID []byte) error {
	builders, err := s.chain.TaskBuilders(ctx, taskID)
	if err != nil {
		return s.fault(ctx, "task builders", err)
	}
	if !slices.Contains(builders, s.cfg.BuilderOperator) {
		return business(connect.CodePermissionDenied, "UNAUTHORIZED: this Task Builder is not selected for the task")
	}
	return nil
}

// IssueAuditUploadTicket implements the RPC.
func (s *Service) IssueAuditUploadTicket(ctx context.Context, req *connect.Request[nexusv1.AuditUploadTicketRequestV1]) (*connect.Response[nexusv1.AuditUploadTicketResponseV1], error) {
	resp, err := s.issue(ctx, req.Msg)
	s.monitor.Record(s.height(ctx), outcomeOf(err))
	if err != nil {
		return nil, connectErr(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *Service) issue(ctx context.Context, m *nexusv1.AuditUploadTicketRequestV1) (*nexusv1.AuditUploadTicketResponseV1, error) {
	if len(m.GetTaskId()) != 32 || len(m.GetBundleCipherSha256()) != 32 {
		return nil, business(connect.CodeInvalidArgument, "task_id and bundle_cipher_sha256 must be 32 bytes")
	}
	if m.GetBundleSizeBytes() == 0 || m.GetBundleSizeBytes() > s.cfg.MaxBundleBytes {
		return nil, business(connect.CodeInvalidArgument, "INVALID_MATERIAL_BUNDLE: bundle_size_bytes out of range")
	}
	if _, err := auditmaterial.ChunkCount(m.GetBundleSizeBytes()); err != nil {
		return nil, business(connect.CodeInvalidArgument, "INVALID_MATERIAL_BUNDLE: %v", err)
	}
	if err := s.authenticate(ctx, m, "nexus.v1.AuditUploadTicketRequestV1", servicekey.ParticipantCortex, m.GetWorkerOperatorAddress(),
		m.GetChainId(), m.GetSchemaVersion(), m.GetIssuedUnixMs(), m.GetServiceAuthorizationNonce(), m.GetServiceSignature()); err != nil {
		return nil, err
	}
	view, err := s.chain.AuditMaterial(ctx, m.GetTaskId())
	if err != nil {
		return nil, s.fault(ctx, "chain view", err)
	}
	if view.GetMaterial().GetWorker() != m.GetWorkerOperatorAddress() {
		return nil, business(connect.CodePermissionDenied, "UNAUTHORIZED: caller is not the task's Worker")
	}
	replica := !phaseAwaits(view, m.GetIsReupload()) && s.awaitsReplicaUpload(view, m.GetBundleCipherSha256(), m.GetBundleSizeBytes())
	if !replica && !phaseAwaits(view, m.GetIsReupload()) {
		return nil, business(connect.CodeFailedPrecondition, "the chain does not await this upload (phase or is_reupload)")
	}
	if err := s.selected(ctx, m.GetTaskId()); err != nil {
		return nil, err
	}
	th := taskHex(m.GetTaskId())
	if replica {
		if _, found, err := s.store.Record(th, hex.EncodeToString(m.GetBundleCipherSha256())); err != nil {
			return nil, internal("store: %v", err)
		} else if found {
			return nil, business(connect.CodeAlreadyExists, "the locked bundle is already kept here")
		}
	} else if rec, found, err := s.store.PhaseRecord(th, awaitedPhase(view, m.GetIsReupload())); err != nil {
		return nil, internal("store: %v", err)
	} else if found && rec.BundleHash != hex.EncodeToString(m.GetBundleCipherSha256()) {
		return nil, business(connect.CodeFailedPrecondition, "another bundle is already confirmed for this task and phase")
	}
	now := s.cfg.Now()
	dc := s.pickDC(now)
	if dc == nil {
		return nil, internal("no data center configured")
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, internal("nonce: %v", err)
	}
	nonceHex := hex.EncodeToString(nonce)
	stagingKey := stagingKeyOf(s.cfg.BuilderOperator, nonceHex, th)
	putURL, headers, err := dc.S3.PresignUpload(stagingKey, m.GetBundleSizeBytes(), s.cfg.TicketTTL)
	if err != nil {
		return nil, internal("presign: %v", err)
	}
	bundleHex := hex.EncodeToString(m.GetBundleCipherSha256())
	if err := s.store.PutTicket(TicketRecord{Nonce: nonceHex, TaskID: th, DCID: dc.ID, StagingKey: stagingKey, IssuedHeight: s.height(ctx),
		BundleHash: bundleHex, LockedKey: lockedKeyOf(s.cfg.BuilderOperator, th, bundleHex)}); err != nil {
		return nil, internal("wal: %v", err)
	}
	t := &ticket{nonce: nonceHex, taskHex: th, worker: m.GetWorkerOperatorAddress(), size: m.GetBundleSizeBytes(), isReupload: m.GetIsReupload(),
		dc: dc, stagingKey: stagingKey, expires: now.Add(s.cfg.TicketTTL), replica: replica}
	copy(t.cipherHash[:], m.GetBundleCipherSha256())
	s.mu.Lock()
	s.tickets[nonceHex] = t
	for k, old := range s.tickets {
		if now.After(old.expires.Add(s.cfg.ConfirmGrace)) {
			delete(s.tickets, k)
		}
	}
	s.mu.Unlock()
	out := &nexusv1.AuditUploadTicketResponseV1{UploadNonce: nonce, PutUrl: putURL, ExpiresUnixMs: uint64(t.expires.UnixMilli()), DcId: dc.ID}
	for _, name := range []string{"If-None-Match", "Content-Length"} {
		out.RequiredHeaders = append(out.RequiredHeaders, &nexusv1.AuditHeaderV1{Name: name, Value: headers[name]})
	}
	return out, nil
}

// ConfirmAuditMaterialUpload implements the RPC.
func (s *Service) ConfirmAuditMaterialUpload(ctx context.Context, req *connect.Request[nexusv1.AuditUploadConfirmRequestV1]) (*connect.Response[nexusv1.AuditUploadConfirmResponseV1], error) {
	id := s.monitor.Begin(s.cfg.Now())
	resp, err := s.confirm(ctx, req.Msg, id)
	outcome := outcomeOf(err)
	if err == nil && resp.GetFailedCheckItem() != 0 {
		// The Worker's own invalid bundle (INVALID_MATERIAL_BUNDLE).
		outcome = c4heartbeat.OutcomeBusiness
	}
	s.monitor.End(id, s.cfg.Now(), s.height(ctx), outcome)
	if err != nil {
		return nil, connectErr(err)
	}
	return connect.NewResponse(resp), nil
}

// keyTarget validates the signed AuditKeyService endpoint of a confirmation.
func keyTarget(worker string, m *nexusv1.AuditUploadConfirmRequestV1) (KeyTarget, error) {
	u, err := url.Parse(m.GetKeyServiceEndpoint())
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return KeyTarget{}, business(connect.CodeInvalidArgument, "key_service_endpoint must be an https URL")
	}
	if len(m.GetKeyServiceTlsCertSha256()) != 32 {
		return KeyTarget{}, business(connect.CodeInvalidArgument, "key_service_tls_cert_sha256 must be 32 bytes")
	}
	return KeyTarget{Worker: worker, Endpoint: m.GetKeyServiceEndpoint(), CertSHA256: append([]byte(nil), m.GetKeyServiceTlsCertSha256()...)}, nil
}

func (s *Service) confirm(ctx context.Context, m *nexusv1.AuditUploadConfirmRequestV1, monitorID uint64) (*nexusv1.AuditUploadConfirmResponseV1, error) {
	if len(m.GetTaskId()) != 32 {
		return nil, business(connect.CodeInvalidArgument, "task_id must be 32 bytes")
	}
	if err := s.authenticate(ctx, m, "nexus.v1.AuditUploadConfirmRequestV1", servicekey.ParticipantCortex, m.GetWorkerOperatorAddress(),
		m.GetChainId(), m.GetSchemaVersion(), m.GetIssuedUnixMs(), m.GetServiceAuthorizationNonce(), m.GetServiceSignature()); err != nil {
		return nil, err
	}
	key, err := auditmaterial.KeyFromBytes(m.GetAuditKey())
	if err != nil {
		return nil, business(connect.CodeInvalidArgument, "INVALID_MATERIAL_BUNDLE: audit_key must be 44 bytes")
	}
	defer key.Zero()
	target, err := keyTarget(m.GetWorkerOperatorAddress(), m)
	if err != nil {
		return nil, err
	}
	var taskID [32]byte
	copy(taskID[:], m.GetTaskId())
	fp := auditmaterial.Fingerprint(s.cfg.ChainID, taskID, key)
	th := taskHex(m.GetTaskId())
	nonceHex := hex.EncodeToString(m.GetUploadNonce())
	now := s.cfg.Now()
	s.mu.Lock()
	t, ok := s.tickets[nonceHex]
	var inFlight string
	if ok {
		delete(s.tickets, nonceHex) // one confirmation per ticket
		s.confirming[nonceHex] = true
		inFlight = lockedKeyOf(s.cfg.BuilderOperator, t.taskHex, hex.EncodeToString(t.cipherHash[:]))
		s.confirmingLocked[inFlight]++
	}
	s.mu.Unlock()
	if ok {
		defer func() {
			s.mu.Lock()
			delete(s.confirming, nonceHex)
			if s.confirmingLocked[inFlight]--; s.confirmingLocked[inFlight] <= 0 {
				delete(s.confirmingLocked, inFlight)
			}
			s.mu.Unlock()
		}()
	}
	if !ok {
		// A retried confirmation (its reply was lost) returns the receipt of
		// the bundle sealed with this key, unchanged.
		records, err := s.store.TaskRecords(th)
		if err != nil {
			return nil, internal("store: %v", err)
		}
		for _, rec := range records {
			if rec.Worker == m.GetWorkerOperatorAddress() && rec.KeyFingerprint == hex.EncodeToString(fp[:]) {
				if rec.Replica {
					// A copy has no receipt; the chain has the one it locked.
					return &nexusv1.AuditUploadConfirmResponseV1{}, nil
				}
				return s.receiptOf(rec, taskID)
			}
		}
		return nil, business(connect.CodeFailedPrecondition, "TICKET_EXPIRED: unknown or consumed upload_nonce")
	}
	// N4: the confirmation's work grows with the envelope; its latency gate
	// allows for the declared size.
	s.monitor.Sized(monitorID, t.size)
	if t.taskHex != th || t.worker != m.GetWorkerOperatorAddress() {
		return nil, business(connect.CodePermissionDenied, "UNAUTHORIZED: ticket belongs to another task or Worker")
	}
	if now.After(t.expires.Add(s.cfg.ConfirmGrace)) {
		return nil, business(connect.CodeFailedPrecondition, "TICKET_EXPIRED")
	}
	view, err := s.chain.AuditMaterial(ctx, m.GetTaskId())
	if err != nil {
		return nil, s.fault(ctx, "chain view", err)
	}
	if !t.replica && !phaseAwaits(view, t.isReupload) {
		return nil, business(connect.CodeFailedPrecondition, "the chain no longer awaits this upload")
	}
	if err := s.selected(ctx, m.GetTaskId()); err != nil {
		return nil, err
	}
	if t.replica {
		return s.confirmReplica(ctx, m.GetTaskId(), t, view, key, fp, target)
	}
	phase := awaitedPhase(view, t.isReupload)
	bundleHex := hex.EncodeToString(t.cipherHash[:])
	// S1: one bundle per task and phase.
	if rec, found, err := s.store.PhaseRecord(th, phase); err != nil {
		return nil, internal("store: %v", err)
	} else if found {
		s.dropStaging(ctx, t)
		if rec.BundleHash != bundleHex {
			return nil, business(connect.CodeFailedPrecondition, "another bundle is already confirmed for this task and phase")
		}
		if rec.KeyFingerprint != hex.EncodeToString(fp[:]) {
			return nil, business(connect.CodePermissionDenied, "UNAUTHORIZED: the bundle was confirmed under another key")
		}
		return s.receiptOf(rec, taskID)
	}
	facts, err := s.chain.Facts(ctx, m.GetTaskId())
	if err != nil {
		return nil, s.fault(ctx, "task facts", err)
	}
	// R3: the confirmation reads the whole envelope, opens and unpacks it;
	// large ones wait for memory. The wait is not counted against this
	// Builder's confirmation latency (it only waits for other confirmations,
	// whose own latency is counted).
	waitFrom := s.cfg.Now()
	s.monitor.Waiting(monitorID, waitFrom)
	weight, err := s.budget.acquire(ctx, int64(min(t.size, 1<<60))*3)
	s.monitor.Waited(monitorID, s.cfg.Now().Sub(waitFrom))
	if err != nil {
		return nil, business(connect.CodeCanceled, "the caller went away while the confirmation waited for memory")
	}
	defer s.budget.release(weight)
	stagingVersion, stagingSize, err := t.dc.S3.Head(ctx, t.stagingKey, "")
	if err != nil {
		if s3lock.IsStatus(err, 404) {
			return nil, business(connect.CodeFailedPrecondition, "INVALID_MATERIAL_BUNDLE: nothing was uploaded")
		}
		return nil, s.fault(ctx, "staging head", err)
	}
	if stagingSize != t.size {
		s.dropStaging(ctx, t)
		return nil, errStoredBytesDiffer
	}
	lockedKey := lockedKeyOf(s.cfg.BuilderOperator, th, bundleHex)
	lockedVersion, err := t.dc.S3.LockCopy(ctx, t.stagingKey, stagingVersion, lockedKey, now.Add(s.cfg.LockRetention))
	if s3lock.IsStatus(err, 412) {
		// The same ciphertext is already locked (an earlier confirmation of
		// this bundle that did not finish): use that version; the hash check
		// below still decides.
		lockedVersion, _, err = t.dc.S3.Head(ctx, lockedKey, "")
	}
	if err != nil {
		return nil, s.fault(ctx, "lock copy", err)
	}
	// N6: from here the ticket record names a locked copy. It is dropped
	// once the bundle is recorded or its copy dropped; on any other way out
	// (a crash included) the sweep drops the copy if no record names it.
	settled := false
	defer func() {
		if settled {
			if err := s.store.DeleteTicket(t.nonce); err != nil {
				s.log.Warn("audit ticket record not deleted", "task", t.taskHex, "error", err)
			}
		}
	}()
	if _, err := deleteAllVersions(ctx, t.dc.S3, t.stagingKey, false); err != nil {
		s.log.Warn("audit staging object not deleted; the sweep retries", "task", t.taskHex, "error", err)
	}
	envelope, err := t.dc.S3.GetVersion(ctx, lockedKey, lockedVersion, t.size)
	if err != nil {
		return nil, s.fault(ctx, "locked read", err)
	}
	if sha256.Sum256(envelope) != t.cipherHash {
		s.dropLocked(ctx, th, bundleHex, t.dc, lockedKey, lockedVersion)
		settled = true
		return nil, errStoredBytesDiffer
	}
	checkFacts := resolveFacts(s.cfg.ChainID, taskID, key, envelope, facts)
	checkFacts.EnvelopeSize, checkFacts.EnvelopeHash = t.size, t.cipherHash
	result := auditmaterial.CheckEnvelope(envelope, key, checkFacts)
	result.Bundle.Zero()
	if !result.Passed() {
		s.dropLocked(ctx, th, bundleHex, t.dc, lockedKey, lockedVersion)
		settled = true
		s.log.Info("audit bundle refused", "task", th, "failed_check_item", result.Item)
		return &nexusv1.AuditUploadConfirmResponseV1{FailedCheckItem: result.Item}, nil
	}
	if len(facts.Unchecked) > 0 {
		s.log.Debug("audit bundle checks not stated by the chain", "task", th, "unchecked", facts.Unchecked)
	}
	floor := uint64(0)
	if t.isReupload {
		floor = phase.RequestedHeight
	}
	height, err := s.heightAbove(ctx, floor)
	if err != nil {
		return nil, err
	}
	builderMs := uint64(now.UnixMilli())
	rec := Record{
		TaskID: th, Worker: t.worker, DCID: t.dc.ID, LockedKey: lockedKey, LockedVersionID: lockedVersion,
		BundleHash: bundleHex, SizeBytes: t.size, IsReupload: t.isReupload, ReuploadRequestedHeight: phase.RequestedHeight,
		DrawHeight: view.GetDrawHeight(), KeyFingerprint: hex.EncodeToString(fp[:]), ReceivedHeightHint: height,
		BuilderUnixMs: builderMs, KeyServiceEndpoint: target.Endpoint, KeyServiceCertSHA256: hex.EncodeToString(target.CertSHA256),
	}
	entry := OutboxEntry{TaskID: th, BundleHash: bundleHex, SizeBytes: t.size, LockedAtHeight: height,
		IsReupload: t.isReupload, KeyFingerprint: rec.KeyFingerprint, EnqueuedUnixMs: now.UnixMilli()}

	s.commitMu.Lock()
	defer s.commitMu.Unlock()
	id := keyID(th, bundleHex)
	if s.cfg.KeyMirror != nil {
		if err := s.cfg.KeyMirror.Put(id, key); err != nil {
			return nil, internal("key mirror: %v", err)
		}
	}
	// Write-ahead: the record and the outbox entry are fsynced before any
	// receipt exists (C4 §2.1 第 1 条), compare-and-write per phase (S1).
	stored, existing, err := s.store.Commit(rec, entry)
	if errors.Is(err, ErrPhaseTaken) {
		// A concurrent confirmation took the phase with another bundle.
		if s.cfg.KeyMirror != nil {
			_ = s.cfg.KeyMirror.Destroy(id)
		}
		s.dropLocked(ctx, th, bundleHex, t.dc, lockedKey, lockedVersion)
		settled = true
		return nil, business(connect.CodeFailedPrecondition, "another bundle is already confirmed for this task and phase")
	}
	if err != nil {
		return nil, internal("wal: %v", err)
	}
	settled = true
	if existing && stored.KeyFingerprint != rec.KeyFingerprint {
		return nil, business(connect.CodePermissionDenied, "UNAUTHORIZED: the bundle was confirmed under another key")
	}
	held := key
	s.mu.Lock()
	s.replaceKeyLocked(id, &held)
	s.mu.Unlock()
	return s.receiptOfLocked(stored, taskID)
}

// receiptOf returns the stored receipt of a record, signing it once if the
// process stopped between the WAL and the signature.
func (s *Service) receiptOf(rec Record, taskID [32]byte) (*nexusv1.AuditUploadConfirmResponseV1, error) {
	s.commitMu.Lock()
	defer s.commitMu.Unlock()
	if current, found, err := s.store.Record(rec.TaskID, rec.BundleHash); err != nil {
		return nil, internal("store: %v", err)
	} else if found {
		rec = current
	}
	return s.receiptOfLocked(rec, taskID)
}

func (s *Service) receiptOfLocked(rec Record, taskID [32]byte) (*nexusv1.AuditUploadConfirmResponseV1, error) {
	if len(rec.Receipt) > 0 {
		receipt := &taskv1.SignedMaterialReceiptV1{}
		if err := proto.Unmarshal(rec.Receipt, receipt); err != nil {
			return nil, internal("stored receipt: %v", err)
		}
		return &nexusv1.AuditUploadConfirmResponseV1{Receipt: receipt}, nil
	}
	var fp [32]byte
	raw, _ := hex.DecodeString(rec.KeyFingerprint)
	copy(fp[:], raw)
	receipt, err := s.signReceipt(rec, taskID, fp)
	if err != nil {
		return nil, &rpcError{code: connect.CodeUnavailable, signer: true, err: fmt.Errorf("receipt signature: %w", err)}
	}
	signed, err := proto.Marshal(receipt)
	if err == nil {
		rec.Receipt = signed
		err = s.store.PutRecord(rec)
	}
	if err != nil {
		return nil, internal("store receipt: %v", err)
	}
	return &nexusv1.AuditUploadConfirmResponseV1{Receipt: receipt}, nil
}

// heightAbove returns the chain height once it is above floor (a re-upload
// receipt's received_height_hint must exceed reupload_requested_height, H2);
// when the chain does not advance within HeightWait it asks the Worker to
// retry instead of signing a receipt the chain must refuse.
func (s *Service) heightAbove(ctx context.Context, floor uint64) (uint64, error) {
	deadline := s.cfg.Now().Add(s.cfg.HeightWait)
	for {
		h, err := s.chain.LatestHeight(ctx)
		if err != nil {
			return 0, s.fault(ctx, "chain height", err)
		}
		if h > floor {
			return h, nil
		}
		if !s.cfg.Now().Before(deadline) {
			return 0, business(connect.CodeAborted, "the chain is not yet past the re-upload request height; retry")
		}
		select {
		case <-ctx.Done():
			return 0, business(connect.CodeCanceled, "the request ended")
		case <-time.After(s.cfg.HeightPoll):
		}
	}
}

// dropStaging deletes the staging object of a ticket and its ticket record.
func (s *Service) dropStaging(ctx context.Context, t *ticket) {
	if _, err := deleteAllVersions(ctx, t.dc.S3, t.stagingKey, false); err != nil {
		s.log.Warn("audit staging object not deleted; the sweep retries", "task", t.taskHex, "error", err)
		return
	}
	if err := s.store.DeleteTicket(t.nonce); err != nil {
		s.log.Warn("audit ticket record not deleted", "task", t.taskHex, "error", err)
	}
}

// objectScope is the key segment of a Task Builder's own objects: its
// operator address. Task Builders that share a bucket then never name the same
// object, so one Builder's sweep cannot delete a bundle another Builder locked
// (devnet 2026-12-15: three Builders on one bucket, the Worker's failed
// uploads left tickets of the same bundle at all three, and the sweep of two
// of them deleted the copy the third had locked and the chain held).
func objectScope(builder string) string {
	if builder == "" {
		return ""
	}
	return builder + "/"
}

// stagingKeyOf is the object key a ticket's upload is staged under.
func stagingKeyOf(builder, nonceHex, taskHex string) string {
	return "staging/" + objectScope(builder) + nonceHex + "/" + taskHex + ".tar.zst.enc"
}

// lockedKeyOf is the object key a confirmed bundle is locked under.
func lockedKeyOf(builder, taskHex, bundleHex string) string {
	return "locked/" + objectScope(builder) + taskHex + "/" + bundleHex + ".tar.zst.enc"
}

// dropLocked deletes a locked version that no record names.
func (s *Service) dropLocked(ctx context.Context, th, bundleHex string, dc *DC, lockedKey, version string) {
	if _, found, err := s.store.Record(th, bundleHex); err != nil || found {
		return
	}
	if err := dc.S3.DeleteVersion(ctx, lockedKey, version, true); err != nil && !s3lock.IsStatus(err, 404) {
		s.log.Warn("refused audit bundle not deleted", "task", th, "error", err)
	}
}

// deleteAllVersions deletes the versions of key one by one (a staging key
// holds at most one; the loop is bounded) and returns how many it deleted.
func deleteAllVersions(ctx context.Context, c *s3lock.Client, key string, bypass bool) (int, error) {
	deleted := 0
	for i := 0; i < 4; i++ {
		version, _, err := c.Head(ctx, key, "")
		if s3lock.IsStatus(err, 404) {
			return deleted, nil
		}
		if err != nil {
			return deleted, err
		}
		if version == "" {
			return deleted, errors.New("s3: head returned no version id")
		}
		if err := c.DeleteVersion(ctx, key, version, bypass); err != nil && !s3lock.IsStatus(err, 404) {
			return deleted, err
		}
		deleted++
	}
	return deleted, errors.New("s3: versions remain after four deletes")
}

func (s *Service) signReceipt(rec Record, taskID, fp [32]byte) (*taskv1.SignedMaterialReceiptV1, error) {
	if s.signer == nil {
		return nil, errors.New("no service key")
	}
	current := s.signer.Key()
	if current.Signer == nil || current.Revoked || current.Nonce == 0 {
		return nil, errors.New("no current service key")
	}
	var bundle [32]byte
	raw, _ := hex.DecodeString(rec.BundleHash)
	copy(bundle[:], raw)
	fields := auditmaterial.Receipt{
		SchemaVersion: auditmaterial.ReceiptSchemaVersion, ChainID: s.cfg.ChainID, TaskID: taskID,
		MaterialBundleHash: bundle, MaterialSizeBytes: rec.SizeBytes, DCID: rec.DCID,
		ReceivedHeightHint: rec.ReceivedHeightHint, BuilderUnixMs: rec.BuilderUnixMs, IsReupload: rec.IsReupload,
		BuilderOperatorAddress: s.cfg.BuilderOperator, ServiceAuthorizationNonce: current.Nonce,
		LockedVersionID: rec.LockedVersionID, AuditKeyFingerprint: fp,
	}
	digest, err := auditmaterial.ReceiptSigningDigest(fields)
	if err != nil {
		return nil, err
	}
	sig, err := current.Signer.SignDigest(digest)
	if err != nil {
		return nil, err
	}
	return &taskv1.SignedMaterialReceiptV1{
		SchemaVersion: fields.SchemaVersion, ChainId: fields.ChainID, TaskId: taskID[:], MaterialBundleHash: bundle[:],
		MaterialSizeBytes: rec.SizeBytes, DcId: rec.DCID, ReceivedHeightHint: rec.ReceivedHeightHint,
		BuilderUnixMs: rec.BuilderUnixMs, IsReupload: rec.IsReupload, BuilderOperatorAddress: s.cfg.BuilderOperator,
		ServiceAuthorizationNonce: current.Nonce, BuilderServiceSignature: sig, LockedVersionId: rec.LockedVersionID,
		AuditKeyFingerprint: fp[:],
	}, nil
}

func recordTarget(rec Record) KeyTarget {
	cert, _ := hex.DecodeString(rec.KeyServiceCertSHA256)
	return KeyTarget{Worker: rec.Worker, Endpoint: rec.KeyServiceEndpoint, CertSHA256: cert}
}

// keyFor returns a key for the record that matches the locked fingerprint and
// authenticates the first chunk: the held copy (memory, loaded from the ramfs
// mirror after a restart), else one fetched back from the Worker (C4 §1.2 第
// 2 条, N-7), which is then held and mirrored.
func (s *Service) keyFor(ctx context.Context, rec Record, view *taskv1.V1AuditMaterialViewV1, envelopeHead []byte) (auditmaterial.Key, error) {
	var taskID [32]byte
	raw, _ := hex.DecodeString(rec.TaskID)
	copy(taskID[:], raw)
	lockFP := view.GetMaterial().GetKeyFingerprint()
	ok := func(k auditmaterial.Key) bool {
		fp := auditmaterial.Fingerprint(s.cfg.ChainID, taskID, k)
		return bytes.Equal(fp[:], lockFP) && auditmaterial.OpenFirstChunk(s.cfg.ChainID, taskID, k, envelopeHead) == nil
	}
	id := keyID(rec.TaskID, rec.BundleHash)
	if own, have := s.heldKey(id); have && ok(own) {
		return own, nil
	}
	if s.fetcher == nil {
		return auditmaterial.Key{}, errors.New("no key and no Worker key fetcher")
	}
	fetched, err := s.fetcher.FetchAuditKey(ctx, recordTarget(rec), taskID[:])
	if err != nil {
		return auditmaterial.Key{}, fmt.Errorf("fetch key from the Worker: %w", err)
	}
	if !ok(fetched) {
		fetched.Zero()
		return auditmaterial.Key{}, errors.New("the Worker's key does not match the locked fingerprint")
	}
	s.holdKey(id, fetched)
	return fetched, nil
}

func (s *Service) heldKey(id string) (auditmaterial.Key, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k, ok := s.auditKeys[id]
	if !ok {
		return auditmaterial.Key{}, false
	}
	return *k, true
}

// holdKey keeps a verified key in memory and in the ramfs mirror.
func (s *Service) holdKey(id string, k auditmaterial.Key) {
	if s.cfg.KeyMirror != nil {
		if err := s.cfg.KeyMirror.Put(id, k); err != nil {
			s.log.Warn("audit key not mirrored to ramfs", "error", err)
		}
	}
	held := k
	s.mu.Lock()
	s.replaceKeyLocked(id, &held)
	s.mu.Unlock()
}

func (s *Service) dcByID(id string) *DC {
	for _, dc := range s.dcs {
		if dc.ID == id {
			return dc
		}
	}
	return nil
}

// GetAuditDownloadURL implements the RPC.
//
// Contract with the Verifier (C3): the address, versionId, size, hash and key
// returned here are transport only. Before a Verifier uses the material it
// MUST send this request to the Task Builder the chain names in
// MaterialLockState.holder_builder first (another selected one answers
// NOT_HOLDER unless it keeps a copy, replica.go), and
// MUST (1) compare the SHA-256 and length of the downloaded envelope with the
// chain's MaterialLockState bundle_hash and size_bytes, (2) after opening it,
// compare SHA-256(input.bin) with TaskCoreState.accepted_input_hash, (3) for an
// image, video or speech generation task compare SHA-256 and length of
// output.bin with the accepted InferReceipt output_hash and output_size_bytes
// (a text task's output is the token ids its evidence roots commit to, never
// output.bin, whose bytes the stream-root output digest does not hash), and (4) recompute the Worker evidence commitments from the bundle's evidence
// files and compare them with the receipt's required_evidence_commitments (the
// checks of auditmat.FactsFromChain). A mismatch in (1) is reported as
// BUILDER_UNAVAILABLE (cause A); a mismatch in (2)-(4) as unusable material.
// The Task Builder runs the same checks before it signs a receipt, but the
// Verifier must not rely on that.
func (s *Service) GetAuditDownloadURL(ctx context.Context, req *connect.Request[nexusv1.AuditDownloadRequestV1]) (*connect.Response[nexusv1.AuditDownloadResponseV1], error) {
	resp, err := s.download(ctx, req.Msg)
	if err != nil {
		return nil, connectErr(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *Service) download(ctx context.Context, m *nexusv1.AuditDownloadRequestV1) (*nexusv1.AuditDownloadResponseV1, error) {
	if len(m.GetTaskId()) != 32 {
		return nil, business(connect.CodeInvalidArgument, "task_id must be 32 bytes")
	}
	if err := s.authenticate(ctx, m, "nexus.v1.AuditDownloadRequestV1", servicekey.ParticipantCortex, m.GetVerifierOperatorAddress(),
		m.GetChainId(), m.GetSchemaVersion(), m.GetIssuedUnixMs(), m.GetServiceAuthorizationNonce(), m.GetServiceSignature()); err != nil {
		return nil, err
	}
	allowed, err := s.panel.MayDownload(ctx, m.GetTaskId(), m.GetVerifierOperatorAddress(), m.GetVerifyRound())
	if err != nil {
		s.observeServe(ctx, m, ServeFault, "panel view unavailable")
		return nil, s.fault(ctx, "panel", err)
	}
	if !allowed {
		s.observeServe(ctx, m, ServeRefused, "not a seat")
		return nil, business(connect.CodePermissionDenied, "UNAUTHORIZED: not a Verifier of the task")
	}
	view, err := s.chain.AuditMaterial(ctx, m.GetTaskId())
	if err != nil {
		s.observeServe(ctx, m, ServeFault, "chain view unavailable")
		return nil, s.fault(ctx, "chain view", err)
	}
	lock := view.GetMaterial()
	if lock.GetPhase() != taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED {
		s.observeServe(ctx, m, ServeRefused, "material not locked")
		return nil, business(connect.CodeFailedPrecondition, "the task's material is not locked")
	}
	if err := s.notHolder(lock); err != nil && !s.servesReplica(taskHex(m.GetTaskId()), lock) {
		s.observeServe(ctx, m, ServeRefused, "not the holder")
		s.queueReplica(m.GetTaskId())
		return nil, err
	}
	resp, err := s.serve(ctx, m, view, lock)
	if err != nil {
		outcome := ServeFault
		if errors.Is(err, ErrVerifierQuota) {
			outcome = ServeOverQuota
		}
		s.observeServe(ctx, m, outcome, err.Error())
		return nil, err
	}
	s.observeServe(ctx, m, ServeIssued, "")
	return resp, nil
}

// serve returns the version-pinned download address of the locked material
// this Task Builder holds or keeps a copy of.
func (s *Service) serve(ctx context.Context, m *nexusv1.AuditDownloadRequestV1, view *taskv1.V1AuditMaterialViewV1, lock *taskv1.MaterialLockState) (*nexusv1.AuditDownloadResponseV1, error) {
	th := taskHex(m.GetTaskId())
	rec, found, err := s.store.Record(th, hex.EncodeToString(lock.GetBundleHash()))
	if err != nil {
		return nil, internal("store: %v", err)
	}
	if !found {
		// With replicas on, a holder that lost its record rebuilds it.
		s.queueReplica(m.GetTaskId())
		return nil, business(connect.CodeNotFound, "no record of the chain's locked material here")
	}
	dc := s.dcByID(rec.DCID)
	if dc == nil {
		return nil, internal("unknown data center %q", rec.DCID)
	}
	head, err := dc.S3.GetVersionRange(ctx, rec.LockedKey, rec.LockedVersionID, min(rec.SizeBytes, auditmaterial.ChunkCipherSize))
	if err != nil {
		return nil, s.fault(ctx, "locked head read", err)
	}
	key, err := s.keyFor(ctx, rec, view, head)
	if err != nil {
		return nil, internal("audit key: %v", err)
	}
	defer key.Zero()
	hash, _ := hex.DecodeString(rec.BundleHash)
	var getURL string
	s.mu.Lock()
	proxy := s.proxy
	s.mu.Unlock()
	if proxy != nil {
		// Package B: the bytes go through this Task Builder, which sees
		// whether the Verifier received all of them.
		getURL, err = proxy.issue(proxyGrant{taskID: append([]byte(nil), m.GetTaskId()...), verifier: m.GetVerifierOperatorAddress(),
			dc: dc, key: rec.LockedKey, version: rec.LockedVersionID, size: rec.SizeBytes, bundle: hash,
			expires: s.cfg.Now().Add(s.cfg.DownloadTTL), issuedHeight: s.height(ctx)})
		if errors.Is(err, ErrVerifierQuota) {
			return nil, &rpcError{code: connect.CodeResourceExhausted, business: true, err: err}
		}
		if err != nil {
			return nil, internal("download proxy: %v", err)
		}
	} else if getURL, err = dc.S3.PresignDownload(rec.LockedKey, rec.LockedVersionID, s.cfg.DownloadTTL); err != nil {
		return nil, internal("presign: %v", err)
	}
	return &nexusv1.AuditDownloadResponseV1{
		GetUrl: getURL, ExpiresUnixMs: uint64(s.cfg.Now().Add(s.cfg.DownloadTTL).UnixMilli()), DcId: rec.DCID,
		LockedVersionId: rec.LockedVersionID, BundleHash: hash, BundleSizeBytes: rec.SizeBytes, AuditKey: key.Bytes(),
	}, nil
}

// Recheck step deadlines (package B round-01 H1): the facts, the Worker's
// key and the object read each have their own deadline, so that a slow read
// of a large object never leaves the facts read without time.
const (
	RecheckFactsTimeout = 20 * time.Second
	RecheckKeyTimeout   = 20 * time.Second
	// The object read is allowed RecheckReadBase plus RecheckReadPerMiB for
	// every MiB of the envelope, read in slices of RecheckSliceBytes.
	RecheckReadBase   = 60 * time.Second
	RecheckReadPerMiB = time.Second
	RecheckSliceBytes = 8 << 20
)

// ErrFactsUnavailable is a recheck that could not read the chain's facts of
// the task: it rules nothing (the caller retries), since without the facts
// nothing proves a report false (package B round-01 H1).
var ErrFactsUnavailable = errors.New("auditmat: the chain's facts of the task could not be read")

// Recheck rules on a Verifier's BUILDER_UNAVAILABLE report of a V1 task
// (C4 §3.1). It always asks the Worker for its key when the locked object
// reads back intact, as P-1 requires, before any ruling against the Worker.
//
// Package B round-01 H1: when the object reads back intact but the chain's
// facts cannot be read, Recheck returns ErrFactsUnavailable (retry); when the
// chain states no facts at all, it rules infrastructure. It never rules a
// false report on facts it could not read, nor when the input fact is
// unknown. The memory of the read and its checks (three times the envelope)
// is taken from the confirmation memory budget.
func (s *Service) Recheck(ctx context.Context, taskID []byte) (Ruling, error) {
	th := taskHex(taskID)
	view, err := s.chain.AuditMaterial(ctx, taskID)
	if err != nil {
		return Ruling{}, fmt.Errorf("chain view: %w", err)
	}
	lock := view.GetMaterial()
	if lock.GetPhase() != taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED {
		return Ruling{}, errors.New("no locked material under verification")
	}
	// N1: a Task Builder that does not hold the locked object cannot see it;
	// its ruling would be cause A whatever the object is, so it does not rule
	// (the chain refuses its ruling too).
	if err := s.notHolder(lock); err != nil {
		return Ruling{}, err
	}
	var id [32]byte
	copy(id[:], taskID)
	in := RecheckInput{ChainID: s.cfg.ChainID, TaskID: id, Lock: LockView{
		BundleHash: lock.GetBundleHash(), SizeBytes: lock.GetSizeBytes(), KeyFingerprint: lock.GetKeyFingerprint(),
		BundleVerifiedFetched: lock.GetBundleVerifiedFetched(), LateRecoveryUsed: lock.GetLateRecoveryUsed(), ReuploadUsed: lock.GetReuploadUsed(),
	}}
	if in.InReferenceStage, err = s.panel.InReferenceStage(ctx, taskID); err != nil {
		in.InReferenceStage = true // unknown: never rule against the Worker
	}
	rec, found, err := s.store.Record(th, hex.EncodeToString(lock.GetBundleHash()))
	if err == nil && found {
		if dc := s.dcByID(rec.DCID); dc != nil {
			weight, err := s.budget.acquire(ctx, int64(min(rec.SizeBytes, 1<<60))*3)
			if err != nil {
				return Ruling{}, fmt.Errorf("memory budget: %w", err)
			}
			defer s.budget.release(weight)
			if env, err := s.readLocked(ctx, dc, rec); err == nil {
				in.Fetched, in.Envelope = true, env
			} else if ctx.Err() != nil {
				return Ruling{}, fmt.Errorf("locked read: %w", ctx.Err())
			}
		}
	}
	if in.Fetched && bytes.Equal(sha256Bytes(in.Envelope), lock.GetBundleHash()) {
		fctx, cancel := context.WithTimeout(ctx, RecheckFactsTimeout)
		facts, err := s.chain.Facts(fctx, taskID)
		cancel()
		switch {
		case errors.Is(err, ErrNotFound):
			// The chain states no facts (compacted task, no receipt): nothing
			// can be held against anyone.
			return infra(sha256Bytes(in.Envelope), "the chain states no facts of the task"), nil
		case err != nil:
			return Ruling{}, fmt.Errorf("%w: %v", ErrFactsUnavailable, err)
		}
		in.Facts = facts
		if k, ok := s.heldKey(keyID(rec.TaskID, rec.BundleHash)); ok {
			in.OwnKey = &k
		}
		if s.fetcher != nil {
			kctx, cancel := context.WithTimeout(ctx, RecheckKeyTimeout)
			if k, err := s.fetcher.FetchAuditKey(kctx, recordTarget(rec), taskID); err == nil {
				in.WorkerKey = &k
			}
			cancel()
		}
	}
	r := Classify(in)
	if r.Outcome == taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT && !in.Facts.InputHashKnown {
		// The input fact holds for every task; without it the checks proved
		// nothing about the material.
		key := r.UsableKey
		r = infra(r.ObservedBundleHash, "the input fact is unknown: the report is not proven false")
		r.UsableKey = key
	}
	if r.UsableKey != nil && found {
		s.holdKey(keyID(rec.TaskID, rec.BundleHash), *r.UsableKey)
	}
	return r, nil
}

// readLocked reads a locked object in slices (each its own storage request),
// within RecheckReadBase plus RecheckReadPerMiB per MiB.
func (s *Service) readLocked(ctx context.Context, dc *DC, rec Record) ([]byte, error) {
	if rec.SizeBytes == 0 || rec.SizeBytes > s.cfg.MaxBundleBytes {
		return nil, fmt.Errorf("locked object size %d out of range", rec.SizeBytes)
	}
	rctx, cancel := context.WithTimeout(ctx, RecheckReadBase+time.Duration(rec.SizeBytes>>20)*RecheckReadPerMiB)
	defer cancel()
	out := make([]byte, 0, rec.SizeBytes)
	for off := uint64(0); off < rec.SizeBytes; {
		n := min(uint64(RecheckSliceBytes), rec.SizeBytes-off)
		part, err := dc.S3.GetVersionSlice(rctx, rec.LockedKey, rec.LockedVersionID, off, n)
		if err != nil {
			return nil, err
		}
		out = append(out, part...)
		off += n
	}
	return out, nil
}

func sha256Bytes(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

// notHolder refuses to serve or rule on a locked object another Task Builder
// holds (C4 code audit round 2 N1). The chain records the holder at lock time
// (MaterialLockState.holder_builder); the answer names it so that a Verifier
// asks the right Task Builder instead of reading "not found" as unavailable.
// An empty holder (a lock written before the field existed) is served by
// whoever has the record.
func (s *Service) notHolder(lock *taskv1.MaterialLockState) error {
	holder := lock.GetHolderBuilder()
	if holder == "" || holder == s.cfg.BuilderOperator {
		return nil
	}
	return business(connect.CodeFailedPrecondition, "NOT_HOLDER: the locked material is held by Task Builder %s", holder)
}

// ForgetRecord destroys one bundle of a task: its key is zeroed in memory and
// in the ramfs mirror, its locked version deleted with bypass, and the record
// (with its outbox entries) dropped last.
func (s *Service) ForgetRecord(ctx context.Context, rec Record) error {
	id := keyID(rec.TaskID, rec.BundleHash)
	s.mu.Lock()
	s.replaceKeyLocked(id, nil)
	s.mu.Unlock()
	if s.cfg.KeyMirror != nil {
		if err := s.cfg.KeyMirror.Destroy(id); err != nil {
			return err
		}
	}
	if dc := s.dcByID(rec.DCID); dc != nil && rec.LockedVersionID != "" {
		if err := dc.S3.DeleteVersion(ctx, rec.LockedKey, rec.LockedVersionID, true); err != nil && !s3lock.IsStatus(err, 404) {
			return err
		}
	}
	return s.store.DeleteRecord(rec.TaskID, rec.BundleHash)
}

// HasKey reports whether a key for the bundle is held in memory (tests).
func (s *Service) HasKey(taskHex, bundleHex string) bool {
	_, ok := s.heldKey(keyID(taskHex, bundleHex))
	return ok
}

// DropKeys simulates a restart that lost memory and the ramfs mirror: every
// held key is zeroed and dropped.
func (s *Service) DropKeys() {
	s.mu.Lock()
	ids := make([]string, 0, len(s.auditKeys))
	for id := range s.auditKeys {
		ids = append(ids, id)
		s.replaceKeyLocked(id, nil)
	}
	s.mu.Unlock()
	if s.cfg.KeyMirror != nil {
		for _, id := range ids {
			_ = s.cfg.KeyMirror.Destroy(id)
		}
	}
}

// replaceKeyLocked zeroes the held key of id and stores next (nil drops).
func (s *Service) replaceKeyLocked(id string, next *auditmaterial.Key) {
	if old, ok := s.auditKeys[id]; ok && old != next {
		old.Zero()
	}
	if next == nil {
		delete(s.auditKeys, id)
		return
	}
	s.auditKeys[id] = next
}
