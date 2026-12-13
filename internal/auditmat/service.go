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
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/wire/auditmaterial"
	"github.com/TrueOpen/wire/dispatch"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/c4heartbeat"
	"github.com/TrueOpen/nexus/internal/s3lock"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

// Chain is what the material plane reads from the chain.
type Chain interface {
	LatestHeight(ctx context.Context) (uint64, error)
	// AuditMaterial is task.v1.Query/V1AuditMaterial.
	AuditMaterial(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error)
	// Facts are the task's order and receipt facts (see TaskFacts).
	Facts(ctx context.Context, taskID []byte) (TaskFacts, error)
}

// Keys verifies a caller's request signature against its current ACTIVE
// service key on chain.
type Keys interface {
	VerifyRequest(ctx context.Context, participantType, operator string, nonce uint64, digest [32]byte, signature []byte) error
}

// KeyFetcher calls the winner Worker's AuditKeyService.
type KeyFetcher interface {
	FetchAuditKey(ctx context.Context, worker string, taskID []byte) (auditmaterial.Key, error)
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
	Now             func() time.Time
}

func (c *Config) defaults() {
	if c.MaxBundleBytes == 0 {
		c.MaxBundleBytes = 256 << 20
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
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.AddressPrefix == "" {
		c.AddressPrefix = "trueopen"
	}
}

type ticket struct {
	taskHex    string
	worker     string
	cipherHash [32]byte
	size       uint64
	isReupload bool
	dc         *DC
	stagingKey string
	expires    time.Time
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

	mu      sync.Mutex
	tickets map[string]*ticket
	// auditKeys are the per-object keys, in memory only.
	auditKeys map[string]*auditmaterial.Key
	// dcHealthy is the last successful probe per DC.
	dcHealthy map[string]time.Time
}

// New builds the service. panel may be nil (DenyPanel).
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
	return &Service{cfg: cfg, chain: chain, keys: keys, signer: signer, fetcher: fetcher, panel: panel, store: store, dcs: dcs,
		monitor: monitor, log: log, tickets: map[string]*ticket{}, auditKeys: map[string]*auditmaterial.Key{}, dcHealthy: map[string]time.Time{}}
}

// Monitor returns the confirmation monitor the heartbeat gates read.
func (s *Service) Monitor() *c4heartbeat.Monitor { return s.monitor }

// failure kinds: a business error is the caller's fault (not counted), an
// internal error is the Builder's.
type rpcError struct {
	code     connect.Code
	business bool
	signer   bool
	err      error
}

func (e *rpcError) Error() string { return e.err.Error() }

func business(code connect.Code, format string, args ...any) error {
	return &rpcError{code: code, business: true, err: fmt.Errorf(format, args...)}
}

func internal(format string, args ...any) error {
	return &rpcError{code: connect.CodeUnavailable, err: fmt.Errorf(format, args...)}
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

func (s *Service) height(ctx context.Context) uint64 {
	h, err := s.chain.LatestHeight(ctx)
	if err != nil {
		return 0
	}
	return h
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
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(msg)
	if err != nil {
		return business(connect.CodeInvalidArgument, "request encoding: %v", err)
	}
	digest, err := dispatch.SigningDigest(name, raw)
	if err != nil {
		return business(connect.CodeInvalidArgument, "request projection: %v", err)
	}
	if err := s.keys.VerifyRequest(ctx, participant, operator, nonce, digest, signature); err != nil {
		if errors.Is(err, servicekey.ErrAuthority) {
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

func (s *Service) pickDC(now time.Time) *DC {
	s.mu.Lock()
	defer s.mu.Unlock()
	var fallback *DC
	for _, dc := range s.dcs {
		if t, ok := s.dcHealthy[dc.ID]; ok && now.Sub(t) <= c4heartbeat.ProbeFreshness*3 {
			return dc
		}
		if fallback == nil {
			fallback = dc
		}
	}
	return fallback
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
		return nil, internal("chain view: %v", err)
	}
	if view.GetMaterial().GetWorker() != m.GetWorkerOperatorAddress() {
		return nil, business(connect.CodePermissionDenied, "UNAUTHORIZED: caller is not the task's Worker")
	}
	if !phaseAwaits(view, m.GetIsReupload()) {
		return nil, business(connect.CodeFailedPrecondition, "the chain does not await this upload (phase or is_reupload)")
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
	th := taskHex(m.GetTaskId())
	stagingKey := "staging/" + hex.EncodeToString(nonce) + "/" + th + ".tar.zst.enc"
	putURL, headers, err := dc.S3.PresignUpload(stagingKey, m.GetBundleSizeBytes(), s.cfg.TicketTTL)
	if err != nil {
		return nil, internal("presign: %v", err)
	}
	t := &ticket{taskHex: th, worker: m.GetWorkerOperatorAddress(), size: m.GetBundleSizeBytes(), isReupload: m.GetIsReupload(),
		dc: dc, stagingKey: stagingKey, expires: now.Add(s.cfg.TicketTTL)}
	copy(t.cipherHash[:], m.GetBundleCipherSha256())
	s.mu.Lock()
	s.tickets[hex.EncodeToString(nonce)] = t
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
	resp, err := s.confirm(ctx, req.Msg)
	s.monitor.End(id, s.cfg.Now(), s.height(ctx), outcomeOf(err))
	if err != nil {
		return nil, connectErr(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *Service) confirm(ctx context.Context, m *nexusv1.AuditUploadConfirmRequestV1) (*nexusv1.AuditUploadConfirmResponseV1, error) {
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
	nonceHex := hex.EncodeToString(m.GetUploadNonce())
	now := s.cfg.Now()
	s.mu.Lock()
	t, ok := s.tickets[nonceHex]
	if ok {
		delete(s.tickets, nonceHex) // one confirmation per ticket
	}
	s.mu.Unlock()
	th := taskHex(m.GetTaskId())
	if !ok {
		// A retried confirmation of a task already locked returns its receipt.
		if rec, found, err := s.store.Record(th); err != nil {
			return nil, internal("store: %v", err)
		} else if found && len(rec.Receipt) > 0 && rec.Worker == m.GetWorkerOperatorAddress() {
			receipt := &taskv1.SignedMaterialReceiptV1{}
			if err := proto.Unmarshal(rec.Receipt, receipt); err != nil {
				return nil, internal("stored receipt: %v", err)
			}
			return &nexusv1.AuditUploadConfirmResponseV1{Receipt: receipt}, nil
		}
		return nil, business(connect.CodeFailedPrecondition, "TICKET_EXPIRED: unknown or consumed upload_nonce")
	}
	if t.taskHex != th || t.worker != m.GetWorkerOperatorAddress() {
		return nil, business(connect.CodePermissionDenied, "UNAUTHORIZED: ticket belongs to another task or Worker")
	}
	if now.After(t.expires.Add(s.cfg.ConfirmGrace)) {
		return nil, business(connect.CodeFailedPrecondition, "TICKET_EXPIRED")
	}
	view, err := s.chain.AuditMaterial(ctx, m.GetTaskId())
	if err != nil {
		return nil, internal("chain view: %v", err)
	}
	if !phaseAwaits(view, t.isReupload) {
		return nil, business(connect.CodeFailedPrecondition, "the chain no longer awaits this upload")
	}
	facts, err := s.chain.Facts(ctx, m.GetTaskId())
	if err != nil {
		return nil, internal("task facts: %v", err)
	}
	stagingVersion, stagingSize, err := t.dc.S3.Head(ctx, t.stagingKey, "")
	if err != nil {
		if s3lock.IsStatus(err, 404) {
			return nil, business(connect.CodeFailedPrecondition, "INVALID_MATERIAL_BUNDLE: nothing was uploaded")
		}
		return nil, internal("staging head: %v", err)
	}
	if stagingSize != t.size {
		_ = t.dc.S3.DeleteVersion(ctx, t.stagingKey, stagingVersion, false)
		return &nexusv1.AuditUploadConfirmResponseV1{FailedCheckItem: auditmaterial.ItemOuter}, nil
	}
	lockedKey := "locked/" + th + "/" + hex.EncodeToString(t.cipherHash[:]) + ".tar.zst.enc"
	lockedVersion, err := t.dc.S3.LockCopy(ctx, t.stagingKey, stagingVersion, lockedKey, now.Add(s.cfg.LockRetention))
	if err != nil {
		return nil, internal("lock copy: %v", err)
	}
	if err := t.dc.S3.DeleteVersion(ctx, t.stagingKey, stagingVersion, false); err != nil {
		s.log.Warn("audit staging version not deleted", "task", th, "error", err)
	}
	envelope, err := t.dc.S3.GetVersion(ctx, lockedKey, lockedVersion, t.size)
	if err != nil {
		return nil, internal("locked read: %v", err)
	}
	if sha256.Sum256(envelope) != t.cipherHash {
		// The Worker uploaded other bytes than it declared.
		_ = t.dc.S3.DeleteVersion(ctx, lockedKey, lockedVersion, true)
		return &nexusv1.AuditUploadConfirmResponseV1{FailedCheckItem: auditmaterial.ItemOuter}, nil
	}
	var taskID [32]byte
	copy(taskID[:], m.GetTaskId())
	checkFacts := resolveFacts(s.cfg.ChainID, taskID, key, envelope, facts)
	checkFacts.EnvelopeSize, checkFacts.EnvelopeHash = t.size, t.cipherHash
	result := auditmaterial.CheckEnvelope(envelope, key, checkFacts)
	result.Bundle.Zero()
	if !result.Passed() {
		if err := t.dc.S3.DeleteVersion(ctx, lockedKey, lockedVersion, true); err != nil {
			s.log.Warn("refused audit bundle not deleted", "task", th, "error", err)
		}
		s.log.Info("audit bundle refused", "task", th, "failed_check_item", result.Item)
		return &nexusv1.AuditUploadConfirmResponseV1{FailedCheckItem: result.Item}, nil
	}
	height, err := s.chain.LatestHeight(ctx)
	if err != nil {
		return nil, internal("chain height: %v", err)
	}
	fp := auditmaterial.Fingerprint(s.cfg.ChainID, taskID, key)
	builderMs := uint64(now.UnixMilli())
	rec := Record{
		TaskID: th, Worker: t.worker, DCID: t.dc.ID, LockedKey: lockedKey, LockedVersionID: lockedVersion,
		BundleHash: hex.EncodeToString(t.cipherHash[:]), SizeBytes: t.size, IsReupload: t.isReupload,
		KeyFingerprint: hex.EncodeToString(fp[:]), ReceivedHeightHint: height, BuilderUnixMs: builderMs,
	}
	entry := OutboxEntry{TaskID: th, BundleHash: rec.BundleHash, SizeBytes: t.size, LockedAtHeight: height,
		IsReupload: t.isReupload, KeyFingerprint: rec.KeyFingerprint, EnqueuedUnixMs: now.UnixMilli()}
	// Write-ahead: the record and the outbox entry are fsynced before any
	// receipt exists (C4 §2.1 第 1 条).
	if _, err := s.store.Commit(rec, entry); err != nil {
		return nil, internal("wal: %v", err)
	}
	held := key
	s.mu.Lock()
	s.auditKeys[th] = &held
	s.mu.Unlock()
	key.Zero()
	receipt, err := s.signReceipt(rec, taskID, fp)
	if err != nil {
		return nil, &rpcError{code: connect.CodeUnavailable, signer: true, err: fmt.Errorf("receipt signature: %w", err)}
	}
	raw, err := proto.Marshal(receipt)
	if err == nil {
		rec.Receipt = raw
		err = s.store.PutRecord(rec)
	}
	if err != nil {
		return nil, internal("store receipt: %v", err)
	}
	return &nexusv1.AuditUploadConfirmResponseV1{Receipt: receipt}, nil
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

// keyFor returns a key for the task that matches the locked fingerprint and
// authenticates the first chunk: the in-memory copy, else one fetched back
// from the Worker (C4 §1.2 第 2 条, N-7), which is then cached.
func (s *Service) keyFor(ctx context.Context, rec Record, view *taskv1.V1AuditMaterialViewV1, envelopeHead []byte) (auditmaterial.Key, error) {
	var taskID [32]byte
	raw, _ := hex.DecodeString(rec.TaskID)
	copy(taskID[:], raw)
	lockFP := view.GetMaterial().GetKeyFingerprint()
	ok := func(k auditmaterial.Key) bool {
		fp := auditmaterial.Fingerprint(s.cfg.ChainID, taskID, k)
		return bytes.Equal(fp[:], lockFP) && auditmaterial.OpenFirstChunk(s.cfg.ChainID, taskID, k, envelopeHead) == nil
	}
	s.mu.Lock()
	own, have := s.auditKeys[rec.TaskID]
	var ownCopy auditmaterial.Key
	if have {
		ownCopy = *own
	}
	s.mu.Unlock()
	if have && ok(ownCopy) {
		return ownCopy, nil
	}
	if s.fetcher == nil {
		return auditmaterial.Key{}, errors.New("no key and no Worker key fetcher")
	}
	fetched, err := s.fetcher.FetchAuditKey(ctx, rec.Worker, taskID[:])
	if err != nil {
		return auditmaterial.Key{}, fmt.Errorf("fetch key from the Worker: %w", err)
	}
	if !ok(fetched) {
		fetched.Zero()
		return auditmaterial.Key{}, errors.New("the Worker's key does not match the locked fingerprint")
	}
	held := fetched
	s.mu.Lock()
	s.replaceKeyLocked(rec.TaskID, &held)
	s.mu.Unlock()
	return fetched, nil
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
		return nil, internal("panel: %v", err)
	}
	if !allowed {
		return nil, business(connect.CodePermissionDenied, "UNAUTHORIZED: not a Verifier of the task")
	}
	th := taskHex(m.GetTaskId())
	rec, found, err := s.store.Record(th)
	if err != nil {
		return nil, internal("store: %v", err)
	}
	if !found {
		return nil, business(connect.CodeNotFound, "no locked material for the task here")
	}
	view, err := s.chain.AuditMaterial(ctx, m.GetTaskId())
	if err != nil {
		return nil, internal("chain view: %v", err)
	}
	lock := view.GetMaterial()
	if lock.GetPhase() != taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED || hex.EncodeToString(lock.GetBundleHash()) != rec.BundleHash {
		return nil, business(connect.CodeFailedPrecondition, "the chain's locked material differs from this record")
	}
	dc := s.dcByID(rec.DCID)
	if dc == nil {
		return nil, internal("unknown data center %q", rec.DCID)
	}
	head, err := dc.S3.GetVersionRange(ctx, rec.LockedKey, rec.LockedVersionID, min(rec.SizeBytes, auditmaterial.ChunkCipherSize))
	if err != nil {
		return nil, internal("locked head read: %v", err)
	}
	key, err := s.keyFor(ctx, rec, view, head)
	if err != nil {
		return nil, internal("audit key: %v", err)
	}
	url, err := dc.S3.PresignDownload(rec.LockedKey, rec.LockedVersionID, s.cfg.DownloadTTL)
	if err != nil {
		return nil, internal("presign: %v", err)
	}
	hash, _ := hex.DecodeString(rec.BundleHash)
	return &nexusv1.AuditDownloadResponseV1{
		GetUrl: url, ExpiresUnixMs: uint64(s.cfg.Now().Add(s.cfg.DownloadTTL).UnixMilli()), DcId: rec.DCID,
		LockedVersionId: rec.LockedVersionID, BundleHash: hash, BundleSizeBytes: rec.SizeBytes, AuditKey: key.Bytes(),
	}, nil
}

// Recheck rules on a Verifier's BUILDER_UNAVAILABLE report of a V1 task
// (C4 §3.1). It always asks the Worker for its key when the locked object
// reads back intact, as P-1 requires, before any ruling against the Worker.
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
	var id [32]byte
	copy(id[:], taskID)
	in := RecheckInput{ChainID: s.cfg.ChainID, TaskID: id, Lock: LockView{
		BundleHash: lock.GetBundleHash(), SizeBytes: lock.GetSizeBytes(), KeyFingerprint: lock.GetKeyFingerprint(),
		BundleVerifiedFetched: lock.GetBundleVerifiedFetched(), LateRecoveryUsed: lock.GetLateRecoveryUsed(), ReuploadUsed: lock.GetReuploadUsed(),
	}}
	if in.InReferenceStage, err = s.panel.InReferenceStage(ctx, taskID); err != nil {
		in.InReferenceStage = true // unknown: never rule against the Worker
	}
	rec, found, err := s.store.Record(th)
	if err == nil && found && hex.EncodeToString(lock.GetBundleHash()) == rec.BundleHash {
		if dc := s.dcByID(rec.DCID); dc != nil {
			if env, err := dc.S3.GetVersion(ctx, rec.LockedKey, rec.LockedVersionID, rec.SizeBytes); err == nil {
				in.Fetched, in.Envelope = true, env
			}
		}
	}
	if in.Fetched && bytes.Equal(sha256Bytes(in.Envelope), lock.GetBundleHash()) {
		facts, err := s.chain.Facts(ctx, taskID)
		if err != nil {
			// Without the facts nothing can be held against the Worker.
			facts = TaskFacts{Worker: rec.Worker}
		}
		in.Facts = facts
		s.mu.Lock()
		if k, ok := s.auditKeys[th]; ok {
			kk := *k
			in.OwnKey = &kk
		}
		s.mu.Unlock()
		if s.fetcher != nil {
			if k, err := s.fetcher.FetchAuditKey(ctx, rec.Worker, taskID); err == nil {
				in.WorkerKey = &k
			}
		}
	}
	r := Classify(in)
	if r.UsableKey != nil {
		held := *r.UsableKey
		s.mu.Lock()
		s.replaceKeyLocked(th, &held)
		s.mu.Unlock()
	}
	return r, nil
}

func sha256Bytes(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

// ForgetTask drops the in-memory key of a task (zeroed) and deletes its
// locked version with bypass; the record goes last.
func (s *Service) ForgetTask(ctx context.Context, rec Record) error {
	s.mu.Lock()
	s.replaceKeyLocked(rec.TaskID, nil)
	s.mu.Unlock()
	if dc := s.dcByID(rec.DCID); dc != nil && rec.LockedVersionID != "" {
		if err := dc.S3.DeleteVersion(ctx, rec.LockedKey, rec.LockedVersionID, true); err != nil && !s3lock.IsStatus(err, 404) {
			return err
		}
	}
	return s.store.DeleteRecord(rec.TaskID)
}

// HasKey reports whether a key for the task is held in memory (tests).
func (s *Service) HasKey(taskHex string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.auditKeys[taskHex]
	return ok
}

// DropKeys simulates a restart: every in-memory key is zeroed and dropped.
func (s *Service) DropKeys() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for id := range s.auditKeys {
		s.replaceKeyLocked(id, nil)
	}
}

// replaceKeyLocked zeroes the held key of a task and stores next (nil drops).
func (s *Service) replaceKeyLocked(task string, next *auditmaterial.Key) {
	if old, ok := s.auditKeys[task]; ok && old != next {
		old.Zero()
	}
	if next == nil {
		delete(s.auditKeys, task)
		return
	}
	s.auditKeys[task] = next
}
