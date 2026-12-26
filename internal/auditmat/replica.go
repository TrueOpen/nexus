package auditmat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/cockroachdb/pebble"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/wire/auditmaterial"
	"github.com/TrueOpen/wire/dispatch"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/s3lock"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
)

// Replicas of the locked audit material.
//
// The chain records one holding Task Builder per locked material; while that
// one is unreachable nobody can verify the task. With replicas enabled every
// other selected Task Builder of the task copies the locked envelope to its own
// storage and serves it to the task's Verifiers. A copy is only ever kept when
// its length, SHA-256 and key fingerprint are the ones the chain locked, so it
// needs no trust in whoever handed it out. Copies change nothing on chain: the
// holder alone rules on reports (Recheck), and a copy never enters the receipt
// outbox.
//
// The same path rebuilds the holder's own record after it lost its state: the
// envelope is found in its bucket under the key the chain's data names, or
// fetched from another Task Builder, and the key comes from another Task Builder
// or from the Worker offering its upload again.
//
// The audit key opens the order's plaintext, so it is handed out under these
// rules only (FetchAuditReplica):
//   - the request is signed by the caller's current ACTIVE service key on chain,
//     and the caller is a selected Task Builder of the task;
//   - ReplicaAuthorizer admits that key (the place of the attestation check);
//   - it is sealed to that registered key, inside TLS, and never logged.

// ReplicaPeers reaches the task's other Task Builders.
type ReplicaPeers interface {
	// FetchAuditReplica sends a signed request to the source's ingress, found
	// and pinned by its on-chain service descriptor.
	FetchAuditReplica(ctx context.Context, source string, req *nexusv1.AuditReplicaRequestV1) (*nexusv1.AuditReplicaResponseV1, error)
	// Download reads a presigned envelope of exactly size bytes.
	Download(ctx context.Context, url string, size uint64) ([]byte, error)
}

// ReplicaAuthorizer decides whether an audit key may be sealed to a Task
// Builder, and to which public key. It returns the operator's current service
// public key when the chain holds it ACTIVE under nonce, and refuses anything
// else: an operator the chain does not register is never admitted.
type ReplicaAuthorizer interface {
	RecipientKey(ctx context.Context, operator string, nonce uint64) ([]byte, error)
}

// ReplicaConfig enables replicas (Service.EnableReplicas).
type ReplicaConfig struct {
	Peers      ReplicaPeers
	Authorizer ReplicaAuthorizer
	// MemoryBytes bounds the envelopes being copied at once (512 MiB); one
	// larger than it is copied alone.
	MemoryBytes uint64
	// Parallel bounds the copies in progress (4).
	Parallel int
	// RetryMin and RetryMax bound the doubling wait between attempts of one
	// task (2 s, 60 s); a task is tried until its audit is over.
	RetryMin, RetryMax time.Duration
}

const (
	replicaPrefix = "c4/replica/"
	// maxPendingReplicas bounds the queue: past it further tasks are not
	// queued (they are still copied when a Verifier asks later).
	maxPendingReplicas = 20_000
	replicaTick        = 500 * time.Millisecond
	// A copy is given replicaTimeBase plus one second per MiB.
	replicaTimeBase = 60 * time.Second
)

// replicaTask is a task whose locked material is still to be copied
// (c4/replica/<task>). BundleHash is set before a copy is written, so that a
// copy no record names is dropped once the audit is over.
type replicaTask struct {
	TaskID     string `json:"task_id"`
	BundleHash string `json:"bundle_hash,omitempty"`
}

type replicaEntry struct {
	task     replicaTask
	attempts int
	next     time.Time
	running  bool
	// again: asked for once more while an attempt was running (the chain may
	// have locked another bundle since that attempt read it).
	again bool
}

type replicaPlane struct {
	cfg    ReplicaConfig
	budget *memoryBudget

	mu      sync.Mutex
	pending map[string]*replicaEntry
	wake    chan struct{}
}

// EnableReplicas turns the replica plane on: this Task Builder copies the
// locked material of the tasks it is selected for (WantReplica), serves its
// copies to Verifiers, answers FetchAuditReplica and takes a Worker's upload of
// an already locked bundle as a copy. Call before Run and before serving.
func (s *Service) EnableReplicas(cfg ReplicaConfig) error {
	if cfg.Peers == nil || cfg.Authorizer == nil {
		return errors.New("auditmat: replicas need the peers and the authorizer")
	}
	if cfg.MemoryBytes == 0 {
		cfg.MemoryBytes = 512 << 20
	}
	if cfg.Parallel <= 0 {
		cfg.Parallel = 4
	}
	if cfg.RetryMin <= 0 {
		cfg.RetryMin = 2 * time.Second
	}
	if cfg.RetryMax < cfg.RetryMin {
		cfg.RetryMax = max(time.Minute, cfg.RetryMin)
	}
	p := &replicaPlane{cfg: cfg, budget: newMemoryBudget(int64(min(cfg.MemoryBytes, 1<<62))), pending: map[string]*replicaEntry{}, wake: make(chan struct{}, 1)}
	tasks, err := s.store.ReplicaTasks()
	if err != nil {
		return err
	}
	for _, t := range tasks {
		p.pending[t.TaskID] = &replicaEntry{task: t}
	}
	s.replicas.Store(p)
	return nil
}

// ReplicasEnabled reports whether EnableReplicas was called.
func (s *Service) ReplicasEnabled() bool { return s.replicas.Load() != nil }

// WantReplica queues a task whose material the chain locked. It is durable
// and quick; whether this Task Builder is selected for the task, and whether it
// already has the material, is settled by the loop.
func (s *Service) WantReplica(taskID []byte) error {
	p := s.replicas.Load()
	if p == nil || len(taskID) != 32 {
		return nil
	}
	th := taskHex(taskID)
	p.mu.Lock()
	defer p.mu.Unlock()
	if e, ok := p.pending[th]; ok {
		if e.running {
			e.again = true
		} else {
			e.attempts, e.next = 0, time.Time{}
		}
		p.poke()
		return nil
	}
	if len(p.pending) >= maxPendingReplicas {
		s.log.Error("audit replica queue is full; the task is not copied now", "task", th, "queued", len(p.pending))
		return nil
	}
	t := replicaTask{TaskID: th}
	if err := s.store.PutReplicaTask(t); err != nil {
		return err
	}
	p.pending[th] = &replicaEntry{task: t}
	p.poke()
	return nil
}

// queueReplica is WantReplica on a request path: a failure is only logged.
func (s *Service) queueReplica(taskID []byte) {
	if err := s.WantReplica(taskID); err != nil {
		s.log.Warn("audit replica not queued", "task", taskHex(taskID), "error", err)
	}
}

func (p *replicaPlane) poke() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// PendingReplicas is the number of tasks waiting for a copy.
func (s *Service) PendingReplicas() int {
	p := s.replicas.Load()
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.pending)
}

// RunReplicas drives the copies until ctx ends.
func (s *Service) RunReplicas(ctx context.Context, lifecycleCap func(context.Context) uint64) {
	p := s.replicas.Load()
	if p == nil {
		return
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, p.cfg.Parallel)
	t := time.NewTicker(replicaTick)
	defer t.Stop()
	for {
		for _, th := range p.due(s.cfg.Now()) {
			select {
			case slots <- struct{}{}:
			case <-ctx.Done():
				return
			}
			wg.Add(1)
			go func() {
				defer func() { <-slots; wg.Done() }()
				s.replicaAttempt(ctx, p, th, lifecycleCap(ctx))
			}()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-p.wake:
		}
	}
}

// due takes the entries to try now, marking them running.
func (p *replicaPlane) due(now time.Time) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for th, e := range p.pending {
		if !e.running && !now.Before(e.next) {
			e.running = true
			out = append(out, th)
		}
	}
	return out
}

// replicaAttempt tries one task once and re-queues or forgets it.
func (s *Service) replicaAttempt(ctx context.Context, p *replicaPlane, th string, lifecycleCap uint64) {
	p.mu.Lock()
	e := p.pending[th]
	p.mu.Unlock()
	if e == nil {
		return
	}
	done, err := s.replicaStep(ctx, p, &e.task, lifecycleCap)
	p.mu.Lock()
	defer p.mu.Unlock()
	e.running = false
	if e.again {
		e.again, e.attempts, e.next = false, 0, time.Time{}
		return
	}
	if err == nil && done {
		if err = s.store.DeleteReplicaTask(th); err == nil {
			delete(p.pending, th)
			return
		}
	}
	wait := p.cfg.RetryMin << min(e.attempts, 10)
	if wait > p.cfg.RetryMax {
		wait = p.cfg.RetryMax
	}
	e.attempts++
	e.next = s.cfg.Now().Add(wait)
	if err != nil && ctx.Err() == nil {
		s.log.Warn("audit replica not copied yet", "task", th, "attempts", e.attempts, "retry_in", wait, "error", err)
	}
}

// replicaStep settles one queued task: done when its audit no longer needs a
// copy, when this Task Builder is not selected for it, or when the locked
// material is recorded here.
func (s *Service) replicaStep(ctx context.Context, p *replicaPlane, t *replicaTask, lifecycleCap uint64) (bool, error) {
	id, err := hex.DecodeString(t.TaskID)
	if err != nil || len(id) != 32 {
		return true, nil
	}
	if lifecycleCap == 0 {
		lifecycleCap = DefaultLifecycleCap
	}
	head, err := s.chain.LatestHeight(ctx)
	if err != nil {
		return false, err
	}
	view, err := s.chain.AuditMaterial(ctx, id)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return false, err
	}
	if err != nil || !auditLive(view, head, lifecycleCap) {
		return true, s.dropUnrecordedReplica(ctx, *t)
	}
	builders, err := s.chain.TaskBuilders(ctx, id)
	if err != nil {
		return false, fmt.Errorf("task builders: %w", err)
	}
	if !slices.Contains(builders, s.cfg.BuilderOperator) {
		return true, nil
	}
	lock := view.GetMaterial()
	if lock.GetPhase() != taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED {
		return false, nil // waiting for the next upload to be locked
	}
	bundleHex := hex.EncodeToString(lock.GetBundleHash())
	if _, found, err := s.store.Record(t.TaskID, bundleHex); err != nil || found {
		return found, err
	}
	if t.BundleHash != bundleHex {
		if err := s.dropUnrecordedReplica(ctx, *t); err != nil {
			return false, err
		}
		t.BundleHash = bundleHex
		if err := s.store.PutReplicaTask(*t); err != nil {
			return false, err
		}
	}
	weight, err := p.budget.acquire(ctx, int64(min(lock.GetSizeBytes(), 1<<60)))
	if err != nil {
		return false, err
	}
	defer p.budget.release(weight)
	cctx, cancel := context.WithTimeout(ctx, replicaTimeBase+time.Duration(lock.GetSizeBytes()>>20)*time.Second)
	defer cancel()
	return true, s.copyReplica(cctx, p, id, view, builders)
}

// copyReplica gets the envelope and the key of the locked material and records
// them. The envelope already in this Task Builder's own bucket is used first.
func (s *Service) copyReplica(ctx context.Context, p *replicaPlane, taskID []byte, view *taskv1.V1AuditMaterialViewV1, builders []string) error {
	lock := view.GetMaterial()
	if lock.GetSizeBytes() == 0 || lock.GetSizeBytes() > s.cfg.MaxBundleBytes {
		return fmt.Errorf("locked size %d is outside this Task Builder's max_bundle_bytes", lock.GetSizeBytes())
	}
	dc, version, envelope := s.ownLockedObject(ctx, taskID, lock)
	defer auditmaterial.ZeroBytes(envelope)
	holder := lock.GetHolderBuilder()
	sources := []string{holder}
	for _, b := range builders {
		if b != holder {
			sources = append(sources, b)
		}
	}
	var errs []error
	for _, source := range sources {
		if source == "" || source == s.cfg.BuilderOperator {
			continue
		}
		key, target, body, err := s.askReplica(ctx, p, source, taskID, lock, envelope == nil)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", source, err))
			if ctx.Err() != nil {
				break
			}
			continue
		}
		if envelope == nil {
			envelope = body
		}
		err = s.keepReplica(ctx, taskID, view, dc, version, envelope, key, target)
		key.Zero()
		if err == nil {
			s.log.Info("audit material copied from another Task Builder", "task", taskHex(taskID), "source", source, "bytes", len(envelope))
		}
		return err
	}
	if len(errs) == 0 {
		return errors.New("the task has no other Task Builder")
	}
	return errors.Join(errs...)
}

// askReplica gets the key, and with needBody the envelope, from one source,
// each checked against the chain's lock.
func (s *Service) askReplica(ctx context.Context, p *replicaPlane, source string, taskID []byte, lock *taskv1.MaterialLockState, needBody bool) (auditmaterial.Key, KeyTarget, []byte, error) {
	fail := func(err error) (auditmaterial.Key, KeyTarget, []byte, error) {
		return auditmaterial.Key{}, KeyTarget{}, nil, err
	}
	if s.signer == nil {
		return fail(errors.New("no service key"))
	}
	current := s.signer.Key()
	if current.Signer == nil || current.Revoked || current.Nonce == 0 {
		return fail(errors.New("no current service key"))
	}
	req := &nexusv1.AuditReplicaRequestV1{SchemaVersion: 1, ChainId: s.cfg.ChainID, TaskId: taskID, BuilderOperatorAddress: s.cfg.BuilderOperator,
		SourceOperatorAddress: source, IssuedUnixMs: uint64(s.cfg.Now().UnixMilli()), ServiceAuthorizationNonce: current.Nonce}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(req)
	if err != nil {
		return fail(err)
	}
	digest, err := dispatch.SigningDigest(replicaRequestName, raw)
	if err != nil {
		return fail(err)
	}
	if req.ServiceSignature, err = current.Signer.SignDigest(digest); err != nil {
		return fail(err)
	}
	resp, err := p.cfg.Peers.FetchAuditReplica(ctx, source, req)
	if err != nil {
		return fail(err)
	}
	if !lockNames(lock, resp.GetBundleHash(), resp.GetBundleSizeBytes()) {
		return fail(errors.New("offers another envelope than the chain locked"))
	}
	binding := s.sealedKeyBinding(taskID, lock.GetBundleHash(), source, s.cfg.BuilderOperator)
	key, err := signer.OpenAuditKey(current.Signer, binding, resp.GetSealedAuditKey())
	if err != nil {
		return fail(err)
	}
	if fp := auditmaterial.Fingerprint(s.cfg.ChainID, binding.TaskID, key); !bytes.Equal(fp[:], lock.GetKeyFingerprint()) {
		key.Zero()
		return fail(errors.New("the key is not the one of the locked fingerprint"))
	}
	target := KeyTarget{Worker: lock.GetWorker()}
	if u, err := url.Parse(resp.GetKeyServiceEndpoint()); err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil && len(resp.GetKeyServiceTlsCertSha256()) == 32 {
		target.Endpoint, target.CertSHA256 = resp.GetKeyServiceEndpoint(), resp.GetKeyServiceTlsCertSha256()
	}
	if !needBody {
		return key, target, nil, nil
	}
	body, err := p.cfg.Peers.Download(ctx, resp.GetGetUrl(), lock.GetSizeBytes())
	if err == nil && !lockNames(lock, sha256Bytes(body), uint64(len(body))) {
		err = errors.New("the downloaded envelope is not the one the chain locked")
	}
	if err != nil {
		key.Zero()
		return fail(fmt.Errorf("envelope: %w", err))
	}
	return key, target, body, nil
}

const replicaRequestName = "nexus.v1.AuditReplicaRequestV1"

func (s *Service) sealedKeyBinding(taskID, bundleHash []byte, source, recipient string) auditmaterial.SealedKeyBinding {
	b := auditmaterial.SealedKeyBinding{ChainID: s.cfg.ChainID, Source: source, Recipient: recipient}
	copy(b.TaskID[:], taskID)
	copy(b.BundleHash[:], bundleHash)
	return b
}

func lockNames(lock *taskv1.MaterialLockState, hash []byte, size uint64) bool {
	return len(hash) == 32 && bytes.Equal(hash, lock.GetBundleHash()) && size == lock.GetSizeBytes()
}

// ownLockedObject finds the locked envelope in this Task Builder's own data
// centers (a copy, or an own upload whose record was lost); nil when there is
// none that matches the chain's lock.
func (s *Service) ownLockedObject(ctx context.Context, taskID []byte, lock *taskv1.MaterialLockState) (*DC, string, []byte) {
	key := lockedKeyOf(s.cfg.BuilderOperator, taskHex(taskID), hex.EncodeToString(lock.GetBundleHash()))
	for _, dc := range s.dcs {
		version, size, err := dc.S3.Head(ctx, key, "")
		if err != nil || version == "" || size != lock.GetSizeBytes() {
			continue
		}
		body, err := dc.S3.GetVersion(ctx, key, version, size)
		if err == nil && lockNames(lock, sha256Bytes(body), uint64(len(body))) {
			return dc, version, body
		}
	}
	return nil, "", nil
}

// keepReplica stores a checked envelope under an object lock (unless version
// already names it in dc), then its key, then the record.
func (s *Service) keepReplica(ctx context.Context, taskID []byte, view *taskv1.V1AuditMaterialViewV1, dc *DC, version string, envelope []byte, key auditmaterial.Key, target KeyTarget) error {
	lock := view.GetMaterial()
	th, bundleHex := taskHex(taskID), hex.EncodeToString(lock.GetBundleHash())
	lockedKey := lockedKeyOf(s.cfg.BuilderOperator, th, bundleHex)
	now := s.cfg.Now()
	if dc == nil {
		if dc = s.pickDC(now); dc == nil {
			return errors.New("no data center configured")
		}
		var err error
		version, err = dc.S3.Put(ctx, lockedKey, envelope, map[string]string{
			"If-None-Match":                       "*",
			"x-amz-object-lock-mode":              s3lock.LockMode,
			"x-amz-object-lock-retain-until-date": now.Add(s.cfg.LockRetention).UTC().Format("2006-01-02T15:04:05Z"),
		})
		if s3lock.IsStatus(err, 412) {
			// Another attempt stored it meanwhile.
			if dc, version, _ = s.ownLockedObject(ctx, taskID, lock); dc == nil {
				return errors.New("another object is stored under the locked key")
			}
		} else if err != nil {
			return fmt.Errorf("store the copy: %w", err)
		}
		if version == "" {
			return errors.New("the storage returned no version id")
		}
	}
	rec := Record{TaskID: th, Worker: lock.GetWorker(), DCID: dc.ID, LockedKey: lockedKey, LockedVersionID: version,
		BundleHash: bundleHex, SizeBytes: lock.GetSizeBytes(), IsReupload: lock.GetReuploadUsed(), ReuploadRequestedHeight: lock.GetReuploadRequestedHeight(),
		DrawHeight: view.GetDrawHeight(), KeyFingerprint: hex.EncodeToString(lock.GetKeyFingerprint()), ReceivedHeightHint: s.height(ctx),
		BuilderUnixMs: uint64(now.UnixMilli()), KeyServiceEndpoint: target.Endpoint, KeyServiceCertSHA256: hex.EncodeToString(target.CertSHA256), Replica: true}
	s.commitMu.Lock()
	defer s.commitMu.Unlock()
	if _, found, err := s.store.Record(th, bundleHex); err != nil || found {
		return err
	}
	s.holdKey(keyID(th, bundleHex), key)
	return s.store.PutRecord(rec)
}

// dropUnrecordedReplica deletes a copy that was stored but never recorded.
func (s *Service) dropUnrecordedReplica(ctx context.Context, t replicaTask) error {
	if t.BundleHash == "" {
		return nil
	}
	if _, found, err := s.store.Record(t.TaskID, t.BundleHash); err != nil || found {
		return err
	}
	key := lockedKeyOf(s.cfg.BuilderOperator, t.TaskID, t.BundleHash)
	if s.lockedInFlight(key) {
		return errors.New("a confirmation is using the locked key")
	}
	for _, dc := range s.dcs {
		if _, err := deleteAllVersions(ctx, dc.S3, key, true); err != nil {
			return err
		}
	}
	return nil
}

// servesReplica: this Task Builder is not the holder, but keeps a copy of
// exactly the locked material.
func (s *Service) servesReplica(taskHex string, lock *taskv1.MaterialLockState) bool {
	if !s.ReplicasEnabled() {
		return false
	}
	_, found, err := s.store.Record(taskHex, hex.EncodeToString(lock.GetBundleHash()))
	return err == nil && found
}

// FetchAuditReplica implements nexus.v1.AuditReplicaService.
func (s *Service) FetchAuditReplica(ctx context.Context, req *connect.Request[nexusv1.AuditReplicaRequestV1]) (*connect.Response[nexusv1.AuditReplicaResponseV1], error) {
	resp, err := s.fetchReplica(ctx, req.Msg)
	if err != nil {
		return nil, connectErr(err)
	}
	return connect.NewResponse(resp), nil
}

func (s *Service) fetchReplica(ctx context.Context, m *nexusv1.AuditReplicaRequestV1) (*nexusv1.AuditReplicaResponseV1, error) {
	p := s.replicas.Load()
	if p == nil {
		return nil, business(connect.CodeUnimplemented, "audit material replicas are off")
	}
	if len(m.GetTaskId()) != 32 {
		return nil, business(connect.CodeInvalidArgument, "task_id must be 32 bytes")
	}
	caller := m.GetBuilderOperatorAddress()
	if m.GetSourceOperatorAddress() != s.cfg.BuilderOperator || caller == s.cfg.BuilderOperator {
		return nil, business(connect.CodePermissionDenied, "UNAUTHORIZED: the request is not addressed to this Task Builder")
	}
	if err := s.authenticate(ctx, m, replicaRequestName, servicekey.ParticipantBuilder, caller,
		m.GetChainId(), m.GetSchemaVersion(), m.GetIssuedUnixMs(), m.GetServiceAuthorizationNonce(), m.GetServiceSignature()); err != nil {
		return nil, err
	}
	builders, err := s.chain.TaskBuilders(ctx, m.GetTaskId())
	if err != nil {
		return nil, s.fault(ctx, "task builders", err)
	}
	if !slices.Contains(builders, caller) {
		return nil, business(connect.CodePermissionDenied, "UNAUTHORIZED: the caller is not a selected Task Builder of the task")
	}
	recipient, err := p.cfg.Authorizer.RecipientKey(ctx, caller, m.GetServiceAuthorizationNonce())
	if err != nil {
		s.log.Warn("audit key not handed out: the caller is not admitted", "task", taskHex(m.GetTaskId()), "caller", caller, "error", err)
		return nil, business(connect.CodePermissionDenied, "UNAUTHORIZED: %v", err)
	}
	view, err := s.chain.AuditMaterial(ctx, m.GetTaskId())
	if err != nil {
		return nil, s.fault(ctx, "chain view", err)
	}
	lock := view.GetMaterial()
	if lock.GetPhase() != taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED || view.GetConclusion() != taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED {
		return nil, business(connect.CodeFailedPrecondition, "the task has no locked material under audit")
	}
	rec, found, err := s.store.Record(taskHex(m.GetTaskId()), hex.EncodeToString(lock.GetBundleHash()))
	if err != nil {
		return nil, internal("store: %v", err)
	}
	if !found {
		s.queueReplica(m.GetTaskId())
		return nil, business(connect.CodeNotFound, "no copy of the locked material here")
	}
	dc := s.dcByID(rec.DCID)
	if dc == nil {
		return nil, internal("unknown data center %q", rec.DCID)
	}
	first, err := dc.S3.GetVersionRange(ctx, rec.LockedKey, rec.LockedVersionID, min(rec.SizeBytes, auditmaterial.ChunkCipherSize))
	if err != nil {
		return nil, s.fault(ctx, "locked head read", err)
	}
	key, err := s.keyFor(ctx, rec, view, first)
	if err != nil {
		return nil, internal("audit key: %v", err)
	}
	defer key.Zero()
	sealed, err := auditmaterial.SealKeyForBuilder(recipient, s.sealedKeyBinding(m.GetTaskId(), lock.GetBundleHash(), s.cfg.BuilderOperator, caller), key)
	if err != nil {
		return nil, internal("seal the audit key: %v", err)
	}
	getURL, err := dc.S3.PresignDownload(rec.LockedKey, rec.LockedVersionID, s.cfg.DownloadTTL)
	if err != nil {
		return nil, internal("presign: %v", err)
	}
	cert, _ := hex.DecodeString(rec.KeyServiceCertSHA256)
	s.log.Info("audit key sealed to another Task Builder of the task", "task", rec.TaskID, "caller", caller)
	return &nexusv1.AuditReplicaResponseV1{GetUrl: getURL, ExpiresUnixMs: uint64(s.cfg.Now().Add(s.cfg.DownloadTTL).UnixMilli()),
		BundleHash: lock.GetBundleHash(), BundleSizeBytes: rec.SizeBytes, SealedAuditKey: sealed,
		KeyServiceEndpoint: rec.KeyServiceEndpoint, KeyServiceTlsCertSha256: cert}, nil
}

// ---- a Worker's upload of an already locked bundle --------------------------

// awaitsReplicaUpload reports whether an upload of this envelope is taken as
// a copy: replicas are on and the chain has locked exactly this envelope.
// Without them the answer is the refusal of an upload the chain does not await.
func (s *Service) awaitsReplicaUpload(view *taskv1.V1AuditMaterialViewV1, hash []byte, size uint64) bool {
	lock := view.GetMaterial()
	return s.ReplicasEnabled() && view.GetConclusion() == taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNSPECIFIED &&
		lock.GetPhase() == taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED && lockNames(lock, hash, size)
}

// confirmReplica keeps the staged upload of a locked bundle as a copy. No
// receipt is signed: the chain has the one it locked.
func (s *Service) confirmReplica(ctx context.Context, taskID []byte, t *ticket, view *taskv1.V1AuditMaterialViewV1, key auditmaterial.Key, fp [32]byte, target KeyTarget) (*nexusv1.AuditUploadConfirmResponseV1, error) {
	lock := view.GetMaterial()
	if !s.awaitsReplicaUpload(view, t.cipherHash[:], t.size) {
		return nil, business(connect.CodeFailedPrecondition, "the chain no longer awaits this upload")
	}
	if !bytes.Equal(fp[:], lock.GetKeyFingerprint()) {
		s.dropStaging(ctx, t)
		return nil, business(connect.CodePermissionDenied, "UNAUTHORIZED: the key is not the one of the locked bundle")
	}
	weight, err := s.budget.acquire(ctx, int64(min(t.size, 1<<60)))
	if err != nil {
		return nil, business(connect.CodeCanceled, "the caller went away while the confirmation waited for memory")
	}
	defer s.budget.release(weight)
	version, size, err := t.dc.S3.Head(ctx, t.stagingKey, "")
	if s3lock.IsStatus(err, 404) {
		return nil, business(connect.CodeFailedPrecondition, "INVALID_MATERIAL_BUNDLE: nothing was uploaded")
	}
	if err != nil {
		return nil, s.fault(ctx, "staging head", err)
	}
	var body []byte
	if size == t.size {
		if body, err = t.dc.S3.GetVersion(ctx, t.stagingKey, version, size); err != nil {
			return nil, s.fault(ctx, "staging read", err)
		}
	}
	defer s.dropStaging(ctx, t)
	if sha256.Sum256(body) != t.cipherHash {
		// The upload or this storage changed the bytes: this copy is unusable,
		// which says nothing about the Worker's bundle (the chain locked it).
		return nil, business(connect.CodeFailedPrecondition, "the stored bytes are not the locked bundle; no copy is kept")
	}
	if err := s.keepReplica(ctx, taskID, view, nil, "", body, key, target); err != nil {
		return nil, s.fault(ctx, "keep the copy", err)
	}
	s.log.Info("audit material copied from the Worker", "task", t.taskHex, "bytes", len(body))
	return &nexusv1.AuditUploadConfirmResponseV1{}, nil
}

// ---- store ------------------------------------------------------------------

// PutReplicaTask records a task to copy (synced).
func (s *Store) PutReplicaTask(t replicaTask) error {
	value, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return s.db.Set([]byte(replicaPrefix+t.TaskID), value, pebble.Sync)
}

// DeleteReplicaTask drops it (synced).
func (s *Store) DeleteReplicaTask(taskHex string) error {
	return s.db.Delete([]byte(replicaPrefix+taskHex), pebble.Sync)
}

// ReplicaTasks returns every task still to copy.
func (s *Store) ReplicaTasks() ([]replicaTask, error) {
	iter, err := s.db.NewIter(&pebble.IterOptions{LowerBound: []byte(replicaPrefix), UpperBound: []byte(replicaPrefix + "\xff")})
	if err != nil {
		return nil, err
	}
	defer iter.Close()
	var out []replicaTask
	for iter.First(); iter.Valid(); iter.Next() {
		var t replicaTask
		if err := json.Unmarshal(iter.Value(), &t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, iter.Error()
}
