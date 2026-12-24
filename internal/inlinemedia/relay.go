// Package inlinemedia implements Nexus's zero-chain-wait direct cut-through streaming relay
// for small multimedia outputs (<= InlineOutputMaxBytes; 0, the default, is off; the protocol
// ceiling is 16 MiB) with on-the-fly SHA-256 verification (dev/D5/TASK.md:13-14, dev/TASKS.md:47).
// Images, speech and video outputs are relayed alike: the relay does not look at the media type
// beyond handing verified audio to the billing observer.
package inlinemedia

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/hash32text"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/sdkauth"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
)

const (
	defaultRetentionTTL      = 2 * time.Minute
	defaultWaitTimeout       = 30 * time.Second
	defaultUploadTimeout     = 10 * time.Second
	defaultMaxRetainedBytes  = 256 << 20
	defaultConflictRetention = 24 * time.Hour
	defaultAttemptWait       = 2 * time.Second
	defaultAttemptWaiters    = 64
	maxRetainedEntries       = 256
	maxConflictRecords       = 1024
	maxReceiptObservations   = 4096
	streamReadChunkBytes     = 16 << 10
)

// OutputChunkSignatureHeader carries the Worker's service-key signature over
// dispatch.OutputChunkDigest(chain_id, task_hash, dispatch_ticket_hash, seq 0, output_hash) as 64
// raw bytes (r||s, low-S) in hex. It is the same statement the chain's output-chunk-equivocation
// evidence verifies: for a single-file output the receipt has one leaf and its root is the file's
// SHA-256, so this signature over hash A plus an accepted receipt for hash B is on-chain evidence.
// It travels beside the delivery proof, not inside it, because the proof decoder rejects unknown
// fields. Optional on upload unless RequireOutputChunkSignature is set; relayed verbatim on download.
const OutputChunkSignatureHeader = "Trueopen-Inline-Output-Chunk-Signature"

// Conflict kinds of a ConflictRecord.
const (
	// ConflictReceiptOutput: the output the Worker committed with its receipt on this Builder has a
	// different hash than the one it signed for inline delivery.
	ConflictReceiptOutput = "receipt_output"
	// ConflictInlineReupload: the Worker signed two inline deliveries with different hashes.
	ConflictInlineReupload = "inline_reupload"
)

// ConflictRecord is what this Builder keeps when one task's Worker put its service signature on
// two different output hashes. Everything in it is Worker-signed or public; none of it is the file.
type ConflictRecord struct {
	SessionID            string
	TaskID               string
	Kind                 string
	InlineOutputHash     string // 0x-prefixed hash the Worker signed for inline delivery
	OtherOutputHash      string // 0x-prefixed hash of the committed output or of the later inline upload
	ProofHeader          string // the signed InlineMediaDeliveryProofV1, header-encoded
	OutputChunkSignature string // hex, empty when the Worker sent none
	InlineVerified       bool   // the inline bytes matched the signed hash and were servable
	ObservedAt           time.Time
}

// AttemptLookup resolves the current dispatch attempt of a task on this Builder.
type AttemptLookup interface {
	Current(taskID string) (attempt.Attempt, bool)
}

// AttemptWatcher is implemented by an AttemptLookup that can announce changes of a task's
// attempt (attempt.Book). Without it an upload is never held for its attempt.
type AttemptWatcher interface {
	Watch(taskID string) (<-chan struct{}, func())
}

// errNoLiveAttempt answers an upload whose task has no live dispatch attempt on this Builder.
var errNoLiveAttempt = errors.New("task has no live dispatch attempt on this Builder")

// ServiceKeyLookup resolves a participant's active service key on chain.
type ServiceKeyLookup interface {
	QueryCurrentServiceKey(ctx context.Context, participantType, operator string) (chaincli.ServiceKeyState, error)
}

// AuditPathVerifier optionally checks output_file_path against anchor_root for a task.
type AuditPathVerifier func(ctx context.Context, proof dispatch.InlineMediaDeliveryProofV1) error

// VerifiedAudioObserver receives verified inline audio deliveries for async C6 audio billing checks.
type VerifiedAudioObserver func(sessionID, taskID string, proof dispatch.InlineMediaDeliveryProofV1, audioBytes []byte)

// TaskOwnerLookup resolves the canonical Bech32 owner address of (sessionID, taskID).
type TaskOwnerLookup func(ctx context.Context, sessionID, taskID string) (string, error)

// RequestAuthConfig configures per-request cryptographic RequestAuth (EIP-712 SDKRequest)
// verification on inline media download requests (Issue 7).
type RequestAuthConfig struct {
	Chain                 sdkauth.Chain
	SessionKeys           sdkauth.SessionKeys
	MaxSessionGrantBlocks uint64
	ReplayCache           sdkauth.ReplayCache
	TaskOwner             TaskOwnerLookup
	Now                   func() time.Time
}

// Deps bundles dependencies for Relay.
type Deps struct {
	ChainID         string
	AddressPrefix   string
	Attempts        AttemptLookup
	ServiceKeys     ServiceKeyLookup
	VerifyAuditPath AuditPathVerifier
	OnVerifiedAudio VerifiedAudioObserver
	RequestAuth     RequestAuthConfig
	APIKeys         []string
	Metrics         *opsmetrics.Registry
	Log             *slog.Logger
}

type inlineStreamEntry struct {
	key         string
	proof       dispatch.InlineMediaDeliveryProofV1
	chunkSig    string // verified output-chunk signature (hex, no prefix); empty when none was sent
	outputHash  [32]byte
	reserved    uint64 // bytes charged against the retained-bytes budget
	createdAt   time.Time
	completedAt time.Time

	mu       sync.Mutex
	cond     *sync.Cond
	buf      []byte
	done     bool
	verified bool
	err      error
}

// Relay streams small verified multimedia outputs directly from Cortex to API with zero chain wait.
type Relay struct {
	cfg     config.InlineMediaConfig
	deps    Deps
	log     *slog.Logger
	apiKeys map[string]struct{}
	ttl     time.Duration

	allowedWorkers    map[string]struct{}
	uploadTimeout     time.Duration
	maxRetainedBytes  uint64
	conflictRetention time.Duration
	// attemptWait bounds how long a signed upload waits for its attempt (0: no wait);
	// attemptWaitSlots holds one token per upload without an attempt, from before its service key
	// is resolved until its wait ends.
	attemptWait      time.Duration
	attemptWaitSlots chan struct{}

	mu            sync.Mutex
	entries       map[string]*inlineStreamEntry
	order         []*inlineStreamEntry
	retainedBytes uint64
	waiters       map[string][]chan struct{}
	// receipts remembers the hash of the output a Worker committed with its receipt, so an inline
	// upload that arrives after it is still compared; conflicts keeps the signed material of every
	// mismatch for conflictRetention.
	receipts      map[string]receiptObservation
	receiptOrder  []string
	conflicts     map[string]ConflictRecord
	conflictOrder []string

	uploads uploadGauge
}

// uploadTiming is what one upload spent on this Builder. key and attemptWait
// are durations; the others count from startedAt, when the handler was entered,
// so they do not include the time the request took to arrive.
type uploadTiming struct {
	startedAt          time.Time
	key, attemptWait   time.Duration
	checked, firstByte time.Duration
}

// uploadGauge counts the uploads whose file is being received.
type uploadGauge struct {
	mu    sync.Mutex
	count int
	bytes uint64
}

// enter counts an upload of size bytes until leave is called, and returns the
// ones that were already being received.
func (g *uploadGauge) enter(size uint64) (count int, bytes uint64, leave func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	count, bytes = g.count, g.bytes
	g.count, g.bytes = g.count+1, g.bytes+size
	return count, bytes, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.count, g.bytes = g.count-1, g.bytes-size
	}
}

type receiptObservation struct {
	hash [32]byte
	at   time.Time
}

// New constructs an inline multimedia Relay.
func New(cfg config.InlineMediaConfig, deps Deps) *Relay {
	log := deps.Log
	if log == nil {
		log = slog.Default()
	}
	ttl := cfg.RetentionTTL
	if ttl <= 0 {
		ttl = defaultRetentionTTL
	}
	if deps.AddressPrefix == "" {
		deps.AddressPrefix = "trueopen"
	}
	if deps.RequestAuth.ReplayCache == nil {
		deps.RequestAuth.ReplayCache = sdkauth.NewMemoryReplayCache()
	}
	if deps.RequestAuth.Now == nil {
		deps.RequestAuth.Now = time.Now
	}
	keys := make(map[string]struct{}, len(deps.APIKeys))
	for _, k := range deps.APIKeys {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			keys[trimmed] = struct{}{}
		}
	}
	uploadTimeout := cfg.UploadTimeout
	if uploadTimeout <= 0 {
		uploadTimeout = defaultUploadTimeout
	}
	maxRetained := cfg.MaxRetainedBytes
	if maxRetained == 0 {
		maxRetained = defaultMaxRetainedBytes
	}
	if maxRetained < cfg.MaxOutputBytes {
		maxRetained = cfg.MaxOutputBytes
	}
	conflictRetention := cfg.ConflictRetention
	if conflictRetention <= 0 {
		conflictRetention = defaultConflictRetention
	}
	attemptWait := cfg.AttemptWait
	if attemptWait == 0 {
		attemptWait = defaultAttemptWait
	}
	if attemptWait < 0 {
		attemptWait = 0
	}
	waiters := cfg.MaxAttemptWaiters
	if waiters <= 0 {
		waiters = defaultAttemptWaiters
	}
	allowed := make(map[string]struct{}, len(cfg.AllowedWorkers))
	for _, op := range cfg.AllowedWorkers {
		if op = strings.TrimSpace(op); op != "" {
			allowed[op] = struct{}{}
		}
	}
	return &Relay{
		cfg:               cfg,
		allowedWorkers:    allowed,
		deps:              deps,
		log:               log,
		apiKeys:           keys,
		ttl:               ttl,
		uploadTimeout:     uploadTimeout,
		maxRetainedBytes:  maxRetained,
		conflictRetention: conflictRetention,
		attemptWait:       attemptWait,
		attemptWaitSlots:  make(chan struct{}, waiters),
		entries:           make(map[string]*inlineStreamEntry),
		waiters:           make(map[string][]chan struct{}),
		receipts:          make(map[string]receiptObservation),
		conflicts:         make(map[string]ConflictRecord),
	}
}

// Enabled reports whether inline multimedia direct streaming is enabled (MaxOutputBytes > 0).
func (r *Relay) Enabled() bool {
	return r != nil && r.cfg.MaxOutputBytes > 0
}

// MaxOutputBytes returns the configured inline byte ceiling (0 when disabled).
func (r *Relay) MaxOutputBytes() uint64 {
	if r == nil {
		return 0
	}
	return r.cfg.MaxOutputBytes
}

// workerAllowed reports whether a Worker may use the relay. With no allowlist configured every
// Worker whose proof authenticates may; with one, only the listed operators. The check runs after
// authentication, so the address is the one the live dispatch attempt and the signature vouch for.
func (r *Relay) workerAllowed(operator string) bool {
	if len(r.allowedWorkers) == 0 {
		return true
	}
	_, ok := r.allowedWorkers[operator]
	return ok
}

func entryKey(sessionNorm, taskNorm string) string {
	return sessionNorm + "|" + taskNorm
}

func (r *Relay) verifyDownloadRequestAuth(ctx context.Context, req *http.Request, sNorm, tNorm string) (int, error) {
	sid, _ := dispatch.ParseHexHash32(sNorm)
	tid, _ := dispatch.ParseHexHash32(tNorm)
	var owner sdkauth.TaskOwnerFunc
	if r.deps.RequestAuth.TaskOwner != nil {
		owner = sdkauth.TaskOwnerFunc(r.deps.RequestAuth.TaskOwner)
	}
	return sdkauth.VerifyHTTPRequest(ctx, req, sNorm, tNorm, sdkauth.VerifyOpts{
		ChainID:               r.deps.ChainID,
		Method:                dispatch.MethodFetchInlineMedia,
		NowMS:                 r.deps.RequestAuth.Now().UnixMilli(),
		Body:                  dispatch.FetchInlineMediaBodyDigest(sid, tid),
		Bech32Prefix:          r.deps.AddressPrefix,
		ReplayCache:           r.deps.RequestAuth.ReplayCache,
		Chain:                 r.deps.RequestAuth.Chain,
		MaxSessionGrantBlocks: r.deps.RequestAuth.MaxSessionGrantBlocks,
		SessionKeys:           r.deps.RequestAuth.SessionKeys,
	}, owner)
}

// sweepExpiredLocked drops entries past the retention TTL, entries a later upload of the same
// task replaced, and - beyond maxRetainedEntries - the oldest finished entries. Uploads still in
// progress are never dropped here; their own deadline ends them.
func (r *Relay) sweepExpiredLocked(now time.Time) {
	kept := r.order[:0]
	for _, ent := range r.order {
		if r.entries[ent.key] != ent {
			continue // replaced; its bytes were released then
		}
		ent.mu.Lock()
		expired := ent.done && !ent.completedAt.IsZero() && now.Sub(ent.completedAt) > r.ttl
		ent.mu.Unlock()
		if expired {
			r.removeLocked(ent)
			continue
		}
		kept = append(kept, ent)
	}
	for i := len(kept); i < len(r.order); i++ {
		r.order[i] = nil
	}
	r.order = kept
	for len(r.order) > maxRetainedEntries {
		if !r.evictOldestDoneLocked() {
			break
		}
	}
	for len(r.receiptOrder) > 0 {
		k := r.receiptOrder[0]
		obs, ok := r.receipts[k]
		if ok && now.Sub(obs.at) <= r.conflictRetention && len(r.receiptOrder) <= maxReceiptObservations {
			break
		}
		delete(r.receipts, k)
		r.receiptOrder = r.receiptOrder[1:]
	}
	for len(r.conflictOrder) > 0 {
		k := r.conflictOrder[0]
		rec, ok := r.conflicts[k]
		if ok && now.Sub(rec.ObservedAt) <= r.conflictRetention && len(r.conflictOrder) <= maxConflictRecords {
			break
		}
		delete(r.conflicts, k)
		r.conflictOrder = r.conflictOrder[1:]
	}
}

func (r *Relay) removeLocked(ent *inlineStreamEntry) {
	if r.entries[ent.key] != ent {
		return
	}
	delete(r.entries, ent.key)
	if r.retainedBytes >= ent.reserved {
		r.retainedBytes -= ent.reserved
	} else {
		r.retainedBytes = 0
	}
}

// evictOldestDoneLocked removes the oldest finished entry and reports whether there was one.
func (r *Relay) evictOldestDoneLocked() bool {
	for i, ent := range r.order {
		if r.entries[ent.key] != ent {
			continue
		}
		ent.mu.Lock()
		done := ent.done
		ent.mu.Unlock()
		if !done {
			continue
		}
		r.removeLocked(ent)
		r.order = append(r.order[:i], r.order[i+1:]...)
		return true
	}
	return false
}

// reserveLocked makes room for need bytes, evicting finished entries oldest first, and reports
// whether the retained-bytes budget now covers them.
func (r *Relay) reserveLocked(need uint64) bool {
	for r.retainedBytes+need > r.maxRetainedBytes {
		if !r.evictOldestDoneLocked() {
			return false
		}
	}
	r.retainedBytes += need
	return true
}

// recordConflictLocked keeps the Worker-signed material of an output hash mismatch and raises it
// to the operator. The first record of a task wins: it is the one closest to what a user was served.
func (r *Relay) recordConflictLocked(kind string, ent *inlineStreamEntry, other [32]byte, now time.Time) {
	if ent == nil || ent.outputHash == other {
		return
	}
	ent.mu.Lock()
	verified := ent.done && ent.verified
	chunkSig := ent.chunkSig
	ent.mu.Unlock()
	proofHdr, _ := dispatch.EncodeInlineMediaProofHeader(ent.proof)
	rec := ConflictRecord{
		SessionID:            hash32text.FromInternal(strings.SplitN(ent.key, "|", 2)[0]),
		TaskID:               hash32text.FromInternal(strings.SplitN(ent.key, "|", 2)[1]),
		Kind:                 kind,
		InlineOutputHash:     "0x" + hex.EncodeToString(ent.outputHash[:]),
		OtherOutputHash:      "0x" + hex.EncodeToString(other[:]),
		ProofHeader:          proofHdr,
		OutputChunkSignature: chunkSig,
		InlineVerified:       verified,
		ObservedAt:           now,
	}
	r.deps.Metrics.Inc(opsmetrics.CounterInlineMedia, "output_conflict")
	r.log.Warn("inline_media_output_conflict",
		"kind", kind, "session_id", rec.SessionID, "task_id", rec.TaskID,
		"worker", ent.proof.WorkerOperatorAddress,
		"inline_output_hash", rec.InlineOutputHash, "other_output_hash", rec.OtherOutputHash,
		"inline_verified", verified,
		"inline_media_proof", proofHdr, "output_chunk_signature", chunkSig)
	if _, exists := r.conflicts[ent.key]; exists {
		return
	}
	r.conflicts[ent.key] = rec
	r.conflictOrder = append(r.conflictOrder, ent.key)
}

// ObserveCommittedOutput is told the content hash of the output a Worker committed together with
// its receipt on this Builder. A task whose inline delivery was signed for a different hash is
// recorded as a conflict; the committed upload itself is never refused here. Safe on a nil Relay.
func (r *Relay) ObserveCommittedOutput(sessionID, taskID, contentHash string) {
	if !r.Enabled() {
		return
	}
	sNorm, okS := normalizeHash32(sessionID)
	tNorm, okT := normalizeHash32(taskID)
	hash, err := dispatch.ParseHexHash32(contentHash)
	if !okS || !okT || err != nil {
		return
	}
	k := entryKey(sNorm, tNorm)
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sweepExpiredLocked(now)
	if _, seen := r.receipts[k]; !seen {
		r.receiptOrder = append(r.receiptOrder, k)
	}
	r.receipts[k] = receiptObservation{hash: hash, at: now}
	if ent, ok := r.entries[k]; ok {
		if ent.outputHash == hash {
			r.deps.Metrics.Inc(opsmetrics.CounterInlineMedia, "receipt_output_match")
			return
		}
		r.recordConflictLocked(ConflictReceiptOutput, ent, hash, now)
	}
}

// Conflict returns the retained record of an output hash mismatch for a task, if any.
func (r *Relay) Conflict(sessionID, taskID string) (ConflictRecord, bool) {
	if r == nil {
		return ConflictRecord{}, false
	}
	sNorm, okS := normalizeHash32(sessionID)
	tNorm, okT := normalizeHash32(taskID)
	if !okS || !okT {
		return ConflictRecord{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.conflicts[entryKey(sNorm, tNorm)]
	return rec, ok
}

// normalizeHash32 accepts the IngressAPI (0x-prefixed) or the internal spelling of a Hash32.
func normalizeHash32(value string) (string, bool) {
	if norm, ok := hash32text.ToInternal(value); ok {
		return norm, true
	}
	if norm, ok := hash32text.ToInternal(hash32text.FromInternal(value)); ok && value != "" {
		return norm, true
	}
	return "", false
}

// verifyOutputChunkSignature checks the optional Worker signature that turns an inline delivery
// into on-chain equivocation evidence. It returns the canonical hex signature, or "" when the
// Worker sent none.
func (r *Relay) verifyOutputChunkSignature(raw string, proof dispatch.InlineMediaDeliveryProofV1, outputHash [32]byte, pubKey []byte) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		if r.cfg.RequireOutputChunkSignature {
			return "", errors.New("INLINE_OUTPUT_CHUNK_SIGNATURE_REQUIRED: missing " + OutputChunkSignatureHeader + " header")
		}
		return "", nil
	}
	sig, err := hex.DecodeString(strings.TrimPrefix(raw, "0x"))
	if err != nil || len(sig) != 64 {
		return "", errors.New("invalid " + OutputChunkSignatureHeader + " header: want 64 bytes hex")
	}
	if len(pubKey) == 0 {
		// No key authority wired (tests only): an unverified signature is never stored or relayed.
		return "", nil
	}
	taskHash, err := dispatch.ParseHexHash32(proof.TaskHash)
	if err != nil {
		return "", err
	}
	ticketHash, err := dispatch.ParseHexHash32(proof.DispatchTicketHash)
	if err != nil {
		return "", err
	}
	digest := dispatch.OutputChunkDigest(r.deps.ChainID, taskHash, ticketHash, 0, outputHash)
	if !signer.VerifyDigestSig(pubKey, digest[:], sig) {
		return "", errors.New("invalid worker output chunk signature")
	}
	return hex.EncodeToString(sig), nil
}

func (r *Relay) authenticateProof(ctx context.Context, sNorm, tNorm string, proof dispatch.InlineMediaDeliveryProofV1, timing *uploadTiming) ([32]byte, []byte, error) {
	pSession, okPS := hash32text.ToInternal(proof.SessionID)
	pTask, okPT := hash32text.ToInternal(proof.TaskID)
	if !okPS || !okPT || pSession != sNorm || pTask != tNorm {
		return [32]byte{}, nil, errors.New("proof session_id or task_id does not match URL path")
	}
	if proof.ChainID != r.deps.ChainID {
		return [32]byte{}, nil, fmt.Errorf("proof chain_id %q != %q", proof.ChainID, r.deps.ChainID)
	}
	digest, err := proof.SigningDigest()
	if err != nil {
		return [32]byte{}, nil, err
	}
	outputHash32, err := dispatch.ParseHexHash32(proof.OutputHash)
	if err != nil {
		return [32]byte{}, nil, err
	}
	// An attempt that is booked but ended, or that is another session's, ticket's or Worker's,
	// refuses the upload at once. Only a task with no attempt booked yet may wait for it. Its slot
	// is taken before the service key is resolved, so uploads that name no known task cost at most
	// as many chain reads at a time as there are slots; the wait itself starts only once the
	// Worker's signature has checked out.
	var watcher AttemptWatcher
	if r.deps.Attempts != nil {
		missing, aErr := r.checkAttempt(sNorm, tNorm, proof)
		if aErr != nil && !missing {
			return [32]byte{}, nil, aErr
		}
		if missing {
			w, release, ok := r.reserveAttemptWait(proof.WorkerOperatorAddress)
			if !ok {
				return [32]byte{}, nil, aErr
			}
			defer release()
			watcher = w
		}
	}
	var workerPubKey []byte
	if r.deps.ServiceKeys != nil {
		keyAt := time.Now()
		pubKey, keyState, kErr := servicekey.Current(
			ctx, r.deps.ServiceKeys, r.deps.AddressPrefix, servicekey.ParticipantCortex, proof.WorkerOperatorAddress,
		)
		timing.key = time.Since(keyAt)
		if kErr != nil {
			return [32]byte{}, nil, fmt.Errorf("resolve worker service key: %w", kErr)
		}
		if proof.ServiceAuthorizationNonce != keyState.AuthorizationNonce {
			return [32]byte{}, nil, fmt.Errorf("service_authorization_nonce %d != active %d",
				proof.ServiceAuthorizationNonce, keyState.AuthorizationNonce)
		}
		sigBytes, sErr := hex.DecodeString(strings.TrimPrefix(proof.ServiceSignature, "0x"))
		if sErr != nil || !signer.VerifyDigestSig(pubKey, digest[:], sigBytes) {
			return [32]byte{}, nil, errors.New("invalid worker inline media service signature")
		}
		workerPubKey = pubKey
	}
	if watcher != nil {
		waitAt := time.Now()
		err := r.awaitAttempt(ctx, watcher, sNorm, tNorm, proof)
		timing.attemptWait = time.Since(waitAt)
		if err != nil {
			return [32]byte{}, nil, err
		}
	}
	if r.deps.VerifyAuditPath != nil {
		if err := r.deps.VerifyAuditPath(ctx, proof); err != nil {
			return [32]byte{}, nil, fmt.Errorf("verify inline output_file_path: %w", err)
		}
	}
	return outputHash32, workerPubKey, nil
}

// checkAttempt matches proof against the task's current attempt. missing is set when no attempt
// is booked for the task at all, the one case that may still change in the upload's favour.
func (r *Relay) checkAttempt(sNorm, tNorm string, proof dispatch.InlineMediaDeliveryProofV1) (missing bool, err error) {
	won, ok := r.deps.Attempts.Current(tNorm)
	if !ok {
		return true, errNoLiveAttempt
	}
	if !won.Live() {
		return false, errNoLiveAttempt
	}
	if won.SessionID != "" && won.SessionID != sNorm {
		return false, errors.New("attempt session_id mismatch")
	}
	pTicket, okTick := hash32text.ToInternal(proof.DispatchTicketHash)
	pTaskHash, okTH := hash32text.ToInternal(proof.TaskHash)
	if !okTick || !okTH || pTicket != hex.EncodeToString(won.TicketHash[:]) ||
		proof.WorkerOperatorAddress != won.Worker || pTaskHash != won.TaskHash {
		return false, errors.New("proof worker, ticket, or task_hash does not match live attempt")
	}
	return false, nil
}

// reserveAttemptWait takes the slot of an upload whose task has no attempt booked. It reads nothing
// from the chain. ok is false, and the upload is refused at once, when waiting is off, the attempt
// book cannot be watched, there is no service key lookup to check the Worker's signature with, the
// Worker is not allowed here, or every slot is taken.
func (r *Relay) reserveAttemptWait(operator string) (watcher AttemptWatcher, release func(), ok bool) {
	watcher, ok = r.deps.Attempts.(AttemptWatcher)
	if !ok || r.attemptWait <= 0 || r.deps.ServiceKeys == nil || !r.workerAllowed(operator) {
		return nil, nil, false
	}
	select {
	case r.attemptWaitSlots <- struct{}{}:
		return watcher, func() { <-r.attemptWaitSlots }, true
	default:
		r.deps.Metrics.Inc(opsmetrics.CounterInlineMedia, "attempt_wait_busy")
		return nil, nil, false
	}
}

// awaitAttempt holds a signed upload whose task has no attempt booked yet until the attempt
// appears, then runs the full attempt check again. The Worker starts computing once its accept
// is on the stream, so with a fast model its upload can arrive before this Builder has handled
// the accept. The wait is bounded (attemptWait), happens before any of the body is read and ends
// with the request's context. The caller has checked the Worker's signature and holds a slot
// (reserveAttemptWait).
func (r *Relay) awaitAttempt(ctx context.Context, watcher AttemptWatcher, sNorm, tNorm string, proof dispatch.InlineMediaDeliveryProofV1) error {
	timer := time.NewTimer(r.attemptWait)
	defer timer.Stop()
	for {
		// Watch before reading the book: a change between the read and the select still wakes us.
		changed, stop := watcher.Watch(tNorm)
		missing, err := r.checkAttempt(sNorm, tNorm, proof)
		if !missing {
			stop()
			if err == nil {
				r.deps.Metrics.Inc(opsmetrics.CounterInlineMedia, "attempt_wait_served")
			}
			return err
		}
		select {
		case <-changed:
			stop()
		case <-timer.C:
			stop()
			r.deps.Metrics.Inc(opsmetrics.CounterInlineMedia, "attempt_wait_timeout")
			return errNoLiveAttempt
		case <-ctx.Done():
			stop()
			return ctx.Err()
		}
	}
}

// UploadHandler handles POST /v1/media/inline/{session_id}/{task_id} from Cortex Workers.
// Worker upload authenticates strictly via the worker's cryptographic service key signature
// (never gateway api_keys), and maps transient chain query errors to 503 Service Unavailable.
//
// The whole exchange is bounded by the upload timeout: inline delivery is only an accelerator, and
// a Worker that is kept waiting here is a Worker whose receipt is late. Authentication that does
// not finish in time answers 503, a body that does not arrive in time fails the entry, and a relay
// with no room answers 503 at once; in every case the Worker's normal upload path is unaffected.
func (r *Relay) UploadHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !r.Enabled() {
			http.NotFound(w, req)
			return
		}
		sNorm, okS := hash32text.ToInternal(req.PathValue("session_id"))
		tNorm, okT := hash32text.ToInternal(req.PathValue("task_id"))
		if !okS || !okT {
			http.Error(w, "invalid session_id or task_id", http.StatusBadRequest)
			return
		}
		proof, err := dispatch.DecodeInlineMediaProofHeader(req.Header.Get(dispatch.InlineMediaProofHeader))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if proof.OutputSizeBytes > r.cfg.MaxOutputBytes {
			r.deps.Metrics.Inc(opsmetrics.CounterInlineMedia, "fallback_oversize")
			http.Error(w, `{"error":"INLINE_OUTPUT_MAX_BYTES_EXCEEDED"}`, http.StatusRequestEntityTooLarge)
			return
		}
		timing := &uploadTiming{startedAt: time.Now()}
		deadline := timing.startedAt.Add(r.uploadTimeout)
		authCtx, cancelAuth := context.WithDeadline(req.Context(), deadline)
		outputHash32, workerPubKey, err := r.authenticateProof(authCtx, sNorm, tNorm, proof, timing)
		authTimedOut := authCtx.Err() != nil && req.Context().Err() == nil
		cancelAuth()
		if err != nil {
			if authTimedOut {
				r.deps.Metrics.Inc(opsmetrics.CounterInlineMedia, "upload_auth_timeout")
				http.Error(w, `{"error":"INLINE_RELAY_AUTH_TIMEOUT"}`, http.StatusServiceUnavailable)
				return
			}
			if errors.Is(err, servicekey.ErrAuthority) {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		if !r.workerAllowed(proof.WorkerOperatorAddress) {
			r.deps.Metrics.Inc(opsmetrics.CounterInlineMedia, "worker_not_allowed")
			http.Error(w, `{"error":"INLINE_WORKER_NOT_ALLOWED"}`, http.StatusForbidden)
			return
		}
		chunkSig, err := r.verifyOutputChunkSignature(req.Header.Get(OutputChunkSignatureHeader), proof, outputHash32, workerPubKey)
		if err != nil {
			r.deps.Metrics.Inc(opsmetrics.CounterInlineMedia, "chunk_signature_rejected")
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}

		k := entryKey(sNorm, tNorm)
		now := time.Now()
		r.mu.Lock()
		r.sweepExpiredLocked(now)
		if existing, exists := r.entries[k]; exists {
			existing.mu.Lock()
			alreadyVerified := existing.done && existing.verified && existing.outputHash == outputHash32
			inProgress := !existing.done
			if alreadyVerified && existing.chunkSig == "" && chunkSig != "" {
				// A retry that adds the evidence signature upgrades the retained entry.
				existing.chunkSig = chunkSig
			}
			existing.mu.Unlock()
			if alreadyVerified {
				r.mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"accepted":true,"verified":true,"idempotent":true}`))
				return
			}
			if inProgress {
				r.mu.Unlock()
				http.Error(w, "inline stream already in progress", http.StatusConflict)
				return
			}
			// Two signed inline deliveries with different hashes for one task: keep the first as
			// evidence before the new one takes its place.
			r.recordConflictLocked(ConflictInlineReupload, existing, outputHash32, now)
			r.removeLocked(existing)
		}
		if !r.reserveLocked(proof.OutputSizeBytes) {
			r.mu.Unlock()
			r.deps.Metrics.Inc(opsmetrics.CounterInlineMedia, "busy_rejected")
			http.Error(w, `{"error":"INLINE_RELAY_BUSY"}`, http.StatusServiceUnavailable)
			return
		}
		ent := &inlineStreamEntry{
			key:        k,
			proof:      proof,
			chunkSig:   chunkSig,
			outputHash: outputHash32,
			reserved:   proof.OutputSizeBytes,
			createdAt:  now,
			buf:        make([]byte, 0, int(proof.OutputSizeBytes)),
		}
		ent.cond = sync.NewCond(&ent.mu)
		r.entries[k] = ent
		r.order = append(r.order, ent)
		if obs, seen := r.receipts[k]; seen && obs.hash != outputHash32 {
			r.recordConflictLocked(ConflictReceiptOutput, ent, obs.hash, now)
		}
		for _, ch := range r.waiters[k] {
			close(ch)
		}
		delete(r.waiters, k)
		r.mu.Unlock()

		// Bound the body read: a stalled upload must not hold the entry (and every reader of it)
		// open. Not every transport supports per-request deadlines; where it does not, the
		// server's own timeouts apply.
		rc := http.NewResponseController(w)
		if dErr := rc.SetReadDeadline(deadline); dErr == nil {
			defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
		}

		verifier, err := dispatch.NewStreamingSHA256Verifier(
			req.Body, outputHash32, proof.OutputSizeBytes, r.cfg.MaxOutputBytes,
		)
		if err != nil {
			r.failEntry(k, ent, err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		timing.checked = time.Since(timing.startedAt)
		others, otherBytes, leave := r.uploads.enter(proof.OutputSizeBytes)
		defer leave()
		chunk := make([]byte, streamReadChunkBytes)
		for {
			n, rErr := verifier.Read(chunk)
			if n > 0 {
				if timing.firstByte == 0 {
					timing.firstByte = time.Since(timing.startedAt)
				}
				ent.mu.Lock()
				ent.buf = append(ent.buf, chunk[:n]...)
				ent.cond.Broadcast()
				ent.mu.Unlock()
			}
			if errors.Is(rErr, io.EOF) {
				break
			}
			if rErr != nil {
				r.failEntry(k, ent, rErr)
				r.log.Warn("inline_media_verification_failed",
					"session_id", sNorm, "task_id", tNorm, "err", rErr)
				if !isContentMismatch(rErr) {
					http.Error(w, fmt.Sprintf(`{"error":%q,"detail":%q}`, errUploadAborted, rErr.Error()), http.StatusRequestTimeout)
					return
				}
				http.Error(w, fmt.Sprintf(`{"error":"DATA_OUTPUT_HASH_MISMATCH","detail":%q}`, rErr.Error()), http.StatusUnprocessableEntity)
				return
			}
		}

		verifiedAt := time.Now()
		ent.mu.Lock()
		ent.done = true
		ent.verified = true
		ent.completedAt = verifiedAt
		var audioSnapshot []byte
		observeAudio := r.deps.OnVerifiedAudio != nil && (proof.MediaType == "audio/wav" || proof.MeasuredAudioDurationMS > 0)
		if observeAudio {
			audioSnapshot = append([]byte(nil), ent.buf...)
		}
		ent.cond.Broadcast()
		ent.mu.Unlock()

		r.deps.Metrics.Inc(opsmetrics.CounterInlineMedia, "streamed_verified")

		// Answer the Worker before any local follow-up work: nothing on this Builder may delay
		// the Worker's receipt.
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accepted":true,"verified":true}`))
		_ = rc.Flush()
		r.log.Info("inline_media_received", "session_id", sNorm, "task_id", tNorm, "size_bytes", proof.OutputSizeBytes,
			"key_ms", timing.key.Milliseconds(), "attempt_wait_ms", timing.attemptWait.Milliseconds(),
			"checked_ms", timing.checked.Milliseconds(), "first_byte_ms", timing.firstByte.Milliseconds(),
			"verified_ms", verifiedAt.Sub(timing.startedAt).Milliseconds(),
			"answered_ms", time.Since(timing.startedAt).Milliseconds(),
			"other_uploads", others, "other_upload_bytes", otherBytes)
		if observeAudio {
			// Off the handler: a client that reads the response to its end (the Worker's does)
			// is only released when this handler returns, so the observer must not run on it.
			go r.deps.OnVerifiedAudio(sNorm, tNorm, proof, audioSnapshot)
		}
	})
}

// errUploadAborted is the error code of an inline upload that ended without a verdict on its
// content (the Worker's connection stalled or broke). It is not a hash mismatch.
const errUploadAborted = "INLINE_MEDIA_UPLOAD_ABORTED"

// isContentMismatch reports whether an upload failed because its bytes contradict the signed
// proof, as opposed to the transfer breaking off.
func isContentMismatch(err error) bool {
	return errors.Is(err, dispatch.ErrInlineOutputHashMismatch) ||
		errors.Is(err, dispatch.ErrInlineOutputSizeExceeded) ||
		errors.Is(err, dispatch.ErrInlineOutputSizeMismatch)
}

func (r *Relay) failEntry(_ string, ent *inlineStreamEntry, err error) {
	ent.mu.Lock()
	ent.done = true
	ent.verified = false
	ent.err = err
	ent.completedAt = time.Now()
	ent.buf = nil // nothing of a failed upload is ever served
	ent.cond.Broadcast()
	ent.mu.Unlock()
	// Retain the failed entry until RetentionTTL (or an honest Worker retry) so any reader
	// reconnecting after a mid-stream abort immediately receives 502; its bytes are released.
	r.mu.Lock()
	if r.entries[ent.key] == ent {
		if r.retainedBytes >= ent.reserved {
			r.retainedBytes -= ent.reserved
		} else {
			r.retainedBytes = 0
		}
		ent.reserved = 0
	}
	r.mu.Unlock()
	if isContentMismatch(err) {
		r.deps.Metrics.Inc(opsmetrics.CounterInlineMedia, "hash_mismatch_aborted")
	} else {
		r.deps.Metrics.Inc(opsmetrics.CounterInlineMedia, "upload_aborted")
	}
}

func (r *Relay) awaitEntry(ctx context.Context, key string, wait time.Duration) (*inlineStreamEntry, error) {
	r.mu.Lock()
	if ent, ok := r.entries[key]; ok {
		r.mu.Unlock()
		return ent, nil
	}
	if wait <= 0 {
		r.mu.Unlock()
		return nil, nil
	}
	ch := make(chan struct{})
	r.waiters[key] = append(r.waiters[key], ch)
	r.mu.Unlock()

	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ch:
		r.mu.Lock()
		ent := r.entries[key]
		r.mu.Unlock()
		return ent, nil
	case <-timer.C:
		r.dropWaiter(key, ch)
		return nil, nil
	case <-ctx.Done():
		r.dropWaiter(key, ch)
		return nil, ctx.Err()
	}
}

// dropWaiter forgets a download that stopped waiting, so waits on a task that is never uploaded
// do not accumulate.
func (r *Relay) dropWaiter(key string, ch chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	list := r.waiters[key]
	for i, c := range list {
		if c == ch {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(r.waiters, key)
		return
	}
	r.waiters[key] = list
}

// DownloadHandler handles GET /v1/media/inline/{session_id}/{task_id}?wait_ms=<0..60000> for API gateways.
// Bytes stream cut-through as Cortex uploads them while holding back the final byte until
// on-the-fly SHA-256 verification completes, guaranteeing fail-closed abort on digest mismatch.
func (r *Relay) DownloadHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !r.Enabled() {
			http.NotFound(w, req)
			return
		}
		sNorm, okS := hash32text.ToInternal(req.PathValue("session_id"))
		tNorm, okT := hash32text.ToInternal(req.PathValue("task_id"))
		if !okS || !okT {
			http.Error(w, "invalid session_id or task_id", http.StatusBadRequest)
			return
		}
		if code, authErr := r.verifyDownloadRequestAuth(req.Context(), req, sNorm, tNorm); authErr != nil {
			http.Error(w, authErr.Error(), code)
			return
		}
		waitDur := defaultWaitTimeout
		if q := strings.TrimSpace(req.URL.Query().Get("wait_ms")); q != "" {
			if ms, err := strconv.Atoi(q); err == nil {
				if ms < 0 {
					ms = 0
				} else if ms > 60_000 {
					ms = 60_000
				}
				waitDur = time.Duration(ms) * time.Millisecond
			}
		}

		ent, err := r.awaitEntry(req.Context(), entryKey(sNorm, tNorm), waitDur)
		if err != nil {
			return
		}
		if ent == nil {
			http.Error(w, `{"error":"INLINE_MEDIA_NOT_AVAILABLE"}`, http.StatusNotFound)
			return
		}

		flusher, canFlush := w.(http.Flusher)
		headersWritten := false
		sent := 0
		ent.mu.Lock()
		chunkSig := ent.chunkSig
		ent.mu.Unlock()

		commitHeaders := func() {
			if headersWritten {
				return
			}
			w.Header().Set("Content-Type", ent.proof.MediaType)
			w.Header().Set("Trailer", dispatch.InlineMediaVerifyTrailer)
			w.Header().Set(dispatch.InlineMediaOutputHashHeader, hash32text.FromInternal(strings.TrimPrefix(ent.proof.OutputHash, "0x")))
			w.Header().Set(dispatch.InlineMediaOutputSizeHeader, strconv.FormatUint(ent.proof.OutputSizeBytes, 10))
			w.Header().Set(dispatch.InlineMediaTaskHashHeader, hash32text.FromInternal(strings.TrimPrefix(ent.proof.TaskHash, "0x")))
			if proofHdr, pErr := dispatch.EncodeInlineMediaProofHeader(ent.proof); pErr == nil {
				w.Header().Set(dispatch.InlineMediaProofHeader, proofHdr)
			}
			if chunkSig != "" {
				w.Header().Set(OutputChunkSignatureHeader, chunkSig)
			}
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			headersWritten = true
		}

		// Close watcher to wake cond.Wait() if client disconnects mid-stream.
		stopCtxWatch := context.AfterFunc(req.Context(), func() {
			ent.mu.Lock()
			ent.cond.Broadcast()
			ent.mu.Unlock()
		})
		defer stopCtxWatch()

		for {
			ent.mu.Lock()
			for {
				if req.Context().Err() != nil {
					ent.mu.Unlock()
					return
				}
				// Hold back the final 1 byte until ent.done so no client ever receives
				// OutputSizeBytes unless SHA-256 matched 100%.
				avail := len(ent.buf)
				if !ent.done && avail > 0 {
					avail--
				}
				if ent.done || avail > sent {
					break
				}
				ent.cond.Wait()
			}

			done := ent.done
			verified := ent.verified
			streamErr := ent.err
			var toSend []byte
			if !done {
				limit := len(ent.buf) - 1
				if limit > sent {
					toSend = append([]byte(nil), ent.buf[sent:limit]...)
					sent = limit
				}
			} else if verified {
				if len(ent.buf) > sent {
					toSend = append([]byte(nil), ent.buf[sent:]...)
					sent = len(ent.buf)
				}
			}
			ent.mu.Unlock()

			if done && (!verified || streamErr != nil) {
				errCode, trailer := "DATA_OUTPUT_HASH_MISMATCH", "hash_mismatch"
				errMsg := errCode
				if streamErr != nil {
					errMsg = streamErr.Error()
					if !isContentMismatch(streamErr) {
						errCode, trailer = errUploadAborted, "upload_aborted"
					}
				}
				if !headersWritten {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadGateway)
					_ = json.NewEncoder(w).Encode(map[string]string{
						"error":  errCode,
						"detail": errMsg,
					})
					return
				}
				w.Header().Set(dispatch.InlineMediaVerifyTrailer, trailer)
				panic(http.ErrAbortHandler)
			}

			if len(toSend) > 0 {
				commitHeaders()
				if _, wErr := w.Write(toSend); wErr != nil {
					return
				}
				if canFlush && !done {
					flusher.Flush()
				}
			}

			if done && verified {
				commitHeaders()
				w.Header().Set(dispatch.InlineMediaVerifyTrailer, dispatch.InlineMediaVerifyStatusOK)
				return
			}
		}
	})
}
