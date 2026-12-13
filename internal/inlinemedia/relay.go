// Package inlinemedia implements Nexus's zero-chain-wait direct cut-through streaming relay
// for small multimedia outputs (<= InlineOutputMaxBytes, default 2 MiB when enabled, 0 off)
// with on-the-fly SHA-256 verification (dev/D5/TASK.md:13-14, dev/TASKS.md:47).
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
	defaultRetentionTTL  = 2 * time.Minute
	defaultWaitTimeout   = 30 * time.Second
	maxRetainedEntries   = 256
	streamReadChunkBytes = 16 << 10
)

// AttemptLookup resolves the current dispatch attempt of a task on this Builder.
type AttemptLookup interface {
	Current(taskID string) (attempt.Attempt, bool)
}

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
	outputHash  [32]byte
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

	mu      sync.Mutex
	entries map[string]*inlineStreamEntry
	order   []string
	waiters map[string][]chan struct{}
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
	return &Relay{
		cfg:     cfg,
		deps:    deps,
		log:     log,
		apiKeys: keys,
		ttl:     ttl,
		entries: make(map[string]*inlineStreamEntry),
		waiters: make(map[string][]chan struct{}),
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

func entryKey(sessionNorm, taskNorm string) string {
	return sessionNorm + "|" + taskNorm
}

func (r *Relay) verifyDownloadRequestAuth(ctx context.Context, req *http.Request, sNorm, tNorm string) (int, error) {
	rawHdr := strings.TrimSpace(req.Header.Get(dispatch.RequestAuthHeader))
	if rawHdr == "" {
		return http.StatusUnauthorized, errors.New("missing Trueopen-Request-Auth header")
	}
	wireAuth, err := dispatch.DecodeRequestAuthHeader(rawHdr)
	if err != nil {
		return http.StatusUnauthorized, err
	}
	sHex := hash32text.FromInternal(sNorm)
	tHex := hash32text.FromInternal(tNorm)
	if wireAuth.SessionID != sHex || wireAuth.TaskID != tHex {
		return http.StatusUnauthorized, errors.New("request_auth session_id or task_id mismatch")
	}
	bodyDigest, err := dispatch.FetchInlineMediaBodyDigest(sHex, tHex)
	if err != nil {
		return http.StatusBadRequest, err
	}
	var grant *sdkauth.SessionGrant
	if wireAuth.SessionGrant != nil {
		grant = &sdkauth.SessionGrant{
			ChainID:          wireAuth.SessionGrant.ChainID,
			User:             wireAuth.SessionGrant.User,
			SessionKey:       wireAuth.SessionGrant.SessionKey,
			ExpiryHeight:     wireAuth.SessionGrant.ExpiryHeight,
			GrantNonce:       wireAuth.SessionGrant.GrantNonce,
			UserSignature:    wireAuth.SessionGrant.UserSignature,
			SignatureChainID: wireAuth.SessionGrant.SignatureChainID,
		}
	}
	env := &sdkauth.Envelope{
		RequestDomain:      wireAuth.RequestDomain,
		ChainID:            wireAuth.ChainID,
		Method:             wireAuth.Method,
		Endpoint:           wireAuth.Endpoint,
		SessionID:          wireAuth.SessionID,
		TaskID:             wireAuth.TaskID,
		RequestNonce:       wireAuth.RequestNonce,
		ExpiryHeightOrTime: wireAuth.ExpiryHeightOrTime,
		BodyDigest:         wireAuth.BodyDigest,
		SignerAddress:      wireAuth.SignerAddress,
		Signature:          wireAuth.Signature,
		SessionGrant:       grant,
		SignatureChainID:   wireAuth.SignatureChainID,
	}
	vErr := sdkauth.Verify(ctx, env, sdkauth.VerifyOpts{
		ChainID:               r.deps.ChainID,
		Method:                dispatch.MethodFetchInlineMedia,
		NowMS:                 r.deps.RequestAuth.Now().UnixMilli(),
		Body:                  bodyDigest,
		Bech32Prefix:          r.deps.AddressPrefix,
		ReplayCache:           r.deps.RequestAuth.ReplayCache,
		SessionAllowed:        true,
		Chain:                 r.deps.RequestAuth.Chain,
		MaxSessionGrantBlocks: r.deps.RequestAuth.MaxSessionGrantBlocks,
		SessionKeys:           r.deps.RequestAuth.SessionKeys,
	})
	if vErr != nil {
		if errors.Is(vErr, sdkauth.ErrUnavailable) {
			return http.StatusServiceUnavailable, vErr
		}
		return http.StatusUnauthorized, vErr
	}
	if r.deps.RequestAuth.TaskOwner != nil {
		owner, oErr := r.deps.RequestAuth.TaskOwner(ctx, sNorm, tNorm)
		if oErr != nil {
			return http.StatusForbidden, errors.New("task owner unavailable or unknown task")
		}
		if strings.TrimSpace(owner) != "" && owner != env.SignerAddress {
			return http.StatusForbidden, errors.New("signer is not the task owner")
		}
	}
	return http.StatusOK, nil
}

func (r *Relay) sweepExpiredLocked(now time.Time) {
	for len(r.order) > 0 {
		k := r.order[0]
		ent, ok := r.entries[k]
		if !ok {
			r.order = r.order[1:]
			continue
		}
		ent.mu.Lock()
		expired := ent.done && !ent.completedAt.IsZero() && now.Sub(ent.completedAt) > r.ttl
		ent.mu.Unlock()
		if !expired && len(r.order) <= maxRetainedEntries {
			break
		}
		if !expired && len(r.order) > maxRetainedEntries {
			ent.mu.Lock()
			isDone := ent.done
			ent.mu.Unlock()
			if !isDone {
				break
			}
		}
		delete(r.entries, k)
		r.order = r.order[1:]
	}
}

func (r *Relay) authenticateProof(ctx context.Context, sNorm, tNorm string, proof dispatch.InlineMediaDeliveryProofV1) ([32]byte, error) {
	pSession, okPS := hash32text.ToInternal(proof.SessionID)
	pTask, okPT := hash32text.ToInternal(proof.TaskID)
	if !okPS || !okPT || pSession != sNorm || pTask != tNorm {
		return [32]byte{}, errors.New("proof session_id or task_id does not match URL path")
	}
	if proof.ChainID != r.deps.ChainID {
		return [32]byte{}, fmt.Errorf("proof chain_id %q != %q", proof.ChainID, r.deps.ChainID)
	}
	digest, err := proof.SigningDigest()
	if err != nil {
		return [32]byte{}, err
	}
	outputHash32, err := dispatch.ParseHexHash32(proof.OutputHash)
	if err != nil {
		return [32]byte{}, err
	}
	if r.deps.Attempts != nil {
		won, ok := r.deps.Attempts.Current(tNorm)
		if !ok || !won.Live() {
			return [32]byte{}, errors.New("task has no live dispatch attempt on this Builder")
		}
		if won.SessionID != "" && won.SessionID != sNorm {
			return [32]byte{}, errors.New("attempt session_id mismatch")
		}
		pTicket, okTick := hash32text.ToInternal(proof.DispatchTicketHash)
		pTaskHash, okTH := hash32text.ToInternal(proof.TaskHash)
		if !okTick || !okTH || pTicket != hex.EncodeToString(won.TicketHash[:]) ||
			proof.WorkerOperatorAddress != won.Worker || pTaskHash != won.TaskHash {
			return [32]byte{}, errors.New("proof worker, ticket, or task_hash does not match live attempt")
		}
	}
	if r.deps.ServiceKeys != nil {
		pubKey, keyState, kErr := servicekey.Current(
			ctx, r.deps.ServiceKeys, r.deps.AddressPrefix, servicekey.ParticipantCortex, proof.WorkerOperatorAddress,
		)
		if kErr != nil {
			return [32]byte{}, fmt.Errorf("resolve worker service key: %w", kErr)
		}
		if proof.ServiceAuthorizationNonce != keyState.AuthorizationNonce {
			return [32]byte{}, fmt.Errorf("service_authorization_nonce %d != active %d",
				proof.ServiceAuthorizationNonce, keyState.AuthorizationNonce)
		}
		sigBytes, sErr := hex.DecodeString(strings.TrimPrefix(proof.ServiceSignature, "0x"))
		if sErr != nil || !signer.VerifyDigestSig(pubKey, digest[:], sigBytes) {
			return [32]byte{}, errors.New("invalid worker inline media service signature")
		}
	}
	if r.deps.VerifyAuditPath != nil {
		if err := r.deps.VerifyAuditPath(ctx, proof); err != nil {
			return [32]byte{}, fmt.Errorf("verify inline output_file_path: %w", err)
		}
	}
	return outputHash32, nil
}

// UploadHandler handles POST /v1/media/inline/{session_id}/{task_id} from Cortex Workers.
// Worker upload authenticates strictly via the worker's cryptographic service key signature
// (never gateway api_keys), and maps transient chain query errors to 503 Service Unavailable.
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
		outputHash32, err := r.authenticateProof(req.Context(), sNorm, tNorm, proof)
		if err != nil {
			if errors.Is(err, servicekey.ErrAuthority) {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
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
		}
		ent := &inlineStreamEntry{
			key:        k,
			proof:      proof,
			outputHash: outputHash32,
			createdAt:  now,
			buf:        make([]byte, 0, int(proof.OutputSizeBytes)),
		}
		ent.cond = sync.NewCond(&ent.mu)
		r.entries[k] = ent
		r.order = append(r.order, k)
		for _, ch := range r.waiters[k] {
			close(ch)
		}
		delete(r.waiters, k)
		r.mu.Unlock()

		verifier, err := dispatch.NewStreamingSHA256Verifier(
			req.Body, outputHash32, proof.OutputSizeBytes, r.cfg.MaxOutputBytes,
		)
		if err != nil {
			r.failEntry(k, ent, err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		chunk := make([]byte, streamReadChunkBytes)
		for {
			n, rErr := verifier.Read(chunk)
			if n > 0 {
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
				http.Error(w, fmt.Sprintf(`{"error":"DATA_OUTPUT_HASH_MISMATCH","detail":%q}`, rErr.Error()), http.StatusUnprocessableEntity)
				return
			}
		}

		ent.mu.Lock()
		ent.done = true
		ent.verified = true
		ent.completedAt = time.Now()
		audioSnapshot := append([]byte(nil), ent.buf...)
		ent.cond.Broadcast()
		ent.mu.Unlock()

		r.deps.Metrics.Inc(opsmetrics.CounterInlineMedia, "streamed_verified")
		if r.deps.OnVerifiedAudio != nil && (proof.MediaType == "audio/wav" || proof.MeasuredAudioDurationMS > 0) {
			r.deps.OnVerifiedAudio(sNorm, tNorm, proof, audioSnapshot)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accepted":true,"verified":true}`))
	})
}

func (r *Relay) failEntry(_ string, ent *inlineStreamEntry, err error) {
	ent.mu.Lock()
	ent.done = true
	ent.verified = false
	ent.err = err
	ent.completedAt = time.Now()
	ent.cond.Broadcast()
	ent.mu.Unlock()
	// Retain the failed entry until RetentionTTL (or an honest Worker retry) so any reader
	// reconnecting after a mid-stream abort immediately receives 502 DATA_OUTPUT_HASH_MISMATCH.
	r.deps.Metrics.Inc(opsmetrics.CounterInlineMedia, "hash_mismatch_aborted")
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
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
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
				errMsg := "DATA_OUTPUT_HASH_MISMATCH"
				if streamErr != nil {
					errMsg = streamErr.Error()
				}
				if !headersWritten {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusBadGateway)
					_ = json.NewEncoder(w).Encode(map[string]string{
						"error":  "DATA_OUTPUT_HASH_MISMATCH",
						"detail": errMsg,
					})
					return
				}
				w.Header().Set(dispatch.InlineMediaVerifyTrailer, "hash_mismatch")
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
