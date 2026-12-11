package app

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/lorastore"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/taskdata"
	"github.com/TrueOpen/wire/dispatch"
)

func defaultCASAllowedHosts(cfg config.Config) []string {
	if len(cfg.Diffusion.LoraStore.AllowedHosts) > 0 {
		out := make([]string, 0, len(cfg.Diffusion.LoraStore.AllowedHosts))
		for _, h := range cfg.Diffusion.LoraStore.AllowedHosts {
			if norm, err := lorastore.NormalizeCASAllowedHost(h); err == nil && !slices.Contains(out, norm) {
				out = append(out, norm)
			}
		}
		return out
	}
	var out []string
	add := func(raw string) {
		if norm, err := lorastore.NormalizeCASAllowedHost(raw); err == nil && !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	if strings.TrimSpace(cfg.Identity.PublicEndpoint) != "" {
		add(cfg.Identity.PublicEndpoint)
	}
	for _, ep := range cfg.Identity.ServiceEndpoints {
		if strings.TrimSpace(ep.URI) != "" {
			add(ep.URI)
		}
	}
	return out
}

// newLoraStore opens the LoRA store (wire docs/ANCHOR_DIFFUSION_LORA_V1.md section 5.1) and its
// ingress routes; nothing when diffusion.lora_store.dir is empty. Downloads are refused until the
// caller sets the handlers' DownloadAuth (only the bearer token reads before that).
func newLoraStore(log *slog.Logger, chainID string, allowedHosts []string, cfg config.LoraStoreConfig) ([]ingress.Option, *lorastore.Store, *lorastore.Handlers, error) {
	if err := cfg.Validate(); err != nil {
		return nil, nil, nil, err
	}
	if cfg.Dir == "" {
		return nil, nil, nil, nil
	}
	token, err := cfg.UploadToken()
	if err != nil {
		return nil, nil, nil, err
	}
	masterKey, err := cfg.ResolveMasterKey()
	if err != nil {
		return nil, nil, nil, err
	}
	st, err := lorastore.OpenWithMasterKey(cfg.Dir, masterKey)
	if err != nil {
		return nil, nil, nil, err
	}
	h := &lorastore.Handlers{
		Store:            st,
		Token:            token,
		ChainID:          strings.TrimSpace(chainID),
		AllowedHosts:     slices.Clone(allowedHosts),
		DisableCASAuthV1: cfg.DisableCASAuthV1,
		Log:              log,
		Limits: lorastore.Limits{
			MaxConcurrentUploads: cfg.MaxConcurrentUploads, MaxConcurrentDownloads: cfg.MaxConcurrentDownloads,
			MaxDownloadsPerRequester: cfg.MaxDownloadsPerRequester, ReservedDownloads: cfg.ReservedDownloads,
			UploaderMaxBytes: cfg.UploaderMaxBytes, UploaderMaxFiles: cfg.UploaderMaxFiles,
			UploadsPerUploaderPerHour: cfg.UploadsPerUploaderPerHour,
			MinTransferRate:           cfg.MinTransferBytesPerSecond, MinDownloadRate: cfg.MinDownloadBytesPerSecond,
		},
	}
	var opts []ingress.Option
	for pattern, handler := range h.Routes() {
		opts = append(opts, ingress.WithRoute(pattern, handler))
	}
	log.Info("lora store enabled", "dir", cfg.Dir, "uploads", token != "")
	return opts, st, h, nil
}

// loraParticipantSource determines whether an operator is a strict task participant on at least one
// active task referencing a private LoRA, biometric cas/voice, or cas/audio-in asset:
//  1. WinnerWorker holding a live DispatchTicket / winning attempt in attempt.Book, OR
//  2. Recorded WinnerWorker or active unclosed drawn H+2 3-Verifier Panel member in Coordinator memory, OR
//  3. Recorded WinnerWorker or active unclosed drawn H+2 3-Verifier Panel member on L5 chain.
//
// Fast-track PreDispatchTickets NEVER grant download access to private MediaCAS/LoRA assets (N-S4).
type loraParticipantSource struct {
	tasks interface {
		TaskParticipant(sessionID, taskID, operator string) bool
	}
	attempts interface {
		Current(taskID string) (attempt.Attempt, bool)
	}
	panels     chaincli.AnchorPanelQuerier
	chainTasks interface {
		Task(ctx context.Context, key chaincli.TaskKey) (chaincli.OnChainTask, error)
	}
	serviceKeys interface {
		QueryCurrentServiceKey(ctx context.Context, participantType, operator string) (chaincli.ServiceKeyState, error)
	}
	bech32Prefix string
}

func normalizeHexID(s string) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) == 66 && (strings.HasPrefix(trimmed, "0x") || strings.HasPrefix(trimmed, "0X")) {
		cand := strings.ToLower(trimmed[2:])
		if lorastore.ValidName(cand) {
			return cand
		}
	}
	return trimmed
}

func matchRefSession(refSession, actualSession string) bool {
	if refSession == "*" || actualSession == "*" {
		return true
	}
	return normalizeHexID(refSession) == normalizeHexID(actualSession)
}

// participant implements lorastore Handlers.Participant from local Builder state (no chain RPC).
func (p loraParticipantSource) participant(requester string, refs []lorastore.Ref) bool {
	if requester == "" {
		return false
	}
	for i := len(refs) - 1; i >= 0; i-- {
		ref := refs[i]
		if p.tasks != nil && ref.SessionID != "*" && p.tasks.TaskParticipant(ref.SessionID, ref.TaskID, requester) {
			return true
		}
		if p.attempts != nil {
			if a, ok := p.attempts.Current(ref.TaskID); ok && matchRefSession(ref.SessionID, a.SessionID) && a.Worker == requester && a.Status != attempt.Rejected {
				return true
			}
		}
	}
	return false
}

const maxUnfilteredChainRefLookups = 8

// authorizeRoleParticipant checks role-pinned task participation ("winner_worker", "panel_verifier", or "" for any).
// Fast in-memory checks scan all refs first before performing bounded L5 chain fallback queries (NX-P1).
func (p loraParticipantSource) authorizeRoleParticipant(ctx context.Context, requester, role string, refs []lorastore.Ref) (bool, error) {
	if len(refs) == 0 || requester == "" {
		return false, nil
	}
	allowWinner := role == "" || role == dispatch.CASRoleWinnerWorker
	allowVerifier := role == "" || role == dispatch.CASRolePanelVerifier

	// Pass 1: O(N) in-memory Builder checks across every ref (zero chain RPCs!).
	for i := len(refs) - 1; i >= 0; i-- {
		ref := refs[i]
		if allowWinner && p.attempts != nil {
			if a, ok := p.attempts.Current(ref.TaskID); ok && matchRefSession(ref.SessionID, a.SessionID) && a.Worker == requester && a.Status != attempt.Rejected {
				return true, nil
			}
		}
		if role == "" && p.tasks != nil && ref.SessionID != "*" && p.tasks.TaskParticipant(ref.SessionID, ref.TaskID, requester) {
			return true, nil
		}
		if allowVerifier && p.tasks != nil && ref.SessionID != "*" && p.tasks.TaskParticipant(ref.SessionID, ref.TaskID, requester) {
			isOnlyWinner := false
			if p.attempts != nil {
				if a, ok := p.attempts.Current(ref.TaskID); ok && a.Worker == requester {
					isOnlyWinner = true
				}
			}
			if !isOnlyWinner {
				return true, nil
			}
		}
	}

	// Pass 2: Chain RPC fallback, bounded to the most recent refs when caller omitted task filter (NX-P1).
	minIdx := 0
	if len(refs) > maxUnfilteredChainRefLookups {
		minIdx = len(refs) - maxUnfilteredChainRefLookups
	}
	for i := len(refs) - 1; i >= minIdx; i-- {
		ref := refs[i]
		if p.chainTasks != nil && ref.SessionID != "*" {
			t, err := p.chainTasks.Task(ctx, chaincli.TaskKey{SessionID: ref.SessionID, TaskID: ref.TaskID})
			if err != nil && !errors.Is(err, chaincli.ErrNotFound) {
				return false, err
			}
			if err == nil && !t.Compacted && !strings.EqualFold(t.Settlement.FinalityStatus, "FINAL") {
				if allowWinner && t.Winner == requester {
					return true, nil
				}
				if allowVerifier && slices.Contains(t.Verifiers, requester) {
					return true, nil
				}
			}
		}
		if allowVerifier && p.panels != nil {
			panel, err := p.panels.QueryAnchorPanel(ctx, ref.TaskID)
			if err != nil && !errors.Is(err, chaincli.ErrNotFound) && !errors.Is(err, chaincli.ErrAnchorPanelUnsupported) {
				return false, err
			}
			if err == nil {
				for _, round := range panel.Rounds {
					if round.Drawn() && round.ClosedHeight == 0 && round.Member(requester) {
						return true, nil
					}
				}
			}
		}
	}
	return false, nil
}

// authorizeParticipant verifies task participation using fast in-memory checks first, falling back
// to L5 chain Winner / drawn H+2 3-Verifier Panel queries if needed.
func (p loraParticipantSource) authorizeParticipant(ctx context.Context, requester string, refs []lorastore.Ref) (bool, error) {
	return p.authorizeRoleParticipant(ctx, requester, "", refs)
}

func (p loraParticipantSource) authorizeCASPubKey(ctx context.Context, pubCompressed []byte, role string, refs []lorastore.Ref) (string, error) {
	prefix := strings.TrimSpace(p.bech32Prefix)
	if prefix == "" {
		prefix = "trueopen"
	}
	if derivedAddr, err := signer.AddressFromPubKey(prefix, pubCompressed); err == nil && derivedAddr != "" {
		ok, pErr := p.authorizeRoleParticipant(ctx, derivedAddr, role, refs)
		if pErr != nil {
			return "", pErr
		}
		if ok {
			return derivedAddr, nil
		}
	}
	if p.serviceKeys == nil {
		return "", lorastore.ErrNotTaskParticipant
	}

	// Check whether pubCompressed matches the registered Cortex service key of an eligible participant on refs.
	candidates := make([]string, 0, 4)
	addCandidate := func(op string) {
		op = strings.TrimSpace(op)
		if op != "" && !slices.Contains(candidates, op) {
			candidates = append(candidates, op)
		}
	}
	for i := len(refs) - 1; i >= 0; i-- {
		ref := refs[i]
		if role == dispatch.CASRoleWinnerWorker {
			if p.attempts != nil {
				if a, ok := p.attempts.Current(ref.TaskID); ok && matchRefSession(ref.SessionID, a.SessionID) && a.Status != attempt.Rejected {
					addCandidate(a.Worker)
				}
			}
			if p.chainTasks != nil && ref.SessionID != "*" {
				if t, err := p.chainTasks.Task(ctx, chaincli.TaskKey{SessionID: ref.SessionID, TaskID: ref.TaskID}); err == nil && !t.Compacted && !strings.EqualFold(t.Settlement.FinalityStatus, "FINAL") {
					addCandidate(t.Winner)
				}
			}
		} else if role == dispatch.CASRolePanelVerifier {
			if p.chainTasks != nil && ref.SessionID != "*" {
				if t, err := p.chainTasks.Task(ctx, chaincli.TaskKey{SessionID: ref.SessionID, TaskID: ref.TaskID}); err == nil && !t.Compacted && !strings.EqualFold(t.Settlement.FinalityStatus, "FINAL") {
					for _, v := range t.Verifiers {
						addCandidate(v)
					}
				}
			}
			if p.panels != nil {
				if panel, err := p.panels.QueryAnchorPanel(ctx, ref.TaskID); err == nil {
					for _, round := range panel.Rounds {
						if round.Drawn() && round.ClosedHeight == 0 {
							for _, m := range round.Members {
								addCandidate(m)
							}
						}
					}
				}
			}
		}
	}

	pubHex := hex.EncodeToString(pubCompressed)
	derivedAddr, _ := signer.AddressFromPubKey(prefix, pubCompressed)
	for _, op := range candidates {
		sk, err := p.serviceKeys.QueryCurrentServiceKey(ctx, "CORTEX", op)
		if err != nil {
			continue
		}
		if sk.Status != "" && !strings.EqualFold(sk.Status, "ACTIVE") {
			continue
		}
		if strings.EqualFold(strings.TrimPrefix(sk.ServicePubKey, "0x"), pubHex) || (derivedAddr != "" && sk.ServiceAddress == derivedAddr) {
			return op, nil
		}
	}
	return "", lorastore.ErrNotTaskParticipant
}

// loraCortexVerifier is the part of the task-data authorizer a LoRA/voice download is checked with.
type loraCortexVerifier interface {
	VerifyCortexServiceRequest(ctx context.Context, request taskdata.RequestAuthV1, rpcMethod string) (string, uint64, error)
	Profile(ctx context.Context, modelID string, profileVersion uint32) (chaincli.ProfileState, error)
}

// loraRefReader reads active task references naming a private LoRA or cas/voice SHA-256.
type loraRefReader interface {
	Refs(sha string) ([]lorastore.Ref, error)
}

// loraDownloadAuth enforces ADR-0047 v4.0 Strict Task-Participant Capability Auth for private LoRA
// and biometric cas/voice downloads:
//   - Broad ModelSupport-only admission is completely abolished;
//   - Admits ONLY an authenticated requester verified as the task's WinnerWorker (PreDispatchTicket /
//     DispatchTicket / on-chain Winner) or drawn H+2 3-Verifier Panel member!
type loraDownloadAuth struct {
	verifier     loraCortexVerifier
	refs         loraRefReader
	participants loraParticipantSource
}

type temporaryError struct{ error }

func (temporaryError) Temporary() bool { return true }

func (loraDownloadAuth) StrictParticipantVerified() bool { return true }

func (a loraDownloadAuth) AuthorizeDownload(r *http.Request, req lorastore.DownloadRequest, meta lorastore.Meta) (string, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	if req.CASAuth != nil {
		if a.refs == nil {
			return "", lorastore.ErrNotTaskParticipant
		}
		refs, err := a.refs.Refs(req.SHA256)
		if err != nil {
			if errors.Is(err, lorastore.ErrNotFound) {
				return "", lorastore.ErrNotTaskParticipant
			}
			return "", temporaryError{fmt.Errorf("read asset task refs: %w", err)}
		}
		filtered := make([]lorastore.Ref, 0, len(refs))
		for _, ref := range refs {
			if ref.Kind != "" && req.Kind != "" && ref.Kind != req.Kind {
				continue
			}
			cleanRefTask := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(ref.TaskID), "0x"), "0X"))
			if cleanRefTask != req.CASAuth.TaskIDHex {
				continue
			}
			if req.SessionID != "" && !matchRefSession(ref.SessionID, req.SessionID) {
				continue
			}
			filtered = append(filtered, ref)
		}
		if len(filtered) == 0 {
			return "", lorastore.ErrNotTaskParticipant
		}
		who, err := a.participants.authorizeCASPubKey(ctx, req.CASAuth.PubKey, req.CASAuth.Role, filtered)
		if err != nil {
			if errors.Is(err, lorastore.ErrNotTaskParticipant) {
				return "", lorastore.ErrNotTaskParticipant
			}
			return "", temporaryError{fmt.Errorf("check cas task participant: %w", err)}
		}
		return who, nil
	}

	if a.verifier == nil {
		return "", errors.New("cortex service request verifier not configured")
	}
	nonce, err := hex.DecodeString(req.Auth.RequestNonce)
	if err != nil {
		return "", errors.New("request_nonce is not hex")
	}
	signature, err := hex.DecodeString(req.Auth.Signature)
	if err != nil {
		return "", errors.New("signature is not hex")
	}
	requester, _, err := a.verifier.VerifyCortexServiceRequest(ctx, taskdata.RequestAuthV1{
		SchemaVersion: req.Auth.SchemaVersion, ChainID: req.Auth.ChainID, BuilderOperatorAddress: req.Auth.BuilderOperatorAddress,
		RPCMethod: req.Auth.RPCMethod, BodyDigest: strings.ToLower(req.Auth.BodyDigest), RequesterKind: taskdata.RequesterKindCortexService,
		RequesterAddress: req.Auth.RequesterAddress, ServiceAuthorizationNonce: req.Auth.ServiceAuthorizationNonce,
		RequestNonce: nonce, ExpiryHeight: req.Auth.ExpiryHeight, Signature: signature,
	}, req.RPCMethod)
	if err != nil {
		if errors.Is(err, taskdata.ErrAuthorityUnavailable) {
			return "", temporaryError{err}
		}
		return "", err
	}
	if a.refs == nil {
		return "", lorastore.ErrNotTaskParticipant
	}
	refs, err := a.refs.Refs(req.SHA256)
	if err != nil {
		if errors.Is(err, lorastore.ErrNotFound) {
			return "", lorastore.ErrNotTaskParticipant
		}
		return "", temporaryError{fmt.Errorf("read asset task refs: %w", err)}
	}
	if req.TaskID != "" || req.SessionID != "" {
		filtered := make([]lorastore.Ref, 0, len(refs))
		wantTask := normalizeHexID(req.TaskID)
		for _, ref := range refs {
			if wantTask != "" && !strings.EqualFold(normalizeHexID(ref.TaskID), wantTask) {
				continue
			}
			if req.SessionID != "" && !matchRefSession(ref.SessionID, req.SessionID) {
				continue
			}
			filtered = append(filtered, ref)
		}
		refs = filtered
	}
	ok, err := a.participants.authorizeParticipant(ctx, requester, refs)
	if err != nil {
		return "", temporaryError{fmt.Errorf("check task participant: %w", err)}
	}
	if !ok {
		return "", lorastore.ErrNotTaskParticipant
	}
	if req.Kind == "" || lorastore.EffectiveKind(meta) == req.Kind {
		profile, err := a.verifier.Profile(ctx, req.ModelID, req.ProfileVersion)
		if err != nil {
			if errors.Is(err, chaincli.ErrNotFound) {
				return "", fmt.Errorf("no profile %s@%d", req.ModelID, req.ProfileVersion)
			}
			return "", temporaryError{fmt.Errorf("read profile: %w", err)}
		}
		registration, err := lorastore.NormalizeRegistration(profile.AnchorRegistrationHash)
		if err != nil || ((lorastore.EffectiveKind(meta) == lorastore.AssetKindLoRA || len(meta.Checked) > 0) && !slices.Contains(meta.Checked, registration)) {
			return "", fmt.Errorf("the file was not checked against the registration of %s@%d", req.ModelID, req.ProfileVersion)
		}
	}
	return requester, nil
}

// loraTaskReader reads what the LoRA store sweep needs from the chain.
type loraTaskReader interface {
	Task(ctx context.Context, key chaincli.TaskKey) (chaincli.OnChainTask, error)
	LatestHeight(ctx context.Context) (uint64, error)
}

// loraCollector deletes stored LoRA files nothing needs any more: a file whose every naming task is
// final for RetainAfterFinalityBlocks, or a file no task named OrphanTTL after its upload. A task the
// chain cannot answer for keeps its file.
type loraCollector struct {
	store    *lorastore.Store
	tasks    loraTaskReader
	retain   uint64
	orphan   time.Duration
	interval time.Duration
	log      *slog.Logger
	now      func() time.Time

	stopOnce sync.Once
	stop     chan struct{}
	done     chan struct{}
}

func newLoraCollector(store *lorastore.Store, tasks loraTaskReader, cfg config.LoraStoreConfig, log *slog.Logger) *loraCollector {
	c := &loraCollector{store: store, tasks: tasks, retain: cfg.RetainAfterFinalityBlocks, orphan: cfg.OrphanTTL,
		interval: cfg.GCInterval, log: log, now: time.Now, stop: make(chan struct{}), done: make(chan struct{})}
	if c.retain == 0 {
		c.retain = config.DefaultLoraRetainAfterFinalityBlocks
	}
	if c.orphan == 0 {
		c.orphan = config.DefaultLoraOrphanTTL
	}
	if c.interval == 0 {
		c.interval = config.DefaultLoraGCInterval
	}
	return c
}

func (c *loraCollector) module() module {
	return module{name: "lora-store-gc", start: func(context.Context) error {
		go c.run()
		return nil
	}, stop: func(ctx context.Context) error {
		c.stopOnce.Do(func() { close(c.stop) })
		select {
		case <-c.done:
		case <-ctx.Done():
		}
		return nil
	}}
}

func (c *loraCollector) run() {
	defer close(c.done)
	ticker := time.NewTicker(c.interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), c.interval)
			c.sweep(ctx)
			cancel()
		}
	}
}

// sweep runs one pass: drop the refs of final tasks, then delete what nothing keeps.
func (c *loraCollector) sweep(ctx context.Context) (deleted int) {
	metas, err := c.store.List()
	if err != nil {
		c.log.Warn("lora store sweep: list", "err", err)
		return 0
	}
	height, err := c.tasks.LatestHeight(ctx)
	if err != nil || height == 0 {
		return 0
	}
	final := map[string]bool{}
	isFinal := func(r lorastore.Ref) bool {
		key := r.SessionID + "/" + r.TaskID
		if done, seen := final[key]; seen {
			return done
		}
		done := c.taskDone(ctx, r, height)
		final[key] = done
		return done
	}
	for _, m := range metas {
		if ctx.Err() != nil {
			return deleted
		}
		named, err := c.store.RefCount(m.SHA256)
		if err != nil {
			c.log.Warn("lora store sweep: count refs", "sha256", m.SHA256, "err", err)
			continue
		}
		left := named
		if named > 0 {
			// Every ref is checked: none is dropped before its own task is done.
			if left, err = c.store.DropRefs(m.SHA256, isFinal); err != nil {
				c.log.Warn("lora store sweep: drop refs", "sha256", m.SHA256, "err", err)
				continue
			}
		}
		// A file that was named by a task is deleted once every such task is final; one no task named
		// only after OrphanTTL, which leaves the uploader time to place the order it was uploaded for.
		if left > 0 || (named == 0 && c.now().Sub(time.Unix(m.UploadedUnix, 0)) < c.orphan) {
			continue
		}
		ok, err := c.store.Delete(m.SHA256, func(cur lorastore.Meta, refs int) bool {
			// Re-read under the lock: a task may have named the file since.
			return refs > 0 || (named == 0 && c.now().Sub(time.Unix(cur.UploadedUnix, 0)) < c.orphan)
		})
		if err != nil {
			c.log.Warn("lora store sweep: delete", "sha256", m.SHA256, "err", err)
			continue
		}
		if ok {
			deleted++
			c.log.Info("lora file deleted", "sha256", m.SHA256, "size", m.Size, "named_by_tasks", named > 0)
		}
	}
	if pending, pErr := c.store.PendingRefSHAs(); pErr == nil {
		for _, sha := range pending {
			if ctx.Err() != nil {
				return deleted
			}
			if _, err := c.store.DropRefs(sha, isFinal); err != nil {
				c.log.Warn("lora store sweep: drop pending refs", "sha256", sha, "err", err)
			}
		}
	}
	return deleted
}

// taskDone reports whether a task naming a file no longer needs it: the chain no longer holds it,
// or it is final (settled after every verification round closed) for at least retain blocks.
func (c *loraCollector) taskDone(ctx context.Context, r lorastore.Ref, height uint64) bool {
	task, err := c.tasks.Task(ctx, chaincli.TaskKey{SessionID: r.SessionID, TaskID: r.TaskID})
	if errors.Is(err, chaincli.ErrNotFound) {
		// Not on chain: never admitted (the dispatch failed), or cleaned up long after it was final.
		// A task only just opened is not on chain yet either, so the ref is kept for a day first.
		return c.now().Sub(time.Unix(r.AddedUnix, 0)) > 24*time.Hour
	}
	if err != nil {
		return false
	}
	finality := task.Settlement.TaskFinalityHeight
	if !task.Compacted && !strings.EqualFold(task.Settlement.FinalityStatus, "FINAL") {
		return false
	}
	return finality != 0 && height >= finality+c.retain
}
