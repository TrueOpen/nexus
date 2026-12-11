package lorastore

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/wire/dispatch"
)

// ErrNotTaskParticipant is returned (mapping to HTTP 403 Forbidden) when a registered miner
// attempts to read a private LoRA or biometric cas/voice prompt without being the task's
// WinnerWorker (holding a valid PreDispatchTicket / DispatchTicket) or drawn H+2 3-Verifier Panel member.
var ErrNotTaskParticipant = errors.New("forbidden: requester is neither the task WinnerWorker nor a drawn H+2 3-Verifier Panel member")

func normalizeTaskIDFilter(s string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X"))
}

func normalizeSessionIDFilter(s string) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) == 66 && (strings.HasPrefix(trimmed, "0x") || strings.HasPrefix(trimmed, "0X")) {
		cand := strings.ToLower(trimmed[2:])
		if ValidName(cand) {
			return cand
		}
	}
	return trimmed
}

func matchSessionFilter(refSession, filterSession string) bool {
	if refSession == "*" || filterSession == "*" {
		return true
	}
	return normalizeSessionIDFilter(refSession) == normalizeSessionIDFilter(filterSession)
}

func filterRefsByHeaders(r *http.Request, refs []Ref) []Ref {
	if r == nil || len(refs) == 0 {
		return refs
	}
	taskFilter := normalizeTaskIDFilter(r.Header.Get(dispatch.HeaderCASTaskID))
	if taskFilter == "" {
		taskFilter = normalizeTaskIDFilter(r.Header.Get(TaskIDHeader))
	}
	sessFilter := strings.TrimSpace(r.Header.Get(SessionIDHeader))
	if taskFilter == "" && sessFilter == "" {
		return refs
	}
	out := make([]Ref, 0, len(refs))
	for _, ref := range refs {
		if taskFilter != "" && normalizeTaskIDFilter(ref.TaskID) != taskFilter {
			continue
		}
		if sessFilter != "" && !matchSessionFilter(ref.SessionID, sessFilter) {
			continue
		}
		out = append(out, ref)
	}
	return out
}

// PreDispatchTicketChecker verifies whether operator holds an active PreDispatchTicket on taskID.
type PreDispatchTicketChecker interface {
	HasActivePreDispatchTicket(taskIDHex string, workerOperator string) bool
}

// DispatchTicketChecker verifies whether operator holds the live winning DispatchTicket / Attempt on (sessionID, taskID).
type DispatchTicketChecker interface {
	IsWinningDispatchWorker(sessionID, taskID, operator string) bool
}

// HPlus2PanelChecker verifies whether operator is the recorded WinnerWorker or a drawn H+2 3-Verifier Panel member.
type HPlus2PanelChecker interface {
	IsTaskParticipant(ctx context.Context, sessionID, taskID, operator string) (bool, error)
}

// ServiceSignatureVerifier authenticates a signed RequestAuthJSON against the requester's registered Cortex service key.
type ServiceSignatureVerifier interface {
	VerifyServiceSignature(ctx context.Context, req DownloadRequest) (requesterOperator string, err error)
	ExpectedRegistrationHash(ctx context.Context, modelID string, profileVersion uint32) (string, error)
}

// DirectSecp256k1KeyBook is a lightweight ServiceSignatureVerifier backed by registered compressed secp256k1 pubkeys
// and profile registration hashes (ideal for standalone Edge Nexus deployments and tests).
type DirectSecp256k1KeyBook struct {
	ChainID       string
	BuilderAddr   string
	OperatorPubs  map[string][]byte // operator bech32 -> 33-byte compressed secp256k1 pubkey
	Registrations map[string]string // "modelID@version" -> 64-hex registration hash
}

// PubKeyOperatorResolver optionally resolves a 33-byte compressed secp256k1 pubkey to its registered operator address.
type PubKeyOperatorResolver interface {
	OperatorByPubKey(pubCompressed []byte) (string, bool)
}

func (b *DirectSecp256k1KeyBook) OperatorByPubKey(pubCompressed []byte) (string, bool) {
	for op, pub := range b.OperatorPubs {
		if bytes.Equal(pub, pubCompressed) {
			return op, true
		}
	}
	return "", false
}

func (b *DirectSecp256k1KeyBook) VerifyServiceSignature(_ context.Context, req DownloadRequest) (string, error) {
	if b.ChainID != "" && req.Auth.ChainID != b.ChainID {
		return "", errors.New("chain_id mismatch")
	}
	if b.BuilderAddr != "" && req.Auth.BuilderOperatorAddress != b.BuilderAddr {
		return "", errors.New("builder_operator_address mismatch")
	}
	op := strings.TrimSpace(req.Auth.RequesterAddress)
	pub, ok := b.OperatorPubs[op]
	if !ok {
		return "", fmt.Errorf("unknown cortex operator %q", op)
	}
	sig, err := hex.DecodeString(strings.TrimPrefix(req.Auth.Signature, "0x"))
	if err != nil {
		return "", fmt.Errorf("decode signature hex: %w", err)
	}
	msgDigest := SigningDigestForRequestAuth(req.Auth)
	if err := dispatch.VerifyDigestSignature(pub, msgDigest[:], sig); err != nil {
		return "", fmt.Errorf("invalid cortex service signature: %w", err)
	}
	return op, nil
}

func (b *DirectSecp256k1KeyBook) ExpectedRegistrationHash(_ context.Context, modelID string, profileVersion uint32) (string, error) {
	key := fmt.Sprintf("%s@%d", strings.ToLower(strings.TrimPrefix(modelID, "0x")), profileVersion)
	reg, ok := b.Registrations[key]
	if !ok {
		return "", fmt.Errorf("profile %s not found", key)
	}
	return reg, nil
}

// SigningDigestForRequestAuth computes a canonical 32-byte signing digest binding all fields of RequestAuthJSON.
func SigningDigestForRequestAuth(auth RequestAuthJSON) [32]byte {
	return dispatch.HashFields(
		"TRUEOPEN_PRIVATE_ASSET_AUTH_V1",
		dispatch.Uint32(auth.SchemaVersion),
		[]byte(auth.ChainID),
		[]byte(auth.BuilderOperatorAddress),
		[]byte(auth.RPCMethod),
		[]byte(strings.ToLower(auth.BodyDigest)),
		[]byte(auth.RequesterAddress),
		dispatch.Uint64(auth.ServiceAuthorizationNonce),
		[]byte(strings.ToLower(auth.RequestNonce)),
		dispatch.Uint64(auth.ExpiryHeight),
	)
}

// StrictTaskParticipantAuthorizer enforces Least-Privilege Capability Auth for private
// MediaCAS assets (/v1/loras/{sha256}, /v1/cas/{kind}/{sha256}, /cas/{kind}/{sha256}).
//
// Broad ModelSupport-based read access and fast-track PreDispatchTicket admission (N-S4) are
// COMPLETELY ABOLISHED: even a registered, staked miner supporting the exact model receives
// 403 Forbidden unless verified as:
//  1. The task's WinnerWorker holding a live DispatchTicket / winning attempt or on-chain Winner, OR
//  2. One of the active unclosed Verifiers drawn on-chain for an active task referencing the asset SHA-256.
type StrictTaskParticipantAuthorizer struct {
	Store              *Store
	Verifier           ServiceSignatureVerifier
	PreDispatchTickets PreDispatchTicketChecker // Deprecated (N-S4): ignored; PreDispatchTicket never authorizes CAS downloads.
	DispatchTickets    DispatchTicketChecker
	Panel              HPlus2PanelChecker
	Bech32Prefix       string
}

// StrictParticipantVerified signals Handlers that AuthorizeDownload already enforced task participation.
func (a *StrictTaskParticipantAuthorizer) StrictParticipantVerified() bool { return true }

// AuthorizeDownload implements DownloadAuthorizer with strict task-participant enforcement
// for both standard TRUEOPEN_CAS_AUTH_V1 headers and legacy X-Trueopen-Request-Auth headers.
func (a *StrictTaskParticipantAuthorizer) AuthorizeDownload(r *http.Request, req DownloadRequest, meta Meta) (string, error) {
	if a.Store == nil {
		return "", errors.New("private asset authorizer not configured")
	}
	ctx := r.Context()

	if req.CASAuth != nil {
		return a.authorizeCASParticipant(ctx, r, req)
	}

	if a.Verifier == nil {
		return "", errors.New("private asset service verifier not configured")
	}
	requester, err := a.Verifier.VerifyServiceSignature(ctx, req)
	if err != nil {
		return "", err
	}

	refs, err := a.Store.Refs(req.SHA256)
	if err != nil {
		return "", ErrNotTaskParticipant
	}
	refs = filterRefsByHeaders(r, refs)
	if len(refs) == 0 {
		return "", ErrNotTaskParticipant
	}

	participant := false
	for i := len(refs) - 1; i >= 0; i-- {
		ref := refs[i]
		if a.DispatchTickets != nil && a.DispatchTickets.IsWinningDispatchWorker(ref.SessionID, ref.TaskID, requester) {
			participant = true
			break
		}
		if a.Panel != nil {
			ok, pErr := a.Panel.IsTaskParticipant(ctx, ref.SessionID, ref.TaskID, requester)
			if pErr != nil {
				return "", pErr
			}
			if ok {
				participant = true
				break
			}
		}
	}
	if !participant {
		return "", ErrNotTaskParticipant
	}

	// Only after participant identity is verified do we validate profile registration (unless wrong kind route, which 404s in getKind).
	if req.Kind == "" || EffectiveKind(meta) == req.Kind {
		regHash, err := a.Verifier.ExpectedRegistrationHash(ctx, req.ModelID, req.ProfileVersion)
		if err != nil {
			return "", err
		}
		normReg, err := NormalizeRegistration(regHash)
		if err != nil || ((EffectiveKind(meta) == AssetKindLoRA || len(meta.Checked) > 0) && !slices.Contains(meta.Checked, normReg)) {
			return "", fmt.Errorf("asset was not checked against registration of %s@%d", req.ModelID, req.ProfileVersion)
		}
	}

	return requester, nil
}

func (a *StrictTaskParticipantAuthorizer) authorizeCASParticipant(ctx context.Context, r *http.Request, req DownloadRequest) (string, error) {
	var requester string
	if resolver, ok := a.Verifier.(PubKeyOperatorResolver); ok {
		if op, found := resolver.OperatorByPubKey(req.CASAuth.PubKey); found {
			requester = op
		}
	}
	if requester == "" {
		prefix := strings.TrimSpace(a.Bech32Prefix)
		if prefix == "" {
			prefix = "trueopen"
		}
		addr, err := signer.AddressFromPubKey(prefix, req.CASAuth.PubKey)
		if err != nil {
			return "", ErrNotTaskParticipant
		}
		requester = addr
	}

	refs, err := a.Store.Refs(req.SHA256)
	if err != nil {
		return "", ErrNotTaskParticipant
	}
	refs = filterRefsByHeaders(r, refs)
	if len(refs) == 0 {
		return "", ErrNotTaskParticipant
	}

	for i := len(refs) - 1; i >= 0; i-- {
		ref := refs[i]
		if normalizeTaskIDFilter(ref.TaskID) != req.CASAuth.TaskIDHex {
			continue
		}
		switch req.CASAuth.Role {
		case dispatch.CASRoleWinnerWorker:
			if a.DispatchTickets != nil && (a.DispatchTickets.IsWinningDispatchWorker(ref.SessionID, ref.TaskID, requester) ||
				(ref.SessionID == "*" && a.DispatchTickets.IsWinningDispatchWorker("", ref.TaskID, requester))) {
				return requester, nil
			}
		case dispatch.CASRolePanelVerifier:
			if a.Panel != nil {
				ok, pErr := a.Panel.IsTaskParticipant(ctx, ref.SessionID, ref.TaskID, requester)
				if pErr != nil {
					return "", pErr
				}
				if ok {
					return requester, nil
				}
			}
		}
	}
	return "", ErrNotTaskParticipant
}
