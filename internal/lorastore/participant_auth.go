package lorastore

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/TrueOpen/wire/dispatch"
)

// ErrNotTaskParticipant is returned (mapping to HTTP 403 Forbidden) when a registered miner
// attempts to read a private LoRA or biometric cas/voice prompt without being the task's
// WinnerWorker (holding a valid PreDispatchTicket / DispatchTicket) or drawn H+2 3-Verifier Panel member.
var ErrNotTaskParticipant = errors.New("forbidden: requester is neither the task WinnerWorker nor a drawn H+2 3-Verifier Panel member")

func filterRefsByHeaders(r *http.Request, refs []Ref) []Ref {
	if r == nil || len(refs) == 0 {
		return refs
	}
	taskFilter := strings.TrimSpace(r.Header.Get(TaskIDHeader))
	sessFilter := strings.TrimSpace(r.Header.Get(SessionIDHeader))
	if taskFilter == "" && sessFilter == "" {
		return refs
	}
	out := make([]Ref, 0, len(refs))
	for _, ref := range refs {
		if taskFilter != "" && !strings.EqualFold(ref.TaskID, taskFilter) {
			continue
		}
		if sessFilter != "" && ref.SessionID != sessFilter {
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

// StrictTaskParticipantAuthorizer enforces ADR-0047 v4.0 Least-Privilege Capability Auth for both
// user private LoRAs (/v1/loras/{sha256}) and biometric voice prompts (/v1/cas/voice/{sha256}).
//
// Broad ModelSupport-based read access is COMPLETELY ABOLISHED: even a registered, staked miner
// supporting the exact model receives 403 Forbidden unless verified as:
//  1. The task's WinnerWorker holding a live PreDispatchTicket or DispatchTicket, OR
//  2. One of the 3 Verifiers drawn on-chain at H+2 for an active task referencing the asset SHA-256.
type StrictTaskParticipantAuthorizer struct {
	Store              *Store
	Verifier           ServiceSignatureVerifier
	PreDispatchTickets PreDispatchTicketChecker
	DispatchTickets    DispatchTicketChecker
	Panel              HPlus2PanelChecker
}

// AuthorizeDownload implements DownloadAuthorizer with strict task-participant enforcement.
func (a *StrictTaskParticipantAuthorizer) AuthorizeDownload(r *http.Request, req DownloadRequest, meta Meta) (string, error) {
	if a.Store == nil || a.Verifier == nil {
		return "", errors.New("private asset authorizer not configured")
	}
	ctx := r.Context()
	requester, err := a.Verifier.VerifyServiceSignature(ctx, req)
	if err != nil {
		return "", err
	}

	regHash, err := a.Verifier.ExpectedRegistrationHash(ctx, req.ModelID, req.ProfileVersion)
	if err != nil {
		return "", err
	}
	normReg, err := NormalizeRegistration(regHash)
	if err != nil || !slices.Contains(meta.Checked, normReg) {
		return "", fmt.Errorf("asset was not checked against registration of %s@%d", req.ModelID, req.ProfileVersion)
	}

	refs, err := a.Store.Refs(req.SHA256)
	if err != nil {
		return "", err
	}
	refs = filterRefsByHeaders(r, refs)
	if len(refs) == 0 {
		return "", ErrNotTaskParticipant
	}

	for i := len(refs) - 1; i >= 0; i-- {
		ref := refs[i]
		if a.PreDispatchTickets != nil && a.PreDispatchTickets.HasActivePreDispatchTicket(ref.TaskID, requester) {
			return requester, nil
		}
		if a.DispatchTickets != nil && a.DispatchTickets.IsWinningDispatchWorker(ref.SessionID, ref.TaskID, requester) {
			return requester, nil
		}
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

	return "", ErrNotTaskParticipant
}
