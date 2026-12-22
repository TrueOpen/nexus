package sdkauth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/nexus/internal/hash32text"
)

// EnvelopeFromHTTPRequestAuth converts the JSON Trueopen-Request-Auth header form of an
// SDKRequestEnvelopeV2 (dispatch.SDKHTTPRequestAuthV1) into an Envelope. Hex fields are decoded
// strictly; a malformed field is ErrMalformed.
func EnvelopeFromHTTPRequestAuth(a dispatch.SDKHTTPRequestAuthV1) (*Envelope, error) {
	nonce, err := dispatch.DecodeHexBytesStrict(a.RequestNonceHex, 32)
	if err != nil {
		return nil, fmt.Errorf("%w: request_nonce: %v", ErrMalformed, err)
	}
	body, err := dispatch.DecodeHexBytesStrict(a.BodyDigestHex, 32)
	if err != nil {
		return nil, fmt.Errorf("%w: body_digest: %v", ErrMalformed, err)
	}
	sig, err := dispatch.DecodeHexBytesStrict(a.SignatureHex, 65)
	if err != nil {
		return nil, fmt.Errorf("%w: signature: %v", ErrMalformed, err)
	}
	env := &Envelope{
		RequestDomain:      a.RequestDomain,
		ChainID:            a.ChainID,
		Method:             a.Method,
		Endpoint:           a.Endpoint,
		SessionID:          a.SessionID,
		TaskID:             a.TaskID,
		RequestNonce:       nonce,
		ExpiryHeightOrTime: a.ExpiryHeightOrTime,
		BodyDigest:         body,
		SignerAddress:      a.SignerAddress,
		Signature:          sig,
		SignatureChainID:   a.SignatureChainID,
	}
	if g := a.SessionGrant; g != nil {
		key, kErr := dispatch.DecodeHexBytesStrict(g.SessionKeyHex, 20)
		if kErr != nil {
			return nil, fmt.Errorf("%w: session_grant.session_key: %v", ErrMalformed, kErr)
		}
		gn, nErr := dispatch.DecodeHexBytesStrict(g.GrantNonceHex, 32)
		if nErr != nil {
			return nil, fmt.Errorf("%w: session_grant.grant_nonce: %v", ErrMalformed, nErr)
		}
		us, sErr := dispatch.DecodeHexBytesStrict(g.UserSignatureHex, 65)
		if sErr != nil {
			return nil, fmt.Errorf("%w: session_grant.user_signature: %v", ErrMalformed, sErr)
		}
		env.SessionGrant = &SessionGrant{
			ChainID:          g.ChainID,
			User:             g.User,
			SessionKey:       key,
			ExpiryHeight:     g.ExpiryHeight,
			GrantNonce:       gn,
			UserSignature:    us,
			SignatureChainID: g.SignatureChainID,
		}
	}
	return env, nil
}

// TaskOwnerFunc resolves the canonical Bech32 owner (the order's user) of (sessionID, taskID).
type TaskOwnerFunc func(ctx context.Context, sessionID, taskID string) (string, error)

// VerifyHTTPRequest checks the per-request Trueopen-Request-Auth header of an off-chain HTTP read
// of one task (verified usage, inline media download): the envelope must name exactly
// (sessionHex, taskHex) and the called method, verify under opts (opts.Method and opts.Body are the
// method and the recomputed body digest), and its signer must be the task's owner. sessionID and
// taskID are the internal (unprefixed lowercase hex) forms the coordinator keys tasks by. It returns
// the HTTP status to answer and the error; a transient chain read is 503 so the caller can retry.
func VerifyHTTPRequest(ctx context.Context, r *http.Request, sessionID, taskID string, opts VerifyOpts, owner TaskOwnerFunc) (int, error) {
	sessionHex, taskHex := hash32text.FromInternal(sessionID), hash32text.FromInternal(taskID)
	rawHdr := strings.TrimSpace(r.Header.Get(dispatch.RequestAuthHeader))
	if rawHdr == "" {
		return http.StatusUnauthorized, errors.New("missing " + dispatch.RequestAuthHeader + " header")
	}
	wireAuth, err := dispatch.DecodeRequestAuthHeader(rawHdr)
	if err != nil {
		return http.StatusUnauthorized, err
	}
	if wireAuth.SessionID != sessionHex || wireAuth.TaskID != taskHex {
		return http.StatusUnauthorized, errors.New("request auth session_id or task_id does not name this task")
	}
	env, err := EnvelopeFromHTTPRequestAuth(wireAuth)
	if err != nil {
		return http.StatusUnauthorized, err
	}
	if err := Verify(ctx, env, opts); err != nil {
		if errors.Is(err, ErrUnavailable) || errors.Is(err, ErrReplayCacheSaturated) {
			return http.StatusServiceUnavailable, err
		}
		return http.StatusUnauthorized, err
	}
	if owner == nil {
		return http.StatusForbidden, errors.New("task owner lookup is not configured")
	}
	got, err := owner(ctx, sessionID, taskID)
	if err != nil {
		return http.StatusForbidden, errors.New("task owner unavailable or unknown task")
	}
	if strings.TrimSpace(got) == "" || got != env.SignerAddress {
		return http.StatusForbidden, errors.New("request signer is not the task owner")
	}
	return http.StatusOK, nil
}
