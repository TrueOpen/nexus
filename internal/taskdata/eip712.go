// EIP-712 v4 signature verification for USER-side Task data plane requests.
//
// USER and CORTEX_SERVICE are two mutually exclusive paths, chosen solely by
// requester_kind: never sniff by signature length, and never try the other path after one
// fails. USER is exactly 65 bytes R||S||V, CORTEX_SERVICE exactly 64 bytes R||S
// (CortexTaskDataRequestDigest in objectref.go).
package taskdata

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/eip712"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/sdkauth"
)

// EIP-712 domain and struct type of the USER path, domain version 2. encodeType is single-line
// ASCII with no spaces between fields: one extra space changes the typeHash and nothing a wallet
// signs would ever verify. Version 1 (without sessionGrantHash) is not accepted.
const (
	eip712DomainName = "TrueOpen Task Data Request"
	eip712Version    = "2"

	eip712RequestType = "TaskDataRequest(uint32 schemaVersion,string chainId," +
		"string builderOperatorAddress,string rpcMethod,bytes32 bodyDigest,uint32 requesterKind," +
		"string requesterAddress,uint64 serviceAuthorizationNonce,bytes32 requestNonce,uint64 expiryHeight," +
		"bytes32 sessionGrantHash)"
)

// EIP712DomainSeparator is the "TrueOpen Task Data Request" version 2 domain separator under the
// request's signature_chain_id, which the signer chooses and carries next to the signature. It
// isolates nothing: the chainId string in the typed data, which the verifier takes from its own
// chain, is what keeps a signature from another chain out.
func EIP712DomainSeparator(signatureChainID uint64) [32]byte {
	return eip712.DomainSeparator(eip712DomainName, eip712Version, signatureChainID)
}

// eip712HashStruct projects auth fields 1..10 one by one (the two addresses as canonical bech32
// text, which wallets display, body/nonce as raw bytes32, integers as uint words), then
// sessionGrantHash: 32 zero bytes without a grant, hashStruct(SessionGrant) with one.
func eip712HashStruct(auth RequestAuthV1, grantHash [32]byte) ([32]byte, error) {
	bodyDigest, err := canonicalHash32("body_digest", auth.BodyDigest)
	if err != nil {
		return [32]byte{}, err
	}
	if len(auth.RequestNonce) != 32 {
		return [32]byte{}, fmt.Errorf("%w: request_nonce must be 32 bytes", ErrMalformed)
	}
	return eip712.HashStruct(eip712RequestType,
		eip712.Uint(uint64(auth.SchemaVersion)),
		eip712.String(auth.ChainID),
		eip712.String(auth.BuilderOperatorAddress),
		eip712.String(auth.RPCMethod),
		bodyDigest,
		eip712.Uint(uint64(auth.RequesterKind)),
		eip712.String(auth.RequesterAddress),
		eip712.Uint(auth.ServiceAuthorizationNonce),
		auth.RequestNonce,
		eip712.Uint(auth.ExpiryHeight),
		grantHash[:],
	), nil
}

// UserTaskDataRequestDigest is the 32 bytes signed on the USER path with the given sessionGrantHash,
// under auth.SignatureChainID.
func UserTaskDataRequestDigest(auth RequestAuthV1, grantHash [32]byte) ([32]byte, error) {
	hashStruct, err := eip712HashStruct(auth, grantHash)
	if err != nil {
		return [32]byte{}, err
	}
	return eip712.Digest(EIP712DomainSeparator(auth.SignatureChainID), hashStruct), nil
}

// UserAddressBytes returns the 20-byte address codec value of requester_address, for
// byte-for-byte comparison with the recovered address.
func UserAddressBytes(bech32Address string) ([20]byte, error) {
	raw, err := nodecontract.CanonicalOperatorAddressBytes("requester_address", bech32Address)
	if err != nil {
		return [20]byte{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if len(raw) != 20 {
		return [20]byte{}, fmt.Errorf("%w: requester_address must decode to 20 bytes", ErrMalformed)
	}
	var out [20]byte
	copy(out[:], raw)
	return out, nil
}

// SessionGrantEnv is what a USER request is verified against: the chain reads (current height for a
// grant window, account keys for the wallet check) and the verifier's own values.
type SessionGrantEnv struct {
	Chain     sdkauth.Chain
	MaxBlocks uint64
	// AddressPrefix, when set, is the Bech32 prefix requester_address must carry.
	AddressPrefix string
	// ChainID, when set, is the verifier's own chain_id: the digest is rebuilt with it, never the
	// request's, and a request whose chain_id field differs fails as a signature.
	ChainID string
	// BodyDigest, when set, is the body digest the verifier recomputed from the request body (hex);
	// the digest is rebuilt with it, so a request body that does not match fails as a signature.
	BodyDigest string
	// SessionKeys and LocalTask, when both set, let a request without a grant be signed by the key
	// registered on the session of this Builder's local Task record (verifyRegisteredTaskDataKey).
	SessionKeys sdkauth.SessionKeys
	// LocalTask reports whether this Builder holds a local record of the Task; an error is a
	// failed read, not an absent record.
	LocalTask func(ctx context.Context, sessionID, taskID string) (bool, error)
	// HeldOutput and ChainTask, when both set, let a Builder without a local record of the Task
	// answer such a request for an OUTPUT it stores: HeldOutput reports whether exactly this ref is
	// stored here, ChainTask reads the Task by task_id alone and names its session and user.
	HeldOutput func(ref ObjectRef) (bool, error)
	ChainTask  func(ctx context.Context, taskID string) (chaincli.OnChainTask, error)
}

// sessionAllowed reports whether a session key may sign this request: only metadata and fetch of an
// OUTPUT object.
func sessionAllowed(auth RequestAuthV1) bool {
	return (auth.RPCMethod == rpcMethodPath(MethodGetMetadata) || auth.RPCMethod == rpcMethodPath(MethodFetch)) &&
		auth.Key.Kind == ObjectKindOutput
}

// VerifyUserTaskDataRequest runs steps 1-4 of a USER request: format, the session method set, the
// grant, then the signature over the digest rebuilt with the verifier's own chain_id and body. It
// answers only "is this request signed for requester_address": without a grant the signature must
// recover to requester_address, whose account must hold the recovered key on chain, or to the key
// registered on the session of the local Task record; with one, the grant must be the requester's,
// valid now, and the request must recover to its session key. The caller runs step 5 (Builder,
// expiry, replay, Task duty).
func VerifyUserTaskDataRequest(ctx context.Context, auth RequestAuthV1, env SessionGrantEnv) error {
	// Step 1: format.
	if auth.RequesterKind != RequesterKindUser {
		return fmt.Errorf("%w: requester_kind", ErrMalformed)
	}
	// USER has no service key, so the nonce field must be 0; non-zero means the caller mixed up the two paths.
	if auth.ServiceAuthorizationNonce != 0 {
		return fmt.Errorf("%w: USER service_authorization_nonce must be 0", ErrMalformed)
	}
	if len(auth.RequestNonce) != 32 {
		return fmt.Errorf("%w: request_nonce must be 32 bytes", ErrMalformed)
	}
	if _, err := canonicalHash32("body_digest", auth.BodyDigest); err != nil {
		return err
	}
	declared, err := UserAddressBytes(auth.RequesterAddress)
	if err != nil {
		return err
	}
	if p := env.AddressPrefix; p != "" && auth.RequesterAddress[:strings.LastIndex(auth.RequesterAddress, "1")] != p {
		return fmt.Errorf("%w: requester_address is not a %q address", ErrMalformed, p)
	}
	// The domain chainId is the signer's carried choice; the grant carries its own.
	if !eip712.ValidSignatureChainID(auth.SignatureChainID) {
		return fmt.Errorf("%w: signature_chain_id must be in 1..MaxInt64", ErrMalformed)
	}
	if auth.SessionGrant != nil && !eip712.ValidSignatureChainID(auth.SessionGrant.SignatureChainID) {
		return fmt.Errorf("%w: session grant signature_chain_id must be in 1..MaxInt64", ErrMalformed)
	}
	chainID := auth.ChainID
	if env.ChainID != "" {
		chainID = env.ChainID
	}
	// Steps 2 and 3: the session method set and the grant.
	var grantHash [32]byte
	var sessionKey [20]byte
	if auth.SessionGrant != nil {
		if !sessionAllowed(auth) {
			return fmt.Errorf("%w: only metadata and fetch of an OUTPUT object may be signed by a session key", ErrSessionMethodNotAllowed)
		}
		grantHash, sessionKey, err = sdkauth.VerifyGrant(ctx, auth.SessionGrant, sdkauth.GrantCheck{
			ChainID: chainID, User: auth.RequesterAddress,
			Chain: env.Chain, MaxBlocks: env.MaxBlocks,
		})
		// Report the grant failure under this path's own code, without the SDK code in front.
		reason := ""
		var grantErr *sdkauth.GrantError
		if errors.As(err, &grantErr) {
			reason = grantErr.Reason
		} else if err != nil {
			reason = err.Error()
		}
		switch {
		case errors.Is(err, sdkauth.ErrSessionGrantExpired):
			return fmt.Errorf("%w: %s", ErrSessionGrantExpired, reason)
		case errors.Is(err, sdkauth.ErrUnavailable):
			return fmt.Errorf("%w: %s", ErrAuthorityUnavailable, reason)
		case err != nil:
			return fmt.Errorf("%w: %s", ErrSessionGrantInvalid, reason)
		}
	}
	// Step 4: the signature over the digest the verifier rebuilds with its own chain_id and body.
	rebuilt := auth
	rebuilt.ChainID = chainID
	if env.BodyDigest != "" {
		rebuilt.BodyDigest = env.BodyDigest
	}
	digest, err := UserTaskDataRequestDigest(rebuilt, grantHash)
	if err != nil {
		return err
	}
	recovered, err := eip712.Recover(digest, auth.Signature)
	if err != nil {
		return fmt.Errorf("%w: USER signature: %v", ErrInvalidSignature, err)
	}
	want := declared
	if auth.SessionGrant != nil {
		want = sessionKey
	}
	if auth.SessionGrant == nil && recovered.Address != want && env.SessionKeys != nil {
		// Not the wallet: only the key registered on the Task's session may have signed it.
		if auth.ChainID != chainID {
			return fmt.Errorf("%w: chain_id %q is not this chain", ErrInvalidSignature, auth.ChainID)
		}
		return verifyRegisteredTaskDataKey(ctx, auth, env, recovered.Address)
	}
	if recovered.Address != want {
		return fmt.Errorf("%w: USER signature recovers %s, not %s",
			ErrInvalidSignature, hex.EncodeToString(recovered.Address[:]), hex.EncodeToString(want[:]))
	}
	if auth.ChainID != chainID {
		return fmt.Errorf("%w: chain_id %q is not this chain", ErrInvalidSignature, auth.ChainID)
	}
	if auth.SessionGrant == nil {
		// The same account check as an SDK request: the wallet's recovered key must be the key the
		// account holds on chain. The grant carries this check on the session path.
		if err := sdkauth.MatchAccountKey(ctx, env.Chain, auth.RequesterAddress, recovered.Compressed); err != nil {
			if errors.Is(err, sdkauth.ErrUnavailable) {
				return fmt.Errorf("%w: %v", ErrAuthorityUnavailable, err)
			}
			return fmt.Errorf("%w: %v", ErrInvalidSignature, err)
		}
	}
	return nil
}
