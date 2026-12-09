package taskdata

import (
	"context"
	"errors"
	"fmt"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
)

// VerifyCortexServiceRequest checks a CORTEX_SERVICE request made outside the task-data RPCs (a
// LoRA store download): the same signing digest as a task-data request, bound to this chain, this
// Builder and rpcMethod, signed by the requester's current ACTIVE Cortex service key under its
// current service_authorization_nonce, and not expired. It returns the requester's operator address
// and the height the check ran at. An error wrapping ErrAuthorityUnavailable is the chain's, not the
// request's.
func (a *Authorizer) VerifyCortexServiceRequest(ctx context.Context, request RequestAuthV1, rpcMethod string) (string, uint64, error) {
	if request.RequesterKind != RequesterKindCortexService || request.SignatureChainID != 0 {
		return "", 0, fmt.Errorf("%w: a CORTEX_SERVICE request is required", ErrUnauthorized)
	}
	if request.ChainID != a.cfg.ChainID || request.BuilderOperatorAddress != a.cfg.BuilderAddress || request.RPCMethod != rpcMethod {
		return "", 0, fmt.Errorf("%w: request binding", ErrUnauthorized)
	}
	if len(request.Signature) != 64 {
		return "", 0, fmt.Errorf("%w: CORTEX_SERVICE signature must be exactly 64 bytes", ErrMalformed)
	}
	digest, err := CortexTaskDataRequestDigest(request)
	if err != nil {
		return "", 0, err
	}
	publicKey, state, err := servicekey.Current(ctx, a.authority, a.cfg.AddressPrefix, participantTypeCortex, request.RequesterAddress)
	if err != nil {
		if errors.Is(err, servicekey.ErrAuthority) {
			return "", 0, fmt.Errorf("%w: request identity: %v", ErrAuthorityUnavailable, err)
		}
		return "", 0, fmt.Errorf("%w: request identity: %v", ErrUnauthorized, err)
	}
	if request.ServiceAuthorizationNonce == 0 || request.ServiceAuthorizationNonce != state.AuthorizationNonce {
		return "", 0, fmt.Errorf("%w: stale service_authorization_nonce", ErrUnauthorized)
	}
	if !signer.VerifyDigestSig(publicKey, digest[:], request.Signature) {
		return "", 0, fmt.Errorf("%w: request signature", ErrUnauthorized)
	}
	height, err := a.authority.LatestHeight(ctx)
	if err != nil || height == 0 {
		return "", 0, fmt.Errorf("%w: latest height", ErrAuthorityUnavailable)
	}
	if err := validateExpiry(height, request.ExpiryHeight, a.requestExpiryBlocks(ctx)); err != nil {
		return "", 0, err
	}
	return request.RequesterAddress, height, nil
}

// Profile reads a locked Verification Profile through the authorizer's chain authority.
func (a *Authorizer) Profile(ctx context.Context, modelID string, profileVersion uint32) (chaincli.ProfileState, error) {
	return a.authority.QueryProfile(ctx, modelID, profileVersion)
}

// Task reads a task through the authorizer's chain authority.
func (a *Authorizer) Task(ctx context.Context, key chaincli.TaskKey) (chaincli.OnChainTask, error) {
	return a.authority.QueryTask(ctx, key)
}

// LatestHeight is the authority's latest height.
func (a *Authorizer) LatestHeight(ctx context.Context) (uint64, error) {
	return a.authority.LatestHeight(ctx)
}
