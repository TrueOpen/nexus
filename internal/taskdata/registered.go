package taskdata

import (
	"context"
	"errors"
	"fmt"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/registeredkey"
)

// verifyRegisteredTaskDataKey is the registered-key branch of a USER request without a grant whose
// signature recovers to an address other than requester_address. The session is the one of this
// Builder's local record of the Task, never one the request names on its own. A Builder without a
// local record that stores the very OUTPUT asked for (a selected Task Builder that did not take the
// order) uses the chain's record of the Task instead (verifyHeldOutputTask, checked after the key);
// neither is DATA_ACCESS_INVALID_SIGNATURE. Then, in order: the session is not CLOSED, is owned by
// requester_address and has recovered as its current key, else DATA_ACCESS_INVALID_SIGNATURE;
// current_height <= the key's expiry, else DATA_ACCESS_SESSION_GRANT_EXPIRED; the request is
// metadata or fetch of an OUTPUT object, else DATA_ACCESS_SESSION_METHOD_NOT_ALLOWED. When the
// current height or the session state cannot be read from the chain, nothing vouches for the key
// and the request is DATA_ACCESS_INVALID_SIGNATURE; a local record that cannot be read, or a lookup
// refused by the read budget, is unavailable authority (retryable).
func verifyRegisteredTaskDataKey(ctx context.Context, auth RequestAuthV1, env SessionGrantEnv, recovered [20]byte) error {
	if env.SessionKeys == nil || env.LocalTask == nil {
		return fmt.Errorf("%w: USER signature does not recover to requester_address", ErrInvalidSignature)
	}
	found, err := env.LocalTask(ctx, auth.Key.SessionID, auth.Key.TaskID)
	if err != nil {
		return fmt.Errorf("%w: local task record", ErrAuthorityUnavailable)
	}
	if !found {
		// Looked up before anything is read from the chain, so a request for an object this Builder
		// does not hold costs none.
		held, err := holdsOutput(auth, env)
		if err != nil {
			return fmt.Errorf("%w: stored output index", ErrAuthorityUnavailable)
		}
		if !held {
			return fmt.Errorf("%w: no local task record for a registered-key request", ErrInvalidSignature)
		}
	}
	const unreadable = "the session's registered key could not be read from the chain"
	if env.Chain == nil {
		return fmt.Errorf("%w: %s", ErrInvalidSignature, unreadable)
	}
	height, err := env.Chain.CurrentHeight(ctx)
	if err != nil || height == 0 {
		return fmt.Errorf("%w: %s", ErrInvalidSignature, unreadable)
	}
	state, err := env.SessionKeys.Lookup(ctx, auth.Key.SessionID, height)
	if errors.Is(err, registeredkey.ErrUnavailable) {
		return fmt.Errorf("%w: session state lookups are over budget; retry", ErrAuthorityUnavailable)
	}
	if err != nil {
		return fmt.Errorf("%w: %s", ErrInvalidSignature, unreadable)
	}
	switch err := registeredkey.CheckRequest(state, auth.RequesterAddress, recovered, height); {
	case errors.Is(err, registeredkey.ErrKeyExpired):
		return fmt.Errorf("%w: the session's registered key has expired", ErrSessionGrantExpired)
	case err != nil:
		return fmt.Errorf("%w: USER signature recovers to neither requester_address nor the session's registered key", ErrInvalidSignature)
	}
	if !sessionAllowed(auth) {
		return fmt.Errorf("%w: only metadata and fetch of an OUTPUT object may be signed by a session key", ErrSessionMethodNotAllowed)
	}
	if !found {
		return verifyHeldOutputTask(ctx, auth, env)
	}
	return nil
}

// holdsOutput reports whether the request is for an OUTPUT this Builder stores under exactly the
// requested ref (session, task, task_hash and content_hash). It says nothing about whose it is.
func holdsOutput(auth RequestAuthV1, env SessionGrantEnv) (bool, error) {
	if env.HeldOutput == nil || env.ChainTask == nil || auth.Key.Kind != ObjectKindOutput {
		return false, nil
	}
	return env.HeldOutput(auth.Key)
}

// verifyHeldOutputTask stands in for the local Task record: the chain's record of the Task must
// name the session whose registered key signed, and requester_address, which owns that session, as
// its user. The Task is read by task_id alone, so nothing of the request can end up in the answer.
// A Task that cannot be read, or whose record lacks either fact, is refused.
func verifyHeldOutputTask(ctx context.Context, auth RequestAuthV1, env SessionGrantEnv) error {
	task, err := env.ChainTask(ctx, auth.Key.TaskID)
	if errors.Is(err, chaincli.ErrNotFound) {
		return fmt.Errorf("%w: the chain has no record of the task", ErrInvalidSignature)
	}
	if err != nil {
		return fmt.Errorf("%w: current task", ErrAuthorityUnavailable)
	}
	if task.TaskID == "" || task.TaskID != auth.Key.TaskID ||
		task.SessionID == "" || task.SessionID != auth.Key.SessionID ||
		task.Assignment.UserAddress == "" || task.Assignment.UserAddress != auth.RequesterAddress {
		return fmt.Errorf("%w: the task is not one of this session and user", ErrInvalidSignature)
	}
	return nil
}
