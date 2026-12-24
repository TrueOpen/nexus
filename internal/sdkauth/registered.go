package sdkauth

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/registeredkey"
)

// ErrSessionKeySpendCapExceeded: an OpenTask order signed by the session's registered key would
// take the key past its spend cap.
var ErrSessionKeySpendCapExceeded = errors.New("SDK_AUTH_SESSION_KEY_SPEND_CAP_EXCEEDED")

// SessionKeys reads the registered-key state of a session (lowercase hex session_id, no 0x) as of
// no earlier than height. registeredkey.Cache implements it.
type SessionKeys interface {
	Lookup(ctx context.Context, sessionID string, height uint64) (registeredkey.State, error)
}

// registeredStateUnavailable explains a registered-key rejection made because the chain could not
// be read.
const registeredStateUnavailable = "the session's registered key could not be read from the chain"

// lookupErr maps a failed session state lookup: a lookup the cache did not make (read budget spent,
// caller gone) is retryable, a chain read that failed is an invalid signature.
func lookupErr(err error) error {
	if errors.Is(err, registeredkey.ErrUnavailable) {
		return fmt.Errorf("%w: session state lookups are over budget; retry", ErrUnavailable)
	}
	return fmt.Errorf("%w: %s", ErrInvalidSignature, registeredStateUnavailable)
}

// verifyRegisteredKey is the registered-key branch of step 4: a request without a grant whose
// signature recovers to an address other than signer_address. In order: the envelope's session
// exists, is not CLOSED, is owned by signer_address and has recovered as its current key, else
// SDK_AUTH_INVALID_SIGNATURE (not saying which); current_height <= the key's expiry, else
// SDK_AUTH_SESSION_GRANT_EXPIRED; the method is in the session set, else
// SDK_AUTH_SESSION_METHOD_NOT_ALLOWED. When the current height or the session state cannot be
// read from the chain, nothing vouches for the key and the request is SDK_AUTH_INVALID_SIGNATURE
// too; a lookup refused by the read budget is retryable.
func verifyRegisteredKey(ctx context.Context, e *Envelope, opts VerifyOpts, recovered [20]byte) error {
	_, err := verifyRegisteredKeyWithHeight(ctx, e, opts, recovered)
	return err
}

func verifyRegisteredKeyWithHeight(ctx context.Context, e *Envelope, opts VerifyOpts, recovered [20]byte) (uint64, error) {
	if opts.SessionKeys == nil {
		return 0, fmt.Errorf("%w: the request does not recover to signer_address", ErrInvalidSignature)
	}
	session, err := Hash32Hex("session_id", e.SessionID) // checked in checkFormat
	if err != nil {
		return 0, err
	}
	height := opts.Height
	if height == 0 {
		if opts.Chain == nil {
			return 0, fmt.Errorf("%w: %s", ErrInvalidSignature, registeredStateUnavailable)
		}
		if height, err = opts.Chain.CurrentHeight(ctx); err != nil || height == 0 {
			return 0, fmt.Errorf("%w: %s", ErrInvalidSignature, registeredStateUnavailable)
		}
	}
	state, err := opts.SessionKeys.Lookup(ctx, hex.EncodeToString(session[:]), height)
	if err != nil {
		return 0, lookupErr(err)
	}
	switch err := registeredkey.CheckRequest(state, e.SignerAddress, recovered, height); {
	case errors.Is(err, registeredkey.ErrKeyExpired):
		return 0, fmt.Errorf("%w: the session's registered key has expired", ErrSessionGrantExpired)
	case err != nil:
		return 0, fmt.Errorf("%w: the request does not recover to signer_address or the session's registered key", ErrInvalidSignature)
	}
	if !opts.SessionAllowed {
		return 0, fmt.Errorf("%w: %s must be signed by the wallet, not a session key", ErrSessionMethodNotAllowed, opts.Method)
	}
	return height, nil
}

// OrderPrecheck is the OpenTask precheck of a SignedOrderV2 whose signature recovers to an address
// other than the order user's: only the session's registered key may have signed it, and the
// order must fit that key's current state. A wallet order is left to the Keeper as before.
type OrderPrecheck struct {
	// Wallet is true when the order recovers to its user; nothing more is checked.
	Wallet    bool
	Recovered [20]byte
	// Height is the current height a registered-key order is judged at, read once; pass it on as
	// VerifyOpts.Height so the request envelope is judged at the same height.
	Height uint64
}

// BeginOrderPrecheck recovers the order's signer (feeDenom is the chain's business_denom) and, for
// a registered-key order, reads the current height. A signature that does not recover, or a height
// that cannot be read for a registered-key order, is SDK_AUTH_INVALID_SIGNATURE. beside, when set,
// is called for a registered-key order right before that read, to start work that may run beside
// it; it must not block.
func BeginOrderPrecheck(ctx context.Context, signed *taskv1.SignedOrderV2, feeDenom string, chain Chain, beside func()) (OrderPrecheck, error) {
	recovered, wallet, err := registeredkey.OrderSigner(signed, feeDenom)
	if err != nil {
		return OrderPrecheck{}, fmt.Errorf("%w: the order signature does not recover", ErrInvalidSignature)
	}
	p := OrderPrecheck{Wallet: wallet, Recovered: recovered}
	if wallet {
		return p, nil
	}
	if chain == nil {
		return OrderPrecheck{}, fmt.Errorf("%w: %s", ErrInvalidSignature, registeredStateUnavailable)
	}
	if beside != nil {
		beside()
	}
	if p.Height, err = chain.CurrentHeight(ctx); err != nil || p.Height == 0 {
		return OrderPrecheck{}, fmt.Errorf("%w: %s", ErrInvalidSignature, registeredStateUnavailable)
	}
	return p, nil
}

// Check judges a registered-key order against its session's state (sessionID lowercase hex, no
// 0x) at p.Height: the current key, owned by the order user, registered at or before the signed
// anchor height, else SDK_AUTH_INVALID_SIGNATURE; not expired, else SDK_AUTH_SESSION_GRANT_EXPIRED;
// a nonzero cap holding the committed spent amount plus max_fee, else
// SDK_AUTH_SESSION_KEY_SPEND_CAP_EXCEEDED. Session state that cannot be read is
// SDK_AUTH_INVALID_SIGNATURE and a lookup over budget retryable, as for requests. The Keeper remains the final authority.
func (p OrderPrecheck) Check(ctx context.Context, keys SessionKeys, sessionID string, order *taskv1.TaskOrderV3) error {
	if p.Wallet {
		return nil
	}
	if keys == nil {
		return fmt.Errorf("%w: the order does not recover to its user", ErrInvalidSignature)
	}
	state, err := keys.Lookup(ctx, sessionID, p.Height)
	if err != nil {
		return lookupErr(err)
	}
	return OrderKeyErr(registeredkey.CheckOrder(state, order.GetUserAddress(), p.Recovered, order.GetSessionAnchorHeight(),
		order.GetMaxFee().GetAtomicUnits(), p.Height))
}

// OrderKeyErr maps a registeredkey verdict on an order to its SDK code: an expired key
// SDK_AUTH_SESSION_GRANT_EXPIRED, a spend cap overrun SDK_AUTH_SESSION_KEY_SPEND_CAP_EXCEEDED,
// any other failure SDK_AUTH_INVALID_SIGNATURE (not saying which). nil stays nil.
func OrderKeyErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, registeredkey.ErrKeyExpired):
		return fmt.Errorf("%w: the session's registered key has expired or expires before the order's record deadline", ErrSessionGrantExpired)
	case errors.Is(err, registeredkey.ErrSpendCapExceeded):
		return fmt.Errorf("%w: the order's max_fee does not fit the registered key's spend cap", ErrSessionKeySpendCapExceeded)
	default:
		return fmt.Errorf("%w: the order recovers to neither its user nor the session's registered key", ErrInvalidSignature)
	}
}
