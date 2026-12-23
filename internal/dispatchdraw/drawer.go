package dispatchdraw

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/TrueOpen/wire/dispatch"
)

// Drawer computes the randomness and full-pool order of orders.
type Drawer struct {
	chainID string
	epochs  EpochSource
	keys    *VRFKeys
	pools   *PoolCache
	log     *slog.Logger
	now     func() time.Time

	usedMu sync.Mutex
	// used holds, per profile, the newest epoch an order of it was drawn in.
	used map[Profile]uint64
}

// warmEpochs is how many epochs after its last order a profile's pool is still built ahead.
const warmEpochs = 2

// slowDraw is the duration above which a draw is logged. Draws normally read only caches; one that
// had to read the chain (a new epoch's seed or key, or a profile's pool in it) can take seconds.
const slowDraw = 200 * time.Millisecond

// NewDrawer draws on chainID with the given chain readers and VRF keys.
func NewDrawer(chainID string, epochs EpochSource, keys *VRFKeys, pools *PoolCache) (*Drawer, error) {
	if chainID == "" || epochs == nil || keys == nil || pools == nil {
		return nil, fmt.Errorf("drawer needs the chain id, epoch source, VRF keys and pool cache")
	}
	return &Drawer{chainID: chainID, epochs: epochs, keys: keys, pools: pools, now: time.Now, used: map[Profile]uint64{}}, nil
}

// LogSlowDraws logs to log each draw that takes longer than slowDraw, with the time its steps
// took. Call it before the first Draw.
func (d *Drawer) LogSlowDraws(log *slog.Logger) { d.log = log }

// drawTiming is the time of a draw's steps, up to the one that failed.
type drawTiming struct {
	epoch, key, pool time.Duration
	number           uint64
	poolCached       bool
	listed, members  int
}

func (d *Drawer) logSlow(profile Profile, t drawTiming, total time.Duration, err error) {
	if d.log == nil || total <= slowDraw {
		return
	}
	args := []any{
		"model_id", fmt.Sprintf("%x", profile.ModelID), "profile_version", profile.Version, "epoch", t.number,
		"total_ms", total.Milliseconds(), "epoch_ms", t.epoch.Milliseconds(), "vrf_key_ms", t.key.Milliseconds(),
		"pool_ms", t.pool.Milliseconds(), "pool_cached", t.poolCached, "snapshot_members", t.listed, "pool_members", t.members,
	}
	if err != nil {
		args = append(args, "err", err)
	}
	d.log.Info("slow dispatch draw", args...)
}

// EpochOf resolves the epoch of earliestSubmitHeight as Draw does; an epoch that cannot dispatch
// yet fails with a *NotReadyError.
func (d *Drawer) EpochOf(ctx context.Context, earliestSubmitHeight uint64) (Epoch, error) {
	return d.epochs.EpochOf(ctx, earliestSubmitHeight)
}

// Ready reports whether orders of ep can be dispatched with this Builder's VRF key
// (VRFKeys.Ready). While the chain holds only a pending key that a local key matches, it is a
// *NotReadyError: dispatchable from the first height of the pending key's epoch when that epoch is
// still ahead, with no known height once it has begun and the activation is not visible yet.
// Without any key the error wraps ErrNoVRFKey, without a matching local key ErrVRFKeyMismatch; any
// other error is a failed chain read.
func (d *Drawer) Ready(ctx context.Context, ep Epoch) error {
	err := d.keys.Ready(ctx, ep.Number)
	var pending *PendingVRFKeyError
	if !errors.As(err, &pending) {
		return err
	}
	notReady := &NotReadyError{Epoch: ep.Number, Reason: fmt.Sprintf(
		"this Builder's VRF key is pending and becomes active from epoch %d", pending.FromEpoch)}
	if pending.FromEpoch > ep.Number {
		start, err := d.epochs.StartHeight(ctx, pending.FromEpoch)
		if err != nil {
			return fmt.Errorf("first height of epoch %d: %w", pending.FromEpoch, err)
		}
		notReady.DispatchableHeight = start
	}
	return notReady
}

// StartHeight returns the first height of epoch (EpochSource.StartHeight).
func (d *Drawer) StartHeight(ctx context.Context, epoch uint64) (uint64, error) {
	return d.epochs.StartHeight(ctx, epoch)
}

// CachedPool returns the dispatch pool of profile at ep when a draw already read it
// (PoolCache.Cached).
func (d *Drawer) CachedPool(ep Epoch, profile Profile) (*Pool, bool) {
	return d.pools.Cached(ep, profile)
}

// epochsAhead is an EpochSource that can resolve an epoch without keeping a failure for the orders
// that come after it (ChainEpochs).
type epochsAhead interface {
	EpochAhead(ctx context.Context, height uint64) (Epoch, error)
}

// WarmPools builds the pools of the epoch containing height for the profiles drawn in the last
// warmEpochs epochs, unless they are built already, so the first order of an epoch does not wait
// for the pool to be read from the chain. It reads only an epoch whose snapshot is in effect, and
// a snapshot in effect no longer changes, so Draw uses exactly what it would have built itself.
// What fails here is left to the first order that needs it.
func (d *Drawer) WarmPools(ctx context.Context, height uint64) error {
	epochs, ok := d.epochs.(epochsAhead)
	d.usedMu.Lock()
	idle := len(d.used) == 0
	d.usedMu.Unlock()
	if idle || !ok {
		return nil
	}
	ep, err := epochs.EpochAhead(ctx, height)
	if err != nil {
		return err
	}
	var profiles []Profile
	d.usedMu.Lock()
	for profile, last := range d.used {
		if last+warmEpochs < ep.Number {
			delete(d.used, profile)
			continue
		}
		profiles = append(profiles, profile)
	}
	d.usedMu.Unlock()
	for _, profile := range profiles {
		err = errors.Join(err, d.pools.BuildAhead(ctx, ep, profile))
	}
	return err
}

func (d *Drawer) noteUsed(profile Profile, epoch uint64) {
	d.usedMu.Lock()
	defer d.usedMu.Unlock()
	d.used[profile] = max(d.used[profile], epoch)
}

// Draw is the randomness context and full-pool order of one order, shared by all its tickets.
type Draw struct {
	Epoch Epoch
	VRF   VRFProof
	Pool  *Pool
	// Drawn is the whole pool in draw order, before any sticky promotion.
	Drawn []dispatch.RosterMember
}

// Draw resolves the epoch of earliestSubmitHeight, proves the order's randomness and draws the
// whole dispatch pool of profile once, with at most maxAttempts hashes per selection
// (max_weighted_draw_attempts_per_selection).
func (d *Drawer) Draw(ctx context.Context, sessionID [32]byte, sequence, earliestSubmitHeight uint64, profile Profile, maxAttempts uint32) (_ *Draw, err error) {
	var t drawTiming
	start := d.now()
	defer func() { d.logSlow(profile, t, d.now().Sub(start), err) }()
	ep, err := d.epochs.EpochOf(ctx, earliestSubmitHeight)
	epochDone := d.now()
	t.epoch, t.number = epochDone.Sub(start), ep.Number
	if err != nil {
		return nil, fmt.Errorf("epoch of height %d: %w", earliestSubmitHeight, err)
	}
	proof, err := d.keys.Prove(ctx, d.chainID, ep, sessionID, sequence)
	keyDone := d.now()
	t.key = keyDone.Sub(epochDone)
	if err != nil {
		return nil, err
	}
	d.noteUsed(profile, ep.Number)
	_, t.poolCached = d.pools.Cached(ep, profile)
	pool, err := d.pools.Pool(ctx, ep, profile)
	t.pool = d.now().Sub(keyDone)
	if err != nil {
		return nil, err
	}
	t.listed, t.members = pool.Listed, len(pool.Members)
	drawn, err := pool.Draw(d.chainID, proof.Output, maxAttempts)
	if err != nil {
		return nil, err
	}
	return &Draw{Epoch: ep, VRF: proof, Pool: pool, Drawn: drawn}, nil
}
