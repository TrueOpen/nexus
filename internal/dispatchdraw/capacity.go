package dispatchdraw

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/TrueOpen/nexus/internal/chaincli"
)

// ProfileLister lists the profiles a candidate pool snapshot can serve.
type ProfileLister interface {
	// SnapshotProfiles returns, sorted, every profile some member of the snapshot froze an
	// inference-capable weight_inputs.profiles entry for.
	SnapshotProfiles(ctx context.Context, snapshotID [32]byte) ([]Profile, error)
}

// SnapshotProfiles implements ProfileLister: each member's frozen view read without a profile
// selector carries its weight inputs for every profile it declared.
func (p ChainPools) SnapshotProfiles(ctx context.Context, snapshotID [32]byte) ([]Profile, error) {
	members, err := p.SnapshotMembers(ctx, snapshotID)
	if err != nil {
		return nil, fmt.Errorf("read candidate pool snapshot %x: %w", snapshotID, err)
	}
	seen := map[Profile]bool{}
	for _, m := range members {
		view, err := p.Chain.QueryCandidatePoolSnapshotMember(ctx, chaincli.CandidatePoolMemberKey{SnapshotID: snapshotID[:], Operator: m.GetOperatorAddress()})
		if err != nil {
			return nil, fmt.Errorf("read candidate pool member %s: %w", m.GetOperatorAddress(), err)
		}
		for _, e := range view.GetWeightInputs().GetProfiles() {
			if !e.GetInferenceCapable() || len(e.GetModelId()) != 32 || e.GetProfileVersion() == 0 {
				continue
			}
			var profile Profile
			copy(profile.ModelID[:], e.GetModelId())
			profile.Version = e.GetProfileVersion()
			seen[profile] = true
		}
	}
	out := make([]Profile, 0, len(seen))
	for profile := range seen {
		out = append(out, profile)
	}
	slices.SortFunc(out, func(a, b Profile) int {
		if c := bytes.Compare(a.ModelID[:], b.ModelID[:]); c != 0 {
			return c
		}
		return int(a.Version) - int(b.Version)
	})
	return out, nil
}

// ProfileCapacity is one profile's dispatch pool in the current epoch and how many of its members a
// ticket can reach now.
type ProfileCapacity struct {
	Profile Profile
	// PoolMembers counts the profile's dispatch pool: the snapshot members inference capable for
	// it with fresh support, enough bond and no jail (BuildPool). Reference Verifiers, which
	// declare no inference capability, are never in it.
	PoolMembers int
	// Reachable counts the pool members reachable now (Capacity's reachable).
	Reachable int
}

// CapacityView is what Capacity knows now.
type CapacityView struct {
	// Epoch is the epoch the pools are of; Known is false before the first pools were read.
	Epoch uint64
	Known bool
	// ReadAt is when the epoch was last confirmed or the pools last read; Err is the last failed
	// read, cleared by the next good one. The pools of the last good read are kept meanwhile.
	ReadAt   time.Time
	Err      error
	Profiles []ProfileCapacity
}

// Capacity counts, per profile of the current epoch, the dispatch pool members a ticket of this
// Builder can reach now. The pools are the ones orders of the epoch are drawn from, read from the
// chain once per epoch (and shared with the dispatcher through the PoolCache); reachability is
// asked live at every View, so a Worker whose dispatch stream ends stops counting at once.
type Capacity struct {
	epochs    EpochSource
	profiles  ProfileLister
	pools     *PoolCache
	height    func(context.Context) (uint64, error)
	reachable func(operator string) bool
	now       func() time.Time

	mu    sync.Mutex
	epoch Epoch
	known bool
	held  []*Pool
	err   error
	at    time.Time
}

// NewCapacity builds a Capacity; reachable says whether a ticket can reach operator now (for a
// Builder: it has a bound dispatch stream and the Builder takes new orders).
func NewCapacity(epochs EpochSource, profiles ProfileLister, pools *PoolCache, height func(context.Context) (uint64, error), reachable func(operator string) bool) *Capacity {
	return &Capacity{epochs: epochs, profiles: profiles, pools: pools, height: height, reachable: reachable, now: time.Now}
}

// Refresh resolves the epoch at the chain head and, when it is not the one held, reads its
// profiles and their pools. A failed read keeps the pools held and reports the error.
func (c *Capacity) Refresh(ctx context.Context) error {
	err := c.refresh(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.err = err
	if err == nil {
		c.at = c.now()
	}
	return err
}

func (c *Capacity) refresh(ctx context.Context) error {
	height, err := c.height(ctx)
	if err != nil {
		return fmt.Errorf("read chain height: %w", err)
	}
	ep, err := c.epochs.EpochOf(ctx, height)
	if err != nil {
		return err
	}
	c.mu.Lock()
	held := c.known && c.epoch.Number == ep.Number && c.epoch.SnapshotID == ep.SnapshotID
	c.mu.Unlock()
	if held {
		return nil
	}
	profiles, err := c.profiles.SnapshotProfiles(ctx, ep.SnapshotID)
	if err != nil {
		return err
	}
	pools := make([]*Pool, 0, len(profiles))
	for _, profile := range profiles {
		pool, err := c.pools.Pool(ctx, ep, profile)
		if err != nil {
			return fmt.Errorf("dispatch pool of %x@%d: %w", profile.ModelID, profile.Version, err)
		}
		pools = append(pools, pool)
	}
	c.mu.Lock()
	c.epoch, c.known, c.held = ep, true, pools
	c.mu.Unlock()
	return nil
}

// View counts, for each profile held, its pool members and the ones reachable now.
func (c *Capacity) View() CapacityView {
	c.mu.Lock()
	v := CapacityView{Epoch: c.epoch.Number, Known: c.known, ReadAt: c.at, Err: c.err}
	pools := c.held
	c.mu.Unlock()
	for _, pool := range pools {
		pc := ProfileCapacity{Profile: pool.Profile, PoolMembers: len(pool.Members)}
		for _, m := range pool.Members {
			if c.reachable(m.OperatorAddress) {
				pc.Reachable++
			}
		}
		v.Profiles = append(v.Profiles, pc)
	}
	return v
}
