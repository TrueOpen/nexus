// Package handraise is the standing handraise registry of direct dispatch.
//
// A Cortex node sends each Builder it serves a signed StandingHandraiseV1 over its dispatch stream:
// the profiles it can run and its free slots, valid until an expiry height and re-signed on a
// heartbeat. The registry verifies each handraise against the operator's current CORTEX service
// key and candidate pool eligibility, keeps exactly one current handraise per operator, and on a
// fixed interval signs a SignedHandraiseRootV1: a Merkle root over one admission leaf per handraise
// it holds, sorted by standing handraise digest. Every member gets the root with its own inclusion
// proof. A handraise that is held but not admitted (a pending CORTEX service key rotation, RTT over
// the public threshold, reject-rate suspension, or an invalid signature / eligibility) is still a
// leaf, so the decision is on record.
//
// Rosters are built from the latest root by the dispatcher; this package only exposes it.
package handraise

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

const (
	standingName = "task.v1.StandingHandraiseV1"
	rootName     = "task.v1.SignedHandraiseRootV1"

	standingSchemaVersion = 1
	signatureLen          = 64
)

// Stream error codes of a refused handraise. The text of each is the code the stream layer
// logs; none of them ends the stream. A handraise Accept could not judge fails with
// ErrChainUnavailable or ErrStorage instead and may be sent again.
var (
	ErrInvalid     = errors.New("HANDRAISE_INVALID")
	ErrNotEligible = errors.New("HANDRAISE_NOT_ELIGIBLE")
	// ErrAhead refuses a handraise issued further above this Builder's chain height than
	// handraise_issued_height_tolerance_blocks. It is not the Cortex's fault, leaves no trace and
	// does not end the stream. When the chain node is behind by a bounded number of blocks, the
	// handraise is held and judged again once the height is reached (RunAhead).
	ErrAhead = errors.New("HANDRAISE_AHEAD_OF_CHAIN")

	// ErrChainUnavailable means a chain read Accept needs failed (height, CORTEX service key,
	// candidate pool membership or profile support). The handraise is neither a verdict nor a trace;
	// the Cortex re-signs it at its next heartbeat.
	ErrChainUnavailable = errors.New("handraise chain read failed")
	// ErrStorage means an accepted handraise could not be written to the local store.
	ErrStorage = errors.New("handraise store write failed")
	// ErrInvalidSnapshot means the current candidate pool snapshot holds a member row that breaks
	// its own rules (an in-pool member without weight inputs). It is a verdict on that member, not
	// a chain failure: Accept refuses the handraise as not eligible, with this reason.
	ErrInvalidSnapshot = errors.New("invalid candidate pool snapshot")
	// ErrBuilderRotationPending means this Builder registered a service key replacement that has
	// not activated yet. A pending Builder takes no new order; its current key keeps serving the
	// orders taken before, and keeps signing roots below the effective height for their next
	// rounds (RotationPendingError).
	ErrBuilderRotationPending = errors.New("builder service key rotation pending")
	// ErrBuilderCutoverUnseen means the root height reached the effective height of this Builder's
	// pending rotation while the chain binding read still shows it pending: the current key is
	// retired at that height, and the next one is not current in the read yet. No root is signed
	// until a read shows the cutover.
	ErrBuilderCutoverUnseen = errors.New("builder service key cutover height reached before the chain binding shows it")
)

// RotationPendingError is ErrBuilderRotationPending with the replacement's schedule: registered at
// RegisteredHeight, it becomes current at EffectiveHeight under NextNonce.
type RotationPendingError struct {
	NextNonce, RegisteredHeight, EffectiveHeight uint64
}

func (e *RotationPendingError) Error() string {
	return fmt.Sprintf("%v: nonce %d registered at height %d, effective at height %d",
		ErrBuilderRotationPending, e.NextNonce, e.RegisteredHeight, e.EffectiveHeight)
}

func (e *RotationPendingError) Unwrap() error { return ErrBuilderRotationPending }

// ServiceKeys reads current service keys from the chain.
type ServiceKeys interface {
	// CurrentCortexKey returns the operator's current ACTIVE CORTEX service public key (33-byte
	// compressed) and its authorization nonce. When it is determined that no usable key exists the
	// error wraps servicekey.ErrUnavailable; any other error means the chain could not be read.
	CurrentCortexKey(ctx context.Context, operator string) ([]byte, uint64, error)
	// CortexRotation returns the effective height of operator's registered CORTEX service key
	// replacement, 0 when none is pending. A root declines a pending Cortex's offer for the whole
	// wait.
	CortexRotation(ctx context.Context, operator string) (uint64, error)
	// CheckBuilderKey fails unless this Builder's current ACTIVE service key is held by the root
	// signer: with a *RotationPendingError while a replacement is pending, and with a
	// *servicekey.RevokedError while the current key is revoked.
	CheckBuilderKey(ctx context.Context) error
}

// CandidatePool answers candidate pool eligibility from the chain.
type CandidatePool interface {
	// IsEligibleMember reports whether member names the operator's slot in the current candidate
	// pool snapshot and that member is eligible for dispatch.
	IsEligibleMember(ctx context.Context, member *taskv1.CandidateMemberRefV1) (bool, error)
	// HasFreshSupport reports whether the operator holds a fresh declared support row for profile.
	HasFreshSupport(ctx context.Context, operator string, profile *taskv1.DispatchProfileV1) (bool, error)
}

// RTTSource reports the latest round-trip time measured on operator's dispatch stream.
type RTTSource interface {
	RTT(operator string) (time.Duration, bool)
}

// ChainHeight returns this Builder's latest observed chain height.
type ChainHeight interface {
	LatestHeight(ctx context.Context) (uint64, error)
}

// HardBlocker evaluates the weight-rule-2 on-chain 7-day reject-rate hard block over the currently
// held handraises. When rule2 is true, legacy local reject-rate suspensions are bypassed and
// operators in blocked receive admitted=false with ADMIT_REJECT_REASON_V1_REJECT_RATE.
type HardBlocker interface {
	HardBlocked(ctx context.Context, held map[string]*taskv1.StandingHandraiseV1) (rule2 bool, blocked map[string]bool)
}

// Options configures a Registry.
type Options struct {
	ChainID        string
	BuilderAddress string // this Builder's operator address
	Config         config.DispatchConfig
	Store          kv.Store
	Keys           ServiceKeys
	Pool           CandidatePool
	Height         ChainHeight
	// Signer holds this Builder's current service key; it signs every root with its
	// authorization nonce.
	Signer servicekey.Signer
	// RTT, when set, is sampled for every held handraise before each root is issued (RecordRTT).
	RTT RTTSource
	// HardBlocker, when set, applies the weight-rule-2 on-chain 7-day reject-rate hard block.
	HardBlocker HardBlocker
	// Now is the local clock of handraise TTLs; nil means time.Now.
	Now func() time.Time
	Log *slog.Logger
}

// Registry holds the current standing handraises and the issued handraise roots.
type Registry struct {
	opts Options
	now  func() time.Time
	log  *slog.Logger

	// issueMu serialises root issuance so (root_height, root_version) is never reused.
	issueMu sync.Mutex

	mu      sync.Mutex
	current map[string]*held // operator -> current handraise
	// watermark is the (issued_height, handraise_nonce) of the newest handraise ever accepted per
	// operator. It outlives the current handraise's TTL, so an old handraise cannot be replayed
	// once the newer one expired.
	watermark map[string]order
	// withdrawn is the digest of the withdrawal that took each operator out, until it is current
	// again: a stream replaying that withdrawal is answered like a resend of the current handraise.
	withdrawn map[string][32]byte
	// ahead holds, per operator in replay order, the handraises issued too far above this Builder's
	// chain height to be judged yet (hold).
	ahead     map[string][]*held
	invalid   map[string]*held // operator -> latest invalid handraise awaiting its trace leaf
	rtt       map[string]uint64
	outcomes  map[string][]outcome
	suspended map[string]uint64 // operator -> first height admitted again
	threshold RTTThresholdChange
	history   []RTTThresholdChange // every threshold used, oldest first
	latest    *IssuedRoot
	// last is the last verified standing handraise per operator, for display. It survives
	// Withdraw and expiry but not a restart: it lives in memory only.
	last map[string]LastStanding
	// observers are told of every handraise Accept stores, on the goroutine that accepted it
	// (the operator's uplink, in stream order, or RunAhead's for a held one). Set before Start.
	observers []func(operator string, h *taskv1.StandingHandraiseV1, receivedAt time.Time)
}

// Observe adds f to the observers of accepted handraises: the dispatcher's slot book switches to a
// Worker's newer handraise when it arrives, so the tickets still unanswered then are the ones it
// carries (D9 round-02). receivedAt is when h arrived on the operator's stream: earlier than the call
// for one held until this Builder's chain node caught up. Call before the registry accepts handraises.
func (r *Registry) Observe(f func(operator string, h *taskv1.StandingHandraiseV1, receivedAt time.Time)) {
	r.mu.Lock()
	r.observers = append(r.observers, f)
	r.mu.Unlock()
}

// LastStanding is what an operator's last verified standing handraise offered, and when it
// arrived. It is display data: dispatch reads Current, never this.
type LastStanding struct {
	ReceivedAt    time.Time
	Profiles      []*taskv1.DispatchProfileV1
	FreeSlotCount uint32
}

// order is the replay order of one operator's handraises.
type order struct{ issued, nonce uint64 }

func orderOf(h *taskv1.StandingHandraiseV1) order {
	return order{issued: h.GetIssuedHeight(), nonce: h.GetHandraiseNonce()}
}

// after orders handraises of one member by (issued_height, handraise_nonce).
func (o order) after(p order) bool {
	if o.issued != p.issued {
		return o.issued > p.issued
	}
	return o.nonce > p.nonce
}

// held is one received handraise with the bytes it is stored and hashed as.
type held struct {
	msg        *taskv1.StandingHandraiseV1
	raw        []byte
	digest     [32]byte
	receivedAt time.Time
}

// New opens the registry and recovers its state from the store.
func New(opts Options) (*Registry, error) {
	switch {
	case opts.ChainID == "" || opts.BuilderAddress == "":
		return nil, fmt.Errorf("handraise registry needs the chain id and builder address")
	case opts.Store == nil || opts.Keys == nil || opts.Pool == nil || opts.Height == nil || opts.Signer == nil:
		return nil, fmt.Errorf("handraise registry needs a store, service keys, candidate pool, chain height and signer")
	}
	if err := opts.Config.Validate(); err != nil {
		return nil, err
	}
	r := &Registry{
		opts:      opts,
		now:       opts.Now,
		log:       opts.Log,
		current:   map[string]*held{},
		watermark: map[string]order{},
		withdrawn: map[string][32]byte{},
		ahead:     map[string][]*held{},
		invalid:   map[string]*held{},
		rtt:       map[string]uint64{},
		outcomes:  map[string][]outcome{},
		suspended: map[string]uint64{},
		last:      map[string]LastStanding{},
	}
	if r.now == nil {
		r.now = time.Now
	}
	if r.log == nil {
		r.log = slog.Default()
	}
	if err := r.recover(); err != nil {
		return nil, fmt.Errorf("recover handraise registry: %w", err)
	}
	return r, nil
}

// Accept takes a standing handraise received on operator's authenticated dispatch stream.
//
// A malformed, foreign, expired, replayed or too frequent handraise is refused with ErrInvalid and
// leaves no trace; one issued too far above this Builder's chain height is refused with ErrAhead
// and may be judged again later (hold). One that is well formed but fails its signature, the current key binding or
// eligibility is refused with ErrInvalid or ErrNotEligible and becomes an INVALID_HANDRAISE leaf of
// the next root; it never replaces the operator's current handraise. Resending the current
// handraise is accepted without effect.
//
// A handraise with no profiles and no free slot is the Cortex's withdrawal (cortex detailed design
// §4.2.0 and §5.1: a profile that fails the handraise prechecks leaves the servable list, and
// §15.3: a Cortex leaving a Builder re-signs with zero free slots). It passes the same shape,
// order, re-sign rate and signature checks, but not the pool eligibility check, since losing
// eligibility is one reason to withdraw. Accepting it takes the operator out like Withdraw: it is
// no longer current, so later roots leave its leaf out and the Cortex's next handraise is a fresh
// offer, not a re-sign held to the minimum change interval.
func (r *Registry) Accept(ctx context.Context, operator string, h *taskv1.StandingHandraiseV1) error {
	got, err := r.checkShape(operator, h)
	if err != nil {
		return err
	}
	return r.accept(ctx, operator, got, false)
}

// accept is Accept after the shape check. heldBack marks a handraise RunAhead judges: it is stored
// only while it is still held, so one whose stream ended meanwhile is not. One that fails its checks
// becomes no INVALID_HANDRAISE leaf: it may have been valid when it arrived, and the key, eligibility
// or support changed while this Builder's own chain node was behind.
func (r *Registry) accept(ctx context.Context, operator string, got *held, heldBack bool) error {
	h := got.msg
	height, err := r.opts.Height.LatestHeight(ctx)
	if err != nil {
		return fmt.Errorf("%w: read chain height: %w", ErrChainUnavailable, err)
	}
	if h.GetExpiryHeight() < height {
		return fmt.Errorf("%w: handraise expiring at %d is behind chain height %d", ErrInvalid, h.GetExpiryHeight(), height)
	}
	if tolerance := r.opts.Config.HandraiseIssuedHeightToleranceBlocks; h.GetIssuedHeight() > height+tolerance {
		r.hold(operator, got, height)
		return fmt.Errorf("%w: handraise issued at %d, chain height %d", ErrAhead, h.GetIssuedHeight(), height)
	}
	if done, err := r.checkOrder(operator, got); done || err != nil {
		return err
	}
	if err := r.verify(ctx, operator, got); err != nil {
		if errors.Is(err, chaincli.ErrMalformedBinding) {
			// Not the Cortex's fault as such: the chain answers its binding against the binding
			// rules. The handraise is refused all the same, and the operator should know why.
			r.log.Warn("handraise refused: the chain's CORTEX binding of the holder is malformed", "operator", operator, "err", err)
		}
		if !heldBack && (errors.Is(err, ErrInvalid) || errors.Is(err, ErrNotEligible)) {
			r.mu.Lock()
			r.invalid[operator] = got
			r.mu.Unlock()
		}
		return err
	}
	store := r.store
	if isWithdrawal(got.msg) {
		store = r.exit
	}
	if err := store(operator, got, heldBack); err != nil {
		return err
	}
	r.mu.Lock()
	observers := r.observers
	r.mu.Unlock()
	for _, f := range observers {
		f(operator, got.msg, got.receivedAt)
	}
	return nil
}

// Current returns operator's current handraise, if it has one that has not expired.
func (r *Registry) Current(operator string) (*taskv1.StandingHandraiseV1, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h, ok := r.current[operator]
	if !ok || r.expiredLocked(h, 0) {
		return nil, false
	}
	return h.msg, true
}

// LastStanding returns operator's last verified standing handraise since this process started,
// even when it was since withdrawn or expired.
func (r *Registry) LastStanding(operator string) (LastStanding, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	last, ok := r.last[operator]
	if !ok {
		return LastStanding{}, false
	}
	profiles := make([]*taskv1.DispatchProfileV1, len(last.Profiles))
	for i, p := range last.Profiles {
		profiles[i] = proto.Clone(p).(*taskv1.DispatchProfileV1)
	}
	last.Profiles = profiles
	return last, true
}

// Standing counts the standing handraises held.
func (r *Registry) Standing() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.current)
}

// Withdraw drops operator's current handraise because its dispatch stream ended: the next root
// leaves its leaf out, so later rounds and orders pay no skip for a Worker no ticket can reach. The
// watermark stays, so the withdrawn handraise cannot be replayed; the Cortex comes back with a
// newer one (it re-signs every heartbeat). It reports whether a handraise was withdrawn.
func (r *Registry) Withdraw(operator string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.ahead, operator)
	if _, ok := r.current[operator]; !ok {
		return false
	}
	delete(r.current, operator)
	// Under r.mu, so a newer handraise stored right after is not deleted with it.
	if err := r.opts.Store.Delete(kv.NSHandraise, currentKey(operator)); err != nil {
		r.log.Warn("withdrawn handraise not deleted from the store; it expires on recovery", "operator", operator, "err", err)
	}
	return true
}

// checkShape validates everything that needs no chain read and computes the standing digest.
func (r *Registry) checkShape(operator string, h *taskv1.StandingHandraiseV1) (*held, error) {
	switch {
	case h == nil || h.GetMember() == nil:
		return nil, fmt.Errorf("%w: handraise without a member", ErrInvalid)
	case h.GetSchemaVersion() != standingSchemaVersion:
		return nil, fmt.Errorf("%w: schema_version %d", ErrInvalid, h.GetSchemaVersion())
	case h.GetChainId() != r.opts.ChainID:
		return nil, fmt.Errorf("%w: handraise for chain %q", ErrInvalid, h.GetChainId())
	case h.GetBuilderAddress() != r.opts.BuilderAddress:
		return nil, fmt.Errorf("%w: handraise addressed to another Builder", ErrInvalid)
	case h.GetMember().GetOperatorAddress() != operator:
		return nil, fmt.Errorf("%w: handraise member is not the stream operator", ErrInvalid)
	case h.GetExpiryHeight() < h.GetIssuedHeight():
		return nil, fmt.Errorf("%w: expiry_height before issued_height", ErrInvalid)
	case h.GetServiceAuthorizationNonce() == 0:
		return nil, fmt.Errorf("%w: handraise without service_authorization_nonce", ErrInvalid)
	case len(h.GetServiceSignature()) != signatureLen:
		return nil, fmt.Errorf("%w: service_signature must be %d bytes", ErrInvalid, signatureLen)
	case len(h.GetProfiles()) == 0 && h.GetFreeSlotCount() != 0:
		return nil, fmt.Errorf("%w: handraise without profiles offers free slots; only a withdrawal (free_slot_count 0) has no profiles", ErrInvalid)
	}
	for i := 1; i < len(h.GetProfiles()); i++ {
		if compareProfiles(h.GetProfiles()[i-1], h.GetProfiles()[i]) >= 0 {
			return nil, fmt.Errorf("%w: profiles must be in strictly ascending (model_id, profile_version) order", ErrInvalid)
		}
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(h)
	if err != nil {
		return nil, fmt.Errorf("%w: encode handraise: %v", ErrInvalid, err)
	}
	digest, err := dispatch.SigningDigest(standingName, raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return &held{msg: proto.Clone(h).(*taskv1.StandingHandraiseV1), raw: raw, digest: digest, receivedAt: r.now()}, nil
}

// checkOrder applies replay protection and the re-sign rate against the current handraise.
// done reports an exact resend of the current handraise, which needs nothing further.
func (r *Registry) checkOrder(operator string, got *held) (done bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	cur, ok := r.current[operator]
	if ok && cur.digest == got.digest {
		return true, nil
	}
	if d, out := r.withdrawn[operator]; !ok && out && d == got.digest {
		return true, nil
	}
	if mark, seen := r.watermark[operator]; seen && !orderOf(got.msg).after(mark) {
		return false, fmt.Errorf("%w: handraise (%d, %d) is not newer than the newest accepted (%d, %d)", ErrInvalid,
			got.msg.GetIssuedHeight(), got.msg.GetHandraiseNonce(), mark.issued, mark.nonce)
	}
	if !ok {
		return false, nil
	}
	// Half the minimum change interval tolerates jitter between the Cortex clock and arrival.
	minGap := time.Duration(r.opts.Config.HandraiseMinChangeIntervalMs) * time.Millisecond / 2
	if got.receivedAt.Sub(cur.receivedAt) < minGap {
		return false, fmt.Errorf("%w: handraise re-signed faster than handraise_min_change_interval_ms", ErrInvalid)
	}
	return false, nil
}

// verify checks the signature under the operator's current CORTEX key and pool eligibility. A
// withdrawal is not checked for eligibility: it offers nothing, and a Cortex withdraws when it
// stops being eligible.
func (r *Registry) verify(ctx context.Context, operator string, got *held) error {
	pub, nonce, err := r.opts.Keys.CurrentCortexKey(ctx, operator)
	if errors.Is(err, servicekey.ErrUnavailable) {
		return fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err != nil {
		return fmt.Errorf("%w: read current CORTEX service key: %w", ErrChainUnavailable, err)
	}
	if got.msg.GetServiceAuthorizationNonce() != nonce {
		return fmt.Errorf("%w: service_authorization_nonce %d is not the current %d", ErrInvalid,
			got.msg.GetServiceAuthorizationNonce(), nonce)
	}
	if err := dispatch.VerifyDigestSignature(pub, got.digest[:], got.msg.GetServiceSignature()); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if isWithdrawal(got.msg) {
		return nil
	}
	member, err := r.opts.Pool.IsEligibleMember(ctx, got.msg.GetMember())
	if errors.Is(err, ErrInvalidSnapshot) || errors.Is(err, ErrVerifierLocked) {
		return fmt.Errorf("%w: %w", ErrNotEligible, err)
	}
	if err != nil {
		return fmt.Errorf("%w: read candidate pool: %w", ErrChainUnavailable, err)
	}
	if !member {
		return fmt.Errorf("%w: operator is not an eligible candidate pool member", ErrNotEligible)
	}
	for _, profile := range got.msg.GetProfiles() {
		fresh, err := r.opts.Pool.HasFreshSupport(ctx, operator, profile)
		if err != nil {
			return fmt.Errorf("%w: read profile support: %w", ErrChainUnavailable, err)
		}
		if !fresh {
			return fmt.Errorf("%w: no fresh support for model %x profile %d", ErrNotEligible,
				profile.GetModelId(), profile.GetProfileVersion())
		}
	}
	return nil
}

// store makes got the operator's current handraise, unless a newer one won meanwhile.
func (r *Registry) store(operator string, got *held, heldBack bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if heldBack && !r.isHeldLocked(operator, got) {
		return errNoLongerHeld
	}
	if cur, ok := r.current[operator]; ok && cur.digest == got.digest {
		return nil
	}
	if mark, seen := r.watermark[operator]; seen && !orderOf(got.msg).after(mark) {
		return fmt.Errorf("%w: a newer handraise was accepted meanwhile", ErrInvalid)
	}
	if err := r.persistCurrent(operator, got); err != nil {
		return err
	}
	r.current[operator] = got
	r.watermark[operator] = orderOf(got.msg)
	delete(r.withdrawn, operator)
	r.last[operator] = LastStanding{
		ReceivedAt: got.receivedAt, Profiles: got.msg.GetProfiles(), FreeSlotCount: got.msg.GetFreeSlotCount(),
	}
	return nil
}

// isWithdrawal reports whether h is a Cortex's withdrawal: no profiles and no free slot.
func isWithdrawal(h *taskv1.StandingHandraiseV1) bool {
	return len(h.GetProfiles()) == 0 && h.GetFreeSlotCount() == 0
}

// exit takes the operator out on its verified withdrawal got, unless a newer handraise won
// meanwhile: its current handraise is dropped and got's order becomes the watermark, so neither
// the withdrawn handraise nor the withdrawal can be replayed.
func (r *Registry) exit(operator string, got *held, heldBack bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if heldBack && !r.isHeldLocked(operator, got) {
		return errNoLongerHeld
	}
	if mark, seen := r.watermark[operator]; seen && !orderOf(got.msg).after(mark) {
		return fmt.Errorf("%w: a newer handraise was accepted meanwhile", ErrInvalid)
	}
	if err := r.opts.Store.WriteBatch(
		kv.WriteOp{NS: kv.NSHandraise, Key: currentKey(operator), Delete: true},
		kv.WriteOp{NS: kv.NSHandraise, Key: watermarkKey(operator), Val: encodeOrder(orderOf(got.msg))},
	); err != nil {
		return fmt.Errorf("%w: %w", ErrStorage, err)
	}
	delete(r.current, operator)
	r.watermark[operator] = orderOf(got.msg)
	r.withdrawn[operator] = got.digest
	r.last[operator] = LastStanding{ReceivedAt: got.receivedAt}
	return nil
}

// expiredLocked reports whether h passed its TTL, or its expiry height when height is non-zero.
func (r *Registry) expiredLocked(h *held, height uint64) bool {
	ttl := time.Duration(r.opts.Config.HandraiseTTLMs) * time.Millisecond
	return r.now().Sub(h.receivedAt) > ttl || height != 0 && h.msg.GetExpiryHeight() < height
}

func compareProfiles(a, b *taskv1.DispatchProfileV1) int {
	if c := bytes.Compare(a.GetModelId(), b.GetModelId()); c != 0 {
		return c
	}
	switch {
	case a.GetProfileVersion() < b.GetProfileVersion():
		return -1
	case a.GetProfileVersion() > b.GetProfileVersion():
		return 1
	}
	return 0
}
