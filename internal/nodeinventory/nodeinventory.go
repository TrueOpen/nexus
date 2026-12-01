// Package nodeinventory stores the GPU inventory reports Cortex nodes publish through
// IngressAPI.ReportNodeInventory and serves them to explorers.
//
// A report (nexus.v1.NodeInventoryReportV1) is display data signed by the operator's current
// service key. It never enters dispatch, settlement or any chain message, and accepting one is not
// proof that the hardware exists. A report is accepted after the stateless bounds of the wire
// contract, this Builder's chain, a registered Cortex operator, the current ACTIVE service key and
// its nonce, the signature, the height window and the replay order of the operator's stored
// report. Only the latest report of each operator is kept.
//
// What is stored is the canonical re-encoding of the decoded report (deterministic protobuf
// encoding), not the bytes received on the wire: the RPC layer decodes the request first, so a
// duplicate singular field or a wrong wire type is already resolved by then. Unknown fields
// survive the re-encoding and are refused by the strict validation. The signing digest is
// computed per field and is therefore the same for both encodings.
package nodeinventory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
)

// reportMessage names the signed message for its signing digest.
const reportMessage = "nexus.v1.NodeInventoryReportV1"

const (
	// MaxIssuedAheadBlocks is how far above this Builder's chain height a report may be issued.
	MaxIssuedAheadBlocks = 20
	// MaxValidityBlocksLimit is the widest validity window (expiry_height - issued_height) this
	// Builder can be configured to accept.
	MaxValidityBlocksLimit = 14400
)

// Refusal classes. Every error of this package wraps exactly one of them, and the text of each is
// the reason code the RPC layer answers with.
var (
	// ErrMalformed: the report or request is outside the contract's stateless bounds.
	ErrMalformed = errors.New("NEXUS_INVENTORY_MALFORMED")
	// ErrWrongChain: the report names another chain.
	ErrWrongChain = errors.New("NEXUS_INVENTORY_WRONG_CHAIN")
	// ErrUnknownOperator: the operator is not a registered Cortex node.
	ErrUnknownOperator = errors.New("NEXUS_INVENTORY_UNKNOWN_OPERATOR")
	// ErrNonceMismatch: the report's service_authorization_nonce is not the operator's current
	// ACTIVE binding (the key was rotated or revoked); a reporter re-signs with its current key.
	ErrNonceMismatch = errors.New("NEXUS_INVENTORY_NONCE_MISMATCH")
	// ErrBadSignature: the signature does not verify under the operator's current service key.
	ErrBadSignature = errors.New("NEXUS_INVENTORY_BAD_SIGNATURE")
	// ErrHeightAhead: issued_height is more than MaxIssuedAheadBlocks above this Builder's height.
	ErrHeightAhead = errors.New("NEXUS_INVENTORY_HEIGHT_AHEAD")
	// ErrExpired: expiry_height is not above this Builder's height.
	ErrExpired = errors.New("NEXUS_INVENTORY_EXPIRED")
	// ErrConflict: a different report with the same (nonce, report_sequence) is stored.
	ErrConflict = errors.New("NEXUS_INVENTORY_CONFLICT")
	// ErrStale: a report with a greater (nonce, report_sequence) is stored; see StaleError.
	ErrStale = errors.New("NEXUS_INVENTORY_STALE")
	// ErrRateLimited: the operator's previous new report was accepted less than the minimum
	// report interval ago.
	ErrRateLimited = errors.New("NEXUS_INVENTORY_RATE_LIMITED")
	// ErrNotFound: no report is stored for the operator.
	ErrNotFound = errors.New("NEXUS_INVENTORY_NOT_FOUND")
	// ErrUnavailable: chain state or the local store could not be read or written. It refuses
	// nothing for good: the same report may be accepted later.
	ErrUnavailable = errors.New("NEXUS_INVENTORY_UNAVAILABLE")
)

// StaleError is ErrStale with the report_sequence this Builder holds for the operator, so the
// reporter can sign a higher one.
type StaleError struct {
	StoredSequence uint64
	detail         string
}

func (e *StaleError) Error() string { return ErrStale.Error() + ": " + e.detail }

func (e *StaleError) Unwrap() error { return ErrStale }

// Chain reads the Cortex node rows of the registration chain; chaincli's client implements it.
type Chain interface {
	QueryCortexNode(ctx context.Context, operator string) (chaincli.CortexNodeState, error)
}

// Height reads this Builder's chain height.
type Height interface {
	LatestHeight(ctx context.Context) (uint64, error)
}

// Config configures a Service.
type Config struct {
	// ChainID is the chain every report must name.
	ChainID       string
	AddressPrefix string
	// MaxValidityBlocks bounds expiry_height - issued_height; 1..MaxValidityBlocksLimit.
	MaxValidityBlocks uint64
	// MinReportInterval is the least time between two new reports accepted from one operator.
	MinReportInterval time.Duration
	// NodeCacheTTL is how long a Cortex node row read on the report path is reused.
	NodeCacheTTL time.Duration
	// KeyStatusTTL is how long a service key binding read for key_status is reused.
	KeyStatusTTL time.Duration
	// MaxChainQueriesPerRead bounds the binding reads one List or Get may make; entries beyond it
	// answer key_status UNSPECIFIED.
	MaxChainQueriesPerRead int
	// Retention is how long after it was received an expired report is kept.
	Retention time.Duration
}

func (c Config) validate() error {
	switch {
	case c.ChainID == "" || c.AddressPrefix == "":
		return errors.New("node inventory: chain id and address prefix are required")
	case c.MaxValidityBlocks == 0 || c.MaxValidityBlocks > MaxValidityBlocksLimit:
		return fmt.Errorf("node inventory: max validity blocks must be between 1 and %d", MaxValidityBlocksLimit)
	case c.MinReportInterval < 0 || c.NodeCacheTTL <= 0 || c.KeyStatusTTL <= 0 || c.Retention <= 0:
		return errors.New("node inventory: report interval must not be negative; cache TTLs and retention must be positive")
	case c.MaxChainQueriesPerRead < 0:
		return errors.New("node inventory: max chain queries per read must not be negative")
	}
	return nil
}

// Deps are what a Service reads.
type Deps struct {
	// Chain answers the Cortex node rows and Keys the current service keys, both of the
	// registration chain. Keys should be the shared servicekey.Cache.
	Chain Chain
	Keys  servicekey.Resolver
	// Height is this Builder's chain height, the one the reports' heights are compared with.
	Height Height
	// Streams and Handraises, when set, give this Builder's own observation of each node.
	Streams    StreamView
	Handraises HandraiseView
	Store      kv.Store
	Log        *slog.Logger
	// Now is the wall clock; nil means time.Now.
	Now func() time.Time
}

// Ack answers an accepted report.
type Ack struct {
	// Digest is the report signing digest.
	Digest [32]byte
	// Idempotent is true when the same report was already stored.
	Idempotent bool
	// StoredSequence is the report_sequence now held for the operator.
	StoredSequence uint64
}

// Service accepts, stores and serves node inventory reports.
type Service struct {
	cfg   Config
	deps  Deps
	log   *slog.Logger
	now   func() time.Time
	nodes *flightCache[nodeLookup]
	// bindings keeps the service key bindings read for key_status.
	bindings *flightCache[bindingLookup]

	mu      sync.Mutex
	records map[string]*record // operator -> latest report
	// lastAccepted is when each operator's latest new report was accepted; it is rebuilt from the
	// stored receive times at startup.
	lastAccepted map[string]time.Time

	// pruneEvery is the pruning interval (pruneInterval; shorter in tests). stop cancels the
	// pruning loop and the pass it is running; done closes when the loop returned.
	pruneEvery time.Duration
	stop       context.CancelFunc
	done       chan struct{}
}

// record is one stored report; it is kept as JSON under chain id|operator in kv.NSNodeInventory.
type record struct {
	// Report is the canonical re-encoding (deterministic protobuf) of the accepted report.
	Report         []byte `json:"report"`
	Digest         []byte `json:"digest"`
	ReceivedUnixMs int64  `json:"received_unix_ms"`

	msg *nexusv1.NodeInventoryReportV1
}

// New builds a Service and loads the reports a previous run stored.
func New(cfg Config, deps Deps) (*Service, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if deps.Chain == nil || deps.Keys == nil || deps.Height == nil || deps.Store == nil {
		return nil, errors.New("node inventory: chain, service keys, height and store are required")
	}
	s := &Service{
		cfg: cfg, deps: deps, log: deps.Log, now: deps.Now,
		records: map[string]*record{}, lastAccepted: map[string]time.Time{}, pruneEvery: pruneInterval,
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.nodes = newFlightCache[nodeLookup](cfg.NodeCacheTTL, s.now)
	s.bindings = newFlightCache[bindingLookup](cfg.KeyStatusTTL, s.now)
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

// Report checks report against the contract and current chain state and stores it as the
// operator's latest report. An error acknowledges nothing and stores nothing.
func (s *Service) Report(ctx context.Context, report *nexusv1.NodeInventoryReportV1) (Ack, error) {
	if report == nil {
		return Ack{}, fmt.Errorf("%w: report is required", ErrMalformed)
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(report)
	if err != nil {
		return Ack{}, fmt.Errorf("%w: encode: %v", ErrMalformed, err)
	}
	if err := dispatch.ValidateNodeInventoryReport(raw, s.cfg.MaxValidityBlocks); err != nil {
		return Ack{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	msg := &nexusv1.NodeInventoryReportV1{}
	if err := proto.Unmarshal(raw, msg); err != nil {
		return Ack{}, fmt.Errorf("%w: decode: %v", ErrMalformed, err)
	}
	if msg.GetChainId() != s.cfg.ChainID {
		return Ack{}, fmt.Errorf("%w: report for chain %q, this Builder serves %q", ErrWrongChain, msg.GetChainId(), s.cfg.ChainID)
	}
	operator, nonce := msg.GetOperatorAddress(), msg.GetServiceAuthorizationNonce()
	node, err := s.node(ctx, operator)
	if err != nil {
		return Ack{}, err
	}
	// Only the operator's current ACTIVE service key counts, read from the chain: never a key the
	// caller presents, never a previous generation.
	publicKey, key, err := servicekey.Current(ctx, s.deps.Keys, s.cfg.AddressPrefix, servicekey.ParticipantCortex, operator)
	switch {
	case errors.Is(err, servicekey.ErrAuthority):
		return Ack{}, fmt.Errorf("%w: service key: %v", ErrUnavailable, err)
	case err != nil:
		return Ack{}, fmt.Errorf("%w: %s has no current ACTIVE service key: %v", ErrNonceMismatch, operator, err)
	}
	if nonce == key.AuthorizationNonce && nonce != node.ServiceAuthorizationNonce {
		// The node row may be cached from before a rotation the key read already sees.
		s.nodes.forget(operator)
		if node, err = s.node(ctx, operator); err != nil {
			return Ack{}, err
		}
	}
	if nonce != node.ServiceAuthorizationNonce || nonce != key.AuthorizationNonce {
		return Ack{}, fmt.Errorf("%w: service_authorization_nonce %d is not the current binding nonce %d",
			ErrNonceMismatch, nonce, key.AuthorizationNonce)
	}
	digest, err := dispatch.SigningDigest(reportMessage, raw)
	if err != nil {
		return Ack{}, fmt.Errorf("%w: signing digest: %v", ErrMalformed, err)
	}
	if !signer.VerifyDigestSig(publicKey, digest[:], msg.GetServiceSignature()) {
		return Ack{}, fmt.Errorf("%w: not signed by the current service key of %s", ErrBadSignature, operator)
	}
	tip, err := s.deps.Height.LatestHeight(ctx)
	if err != nil {
		return Ack{}, fmt.Errorf("%w: chain height: %v", ErrUnavailable, err)
	}
	if msg.GetIssuedHeight() > tip+MaxIssuedAheadBlocks {
		return Ack{}, fmt.Errorf("%w: issued_height %d is more than %d blocks above height %d",
			ErrHeightAhead, msg.GetIssuedHeight(), MaxIssuedAheadBlocks, tip)
	}
	if msg.GetExpiryHeight() <= tip {
		return Ack{}, fmt.Errorf("%w: expiry_height %d is not above height %d", ErrExpired, msg.GetExpiryHeight(), tip)
	}
	return s.admit(operator, msg, raw, digest)
}

// admit compares the report with the operator's stored one and stores it when it is newer and
// the operator's rate allows. The chain checks ran without the lock; this decision and the write
// are made under it, so of two reports arriving together only one can win.
func (s *Service) admit(operator string, msg *nexusv1.NodeInventoryReportV1, raw []byte, digest [32]byte) (Ack, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if held, ok := s.records[operator]; ok {
		stored := held.msg
		if string(held.Digest) == string(digest[:]) {
			return Ack{Digest: digest, Idempotent: true, StoredSequence: stored.GetReportSequence()}, nil
		}
		switch compareOrder(msg, stored) {
		case 0:
			return Ack{}, fmt.Errorf("%w: another report is stored with nonce %d and report_sequence %d",
				ErrConflict, stored.GetServiceAuthorizationNonce(), stored.GetReportSequence())
		case -1:
			return Ack{}, &StaleError{StoredSequence: stored.GetReportSequence(), detail: fmt.Sprintf(
				"a newer report is stored (nonce %d, report_sequence %d)", stored.GetServiceAuthorizationNonce(), stored.GetReportSequence())}
		}
	}
	now := s.now()
	if last, ok := s.lastAccepted[operator]; ok && now.Sub(last) < s.cfg.MinReportInterval {
		return Ack{}, fmt.Errorf("%w: one new report per %s per operator", ErrRateLimited, s.cfg.MinReportInterval)
	}
	r := &record{Report: raw, Digest: append([]byte(nil), digest[:]...), ReceivedUnixMs: now.UnixMilli(), msg: msg}
	value, err := json.Marshal(r)
	if err != nil {
		return Ack{}, fmt.Errorf("%w: encode record: %v", ErrUnavailable, err)
	}
	if err := s.deps.Store.Set(kv.NSNodeInventory, s.key(operator), value); err != nil {
		return Ack{}, fmt.Errorf("%w: store: %v", ErrUnavailable, err)
	}
	s.records[operator] = r
	s.lastAccepted[operator] = now
	// A cached binding may predate the key this report was just verified under.
	s.bindings.forget(operator)
	return Ack{Digest: digest, StoredSequence: msg.GetReportSequence()}, nil
}

// Stored counts the stored reports.
func (s *Service) Stored() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.records)
}

// compareOrder orders two reports of one operator by (service_authorization_nonce,
// report_sequence).
func compareOrder(a, b *nexusv1.NodeInventoryReportV1) int {
	switch {
	case a.GetServiceAuthorizationNonce() != b.GetServiceAuthorizationNonce():
		if a.GetServiceAuthorizationNonce() > b.GetServiceAuthorizationNonce() {
			return 1
		}
		return -1
	case a.GetReportSequence() > b.GetReportSequence():
		return 1
	case a.GetReportSequence() < b.GetReportSequence():
		return -1
	}
	return 0
}

// nodeLookup is a Cortex node row, or the chain's answer that there is none.
type nodeLookup struct {
	state chaincli.CortexNodeState
	found bool
}

// node reads operator's Cortex node row through a short cache, so reports naming registered
// operators with bad signatures cannot each cost a chain query.
func (s *Service) node(ctx context.Context, operator string) (chaincli.CortexNodeState, error) {
	got, err := s.nodes.load(ctx, operator, func(ctx context.Context) (nodeLookup, error) {
		state, err := s.deps.Chain.QueryCortexNode(ctx, operator)
		switch {
		case errors.Is(err, chaincli.ErrNotFound):
			return nodeLookup{}, nil
		case err != nil:
			return nodeLookup{}, err
		}
		return nodeLookup{state: state, found: true}, nil
	})
	switch {
	case err != nil:
		return chaincli.CortexNodeState{}, fmt.Errorf("%w: cortex node: %v", ErrUnavailable, err)
	case !got.found:
		return chaincli.CortexNodeState{}, fmt.Errorf("%w: %s is not a registered Cortex node", ErrUnknownOperator, operator)
	}
	return got.state, nil
}

// key is the store key of operator's report on this chain.
func (s *Service) key(operator string) string { return s.cfg.ChainID + "|" + operator }

// load restores this chain's stored reports and each operator's last accept time. A record of
// another chain (left by a chain this data directory served before) is deleted, and so is one that
// no longer decodes, validates or sits under its own key.
func (s *Service) load() error {
	prefix := s.cfg.ChainID + "|"
	var foreign, broken []string
	err := s.deps.Store.Scan(kv.NSNodeInventory, func(key string, value []byte) bool {
		if !strings.HasPrefix(key, prefix) {
			foreign = append(foreign, key)
			return true
		}
		r := &record{}
		msg := &nexusv1.NodeInventoryReportV1{}
		if json.Unmarshal(value, r) != nil || proto.Unmarshal(r.Report, msg) != nil ||
			dispatch.ValidateNodeInventoryReport(r.Report, MaxValidityBlocksLimit) != nil || s.key(msg.GetOperatorAddress()) != key {
			broken = append(broken, key)
			return true
		}
		if digest, err := dispatch.SigningDigest(reportMessage, r.Report); err != nil || string(digest[:]) != string(r.Digest) {
			broken = append(broken, key)
			return true
		}
		r.msg = msg
		s.records[msg.GetOperatorAddress()] = r
		s.lastAccepted[msg.GetOperatorAddress()] = time.UnixMilli(r.ReceivedUnixMs)
		return true
	})
	if err != nil {
		return fmt.Errorf("node inventory: load: %w", err)
	}
	if len(foreign) > 0 {
		s.log.Warn("node inventory: deleting stored reports of another chain", "chain_id", s.cfg.ChainID, "count", len(foreign))
	}
	for _, key := range foreign {
		if err := s.deps.Store.Delete(kv.NSNodeInventory, key); err != nil {
			return fmt.Errorf("node inventory: drop %s: %w", key, err)
		}
	}
	for _, key := range broken {
		s.log.Warn("node inventory: dropping an unreadable stored report", "key", key)
		if err := s.deps.Store.Delete(kv.NSNodeInventory, key); err != nil {
			return fmt.Errorf("node inventory: drop %s: %w", key, err)
		}
	}
	if len(s.records) > 0 {
		s.log.Info("node inventory: loaded stored reports", "count", len(s.records))
	}
	return nil
}
