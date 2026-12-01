package nodeinventory

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/handraise"
	"github.com/TrueOpen/nexus/internal/hash32text"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

const (
	// DefaultPageSize is the page size of a List that asks for none.
	DefaultPageSize = 100
	// MaxPageSize is the largest page a List may ask for.
	MaxPageSize = 500
)

// StreamView is this Builder's dispatch stream state (dispatchstream.Hub implements it).
type StreamView interface {
	ConnectedSince(operator string) (time.Time, bool)
}

// HandraiseView is this Builder's record of standing handraises (handraise.Registry implements
// it). It exists only when this Builder runs direct dispatch.
type HandraiseView interface {
	LastStanding(operator string) (handraise.LastStanding, bool)
}

// bindingLookup is an operator's current service key binding as key_status reads it; found is
// false when the chain holds no usable binding.
type bindingLookup struct {
	nonce  uint64
	status string
	found  bool
}

// List returns one page of the stored reports in operator address order, skipping expired ones
// unless includeExpired. pageToken is the next_page_token of the previous page.
func (s *Service) List(ctx context.Context, pageSize uint32, pageToken string, includeExpired bool) (*nexusv1.ListNodeInventoriesResponse, error) {
	switch {
	case pageSize == 0:
		pageSize = DefaultPageSize
	case pageSize > MaxPageSize:
		return nil, fmt.Errorf("%w: page_size %d is above %d", ErrMalformed, pageSize, MaxPageSize)
	}
	var after string
	if pageToken != "" {
		raw, err := base64.RawURLEncoding.DecodeString(pageToken)
		if err != nil || len(raw) == 0 {
			return nil, fmt.Errorf("%w: page_token", ErrMalformed)
		}
		after = string(raw)
	}
	tip, err := s.deps.Height.LatestHeight(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: chain height: %v", ErrUnavailable, err)
	}

	s.mu.Lock()
	operators := make([]string, 0, len(s.records))
	for operator, r := range s.records {
		if operator > after && (includeExpired || r.msg.GetExpiryHeight() > tip) {
			operators = append(operators, operator)
		}
	}
	sort.Strings(operators)
	more := len(operators) > int(pageSize)
	if more {
		operators = operators[:pageSize]
	}
	page := make([]*record, len(operators))
	for i, operator := range operators {
		page[i] = s.records[operator]
	}
	s.mu.Unlock()

	resp := &nexusv1.ListNodeInventoriesResponse{BuilderHeight: tip}
	budget := s.cfg.MaxChainQueriesPerRead
	for _, r := range page {
		resp.Entries = append(resp.Entries, s.entry(ctx, r, &budget))
	}
	if more {
		resp.NextPageToken = base64.RawURLEncoding.EncodeToString([]byte(operators[len(operators)-1]))
	}
	return resp, nil
}

// Get returns operator's stored report, expired or not.
func (s *Service) Get(ctx context.Context, operator string) (*nexusv1.GetNodeInventoryResponse, error) {
	if _, err := dispatch.AddressBytes(operator); err != nil {
		return nil, fmt.Errorf("%w: operator_address: %v", ErrMalformed, err)
	}
	s.mu.Lock()
	r, ok := s.records[operator]
	s.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: no report stored for %s", ErrNotFound, operator)
	}
	tip, err := s.deps.Height.LatestHeight(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: chain height: %v", ErrUnavailable, err)
	}
	budget := s.cfg.MaxChainQueriesPerRead
	return &nexusv1.GetNodeInventoryResponse{Entry: s.entry(ctx, r, &budget), BuilderHeight: tip}, nil
}

// entry is r with its key status and this Builder's view of the node. budget is how many chain
// reads the request may still make.
func (s *Service) entry(ctx context.Context, r *record, budget *int) *nexusv1.NodeInventoryEntryV1 {
	operator := r.msg.GetOperatorAddress()
	return &nexusv1.NodeInventoryEntryV1{
		Report:         proto.Clone(r.msg).(*nexusv1.NodeInventoryReportV1),
		ReportDigest:   hash32text.Encode(r.Digest),
		ReceivedUnixMs: uint64(r.ReceivedUnixMs),
		KeyStatus:      s.keyStatus(ctx, operator, r.msg.GetServiceAuthorizationNonce(), budget),
		BuilderView:    s.builderView(operator),
	}
}

// keyStatus reads the report's signing key against the operator's current binding. Bindings are
// cached for KeyStatusTTL and read once for concurrent requests; a request reads at most its
// budget of them, and every entry beyond it, or whose read fails, is UNSPECIFIED rather than
// failing the whole answer.
func (s *Service) keyStatus(ctx context.Context, operator string, nonce uint64, budget *int) nexusv1.NodeInventoryKeyStatus {
	b, ok := s.bindings.get(operator)
	if !ok {
		if *budget <= 0 {
			return nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_UNSPECIFIED
		}
		*budget--
		var err error
		b, err = s.bindings.load(ctx, operator, func(ctx context.Context) (bindingLookup, error) {
			_, state, err := servicekey.Binding(ctx, s.deps.Keys, s.cfg.AddressPrefix, servicekey.ParticipantCortex, operator)
			switch {
			case errors.Is(err, servicekey.ErrAuthority):
				return bindingLookup{}, err
			case err != nil:
				return bindingLookup{}, nil
			}
			return bindingLookup{nonce: state.AuthorizationNonce, status: state.Status, found: true}, nil
		})
		if err != nil {
			return nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_UNSPECIFIED
		}
	}
	switch {
	case !b.found || nonce > b.nonce:
		return nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_UNSPECIFIED
	case nonce < b.nonce:
		return nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_STALE_NONCE
	case b.status == servicekey.StatusRevoked:
		return nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_REVOKED
	case b.status == servicekey.StatusActive:
		return nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_CURRENT
	}
	return nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_UNSPECIFIED
}

// ObserveEvent drops the cached Cortex node rows and key_status bindings a chain event made stale:
// a service key rotation, a registered rotation or a revocation drops its operator's, or every
// operator's when the event names none. It runs after the shared service key cache saw the event,
// so the reads that follow see the new binding.
func (s *Service) ObserveEvent(ev chaincli.ChainEvent) {
	operator, ok := servicekey.KeyEventOperator(ev)
	switch {
	case !ok:
	case operator == "":
		s.bindings.forgetAll()
		s.nodes.forgetAll()
	default:
		s.bindings.forget(operator)
		s.nodes.forget(operator)
	}
}

// builderView is this Builder's own, unsigned observation of operator's node.
func (s *Service) builderView(operator string) *nexusv1.BuilderNodeViewV1 {
	view := &nexusv1.BuilderNodeViewV1{}
	if s.deps.Streams != nil {
		if since, ok := s.deps.Streams.ConnectedSince(operator); ok {
			view.StreamConnected, view.StreamConnectedSinceUnixMs = true, unixMs(since)
		}
	}
	if s.deps.Handraises != nil {
		if last, ok := s.deps.Handraises.LastStanding(operator); ok {
			view.LastStandingHandraiseUnixMs = unixMs(last.ReceivedAt)
			view.LastHandraiseProfiles = append([]*taskv1.DispatchProfileV1(nil), last.Profiles...)
			view.LastFreeSlotCount = last.FreeSlotCount
		}
	}
	return view
}

func unixMs(t time.Time) uint64 {
	if ms := t.UnixMilli(); ms > 0 {
		return uint64(ms)
	}
	return 0
}
