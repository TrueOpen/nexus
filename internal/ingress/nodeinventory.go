package ingress

import (
	"context"
	"errors"
	"time"

	"connectrpc.com/connect"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/nexus/v1/nexusv1connect"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/hash32text"
	"github.com/TrueOpen/nexus/internal/nodeinventory"
)

// NodeInventory stores and serves the node inventory reports (nodeinventory.Service).
type NodeInventory interface {
	Report(ctx context.Context, report *nexusv1.NodeInventoryReportV1) (nodeinventory.Ack, error)
	List(ctx context.Context, pageSize uint32, pageToken string, includeExpired bool) (*nexusv1.ListNodeInventoriesResponse, error)
	Get(ctx context.Context, operator string) (*nexusv1.GetNodeInventoryResponse, error)
}

// NodeInventoryLimits are the request rates of the node inventory RPCs: Report per source
// address, the public reads per source address and over all sources together.
type NodeInventoryLimits struct {
	Report, Read, ReadGlobal config.RateLimitConfig
}

// nodeInventoryAPI is the node inventory with its request limiters.
type nodeInventoryAPI struct {
	inv                      NodeInventory
	report, read, readGlobal *addressLimiter
}

// WithNodeInventory serves ReportNodeInventory, ListNodeInventories and GetNodeInventory from
// inv. The two reads are public: they pass without an API key and outside the IP allowlist.
func WithNodeInventory(inv NodeInventory, limits NodeInventoryLimits) Option {
	return func(s *Server) {
		limiter := func(rate config.RateLimitConfig) *addressLimiter {
			return newAddressLimiter(float64(rate.PerSecond), float64(rate.Burst), time.Now)
		}
		s.nodeInventory = &nodeInventoryAPI{
			inv: inv, report: limiter(limits.Report), read: limiter(limits.Read), readGlobal: limiter(limits.ReadGlobal),
		}
	}
}

func withNodeInventory(api *nodeInventoryAPI) serviceOption {
	return func(s *service) { s.nodeInventory = api }
}

// isPublicProcedure reports whether procedure is served to anyone: no API key, no IP allowlist.
// Its handler applies its own per-client and global rate limits.
func isPublicProcedure(procedure string) bool {
	switch procedure {
	case nexusv1connect.IngressAPIListNodeInventoriesProcedure, nexusv1connect.IngressAPIGetNodeInventoryProcedure:
		return true
	default:
		return false
	}
}

var errNodeInventoryOff = errors.New("node inventory reports are not served by this Builder")

// ReportNodeInventory stores a Cortex-signed node inventory report. The report's own service
// signature authenticates it; acceptance stores display data and is not proof that the hardware
// exists. Every refusal is an error and stores nothing.
func (s *service) ReportNodeInventory(
	ctx context.Context, req *connect.Request[nexusv1.ReportNodeInventoryRequest],
) (*connect.Response[nexusv1.ReportNodeInventoryResponse], error) {
	api := s.nodeInventory
	if api == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errNodeInventoryOff)
	}
	// Every report costs chain reads before its signature is checked: limit them per source.
	if !api.report.allow(peerHost(req.Peer().Addr)) {
		return nil, connect.NewError(connect.CodeResourceExhausted,
			errors.New(nodeinventory.ErrRateLimited.Error()+": too many reports from this address"))
	}
	ack, err := api.inv.Report(ctx, req.Msg.GetReport())
	if err != nil {
		return nil, mapNodeInventoryErr(err)
	}
	return connect.NewResponse(&nexusv1.ReportNodeInventoryResponse{
		Accepted: true, Idempotent: ack.Idempotent, ReportDigest: hash32text.Encode(ack.Digest[:]), StoredSequence: ack.StoredSequence,
	}), nil
}

// ListNodeInventories pages the stored reports. Public and rate limited.
func (s *service) ListNodeInventories(
	ctx context.Context, req *connect.Request[nexusv1.ListNodeInventoriesRequest],
) (*connect.Response[nexusv1.ListNodeInventoriesResponse], error) {
	if err := s.allowNodeInventoryRead(req.Peer().Addr); err != nil {
		return nil, err
	}
	resp, err := s.nodeInventory.inv.List(ctx, req.Msg.GetPageSize(), req.Msg.GetPageToken(), req.Msg.GetIncludeExpired())
	if err != nil {
		return nil, mapNodeInventoryErr(err)
	}
	return connect.NewResponse(resp), nil
}

// GetNodeInventory returns one operator's stored report. Public and rate limited.
func (s *service) GetNodeInventory(
	ctx context.Context, req *connect.Request[nexusv1.GetNodeInventoryRequest],
) (*connect.Response[nexusv1.GetNodeInventoryResponse], error) {
	if err := s.allowNodeInventoryRead(req.Peer().Addr); err != nil {
		return nil, err
	}
	resp, err := s.nodeInventory.inv.Get(ctx, req.Msg.GetOperatorAddress())
	if err != nil {
		return nil, mapNodeInventoryErr(err)
	}
	return connect.NewResponse(resp), nil
}

// allowNodeInventoryRead applies the read limits: per source address, then over all sources.
func (s *service) allowNodeInventoryRead(peer string) error {
	api := s.nodeInventory
	if api == nil {
		return connect.NewError(connect.CodeUnimplemented, errNodeInventoryOff)
	}
	if !api.read.allow(peerHost(peer)) || !api.readGlobal.allow("") {
		return connect.NewError(connect.CodeResourceExhausted, errors.New("NEXUS_INVENTORY_READ_RATE_LIMITED: too many node inventory reads"))
	}
	return nil
}

// mapNodeInventoryErr answers a node inventory refusal with its fixed code; the message starts with
// the reason code. A stale report carries the stored report_sequence in a
// ReportNodeInventoryResponse detail.
func mapNodeInventoryErr(err error) error {
	switch {
	case errors.Is(err, nodeinventory.ErrMalformed), errors.Is(err, nodeinventory.ErrWrongChain),
		errors.Is(err, nodeinventory.ErrConflict):
		return connect.NewError(connect.CodeInvalidArgument, err)
	case errors.Is(err, nodeinventory.ErrStale):
		ce := connect.NewError(connect.CodeFailedPrecondition, err)
		var stale *nodeinventory.StaleError
		if errors.As(err, &stale) {
			if d, detailErr := connect.NewErrorDetail(&nexusv1.ReportNodeInventoryResponse{StoredSequence: stale.StoredSequence}); detailErr == nil {
				ce.AddDetail(d)
			}
		}
		return ce
	case errors.Is(err, nodeinventory.ErrUnknownOperator), errors.Is(err, nodeinventory.ErrNonceMismatch),
		errors.Is(err, nodeinventory.ErrHeightAhead), errors.Is(err, nodeinventory.ErrExpired):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, nodeinventory.ErrBadSignature):
		return connect.NewError(connect.CodePermissionDenied, err)
	case errors.Is(err, nodeinventory.ErrRateLimited):
		return connect.NewError(connect.CodeResourceExhausted, err)
	case errors.Is(err, nodeinventory.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, nodeinventory.ErrUnavailable):
		return connect.NewError(connect.CodeUnavailable, err)
	default:
		return connect.NewError(connect.CodeInternal, err)
	}
}
