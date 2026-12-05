package chaincli

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"connectrpc.com/connect"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
)

// ErrPerformanceUnsupported is returned when the connected node does not serve the performance
// counter / penalty queries yet.
var ErrPerformanceUnsupported = errors.New("hub.v1 performance queries are not served by this chain")

// PerformanceCounter is one node's stored performance counter row together with the chain's
// current counting day at the query height.
type PerformanceCounter struct {
	Counter    *hubv1.PerformanceCounterState
	CurrentDay uint64
}

// SevenDayRejects sums the dispatched and rejected counts across slots within the recent 7-day
// window [CurrentDay-6, CurrentDay] (filtering out stale ring-buffer slots).
func (p PerformanceCounter) SevenDayRejects() (dispatched, rejected uint64) {
	if p.Counter == nil {
		return 0, 0
	}
	var minDay uint64
	if p.CurrentDay >= 6 {
		minDay = p.CurrentDay - 6
	}
	for _, slot := range p.Counter.GetDays() {
		day := slot.GetDay()
		if day < minDay || day > p.CurrentDay {
			continue
		}
		// Uninitialized empty slots have day=0 and zero counters; adding zeros is a no-op.
		dispatched += uint64(slot.GetDispatched())
		rejected += uint64(slot.GetRejected())
	}
	return dispatched, rejected
}

// PenaltyInfo is a node's per-duty penalty states and effective penalty factors (1,000,000 when
// no penalty applies).
type PenaltyInfo struct {
	States                   []*hubv1.PenaltyState
	WorkerPenaltyFactorPPM   uint32
	VerifierPenaltyFactorPPM uint32
}

// LiabilityParams holds the Hub parameters needed for pre-dispatch liability filtering and
// weight-rule-2 gating.
type LiabilityParams struct {
	MinTaskLiability              uint64
	TaskLiabilityOrderCoverageBps uint32
	UnstakedInflightCap           uint32
	WeightRuleVersion             uint32
	StakelessAdmission            bool
}

// PerformanceReader is implemented by clients that can query performance counters, bucket IDs and
// penalty states.
type PerformanceReader interface {
	QueryPerformanceCounter(ctx context.Context, operator string, bucketID []byte, duty sharedv1.Duty) (PerformanceCounter, error)
	QueryPerformanceBucketID(ctx context.Context, modelID []byte, profileVersion uint32) ([32]byte, uint32, error)
	QueryPenaltyState(ctx context.Context, operator string) (PenaltyInfo, error)
}

// LiabilityParamsReader is implemented by clients that can read Hub liability and dispatch-weight
// parameters.
type LiabilityParamsReader interface {
	QueryLiabilityParams(ctx context.Context) (LiabilityParams, error)
}

// QueryPerformanceCounter reads hub.v1.Query/PerformanceCounter for one (operator, bucket, duty).
func (c *client) QueryPerformanceCounter(ctx context.Context, operator string, bucketID []byte, duty sharedv1.Duty) (PerformanceCounter, error) {
	if operator == "" || strings.TrimSpace(operator) != operator {
		return PerformanceCounter{}, fmt.Errorf("query performance counter: operator is empty or padded")
	}
	if err := checkHash32("bucket_id", bucketID); err != nil {
		return PerformanceCounter{}, fmt.Errorf("query performance counter: %w", err)
	}
	resp, err := c.hubQuery.PerformanceCounter(ctx, connect.NewRequest(&hubv1.QueryPerformanceCounterRequest{
		OperatorAddress: operator, BucketId: bucketID, Duty: duty,
	}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeUnimplemented {
			return PerformanceCounter{}, ErrPerformanceUnsupported
		}
		return PerformanceCounter{}, applicationQueryError("performance counter", err)
	}
	return PerformanceCounter{Counter: resp.Msg.GetCounter(), CurrentDay: resp.Msg.GetCurrentDay()}, nil
}

// QueryPerformanceBucketID reads hub.v1.Query/PerformanceBucketID for one (model_id, profile_version).
func (c *client) QueryPerformanceBucketID(ctx context.Context, modelID []byte, profileVersion uint32) ([32]byte, uint32, error) {
	if err := checkHash32("model_id", modelID); err != nil {
		return [32]byte{}, 0, fmt.Errorf("query performance bucket id: %w", err)
	}
	if profileVersion == 0 {
		return [32]byte{}, 0, fmt.Errorf("query performance bucket id: profile_version must be positive")
	}
	resp, err := c.hubQuery.PerformanceBucketID(ctx, connect.NewRequest(&hubv1.QueryPerformanceBucketIDRequest{
		ModelId: modelID, ProfileVersion: profileVersion,
	}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeUnimplemented {
			return [32]byte{}, 0, ErrPerformanceUnsupported
		}
		return [32]byte{}, 0, applicationQueryError("performance bucket id", err)
	}
	id, err := hash32Array("bucket_id", resp.Msg.GetBucketId())
	if err != nil {
		return [32]byte{}, 0, fmt.Errorf("query performance bucket id: %w", err)
	}
	return id, resp.Msg.GetVerificationMode(), nil
}

// QueryPenaltyState reads hub.v1.Query/PenaltyState for one operator.
func (c *client) QueryPenaltyState(ctx context.Context, operator string) (PenaltyInfo, error) {
	if operator == "" || strings.TrimSpace(operator) != operator {
		return PenaltyInfo{}, fmt.Errorf("query penalty state: operator is empty or padded")
	}
	resp, err := c.hubQuery.PenaltyState(ctx, connect.NewRequest(&hubv1.QueryPenaltyStateRequest{OperatorAddress: operator}))
	if err != nil {
		if connect.CodeOf(err) == connect.CodeUnimplemented {
			return PenaltyInfo{}, ErrPerformanceUnsupported
		}
		return PenaltyInfo{}, applicationQueryError("penalty state", err)
	}
	m := resp.Msg
	return PenaltyInfo{
		States:                   m.GetStates(),
		WorkerPenaltyFactorPPM:   m.GetWorkerPenaltyFactorPpm(),
		VerifierPenaltyFactorPPM: m.GetVerifierPenaltyFactorPpm(),
	}, nil
}

// QueryLiabilityParams reads the service liability and dispatch-weight parameters from Hub params.
func (c *client) QueryLiabilityParams(ctx context.Context) (LiabilityParams, error) {
	resp, err := c.hubQuery.Params(ctx, connect.NewRequest(&hubv1.QueryHubParamsRequest{}))
	if err != nil {
		return LiabilityParams{}, applicationQueryError("hub params", err)
	}
	p := resp.Msg.GetParams()
	svc := p.GetService()
	dw := p.GetDispatchWeight()
	var minLiability uint64
	if raw := svc.GetMinTaskLiability().GetAtomicUnits(); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			return LiabilityParams{}, fmt.Errorf("hub params min_task_liability %q: %w", raw, err)
		}
		minLiability = v
	}
	return LiabilityParams{
		MinTaskLiability:              minLiability,
		TaskLiabilityOrderCoverageBps: svc.GetTaskLiabilityOrderCoverageBps(),
		UnstakedInflightCap:           dw.GetUnstakedInflightCap(),
		WeightRuleVersion:             dw.GetWeightRuleVersion(),
		StakelessAdmission:            dw.GetStakelessAdmission(),
	}, nil
}

func (c *stubClient) QueryPerformanceCounter(context.Context, string, []byte, sharedv1.Duty) (PerformanceCounter, error) {
	return PerformanceCounter{}, ErrPerformanceUnsupported
}

func (c *stubClient) QueryPerformanceBucketID(context.Context, []byte, uint32) ([32]byte, uint32, error) {
	return [32]byte{}, 0, ErrPerformanceUnsupported
}

func (c *stubClient) QueryPenaltyState(context.Context, string) (PenaltyInfo, error) {
	return PenaltyInfo{}, ErrPerformanceUnsupported
}

func (c *stubClient) QueryLiabilityParams(context.Context) (LiabilityParams, error) {
	return LiabilityParams{WeightRuleVersion: 1}, nil
}
