// Package dispatchdraw computes the deterministic Worker dispatch order of an order.
//
// The order's randomness is a Builder VRF proof over (chain, epoch, epoch seed, session, order
// sequence); the epoch is the one containing the order's signed earliest_submit_height, so
// nothing the Builder chooses enters it. The randomness draws the whole eligible pool of the
// order's profile, frozen at the epoch's start, without replacement and with the chain's frozen
// candidate weights. Availability rosters built from the latest signed handraise root only filter
// that order; session stickiness may move the previous recorded winner to the front, decided once
// from the first round's roster.
//
// The package reads the chain only through small interfaces and keeps no dispatch state: the
// dispatcher persists the order, its cursor and the rosters.
package dispatchdraw

import (
	"context"
	"errors"
	"fmt"
)

// ErrDispatchNotReady is the status code of an order whose epoch cannot dispatch yet: epoch 0, an
// epoch whose start beacon is not committed or not verified yet, or whose candidate pool snapshot
// is not effective yet. It is retryable: the user waits and sends the order to the same Builder
// again; it is never NO_CAPACITY, which sends the user to another Builder.
var ErrDispatchNotReady = errors.New("NEXUS_INGRESS_DISPATCH_NOT_READY")

// NotReadyError is an ErrDispatchNotReady answer for one epoch. DispatchableHeight, when known
// (non-zero), is the chain height from which the order can dispatch: OpenTask answers it as the
// OpenTaskResponse detail's dispatch_available_height, and the message ends with
// "dispatchable_height=<n>" as well.
type NotReadyError struct {
	Epoch              uint64
	DispatchableHeight uint64
	Reason             string
}

func (e *NotReadyError) Error() string {
	msg := fmt.Sprintf("%v: epoch %d: %s", ErrDispatchNotReady, e.Epoch, e.Reason)
	if e.DispatchableHeight != 0 {
		msg += fmt.Sprintf("; dispatchable_height=%d", e.DispatchableHeight)
	}
	return msg
}

func (e *NotReadyError) Unwrap() error { return ErrDispatchNotReady }

// Epoch is the randomness and weight context of every order whose earliest_submit_height falls
// in one epoch.
type Epoch struct {
	// Number is the ticket's vrf_epoch: the epoch containing earliest_submit_height.
	Number uint64
	// ReferenceHeight is the first height of the epoch; weights and eligibility are frozen there.
	ReferenceHeight uint64
	// Seed is epoch_seed: the verified beacon randomness at ReferenceHeight.
	Seed [32]byte
	// SnapshotID is the epoch's ACTIVE candidate pool snapshot (candidate_pool_snapshot_id).
	SnapshotID [32]byte
	// WeightRuleVersion is the snapshot header's frozen weight rule (1 = legacy, 2 = v2 formula;
	// 0 in legacy callers/tests is treated as 1).
	WeightRuleVersion uint32
	// StakelessAdmission is the snapshot header's frozen stakeless-admission switch.
	StakelessAdmission bool
	// ScoreFloorPPM, WorkerStakeWeightPPM and WorkerPerformanceWeightPPM are the snapshot header's
	// frozen Worker scoring parameters (used by weight rule 2).
	ScoreFloorPPM              uint32
	WorkerStakeWeightPPM       uint32
	WorkerPerformanceWeightPPM uint32
}

// EffectiveWeightRule returns WeightRuleVersion, treating 0 as 1.
func (e Epoch) EffectiveWeightRule() uint32 {
	if e.WeightRuleVersion == 0 {
		return 1
	}
	return e.WeightRuleVersion
}

// EpochSource resolves the epoch of an order from the chain.
type EpochSource interface {
	// EpochOf returns the epoch containing an order's signed earliest_submit_height; an epoch that
	// cannot dispatch yet fails with a *NotReadyError.
	EpochOf(ctx context.Context, earliestSubmitHeight uint64) (Epoch, error)
	// StartHeight returns the first height of epoch.
	StartHeight(ctx context.Context, epoch uint64) (uint64, error)
}
