package auditmat

import (
	"bytes"
	"context"
	"slices"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// ChainPanel answers the panel questions from the chain's V1 audit material
// view (V1AuditMaterialViewV1.panel and reference_verifiers, C3):
//
//   - MayDownload: the caller is a current seat occupant of the task's panel
//     (a primary, or an activated substitute that took a seat), or, while the
//     reference stage is open, an active reference Verifier of the panel's
//     model and environment class. The verify round is not consulted: the
//     panel names who may read the locked material now.
//   - InReferenceStage: panel.awaiting_reference_arb.
//
// No panel, a panel of another task, or a failed query denies the download
// and reports the reference stage as open, so that uncertainty never leads
// to a ruling against the Worker.
type ChainPanel struct {
	Chain Chain
}

func (p ChainPanel) panel(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, *taskv1.V1PanelAssignmentState) {
	view, err := p.Chain.AuditMaterial(ctx, taskID)
	if err != nil || view == nil {
		return nil, nil
	}
	panel := view.GetPanel()
	if panel == nil || !bytes.Equal(panel.GetTaskId(), taskID) {
		return view, nil
	}
	return view, panel
}

// MayDownload implements PanelView.
func (p ChainPanel) MayDownload(ctx context.Context, taskID []byte, verifier string, _ uint32) (bool, error) {
	if verifier == "" {
		return false, nil
	}
	view, panel := p.panel(ctx, taskID)
	if panel == nil {
		return false, nil
	}
	if slices.Contains(panel.GetSeatOccupants(), verifier) {
		return true, nil
	}
	return panel.GetAwaitingReferenceArb() && slices.Contains(view.GetReferenceVerifiers(), verifier), nil
}

// InReferenceStage implements PanelView.
func (p ChainPanel) InReferenceStage(ctx context.Context, taskID []byte) (bool, error) {
	_, panel := p.panel(ctx, taskID)
	if panel == nil {
		return true, nil
	}
	return panel.GetAwaitingReferenceArb(), nil
}
