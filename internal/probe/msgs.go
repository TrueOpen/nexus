package probe

import (
	"google.golang.org/protobuf/types/known/anypb"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
)

// The task.v1 messages the probe flow sends, built from the mirror of the
// pinned wire. Broadcasting them (chaincli.BuildSignedTx with the Builder's
// service account) is the caller's.

const (
	typeCommitRoot  = "/task.v1.MsgCommitProbeBatchRoot"
	typeReveal      = "/task.v1.MsgRevealProbeTask"
	typeDeclare     = "/task.v1.MsgDeclareProbeBatch"
	typeReportRefus = "/task.v1.MsgReportProbeRefusal"
)

// CommitRootMsg is the MsgCommitProbeBatchRoot of one root.
func CommitRootMsg(c *RootCommit, submitter string) *taskv1.MsgCommitProbeBatchRoot {
	return &taskv1.MsgCommitProbeBatchRoot{SlotHeight: c.Slot, CommitmentRoot: append([]byte(nil), c.Root[:]...), SubmitterAddress: submitter}
}

func paths(path []Hash32) [][]byte {
	out := make([][]byte, len(path))
	for i, node := range path {
		out[i] = append([]byte(nil), node[:]...)
	}
	return out
}

// RevealProbeMsg is the MsgRevealProbeTask of one abnormal probe.
func RevealProbeMsg(r RevealMsg, submitter string) *taskv1.MsgRevealProbeTask {
	return &taskv1.MsgRevealProbeTask{
		TaskId: append([]byte(nil), r.TaskID[:]...), ProbeKind: taskv1.ProbeKindV1(r.Kind), RootId: r.RootID,
		Salt: append([]byte(nil), r.Salt[:]...), MerkleProof: paths(r.Path), SubmitterAddress: submitter,
	}
}

// DeclareBatchMsg is the MsgDeclareProbeBatch of one batch.
func DeclareBatchMsg(d DeclareMsg, submitter string) *taskv1.MsgDeclareProbeBatch {
	return &taskv1.MsgDeclareProbeBatch{
		Worker: d.Worker, ModelId: append([]byte(nil), d.ModelID[:]...), ProbeKind: taskv1.ProbeKindV1(d.Kind),
		BatchRef: d.BatchRef, DeclaredTotal: d.DeclaredTotal, LeafSetRoot: append([]byte(nil), d.LeafSetRoot[:]...), SubmitterAddress: submitter,
	}
}

// SettlementMsgs packs a settlement for one transaction: every reveal first,
// then the declaration, the order the Task Keeper needs.
func SettlementMsgs(s *Settlement, submitter string) ([]*anypb.Any, error) {
	out := make([]*anypb.Any, 0, len(s.Reveals)+1)
	for _, r := range s.Reveals {
		packed, err := chaincli.PackAny(typeReveal, RevealProbeMsg(r, submitter))
		if err != nil {
			return nil, err
		}
		out = append(out, packed)
	}
	packed, err := chaincli.PackAny(typeDeclare, DeclareBatchMsg(s.Declare, submitter))
	if err != nil {
		return nil, err
	}
	return append(out, packed), nil
}

// RefusalReport is everything a refusal report carries, all of it signed by
// someone else (the user or session key, the Builder, the Worker) and relayed
// verbatim.
type RefusalReport struct {
	Handraise *taskv1.StandingHandraiseV1
	Ticket    *taskv1.DispatchTicketV1
	Reject    *taskv1.DispatchRejectV1
	Order     *taskv1.SignedOrderV2
	BoundRoot *taskv1.SignedHandraiseRootV1
	Leaf      CommittedLeaf
}

// ReportRefusalMsg is the MsgReportProbeRefusal of one reject that passed
// JudgeReject.
func ReportRefusalMsg(r RefusalReport, submitter string) *taskv1.MsgReportProbeRefusal {
	return &taskv1.MsgReportProbeRefusal{
		StandingHandraise: r.Handraise, ProbeTicket: r.Ticket, RootId: r.Leaf.RootID, ProbeKind: taskv1.ProbeKindV1(r.Leaf.Input.Kind),
		Salt: append([]byte(nil), r.Leaf.Input.Salt[:]...), MerkleProof: paths(r.Leaf.Path), WorkerReject: r.Reject,
		SignedProbeOrder: r.Order, BoundHandraiseRoot: r.BoundRoot, SubmitterAddress: submitter,
	}
}
