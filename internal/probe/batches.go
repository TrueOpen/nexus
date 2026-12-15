package probe

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Conclusion is the audit conclusion of a probe as the chain reports it.
type Conclusion uint8

const (
	ConclusionPending Conclusion = iota
	ConclusionPass
	ConclusionGray
	ConclusionHardReject
	// ConclusionNoFault covers UNVERIFIED_TIMEOUT and every other close that
	// judges nothing: the probe neither passed nor failed.
	ConclusionNoFault
)

// Abnormal reports a conclusion that is revealed (C2 §6.3 第 4 条).
func (c Conclusion) Abnormal() bool { return c == ConclusionGray || c == ConclusionHardReject }

// Probe is one issued probe order as the Builder keeps it (never on chain
// unless revealed).
type Probe struct {
	ID          string
	TaskID      Hash32
	Leaf        CommittedLeaf
	IssueHeight uint64
	Conclusion  Conclusion
}

// RevealMsg is one MsgRevealProbeTask: the commitment only, never any prompt
// or output (N-10).
type RevealMsg struct {
	TaskID Hash32
	Kind   Kind
	RootID uint64
	Salt   Hash32
	Path   []Hash32
}

// DeclareMsg is one MsgDeclareProbeBatch.
type DeclareMsg struct {
	Worker        string
	ModelID       Hash32
	Kind          Kind
	BatchRef      uint64
	DeclaredTotal uint32
	LeafSetRoot   Hash32
}

// Settlement is what closes one gray review or gray watch batch: the reveals
// of its abnormal probes, then its declaration, in one transaction (the chain
// takes them in that order).
type Settlement struct {
	Reveals   []RevealMsg
	Declare   DeclareMsg
	NotBefore uint64
}

// BatchRules are the chain parameters a batch is closed by.
type BatchRules struct {
	ChainID string
	// Size is gray_probe_orders (20).
	Size uint32
	// SettlementPeriod is batch_settlement_period_blocks: a batch that ran
	// that long may be declared with fewer probes.
	SettlementPeriod uint64
	// WatchDelayMin/Max bound the random delay of a non-urgent gray watch
	// batch after it is complete (3,600..14,400 blocks).
	WatchDelayMin, WatchDelayMax uint64
}

// Batch is one gray review (BatchRef = review_id) or gray watch batch
// (BatchRef = batch_incident_id) of one Worker and model.
type Batch struct {
	Worker      string
	ModelID     Hash32
	Kind        Kind
	BatchRef    uint64
	StartHeight uint64
	Probes      []Probe
	// completedAt is the height the batch first became complete; the watch
	// delay counts from it.
	completedAt uint64
	delay       uint64
}

// ErrBatchOpen is returned while a batch cannot be settled yet.
var ErrBatchOpen = errors.New("probe batch: not ready")

// Settle decides whether the batch can be closed at height and builds its
// settlement. A batch closes when every one of its probes has a conclusion
// and it holds Size probes, or, after a whole settlement period, any number.
// Probes that ended without a judgment (ConclusionNoFault) are left out of
// the batch: they are not passes, so declaring them would overstate the
// forced passes the chain bounds the declaration by; a fresh probe takes
// their place.
func (b *Batch) Settle(rules BatchRules, height uint64, random io.Reader) (*Settlement, error) {
	if b.Kind != KindGrayReview && b.Kind != KindGrayWatch {
		return nil, fmt.Errorf("probe batch: kind %d is not declared in batches", b.Kind)
	}
	var counted []Probe
	for _, p := range b.Probes {
		switch p.Conclusion {
		case ConclusionPending:
			return nil, ErrBatchOpen
		case ConclusionNoFault:
			continue
		}
		counted = append(counted, p)
	}
	full := uint32(len(counted)) >= rules.Size
	expired := height >= b.StartHeight+rules.SettlementPeriod
	if len(counted) == 0 || (!full && !expired) {
		return nil, ErrBatchOpen
	}
	if full {
		counted = counted[:rules.Size]
	}
	if b.completedAt == 0 {
		b.completedAt = height
		if b.Kind == KindGrayWatch && rules.WatchDelayMax > rules.WatchDelayMin {
			b.delay = rules.WatchDelayMin + randomBelow(random, rules.WatchDelayMax-rules.WatchDelayMin+1)
		} else if b.Kind == KindGrayWatch {
			b.delay = rules.WatchDelayMin
		}
	}
	settlement := &Settlement{NotBefore: b.completedAt + b.delay}
	leaves := make([]Hash32, len(counted))
	for i, p := range counted {
		leaves[i] = p.Leaf.Leaf
		if p.Conclusion.Abnormal() {
			settlement.Reveals = append(settlement.Reveals, RevealMsg{
				TaskID: p.TaskID, Kind: b.Kind, RootID: p.Leaf.RootID, Salt: p.Leaf.Input.Salt, Path: p.Leaf.Path,
			})
		}
	}
	setRoot, err := BatchSetRoot(rules.ChainID, b.Worker, b.ModelID, b.Kind, b.BatchRef, leaves)
	if err != nil {
		return nil, err
	}
	settlement.Declare = DeclareMsg{
		Worker: b.Worker, ModelID: b.ModelID, Kind: b.Kind, BatchRef: b.BatchRef,
		DeclaredTotal: uint32(len(counted)), LeafSetRoot: setRoot,
	}
	if height < settlement.NotBefore {
		return settlement, ErrBatchOpen
	}
	return settlement, nil
}

// EscalationReveal is the reveal of an escalation probe: only a HARD_REJECT
// is revealed (it is what confirms a cheat); a pass or a GRAY is not.
func EscalationReveal(p Probe) (RevealMsg, bool) {
	if p.Conclusion != ConclusionHardReject {
		return RevealMsg{}, false
	}
	return RevealMsg{TaskID: p.TaskID, Kind: KindEscalation, RootID: p.Leaf.RootID, Salt: p.Leaf.Input.Salt, Path: p.Leaf.Path}, true
}

// RoutineReveal never reveals: routine probes are off-chain quality checks
// (C5 §3.1 第 2 条); a HARD_REJECT opens the escalation on chain by itself.
func RoutineReveal(Probe) (RevealMsg, bool) { return RevealMsg{}, false }

func randomBelow(random io.Reader, n uint64) uint64 {
	if n <= 1 {
		return 0
	}
	if random == nil {
		random = rand.Reader
	}
	limit := ^uint64(0) - (^uint64(0) % n)
	var buf [8]byte
	for {
		if _, err := io.ReadFull(random, buf[:]); err != nil {
			return 0
		}
		if v := binary.BigEndian.Uint64(buf[:]); v < limit {
			return v % n
		}
	}
}
