package probe

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
)

// MaxCadenceBlocks is the longest root cadence the chain accepts while V1 is
// on (VerificationParamsV1.probe_root_cadence_blocks, 1..5).
const MaxCadenceBlocks = 5

// PendingLeaf is a probe that waits for the next root.
type PendingLeaf struct {
	ProbeID string
	Input   LeafInput
	Leaf    Hash32
}

// CommittedLeaf is a probe whose leaf is under a root on chain: its order may
// be issued at any height in [CommittedHeight, ValidUntilHeight].
type CommittedLeaf struct {
	ProbeID          string
	Input            LeafInput
	Leaf             Hash32
	RootID           uint64
	Path             []Hash32
	CommittedHeight  uint64
	ValidUntilHeight uint64
}

// RootCommit is one MsgCommitProbeBatchRoot to send: the root of the leaves
// or, with none, a blinded empty root.
type RootCommit struct {
	Slot   uint64
	Root   Hash32
	Empty  bool
	leaves []PendingLeaf
	tree   *Tree
}

// Leaves reports how many probes the commit carries.
func (c *RootCommit) Leaves() int { return len(c.leaves) }

// RootScheduler keeps the constant root cadence: every cadence blocks it
// emits exactly one root, whether or not a probe waits, so the root stream
// says nothing about the probes (N-9, 裁定 3). Probe leaves wait in the
// scheduler until the next root; a leaf can be issued only once its root is
// on chain.
type RootScheduler struct {
	chainID  string
	cadence  uint64
	maxLeafs int
	random   io.Reader

	mu       sync.Mutex
	pending  []PendingLeaf
	inFlight map[uint64]*RootCommit
	lastSlot uint64
}

// NewRootScheduler returns a scheduler that commits every cadence blocks
// (1..MaxCadenceBlocks; the chain's probe_root_cadence_blocks is the upper
// bound and must be passed here).
func NewRootScheduler(chainID string, cadence uint64, maxLeaves int, random io.Reader) (*RootScheduler, error) {
	if chainID == "" || cadence == 0 || cadence > MaxCadenceBlocks {
		return nil, fmt.Errorf("probe roots: chain id and a cadence of 1..%d blocks are required", MaxCadenceBlocks)
	}
	if maxLeaves <= 0 || maxLeaves > MaxLeavesPerRoot {
		maxLeaves = 4096
	}
	if random == nil {
		random = rand.Reader
	}
	return &RootScheduler{chainID: chainID, cadence: cadence, maxLeafs: maxLeaves, random: random, inFlight: map[uint64]*RootCommit{}}, nil
}

// Add queues a probe for the next root.
func (s *RootScheduler) Add(probeID string, in LeafInput) (Hash32, error) {
	if in.ChainID != s.chainID {
		return Hash32{}, errors.New("probe roots: leaf of another chain")
	}
	leaf, err := Leaf(in)
	if err != nil {
		return Hash32{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending = append(s.pending, PendingLeaf{ProbeID: probeID, Input: in, Leaf: leaf})
	return leaf, nil
}

// Tick is called once per block. It returns the root to commit at this
// height, or nil when the cadence has not elapsed since the last slot.
func (s *RootScheduler) Tick(height uint64) (*RootCommit, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastSlot != 0 && height < s.lastSlot+s.cadence {
		return nil, nil
	}
	if _, busy := s.inFlight[height]; busy {
		return nil, nil
	}
	commit := &RootCommit{Slot: height}
	take := min(len(s.pending), s.maxLeafs)
	if take == 0 {
		var nonce Hash32
		if _, err := io.ReadFull(s.random, nonce[:]); err != nil {
			return nil, fmt.Errorf("probe roots: blinding nonce: %w", err)
		}
		commit.Root, commit.Empty = EmptyRoot(s.chainID, height, nonce), true
	} else {
		commit.leaves = append([]PendingLeaf(nil), s.pending[:take]...)
		s.pending = append([]PendingLeaf(nil), s.pending[take:]...)
		leaves := make([]Hash32, len(commit.leaves))
		for i, leaf := range commit.leaves {
			leaves[i] = leaf.Leaf
		}
		tree, err := NewTree(leaves)
		if err != nil {
			s.pending = append(commit.leaves, s.pending...)
			return nil, err
		}
		commit.tree, commit.Root = tree, tree.Root()
	}
	s.inFlight[height] = commit
	s.lastSlot = height
	return commit, nil
}

// Committed records that the root of slot is on chain under rootID, and
// returns its probes, now issuable.
func (s *RootScheduler) Committed(slot, rootID, committedHeight, validUntil uint64) ([]CommittedLeaf, error) {
	s.mu.Lock()
	commit, ok := s.inFlight[slot]
	delete(s.inFlight, slot)
	s.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("probe roots: no root in flight for slot %d", slot)
	}
	out := make([]CommittedLeaf, 0, len(commit.leaves))
	for i, leaf := range commit.leaves {
		path, err := commit.tree.Path(i)
		if err != nil {
			return nil, err
		}
		out = append(out, CommittedLeaf{
			ProbeID: leaf.ProbeID, Input: leaf.Input, Leaf: leaf.Leaf, RootID: rootID, Path: path,
			CommittedHeight: committedHeight, ValidUntilHeight: validUntil,
		})
	}
	return out, nil
}

// Failed puts the probes of a root that did not reach the chain back at the
// head of the queue, for the next slot. An empty root is simply dropped: the
// next slot sends a fresh one.
func (s *RootScheduler) Failed(slot uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	commit, ok := s.inFlight[slot]
	if !ok {
		return
	}
	delete(s.inFlight, slot)
	s.pending = append(append([]PendingLeaf(nil), commit.leaves...), s.pending...)
}

// Pending reports how many probes wait for a root.
func (s *RootScheduler) Pending() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending)
}

// Issuable reports whether an order of leaf may be issued at height: the
// chain requires committed_height <= earliest_submit_height <= valid_until.
func (l CommittedLeaf) Issuable(height uint64) bool {
	return l.CommittedHeight <= height && height <= l.ValidUntilHeight
}
