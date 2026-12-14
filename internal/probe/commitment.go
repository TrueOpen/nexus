// Package probe is the Task Builder side of the V1 probe orders (C5): the
// commitment roots committed every probe_root_cadence_blocks (a blinded empty
// root when there is no probe), the leaves and Merkle paths that later open a
// probe that ended GRAY or HARD_REJECT, the batch declarations of gray reviews
// and gray watches, the refusal reports, and the generation of probe orders
// that a Worker cannot tell from real traffic.
//
// Everything here is off unless config probe.enabled is set; with it off no
// code in this package runs and the Builder behaves exactly as without it.
package probe

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/TrueOpen/nexus/internal/nodecontract"
)

// The probe commitment domains, registered in wire registry/v1/domains.json
// and pinned by wire testdata/v1/task/probe_commitment_v1.json.
const (
	LeafDomain     = "TRUEOPEN_PROBE_LEAF_V2"
	NodeDomain     = "TRUEOPEN_PROBE_NODE_V1"
	BatchSetDomain = "TRUEOPEN_PROBE_BATCH_SET_V1"
	// EmptyRootTag prefixes the blinded root of a slot with no probe; it is a
	// plain SHA-256 over a concatenation, not a framed digest.
	EmptyRootTag = "TRUEOPEN_EMPTY_PROBE_ROOT_V1"
	// MaxPathDepth is the longest Merkle path the Task Keeper accepts.
	MaxPathDepth = 32
	// MaxLeavesPerRoot keeps every path within MaxPathDepth.
	MaxLeavesPerRoot = 1 << 20
)

// Kind is task.v1.ProbeKindV1.
type Kind uint32

const (
	KindRoutine    Kind = 1
	KindGrayReview Kind = 2
	KindEscalation Kind = 3
	KindGrayWatch  Kind = 4
)

func (k Kind) Valid() bool { return k >= KindRoutine && k <= KindGrayWatch }

// Hash32 is a raw 32-byte digest.
type Hash32 = [32]byte

// LeafInput is everything a leaf binds. TargetWorker is the bech32 operator
// address as text: the leaf frames its UTF-8 bytes (C2 §6.3, as the Task
// Keeper recomputes it from the task's winner or the ticket target).
type LeafInput struct {
	ChainID      string
	Salt         Hash32
	InputHash    Hash32
	TargetWorker string
	ModelID      Hash32
	Kind         Kind
}

// Leaf is H_FIELDS_V1(TRUEOPEN_PROBE_LEAF_V2, chain_id, salt, input_hash,
// target_worker, model_id, uint32_be(kind)).
func Leaf(in LeafInput) (Hash32, error) {
	if in.ChainID == "" || in.TargetWorker == "" || !in.Kind.Valid() {
		return Hash32{}, errors.New("probe leaf: chain id, target worker and a registered kind are required")
	}
	return nodecontract.CanonicalHashBytes(LeafDomain, []byte(in.ChainID), in.Salt[:], in.InputHash[:],
		[]byte(in.TargetWorker), in.ModelID[:], nodecontract.EnumBE(uint32(in.Kind))), nil
}

// Node is H_FIELDS_V1(TRUEOPEN_PROBE_NODE_V1, min(a, b), max(a, b)).
func Node(a, b Hash32) Hash32 {
	if bytes.Compare(a[:], b[:]) > 0 {
		a, b = b, a
	}
	return nodecontract.CanonicalHashBytes(NodeDomain, a[:], b[:])
}

// Fold folds a leaf up its path, as the Task Keeper does.
func Fold(leaf Hash32, path []Hash32) Hash32 {
	node := leaf
	for _, sibling := range path {
		node = Node(node, sibling)
	}
	return node
}

// Tree is the probe tree over leaves in the given order: adjacent nodes paired
// left to right on every level, an unpaired last node promoted unchanged.
type Tree struct {
	levels [][]Hash32
}

// NewTree builds the tree. It needs at least one leaf.
func NewTree(leaves []Hash32) (*Tree, error) {
	if len(leaves) == 0 || len(leaves) > MaxLeavesPerRoot {
		return nil, fmt.Errorf("probe tree: %d leaves", len(leaves))
	}
	level := append([]Hash32(nil), leaves...)
	levels := [][]Hash32{level}
	for len(level) > 1 {
		next := make([]Hash32, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				next = append(next, Node(level[i], level[i+1]))
			} else {
				next = append(next, level[i])
			}
		}
		levels = append(levels, next)
		level = next
	}
	return &Tree{levels: levels}, nil
}

// Root is the tree root.
func (t *Tree) Root() Hash32 { return t.levels[len(t.levels)-1][0] }

// Path is the Merkle path of leaf index.
func (t *Tree) Path(index int) ([]Hash32, error) {
	if index < 0 || index >= len(t.levels[0]) {
		return nil, fmt.Errorf("probe tree: no leaf %d", index)
	}
	var path []Hash32
	for _, level := range t.levels[:len(t.levels)-1] {
		if sibling := index ^ 1; sibling < len(level) {
			path = append(path, level[sibling])
		}
		index /= 2
	}
	if len(path) > MaxPathDepth {
		return nil, errors.New("probe tree: path deeper than the Task Keeper accepts")
	}
	return path, nil
}

// EmptyRoot is SHA-256(tag || chain_id || uint64_be(slot) || nonce).
func EmptyRoot(chainID string, slot uint64, nonce Hash32) Hash32 {
	preimage := make([]byte, 0, len(EmptyRootTag)+len(chainID)+8+32)
	preimage = append(preimage, EmptyRootTag...)
	preimage = append(preimage, chainID...)
	preimage = binary.BigEndian.AppendUint64(preimage, slot)
	preimage = append(preimage, nonce[:]...)
	return sha256.Sum256(preimage)
}

// BatchSetRoot is the leaf_set_root of MsgDeclareProbeBatch over the batch's
// leaves in dispatch order.
func BatchSetRoot(chainID, worker string, modelID Hash32, kind Kind, batchRef uint64, leaves []Hash32) (Hash32, error) {
	tree, err := NewTree(leaves)
	if err != nil {
		return Hash32{}, err
	}
	root := tree.Root()
	return nodecontract.CanonicalHashBytes(BatchSetDomain, []byte(chainID), []byte(worker), modelID[:],
		nodecontract.EnumBE(uint32(kind)), nodecontract.Uint64BE(batchRef), nodecontract.Uint32BE(uint32(len(leaves))), root[:]), nil
}
