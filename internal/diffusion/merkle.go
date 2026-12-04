package diffusion

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
)

// FileLeafHash computes the RFC 6962 FILE leaf hash of a diffusion task's delivered file:
//
//	SHA-256(0x00 || "IVC1" || 0x04 || u32_be(len(request_id)) || request_id || u32_be(0) || file_sha256)
//
// where request_id is the 64 lowercase hex characters of task_id without "0x".
func FileLeafHash(taskIDHex string, fileSHA256 [32]byte) ([32]byte, error) {
	if !isLowerHex64(taskIDHex) {
		return [32]byte{}, fmt.Errorf("%w: task_id must be 64 lowercase hex characters", ErrInvalidProof)
	}
	var preimage [1 + 4 + 1 + 4 + 64 + 4 + 32]byte
	preimage[0] = 0x00
	copy(preimage[1:5], "IVC1")
	preimage[5] = 0x04
	binary.BigEndian.PutUint32(preimage[6:10], uint32(len(taskIDHex)))
	copy(preimage[10:74], taskIDHex)
	binary.BigEndian.PutUint32(preimage[74:78], 0)
	copy(preimage[78:110], fileSHA256[:])
	return sha256.Sum256(preimage[:]), nil
}

// RootFromAuditPath recomputes the RFC 6962 Merkle tree root from leaf m of an n-leaf tree
// and its bottom-up audit path (RFC 9162 section 2.1.3.2).
func RootFromAuditPath(leaf [32]byte, m, n uint64, siblings [][]byte) ([32]byte, error) {
	if n == 0 || m >= n {
		return [32]byte{}, fmt.Errorf("%w: leaf index %d out of range for tree size %d", ErrInvalidProof, m, n)
	}
	if len(siblings) > MaxAuditPathLen {
		return [32]byte{}, fmt.Errorf("%w: audit path length %d exceeds %d", ErrInvalidProof, len(siblings), MaxAuditPathLen)
	}
	fn := m
	sn := n - 1
	r := leaf
	var buf [1 + 32 + 32]byte
	buf[0] = 0x01
	for i, sibling := range siblings {
		if len(sibling) != sha256.Size {
			return [32]byte{}, fmt.Errorf("%w: audit path sibling %d must be 32 bytes", ErrInvalidProof, i)
		}
		if sn == 0 {
			return [32]byte{}, fmt.Errorf("%w: audit path has extra siblings", ErrInvalidProof)
		}
		if (fn&1) == 1 || fn == sn {
			copy(buf[1:33], sibling)
			copy(buf[33:65], r[:])
			r = sha256.Sum256(buf[:])
			if (fn & 1) == 0 {
				for (fn&1) == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			copy(buf[1:33], r[:])
			copy(buf[33:65], sibling)
			r = sha256.Sum256(buf[:])
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 {
		return [32]byte{}, fmt.Errorf("%w: audit path ended before reaching tree root", ErrInvalidProof)
	}
	return r, nil
}

// VerifyFileAuditPath verifies that auditPath links the delivered file (by fileSHA256)
// as the last leaf (m = n - 1, n = steps*callsPerStep + steps + 2) to expectedRoot.
func VerifyFileAuditPath(
	taskIDHex string, steps, callsPerStep uint64, fileSHA256 [32]byte, auditPath [][]byte, expectedRoot [32]byte,
) error {
	if steps < 2 || callsPerStep == 0 {
		return fmt.Errorf("%w: invalid spec steps=%d calls_per_step=%d", ErrInvalidProof, steps, callsPerStep)
	}
	if steps > (math.MaxUint64-2)/(callsPerStep+1) {
		return fmt.Errorf("%w: leaf count overflow", ErrInvalidProof)
	}
	n := steps*callsPerStep + steps + 2
	m := n - 1
	leaf, err := FileLeafHash(taskIDHex, fileSHA256)
	if err != nil {
		return err
	}
	root, err := RootFromAuditPath(leaf, m, n, auditPath)
	if err != nil {
		return err
	}
	if root != expectedRoot {
		return fmt.Errorf("%w: delivered file audit path root does not match receipt anchor root", ErrInvalidProof)
	}
	return nil
}
