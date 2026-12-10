package diffusion

import (
	"crypto/sha256"
	"fmt"
	"math"
)

const (
	// DefaultIVC4BLat is the default target latent block size of ivc4 chunked 3D-VAE video.
	DefaultIVC4BLat uint64 = 2
	// DefaultIVC4WWarmup is the default causal warmup latent window of ivc4 chunked 3D-VAE video.
	DefaultIVC4WWarmup uint64 = 2
)

// FileLeafHash computes the RFC 6962 FILE leaf hash of a diffusion task's delivered file:
//
//	SHA-256(0x00 || "IVC1" || 0x04 || u32_be(len(request_id)) || request_id || u32_be(0) || file_sha256)
//
// where request_id is the 64 lowercase hex characters of task_id without "0x".
func FileLeafHash(taskIDHex string, fileSHA256 [32]byte) ([32]byte, error) {
	return fileLeafHash("IVC1", taskIDHex, fileSHA256)
}

// IVC4FileLeafHash computes the RFC 6962 FILE leaf hash of an ivc4 task's delivered MP4:
//
//	SHA-256(0x00 || "IVC4" || 0x04 || u32_be(len(request_id)) || request_id || u32_be(0) || file_sha256)
func IVC4FileLeafHash(taskIDHex string, fileSHA256 [32]byte) ([32]byte, error) {
	return fileLeafHash("IVC4", taskIDHex, fileSHA256)
}

// IVC4ChunkCount computes the number of chunked 3D-VAE chunks for frames pixel frames (e.g. 121 -> T_lat=31 -> 15).
func IVC4ChunkCount(frames int64, bLat uint64) (uint64, error) {
	if frames < 1 || (frames-1)%4 != 0 {
		return 0, fmt.Errorf("%w: invalid ivc4 frames=%d (must equal 1 + 4*(T_lat-1))", ErrInvalidProof, frames)
	}
	tLat := uint64(1 + (frames-1)/4)
	if bLat == 0 {
		bLat = DefaultIVC4BLat
	}
	firstLat := min(tLat, 1+bLat)
	rem := tLat - firstLat
	numChunks := uint64(1)
	if rem > 0 {
		numChunks += (rem + bLat - 1) / bLat
	}
	return numChunks, nil
}

// IVC4LeafCount computes the total leaf count of an ivc4 commitment tree:
// n = steps*callsPerStep (LEAF_DEN) + 1 (LEAF_ZLAT) + numChunks (LEAF_CHUNK_FRAMES) + 1 (LEAF_FILE).
func IVC4LeafCount(steps, callsPerStep uint64, frames int64, bLat uint64) (uint64, error) {
	if steps < 2 || callsPerStep == 0 {
		return 0, fmt.Errorf("%w: invalid ivc4 spec steps=%d calls_per_step=%d", ErrInvalidProof, steps, callsPerStep)
	}
	numChunks, err := IVC4ChunkCount(frames, bLat)
	if err != nil {
		return 0, err
	}
	if numChunks > math.MaxUint64-2 || steps > (math.MaxUint64-2-numChunks)/callsPerStep {
		return 0, fmt.Errorf("%w: ivc4 leaf count overflow", ErrInvalidProof)
	}
	return steps*callsPerStep + 1 + numChunks + 1, nil
}

// VerifyIVC4FileAuditPath verifies that auditPath links the delivered ivc4 MP4 (by fileSHA256)
// as the last leaf (m = n - 1, n = steps*callsPerStep + 1 + numChunks + 1) to expectedRoot.
func VerifyIVC4FileAuditPath(
	taskIDHex string, steps, callsPerStep uint64, frames int64, bLat uint64,
	fileSHA256 [32]byte, auditPath [][]byte, expectedRoot [32]byte,
) error {
	n, err := IVC4LeafCount(steps, callsPerStep, frames, bLat)
	if err != nil {
		return err
	}
	leaf, err := IVC4FileLeafHash(taskIDHex, fileSHA256)
	if err != nil {
		return err
	}
	root, err := RootFromAuditPath(leaf, n-1, n, auditPath)
	if err != nil {
		return err
	}
	if root != expectedRoot {
		return fmt.Errorf("%w: delivered ivc4 file audit path root does not match receipt anchor root", ErrInvalidProof)
	}
	return nil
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
