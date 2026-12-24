package taskdata

import (
	"hash/maphash"
	"sync/atomic"
)

// streamRevisions counts the writes of the stored output streams. Streams share a fixed number of
// counters by the hash of their key, so its size does not grow with the orders kept: a write of
// another stream with the same counter only costs a reader one more look.
type streamRevisions struct {
	seed   maphash.Seed
	counts [4096]atomic.Uint64
}

func (r *streamRevisions) of(encoded string) *atomic.Uint64 {
	return &r.counts[maphash.String(r.seed, encoded)%uint64(len(r.counts))]
}

// OutputStreamRevision is a number that changes after every write of key's stored output stream:
// a frame, its Fin, its deletion. A reader that takes it before it reads the stream, and finds it
// unchanged later, need not read the stream again. It lives in memory and says nothing across a
// restart; it is raised only once the write was attempted, whatever its result.
func (s *Store) OutputStreamRevision(key ObjectKey) uint64 {
	return s.streamRevs.of(streamKeyString(key)).Load()
}

func (s *Store) outputStreamWritten(encoded string) { s.streamRevs.of(encoded).Add(1) }
