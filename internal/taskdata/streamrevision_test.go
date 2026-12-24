package taskdata

import (
	"hash/maphash"
	"testing"
)

// The number of counters is fixed however many streams there are, and a write is seen under its
// own key.
func TestStreamRevisionsChangeWithAWrite(t *testing.T) {
	s := &Store{streamRevs: streamRevisions{seed: maphash.MakeSeed()}}
	key := ObjectKey{SessionID: "s", TaskID: "t", Kind: ObjectKindOutput}
	before := s.OutputStreamRevision(key)
	if s.OutputStreamRevision(key) != before {
		t.Fatal("the revision changed without a write")
	}
	s.outputStreamWritten(streamKeyString(key))
	if s.OutputStreamRevision(key) == before {
		t.Fatal("a write did not change the revision")
	}
}
