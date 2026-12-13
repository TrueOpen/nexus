package auditmat

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/cockroachdb/pebble"
)

// Record is the durable material record of one locked task (c4/mat/<task>).
// It holds no key material.
type Record struct {
	TaskID             string `json:"task_id"`
	Worker             string `json:"worker"`
	DCID               string `json:"dc_id"`
	LockedKey          string `json:"locked_key"`
	LockedVersionID    string `json:"locked_version_id"`
	BundleHash         string `json:"bundle_hash"`
	SizeBytes          uint64 `json:"size_bytes"`
	IsReupload         bool   `json:"is_reupload"`
	KeyFingerprint     string `json:"key_fingerprint"`
	ReceivedHeightHint uint64 `json:"received_height_hint"`
	BuilderUnixMs      uint64 `json:"builder_unix_ms"`
	// Receipt is the signed SignedMaterialReceiptV1 (protobuf), set once the
	// signature exists; a retried confirmation returns it unchanged.
	Receipt []byte `json:"receipt,omitempty"`
}

// OutboxEntry is one receipt waiting to be attested on chain
// (c4/receipt_outbox/<seq>).
type OutboxEntry struct {
	Seq                uint64 `json:"seq"`
	TaskID             string `json:"task_id"`
	BundleHash         string `json:"bundle_hash"`
	SizeBytes          uint64 `json:"size_bytes"`
	LockedAtHeight     uint64 `json:"locked_at_height"`
	IsReupload         bool   `json:"is_reupload"`
	KeyFingerprint     string `json:"key_fingerprint"`
	EnqueuedUnixMs     int64  `json:"enqueued_unix_ms"`
	LastSentHeight     uint64 `json:"last_sent_height,omitempty"`
}

const (
	matPrefix    = "c4/mat/"
	outboxPrefix = "c4/receipt_outbox/"
	seqKey       = "c4/receipt_outbox_seq"
)

// Store is the write-ahead log of the material plane. Every write is synced
// (fsync) before it returns.
type Store struct {
	mu sync.Mutex
	db *pebble.DB
}

// OpenStore opens (or creates) the store directory.
func OpenStore(dir string) (*Store, error) {
	db, err := pebble.Open(dir, &pebble.Options{})
	if err != nil {
		return nil, fmt.Errorf("auditmat: open store: %w", err)
	}
	return &Store{db: db}, nil
}

// Close closes the store.
func (s *Store) Close() error { return s.db.Close() }

func matKey(taskHex string) []byte { return []byte(matPrefix + taskHex) }

func outboxKey(seq uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte(outboxPrefix), seq)
}

// Record returns the record of a task.
func (s *Store) Record(taskHex string) (Record, bool, error) {
	value, closer, err := s.db.Get(matKey(taskHex))
	if errors.Is(err, pebble.ErrNotFound) {
		return Record{}, false, nil
	}
	if err != nil {
		return Record{}, false, err
	}
	defer closer.Close()
	var r Record
	if err := json.Unmarshal(value, &r); err != nil {
		return Record{}, false, err
	}
	return r, true, nil
}

// Commit writes the record and its outbox entry in one synced batch.
func (s *Store) Commit(r Record, entry OutboxEntry) (OutboxEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	seq := uint64(1)
	if value, closer, err := s.db.Get([]byte(seqKey)); err == nil {
		seq = binary.BigEndian.Uint64(value) + 1
		closer.Close()
	} else if !errors.Is(err, pebble.ErrNotFound) {
		return OutboxEntry{}, err
	}
	entry.Seq = seq
	rec, err := json.Marshal(r)
	if err != nil {
		return OutboxEntry{}, err
	}
	out, err := json.Marshal(entry)
	if err != nil {
		return OutboxEntry{}, err
	}
	b := s.db.NewBatch()
	defer b.Close()
	_ = b.Set(matKey(r.TaskID), rec, nil)
	_ = b.Set(outboxKey(seq), out, nil)
	_ = b.Set([]byte(seqKey), binary.BigEndian.AppendUint64(nil, seq), nil)
	if err := b.Commit(pebble.Sync); err != nil {
		return OutboxEntry{}, err
	}
	return entry, nil
}

// PutRecord rewrites a record (synced).
func (s *Store) PutRecord(r Record) error {
	value, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.db.Set(matKey(r.TaskID), value, pebble.Sync)
}

// DeleteRecord drops a record and every outbox entry of the task (synced).
func (s *Store) DeleteRecord(taskHex string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.outbox(0)
	if err != nil {
		return err
	}
	b := s.db.NewBatch()
	defer b.Close()
	_ = b.Delete(matKey(taskHex), nil)
	for _, e := range entries {
		if e.TaskID == taskHex {
			_ = b.Delete(outboxKey(e.Seq), nil)
		}
	}
	return b.Commit(pebble.Sync)
}

// Outbox returns up to limit pending entries in sequence order (0 = all).
func (s *Store) Outbox(limit int) ([]OutboxEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.outbox(limit)
}

func (s *Store) outbox(limit int) ([]OutboxEntry, error) {
	iter, err := s.db.NewIter(&pebble.IterOptions{LowerBound: []byte(outboxPrefix), UpperBound: []byte(outboxPrefix + "\xff")})
	if err != nil {
		return nil, err
	}
	defer iter.Close()
	var out []OutboxEntry
	for iter.First(); iter.Valid(); iter.Next() {
		var e OutboxEntry
		if err := json.Unmarshal(iter.Value(), &e); err != nil {
			return nil, err
		}
		out = append(out, e)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

// UpdateOutbox rewrites one entry (synced).
func (s *Store) UpdateOutbox(e OutboxEntry) error {
	value, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return s.db.Set(outboxKey(e.Seq), value, pebble.Sync)
}

// DeleteOutbox drops one entry (synced).
func (s *Store) DeleteOutbox(seq uint64) error { return s.db.Delete(outboxKey(seq), pebble.Sync) }

// Records returns every record (bounded by the number of open audits of this
// Builder).
func (s *Store) Records() ([]Record, error) {
	iter, err := s.db.NewIter(&pebble.IterOptions{LowerBound: []byte(matPrefix), UpperBound: []byte(matPrefix + "\xff")})
	if err != nil {
		return nil, err
	}
	defer iter.Close()
	var out []Record
	for iter.First(); iter.Valid(); iter.Next() {
		var r Record
		if err := json.Unmarshal(iter.Value(), &r); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func taskHex(id []byte) string { return hex.EncodeToString(id) }
