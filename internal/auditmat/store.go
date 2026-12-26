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

// Record is the durable material record of one locked bundle of a task
// (c4/mat/<task>/<bundle hash>). A task has at most one record per upload
// phase (see Phase); a re-upload adds a second record, and the cleanup drops
// every record whose bundle is not the one the chain locked. It holds no key
// material.
type Record struct {
	TaskID          string `json:"task_id"`
	Worker          string `json:"worker"`
	DCID            string `json:"dc_id"`
	LockedKey       string `json:"locked_key"`
	LockedVersionID string `json:"locked_version_id"`
	BundleHash      string `json:"bundle_hash"`
	SizeBytes       uint64 `json:"size_bytes"`
	IsReupload      bool   `json:"is_reupload"`
	// ReuploadRequestedHeight is the chain's reupload_requested_height when
	// the re-upload was confirmed (zero for a first upload). With IsReupload it
	// names the upload phase: a second unusable re-upload opens a new phase
	// with a new request height.
	ReuploadRequestedHeight uint64 `json:"reupload_requested_height,omitempty"`
	// DrawHeight is the task's draw height at confirmation; the cleanup uses
	// it when the chain no longer knows the task (L2).
	DrawHeight         uint64 `json:"draw_height,omitempty"`
	KeyFingerprint     string `json:"key_fingerprint"`
	ReceivedHeightHint uint64 `json:"received_height_hint"`
	BuilderUnixMs      uint64 `json:"builder_unix_ms"`
	// KeyServiceEndpoint and KeyServiceCertSHA256 (hex) are the Worker's
	// AuditKeyService and the SHA-256 of its TLS leaf certificate, from the
	// signed confirmation (fields 10 and 11).
	KeyServiceEndpoint   string `json:"key_service_endpoint,omitempty"`
	KeyServiceCertSHA256 string `json:"key_service_cert_sha256,omitempty"`
	// Receipt is the signed SignedMaterialReceiptV1 (protobuf), set once the
	// signature exists; a retried confirmation returns it unchanged.
	Receipt []byte `json:"receipt,omitempty"`
	// Replica marks a copy of a bundle the chain already locked (replica.go).
	// It belongs to no upload phase of this Task Builder and has no receipt.
	Replica bool `json:"replica,omitempty"`
}

// Phase names the upload phase of a record.
func (r Record) Phase() Phase {
	return Phase{IsReupload: r.IsReupload, RequestedHeight: r.ReuploadRequestedHeight}
}

// Phase is one upload phase of a task: the first upload (also when late), or
// one re-upload request (also when late). Only one bundle per phase is ever
// confirmed (C4 code audit S1).
type Phase struct {
	IsReupload      bool
	RequestedHeight uint64
}

// OutboxEntry is one receipt waiting to be attested on chain
// (c4/receipt_outbox/<seq>).
type OutboxEntry struct {
	Seq            uint64 `json:"seq"`
	TaskID         string `json:"task_id"`
	BundleHash     string `json:"bundle_hash"`
	SizeBytes      uint64 `json:"size_bytes"`
	LockedAtHeight uint64 `json:"locked_at_height"`
	IsReupload     bool   `json:"is_reupload"`
	KeyFingerprint string `json:"key_fingerprint"`
	EnqueuedUnixMs int64  `json:"enqueued_unix_ms"`
	LastSentHeight uint64 `json:"last_sent_height,omitempty"`
}

// TicketRecord is an issued upload ticket (c4/ticket/<nonce>), kept so that
// the staging object of a ticket that was never confirmed is swept even
// across a restart (C4 §3.2 ⑤, M4).
type TicketRecord struct {
	Nonce        string `json:"nonce"`
	TaskID       string `json:"task_id"`
	DCID         string `json:"dc_id"`
	StagingKey   string `json:"staging_key"`
	IssuedHeight uint64 `json:"issued_height"`
	// BundleHash and LockedKey name the locked copy a confirmation of this
	// ticket makes. The record is kept until that copy is recorded or
	// dropped, so the sweep also drops a locked copy no record names (a crash
	// between the lock copy and the WAL write; C4 code audit round 2 N6).
	BundleHash string `json:"bundle_hash,omitempty"`
	LockedKey  string `json:"locked_key,omitempty"`
}

const (
	matPrefix    = "c4/mat/"
	outboxPrefix = "c4/receipt_outbox/"
	ticketPrefix = "c4/ticket/"
	seqKey       = "c4/receipt_outbox_seq"
)

// ErrPhaseTaken is a Commit for a task phase that already holds another
// bundle.
var ErrPhaseTaken = errors.New("auditmat: the task's upload phase already holds another bundle")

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

func taskRecordPrefix(taskHex string) string { return matPrefix + taskHex + "/" }

func matKey(taskHex, bundleHex string) []byte { return []byte(taskRecordPrefix(taskHex) + bundleHex) }

func outboxKey(seq uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte(outboxPrefix), seq)
}

func ticketKey(nonceHex string) []byte { return []byte(ticketPrefix + nonceHex) }

// Record returns the record of one bundle of a task.
func (s *Store) Record(taskHex, bundleHex string) (Record, bool, error) {
	value, closer, err := s.db.Get(matKey(taskHex, bundleHex))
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

// TaskRecords returns every record of a task (at most one per phase).
func (s *Store) TaskRecords(taskHex string) ([]Record, error) {
	return s.scanRecords(taskRecordPrefix(taskHex))
}

// PhaseRecord returns the record of a task's phase, if any.
func (s *Store) PhaseRecord(taskHex string, phase Phase) (Record, bool, error) {
	records, err := s.TaskRecords(taskHex)
	if err != nil {
		return Record{}, false, err
	}
	for _, r := range records {
		if r.Phase() == phase && !r.Replica {
			return r, true, nil
		}
	}
	return Record{}, false, nil
}

// Commit writes the record and its outbox entry in one synced batch, unless
// the record's phase is already taken (compare and write, under the store
// lock): the same bundle returns the stored record with existing true and
// writes nothing; another bundle returns ErrPhaseTaken.
func (s *Store) Commit(r Record, entry OutboxEntry) (stored Record, existing bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if have, found, err := s.PhaseRecord(r.TaskID, r.Phase()); err != nil {
		return Record{}, false, err
	} else if found {
		if have.BundleHash == r.BundleHash {
			return have, true, nil
		}
		return have, false, ErrPhaseTaken
	}
	seq := uint64(1)
	if value, closer, err := s.db.Get([]byte(seqKey)); err == nil {
		seq = binary.BigEndian.Uint64(value) + 1
		closer.Close()
	} else if !errors.Is(err, pebble.ErrNotFound) {
		return Record{}, false, err
	}
	entry.Seq = seq
	rec, err := json.Marshal(r)
	if err != nil {
		return Record{}, false, err
	}
	out, err := json.Marshal(entry)
	if err != nil {
		return Record{}, false, err
	}
	b := s.db.NewBatch()
	defer b.Close()
	_ = b.Set(matKey(r.TaskID, r.BundleHash), rec, nil)
	_ = b.Set(outboxKey(seq), out, nil)
	_ = b.Set([]byte(seqKey), binary.BigEndian.AppendUint64(nil, seq), nil)
	if err := b.Commit(pebble.Sync); err != nil {
		return Record{}, false, err
	}
	return r, false, nil
}

// PutRecord rewrites an existing record (synced).
func (s *Store) PutRecord(r Record) error {
	value, err := json.Marshal(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db.Set(matKey(r.TaskID, r.BundleHash), value, pebble.Sync)
}

// DeleteRecord drops one bundle's record and every outbox entry of that
// bundle (synced).
func (s *Store) DeleteRecord(taskHex, bundleHex string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entries, err := s.outbox(0)
	if err != nil {
		return err
	}
	b := s.db.NewBatch()
	defer b.Close()
	_ = b.Delete(matKey(taskHex, bundleHex), nil)
	for _, e := range entries {
		if e.TaskID == taskHex && e.BundleHash == bundleHex {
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
// Builder, at most two per task).
func (s *Store) Records() ([]Record, error) { return s.scanRecords(matPrefix) }

func (s *Store) scanRecords(prefix string) ([]Record, error) {
	iter, err := s.db.NewIter(&pebble.IterOptions{LowerBound: []byte(prefix), UpperBound: []byte(prefix + "\xff")})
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

// PutTicket records an issued ticket (synced).
func (s *Store) PutTicket(t TicketRecord) error {
	value, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return s.db.Set(ticketKey(t.Nonce), value, pebble.Sync)
}

// DeleteTicket drops a ticket record (synced).
func (s *Store) DeleteTicket(nonceHex string) error {
	return s.db.Delete(ticketKey(nonceHex), pebble.Sync)
}

// Tickets returns every recorded ticket.
func (s *Store) Tickets() ([]TicketRecord, error) {
	iter, err := s.db.NewIter(&pebble.IterOptions{LowerBound: []byte(ticketPrefix), UpperBound: []byte(ticketPrefix + "\xff")})
	if err != nil {
		return nil, err
	}
	defer iter.Close()
	var out []TicketRecord
	for iter.First(); iter.Valid(); iter.Next() {
		var t TicketRecord
		if err := json.Unmarshal(iter.Value(), &t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, nil
}

func taskHex(id []byte) string { return hex.EncodeToString(id) }
