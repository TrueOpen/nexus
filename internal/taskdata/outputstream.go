package taskdata

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"

	"github.com/TrueOpen/nexus/internal/ephemeralaead"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/mmr"
	"github.com/TrueOpen/nexus/internal/nodecontract"
)

// Storage semantics of the streamed OUTPUT upload.
//
// A Task has at most one write stream at a time. When a chunk arrives: the text is appended to the
// stream's spool file and the attachment to the .attach file of the same name, each fsynced; then
// "the record of that chunk" and "the progress of the whole stream" are written into kv in one
// atomic batch (progress and chunk record in the same transaction).
//
// There is one chunk record per chunk (key = object key|zero-padded seq), not one record per stream:
// the latter would rewrite the signatures and roots of all previous chunks on every chunk received,
// which is O(n²) write amplification. Attachment bytes do not go into kv; the chunk record only
// keeps their offset and length.
//
// After Fin the spool is promoted to a content-addressed blob, the metadata becomes READY,
// output_hash is filled with the MMR root, and the chunk boundaries and leaf count are stored with
// it for GetTaskDataMetadata to return.
//
// Persisted chunks are never rolled back: a failed check only closes the stream, and after
// reconnecting the Worker resumes from the acknowledged progress.

// DefaultMinOutputStreamFrameBytes is the V1 recommended minimum non-final output frame byte count
// ("emit as soon as content exists", 1 byte) when OutputStreamConfig.MinFrameBytes is unset (0).
const DefaultMinOutputStreamFrameBytes uint64 = 1

// OutputStreamConfig holds the limits that decide whether a stream is valid: every
// nexus in the network must use the same values.
type OutputStreamConfig struct {
	// MaxLeaves is the upper bound on the number of chunks (parameter max_output_mmr_leaves).
	MaxLeaves uint64
	// MinFrameBytes is the minimum byte count of a single chunk (parameter
	// min_output_stream_frame_bytes), except for the last chunk.
	MinFrameBytes uint64
	// MaxFrameBytes is the upper bound on the text of a single chunk; exceeding it is
	// ResourceExhausted.
	MaxFrameBytes uint64
	// MaxAttachmentBytes is the upper bound on the attachment of a single frame; 0 means attachments
	// are not accepted.
	MaxAttachmentBytes uint64
}

func (c OutputStreamConfig) validate() error {
	if c.MaxLeaves == 0 || c.MaxFrameBytes == 0 {
		return fmt.Errorf("%w: output stream limits must be positive", ErrMalformed)
	}
	if c.MinFrameBytes > c.MaxFrameBytes {
		return fmt.Errorf("%w: output stream min frame exceeds max frame", ErrMalformed)
	}
	return nil
}

// OutputChunk is one chunk of OUTPUT text with its cumulative commitment (wire OutputChunkV1).
type OutputChunk struct {
	Seq                 uint64
	Text                []byte
	MMRRoot             []byte
	WorkerSignature     []byte
	Attachment          []byte
	AttachmentSignature []byte
	// DispatchTicketHash is the dispatch attempt the Worker signed the frame for; it equals the
	// stream header's ticket.
	DispatchTicketHash []byte
	// CumulativeGeneratedTokens is the Worker's count of tokens generated through this chunk,
	// non-decreasing over the attempt. It decides how much output is forwarded before the record;
	// the Builder does not count tokens itself.
	CumulativeGeneratedTokens uint64
}

// OutputFin is the closing frame of a stream (wire OutputFinV1). FinishReason and WorkerSignature
// are stored and replayed as received so subscribers see the Worker's frame byte-identically
// (TRUEOPEN_OUTPUT_FIN_V1); the Builder does not verify the signature yet.
type OutputFin struct {
	FinalSeq        uint64
	OutputMMRRoot   []byte
	FinishReason    uint32
	WorkerSignature []byte
	// DispatchTicketHash is the dispatch attempt the Worker signed the Fin for; it equals the stream
	// header's ticket.
	DispatchTicketHash []byte
}

// OutputFrame is one frame forwarded to subscribers: either a Chunk or a Fin, never both.
type OutputFrame struct {
	Chunk *OutputChunk
	Fin   *OutputFin
}

// OutputStreamProgress is the Builder's received progress for a stream (the internal form of wire
// OutputStreamProgressV1). Received being false means no chunk has been received at all, and LastSeq
// is meaningless in that case.
type OutputStreamProgress struct {
	Received       bool
	LastSeq        uint64
	MMRRoot        []byte
	LastFrameShort bool
	TotalBytes     uint64
	LeafCount      uint64
	Sealed         bool
}

// outputFrameRecord is the persisted record of one chunk (one record per chunk). The text and the
// attachment bytes are each read from their file by offset.
type outputFrameRecord struct {
	Seq                  uint64 `json:"seq"`
	Offset               uint64 `json:"offset"`
	Length               uint32 `json:"length"`
	DiskOffset           uint64 `json:"disk_offset,omitempty"`
	Root                 string `json:"root"`
	Signature            []byte `json:"signature"`
	DispatchTicketHash   []byte `json:"dispatch_ticket_hash,omitempty"`
	CumulativeTokens     uint64 `json:"cumulative_generated_tokens,omitempty"`
	AttachmentOffset     uint64 `json:"attachment_offset,omitempty"`
	AttachmentLength     uint32 `json:"attachment_length,omitempty"`
	AttachmentDiskOffset uint64 `json:"attachment_disk_offset,omitempty"`
	AttachmentFrameSeq   uint64 `json:"attachment_frame_seq,omitempty"`
	AttachmentSignature  []byte `json:"attachment_signature,omitempty"`
}

// outputStreamRecord is the progress of one stream. The chunk records are not here; see
// NSTaskDataOutputFrame.
type outputStreamRecord struct {
	Key             ObjectKey `json:"key"`
	Uploader        string    `json:"uploader"`
	SpoolID         string    `json:"spool_id"`
	KeyID           string    `json:"key_id,omitempty"`
	Received        bool      `json:"received"`
	LastSeq         uint64    `json:"last_seq"`
	TotalBytes      uint64    `json:"total_bytes"`
	SpoolDiskBytes  uint64    `json:"spool_disk_bytes,omitempty"`
	AttachBytes     uint64    `json:"attach_bytes"`
	AttachDiskBytes uint64    `json:"attach_disk_bytes,omitempty"`
	AttachFrames    uint64    `json:"attach_frames,omitempty"`
	LeafCount       uint64    `json:"leaf_count"`
	Peaks          []string  `json:"peaks"`
	LastFrameShort bool      `json:"last_frame_short"`
	// LastTokens is the cumulative_generated_tokens of the last chunk.
	LastTokens uint64 `json:"last_tokens,omitempty"`
	// ContentHash is filled in at Fin (= the MMR root, i.e. output_hash): once finalized the object
	// is located by its full object ref.
	ContentHash string `json:"content_hash,omitempty"`
	Sealed      bool   `json:"sealed"`
	// The Worker's Fin fields as received, kept for byte-identical replay to subscribers.
	FinishReason       uint32 `json:"finish_reason,omitempty"`
	FinWorkerSignature []byte `json:"fin_worker_signature,omitempty"`
	FinDispatchTicket  []byte `json:"fin_dispatch_ticket_hash,omitempty"`
	// Header is the Worker-signed stream declaration of the latest verified open. It is kept, not
	// replayed: subscriptions have no header frame yet.
	Header *OutputStreamHeaderRecord `json:"header,omitempty"`
}

// OutputStreamHeaderRecord is the signed part of OutputStreamHeaderV2 as received.
type OutputStreamHeaderRecord struct {
	DispatchTicketHash  []byte `json:"dispatch_ticket_hash"`
	StreamInstance      uint32 `json:"stream_instance"`
	UserRecipientPubkey []byte `json:"user_recipient_pubkey,omitempty"`
	OutputKeyCommitment []byte `json:"output_key_commitment"`
	KeyPackageHash      []byte `json:"key_package_hash"`
	WorkerSignature     []byte `json:"worker_signature"`
}

func (r outputStreamRecord) progress(root mmr.Hash) OutputStreamProgress {
	return OutputStreamProgress{
		Received: r.Received, LastSeq: r.LastSeq, MMRRoot: root[:], LastFrameShort: r.LastFrameShort,
		TotalBytes: r.TotalBytes, LeafCount: r.LeafCount, Sealed: r.Sealed,
	}
}

func (r outputStreamRecord) accumulator() (*mmr.Accumulator, error) {
	peaks := make([]mmr.Hash, 0, len(r.Peaks))
	for _, encoded := range r.Peaks {
		raw, err := hex.DecodeString(encoded)
		if err != nil || len(raw) != sha256.Size {
			return nil, fmt.Errorf("%w: persisted MMR peak", ErrStorage)
		}
		var h mmr.Hash
		copy(h[:], raw)
		peaks = append(peaks, h)
	}
	acc, err := mmr.Restore(nodecontract.DomainOutputMMRV1, r.LeafCount, peaks)
	if err != nil {
		return nil, fmt.Errorf("%w: restore MMR: %v", ErrStorage, err)
	}
	return acc, nil
}

// OutputStream is one in-progress write stream. It is not a concurrency-safe writer; the caller
// calls it serially in frame order.
type OutputStream struct {
	store       *Store
	key         ObjectKey
	encoded     string
	cfg         OutputStreamConfig
	record      outputStreamRecord
	acc         *mmr.Accumulator
	file        *os.File
	attach      *os.File
	streamKey   *ephemeralaead.Key
	attachKey   *ephemeralaead.Key
	streamNonce [ephemeralaead.NonceSize]byte
	attachNonce [ephemeralaead.NonceSize]byte
	hash        hash.Hash
	closed      bool
	superseded  bool
}

func (s *Store) streamPath(id string) string { return filepath.Join(s.root, "stream", id+".stream") }

func (s *Store) streamAttachPath(id string) string {
	return filepath.Join(s.root, "stream", id+".attach")
}

func outputFrameKey(encoded string, seq uint64) string {
	return fmt.Sprintf("%s|%020d", encoded, seq)
}

// streamPendingLocked is the sum over all active streams of "how many bytes they may still write in
// the worst case": it takes part in the capacity and watermark decisions together with whole-object
// upload reservations, so that several concurrent streams cannot write the disk past the
// watermark.
func (s *Store) streamPendingLocked() uint64 {
	var pending uint64
	for _, stream := range s.outputStreams {
		pending += stream.pendingBytes()
	}
	return pending
}

func (st *OutputStream) pendingBytes() uint64 {
	limit := st.store.cfg.outputStreamLimit()
	if limit <= st.record.TotalBytes {
		return 0
	}
	return limit - st.record.TotalBytes
}

// admitStreamLocked performs the same capacity reservation and disk watermark checks as a
// whole-object upload, based on "this stream may still write pending bytes in the worst case"
// (streams reuse the existing Task data storage rules).
func (s *Store) admitStreamLocked(pending uint64) error {
	committed := s.reserved + s.streamPendingLocked()
	if committed > s.cfg.SpoolReservationBytes || pending > s.cfg.SpoolReservationBytes-committed {
		return fmt.Errorf("%w: spool reservation exhausted", ErrCapacity)
	}
	total, used, err := s.diskUsage(s.root)
	if err != nil {
		return fmt.Errorf("%w: inspect filesystem: %v", ErrStorage, err)
	}
	if exceedsWatermark(total, used, s.remainingReservedLocked()+s.streamPendingLocked(), pending, s.cfg.DiskAcceptWatermarkPercent) {
		return fmt.Errorf("%w: disk acceptance watermark", ErrCapacity)
	}
	return nil
}

// OpenOutputStream opens (or takes over) the write stream of key and returns the current progress.
//
// If a complete OUTPUT object already exists or the stream is already sealed: it returns the
// progress and ErrConflict (on the wire: return Progress, then end with AlreadyExists) with a nil
// stream. If the same Task already has an in-progress stream: the new stream takes over, any later
// operation on the old one returns ErrConflict, and the chunks it already received are not
// rewritten.
func (s *Store) OpenOutputStream(ctx context.Context, key ObjectKey, uploader string, cfg OutputStreamConfig) (*OutputStream, OutputStreamProgress, error) {
	return s.openOutputStream(ctx, key, uploader, cfg, nil)
}

// openOutputStream opens the stream for a verified header. A stream stored for another dispatch
// attempt (a different header ticket) is dropped first: the frames of two attempts are signed for
// different tickets and must never share one MMR.
func (s *Store) openOutputStream(_ context.Context, key ObjectKey, uploader string, cfg OutputStreamConfig, header *OutputStreamHeaderRecord) (*OutputStream, OutputStreamProgress, error) {
	// A stream in transfer is located by (task_hash, session_id, task_id): content_hash can only be
	// computed at Fin, so a full object ref cannot be required here.
	if err := validateStreamKey(key); err != nil {
		return nil, OutputStreamProgress{}, err
	}
	if key.Kind != ObjectKindOutput || !canonicalText(uploader) {
		return nil, OutputStreamProgress{}, fmt.Errorf("%w: output stream key", ErrMalformed)
	}
	if err := cfg.validate(); err != nil {
		return nil, OutputStreamProgress{}, err
	}
	encoded := streamKeyString(key)
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, found, err := s.tombstoneRecord(encoded); err != nil {
		return nil, OutputStreamProgress{}, err
	} else if found {
		return nil, OutputStreamProgress{}, fmt.Errorf("%w: object key was deleted", ErrConflict)
	}
	record, found, err := s.outputStreamRecord(encoded)
	if err != nil {
		return nil, OutputStreamProgress{}, err
	}
	if found && header != nil && (record.Header == nil || !bytes.Equal(record.Header.DispatchTicketHash, header.DispatchTicketHash)) {
		// The stored stream is another dispatch attempt's. The caller authorized this header's
		// ticket as the task's live attempt, so the stored one was never recorded and its frames
		// will never be delivered: drop them rather than mix two attempts in one MMR.
		if err := s.retireOutputStreamLocked(encoded, record); err != nil {
			return nil, OutputStreamProgress{}, err
		}
		found = false
	}
	if found && !record.Sealed && (record.KeyID == "" || s.cipherKey == nil || record.KeyID != s.cipherKey.ID()) {
		// An unsealed stream left behind under an earlier process key cannot be decrypted and must
		// never be mixed with new ciphertext: wipe it before opening a fresh stream.
		if err := s.retireOutputStreamLocked(encoded, record); err != nil {
			return nil, OutputStreamProgress{}, err
		}
		found = false
	}
	if found && record.Sealed {
		acc, err := record.accumulator()
		if err != nil {
			return nil, OutputStreamProgress{}, err
		}
		return nil, record.progress(acc.Root()), fmt.Errorf("%w: output stream is sealed", ErrConflict)
	}
	if _, exists, err := s.metadataRecord(encoded); err != nil {
		return nil, OutputStreamProgress{}, err
	} else if exists {
		// The old whole-object upload path has already stored a complete OUTPUT: there is no stream
		// progress to report, only the conflict.
		return nil, OutputStreamProgress{Sealed: true}, fmt.Errorf("%w: output object already committed", ErrConflict)
	}
	if found && record.Uploader != uploader {
		return nil, OutputStreamProgress{}, fmt.Errorf("%w: output stream uploader", ErrUnauthorized)
	}
	// Release the old stream's reservation before taking over, otherwise the same stream would be
	// counted twice.
	if active, ok := s.outputStreams[encoded]; ok {
		active.supersedeLocked()
	}
	// The stream reserves what it may still write: the per-stream OUTPUT bound, not the 1 GiB
	// object bound (outputStreamLimit), less what it already holds.
	limit := s.cfg.outputStreamLimit()
	pending := limit
	if found {
		pending = 0
		if limit > record.TotalBytes {
			pending = limit - record.TotalBytes
		}
	}
	if err := s.admitStreamLocked(pending); err != nil {
		return nil, OutputStreamProgress{}, err
	}

	stream := &OutputStream{store: s, key: key, encoded: encoded, cfg: cfg, hash: sha256.New()}
	if found {
		acc, err := record.accumulator()
		if err != nil {
			return nil, OutputStreamProgress{}, err
		}
		file, attach, streamNonce, attachNonce, updatedRecord, err := s.reopenStreamFiles(record)
		if err != nil {
			return nil, OutputStreamProgress{}, err
		}
		record = updatedRecord
		streamKey, err := s.cipherKey.DeriveSubkey("stream", record.SpoolID)
		if err != nil {
			_ = file.Close()
			_ = attach.Close()
			return nil, OutputStreamProgress{}, fmt.Errorf("%w: derive stream subkey: %v", ErrStorage, err)
		}
		attachKey, err := s.cipherKey.DeriveSubkey("attach", record.SpoolID)
		if err != nil {
			streamKey.Zero()
			_ = file.Close()
			_ = attach.Close()
			return nil, OutputStreamProgress{}, fmt.Errorf("%w: derive stream attachment subkey: %v", ErrStorage, err)
		}
		if err := ephemeralaead.HashStreamFrames(file, s.cipherKey, "stream", record.SpoolID, record.LeafCount, record.TotalBytes, stream.hash); err != nil {
			streamKey.Zero()
			attachKey.Zero()
			_ = file.Close()
			_ = attach.Close()
			return nil, OutputStreamProgress{}, fmt.Errorf("%w: rehash stream spool: %v", ErrStorage, err)
		}
		if _, err := file.Seek(int64(record.SpoolDiskBytes), io.SeekStart); err != nil {
			streamKey.Zero()
			attachKey.Zero()
			_ = file.Close()
			_ = attach.Close()
			return nil, OutputStreamProgress{}, fmt.Errorf("%w: seek stream spool: %v", ErrStorage, err)
		}
		stream.record, stream.acc, stream.file, stream.attach = record, acc, file, attach
		stream.streamKey, stream.attachKey = streamKey, attachKey
		stream.streamNonce, stream.attachNonce = streamNonce, attachNonce
	} else {
		id, err := randomID()
		if err != nil {
			return nil, OutputStreamProgress{}, fmt.Errorf("%w: stream id: %v", ErrStorage, err)
		}
		streamKey, err := s.cipherKey.DeriveSubkey("stream", id)
		if err != nil {
			return nil, OutputStreamProgress{}, fmt.Errorf("%w: derive stream subkey: %v", ErrStorage, err)
		}
		attachKey, err := s.cipherKey.DeriveSubkey("attach", id)
		if err != nil {
			streamKey.Zero()
			return nil, OutputStreamProgress{}, fmt.Errorf("%w: derive stream attachment subkey: %v", ErrStorage, err)
		}
		file, attach, streamNonce, attachNonce, err := s.createStreamFiles(id)
		if err != nil {
			streamKey.Zero()
			attachKey.Zero()
			return nil, OutputStreamProgress{}, err
		}
		acc, err := mmr.New(nodecontract.DomainOutputMMRV1)
		if err != nil {
			streamKey.Zero()
			attachKey.Zero()
			_ = file.Close()
			_ = attach.Close()
			return nil, OutputStreamProgress{}, fmt.Errorf("%w: %v", ErrStorage, err)
		}
		stream.record = outputStreamRecord{
			Key: key, Uploader: uploader, SpoolID: id, KeyID: s.cipherKey.ID(),
			SpoolDiskBytes: ephemeralaead.StreamHeaderSize, AttachDiskBytes: ephemeralaead.StreamHeaderSize,
		}
		stream.acc, stream.file, stream.attach = acc, file, attach
		stream.streamKey, stream.attachKey = streamKey, attachKey
		stream.streamNonce, stream.attachNonce = streamNonce, attachNonce
		if err := s.persistOutputStreamRecord(encoded, stream.record); err != nil {
			streamKey.Zero()
			attachKey.Zero()
			_ = file.Close()
			_ = attach.Close()
			_ = ephemeralaead.SecureRemoveFile(s.streamPath(id))
			_ = ephemeralaead.SecureRemoveFile(s.streamAttachPath(id))
			return nil, OutputStreamProgress{}, err
		}
	}
	if header != nil {
		recorded := *header
		stream.record.Header = &recorded
	}
	s.outputStreams[encoded] = stream
	return stream, stream.record.progress(stream.acc.Root()), nil
}

func (s *Store) createStreamFiles(id string) (*os.File, *os.File, [ephemeralaead.NonceSize]byte, [ephemeralaead.NonceSize]byte, error) {
	var zeroNonce [ephemeralaead.NonceSize]byte
	path := s.streamPath(id)
	attachPath := s.streamAttachPath(id)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil, nil, zeroNonce, zeroNonce, fmt.Errorf("%w: create stream spool: %v", ErrStorage, err)
	}
	attach, err := os.OpenFile(attachPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		_ = file.Close()
		_ = ephemeralaead.SecureRemoveFile(path)
		return nil, nil, zeroNonce, zeroNonce, fmt.Errorf("%w: create stream attachment spool: %v", ErrStorage, err)
	}
	streamNonce, err := ephemeralaead.InitStreamFile(file)
	if err != nil {
		_ = file.Close()
		_ = attach.Close()
		_ = ephemeralaead.SecureRemoveFile(path)
		_ = ephemeralaead.SecureRemoveFile(attachPath)
		return nil, nil, zeroNonce, zeroNonce, fmt.Errorf("%w: init encrypted stream spool: %v", ErrStorage, err)
	}
	attachNonce, err := ephemeralaead.InitStreamFile(attach)
	if err != nil {
		_ = file.Close()
		_ = attach.Close()
		_ = ephemeralaead.SecureRemoveFile(path)
		_ = ephemeralaead.SecureRemoveFile(attachPath)
		return nil, nil, zeroNonce, zeroNonce, fmt.Errorf("%w: init encrypted stream attachment spool: %v", ErrStorage, err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = attach.Close()
		_ = ephemeralaead.SecureRemoveFile(path)
		_ = ephemeralaead.SecureRemoveFile(attachPath)
		return nil, nil, zeroNonce, zeroNonce, fmt.Errorf("%w: sync stream spool header: %v", ErrStorage, err)
	}
	if err := attach.Sync(); err != nil {
		_ = file.Close()
		_ = attach.Close()
		_ = ephemeralaead.SecureRemoveFile(path)
		_ = ephemeralaead.SecureRemoveFile(attachPath)
		return nil, nil, zeroNonce, zeroNonce, fmt.Errorf("%w: sync stream attachment header: %v", ErrStorage, err)
	}
	if err := s.directorySync(filepath.Dir(path)); err != nil {
		_ = file.Close()
		_ = attach.Close()
		_ = ephemeralaead.SecureRemoveFile(path)
		_ = ephemeralaead.SecureRemoveFile(attachPath)
		return nil, nil, zeroNonce, zeroNonce, fmt.Errorf("%w: sync stream directory: %v", ErrStorage, err)
	}
	return file, attach, streamNonce, attachNonce, nil
}

// reopenStreamFiles reopens the files of a stream. The progress is authoritative: bytes in the spool
// beyond the progress are writes that were never recorded (a crash before the batch write) and are
// truncated.
func (s *Store) reopenStreamFiles(record outputStreamRecord) (*os.File, *os.File, [ephemeralaead.NonceSize]byte, [ephemeralaead.NonceSize]byte, outputStreamRecord, error) {
	var zeroNonce [ephemeralaead.NonceSize]byte
	file, err := os.OpenFile(s.streamPath(record.SpoolID), os.O_RDWR, 0o600)
	if err != nil {
		return nil, nil, zeroNonce, zeroNonce, record, fmt.Errorf("%w: reopen stream spool: %v", ErrStorage, err)
	}
	// The attachment file is opened with O_CREATE: a stream that has not received any attachment may
	// not have this file (an old record, or it was cleaned up), and a missing file should not make
	// resumption fail.
	attach, err := os.OpenFile(s.streamAttachPath(record.SpoolID), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		_ = file.Close()
		return nil, nil, zeroNonce, zeroNonce, record, fmt.Errorf("%w: reopen stream attachment spool: %v", ErrStorage, err)
	}
	streamNonce, err := ephemeralaead.ReadStreamFileHeader(file)
	if err != nil {
		_ = file.Close()
		_ = attach.Close()
		return nil, nil, zeroNonce, zeroNonce, record, fmt.Errorf("%w: stream spool header invalid: %v", ErrStorage, err)
	}
	attachInfo, err := attach.Stat()
	if err != nil {
		_ = file.Close()
		_ = attach.Close()
		return nil, nil, zeroNonce, zeroNonce, record, fmt.Errorf("%w: stat stream attachment spool: %v", ErrStorage, err)
	}
	var attachNonce [ephemeralaead.NonceSize]byte
	if attachInfo.Size() == 0 && record.AttachBytes == 0 {
		attachNonce, err = ephemeralaead.InitStreamFile(attach)
		if err != nil {
			_ = file.Close()
			_ = attach.Close()
			return nil, nil, zeroNonce, zeroNonce, record, fmt.Errorf("%w: init attachment spool header: %v", ErrStorage, err)
		}
		record.AttachDiskBytes = ephemeralaead.StreamHeaderSize
	} else {
		attachNonce, err = ephemeralaead.ReadStreamFileHeader(attach)
		if err != nil {
			_ = file.Close()
			_ = attach.Close()
			return nil, nil, zeroNonce, zeroNonce, record, fmt.Errorf("%w: stream attachment header invalid: %v", ErrStorage, err)
		}
	}
	if record.SpoolDiskBytes < ephemeralaead.StreamHeaderSize {
		_ = file.Close()
		_ = attach.Close()
		return nil, nil, zeroNonce, zeroNonce, record, fmt.Errorf("%w: stream spool recorded offset below header", ErrStorage)
	}
	if record.AttachDiskBytes < ephemeralaead.StreamHeaderSize {
		record.AttachDiskBytes = ephemeralaead.StreamHeaderSize
	}
	for _, item := range []struct {
		file *os.File
		size uint64
		name string
	}{{file, record.SpoolDiskBytes, "spool"}, {attach, record.AttachDiskBytes, "attachment spool"}} {
		info, err := item.file.Stat()
		if err != nil || uint64(info.Size()) < item.size {
			_ = file.Close()
			_ = attach.Close()
			return nil, nil, zeroNonce, zeroNonce, record, fmt.Errorf("%w: stream %s shorter than recorded progress", ErrStorage, item.name)
		}
		if uint64(info.Size()) > item.size {
			if err := item.file.Truncate(int64(item.size)); err != nil {
				_ = file.Close()
				_ = attach.Close()
				return nil, nil, zeroNonce, zeroNonce, record, fmt.Errorf("%w: truncate stream %s: %v", ErrStorage, item.name, err)
			}
		}
	}
	if _, err := attach.Seek(int64(record.AttachDiskBytes), io.SeekStart); err != nil {
		_ = file.Close()
		_ = attach.Close()
		return nil, nil, zeroNonce, zeroNonce, record, fmt.Errorf("%w: seek stream attachment spool: %v", ErrStorage, err)
	}
	return file, attach, streamNonce, attachNonce, record, nil
}

// Progress returns the current progress (wire OutputStreamProgressV1).
func (st *OutputStream) Progress() OutputStreamProgress { return st.record.progress(st.acc.Root()) }

// Key returns the object key of this stream.
func (st *OutputStream) Key() ObjectKey { return st.key }

func (st *OutputStream) usable() error {
	if st.superseded {
		return fmt.Errorf("%w: output stream superseded by a newer connection", ErrConflict)
	}
	if st.closed {
		return fmt.Errorf("%w: output stream is closed", ErrMalformed)
	}
	return nil
}

// Append receives one chunk: it runs checks (2)(3)(4) (check (1), the signature, is done in the
// Service layer), then appends the text and the attachment, persists the chunk record and the
// progress in one atomic batch write, and returns the root after the append. Any failed check
// returns an error; persisted chunks are not rolled back and the stream becomes unusable (the caller
// closes it).
func (st *OutputStream) Append(_ context.Context, chunk OutputChunk) (mmr.Hash, error) {
	if err := st.usable(); err != nil {
		return mmr.Hash{}, err
	}
	expected := uint64(0)
	if st.record.Received {
		expected = st.record.LastSeq + 1
	}
	switch {
	case chunk.Seq != expected:
		return mmr.Hash{}, st.fail(fmt.Errorf("%w: chunk seq %d, expected %d", ErrMalformed, chunk.Seq, expected))
	case st.record.Received && chunk.CumulativeGeneratedTokens < st.record.LastTokens:
		return mmr.Hash{}, st.fail(fmt.Errorf("%w: cumulative_generated_tokens %d below the previous %d", ErrMalformed,
			chunk.CumulativeGeneratedTokens, st.record.LastTokens))
	case st.record.LastFrameShort:
		return mmr.Hash{}, st.fail(fmt.Errorf("%w: only fin may follow a short chunk", ErrMalformed))
	case len(chunk.MMRRoot) != sha256.Size:
		return mmr.Hash{}, st.fail(fmt.Errorf("%w: chunk mmr_root", ErrMalformed))
	// Phase 0 requires both attachment and attachment_signature to be empty; anything non-empty fails
	// closed. Neither field enters the MMR leaf (a leaf covers only the text), so letting them
	// through would carry bytes nobody committed to along with a signed output stream.
	case len(chunk.Attachment) != 0 || len(chunk.AttachmentSignature) != 0:
		return mmr.Hash{}, st.fail(fmt.Errorf("%w: attachment is not available in Phase 0", ErrMalformed))
	case uint64(len(chunk.Text)) > st.cfg.MaxFrameBytes || uint64(len(chunk.Attachment)) > st.cfg.MaxAttachmentBytes:
		return mmr.Hash{}, st.fail(fmt.Errorf("%w: chunk exceeds frame or attachment limit", ErrCapacity))
	case st.record.LeafCount >= st.cfg.MaxLeaves:
		return mmr.Hash{}, st.fail(fmt.Errorf("%w: output leaf count limit", ErrCapacity))
	case st.record.TotalBytes > st.store.cfg.outputStreamLimit() || uint64(len(chunk.Text)) > st.store.cfg.outputStreamLimit()-st.record.TotalBytes:
		return mmr.Hash{}, st.fail(fmt.Errorf("%w: output stream limit (task_data.output_stream.max_stream_bytes)", ErrCapacity))
	}
	candidate := st.acc.Clone()
	root := candidate.Append(chunk.Text)
	if !bytes.Equal(root[:], chunk.MMRRoot) {
		return mmr.Hash{}, st.fail(fmt.Errorf("%w: chunk mmr_root does not match recomputed prefix root", ErrHashMismatch))
	}
	sealedText, err := ephemeralaead.SealStreamFrame(st.streamKey, st.streamNonce, "stream", st.record.SpoolID, chunk.Seq, chunk.Text)
	if err != nil {
		return mmr.Hash{}, st.fail(fmt.Errorf("%w: encrypt stream chunk: %v", ErrStorage, err))
	}
	if _, err := st.file.Write(sealedText); err != nil {
		return mmr.Hash{}, st.fail(fmt.Errorf("%w: write stream spool: %v", ErrStorage, err))
	}
	if err := st.file.Sync(); err != nil {
		return mmr.Hash{}, st.fail(fmt.Errorf("%w: sync stream spool: %v", ErrStorage, err))
	}
	frame := outputFrameRecord{
		Seq: chunk.Seq, Offset: st.record.TotalBytes, Length: uint32(len(chunk.Text)),
		DiskOffset: st.record.SpoolDiskBytes, Root: hex.EncodeToString(root[:]),
		Signature:          append([]byte(nil), chunk.WorkerSignature...),
		DispatchTicketHash: append([]byte(nil), chunk.DispatchTicketHash...),
		CumulativeTokens:   chunk.CumulativeGeneratedTokens,
	}
	next := st.record
	next.SpoolDiskBytes += uint64(len(sealedText))
	if len(chunk.Attachment) > 0 {
		sealedAttach, aErr := ephemeralaead.SealStreamFrame(st.attachKey, st.attachNonce, "attach", st.record.SpoolID, st.record.AttachFrames, chunk.Attachment)
		if aErr != nil {
			return mmr.Hash{}, st.fail(fmt.Errorf("%w: encrypt stream attachment: %v", ErrStorage, aErr))
		}
		if _, err := st.attach.Write(sealedAttach); err != nil {
			return mmr.Hash{}, st.fail(fmt.Errorf("%w: write stream attachment: %v", ErrStorage, err))
		}
		if err := st.attach.Sync(); err != nil {
			return mmr.Hash{}, st.fail(fmt.Errorf("%w: sync stream attachment: %v", ErrStorage, err))
		}
		frame.AttachmentOffset = st.record.AttachBytes
		frame.AttachmentLength = uint32(len(chunk.Attachment))
		frame.AttachmentDiskOffset = st.record.AttachDiskBytes
		frame.AttachmentFrameSeq = st.record.AttachFrames
		frame.AttachmentSignature = append([]byte(nil), chunk.AttachmentSignature...)
		next.AttachBytes += uint64(len(chunk.Attachment))
		next.AttachDiskBytes += uint64(len(sealedAttach))
		next.AttachFrames++
	}
	next.Received, next.LastSeq, next.LastTokens = true, chunk.Seq, chunk.CumulativeGeneratedTokens
	next.TotalBytes += uint64(len(chunk.Text))
	next.LeafCount++
	minFrameBytes := st.cfg.MinFrameBytes
	if minFrameBytes == 0 {
		minFrameBytes = DefaultMinOutputStreamFrameBytes
	}
	next.LastFrameShort = uint64(len(chunk.Text)) < minFrameBytes
	next.Peaks = next.Peaks[:0:0]
	for _, p := range candidate.Peaks() {
		next.Peaks = append(next.Peaks, hex.EncodeToString(p[:]))
	}
	if err := st.store.persistOutputFrame(st.encoded, frame, next); err != nil {
		return mmr.Hash{}, st.fail(err)
	}
	_, _ = st.hash.Write(chunk.Text)
	st.record, st.acc = next, candidate
	return root, nil
}

// AppendAttachment encrypts and appends an attachment for an already persisted frame seq into the
// stream's .attach spool, updating the frame record and stream progress atomically.
func (st *OutputStream) AppendAttachment(_ context.Context, seq uint64, attachment, signature []byte) error {
	if err := st.usable(); err != nil {
		return err
	}
	switch {
	case len(attachment) == 0:
		return st.fail(fmt.Errorf("%w: empty stream attachment", ErrMalformed))
	case uint64(len(attachment)) > st.cfg.MaxAttachmentBytes:
		return st.fail(fmt.Errorf("%w: attachment exceeds MaxAttachmentBytes", ErrCapacity))
	case !st.record.Received || seq > st.record.LastSeq:
		return st.fail(fmt.Errorf("%w: attachment seq %d out of persisted range", ErrMalformed, seq))
	}
	frame, found, err := st.store.outputFrameRecord(st.encoded, seq)
	if err != nil {
		return st.fail(err)
	}
	if !found {
		return st.fail(fmt.Errorf("%w: output frame %d missing", ErrStorage, seq))
	}
	if frame.AttachmentLength != 0 {
		return st.fail(fmt.Errorf("%w: frame %d already carries an attachment", ErrConflict, seq))
	}
	sealedAttach, err := ephemeralaead.SealStreamFrame(st.attachKey, st.attachNonce, "attach", st.record.SpoolID, st.record.AttachFrames, attachment)
	if err != nil {
		return st.fail(fmt.Errorf("%w: encrypt stream attachment: %v", ErrStorage, err))
	}
	if _, err := st.attach.Write(sealedAttach); err != nil {
		return st.fail(fmt.Errorf("%w: write stream attachment: %v", ErrStorage, err))
	}
	if err := st.attach.Sync(); err != nil {
		return st.fail(fmt.Errorf("%w: sync stream attachment: %v", ErrStorage, err))
	}
	frame.AttachmentOffset = st.record.AttachBytes
	frame.AttachmentLength = uint32(len(attachment))
	frame.AttachmentDiskOffset = st.record.AttachDiskBytes
	frame.AttachmentFrameSeq = st.record.AttachFrames
	frame.AttachmentSignature = append([]byte(nil), signature...)

	next := st.record
	next.AttachBytes += uint64(len(attachment))
	next.AttachDiskBytes += uint64(len(sealedAttach))
	next.AttachFrames++
	if err := st.store.persistOutputFrame(st.encoded, frame, next); err != nil {
		return st.fail(err)
	}
	st.record = next
	return nil
}

// Finish receives the Fin: final_seq and the root must both match; the spool is promoted to a blob,
// the metadata becomes READY, output_hash is filled with the MMR root, and the chunk boundaries and
// leaf count are stored with it.
func (st *OutputStream) Finish(ctx context.Context, fin OutputFin) (Metadata, error) {
	if err := st.usable(); err != nil {
		return Metadata{}, err
	}
	if !st.record.Received {
		return Metadata{}, st.fail(fmt.Errorf("%w: fin before any chunk", ErrMalformed))
	}
	if fin.FinalSeq != st.record.LastSeq {
		return Metadata{}, st.fail(fmt.Errorf("%w: fin final_seq %d, expected %d", ErrMalformed, fin.FinalSeq, st.record.LastSeq))
	}
	root := st.acc.Root()
	if !bytes.Equal(root[:], fin.OutputMMRRoot) {
		return Metadata{}, st.fail(fmt.Errorf("%w: fin output_mmr_root does not match recomputed root", ErrHashMismatch))
	}
	chunkLengths, err := st.store.chunkLengths(st.encoded, st.record.LeafCount)
	if err != nil {
		return Metadata{}, st.fail(err)
	}
	if err := st.file.Sync(); err != nil {
		return Metadata{}, st.fail(fmt.Errorf("%w: sync stream spool: %v", ErrStorage, err))
	}
	if err := st.file.Close(); err != nil {
		st.file = nil
		return Metadata{}, st.fail(fmt.Errorf("%w: close stream spool: %v", ErrStorage, err))
	}
	st.file = nil
	contentHash := hex.EncodeToString(st.hash.Sum(nil))
	spoolPath := st.store.streamPath(st.record.SpoolID)
	blobPath := st.store.blobPath(contentHash)

	st.store.maintenance.RLock()
	defer st.store.maintenance.RUnlock()
	st.store.mu.Lock()
	muLocked := true
	defer func() {
		if muLocked {
			st.store.mu.Unlock()
		}
	}()
	if _, found, err := st.store.tombstoneRecord(st.encoded); err != nil {
		return Metadata{}, st.failLocked(err)
	} else if found {
		return Metadata{}, st.failLocked(fmt.Errorf("%w: object key was deleted", ErrConflict))
	}
	if err := os.MkdirAll(filepath.Dir(blobPath), 0o700); err != nil {
		return Metadata{}, st.failLocked(fmt.Errorf("%w: create blob directory: %v", ErrStorage, err))
	}
	if _, err := os.Stat(blobPath); err == nil {
		validSameKey, sizeConflict, matchErr := ephemeralaead.MatchesBlobFile(blobPath, st.record.TotalBytes, st.store.cipherKey)
		if matchErr != nil {
			return Metadata{}, st.failLocked(fmt.Errorf("%w: inspect blob: %v", ErrStorage, matchErr))
		}
		if sizeConflict {
			return Metadata{}, st.failLocked(fmt.Errorf("%w: content-addressed blob size conflict", ErrConflict))
		}
		if !validSameKey {
			encPath := spoolPath + ".enc"
			if err := ephemeralaead.TranscodeStreamToBlobFile(
				spoolPath, encPath, st.store.cipherKey, "stream", st.record.SpoolID, st.record.LeafCount, st.record.TotalBytes, st.store.fileSync,
			); err != nil {
				return Metadata{}, st.failLocked(fmt.Errorf("%w: encrypt stream blob: %v", ErrStorage, err))
			}
			if err := os.Rename(encPath, blobPath); err != nil {
				_ = ephemeralaead.SecureRemoveFile(encPath)
				return Metadata{}, st.failLocked(fmt.Errorf("%w: refresh encrypted stream blob: %v", ErrStorage, err))
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return Metadata{}, st.failLocked(fmt.Errorf("%w: inspect blob: %v", ErrStorage, err))
	} else {
		encPath := spoolPath + ".enc"
		if err := ephemeralaead.TranscodeStreamToBlobFile(
			spoolPath, encPath, st.store.cipherKey, "stream", st.record.SpoolID, st.record.LeafCount, st.record.TotalBytes, st.store.fileSync,
		); err != nil {
			return Metadata{}, st.failLocked(fmt.Errorf("%w: encrypt stream blob: %v", ErrStorage, err))
		}
		if err := os.Rename(encPath, blobPath); err != nil {
			_ = ephemeralaead.SecureRemoveFile(encPath)
			return Metadata{}, st.failLocked(fmt.Errorf("%w: commit stream blob: %v", ErrStorage, err))
		}
	}
	if err := st.store.directorySync(filepath.Dir(blobPath)); err != nil {
		return Metadata{}, st.failLocked(fmt.Errorf("%w: sync directory: %v", ErrStorage, err))
	}
	// The object identity is only completed at Fin. The content_hash of an OUTPUT is exactly its
	// output_hash (the closed-set semantics of TaskDataObjectRefV1), and for streamed output output_hash
	// is the MMR root — the Worker's InferReceipt, the lookup in FinalizeTaskResult and the user's
	// fetch all locate the object by that root. The SHA-256 of the concatenated content is used only
	// to content-address the blob file (BlobHash); it enters neither the object identity nor any
	// interface.
	// A stream in transfer is located by (task_hash, session, task); once finalized the object is
	// located by its full object ref.
	rootHex := hex.EncodeToString(root[:])
	objectKey := st.key
	objectKey.ContentHash = rootHex
	meta := Metadata{
		Key: objectKey, Uploader: st.record.Uploader, SemanticHash: rootHex, SizeBytes: st.record.TotalBytes,
		// Fin only proves that the OUTPUT bytes are fully persisted and that the root can be computed;
		// it cannot prove they agree with the Receipt and the Worker manifest — that is
		// FinalizeTaskResult's job, so this stops at STORED.
		MediaType: OutputStreamMediaType, State: StateStored, RetentionStatus: RetentionActive,
		OutputMMRRoot: rootHex, ChunkLengths: chunkLengths, OutputLeafCount: st.record.LeafCount,
	}
	record := metadataRecord{Metadata: meta, BlobHash: contentHash}
	raw, err := json.Marshal(record)
	if err != nil {
		return Metadata{}, st.failLocked(fmt.Errorf("%w: encode stream metadata: %v", ErrStorage, err))
	}
	sealed := st.record
	sealed.Sealed = true
	sealed.ContentHash = rootHex
	sealed.FinishReason = fin.FinishReason
	sealed.FinWorkerSignature = append([]byte(nil), fin.WorkerSignature...)
	sealed.FinDispatchTicket = append([]byte(nil), fin.DispatchTicketHash...)
	progress, err := json.Marshal(sealed)
	if err != nil {
		return Metadata{}, st.failLocked(fmt.Errorf("%w: encode output stream: %v", ErrStorage, err))
	}
	// The metadata and "the stream is sealed" are written in the same atomic batch: the object can
	// never be READY while the stream can still be appended to.
	indexed, err := json.Marshal(objectKey)
	if err != nil {
		return Metadata{}, st.failLocked(fmt.Errorf("%w: encode object index: %v", ErrStorage, err))
	}
	if err := st.store.backend.WriteBatch(
		kv.WriteOp{NS: kv.NSTaskDataMetadata, Key: objectKeyString(objectKey), Val: raw},
		kv.WriteOp{NS: kv.NSTaskDataObjectIndex,
			Key: objectIndexKey(objectKey.SessionID, objectKey.TaskID, objectKey.Kind), Val: indexed},
		kv.WriteOp{NS: kv.NSTaskDataOutputStream, Key: st.encoded, Val: progress},
	); err != nil {
		return Metadata{}, st.failLocked(fmt.Errorf("%w: persist stream metadata: %v", ErrStorage, err))
	}
	st.store.noteBlobReferenced(contentHash)
	st.record = sealed
	if st.streamKey != nil {
		st.streamKey.Zero()
		st.streamKey = nil
	}
	if st.attachKey != nil {
		st.attachKey.Zero()
		st.attachKey = nil
	}
	if st.attach != nil {
		_ = st.attach.Sync()
		_ = st.attach.Close()
		st.attach = nil
	}
	if sealed.AttachBytes == 0 {
		_ = ephemeralaead.SecureRemoveFile(st.store.streamAttachPath(sealed.SpoolID))
	}
	st.closed = true
	delete(st.store.outputStreams, st.encoded)
	muLocked = false
	st.store.mu.Unlock()

	st.store.wipeSealedSpool(spoolPath, sealed.SpoolID)
	_ = ctx
	return cloneMetadata(meta), nil
}

// OutputStreamMediaType is the media type of a streamed OUTPUT object: the leaves are the UTF-8
// bytes of the TEXT component.
const OutputStreamMediaType = "text/plain; charset=utf-8"

// Close closes this stream on an error or a broken connection: the files are closed, the progress
// and chunk records are kept, and the capacity reservation is released.
func (st *OutputStream) Close() {
	st.store.mu.Lock()
	defer st.store.mu.Unlock()
	st.closeLocked()
}

func (st *OutputStream) fail(err error) error {
	st.store.mu.Lock()
	defer st.store.mu.Unlock()
	return st.failLocked(err)
}

func (st *OutputStream) failLocked(err error) error {
	st.closeLocked()
	return err
}

func (st *OutputStream) closeLocked() {
	st.closeFilesLocked()
	st.closed = true
	if current, ok := st.store.outputStreams[st.encoded]; ok && current == st {
		delete(st.store.outputStreams, st.encoded)
	}
}

// supersedeLocked invalidates the stream of the old connection and gives up its capacity
// reservation; persisted chunks are left untouched.
func (st *OutputStream) supersedeLocked() {
	st.superseded = true
	st.closeFilesLocked()
	if current, ok := st.store.outputStreams[st.encoded]; ok && current == st {
		delete(st.store.outputStreams, st.encoded)
	}
}

func (st *OutputStream) closeFilesLocked() {
	if st.streamKey != nil {
		st.streamKey.Zero()
		st.streamKey = nil
	}
	if st.attachKey != nil {
		st.attachKey.Zero()
		st.attachKey = nil
	}
	if st.file != nil {
		_ = st.file.Close()
		st.file = nil
	}
	if st.attach != nil {
		_ = st.attach.Close()
		st.attach = nil
	}
}

// OutputStreamProgressOf reads the stream progress of key (without opening the stream). When there
// is no stream it returns found=false.
func (s *Store) OutputStreamProgressOf(_ context.Context, key ObjectKey) (OutputStreamProgress, bool, error) {
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	record, found, err := s.outputStreamRecord(streamKeyString(key))
	if err != nil || !found {
		return OutputStreamProgress{}, false, err
	}
	acc, err := record.accumulator()
	if err != nil {
		return OutputStreamProgress{}, false, err
	}
	return record.progress(acc.Root()), true, nil
}

// SealedOutputFinishReason returns the finish_reason of the Fin that sealed the stream behind key,
// the OUTPUT ref whose content_hash is the stream's MMR root. found=false means this Builder holds
// no sealed stream with that root (not streamed, not finished, or a different root).
// SealedOutputFin returns the Worker's Fin of the sealed stream whose root is key's content_hash, as
// received, so metadata can carry the same signed frame subscribers are replayed.
func (s *Store) SealedOutputFin(_ context.Context, key ObjectKey) (OutputFin, bool, error) {
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	record, found, err := s.outputStreamRecord(streamKeyString(key))
	if err != nil || !found || !record.Sealed || record.ContentHash != key.ContentHash || record.LeafCount == 0 {
		return OutputFin{}, false, err
	}
	root, err := hex.DecodeString(record.ContentHash)
	if err != nil {
		return OutputFin{}, false, fmt.Errorf("%w: persisted output root", ErrStorage)
	}
	return OutputFin{
		FinalSeq: record.LeafCount - 1, OutputMMRRoot: root, FinishReason: record.FinishReason,
		WorkerSignature:    append([]byte(nil), record.FinWorkerSignature...),
		DispatchTicketHash: append([]byte(nil), record.FinDispatchTicket...),
	}, true, nil
}

func (s *Store) SealedOutputFinishReason(_ context.Context, key ObjectKey) (uint32, bool, error) {
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	record, found, err := s.outputStreamRecord(streamKeyString(key))
	if err != nil || !found || !record.Sealed || record.ContentHash != key.ContentHash {
		return 0, false, err
	}
	return record.FinishReason, true, nil
}

// OutputFrames replays the persisted chunks of key (seq > afterSeq; a nil afterSeq means from the
// beginning) and appends the Fin at the end when the stream is sealed. The text is read by offset
// from the spool (in progress) or the blob (sealed), and the attachment from the .attach file of the
// same name.
func (s *Store) OutputFrames(_ context.Context, key ObjectKey, afterSeq *uint64) ([]OutputFrame, error) {
	return s.outputFrames(key, afterSeq, 0)
}

// outputFrames is OutputFrames stopping once the chunk text read reaches maxBytes (0: no limit),
// with at least one chunk; the Fin is appended only when every chunk after afterSeq was read.
func (s *Store) outputFrames(key ObjectKey, afterSeq *uint64, maxBytes int) ([]OutputFrame, error) {
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	encoded := streamKeyString(key)
	record, found, err := s.outputStreamRecord(encoded)
	if err != nil || !found {
		return nil, err
	}
	file, releaseData, err := s.openStreamData(record)
	if errors.Is(err, os.ErrNotExist) && !record.Sealed {
		// Finish encrypts the spool into the blob store and marks the record sealed under s.mu.
		// Once s.mu is free, the record read again names the sealed blob.
		s.mu.Lock()
		record, found, err = s.outputStreamRecord(encoded)
		if err == nil && found {
			file, releaseData, err = s.openStreamData(record)
		}
		s.mu.Unlock()
		if err == nil && !found {
			return nil, nil
		}
	}
	if err != nil {
		return nil, err
	}
	defer releaseData()
	var magicProbe [len(ephemeralaead.StreamMagic)]byte
	nMagic, _ := file.ReadAt(magicProbe[:], 0)
	isEncryptedStreamSpool := nMagic == len(ephemeralaead.StreamMagic) && ephemeralaead.HasStreamMagic(magicProbe[:])

	var attach *os.File
	var attachIsStreamSpool bool
	if record.AttachBytes > 0 {
		attach, err = os.Open(s.streamAttachPath(record.SpoolID))
		if err != nil {
			return nil, fmt.Errorf("%w: open stream attachments: %v", ErrStorage, err)
		}
		defer attach.Close()
		var attachProbe [len(ephemeralaead.StreamMagic)]byte
		nAttach, _ := attach.ReadAt(attachProbe[:], 0)
		attachIsStreamSpool = nAttach == len(ephemeralaead.StreamMagic) && ephemeralaead.HasStreamMagic(attachProbe[:])
	}
	start := uint64(0)
	if afterSeq != nil {
		start = *afterSeq + 1
	}
	frames := make([]OutputFrame, 0, min(record.LeafCount-min(start, record.LeafCount), 1024)+1)
	size, complete := 0, true
	for seq := start; seq < record.LeafCount; seq++ {
		frame, found, err := s.outputFrameRecord(encoded, seq)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("%w: output frame %d missing", ErrStorage, seq)
		}
		if maxBytes > 0 && len(frames) > 0 && size+int(frame.Length) > maxBytes {
			complete = false
			break
		}
		size += int(frame.Length)
		var text []byte
		if isEncryptedStreamSpool {
			text, err = ephemeralaead.ReadStreamFrameAt(file, s.cipherKey, "stream", record.SpoolID, frame.DiskOffset, seq, frame.Length)
		} else {
			text, err = ephemeralaead.ReadFileSection(file, s.cipherKey, frame.Offset, uint64(frame.Length))
		}
		if err != nil {
			return nil, fmt.Errorf("%w: read stream chunk %d: %v", ErrStorage, seq, err)
		}
		root, err := hex.DecodeString(frame.Root)
		if err != nil {
			return nil, fmt.Errorf("%w: persisted chunk root", ErrStorage)
		}
		chunk := &OutputChunk{
			Seq: seq, Text: text, MMRRoot: root,
			WorkerSignature:           append([]byte(nil), frame.Signature...),
			AttachmentSignature:       append([]byte(nil), frame.AttachmentSignature...),
			DispatchTicketHash:        append([]byte(nil), frame.DispatchTicketHash...),
			CumulativeGeneratedTokens: frame.CumulativeTokens,
		}
		if frame.AttachmentLength > 0 {
			if attachIsStreamSpool {
				chunk.Attachment, err = ephemeralaead.ReadStreamFrameAt(
					attach, s.cipherKey, "attach", record.SpoolID, frame.AttachmentDiskOffset, frame.AttachmentFrameSeq, frame.AttachmentLength,
				)
			} else {
				chunk.Attachment, err = ephemeralaead.ReadFileSection(attach, s.cipherKey, frame.AttachmentOffset, uint64(frame.AttachmentLength))
			}
			if err != nil {
				return nil, fmt.Errorf("%w: read stream attachment %d: %v", ErrStorage, seq, err)
			}
		}
		frames = append(frames, OutputFrame{Chunk: chunk})
	}
	if record.Sealed && record.Received && complete {
		acc, err := record.accumulator()
		if err != nil {
			return nil, err
		}
		root := acc.Root()
		frames = append(frames, OutputFrame{Fin: &OutputFin{
			FinalSeq: record.LastSeq, OutputMMRRoot: root[:],
			FinishReason: record.FinishReason, WorkerSignature: append([]byte(nil), record.FinWorkerSignature...),
			DispatchTicketHash: append([]byte(nil), record.FinDispatchTicket...),
		}})
	}
	return frames, nil
}

type spoolReadRef struct {
	readers     int
	wipeOnClose bool
	spoolID     string
}

func (s *Store) acquireSpoolRead(path string) {
	s.spoolRefsMu.Lock()
	if s.spoolRefs == nil {
		s.spoolRefs = make(map[string]*spoolReadRef)
	}
	ref := s.spoolRefs[path]
	if ref == nil {
		ref = &spoolReadRef{}
		s.spoolRefs[path] = ref
	}
	ref.readers++
	s.spoolRefsMu.Unlock()
}

func (s *Store) releaseSpoolRead(path string) {
	s.spoolRefsMu.Lock()
	ref := s.spoolRefs[path]
	if ref == nil {
		s.spoolRefsMu.Unlock()
		return
	}
	ref.readers--
	wipe := ref.readers <= 0 && ref.wipeOnClose
	spoolID := ref.spoolID
	if ref.readers <= 0 {
		delete(s.spoolRefs, path)
	}
	s.spoolRefsMu.Unlock()
	if wipe {
		s.removeSpoolPath(path, spoolID)
	}
}

func (s *Store) wipeSealedSpool(path, spoolID string) {
	s.spoolRefsMu.Lock()
	ref := s.spoolRefs[path]
	if ref != nil && ref.readers > 0 {
		ref.wipeOnClose = true
		ref.spoolID = spoolID
		s.spoolRefsMu.Unlock()
		return
	}
	delete(s.spoolRefs, path)
	s.spoolRefsMu.Unlock()
	s.removeSpoolPath(path, spoolID)
}

func (s *Store) removeSpoolPath(path, spoolID string) {
	err := ephemeralaead.SecureRemoveFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		s.log.Error("sealed stream spool cleanup failed", "spool_id", spoolID, "err", err)
		return
	}
	if syncErr := s.directorySync(filepath.Dir(path)); syncErr != nil {
		s.log.Error("sealed stream directory sync failed", "spool_id", spoolID, "err", syncErr)
	}
}

// openStreamData opens the chunk text of a stream: the spool while it is in progress, the blob
// once sealed. A missing file comes back wrapping os.ErrNotExist.
func (s *Store) openStreamData(record outputStreamRecord) (*os.File, func(), error) {
	path := s.streamPath(record.SpoolID)
	trackSpool := !record.Sealed
	if record.Sealed {
		// Once sealed the metadata lives under the full object ref key, not the stream key. The ref is
		// the one recorded when the stream was opened (it carries task_hash) — the key the subscriber
		// passes in has only session and task.
		objectKey := record.Key
		objectKey.ContentHash = record.ContentHash
		meta, metaFound, err := s.metadataRecord(objectKeyString(objectKey))
		if err != nil {
			return nil, nil, err
		}
		if !metaFound {
			return nil, nil, fmt.Errorf("%w: sealed stream without metadata", ErrStorage)
		}
		path = s.blobPath(meta.BlobHash)
	}
	if trackSpool {
		s.acquireSpoolRead(path)
	}
	file, err := os.Open(path)
	if err != nil {
		if trackSpool {
			s.releaseSpoolRead(path)
		}
		return nil, nil, fmt.Errorf("%w: open stream data: %w", ErrStorage, err)
	}
	release := func() {
		_ = file.Close()
		if trackSpool {
			s.releaseSpoolRead(path)
		}
	}
	return file, release, nil
}

// chunkLengths reads back the byte count of each chunk in order (chunk_lengths of
// GetTaskDataMetadata).
func (s *Store) chunkLengths(encoded string, leafCount uint64) ([]uint32, error) {
	lengths := make([]uint32, 0, leafCount)
	for seq := uint64(0); seq < leafCount; seq++ {
		frame, found, err := s.outputFrameRecord(encoded, seq)
		if err != nil {
			return nil, err
		}
		if !found {
			return nil, fmt.Errorf("%w: output frame %d missing", ErrStorage, seq)
		}
		lengths = append(lengths, frame.Length)
	}
	return lengths, nil
}

func (s *Store) outputStreamRecord(encoded string) (outputStreamRecord, bool, error) {
	raw, found, err := s.backend.GetWithError(kv.NSTaskDataOutputStream, encoded)
	if err != nil {
		return outputStreamRecord{}, false, fmt.Errorf("%w: read output stream: %v", ErrStorage, err)
	}
	if !found {
		return outputStreamRecord{}, false, nil
	}
	var record outputStreamRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return outputStreamRecord{}, false, fmt.Errorf("%w: decode output stream: %v", ErrStorage, err)
	}
	return record, true, nil
}

func (s *Store) outputFrameRecord(encoded string, seq uint64) (outputFrameRecord, bool, error) {
	raw, found, err := s.backend.GetWithError(kv.NSTaskDataOutputFrame, outputFrameKey(encoded, seq))
	if err != nil {
		return outputFrameRecord{}, false, fmt.Errorf("%w: read output frame: %v", ErrStorage, err)
	}
	if !found {
		return outputFrameRecord{}, false, nil
	}
	var record outputFrameRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return outputFrameRecord{}, false, fmt.Errorf("%w: decode output frame: %v", ErrStorage, err)
	}
	return record, true, nil
}

func (s *Store) persistOutputStreamRecord(encoded string, record outputStreamRecord) error {
	raw, err := json.Marshal(record)
	if err == nil {
		err = s.backend.Set(kv.NSTaskDataOutputStream, encoded, raw)
	}
	if err != nil {
		return fmt.Errorf("%w: persist output stream: %v", ErrStorage, err)
	}
	return nil
}

// persistOutputFrame writes the chunk record and the progress to disk in one atomic batch
// ("the same transaction").
func (s *Store) persistOutputFrame(encoded string, frame outputFrameRecord, progress outputStreamRecord) error {
	frameRaw, err := json.Marshal(frame)
	if err != nil {
		return fmt.Errorf("%w: encode output frame: %v", ErrStorage, err)
	}
	progressRaw, err := json.Marshal(progress)
	if err != nil {
		return fmt.Errorf("%w: encode output stream: %v", ErrStorage, err)
	}
	if err := s.backend.WriteBatch(
		kv.WriteOp{NS: kv.NSTaskDataOutputFrame, Key: outputFrameKey(encoded, frame.Seq), Val: frameRaw},
		kv.WriteOp{NS: kv.NSTaskDataOutputStream, Key: encoded, Val: progressRaw},
	); err != nil {
		return fmt.Errorf("%w: persist output frame: %v", ErrStorage, err)
	}
	return nil
}

// recoverOutputStreams reconciles stream spool files on startup:
// - Streams opened under the current ephemeral process key keep their encrypted spool files so
//   same-process resumption can continue.
// - Unsealed streams or attachments left behind by an earlier process instance (different or empty
//   KeyID, or lacking a valid encrypted stream header) cannot be decrypted under the newly
//   generated process key: their kv records and spool files are immediately zero-wiped and removed.
func (s *Store) recoverOutputStreams() error {
	activeKeyID := ""
	if s.cipherKey != nil {
		activeKeyID = s.cipherKey.ID()
	}
	referenced := make(map[string]struct{})
	var staleUnsealed []string
	var decodeErr error
	if err := s.backend.Scan(kv.NSTaskDataOutputStream, func(encoded string, raw []byte) bool {
		var record outputStreamRecord
		if err := json.Unmarshal(raw, &record); err != nil {
			decodeErr = fmt.Errorf("%w: decode output stream: %v", ErrStorage, err)
			return false
		}
		sameKey := activeKeyID != "" && record.KeyID == activeKeyID
		if !record.Sealed {
			streamPath := s.streamPath(record.SpoolID)
			if sameKey && ephemeralaead.FileHasStreamMagic(streamPath) {
				referenced[streamPath] = struct{}{}
				referenced[s.streamAttachPath(record.SpoolID)] = struct{}{}
			} else {
				staleUnsealed = append(staleUnsealed, encoded)
			}
		} else if record.AttachBytes > 0 {
			attachPath := s.streamAttachPath(record.SpoolID)
			if sameKey && ephemeralaead.FileHasStreamMagic(attachPath) {
				referenced[attachPath] = struct{}{}
			}
		}
		return true
	}); err != nil {
		return fmt.Errorf("%w: scan output streams: %v", ErrStorage, err)
	}
	if decodeErr != nil {
		return decodeErr
	}
	for _, encoded := range staleUnsealed {
		if err := s.deleteOutputStreamLocked(encoded); err != nil {
			return err
		}
	}
	root := filepath.Join(s.root, "stream")
	entries, err := os.ReadDir(root)
	if err != nil {
		return fmt.Errorf("%w: scan stream directory: %v", ErrStorage, err)
	}
	for _, entry := range entries {
		path := filepath.Join(root, entry.Name())
		extension := filepath.Ext(entry.Name())
		if entry.IsDir() || (extension != ".stream" && extension != ".attach") {
			return fmt.Errorf("%w: unexpected stream path %q", ErrStorage, path)
		}
		if _, ok := referenced[path]; ok {
			continue
		}
		if err := ephemeralaead.SecureRemoveFile(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: remove orphan stream spool: %v", ErrStorage, err)
		}
	}
	if err := s.directorySync(root); err != nil {
		return fmt.Errorf("%w: sync stream directory: %v", ErrStorage, err)
	}
	s.mu.Lock()
	s.outputStreams = make(map[string]*OutputStream)
	s.mu.Unlock()
	return nil
}

// RetireOutputStream drops the OUTPUT stream of (session, task) whose header names ticket: the
// stream of an attempt whose record the chain refused, once its task is dropped. A stream of
// another ticket, or none, is left as it is.
func (s *Store) RetireOutputStream(_ context.Context, sessionID, taskID string, ticket []byte) error {
	encoded := streamKeyString(ObjectKey{SessionID: sessionID, TaskID: taskID, Kind: ObjectKindOutput})
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	record, found, err := s.outputStreamRecord(encoded)
	if err != nil || !found || record.Header == nil || !bytes.Equal(record.Header.DispatchTicketHash, ticket) {
		return err
	}
	return s.retireOutputStreamLocked(encoded, record)
}

// retireOutputStreamLocked drops the stream of a dispatch attempt that was never recorded: its
// progress, frame records and spool files and, when it was sealed, its STORED OUTPUT metadata and
// index. An OUTPUT already finalized belongs to a recorded attempt and is never dropped. No
// tombstone is written: the object was not deleted on the chain's behalf, and the next attempt's
// stream reuses the stream key. The blob of a sealed stream is reclaimed with the other
// unreferenced blobs. Callers hold s.mu.
func (s *Store) retireOutputStreamLocked(encoded string, record outputStreamRecord) error {
	if active, ok := s.outputStreams[encoded]; ok {
		active.supersedeLocked()
	}
	if record.Sealed {
		objectKey := record.Key
		objectKey.ContentHash = record.ContentHash
		meta, found, err := s.metadataRecord(objectKeyString(objectKey))
		if err != nil {
			return err
		}
		if found && meta.Metadata.State != StateStored {
			return fmt.Errorf("%w: OUTPUT of another dispatch attempt is %s", ErrConflict, meta.Metadata.State)
		}
		if found {
			s.unindex(objectKey)
			if err := s.backend.Delete(kv.NSTaskDataMetadata, objectKeyString(objectKey)); err != nil {
				return fmt.Errorf("%w: delete retired output metadata: %v", ErrStorage, err)
			}
		}
	}
	return s.deleteOutputStreamLocked(encoded)
}

// deleteOutputStreamLocked cleans up the progress, all chunk records and the stream files together
// with the object.
func (s *Store) deleteOutputStreamLocked(encoded string) error {
	record, found, err := s.outputStreamRecord(encoded)
	if err != nil || !found {
		return err
	}
	ops := make([]kv.WriteOp, 0, record.LeafCount+1)
	for seq := uint64(0); seq < record.LeafCount; seq++ {
		ops = append(ops, kv.WriteOp{NS: kv.NSTaskDataOutputFrame, Key: outputFrameKey(encoded, seq), Delete: true})
	}
	ops = append(ops, kv.WriteOp{NS: kv.NSTaskDataOutputStream, Key: encoded, Delete: true})
	if err := s.backend.WriteBatch(ops...); err != nil {
		return fmt.Errorf("%w: delete output stream: %v", ErrStorage, err)
	}
	for _, path := range []string{s.streamPath(record.SpoolID), s.streamAttachPath(record.SpoolID)} {
		if record.Sealed && path == s.streamPath(record.SpoolID) {
			continue // already renamed to a blob; handled by removeUnreferencedBlobs
		}
		if err := ephemeralaead.SecureRemoveFile(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: remove stream spool: %v", ErrStorage, err)
		}
	}
	return nil
}
