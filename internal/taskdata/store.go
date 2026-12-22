package taskdata

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"

	"github.com/TrueOpen/nexus/internal/diffusion"
	"github.com/TrueOpen/nexus/internal/ephemeralaead"
	"github.com/TrueOpen/nexus/internal/kv"
)

type Config struct {
	InlineMaxBytes             uint64
	ChunkSizeBytes             uint64
	MaxRangeBytes              uint64
	MaxBlobBytes               uint64
	SpoolReservationBytes      uint64
	DiskAcceptWatermarkPercent uint32
	// TombstoneRetentionBlocks is how long a tombstone outlives max(deletion height, retention
	// height) before Sweep reclaims it, in blocks. 0 keeps tombstones forever.
	TombstoneRetentionBlocks uint64
	// MaxOutputStreamBytes bounds one streamed OUTPUT upload and is what an open stream reserves;
	// 0 (or a value above MaxBlobBytes) takes MaxBlobBytes.
	MaxOutputStreamBytes uint64
}

// outputStreamLimit is the most OUTPUT text one stream may write (and reserves while open).
func (c Config) outputStreamLimit() uint64 {
	if c.MaxOutputStreamBytes == 0 || c.MaxOutputStreamBytes > c.MaxBlobBytes {
		return c.MaxBlobBytes
	}
	return c.MaxOutputStreamBytes
}

func (c Config) validate() error {
	switch {
	case c.InlineMaxBytes == 0 || c.ChunkSizeBytes == 0 || c.MaxRangeBytes == 0 || c.MaxBlobBytes == 0 || c.SpoolReservationBytes == 0:
		return fmt.Errorf("%w: byte limits must be positive", ErrMalformed)
	case c.ChunkSizeBytes > c.MaxRangeBytes || c.MaxRangeBytes > c.MaxBlobBytes || c.InlineMaxBytes > c.MaxBlobBytes:
		return fmt.Errorf("%w: inconsistent byte limits", ErrMalformed)
	case c.SpoolReservationBytes < c.MaxBlobBytes:
		return fmt.Errorf("%w: reservation capacity below max blob", ErrMalformed)
	case c.DiskAcceptWatermarkPercent == 0 || c.DiskAcceptWatermarkPercent >= 100:
		return fmt.Errorf("%w: invalid disk watermark", ErrMalformed)
	default:
		return nil
	}
}

type UploadHeader struct {
	Key                 ObjectKey
	Uploader            string
	SizeBytes           uint64
	SemanticHash        string
	MediaType           string
	Receipt             *SignedInferReceipt
	AcceptedReceiptHash string
	RetainUntilHeight   uint64
	// OutputFilePath holds the RFC 6962 audit path of the delivered file leaf on version-3
	// diffusion OUTPUT uploads; empty on all other uploads.
	OutputFilePath [][]byte
	// OutputLeafCount is 1 on version-3 diffusion whole-file OUTPUT uploads and 0 otherwise.
	OutputLeafCount uint64
	// RequiredPrefix, when not empty, is the bytes the object must begin with: the canonical WAV
	// header of a speech order's delivered file. It is set by the Service after authorization,
	// never taken from the uploader.
	RequiredPrefix []byte `json:",omitempty"`
	// TranscribeValidChunks, when not empty, holds the ASR1 chunk counts K (1 <= K <= spec.MaxChunks)
	// matching the authorized OutputFilePath and anchor root. Prepare parses the uploaded
	// .transcript.json and verifies its canonical 6-key structure and segments count before commit.
	// Set by the Service after authorization, never taken from the uploader.
	TranscribeValidChunks []uint64 `json:",omitempty"`
	// TranscribeExpectedInput, when non-nil, binds .transcript.json audio_sha256, language, and task
	// to the task's stored order input (NX-F3). Set by the Service after authorization.
	TranscribeExpectedInput *diffusion.TranscribeInput `json:",omitempty"`
}

type Option func(*Store)

func WithDiskUsage(usage diskUsageFunc) Option {
	return func(s *Store) {
		if usage != nil {
			s.diskUsage = usage
		}
	}
}

func WithDirectorySync(syncFn func(string) error) Option {
	return func(s *Store) {
		if syncFn != nil {
			s.directorySync = syncFn
		}
	}
}

// WithFileSync replaces the fsync of a spool file before it becomes a blob.
func WithFileSync(syncFn func(*os.File) error) Option {
	return func(s *Store) {
		if syncFn != nil {
			s.fileSync = syncFn
		}
	}
}

// WithEphemeralKey overrides the in-memory AES-256-GCM key used to encrypt
// transient spool and content-addressed blob files on disk.
func WithEphemeralKey(key *ephemeralaead.Key) Option {
	return func(s *Store) {
		if key != nil {
			s.cipherKey = key
		}
	}
}

type Store struct {
	log           *slog.Logger
	root          string
	backend       kv.Store
	cfg           Config
	diskUsage     diskUsageFunc
	directorySync func(string) error
	fileSync      func(*os.File) error
	cipherKey     *ephemeralaead.Key

	mu          sync.Mutex
	maintenance sync.RWMutex
	spoolRefsMu sync.Mutex
	spoolRefs   map[string]*spoolReadRef
	reservations map[string]*reservationState
	activeKeys   map[string]string
	reserved     uint64
	// outputStreams holds the in-progress streamed OUTPUT write streams, keyed by object key; a Task
	// has at most one at a time.
	outputStreams map[string]*OutputStream
	// fetchReceiptMu serializes the read-modify-write of fetch receipt indexes.
	fetchReceiptMu sync.Mutex
	// blobWatches are the blob collections running without the exclusive maintenance lock; a
	// metadata write that references a blob reports it to each (see noteBlobReferenced).
	blobWatchMu sync.Mutex
	blobWatches map[*blobWatch]struct{}
}

func (s *Store) ChunkSize() uint64 { return s.cfg.ChunkSizeBytes }

type metadataRecord struct {
	Metadata Metadata `json:"metadata"`
	BlobHash string   `json:"blob_hash"`
}

// reservationRecord names the spool file of an upload in progress. Recovery removes every spool
// file, named by a reservation or not, and every reservation, so the record is written and
// removed without waiting for the disk, and the bytes written so far (Written) are kept in memory
// only.
type reservationRecord struct {
	ID        string       `json:"id"`
	Header    UploadHeader `json:"header"`
	SpoolPath string       `json:"spool_path"`
	Written   uint64       `json:"written"`
}

type reservationState struct {
	record reservationRecord
}

type Upload struct {
	store     *Store
	header    UploadHeader
	id        string
	spoolPath string
	file      *os.File
	encWriter *ephemeralaead.FileWriter
	// hash computes the content_hash: SHA256(bytes) for INPUT / OUTPUT / EVIDENCE_ARTIFACT, and
	// evidence_bundle_hash for EVIDENCE_MANIFEST — the H_V1 preimage has only one variable-length
	// segment whose length is already known from the header, so it can be fed chunk by chunk too.
	hash hash.Hash
	// manifestBody is collected only for EVIDENCE_MANIFEST: Prepare parses the exact bytes strictly
	// once, and a non-canonical manifest is not allowed to reach STORED.
	manifestBody []byte
	// transcriptBody is collected only for SPEECH_TRANSCRIPTION OUTPUT uploads: Prepare validates
	// the 6-key canonical .transcript.json structure and segments count before committing to STORED.
	transcriptBody []byte
	// manifest is the result parsed by Prepare, persisted together with the metadata.
	manifest   EvidenceBundleManifest
	written    uint64
	idempotent bool
	done       bool
	mu         sync.Mutex
}

// newContentHasher returns the hasher that computes content_hash for a given object kind. The
// content_hash of EVIDENCE_MANIFEST is H_V1(TRUEOPEN_EVIDENCE_BUNDLE_MANIFEST_V1, bytes), not
// SHA256(bytes): using the wrong one would reject every valid manifest as a hash mismatch.
func newContentHasher(kind ObjectKind, sizeBytes uint64) hash.Hash {
	h := sha256.New()
	if kind != ObjectKindEvidenceManifest {
		return h
	}
	domain := []byte(DomainEvidenceBundleManifest)
	prefix := make([]byte, 0, len(frameV1Prefix)+4+len(domain)+8)
	prefix = append(prefix, frameV1Prefix...)
	prefix = binary.BigEndian.AppendUint32(prefix, uint32(len(domain)))
	prefix = append(prefix, domain...)
	prefix = binary.BigEndian.AppendUint64(prefix, sizeBytes)
	h.Write(prefix)
	return h
}

func NewStore(log *slog.Logger, root string, backend kv.Store, cfg Config, options ...Option) (*Store, error) {
	if backend == nil || root == "" {
		return nil, fmt.Errorf("%w: store backend and root required", ErrMalformed)
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if err := ensureObjectDirectories(root); err != nil {
		return nil, fmt.Errorf("%w: create object directories: %v", ErrStorage, err)
	}
	if log == nil {
		log = slog.Default()
	}
	store := &Store{
		log: log, root: root, backend: backend, cfg: cfg, diskUsage: filesystemUsage, directorySync: syncDirectory,
		fileSync: (*os.File).Sync, cipherKey: ephemeralaead.ProcessKey(),
		reservations: make(map[string]*reservationState), activeKeys: make(map[string]string),
		outputStreams: make(map[string]*OutputStream),
	}
	for _, option := range options {
		option(store)
	}
	return store, nil
}

func (s *Store) Begin(_ context.Context, header UploadHeader) (*Upload, error) {
	key, err := validateUploadHeader(header, s.cfg)
	if err != nil {
		return nil, err
	}

	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.activeKeys[key]; exists {
		return nil, fmt.Errorf("%w: upload already active", ErrConflict)
	}
	if _, found, err := s.tombstoneRecord(key); err != nil {
		return nil, err
	} else if found {
		return nil, fmt.Errorf("%w: object key was deleted", ErrConflict)
	}
	current, found, err := s.metadataRecord(key)
	if err != nil {
		return nil, err
	}
	idempotent := false
	if found {
		if !sameObject(current.Metadata, header) {
			return nil, fmt.Errorf("%w: object key already committed", ErrConflict)
		}
		idempotent = true
	}
	if s.reserved > s.cfg.SpoolReservationBytes || header.SizeBytes > s.cfg.SpoolReservationBytes-s.reserved {
		return nil, fmt.Errorf("%w: spool reservation exhausted", ErrCapacity)
	}
	total, used, err := s.diskUsage(s.root)
	if err != nil {
		return nil, fmt.Errorf("%w: inspect filesystem: %v", ErrStorage, err)
	}
	remaining := s.remainingReservedLocked()
	if exceedsWatermark(total, used, remaining, header.SizeBytes, s.cfg.DiskAcceptWatermarkPercent) {
		return nil, fmt.Errorf("%w: disk acceptance watermark", ErrCapacity)
	}
	id, err := randomID()
	if err != nil {
		return nil, fmt.Errorf("%w: reservation id: %v", ErrStorage, err)
	}
	// Neither the spool file's directory entry nor its reservation needs to reach the disk now:
	// recovery removes every spool file and every reservation, so after a crash an upload in
	// progress leaves nothing behind whichever of the two survived.
	spoolPath := filepath.Join(s.root, "spool", id+".part")
	file, err := os.OpenFile(spoolPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w: create spool: %v", ErrStorage, err)
	}
	encWriter, err := ephemeralaead.NewFileWriter(file, s.cipherKey)
	if err != nil {
		_ = file.Close()
		_ = ephemeralaead.SecureRemoveFile(spoolPath)
		return nil, fmt.Errorf("%w: init spool cipher: %v", ErrStorage, err)
	}
	record := reservationRecord{ID: id, Header: header, SpoolPath: spoolPath}
	raw, err := json.Marshal(record)
	if err == nil {
		err = kv.WriteDeferred(s.backend, kv.WriteOp{NS: kv.NSTaskDataReservation, Key: id, Val: raw})
	}
	if err != nil {
		encWriter.Discard()
		_ = file.Close()
		_ = ephemeralaead.SecureRemoveFile(spoolPath)
		return nil, fmt.Errorf("%w: persist reservation: %v", ErrStorage, err)
	}
	s.reservations[id] = &reservationState{record: record}
	s.activeKeys[key] = id
	s.reserved += header.SizeBytes
	return &Upload{
		store: s, header: header, id: id, spoolPath: spoolPath, file: file, encWriter: encWriter,
		hash: newContentHasher(header.Key.Kind, header.SizeBytes), idempotent: idempotent,
	}, nil
}

func (u *Upload) ID() string { return u.id }

func (u *Upload) Idempotent() bool { return u.idempotent }

func (u *Upload) WriteChunk(chunk []byte) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.done {
		return fmt.Errorf("%w: upload is closed", ErrMalformed)
	}
	if len(chunk) == 0 || uint64(len(chunk)) > u.store.cfg.ChunkSizeBytes {
		return fmt.Errorf("%w: invalid chunk size", ErrMalformed)
	}
	if u.written > u.header.SizeBytes || uint64(len(chunk)) > u.header.SizeBytes-u.written {
		u.abortLocked()
		return fmt.Errorf("%w: received bytes exceed declaration", ErrHashMismatch)
	}
	if u.written < uint64(len(u.header.RequiredPrefix)) {
		want := u.header.RequiredPrefix[u.written:]
		if len(want) > len(chunk) {
			want = want[:len(chunk)]
		}
		if !bytes.Equal(chunk[:len(want)], want) {
			u.abortLocked()
			return fmt.Errorf("%w: object does not begin with the required header", ErrMalformed)
		}
	}
	if _, err := u.encWriter.Write(chunk); err != nil {
		u.abortLocked()
		return fmt.Errorf("%w: write spool: %v", ErrStorage, err)
	}
	_, _ = u.hash.Write(chunk)
	if u.header.Key.Kind == ObjectKindEvidenceManifest {
		u.manifestBody = append(u.manifestBody, chunk...)
	}
	if len(u.header.TranscribeValidChunks) > 0 {
		u.transcriptBody = append(u.transcriptBody, chunk...)
	}
	u.written += uint64(len(chunk))
	if err := u.store.updateWritten(u.id, u.written); err != nil {
		u.abortLocked()
		return err
	}
	return nil
}

// Prepare checks the received bytes, makes them a durable blob and stores the object's PREPARED
// metadata, synced.
func (u *Upload) Prepare(ctx context.Context) (Metadata, error) {
	return u.prepare(ctx, false)
}

// prepareInput is Prepare for an OpenTask INPUT whose metadata write does not wait for the disk.
// The blob is durable before it either way. The caller writes, synced, the dispatcher's commit of
// the order (or a rollback) before anything outside the process can learn of the input: that write
// makes the metadata durable too (kv.WriteDeferred). A crash before it loses the metadata together
// with the order's commit, and recovery removes the blob nothing refers to.
func (u *Upload) prepareInput(ctx context.Context) (Metadata, error) {
	return u.prepare(ctx, true)
}

func (u *Upload) prepare(_ context.Context, deferMetadata bool) (Metadata, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.done {
		return Metadata{}, fmt.Errorf("%w: upload is closed", ErrMalformed)
	}
	computedHash := hex.EncodeToString(u.hash.Sum(nil))
	// Blobs are addressed by the hash of their bytes. Only a Worker manifest's ref content_hash is
	// not a byte hash (it is the receipt's evidence_hash_or_root, see Metadata.EvidenceBundleHash);
	// for every other object the content_hash must equal the hash of the received bytes.
	blobHash := u.header.SemanticHash
	if isWorkerManifest(u.header.Key) {
		blobHash = computedHash
	} else if computedHash != u.header.SemanticHash {
		u.abortLocked()
		return Metadata{}, fmt.Errorf("%w: received bytes do not match declaration", ErrHashMismatch)
	}
	if u.written != u.header.SizeBytes {
		u.abortLocked()
		return Metadata{}, fmt.Errorf("%w: received bytes do not match declaration", ErrHashMismatch)
	}
	// The manifest is parsed strictly right here: STORED means "it parses", and non-canonical bytes
	// should neither occupy a ref nor be discovered only at Finalize.
	manifest := EvidenceBundleManifest{}
	if u.header.Key.Kind == ObjectKindEvidenceManifest {
		parsed, err := ParseEvidenceBundleManifest(u.manifestBody)
		if err != nil {
			u.abortLocked()
			return Metadata{}, err
		}
		// The Task identity and producer the manifest claims must agree with the ref it is stored
		// under, otherwise the same bytes could be attached to a different Task or a different
		// producer.
		if manifestErr := matchManifestToRef(parsed, u.header.Key); manifestErr != nil {
			u.abortLocked()
			return Metadata{}, manifestErr
		}
		manifest = parsed
	}
	if len(u.header.TranscribeValidChunks) > 0 {
		if err := diffusion.VerifyTranscriptJSONForOrder(u.transcriptBody, u.header.TranscribeValidChunks, u.header.TranscribeExpectedInput); err != nil {
			u.abortLocked()
			return Metadata{}, fmt.Errorf("%w: %v", ErrMalformed, err)
		}
	}
	u.manifest = manifest
	if err := u.encWriter.Close(); err != nil {
		u.encWriter = nil
		u.abortLocked()
		return Metadata{}, fmt.Errorf("%w: finalize encrypted spool: %v", ErrStorage, err)
	}
	u.encWriter = nil
	if err := u.store.fileSync(u.file); err != nil {
		u.abortLocked()
		return Metadata{}, fmt.Errorf("%w: sync spool: %v", ErrStorage, err)
	}
	if err := u.file.Close(); err != nil {
		u.file = nil
		u.abortLocked()
		return Metadata{}, fmt.Errorf("%w: close spool: %v", ErrStorage, err)
	}
	u.file = nil
	u.store.maintenance.RLock()
	defer u.store.maintenance.RUnlock()
	if _, found, err := u.store.tombstoneRecord(objectKeyString(u.header.Key)); err != nil {
		u.abortLocked()
		return Metadata{}, err
	} else if found {
		u.abortLocked()
		return Metadata{}, fmt.Errorf("%w: object key was deleted", ErrConflict)
	}
	if u.idempotent {
		// A spool file that comes back after a crash is removed by recovery.
		_ = ephemeralaead.SecureRemoveFile(u.spoolPath)
		u.done = true
		u.store.releaseReservation(u.id, u.header)
		meta, err := u.store.metadataLocked(u.header.Key)
		return meta, err
	}

	blobPath := u.store.blobPath(blobHash)
	if err := os.MkdirAll(filepath.Dir(blobPath), 0o700); err != nil {
		u.abortLocked()
		return Metadata{}, fmt.Errorf("%w: create blob directory: %v", ErrStorage, err)
	}
	if _, err := os.Stat(blobPath); err == nil {
		validSameKey, sizeConflict, matchErr := ephemeralaead.MatchesBlobFile(blobPath, u.header.SizeBytes, u.store.cipherKey)
		if matchErr != nil {
			u.abortLocked()
			return Metadata{}, fmt.Errorf("%w: inspect blob: %v", ErrStorage, matchErr)
		}
		if sizeConflict {
			u.abortLocked()
			return Metadata{}, fmt.Errorf("%w: content-addressed blob size conflict", ErrConflict)
		}
		if validSameKey {
			if err := ephemeralaead.SecureRemoveFile(u.spoolPath); err != nil {
				u.abortLocked()
				return Metadata{}, fmt.Errorf("%w: remove deduplicated spool: %v", ErrStorage, err)
			}
		} else if err := os.Rename(u.spoolPath, blobPath); err != nil {
			u.abortLocked()
			return Metadata{}, fmt.Errorf("%w: refresh encrypted blob: %v", ErrStorage, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		u.abortLocked()
		return Metadata{}, fmt.Errorf("%w: inspect blob: %v", ErrStorage, err)
	} else if err := os.Rename(u.spoolPath, blobPath); err != nil {
		u.abortLocked()
		return Metadata{}, fmt.Errorf("%w: commit blob: %v", ErrStorage, err)
	}
	// Only the blob's directory entry must be durable before the metadata names it. The spool
	// entry the rename removed needs no sync: if it comes back after a crash, recovery removes it
	// as a spool file without reservation, which leaves the blob's own entry alone.
	if err := u.store.directorySync(filepath.Dir(blobPath)); err != nil {
		u.abortLocked()
		return Metadata{}, fmt.Errorf("%w: sync blob directory: %v", ErrStorage, err)
	}
	meta := Metadata{
		Key: u.header.Key, Uploader: u.header.Uploader, SemanticHash: u.header.SemanticHash, SizeBytes: u.header.SizeBytes,
		MediaType: u.header.MediaType, State: StatePrepared, RetentionStatus: RetentionActive,
		Receipt: cloneReceipt(u.header.Receipt), AcceptedReceiptHash: u.header.AcceptedReceiptHash,
		RetainUntilHeight:      u.header.RetainUntilHeight,
		OutputLeafCount:        u.header.OutputLeafCount,
		ArtifactTotalSizeBytes: u.manifest.ArtifactTotalSizeBytes,
		EvidenceSchemaHash:     u.manifest.EvidenceSchemaHash,
		Artifacts:              u.manifest.Artifacts,
	}
	if u.header.Key.Kind == ObjectKindEvidenceManifest {
		meta.EvidenceBundleHash = computedHash
	}
	record := metadataRecord{Metadata: meta, BlobHash: blobHash}
	raw, err := json.Marshal(record)
	if err == nil {
		if deferMetadata {
			err = kv.WriteDeferred(u.store.backend, kv.WriteOp{NS: kv.NSTaskDataMetadata, Key: objectKeyString(u.header.Key), Val: raw})
		} else {
			err = u.store.backend.Set(kv.NSTaskDataMetadata, objectKeyString(u.header.Key), raw)
		}
		// Reported even when the index write below fails: the metadata naming the blob is stored.
		u.store.noteBlobReferenced(blobHash)
	}
	if err == nil && u.header.Key.Kind != ObjectKindInput {
		// The index shares the metadata's source of truth: it is written only after the metadata
		// write succeeds. An INPUT is indexed only once it is READY (indexInput), so a version
		// that the coordinator refuses never repoints the index.
		var indexed []byte
		if indexed, err = json.Marshal(u.header.Key); err == nil {
			err = u.store.backend.Set(kv.NSTaskDataObjectIndex,
				objectIndexKey(u.header.Key.SessionID, u.header.Key.TaskID, u.header.Key.Kind), indexed)
		}
	}
	if err != nil {
		u.abortLocked()
		return Metadata{}, fmt.Errorf("%w: persist metadata: %v", ErrStorage, err)
	}
	u.done = true
	u.store.releaseReservation(u.id, u.header)
	return meta, nil
}

func (u *Upload) Abort() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.done {
		return nil
	}
	u.abortLocked()
	return nil
}

func (u *Upload) abortLocked() {
	if u.done {
		return
	}
	u.done = true
	if u.encWriter != nil {
		u.encWriter.Discard()
		u.encWriter = nil
	}
	if u.file != nil {
		_ = u.file.Close()
		u.file = nil
	}
	if err := ephemeralaead.SecureRemoveFile(u.spoolPath); err == nil || errors.Is(err, os.ErrNotExist) {
		if err := u.store.directorySync(filepath.Dir(u.spoolPath)); err != nil {
			u.store.log.Error("task data spool directory sync failed", "reservation_id", u.id, "err", err)
		}
	}
	u.store.releaseReservation(u.id, u.header)
}

// RecordRetentionLease writes the retention height signed in the storage confirmation back into the
// object metadata.
//
// The confirmation is a promise to the uploader and the metadata is the queryable copy of that
// promise; the two must be the same value, otherwise nexus has signed a promise it did not record
// and the retention decision during recovery cannot obtain that height.
// An existing non-zero value is not overwritten: it is an earlier signed promise, and neither
// shortening nor extending it should happen here.
func (s *Store) RecordRetentionLease(_ context.Context, key ObjectKey, height uint64) (Metadata, error) {
	if height == 0 {
		return Metadata{}, fmt.Errorf("%w: retention lease height", ErrMalformed)
	}
	encoded := objectKeyString(key)
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	record, found, err := s.metadataRecord(encoded)
	if err != nil {
		return Metadata{}, err
	}
	if !found {
		return Metadata{}, ErrNotFound
	}
	if record.Metadata.RetainUntilHeight != 0 {
		return cloneMetadata(record.Metadata), nil
	}
	record.Metadata.RetainUntilHeight = height
	if err := s.persistMetadataRecord(encoded, record); err != nil {
		return Metadata{}, err
	}
	return cloneMetadata(record.Metadata), nil
}

// MarkStored commits the first boundary: an object reaches STORED only after the bytes are
// persisted and the hash/size checks have passed. An object that is already READY stays READY — a
// finalized bundle is not rolled back by a replayed upload.
func (s *Store) MarkStored(_ context.Context, key ObjectKey) (Metadata, error) {
	return s.advanceState(key, StateStored, nil)
}

// MarkReady switches an object to READY. It has only two legitimate sources: the INPUT of OpenTask,
// and the atomic commit of FinalizeTaskResult / FinalizeVerifierEvidence.
func (s *Store) MarkReady(_ context.Context, key ObjectKey) (Metadata, error) {
	return s.advanceState(key, StateReady, nil)
}

// MarkOutputReady is how FinalizeTaskResult switches the OUTPUT to READY: it also records the
// InferReceiptV2 that Finalize verified onto the object, so that GetTaskDataMetadata has a
// convenience copy of infer_receipt to return (a Cortex Verifier
// requires it to be present when confirming the OUTPUT). A streamed object has no receipt when it is
// finalized, so this is its only source. An object that is already READY is returned unchanged and
// its receipt is not modified.
func (s *Store) MarkOutputReady(_ context.Context, key ObjectKey, receipt SignedInferReceipt) (Metadata, error) {
	if key.Kind != ObjectKindOutput {
		return Metadata{}, fmt.Errorf("%w: MarkOutputReady requires an OUTPUT object", ErrMalformed)
	}
	return s.advanceState(key, StateReady, func(meta *Metadata) {
		if meta.Receipt == nil {
			meta.Receipt = cloneReceipt(&receipt)
		}
	})
}

// advanceState moves one way along STAGING -> STORED -> READY, never backwards and never skipping a
// check: if the target state has already been reached or passed it returns unchanged, and entering
// from any other state (QUARANTINED, for example) is a conflict.
// mutate runs only on the call that actually advances, in the same write as the state.
func (s *Store) advanceState(key ObjectKey, target State, mutate func(*Metadata)) (Metadata, error) {
	encoded := objectKeyString(key)
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	record, found, err := s.metadataRecord(encoded)
	if err != nil {
		return Metadata{}, err
	}
	if !found {
		return Metadata{}, ErrNotFound
	}
	current := record.Metadata.State
	if stateRank(current) >= stateRank(target) && stateRank(current) > 0 {
		// A repeated MarkReady also repairs an INPUT index whose write failed the first time; it
		// never takes the index from another READY version.
		if current == StateReady && key.Kind == ObjectKindInput {
			if err := s.indexInput(key, false); err != nil {
				return Metadata{}, err
			}
		}
		return cloneMetadata(record.Metadata), nil
	}
	if stateRank(current) == 0 {
		return Metadata{}, fmt.Errorf("%w: object state %s", ErrConflict, current)
	}
	record.Metadata.State = target
	if mutate != nil {
		mutate(&record.Metadata)
	}
	raw, err := json.Marshal(record)
	if err != nil {
		return Metadata{}, fmt.Errorf("%w: persist %s metadata: %v", ErrStorage, target, err)
	}
	ops := []kv.WriteOp{{NS: kv.NSTaskDataMetadata, Key: encoded, Val: raw}}
	// An INPUT turning READY is indexed in the same batch as its metadata (one fsync, and no crash
	// window between the two). If deciding the index fails, the metadata is still written alone and
	// the error returned, as before: a repeated MarkReady repairs the index.
	var indexErr error
	if target == StateReady && key.Kind == ObjectKindInput {
		var indexOp *kv.WriteOp
		if indexOp, indexErr = s.inputIndexOp(key, true); indexErr == nil && indexOp != nil {
			ops = append(ops, *indexOp)
		}
	}
	if err := s.backend.WriteBatch(ops...); err != nil {
		return Metadata{}, fmt.Errorf("%w: persist %s metadata: %v", ErrStorage, target, err)
	}
	if indexErr != nil {
		return Metadata{}, indexErr
	}
	return cloneMetadata(record.Metadata), nil
}

// stateRank gives the three forward states an order; 0 means the state is not on this path
// (QUARANTINED and the like).
func stateRank(state State) int {
	switch state {
	case StatePrepared:
		return 1
	case StateStored:
		return 2
	case StateReady:
		return 3
	default:
		return 0
	}
}

// RollbackPrepared removes only a PREPARED logical reference. READY objects
// are never removed by a failed idempotent OpenTask retry.
func (s *Store) RollbackPrepared(_ context.Context, key ObjectKey) error {
	blob, err := s.rollbackPrepared(key)
	if err != nil || blob == "" {
		return err
	}
	return s.collectBlob(blob)
}

// rollbackPrepared removes the PREPARED metadata of key and returns the blob it named, or "" when
// nothing was removed.
func (s *Store) rollbackPrepared(key ObjectKey) (string, error) {
	encoded := objectKeyString(key)
	s.maintenance.Lock()
	defer s.maintenance.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	record, found, err := s.metadataRecord(encoded)
	if err != nil {
		return "", err
	}
	if !found || record.Metadata.State == StateReady {
		return "", nil
	}
	if record.Metadata.State != StatePrepared {
		return "", fmt.Errorf("%w: object is not prepared", ErrConflict)
	}
	// The index is deleted along with the object, but only when it names this object: a refused
	// version must not drop the index of the version that is kept.
	s.unindex(key)
	if err := s.backend.Delete(kv.NSTaskDataMetadata, encoded); err != nil {
		return "", fmt.Errorf("%w: delete prepared metadata: %v", ErrStorage, err)
	}
	return record.BlobHash, nil
}

func (s *Store) DeleteObject(_ context.Context, key ObjectKey) error {
	if _, err := validateObjectKey(key); err != nil {
		return err
	}
	blob, err := s.deleteObject(key)
	if err != nil || blob == "" {
		return err
	}
	return s.collectBlob(blob)
}

// deleteObject tombstones key, removes its metadata and output stream, and returns the blob the
// metadata named, or "" when there was none.
func (s *Store) deleteObject(key ObjectKey) (string, error) {
	encoded := objectKeyString(key)
	s.maintenance.Lock()
	defer s.maintenance.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	record, metadataFound, err := s.metadataRecord(encoded)
	if err != nil {
		return "", err
	}
	tombstone, tombstoneFound, err := s.tombstoneRecord(encoded)
	if err != nil {
		return "", err
	}
	var source Metadata
	switch {
	case metadataFound:
		source = record.Metadata
	case tombstoneFound:
		source = Metadata{
			Key: tombstone.Key, SemanticHash: tombstone.SemanticHash, SizeBytes: tombstone.SizeBytes,
			RetentionStatus: RetentionDeleted, RetainUntilHeight: tombstone.RetainUntilHeight,
		}
	case s.activeKeys[encoded] != "" && s.reservations[s.activeKeys[encoded]] != nil:
		header := s.reservations[s.activeKeys[encoded]].record.Header
		source = Metadata{
			Key: header.Key, SemanticHash: header.SemanticHash, SizeBytes: header.SizeBytes,
			RetainUntilHeight: header.RetainUntilHeight,
		}
	default:
		source = Metadata{Key: key}
	}
	if !tombstoneFound {
		if err := s.persistTombstone(source, 0); err != nil {
			return "", err
		}
	}
	if metadataFound {
		// The index is deleted along with the object: leaving a dangling index would make later
		// lifecycle operations resolve to an object that no longer exists. An index that names
		// another object is left alone.
		s.unindex(key)
		if err := s.backend.Delete(kv.NSTaskDataMetadata, encoded); err != nil {
			return "", fmt.Errorf("%w: delete metadata: %v", ErrStorage, err)
		}
	}
	// The chunk records of a streamed OUTPUT are cleaned up together with the object.
	if active, ok := s.outputStreams[encoded]; ok {
		active.supersedeLocked()
	}
	// A stream's progress and chunk records live under the stream key (which has no content_hash),
	// which is not the same key as the object metadata.
	if err := s.deleteOutputStreamLocked(streamKeyString(key)); err != nil {
		return "", err
	}
	if !metadataFound {
		return "", nil
	}
	return record.BlobHash, nil
}

func (s *Store) Metadata(_ context.Context, key ObjectKey) (Metadata, error) {
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	return s.metadataLocked(key)
}

func (s *Store) metadataLocked(key ObjectKey) (Metadata, error) {
	encoded := objectKeyString(key)
	tombstone, tombstoneFound, err := s.tombstoneRecord(encoded)
	if err != nil {
		return Metadata{}, err
	}
	if tombstoneFound {
		return Metadata{
			Key: tombstone.Key, SemanticHash: tombstone.SemanticHash, SizeBytes: tombstone.SizeBytes,
			RetentionStatus: RetentionDeleted, RetainUntilHeight: tombstone.RetainUntilHeight,
		}, nil
	}
	record, found, err := s.metadataRecord(encoded)
	if err != nil {
		return Metadata{}, err
	}
	if !found {
		return Metadata{}, ErrNotFound
	}
	if record.Metadata.State == StateQuarantined {
		return Metadata{}, ErrNotFound
	}
	return cloneMetadata(record.Metadata), nil
}

func (s *Store) OpenRange(_ context.Context, key ObjectKey, offset, length uint64) (io.ReadCloser, error) {
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	encoded := objectKeyString(key)
	if _, found, err := s.tombstoneRecord(encoded); err != nil {
		return nil, err
	} else if found {
		return nil, ErrNotFound
	}
	record, found, err := s.metadataRecord(encoded)
	if err != nil {
		return nil, err
	}
	if !found || record.Metadata.State != StateReady {
		return nil, ErrNotFound
	}
	if offset >= record.Metadata.SizeBytes {
		return nil, ErrRangeInvalid
	}
	if length == 0 {
		length = record.Metadata.SizeBytes - offset
	}
	if length == 0 || length > s.cfg.MaxRangeBytes || length > record.Metadata.SizeBytes-offset {
		return nil, ErrRangeInvalid
	}
	file, err := os.Open(s.blobPath(record.BlobHash))
	if err != nil {
		return nil, fmt.Errorf("%w: open blob: %v", ErrStorage, err)
	}
	rc, err := ephemeralaead.OpenFileReadCloser(file, s.cipherKey, record.Metadata.SizeBytes, offset, length)
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("%w: open blob section: %v", ErrStorage, err)
	}
	return rc, nil
}

// OpenStored opens the whole blob of a STORED or READY object for Finalize's own checks. Unlike
// OpenRange it is not a serving path: the object need not be READY yet and no range limit applies,
// so callers must bound what they read by the metadata size.
func (s *Store) OpenStored(_ context.Context, key ObjectKey) (io.ReadCloser, error) {
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	encoded := objectKeyString(key)
	if _, found, err := s.tombstoneRecord(encoded); err != nil {
		return nil, err
	} else if found {
		return nil, ErrNotFound
	}
	record, found, err := s.metadataRecord(encoded)
	if err != nil {
		return nil, err
	}
	if !found || (record.Metadata.State != StateStored && record.Metadata.State != StateReady) {
		return nil, ErrNotFound
	}
	file, err := os.Open(s.blobPath(record.BlobHash))
	if err != nil {
		return nil, fmt.Errorf("%w: open blob: %v", ErrStorage, err)
	}
	rc, err := ephemeralaead.OpenFileReadCloser(file, s.cipherKey, record.Metadata.SizeBytes, 0, record.Metadata.SizeBytes)
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("%w: open stored blob: %v", ErrStorage, err)
	}
	return rc, nil
}

// OpenStoredRange is OpenRange for a Builder's own checks of an object it has just stored: a STORED
// object (committed, not yet READY) is read too. The D5 audio duration scan runs right after
// CommitDiffusionUpload, before the object turns READY, and OpenRange (a serving path, READY only)
// refused it, so every TTS fell back to RULE_UNCOVERED (package A round 1, real-chain case 7).
func (s *Store) OpenStoredRange(_ context.Context, key ObjectKey, offset, length uint64) (io.ReadCloser, error) {
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	encoded := objectKeyString(key)
	if _, found, err := s.tombstoneRecord(encoded); err != nil {
		return nil, err
	} else if found {
		return nil, ErrNotFound
	}
	record, found, err := s.metadataRecord(encoded)
	if err != nil {
		return nil, err
	}
	if !found || (record.Metadata.State != StateStored && record.Metadata.State != StateReady) {
		return nil, ErrNotFound
	}
	if offset >= record.Metadata.SizeBytes {
		return nil, ErrRangeInvalid
	}
	if length == 0 {
		length = record.Metadata.SizeBytes - offset
	}
	if length == 0 || length > s.cfg.MaxRangeBytes || length > record.Metadata.SizeBytes-offset {
		return nil, ErrRangeInvalid
	}
	file, err := os.Open(s.blobPath(record.BlobHash))
	if err != nil {
		return nil, fmt.Errorf("%w: open blob: %v", ErrStorage, err)
	}
	rc, err := ephemeralaead.OpenFileReadCloser(file, s.cipherKey, record.Metadata.SizeBytes, offset, length)
	if err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("%w: open stored blob section: %v", ErrStorage, err)
	}
	return rc, nil
}

// OpenPreparedInput opens the INPUT object of key once its bytes are prepared: PrepareInput has
// synced the blob and checked its hash, even if MarkInputReady has not run yet. OpenTask hands the
// order to the dispatcher (OnOrder) before it marks the input READY, so a walk that reaches its
// first offer quickly finds no INPUT index yet (ResolveObject: ErrNotFound) for an input that is
// already complete on disk; this is what that walk reads instead. Only INPUT is served, and a
// tombstoned or quarantined object is not.
func (s *Store) OpenPreparedInput(_ context.Context, key ObjectKey) (io.ReadCloser, uint64, error) {
	if key.Kind != ObjectKindInput {
		return nil, 0, fmt.Errorf("%w: prepared open is for INPUT only", ErrMalformed)
	}
	s.maintenance.RLock()
	defer s.maintenance.RUnlock()
	encoded := objectKeyString(key)
	if _, found, err := s.tombstoneRecord(encoded); err != nil {
		return nil, 0, err
	} else if found {
		return nil, 0, ErrNotFound
	}
	record, found, err := s.metadataRecord(encoded)
	if err != nil {
		return nil, 0, err
	}
	switch {
	case !found:
		return nil, 0, ErrNotFound
	case record.Metadata.State != StatePrepared && record.Metadata.State != StateStored && record.Metadata.State != StateReady:
		return nil, 0, ErrNotFound
	}
	file, err := os.Open(s.blobPath(record.BlobHash))
	if err != nil {
		return nil, 0, fmt.Errorf("%w: open blob: %v", ErrStorage, err)
	}
	rc, err := ephemeralaead.OpenFileReadCloser(file, s.cipherKey, record.Metadata.SizeBytes, 0, record.Metadata.SizeBytes)
	if err != nil {
		_ = file.Close()
		return nil, 0, fmt.Errorf("%w: open prepared input blob: %v", ErrStorage, err)
	}
	return rc, record.Metadata.SizeBytes, nil
}

func (s *Store) metadataRecord(key string) (metadataRecord, bool, error) {
	raw, found, err := s.backend.GetWithError(kv.NSTaskDataMetadata, key)
	if err != nil {
		return metadataRecord{}, false, fmt.Errorf("%w: read metadata: %v", ErrStorage, err)
	}
	if !found {
		return metadataRecord{}, false, nil
	}
	var record metadataRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return metadataRecord{}, false, fmt.Errorf("%w: decode metadata: %v", ErrStorage, err)
	}
	return record, true, nil
}

func (s *Store) tombstoneRecord(key string) (tombstoneRecord, bool, error) {
	raw, found, err := s.backend.GetWithError(kv.NSTaskDataTombstone, key)
	if err != nil {
		return tombstoneRecord{}, false, fmt.Errorf("%w: read tombstone: %v", ErrStorage, err)
	}
	if !found {
		return tombstoneRecord{}, false, nil
	}
	var record tombstoneRecord
	if err := json.Unmarshal(raw, &record); err != nil || objectKeyString(record.Key) != key || record.RetentionStatus != RetentionDeleted {
		return tombstoneRecord{}, false, fmt.Errorf("%w: decode tombstone", ErrStorage)
	}
	return record, true, nil
}

// updateWritten records the bytes an upload wrote so far, in memory only: they count against the
// disk watermark (remainingReservedLocked), and recovery does not read them.
func (s *Store) updateWritten(id string, written uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.reservations[id]
	if state == nil {
		return fmt.Errorf("%w: reservation disappeared", ErrStorage)
	}
	state.record.Written = written
	return nil
}

func (s *Store) releaseReservation(id string, header UploadHeader) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state := s.reservations[id]
	if state == nil {
		return
	}
	delete(s.reservations, id)
	delete(s.activeKeys, objectKeyString(header.Key))
	if s.reserved >= header.SizeBytes {
		s.reserved -= header.SizeBytes
	} else {
		s.reserved = 0
	}
	// A reservation that survives a crash is removed by recovery, with its spool file if any.
	if err := kv.WriteDeferred(s.backend, kv.WriteOp{NS: kv.NSTaskDataReservation, Key: id, Delete: true}); err != nil {
		s.log.Error("task data reservation cleanup failed", "reservation_id", id, "err", err)
	}
}

func (s *Store) remainingReservedLocked() uint64 {
	remaining := uint64(0)
	for _, state := range s.reservations {
		if state.record.Header.SizeBytes > state.record.Written {
			remaining += state.record.Header.SizeBytes - state.record.Written
		}
	}
	return remaining
}

func (s *Store) blobPath(hash string) string {
	return filepath.Join(s.root, "blobs", "sha256", hash[:2], hash)
}

// isWorkerManifest: a Worker's EVIDENCE_MANIFEST. Its ref content_hash is the
// evidence_hash_or_root of required_evidence_commitments[] in the receipt, which is how Finalize
// finds the manifest from the receipt; the content_hash of a Verifier manifest is instead the
// verifier_evidence_bundle_hash in VerifierResult, i.e. the byte hash itself.
func isWorkerManifest(key ObjectKey) bool {
	return key.Kind == ObjectKindEvidenceManifest && key.EvidenceProducerKind == EvidenceProducerWorker
}

func validateUploadHeader(header UploadHeader, cfg Config) (string, error) {
	if _, err := validateObjectKey(header.Key); err != nil {
		return "", err
	}
	if header.SizeBytes == 0 || header.SizeBytes > cfg.MaxBlobBytes || !canonicalSHA256(header.SemanticHash) || !validMediaType(header.Key.Kind, header.MediaType) {
		return "", fmt.Errorf("%w: upload header", ErrMalformed)
	}
	if header.Key.Kind == ObjectKindInput && header.RetainUntilHeight == 0 {
		return "", fmt.Errorf("%w: input retention height", ErrMalformed)
	}
	if header.Key.Kind != ObjectKindInput && !canonicalText(header.Uploader) {
		return "", fmt.Errorf("%w: uploader", ErrMalformed)
	}
	return objectKeyString(header.Key), nil
}

// objectKeyString is the local storage key: it takes the object ref's identity digest directly, so
// it covers the same fields the caller's signature commits to. When the ref is invalid the digest is
// the zero value, and the call path has already rejected it upstream.
// streamKeyString is the local key of a stream being transferred: it takes only
// (session_id, task_id, kind).
//
// It has no content_hash — that can only be computed at Fin; and no task_hash — the subscriber
// (SubscribeOutputRequest) carries only session and task, and both sides must land on the same key.
// task_hash is checked at the Header authorization step, which is a separate matter from local
// addressing.
func streamKeyString(key ObjectKey) string {
	digest := sha256.Sum256([]byte(key.SessionID + "|" + key.TaskID + "|" + key.Kind.String()))
	return hex.EncodeToString(digest[:])
}

// objectIndexKey is the three things a lifecycle operation can obtain: (session, task, kind).
// content_hash is not among them — it is precisely because it is unavailable that this index
// exists.
func objectIndexKey(sessionID, taskID string, kind ObjectKind) string {
	return sessionID + "|" + taskID + "|" + kind.String()
}

// indexInput points the (session, task, INPUT) index at key. An INPUT version is marked READY
// only once the dispatcher took its order: another version of an order still being dispatched,
// accepted or recorded is refused before its input turns READY. A second version of a task turns
// READY only as the re-signed retry of an order whose dispatch failed (same task_id, new
// task_hash), and the retry is the version dispatched from then on, so an INPUT turning READY
// (takeOver) takes the index from any other version; the earlier version stays stored until its
// retention ends. A repair of a READY version's index (not takeOver) replaces only an index naming
// a missing or not-READY object. Callers hold s.mu or the exclusive maintenance lock.
func (s *Store) indexInput(key ObjectKey, takeOver bool) error {
	op, err := s.inputIndexOp(key, takeOver)
	if err != nil || op == nil {
		return err
	}
	if err := s.backend.Set(op.NS, op.Key, op.Val); err != nil {
		return fmt.Errorf("%w: persist object index: %v", ErrStorage, err)
	}
	return nil
}

// inputIndexOp is the index write indexInput would make, or nil when the index must stay as it is.
func (s *Store) inputIndexOp(key ObjectKey, takeOver bool) (*kv.WriteOp, error) {
	indexKey := objectIndexKey(key.SessionID, key.TaskID, ObjectKindInput)
	current, found, err := s.indexedRef(indexKey)
	if err != nil {
		return nil, err
	}
	if found && current == key {
		return nil, nil
	}
	if found && !takeOver {
		record, ok, err := s.metadataRecord(objectKeyString(current))
		if err != nil {
			return nil, err
		}
		if ok && record.Metadata.State == StateReady {
			return nil, nil
		}
	}
	if found && takeOver && current.TaskHash != key.TaskHash {
		s.log.Info("task input index moves to the retried order version",
			"session_id", key.SessionID, "task_id", key.TaskID,
			"previous_task_hash", current.TaskHash, "task_hash", key.TaskHash)
	}
	raw, err := json.Marshal(key)
	if err != nil {
		return nil, fmt.Errorf("%w: persist object index: %v", ErrStorage, err)
	}
	return &kv.WriteOp{NS: kv.NSTaskDataObjectIndex, Key: indexKey, Val: raw}, nil
}

// unindex removes the (session, task, kind) index only when it names key, so removing one version
// never drops the index of another. A failure leaves at worst a dangling index, which lifecycle
// operations already treat as a missing object, so it is logged rather than returned.
func (s *Store) unindex(key ObjectKey) {
	indexKey := objectIndexKey(key.SessionID, key.TaskID, key.Kind)
	current, found, err := s.indexedRef(indexKey)
	if err == nil && found && current == key {
		err = s.backend.Delete(kv.NSTaskDataObjectIndex, indexKey)
	}
	if err != nil {
		s.log.Warn("task data object index cleanup failed",
			"session_id", key.SessionID, "task_id", key.TaskID, "kind", key.Kind.String(), "err", err)
	}
}

func (s *Store) indexedRef(indexKey string) (ObjectRef, bool, error) {
	raw, found, err := s.backend.GetWithError(kv.NSTaskDataObjectIndex, indexKey)
	if err != nil {
		return ObjectRef{}, false, fmt.Errorf("%w: read object index: %v", ErrStorage, err)
	}
	if !found {
		return ObjectRef{}, false, nil
	}
	var ref ObjectRef
	if err := json.Unmarshal(raw, &ref); err != nil {
		return ObjectRef{}, false, fmt.Errorf("%w: decode object index: %v", ErrStorage, err)
	}
	return ref, true, nil
}

// ResolveObject recovers the full object ref from (session, task, kind). For an INPUT it is the
// version of the task being dispatched (the last one to turn READY, see indexInput); not found is
// ErrNotFound, with no guessing.
func (s *Store) ResolveObject(_ context.Context, sessionID, taskID string, kind ObjectKind) (ObjectRef, error) {
	ref, found, err := s.indexedRef(objectIndexKey(sessionID, taskID, kind))
	if err != nil {
		return ObjectRef{}, err
	}
	if !found {
		return ObjectRef{}, ErrNotFound
	}
	return ref, nil
}

func objectKeyString(key ObjectKey) string {
	digest, _ := ObjectRefDigest(key)
	return hex.EncodeToString(digest[:])
}

// sameObject reports whether an upload to an already committed key is a retry of that object.
// INPUT is uploaded only by OpenTask, whose exact-retry binding is task_hash, input_hash and
// input_size_bytes (the key and the size); its media type is a transport hint, so a retry that
// names another one is the same request and the first stored value is kept. OUTPUT and evidence
// objects still compare their media type.
func sameObject(metadata Metadata, header UploadHeader) bool {
	sameMediaType := metadata.MediaType == header.MediaType || header.Key.Kind == ObjectKindInput
	sameRetention := metadata.RetainUntilHeight == header.RetainUntilHeight ||
		(isDiffusionUpload(header) && header.RetainUntilHeight == 0)
	return metadata.Uploader == header.Uploader && metadata.SemanticHash == header.SemanticHash && metadata.SizeBytes == header.SizeBytes && sameMediaType &&
		sameRetention &&
		sameReceipt(metadata.Receipt, header.Receipt)
}

func sameReceipt(left, right *SignedInferReceipt) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	// EvidenceCommitments is a slice, so SignedInferReceipt is not comparable with ==; compare entry
	// by entry, with order counting as a difference (the frozen list is in strictly ascending
	// evidence_kind order, so a reordering is a different receipt).
	if len(left.EvidenceCommitments) != len(right.EvidenceCommitments) {
		return false
	}
	for i := range left.EvidenceCommitments {
		if left.EvidenceCommitments[i] != right.EvidenceCommitments[i] {
			return false
		}
	}
	return left.SchemaVersion == right.SchemaVersion && left.ChainID == right.ChainID &&
		left.TaskID == right.TaskID && left.TaskHash == right.TaskHash &&
		left.WorkerOperatorAddress == right.WorkerOperatorAddress &&
		left.ServiceAuthorizationNonce == right.ServiceAuthorizationNonce &&
		left.GenerationParamsDigest == right.GenerationParamsDigest &&
		left.OutputHash == right.OutputHash && left.OutputSizeBytes == right.OutputSizeBytes &&
		left.ExpiryHeight == right.ExpiryHeight && left.ServiceSignature == right.ServiceSignature &&
		left.GeneratedTokenCount == right.GeneratedTokenCount && left.OutputLeafCount == right.OutputLeafCount &&
		left.OutputKeyCommitment == right.OutputKeyCommitment &&
		left.WorkerTokenKeyCommitment == right.WorkerTokenKeyCommitment &&
		left.WorkerValueKeyCommitment == right.WorkerValueKeyCommitment &&
		left.CiphertextOutputRoot == right.CiphertextOutputRoot &&
		left.DispatchTicketHash == right.DispatchTicketHash
}

func cloneMetadata(metadata Metadata) Metadata {
	metadata.Receipt = cloneReceipt(metadata.Receipt)
	if metadata.ChunkLengths != nil {
		metadata.ChunkLengths = append([]uint32(nil), metadata.ChunkLengths...)
	}
	return metadata
}

func cloneReceipt(receipt *SignedInferReceipt) *SignedInferReceipt {
	if receipt == nil {
		return nil
	}
	clone := *receipt
	clone.EvidenceCommitments = append([]EvidenceCommitment(nil), receipt.EvidenceCommitments...)
	return &clone
}

func randomID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func exceedsWatermark(total, used, reserved, declared uint64, watermark uint32) bool {
	if total == 0 || used > total || reserved > ^uint64(0)-used || declared > ^uint64(0)-used-reserved {
		return true
	}
	projected := used + reserved + declared
	percent := uint64(watermark)
	threshold := (total/100)*percent + (total%100)*percent/100
	return projected > threshold
}
