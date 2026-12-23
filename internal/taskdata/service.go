package taskdata

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/TrueOpen/nexus/internal/diffusion"
)

// Service combines storage and current-role authorization in the security
// order required by the public RPCs.
type Service struct {
	store      *Store
	authorizer *Authorizer
	chunkSize  uint64

	// Streamed OUTPUT: outputStream holds the network-wide limits. The receipt
	// is not compared against the locally computed root inside the stream: the object uses
	// the MMR root as content_hash and FinalizeTaskResult looks the object up by
	// receipt.output_hash, so a successful lookup is the comparison; READY and the storage
	// confirmation are produced only there.
	outputStream OutputStreamConfig

	// resultFinalized, when set, is told of every successful FinalizeTaskResult.
	resultFinalized ResultFinalizedObserver

	// tokenCommitmentObserver, when set, receives verified WorkerTokenCommitmentV1 openings
	// during FinalizeTaskResult so D5 off-chain billing verification cross-checks committed token hashes.
	tokenCommitmentObserver TokenCommitmentObserver

	// resultLocks serializes the FinalizeTaskResult calls of one task (keyed by session|task): the
	// two bundle calls share the one OUTPUT confirmation, which must be signed exactly once. An entry
	// lives only while some call holds or waits for it.
	resultLocksMu sync.Mutex
	resultLocks   map[string]*resultLock
}

type resultLock struct {
	mu   sync.Mutex
	refs int
}

// lockResult takes the Finalize lock of one task and returns its release.
func (s *Service) lockResult(sessionID, taskID string) func() {
	key := sessionID + "|" + taskID
	s.resultLocksMu.Lock()
	if s.resultLocks == nil {
		s.resultLocks = map[string]*resultLock{}
	}
	lock := s.resultLocks[key]
	if lock == nil {
		lock = &resultLock{}
		s.resultLocks[key] = lock
	}
	lock.refs++
	s.resultLocksMu.Unlock()

	lock.mu.Lock()
	return func() {
		lock.mu.Unlock()
		s.resultLocksMu.Lock()
		if lock.refs--; lock.refs == 0 {
			delete(s.resultLocks, key)
		}
		s.resultLocksMu.Unlock()
	}
}

func NewService(store *Store, authorizer *Authorizer) (*Service, error) {
	if store == nil || authorizer == nil {
		return nil, ErrServiceKeyUnavailable
	}
	return &Service{store: store, authorizer: authorizer, chunkSize: store.cfg.ChunkSizeBytes}, nil
}

func (s *Service) ChunkSize() uint64 { return s.chunkSize }

// TokenCommitmentObserver is notified whenever FinalizeTaskResult cryptographically verifies a
// Worker's WORKER_TOKEN_OPENING bundle against InferReceiptV3.
type TokenCommitmentObserver func(
	sessionID, taskID string,
	inputTokenCount, generatedTokenCount uint64,
	generatedTokenIDsHash [32]byte,
	generatedTokenIDs []uint32,
)

// SetTokenCommitmentObserver registers an observer for verified WorkerTokenCommitmentV1 bundles.
func (s *Service) SetTokenCommitmentObserver(obs TokenCommitmentObserver) {
	if s != nil {
		s.tokenCommitmentObserver = obs
	}
}

func (s *Service) AuthorizeOpenTaskRequest(ctx context.Context, requester string, nonce []byte, expiry, orderExpireHeight, knownHeight uint64) error {
	return s.authorizer.AuthorizeOpenTaskRequest(ctx, requester, nonce, expiry, orderExpireHeight, knownHeight)
}

func (s *Service) BeginInput(ctx context.Context, header UploadHeader) (*Upload, error) {
	if header.Key.Kind != ObjectKindInput || header.Receipt != nil {
		return nil, ErrMalformed
	}
	return s.store.Begin(ctx, header)
}

// PrepareInput stores the OpenTask input as PREPARED. Its metadata write does not wait for the
// disk: the caller hands the order to the coordinator, whose dispatcher commits it with a synced
// write before any ticket goes out, or rolls the input back (see Upload.prepareInput).
func (s *Service) PrepareInput(ctx context.Context, upload *Upload) (Metadata, error) {
	if upload == nil || upload.header.Key.Kind != ObjectKindInput {
		return Metadata{}, ErrMalformed
	}
	return upload.prepareInput(ctx)
}

func (s *Service) MarkInputReady(ctx context.Context, key ObjectKey) (Metadata, error) {
	if key.Kind != ObjectKindInput {
		return Metadata{}, ErrMalformed
	}
	return s.store.MarkReady(ctx, key)
}

func (s *Service) RollbackInput(ctx context.Context, key ObjectKey) error {
	if key.Kind != ObjectKindInput {
		return ErrMalformed
	}
	return s.store.RollbackPrepared(ctx, key)
}

func (s *Service) GetMetadata(ctx context.Context, request RequestAuth) (Metadata, bool, error) {
	access, err := s.authorizer.verifyMetadataRequest(ctx, request)
	if err != nil {
		return Metadata{}, false, err
	}
	s.store.maintenance.RLock()
	defer s.store.maintenance.RUnlock()
	metadata, metadataErr := s.store.metadataLocked(request.Key)
	// STORED objects also count as "present": the readiness enum exists so the producer
	// can see its object is persisted while the owning bundle is not yet finalized.
	// STAGING / QUARANTINED do not count.
	var candidate *Metadata
	if metadataErr == nil && (metadata.State == StateStored || metadata.State == StateReady) {
		candidate = &metadata
	}
	if err := s.authorizer.finishMetadata(request, access, candidate); err != nil {
		return Metadata{}, false, err
	}
	if metadataErr != nil {
		if errors.Is(metadataErr, ErrNotFound) {
			return Metadata{Key: request.Key}, false, nil
		}
		return Metadata{}, false, metadataErr
	}
	if metadata.RetentionStatus == RetentionDeleted {
		return metadata, false, nil
	}
	if metadata.State != StateStored && metadata.State != StateReady {
		return Metadata{Key: request.Key}, false, nil
	}
	if metadata.State == StateStored && metadata.Key.Kind == ObjectKindOutput &&
		metadata.Receipt != nil && IsDiffusionReceipt(*metadata.Receipt) &&
		access.task.ReceiptAccepted &&
		(access.inferReceipt.InferReceiptHash != "" || access.inferReceipt.AcceptedItemHash != "") &&
		receiptMatchesChain(*metadata.Receipt, access.inferReceipt) {
		// Release maintenance RLock before promoting to READY so Store.MarkReady can run cleanly.
		s.store.maintenance.RUnlock()
		promoted, err := s.store.MarkReady(ctx, metadata.Key)
		s.store.maintenance.RLock()
		if err != nil {
			return Metadata{}, false, err
		}
		promoted.AcceptedReceiptHash = access.inferReceipt.AcceptedItemHash
		metadata = promoted
	}
	return metadata, true, nil
}

// OpenDownload: the range request carries the requester's own signature and
// authorization derives from on-chain roles, so no pre-signed download credential is needed.
// OpenFetch is the data path of FetchTaskData. It verifies the request before consulting
// local state: in the reverse order an unauthorized caller could tell from response
// differences whether the object exists.
//
// A nil byteRange means a full read. It and a present range with zero offset/length are
// two different signed commitments, and the former is not rewritten into the latter here.
// The returned served is the actual range, for echoing in headers.
func (s *Service) OpenFetch(
	ctx context.Context, request RequestAuth, byteRange *ByteRange,
) (io.ReadCloser, ByteRange, Metadata, error) {
	grant, err := s.authorizer.AuthorizeFetch(ctx, request, byteRange)
	if err != nil {
		return nil, ByteRange{}, Metadata{}, err
	}
	task := grant.Task
	metadata, err := s.store.Metadata(ctx, request.Key)
	if err != nil {
		return nil, ByteRange{}, Metadata{}, err
	}
	// The caller is already authorized for this task, so telling a deleted or not yet READY object
	// apart reveals nothing to a caller without a role on it.
	if metadata.RetentionStatus == RetentionDeleted {
		return nil, ByteRange{}, Metadata{}, fmt.Errorf("%w: object deleted by retention", ErrRetentionExpired)
	}
	if metadata.State == StateStored && metadata.Key.Kind == ObjectKindOutput &&
		metadata.Receipt != nil && IsDiffusionReceipt(*metadata.Receipt) {
		var err error
		metadata, err = s.promoteDiffusionOutputIfAccepted(ctx, task, metadata)
		if err != nil {
			return nil, ByteRange{}, Metadata{}, err
		}
	}
	if metadata.State != StateReady {
		return nil, ByteRange{}, Metadata{}, fmt.Errorf("%w: object is %s", ErrNotReady, metadata.State)
	}
	if err := verifyAcceptedOutputMetadata(metadata, task.InferReceipt); err != nil {
		return nil, ByteRange{}, Metadata{}, err
	}
	served := ByteRange{Offset: 0, Length: metadata.SizeBytes}
	if byteRange != nil {
		served = *byteRange
		end, overflow := served.Offset+served.Length, served.Offset+served.Length < served.Offset
		if overflow || end > metadata.SizeBytes {
			return nil, ByteRange{}, Metadata{}, ErrRangeInvalid
		}
	}
	// The receipt of a recorded fetch is kept before any byte leaves: nonce consumed, object
	// READY, range checked, then the signed request is written, and a failed write stops the
	// fetch.
	receiptKey := ""
	if recordsFetch(grant, request) {
		receiptKey, err = s.store.recordFetchReceipt(newFetchReceipt(grant, request, byteRange, served))
		if err != nil {
			return nil, ByteRange{}, Metadata{}, err
		}
	}
	reader, err := s.store.OpenRange(ctx, request.Key, served.Offset, served.Length)
	if err != nil {
		return nil, ByteRange{}, Metadata{}, err
	}
	if receiptKey != "" {
		reader = &receiptReader{ReadCloser: reader, store: s.store, key: receiptKey, length: served.Length}
	}
	return reader, served, metadata, nil
}

// FetchReceipts returns the fetch receipts kept for one task, grouped by requester.
func (s *Service) FetchReceipts(ctx context.Context, sessionID, taskID string) ([]FetchReceiptSet, error) {
	return s.store.FetchReceipts(ctx, sessionID, taskID)
}

func (s *Service) BeginUpload(ctx context.Context, request RequestAuth, header UploadHeader) (*Upload, error) {
	var (
		acceptedHash string
		height       uint64
		err          error
	)
	if isDiffusionUpload(header) {
		var constraints diffusionUploadConstraints
		acceptedHash, height, constraints, err = s.authorizer.authorizeDiffusionUploadConstraints(ctx, request, header)
		if err != nil {
			return nil, err
		}
		if err := s.checkDiffusionOutputConflict(header); err != nil {
			return nil, err
		}
		header.OutputLeafCount = 1
		header.RequiredPrefix = constraints.requiredPrefix
		header.TranscribeValidChunks = constraints.transcribeValidChunks
		if len(constraints.transcribeValidChunks) > 0 {
			expectedInput, inErr := s.lookupTranscribeOrderInput(ctx, header.Key)
			if inErr != nil {
				return nil, inErr
			}
			header.TranscribeExpectedInput = expectedInput
		}
	} else {
		acceptedHash, height, err = s.authorizer.AuthorizeUploadObject(ctx, request, header)
		if err != nil {
			return nil, err
		}
	}
	header.AcceptedReceiptHash = acceptedHash
	header.Uploader = request.RequesterAddress
	upload, err := s.store.Begin(ctx, header)
	if err != nil {
		return nil, err
	}
	if err := s.authorizer.consumeRequestNonce(request, height); err != nil {
		_ = upload.Abort()
		return nil, err
	}
	return upload, nil
}

// CommitUpload crosses the first commit boundary: once the complete data is persisted and
// the size and hash/root checks pass, the object enters STORED.
//
// No storage confirmation is signed here. The confirmation commits that "this bundle is
// consistently bound to the Receipt and manifest", which a single persisted object cannot
// prove; it is issued once by FinalizeTaskResult / FinalizeVerifierEvidence.
func (s *Service) CommitUpload(ctx context.Context, upload *Upload) (Metadata, error) {
	if upload == nil {
		return Metadata{}, ErrMalformed
	}
	metadata, err := upload.Prepare(ctx)
	if err != nil {
		return Metadata{}, err
	}
	return s.store.MarkStored(ctx, metadata.Key)
}

// lookupTranscribeOrderInput reads the task's stored INPUT object and returns its parsed
// SPEECH_TRANSCRIBE_V1 TranscribeInput so .transcript.json audio_sha256, language, and task are
// strictly verified against the order's actual input values before commit. When the Builder itself
// fails to locate, read, or parse the stored INPUT object, ErrNotReady is returned so ingress maps
// the failure to connect.CodeUnavailable ("temporarily unavailable") rather than misleading the
// Worker with CodeInvalidArgument (NX-F3).
func (s *Service) lookupTranscribeOrderInput(ctx context.Context, outputKey ObjectKey) (*diffusion.TranscribeInput, error) {
	if s.store == nil {
		return nil, fmt.Errorf("%w: task store unavailable for ASR order input verification", ErrNotReady)
	}
	inputRef, err := s.store.ResolveObject(ctx, outputKey.SessionID, outputKey.TaskID, ObjectKindInput)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve ASR order input: %v", ErrNotReady, err)
	}
	if inputRef.TaskHash != outputKey.TaskHash {
		return nil, fmt.Errorf("%w: ASR order input task_hash mismatch", ErrConflict)
	}
	rc, err := s.store.OpenStored(ctx, inputRef)
	if err != nil {
		return nil, fmt.Errorf("%w: open ASR order input: %v", ErrNotReady, err)
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, diffusion.MaxDiffusionInputBytes+1))
	if err != nil || len(raw) > diffusion.MaxDiffusionInputBytes {
		return nil, fmt.Errorf("%w: read ASR order input failed or exceeded max bytes", ErrNotReady)
	}
	parsed, err := diffusion.ParseTranscribeOrderInput(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: parse ASR order input: %v", ErrNotReady, err)
	}
	return &parsed, nil
}
