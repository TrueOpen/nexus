package taskdata

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/diffusion"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/signer"
)

const diffusionZeroHash32Hex = "0000000000000000000000000000000000000000000000000000000000000000"

// IsDiffusionReceipt reports whether r carries the version-3 diffusion commitment shape:
// a single WORKER_ANCHOR_OPENING commitment.
func IsDiffusionReceipt(r SignedInferReceipt) bool {
	return len(r.EvidenceCommitments) == 1 &&
		r.EvidenceCommitments[0].Kind == uint32(sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING)
}

// isDiffusionUpload reports whether header is a version-3 diffusion whole-file OUTPUT upload.
func isDiffusionUpload(header UploadHeader) bool {
	return header.Key.Kind == ObjectKindOutput &&
		header.Receipt != nil &&
		(IsDiffusionReceipt(*header.Receipt) || len(header.OutputFilePath) > 0)
}

// IsDiffusionUploadHeader exposes isDiffusionUpload for ingress routing.
func IsDiffusionUploadHeader(header UploadHeader) bool {
	return isDiffusionUpload(header)
}

// isAnchorPanelMember reports whether requester is a drawn member of any anchor-audit Verifier
// panel round of the task, and is asking for INPUT or OUTPUT as a CORTEX_SERVICE.
func (a *Authorizer) isAnchorPanelMember(ctx context.Context, request RequestAuth) (bool, error) {
	if a.cfg.AnchorPanels == nil || request.RequesterKind != RequesterKindCortexService {
		return false, nil
	}
	if request.Key.Kind != ObjectKindInput && request.Key.Kind != ObjectKindOutput {
		return false, nil
	}
	panel, err := a.cfg.AnchorPanels.QueryAnchorPanel(ctx, request.Key.TaskID)
	if err != nil {
		if errors.Is(err, chaincli.ErrNotFound) || errors.Is(err, chaincli.ErrAnchorPanelUnsupported) {
			return false, nil
		}
		return false, fmt.Errorf("%w: query anchor panel: %v", ErrAuthorityUnavailable, err)
	}
	if panel.AuditMode != chaincli.AnchorAuditModePanel {
		return false, nil
	}
	for _, round := range panel.Rounds {
		if round.Member(request.RequesterAddress) {
			return true, nil
		}
	}
	return false, nil
}

// authorizeDiffusionUpload authenticates and validates a version-3 diffusion whole-file OUTPUT
// upload before bytes are streamed to disk:
//   - before MsgRecordDispatch is accepted on chain: only the dispatch Builder authenticates it
//     against its live pending attempt for (task_hash, dispatch_ticket_hash);
//   - after MsgRecordDispatch is accepted: any Task Builder authenticates against the chain's
//     selected Worker and TaskBudget;
//   - verifies the locked profile is DIFFUSION_STEP_SAMPLE_V1 (commitment schema version 3),
//     media_type matches task_type, infer_receipt fields and signature are valid, W matches an
//     open spec, and output_file_path links the declared output_hash to the receipt's anchor root.
type diffusionUploadConstraints struct {
	requiredPrefix        []byte
	transcribeValidChunks []uint64
}

func (a *Authorizer) authorizeDiffusionUpload(
	ctx context.Context, request RequestAuth, header UploadHeader,
) (string, uint64, error) {
	acceptedReceiptHash, height, _, err := a.authorizeDiffusionUploadPrefix(ctx, request, header)
	return acceptedReceiptHash, height, err
}

// authorizeDiffusionUploadPrefix is authorizeDiffusionUpload, and also returns the bytes the
// uploaded file must begin with. It is the canonical WAV header for a speech order, whose bytes
// are fixed by the entry's channel count and sample rate and the declared file size, and nil for
// an image, video or transcription order. The Store refuses a file with another prefix while it streams in.
func (a *Authorizer) authorizeDiffusionUploadPrefix(
	ctx context.Context, request RequestAuth, header UploadHeader,
) (string, uint64, []byte, error) {
	acceptedReceiptHash, height, constraints, err := a.authorizeDiffusionUploadConstraints(ctx, request, header)
	return acceptedReceiptHash, height, constraints.requiredPrefix, err
}

func (a *Authorizer) authorizeDiffusionUploadConstraints(
	ctx context.Context, request RequestAuth, header UploadHeader,
) (string, uint64, diffusionUploadConstraints, error) {
	var none diffusionUploadConstraints
	digest, err := UploadBodyDigest(header)
	if err != nil {
		return "", 0, none, formatErr(request, err)
	}
	if err := serviceBodyBound(request, request.Key == header.Key, digest, "upload"); err != nil {
		return "", 0, none, err
	}
	if request.Key != header.Key {
		return "", 0, none, fmt.Errorf("%w: upload object ref is not the one the request signed", ErrInvalidSignature)
	}
	if request.RequesterKind != RequesterKindCortexService {
		return "", 0, none, fmt.Errorf("%w: diffusion output uploader must be a Cortex service", ErrUnauthorized)
	}
	if header.Receipt == nil || !IsDiffusionReceipt(*header.Receipt) {
		return "", 0, none, fmt.Errorf("%w: diffusion OUTPUT upload requires a version-3 InferReceiptV3", ErrMalformed)
	}
	if len(header.OutputFilePath) == 0 || len(header.OutputFilePath) > diffusion.MaxAuditPathLen {
		return "", 0, none, fmt.Errorf("%w: output_file_path must contain 1..%d siblings", ErrMalformed, diffusion.MaxAuditPathLen)
	}
	if a.cfg.DiffusionLoader == nil {
		return "", 0, none, fmt.Errorf("%w: diffusion registry loader unavailable", ErrServiceKeyUnavailable)
	}

	receipt := *header.Receipt
	if receipt.ChainID != a.cfg.ChainID || receipt.SchemaVersion != nodecontract.InferReceiptSchemaVersionV3 {
		return "", 0, none, fmt.Errorf("%w: infer receipt chain_id or schema_version", ErrUnauthorized)
	}
	if receipt.TaskID != header.Key.TaskID || receipt.TaskHash != header.Key.TaskHash ||
		receipt.WorkerOperatorAddress != request.RequesterAddress ||
		receipt.OutputHash != header.SemanticHash || receipt.OutputSizeBytes != header.SizeBytes ||
		receipt.OutputLeafCount != 1 || header.SizeBytes == 0 {
		return "", 0, none, fmt.Errorf("%w: diffusion output receipt binding", ErrUnauthorized)
	}
	if receipt.OutputKeyCommitment != diffusionZeroHash32Hex ||
		receipt.WorkerTokenKeyCommitment != diffusionZeroHash32Hex ||
		receipt.WorkerValueKeyCommitment != diffusionZeroHash32Hex ||
		receipt.CiphertextOutputRoot != diffusionZeroHash32Hex {
		return "", 0, none, fmt.Errorf("%w: diffusion receipt encryption commitments must be zero", ErrMalformed)
	}
	if _, err := receiptFrame(receipt); err != nil {
		return "", 0, none, err
	}

	// Decide pre-record (dispatch Builder pending attempt) vs on-chain task.
	var (
		height              uint64
		acceptedReceiptHash string
		modelID             string
		profileVersion      uint32
		taskType            sharedv1.TaskType
		workUnits           uint64
		genParamsDigest     string
		onChainReceipt      chaincli.InferReceiptState
	)

	var (
		won         attempt.Attempt
		haveAttempt bool
	)
	if a.cfg.Attempts != nil {
		won, haveAttempt = a.cfg.Attempts.Current(header.Key.TaskID)
		if haveAttempt && won.SessionID != header.Key.SessionID {
			haveAttempt = false
		}
	}

	if haveAttempt && won.Status == attempt.Pending {
		height, _, err = a.verifyLocalRequest(ctx, request, MethodUpload, digest)
		if err != nil {
			return "", 0, none, err
		}
		if !won.Live() || !won.AcceptsUploads(height) || receipt.DispatchTicketHash != hex.EncodeToString(won.TicketHash[:]) {
			return "", 0, none, fmt.Errorf("%w: diffusion upload ticket is not the task's live attempt", ErrAttemptStale)
		}
		if won.Worker != request.RequesterAddress || won.TaskHash != header.Key.TaskHash {
			return "", 0, none, fmt.Errorf("%w: uploader or task_hash does not match live attempt", ErrUnauthorized)
		}
		if a.cfg.LocalTaskMeta == nil {
			return "", 0, none, fmt.Errorf("%w: pending diffusion task metadata unavailable", ErrServiceKeyUnavailable)
		}
		meta, ok := a.cfg.LocalTaskMeta(header.Key.SessionID, header.Key.TaskID)
		if !ok {
			return "", 0, none, fmt.Errorf("%w: pending diffusion task metadata not found", ErrNotReady)
		}
		modelID = meta.ModelID
		profileVersion = meta.ProfileVersion
		taskType = meta.TaskType
		workUnits = meta.MaxOutputTokens
		genParamsDigest = meta.GenerationParamsDigest
	} else {
		if haveAttempt && !won.Live() {
			return "", 0, none, fmt.Errorf("%w: dispatch attempt was rejected or replaced", ErrAttemptStale)
		}
		task, h, err := a.verifyRequest(ctx, request, MethodUpload, digest)
		if err != nil {
			return "", 0, none, err
		}
		height = h
		permissions := permissionsFor(task, request.RequesterAddress, height)
		if !permissions.canUpload(request.Key, request.RequesterAddress) {
			return "", 0, none, fmt.Errorf("%w: upload role", ErrUnauthorized)
		}
		if task.Assignment.AcceptedTaskHash != header.Key.TaskHash {
			return "", 0, none, fmt.Errorf("%w: task_hash does not match accepted order version", ErrUnauthorized)
		}
		if haveAttempt {
			if !won.AcceptsUploads(height) || receipt.DispatchTicketHash != hex.EncodeToString(won.TicketHash[:]) {
				return "", 0, none, fmt.Errorf("%w: diffusion upload ticket is not the task's live attempt", ErrAttemptStale)
			}
		}
		onChainReceipt = task.InferReceipt
		acceptedReceiptHash = task.InferReceipt.AcceptedItemHash
		modelID = task.Assignment.ModelID
		profileVersion = task.Assignment.ProfileVersion
		taskType = task.Assignment.TaskType
		genParamsDigest = task.Assignment.GenerationParamsDigest
		if a.cfg.TaskBudgets != nil {
			budget, err := a.cfg.TaskBudgets.QueryTaskBudget(ctx, header.Key.TaskID)
			if err != nil {
				return "", 0, none, fmt.Errorf("%w: query task budget: %v", ErrAuthorityUnavailable, err)
			}
			workUnits = budget.MaxOutputTokens
		} else if a.cfg.LocalTaskMeta != nil {
			if meta, ok := a.cfg.LocalTaskMeta(header.Key.SessionID, header.Key.TaskID); ok {
				workUnits = meta.MaxOutputTokens
				if taskType == sharedv1.TaskType_TASK_TYPE_UNSPECIFIED {
					taskType = meta.TaskType
				}
			}
		}
	}

	if workUnits == 0 {
		return "", 0, none, fmt.Errorf("%w: task work units W unavailable", ErrAuthorityUnavailable)
	}
	// A V1 speech receipt (TTS or ASR) counts the audio's milliseconds, not the order's W (node
	// msg_server_receipt.go, C6; cortex signs it so under V1, D5 round 3). Such a count is checked
	// below once the registry entry is known: a TTS count must be exactly the delivered canonical
	// WAV's duration, an ASR count is bounded by the chain and checked by the D5 audio scan. A
	// non-V1 receipt with a millisecond count passes here and is refused by the chain. Every other
	// receipt counts W.
	speechCount := receipt.GeneratedTokenCount != workUnits && speechTaskType(taskType)
	if receipt.GeneratedTokenCount != workUnits && !speechCount {
		return "", 0, none, fmt.Errorf("%w: generated_token_count %d must equal order work units %d", ErrUnauthorized, receipt.GeneratedTokenCount, workUnits)
	}
	if speechCount && receipt.GeneratedTokenCount == 0 {
		return "", 0, none, fmt.Errorf("%w: a speech receipt counts at least 1 ms", ErrUnauthorized)
	}
	if genParamsDigest != "" && receipt.GenerationParamsDigest != genParamsDigest {
		return "", 0, none, fmt.Errorf("%w: generation_params_digest mismatch", ErrUnauthorized)
	}
	if receipt.ExpiryHeight < height {
		return "", 0, none, fmt.Errorf("%w: infer receipt expired", ErrExpired)
	}

	// Verify locked profile is a version-3 diffusion / multimodal panel profile.
	profile, err := a.authority.QueryProfile(ctx, modelID, profileVersion)
	if err != nil {
		return "", 0, none, fmt.Errorf("%w: query diffusion profile: %v", ErrAuthorityUnavailable, err)
	}
	if !profile.IsDiffusion() {
		return "", 0, none, fmt.Errorf("%w: profile is not a version-3 diffusion/multimodal profile", ErrUnauthorized)
	}
	wantMediaType, err := diffusion.ExpectedMediaType(taskType)
	if err != nil {
		return "", 0, none, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if header.MediaType != wantMediaType {
		return "", 0, none, fmt.Errorf("%w: media_type %q does not match task_type %s (want %q)", ErrMalformed, header.MediaType, taskType, wantMediaType)
	}

	anchor := receipt.EvidenceCommitments[0]
	if anchor.HashOrRoot == diffusionZeroHash32Hex || anchor.EncodedSizeBytes == 0 {
		return "", 0, none, fmt.Errorf("%w: WORKER_ANCHOR_OPENING commitment must have non-zero root and positive size", ErrMalformed)
	}
	if profile.AnchorMaxEncodedSizeBytes > 0 && anchor.EncodedSizeBytes > profile.AnchorMaxEncodedSizeBytes {
		return "", 0, none, fmt.Errorf("%w: opening encoded_size_bytes %d exceeds profile limit %d",
			ErrMalformed, anchor.EncodedSizeBytes, profile.AnchorMaxEncodedSizeBytes)
	}

	// Verify Worker signature over TRUEOPEN_INFER_RECEIPT_V3 digest.
	receiptHash, err := receiptDigest(receipt)
	if err != nil {
		return "", 0, none, fmt.Errorf("%w: infer receipt digest: %v", ErrUnauthorized, err)
	}
	workerPub, workerKey, err := a.currentParticipantServiceKey(ctx, participantTypeCortex, receipt.WorkerOperatorAddress)
	if err != nil {
		return "", 0, none, err
	}
	if receipt.ServiceAuthorizationNonce != workerKey.AuthorizationNonce {
		return "", 0, none, fmt.Errorf("%w: infer receipt service_authorization_nonce %d does not match current %d",
			ErrUnauthorized, receipt.ServiceAuthorizationNonce, workerKey.AuthorizationNonce)
	}
	sig, err := hex.DecodeString(receipt.ServiceSignature)
	if err != nil || !signer.VerifyDigestSig(workerPub, receiptHash[:], sig) {
		return "", 0, none, fmt.Errorf("%w: infer receipt service signature", ErrUnauthorized)
	}

	// Reject a conflicting receipt once the chain has already accepted one.
	if (onChainReceipt.InferReceiptHash != "" || onChainReceipt.AcceptedItemHash != "") &&
		!receiptMatchesChain(receipt, onChainReceipt) {
		return "", 0, none, fmt.Errorf("%w: accepted infer receipt differs", ErrConflict)
	}

	// Load verified registry entry and check output_file_path against the receipt's anchor root.
	entry, err := a.cfg.DiffusionLoader.LoadEntry(ctx, diffusion.ProfileRef{
		ModelID:          modelID,
		ProfileVersion:   profileVersion,
		ManifestURI:      profile.ManifestURI,
		ManifestHash:     profile.ManifestHash,
		RegistrationHash: profile.AnchorRegistrationHash,
	})
	if err != nil {
		if errors.Is(err, diffusion.ErrUnavailable) {
			return "", 0, none, fmt.Errorf("%w: %v", ErrAuthorityUnavailable, err)
		}
		return "", 0, none, fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}
	spec, err := entry.SpecByWorkUnits(workUnits, taskType)
	if err != nil {
		return "", 0, none, fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}
	if speechCount && !entry.IsSpeech() && !entry.IsTranscribe() {
		return "", 0, none, fmt.Errorf("%w: generated_token_count %d must equal order work units %d", ErrUnauthorized, receipt.GeneratedTokenCount, workUnits)
	}
	outputHashRaw, err := hex.DecodeString(receipt.OutputHash)
	if err != nil || len(outputHashRaw) != sha256.Size {
		return "", 0, none, fmt.Errorf("%w: output_hash must be 32 bytes", ErrMalformed)
	}
	anchorRootRaw, err := hex.DecodeString(anchor.HashOrRoot)
	if err != nil || len(anchorRootRaw) != sha256.Size {
		return "", 0, none, fmt.Errorf("%w: anchor root must be 32 bytes", ErrMalformed)
	}
	var outputHash32, anchorRoot32 [32]byte
	copy(outputHash32[:], outputHashRaw)
	copy(anchorRoot32[:], anchorRootRaw)
	if entry.IsTranscribe() {
		if header.SizeBytes > diffusion.MaxDiffusionInputBytes {
			return "", 0, none, fmt.Errorf("%w: transcript JSON size %d exceeds %d bytes", ErrMalformed, header.SizeBytes, diffusion.MaxDiffusionInputBytes)
		}
		validKs, err := diffusion.VerifyTranscribeFileAuditPath(
			header.Key.TaskID, spec.MaxChunks, outputHash32, header.OutputFilePath, anchorRoot32,
		)
		if err != nil {
			return "", 0, none, fmt.Errorf("%w: %v", ErrUnauthorized, err)
		}
		return acceptedReceiptHash, height, diffusionUploadConstraints{transcribeValidChunks: validKs}, nil
	}
	if entry.IsSpeech() {
		// The file is a canonical WAV: its size fixes the sample count, the sample count fixes the
		// tree, and the header bytes are known before the first chunk arrives.
		if entry.Speech == nil {
			return "", 0, none, fmt.Errorf("%w: speech entry has no speech block", ErrUnauthorized)
		}
		frames, err := diffusion.WAVSampleFrames(header.SizeBytes, entry.Speech.Channels)
		if err != nil {
			return "", 0, none, fmt.Errorf("%w: %v", ErrMalformed, err)
		}
		if err := entry.CheckSpeechSampleCount(spec, frames); err != nil {
			return "", 0, none, fmt.Errorf("%w: %v", ErrMalformed, err)
		}
		if speechCount {
			// floor(frames * 1000 / sample_rate), the duration the cortex Worker and the D5 scan
			// read from the same canonical WAV; frames is bounded by the WAV size, no overflow.
			if entry.Speech.SampleRate == 0 {
				return "", 0, none, fmt.Errorf("%w: speech entry has no sample rate", ErrUnauthorized)
			}
			if ms := frames * 1000 / entry.Speech.SampleRate; receipt.GeneratedTokenCount != ms {
				return "", 0, none, fmt.Errorf("%w: speech generated_token_count %d is neither W %d nor the WAV's %d ms",
					ErrUnauthorized, receipt.GeneratedTokenCount, workUnits, ms)
			}
		}
		wavHeader, err := diffusion.CanonicalWAVHeader(entry.Speech.Channels, entry.Speech.SampleRate, header.SizeBytes-diffusion.WAVHeaderBytes)
		if err != nil {
			return "", 0, none, fmt.Errorf("%w: %v", ErrMalformed, err)
		}
		if err := diffusion.VerifySpeechFileAuditPath(
			header.Key.TaskID, frames, entry.Speech.ChunkSamples, outputHash32, header.OutputFilePath, anchorRoot32,
		); err != nil {
			return "", 0, none, fmt.Errorf("%w: %v", ErrUnauthorized, err)
		}
		return acceptedReceiptHash, height, diffusionUploadConstraints{requiredPrefix: wavHeader[:]}, nil
	}
	if entry.IsIVC4() {
		if spec.Frames == nil {
			return "", 0, none, fmt.Errorf("%w: ivc4 spec missing frames", ErrUnauthorized)
		}
		if err := diffusion.VerifyIVC4FileAuditPath(
			header.Key.TaskID, spec.Steps, entry.CallsPerStep, *spec.Frames, entry.BLat, outputHash32, header.OutputFilePath, anchorRoot32,
		); err != nil {
			return "", 0, none, fmt.Errorf("%w: %v", ErrUnauthorized, err)
		}
		return acceptedReceiptHash, height, none, nil
	}
	if err := diffusion.VerifyFileAuditPath(
		header.Key.TaskID, spec.Steps, entry.CallsPerStep, outputHash32, header.OutputFilePath, anchorRoot32,
	); err != nil {
		return "", 0, none, fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}

	return acceptedReceiptHash, height, none, nil
}

type diffusionConfirmRecord struct {
	Receipt      SignedInferReceipt  `json:"receipt"`
	Confirmation StorageConfirmation `json:"confirmation"`
}

func diffusionConfirmKey(key ObjectKey) string {
	return "diffusion_output:" + objectKeyString(key)
}

// checkDiffusionOutputConflict rejects a second diffusion OUTPUT upload with a different
// output_hash, task_hash, or conflicting receipt once an OUTPUT was already accepted for the task.
func (s *Service) checkDiffusionOutputConflict(header UploadHeader) error {
	raw, found, err := s.store.backend.GetWithError(
		kv.NSTaskDataObjectIndex, objectIndexKey(header.Key.SessionID, header.Key.TaskID, ObjectKindOutput))
	if err != nil {
		return fmt.Errorf("%w: read output index: %v", ErrStorage, err)
	}
	if !found {
		return nil
	}
	var indexed ObjectKey
	if err := json.Unmarshal(raw, &indexed); err != nil {
		return fmt.Errorf("%w: decode output index: %v", ErrStorage, err)
	}
	if indexed != header.Key {
		return fmt.Errorf("%w: another OUTPUT object was already accepted for this task", ErrConflict)
	}
	existing, err := s.store.Metadata(context.Background(), indexed)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	if existing.Receipt != nil && header.Receipt != nil && !reflect.DeepEqual(*existing.Receipt, *header.Receipt) {
		return fmt.Errorf("%w: conflicting infer receipt for already stored OUTPUT", ErrConflict)
	}
	return nil
}

// CommitDiffusionUpload commits a verified version-3 diffusion whole-file OUTPUT upload into
// StateStored (not READY until chain receipt acceptance) and returns the Builder's persisted
// signed BuilderStorageConfirmationV1. Exact retries are idempotent and return the same
// confirmation without re-signing.
func (s *Service) CommitDiffusionUpload(ctx context.Context, upload *Upload) (Metadata, StorageConfirmation, bool, error) {
	if upload == nil || !isDiffusionUpload(upload.header) {
		return Metadata{}, StorageConfirmation{}, false, ErrMalformed
	}

	unlock := s.lockResult(upload.header.Key.SessionID, upload.header.Key.TaskID)
	defer unlock()

	// Re-check task output conflict under the per-task lock before Prepare writes metadata and
	// updates NSTaskDataObjectIndex, preventing two concurrent uploads with different output_hash
	// values from overwriting the index or issuing conflicting confirmations.
	if err := s.checkDiffusionOutputConflict(upload.header); err != nil {
		_ = upload.Abort()
		return Metadata{}, StorageConfirmation{}, false, err
	}

	metadata, err := upload.Prepare(ctx)
	if err != nil {
		return Metadata{}, StorageConfirmation{}, false, err
	}
	metadata, err = s.store.MarkStored(ctx, metadata.Key)
	if err != nil {
		return Metadata{}, StorageConfirmation{}, false, err
	}

	confirmKey := diffusionConfirmKey(metadata.Key)
	if raw, found, err := s.store.backend.GetWithError(kv.NSTaskDataFinalize, confirmKey); err != nil {
		return Metadata{}, StorageConfirmation{}, false, fmt.Errorf("%w: read diffusion confirmation", ErrStorage)
	} else if found {
		var rec diffusionConfirmRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return Metadata{}, StorageConfirmation{}, false, fmt.Errorf("%w: decode diffusion confirmation", ErrStorage)
		}
		if upload.header.Receipt != nil && !reflect.DeepEqual(rec.Receipt, *upload.header.Receipt) {
			return Metadata{}, StorageConfirmation{}, false, fmt.Errorf("%w: conflicting infer receipt", ErrConflict)
		}
		return metadata, rec.Confirmation, true, nil
	}

	confirmation, err := s.authorizer.SignStoredOutputConfirmation(ctx, metadata)
	if err != nil {
		return Metadata{}, StorageConfirmation{}, false, err
	}
	if metadata.RetainUntilHeight == 0 && confirmation.RetentionUntilHeight != 0 {
		if updated, err := s.store.RecordRetentionLease(ctx, metadata.Key, confirmation.RetentionUntilHeight); err == nil {
			metadata = updated
		}
	}
	rec := diffusionConfirmRecord{
		Receipt:      *cloneReceipt(upload.header.Receipt),
		Confirmation: confirmation,
	}
	encoded, err := json.Marshal(rec)
	if err != nil {
		return Metadata{}, StorageConfirmation{}, false, fmt.Errorf("%w: encode diffusion confirmation", ErrStorage)
	}
	if err := s.store.backend.Set(kv.NSTaskDataFinalize, confirmKey, encoded); err != nil {
		return Metadata{}, StorageConfirmation{}, false, fmt.Errorf("%w: persist diffusion confirmation", ErrStorage)
	}
	return metadata, confirmation, false, nil
}

// promoteDiffusionOutputIfAccepted transitions a StateStored version-3 diffusion OUTPUT to
// StateReady once the chain has accepted the matching InferReceipt.
//
// QueryTask does not carry the accepted receipt (chaincli.mapTask leaves OnChainTask.InferReceipt
// zero), so when the task only says RECEIPT_ACCEPTED the receipt's hashes are read with
// QueryInferReceipt. Without that read a Builder that holds the OUTPUT but does not track the task
// (every Builder but the dispatching one) could never serve it: when the Worker's upload to the
// dispatching Builder failed, the user and the audit panel had no copy to read at all.
func (s *Service) promoteDiffusionOutputIfAccepted(ctx context.Context, task chaincli.OnChainTask, metadata Metadata) (Metadata, error) {
	if !task.ReceiptAccepted {
		return metadata, nil
	}
	if task.InferReceipt.InferReceiptHash != "" || task.InferReceipt.AcceptedItemHash != "" {
		if !receiptMatchesChain(*metadata.Receipt, task.InferReceipt) {
			return Metadata{}, fmt.Errorf("%w: accepted infer receipt differs", ErrConflict)
		}
		return s.store.MarkReady(ctx, metadata.Key)
	}
	if s.authorizer == nil {
		return metadata, nil
	}
	reader, ok := s.authorizer.authority.(AcceptedReceiptAuthority)
	if !ok {
		return metadata, nil
	}
	accepted, err := reader.QueryInferReceipt(ctx, metadata.Key.TaskID)
	if err != nil {
		// Not readable now: the OUTPUT stays STORED and the caller's NotReady is retriable.
		return metadata, nil
	}
	digest, err := receiptDigest(*metadata.Receipt)
	if err != nil {
		return Metadata{}, err
	}
	outputHash := hex.EncodeToString(accepted.OutputHash)
	if outputHash != metadata.Receipt.OutputHash || outputHash != metadata.Key.ContentHash ||
		hex.EncodeToString(accepted.InferReceiptHash) != hex.EncodeToString(digest[:]) ||
		(task.Winner != "" && task.Winner != metadata.Receipt.WorkerOperatorAddress) {
		return Metadata{}, fmt.Errorf("%w: accepted infer receipt differs", ErrConflict)
	}
	return s.store.MarkReady(ctx, metadata.Key)
}

// MarkDiffusionOutputReady promotes a task's indexed StateStored version-3 diffusion OUTPUT to
// StateReady when its matching outputHash is observed accepted on chain.
func (s *Service) MarkDiffusionOutputReady(ctx context.Context, sessionID, taskID string, outputHash []byte) error {
	if len(outputHash) != sha256.Size {
		return nil
	}
	raw, found, err := s.store.backend.GetWithError(
		kv.NSTaskDataObjectIndex, objectIndexKey(sessionID, taskID, ObjectKindOutput))
	if err != nil || !found {
		return err
	}
	var key ObjectKey
	if err := json.Unmarshal(raw, &key); err != nil {
		return err
	}
	if key.ContentHash != hex.EncodeToString(outputHash) {
		return nil
	}
	meta, err := s.store.Metadata(ctx, key)
	if err != nil || meta.State != StateStored || meta.Receipt == nil || !IsDiffusionReceipt(*meta.Receipt) {
		return nil
	}
	_, err = s.store.MarkReady(ctx, key)
	return err
}

// DiscardUnacceptedDiffusionOutput removes a StateStored diffusion OUTPUT (and its confirmation
// record and unreferenced blob) if the dispatch record was refused or the attempt was replaced
// before chain admission.
func (s *Service) DiscardUnacceptedDiffusionOutput(_ context.Context, sessionID, taskID, taskHash string) error {
	blob, err := s.discardStoredDiffusionOutput(sessionID, taskID, taskHash)
	if err != nil || blob == "" {
		return err
	}
	return s.store.collectBlob(blob)
}

func (s *Service) discardStoredDiffusionOutput(sessionID, taskID, taskHash string) (string, error) {
	idxKey := objectIndexKey(sessionID, taskID, ObjectKindOutput)
	s.store.maintenance.Lock()
	defer s.store.maintenance.Unlock()
	s.store.mu.Lock()
	defer s.store.mu.Unlock()

	raw, found, err := s.store.backend.GetWithError(kv.NSTaskDataObjectIndex, idxKey)
	if err != nil || !found {
		return "", err
	}
	var key ObjectKey
	if err := json.Unmarshal(raw, &key); err != nil {
		return "", err
	}
	if taskHash != "" && key.TaskHash != taskHash {
		return "", nil
	}
	encoded := objectKeyString(key)
	record, metaFound, err := s.store.metadataRecord(encoded)
	if err != nil || !metaFound {
		return "", err
	}
	if record.Metadata.State != StateStored || record.Metadata.Receipt == nil || !IsDiffusionReceipt(*record.Metadata.Receipt) {
		return "", nil
	}
	s.store.unindex(key)
	if err := s.store.backend.WriteBatch(
		kv.WriteOp{NS: kv.NSTaskDataMetadata, Key: encoded, Delete: true},
		kv.WriteOp{NS: kv.NSTaskDataFinalize, Key: diffusionConfirmKey(key), Delete: true},
	); err != nil {
		return "", fmt.Errorf("%w: discard unaccepted diffusion output: %v", ErrStorage, err)
	}
	return record.BlobHash, nil
}

// speechTaskType reports the task types whose V1 receipt counts audio milliseconds (node
// types.IsV1SpeechTaskType).
func speechTaskType(t sharedv1.TaskType) bool {
	return t == sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION || t == sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION
}
