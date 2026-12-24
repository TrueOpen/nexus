package taskdata

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/TrueOpen/nexus/internal/mmr"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/signer"
)

// OutputStreamHeader is the internal form of the first frame of a streamed upload
// (OutputStreamHeaderV2).
type OutputStreamHeader struct {
	Key      ObjectKey
	TaskHash string
	// Declaration is the Worker-signed part of the header; its task_hash is TaskHash.
	Declaration OutputStreamHeaderRecord
}

// SetOutputStreamConfig sets the streamed OUTPUT limits; without it, opening a stream is refused.
func (s *Service) SetOutputStreamConfig(cfg OutputStreamConfig) { s.outputStream = cfg }

// OutputStreamSession is a write stream whose Header has passed authorization: it holds the
// Worker's current service key and task_hash, verifying each frame's signature before
// handing it to storage.
type OutputStreamSession struct {
	service   *Service
	stream    *OutputStream
	key       ObjectKey
	chainID   string
	taskHash  []byte
	workerPub []byte
	ticket    []byte
}

// OpenOutputStream handles the streamed upload Header: authorize (the Worker whose accept this
// Builder holds for the header's ticket, the task's live attempt, its task_hash), open or take over
// the write stream, consume the request nonce. If the stream is already finalized or a complete
// object exists, it returns the progress with ErrConflict and a nil session: the caller replies
// with the progress and then ends with AlreadyExists.
func (s *Service) OpenOutputStream(ctx context.Context, request RequestAuth, header OutputStreamHeader) (*OutputStreamSession, OutputStreamProgress, error) {
	if err := s.outputStream.validate(); err != nil {
		return nil, OutputStreamProgress{}, err
	}
	// The declared shape comes first: a malformed header (a dispatch_ticket_hash that is not 32
	// bytes, say) is refused as malformed before the attempt book is asked about its ticket.
	taskHash, err := hex.DecodeString(header.TaskHash)
	if err != nil || len(taskHash) != sha256.Size {
		return nil, OutputStreamProgress{}, fmt.Errorf("%w: task_hash", ErrMalformed)
	}
	declaration := nodecontract.OutputStreamHeader{
		ChainID: s.authorizer.cfg.ChainID, TaskHash: taskHash,
		DispatchTicketHash: header.Declaration.DispatchTicketHash, StreamInstance: header.Declaration.StreamInstance,
		UserRecipientPubkey: header.Declaration.UserRecipientPubkey,
		OutputKeyCommitment: header.Declaration.OutputKeyCommitment,
		KeyPackageHash:      header.Declaration.KeyPackageHash,
	}
	if err := declaration.ValidatePlaintext(); err != nil {
		return nil, OutputStreamProgress{}, fmt.Errorf("%w: output stream header: %v", ErrMalformed, err)
	}
	_, height, workerPub, err := s.authorizer.AuthorizeOutputStream(ctx, request, header.Key, header.TaskHash, header.Declaration.DispatchTicketHash)
	if err != nil {
		return nil, OutputStreamProgress{}, err
	}
	// The declaration binds the stream to the selected Worker's service key on its own, apart from
	// the request authorization, which only says who is calling. It is checked before the nonce is
	// consumed and before the stream is opened, so a forged header can neither burn a nonce nor take
	// over a live stream.
	headerDigest, err := declaration.SigningDigest()
	if err != nil {
		return nil, OutputStreamProgress{}, fmt.Errorf("%w: output stream header: %v", ErrMalformed, err)
	}
	if len(header.Declaration.WorkerSignature) != 64 ||
		!signer.VerifyDigestSig(workerPub, headerDigest[:], header.Declaration.WorkerSignature) {
		return nil, OutputStreamProgress{}, fmt.Errorf("%w: output stream header worker_signature", ErrUnauthorized)
	}
	// The nonce must be consumed before opening the stream: opening takes over and kicks the
	// live old stream, so if a used nonce were only detected afterwards, a validly signed
	// replayed Header could cut off a stream in progress.
	if err := s.authorizer.consumeRequestNonce(request, height); err != nil {
		return nil, OutputStreamProgress{}, err
	}
	declared := header.Declaration
	stream, progress, err := s.store.openOutputStream(ctx, header.Key, request.RequesterAddress, s.outputStream, &declared)
	if err != nil {
		return nil, progress, err
	}
	return &OutputStreamSession{
		service: s, stream: stream, key: header.Key, chainID: s.authorizer.cfg.ChainID, taskHash: taskHash, workerPub: workerPub,
		ticket: append([]byte(nil), declared.DispatchTicketHash...),
	}, progress, nil
}

// Progress returns the current progress.
func (sess *OutputStreamSession) Progress() OutputStreamProgress { return sess.stream.Progress() }

// live refuses a frame once the stream's attempt is no longer the task's live one: the record was
// refused or the order went to another ticket.
func (sess *OutputStreamSession) live() error {
	if !sess.service.authorizer.AttemptLive(sess.key.TaskID, sess.ticket) {
		return sess.stream.fail(fmt.Errorf("%w: ticket %x is no longer the task's live attempt", ErrAttemptStale, sess.ticket))
	}
	return nil
}

// Append receives one chunk: (1) require the stream header's dispatch ticket, still the task's live
// attempt, and verify the TRUEOPEN_OUTPUT_CHUNK_V1 signature with the Worker's current service key,
// then hand it to storage for (2)(3)(4). Any failure closes the stream.
func (sess *OutputStreamSession) Append(ctx context.Context, chunk OutputChunk) (mmr.Hash, error) {
	if len(chunk.MMRRoot) != sha256.Size || len(chunk.WorkerSignature) != 64 {
		return mmr.Hash{}, sess.stream.fail(fmt.Errorf("%w: chunk mmr_root or worker_signature shape", ErrMalformed))
	}
	if !bytes.Equal(chunk.DispatchTicketHash, sess.ticket) {
		return mmr.Hash{}, sess.stream.fail(fmt.Errorf("%w: chunk dispatch_ticket_hash does not match the stream header", ErrMalformed))
	}
	if err := sess.live(); err != nil {
		return mmr.Hash{}, err
	}
	digest, err := nodecontract.OutputChunkSigningDigest(sess.chainID, sess.taskHash, sess.ticket, chunk.Seq, chunk.MMRRoot)
	if err != nil {
		return mmr.Hash{}, sess.stream.fail(fmt.Errorf("%w: chunk signing digest: %v", ErrMalformed, err))
	}
	if !signer.VerifyDigestSig(sess.workerPub, digest[:], chunk.WorkerSignature) {
		return mmr.Hash{}, sess.stream.fail(fmt.Errorf("%w: chunk worker_signature", ErrUnauthorized))
	}
	return sess.stream.Append(ctx, chunk)
}

// Finish receives Fin: its TRUEOPEN_OUTPUT_FIN_V1 signature is verified with the Worker's current
// service key, the OUTPUT bytes are fully persisted, the MMR root is computed, and the object enters
// STORED. The Fin is what carries finish_reason, and the Builder hands it on unchanged, so it must
// not accept one the Worker did not sign.
//
// No storage confirmation is signed here. Fin cannot prove the OUTPUT is consistent with
// the Receipt and the Worker manifest; the consistent binding of the three is committed
// once by FinalizeTaskResult, which also issues the confirmation.
func (sess *OutputStreamSession) Finish(ctx context.Context, fin OutputFin) (Metadata, error) {
	if len(fin.OutputMMRRoot) != sha256.Size || len(fin.WorkerSignature) != 64 {
		return Metadata{}, sess.stream.fail(fmt.Errorf("%w: fin output_mmr_root or worker_signature shape", ErrMalformed))
	}
	if !bytes.Equal(fin.DispatchTicketHash, sess.ticket) {
		return Metadata{}, sess.stream.fail(fmt.Errorf("%w: fin dispatch_ticket_hash does not match the stream header", ErrMalformed))
	}
	if err := sess.live(); err != nil {
		return Metadata{}, err
	}
	digest, err := nodecontract.OutputFinSigningDigest(sess.chainID, sess.taskHash, sess.ticket, fin.FinalSeq, fin.OutputMMRRoot, fin.FinishReason)
	if err != nil {
		return Metadata{}, sess.stream.fail(fmt.Errorf("%w: fin signing digest: %v", ErrMalformed, err))
	}
	if !signer.VerifyDigestSig(sess.workerPub, digest[:], fin.WorkerSignature) {
		return Metadata{}, sess.stream.fail(fmt.Errorf("%w: fin worker_signature", ErrUnauthorized))
	}
	return sess.stream.Finish(ctx, fin)
}

// Close closes the stream on disconnect or error; persisted chunks are kept.
func (sess *OutputStreamSession) Close() { sess.stream.Close() }

// OutputFin returns the Worker-signed Fin of the stored OUTPUT key, as received.
func (s *Service) OutputFin(ctx context.Context, key ObjectKey) (OutputFin, bool, error) {
	return s.store.SealedOutputFin(ctx, key)
}

// OutputFrames replays persisted chunks (seq > afterSeq), appending Fin if the stream is finalized.
func (s *Service) OutputFrames(ctx context.Context, key ObjectKey, afterSeq *uint64) ([]OutputFrame, error) {
	return s.store.OutputFrames(ctx, key, afterSeq)
}

// OutputStreamProgressOf reads the stream progress without opening the stream.
func (s *Service) OutputStreamRevision(key ObjectKey) uint64 {
	return s.store.OutputStreamRevision(key)
}

func (s *Service) OutputStreamProgressOf(ctx context.Context, key ObjectKey) (OutputStreamProgress, bool, error) {
	return s.store.OutputStreamProgressOf(ctx, key)
}
