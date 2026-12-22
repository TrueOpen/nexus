package taskdata

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TrueOpen/nexus/internal/ephemeralaead"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/mmr"
	"github.com/TrueOpen/nexus/internal/nodecontract"
)

func scanTreeForPlaintext(t *testing.T, root string, needle []byte) []string {
	t.Helper()
	var hits []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(raw, needle) {
			rel, _ := filepath.Rel(root, path)
			hits = append(hits, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return hits
}

func TestTaskDataBlobsStoreNoPlaintextBytesOnDisk(t *testing.T) {
	cfg := Config{
		InlineMaxBytes:             4096,
		ChunkSizeBytes:             64,
		MaxRangeBytes:              4096,
		MaxBlobBytes:               256 << 10,
		SpoolReservationBytes:      512 << 10,
		DiskAcceptWatermarkPercent: 85,
	}
	key, err := ephemeralaead.NewKey()
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	defer key.Zero()

	store, _, root := newTestStore(t, cfg, WithEphemeralKey(key))

	const marker = "TRANSIENT_TASKDATA_BLOB_MARKER_A1B2C3D4E5F60718"
	payload := bytes.Repeat([]byte(marker+"|"), 32)
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])

	hdr := testHeader(payload)
	upload, err := store.Begin(context.Background(), hdr)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	for off := 0; off < len(payload); off += int(cfg.ChunkSizeBytes) {
		end := off + int(cfg.ChunkSizeBytes)
		if end > len(payload) {
			end = len(payload)
		}
		if err := upload.WriteChunk(payload[off:end]); err != nil {
			t.Fatalf("WriteChunk: %v", err)
		}
	}
	// Even while spooled before Prepare, raw spool files on disk must not expose plaintext.
	if hits := scanTreeForPlaintext(t, root, []byte(marker)); len(hits) > 0 {
		t.Fatalf("raw disk files during spooling contained plaintext marker: %v", hits)
	}

	meta, err := upload.Prepare(context.Background())
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	if meta.SemanticHash != wantHex || meta.SizeBytes != uint64(len(payload)) {
		t.Fatalf("metadata mismatch: hash=%s want=%s size=%d", meta.SemanticHash, wantHex, meta.SizeBytes)
	}
	if _, err := store.MarkReady(context.Background(), meta.Key); err != nil {
		t.Fatalf("MarkReady: %v", err)
	}

	// Raw disk scan across blobs/ and kv/ must find zero plaintext occurrences.
	if hits := scanTreeForPlaintext(t, root, []byte(marker)); len(hits) > 0 {
		t.Fatalf("raw disk files after commit contained plaintext marker: %v", hits)
	}

	// Full read and arbitrary mid-range read must return 100% identical plaintext bytes.
	rcFull, err := store.OpenStored(context.Background(), meta.Key)
	if err != nil {
		t.Fatalf("OpenStored: %v", err)
	}
	gotFull, err := io.ReadAll(rcFull)
	_ = rcFull.Close()
	if err != nil || !bytes.Equal(gotFull, payload) {
		t.Fatalf("OpenStored read mismatch: len=%d want=%d err=%v", len(gotFull), len(payload), err)
	}

	rcRange, err := store.OpenRange(context.Background(), meta.Key, 17, 113)
	if err != nil {
		t.Fatalf("OpenRange: %v", err)
	}
	gotRange, err := io.ReadAll(rcRange)
	_ = rcRange.Close()
	if err != nil || !bytes.Equal(gotRange, payload[17:17+113]) {
		t.Fatalf("OpenRange read mismatch: err=%v", err)
	}

	// DeleteObject must securely wipe and remove the unreferenced blob file.
	if err := store.DeleteObject(context.Background(), meta.Key); err != nil {
		t.Fatalf("DeleteObject: %v", err)
	}
	if _, err := os.Stat(store.blobPath(wantHex)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("blob file still exists after DeleteObject: %v", err)
	}
}

func TestSealedOutputStreamBlobStoresNoPlaintextBytesOnDisk(t *testing.T) {
	cfg := Config{
		InlineMaxBytes:             4096,
		ChunkSizeBytes:             4096,
		MaxRangeBytes:              4096,
		MaxBlobBytes:               256 << 10,
		SpoolReservationBytes:      512 << 10,
		DiskAcceptWatermarkPercent: 85,
	}
	key, err := ephemeralaead.NewKey()
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	defer key.Zero()

	store, _, root := newTestStore(t, cfg, WithEphemeralKey(key))
	streamKey := ObjectKey{
		TaskHash:  strings.Repeat("e", 64),
		SessionID: testSessionID,
		TaskID:    testTaskID,
		Kind:      ObjectKindOutput,
	}
	streamCfg := OutputStreamConfig{MaxLeaves: 16, MinFrameBytes: 4, MaxFrameBytes: 4096}
	st, _, err := store.OpenOutputStream(context.Background(), streamKey, "trueopen1worker", streamCfg)
	if err != nil {
		t.Fatalf("OpenOutputStream: %v", err)
	}

	const streamMarker = "SEALED_STREAM_BLOB_EPHEMERAL_MARKER_778899AABBCC"
	chunks := [][]byte{
		[]byte(streamMarker + "_CHUNK0|"),
		[]byte(streamMarker + "_CHUNK1"),
	}
	acc, err := mmr.New(nodecontract.DomainOutputMMRV1)
	if err != nil {
		t.Fatalf("mmr.New: %v", err)
	}
	var finalRoot mmr.Hash
	for i, c := range chunks {
		finalRoot = acc.Append(c)
		if _, err := st.Append(context.Background(), OutputChunk{
			Seq:                       uint64(i),
			Text:                      c,
			MMRRoot:                   finalRoot[:],
			WorkerSignature:           []byte("sig"),
			CumulativeGeneratedTokens: uint64(i + 1),
		}); err != nil {
			t.Fatalf("Append(%d): %v", i, err)
		}
	}
	meta, err := st.Finish(context.Background(), OutputFin{
		FinalSeq:        1,
		OutputMMRRoot:   finalRoot[:],
		FinishReason:    1,
		WorkerSignature: []byte("finsig"),
	})
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}

	// Once sealed into blobs/sha256/, neither the stream spool nor the blob file may hold plaintext.
	if hits := scanTreeForPlaintext(t, root, []byte(streamMarker)); len(hits) > 0 {
		t.Fatalf("raw disk files after OutputStream.Finish contained plaintext marker: %v", hits)
	}

	// Reading stored object and replaying frames must both return exact plaintext.
	rc, err := store.OpenStored(context.Background(), meta.Key)
	if err != nil {
		t.Fatalf("OpenStored: %v", err)
	}
	gotAll, err := io.ReadAll(rc)
	_ = rc.Close()
	wantAll := append(append([]byte(nil), chunks[0]...), chunks[1]...)
	if err != nil || !bytes.Equal(gotAll, wantAll) {
		t.Fatalf("OpenStored stream mismatch: got=%q want=%q err=%v", gotAll, wantAll, err)
	}

	frames, err := store.OutputFrames(context.Background(), streamKey, nil)
	if err != nil {
		t.Fatalf("ReadOutputFrames: %v", err)
	}
	if len(frames) != 3 || !bytes.Equal(frames[0].Chunk.Text, chunks[0]) || !bytes.Equal(frames[1].Chunk.Text, chunks[1]) {
		t.Fatalf("ReadOutputFrames mismatch: %+v", frames)
	}
}

func TestActiveUnsealedOutputStreamAndAttachmentsStoreNoPlaintextOnDisk(t *testing.T) {
	cfg := Config{
		InlineMaxBytes:             4096,
		ChunkSizeBytes:             4096,
		MaxRangeBytes:              4096,
		MaxBlobBytes:               256 << 10,
		SpoolReservationBytes:      512 << 10,
		DiskAcceptWatermarkPercent: 85,
	}
	key, err := ephemeralaead.NewKey()
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	defer key.Zero()

	store, _, root := newTestStore(t, cfg, WithEphemeralKey(key))
	sKey := ObjectKey{
		TaskHash:  strings.Repeat("d", 64),
		SessionID: testSessionID,
		TaskID:    testTaskID,
		Kind:      ObjectKindOutput,
	}
	streamCfg := OutputStreamConfig{
		MaxLeaves:          16,
		MinFrameBytes:      4,
		MaxFrameBytes:      4096,
		MaxAttachmentBytes: 4096,
	}
	st, _, err := store.OpenOutputStream(context.Background(), sKey, "trueopen1worker", streamCfg)
	if err != nil {
		t.Fatalf("OpenOutputStream: %v", err)
	}

	const liveTextMarker = "UNSEALED_LIVE_STREAM_CHUNK_MARKER_112233445566"
	const liveAttachMarker = "STREAM_ATTACHMENT_PAYLOAD_MARKER_AABBCCDDEEFF"
	chunks := [][]byte{
		[]byte(liveTextMarker + "_TOKEN_0|"),
		[]byte(liveTextMarker + "_TOKEN_1|"),
		[]byte(liveTextMarker + "_TOKEN_2"),
	}
	attachments := [][]byte{
		[]byte(liveAttachMarker + "_ATTACH_0"),
		nil,
		[]byte(liveAttachMarker + "_ATTACH_2"),
	}
	attachHashes := make([][32]byte, len(attachments))

	acc, err := mmr.New(nodecontract.DomainOutputMMRV1)
	if err != nil {
		t.Fatalf("mmr.New: %v", err)
	}
	var finalRoot mmr.Hash
	for i, c := range chunks {
		finalRoot = acc.Append(c)
		if _, err := st.Append(context.Background(), OutputChunk{
			Seq:                       uint64(i),
			Text:                      c,
			MMRRoot:                   finalRoot[:],
			WorkerSignature:           []byte("sig"),
			CumulativeGeneratedTokens: uint64(i + 1),
		}); err != nil {
			t.Fatalf("Append(%d): %v", i, err)
		}
		if len(attachments[i]) > 0 {
			attachHashes[i] = sha256.Sum256(attachments[i])
			if err := st.AppendAttachment(context.Background(), uint64(i), attachments[i], []byte("attach-sig")); err != nil {
				t.Fatalf("AppendAttachment(%d): %v", i, err)
			}
		}
	}

	// 1) BEFORE Finish(): scan entire data_dir (including stream/*.stream and stream/*.attach) — 0 plaintext hits.
	if hits := scanTreeForPlaintext(t, root, []byte(liveTextMarker)); len(hits) > 0 {
		t.Fatalf("raw disk files BEFORE Finish() contained plaintext stream chunk marker: %v", hits)
	}
	if hits := scanTreeForPlaintext(t, root, []byte(liveAttachMarker)); len(hits) > 0 {
		t.Fatalf("raw disk files BEFORE Finish() contained plaintext stream attachment marker: %v", hits)
	}

	// Live replay before Finish() must transparently decrypt both chunk text and attachments.
	liveFrames, err := store.OutputFrames(context.Background(), sKey, nil)
	if err != nil {
		t.Fatalf("OutputFrames before Finish: %v", err)
	}
	if len(liveFrames) != len(chunks) {
		t.Fatalf("live OutputFrames len = %d, want %d", len(liveFrames), len(chunks))
	}
	for i := range chunks {
		if !bytes.Equal(liveFrames[i].Chunk.Text, chunks[i]) {
			t.Fatalf("live chunk[%d] text mismatch: got %q want %q", i, liveFrames[i].Chunk.Text, chunks[i])
		}
		if !bytes.Equal(liveFrames[i].Chunk.Attachment, attachments[i]) {
			t.Fatalf("live chunk[%d] attachment mismatch", i)
		}
		if len(attachments[i]) > 0 && sha256.Sum256(liveFrames[i].Chunk.Attachment) != attachHashes[i] {
			t.Fatalf("live chunk[%d] attachment sha256 mismatch", i)
		}
	}

	// 2) AFTER Finish(): scan entire data_dir (blobs/ and stream/*.attach) — 0 plaintext hits, 100% read & hash match.
	meta, err := st.Finish(context.Background(), OutputFin{
		FinalSeq:        uint64(len(chunks) - 1),
		OutputMMRRoot:   finalRoot[:],
		FinishReason:    1,
		WorkerSignature: []byte("finsig"),
	})
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if hits := scanTreeForPlaintext(t, root, []byte(liveTextMarker)); len(hits) > 0 {
		t.Fatalf("raw disk files AFTER Finish() contained plaintext stream chunk marker: %v", hits)
	}
	if hits := scanTreeForPlaintext(t, root, []byte(liveAttachMarker)); len(hits) > 0 {
		t.Fatalf("raw disk files AFTER Finish() contained plaintext stream attachment marker: %v", hits)
	}

	sealedFrames, err := store.OutputFrames(context.Background(), sKey, nil)
	if err != nil {
		t.Fatalf("OutputFrames after Finish: %v", err)
	}
	if len(sealedFrames) != len(chunks)+1 || sealedFrames[len(chunks)].Fin == nil {
		t.Fatalf("sealed OutputFrames len = %d", len(sealedFrames))
	}
	for i := range chunks {
		if !bytes.Equal(sealedFrames[i].Chunk.Text, chunks[i]) {
			t.Fatalf("sealed chunk[%d] text mismatch", i)
		}
		if !bytes.Equal(sealedFrames[i].Chunk.Attachment, attachments[i]) {
			t.Fatalf("sealed chunk[%d] attachment mismatch", i)
		}
		if len(attachments[i]) > 0 && sha256.Sum256(sealedFrames[i].Chunk.Attachment) != attachHashes[i] {
			t.Fatalf("sealed chunk[%d] attachment sha256 mismatch", i)
		}
	}

	if err := store.DeleteObject(context.Background(), meta.Key); err != nil {
		t.Fatalf("DeleteObject: %v", err)
	}
	attachEntries, err := os.ReadDir(filepath.Join(store.root, "stream"))
	if err != nil {
		t.Fatalf("ReadDir stream: %v", err)
	}
	if len(attachEntries) != 0 {
		t.Fatalf("expected stream directory empty after DeleteObject, got %d files", len(attachEntries))
	}
}

func TestRecoverOutputStreamsWipesUnsealedStreamsOnNewProcessKey(t *testing.T) {
	dir := t.TempDir()
	backend, err := kv.NewPebble(filepath.Join(dir, "kv"), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewPebble: %v", err)
	}
	t.Cleanup(func() { _ = backend.Close() })

	objectsDir := filepath.Join(dir, "objects")
	cfg := Config{
		InlineMaxBytes:             4096,
		ChunkSizeBytes:             4096,
		MaxRangeBytes:              4096,
		MaxBlobBytes:               256 << 10,
		SpoolReservationBytes:      512 << 10,
		DiskAcceptWatermarkPercent: 85,
	}

	key1, err := ephemeralaead.NewKey()
	if err != nil {
		t.Fatalf("NewKey 1: %v", err)
	}
	store1, err := NewStore(slog.New(slog.NewTextHandler(io.Discard, nil)), objectsDir, backend, cfg, testDiskUsageOption(), WithEphemeralKey(key1))
	if err != nil {
		t.Fatalf("NewStore 1: %v", err)
	}

	sKey := ObjectKey{
		TaskHash:  strings.Repeat("c", 64),
		SessionID: testSessionID,
		TaskID:    testTaskID,
		Kind:      ObjectKindOutput,
	}
	streamCfg := OutputStreamConfig{MaxLeaves: 16, MinFrameBytes: 4, MaxFrameBytes: 4096, MaxAttachmentBytes: 4096}
	st, _, err := store1.OpenOutputStream(context.Background(), sKey, "trueopen1worker", streamCfg)
	if err != nil {
		t.Fatalf("OpenOutputStream: %v", err)
	}
	acc, _ := mmr.New(nodecontract.DomainOutputMMRV1)
	const crashMarker = "CRASHED_UNSEALED_STREAM_MARKER_5544332211"
	r0 := acc.Append([]byte(crashMarker))
	if _, err := st.Append(context.Background(), OutputChunk{
		Seq: 0, Text: []byte(crashMarker), MMRRoot: r0[:], WorkerSignature: []byte("sig"),
	}); err != nil {
		t.Fatalf("Append: %v", err)
	}
	if err := st.AppendAttachment(context.Background(), 0, []byte(crashMarker+"_ATTACH"), []byte("asig")); err != nil {
		t.Fatalf("AppendAttachment: %v", err)
	}
	spoolID := st.record.SpoolID
	streamPath := store1.streamPath(spoolID)
	attachPath := store1.streamAttachPath(spoolID)
	st.Close()
	key1.Zero()

	if _, err := os.Stat(streamPath); err != nil {
		t.Fatalf("expected unsealed .stream before restart: %v", err)
	}
	if _, err := os.Stat(attachPath); err != nil {
		t.Fatalf("expected unsealed .attach before restart: %v", err)
	}

	// Simulate process restart with a newly generated ephemeral key: recoverOutputStreams must
	// securely wipe and remove the unsealed stream/attach files and clear stale kv progress.
	key2, err := ephemeralaead.NewKey()
	if err != nil {
		t.Fatalf("NewKey 2: %v", err)
	}
	defer key2.Zero()

	store2, err := NewStore(slog.New(slog.NewTextHandler(io.Discard, nil)), objectsDir, backend, cfg, testDiskUsageOption(), WithEphemeralKey(key2))
	if err != nil {
		t.Fatalf("NewStore 2: %v", err)
	}
	if err := store2.recoverOutputStreams(); err != nil {
		t.Fatalf("recoverOutputStreams: %v", err)
	}

	if _, err := os.Stat(streamPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale unsealed .stream file was not removed on restart: %v", err)
	}
	if _, err := os.Stat(attachPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale unsealed .attach file was not removed on restart: %v", err)
	}
	if hits := scanTreeForPlaintext(t, dir, []byte(crashMarker)); len(hits) > 0 {
		t.Fatalf("plaintext marker found on disk after restart recovery: %v", hits)
	}
	if _, found, err := store2.OutputStreamProgressOf(context.Background(), sKey); err != nil || found {
		t.Fatalf("expected stale unsealed stream progress cleared after key rotation restart: found=%v err=%v", found, err)
	}

	// A reconnecting worker opens a fresh stream cleanly from seq 0 under the new key.
	fresh, progress, err := store2.OpenOutputStream(context.Background(), sKey, "trueopen1worker", streamCfg)
	if err != nil || progress.Received {
		t.Fatalf("fresh OpenOutputStream after restart = %+v, %v", progress, err)
	}
	fresh.Close()
}
