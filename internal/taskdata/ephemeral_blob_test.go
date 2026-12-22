package taskdata

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TrueOpen/nexus/internal/ephemeralaead"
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
