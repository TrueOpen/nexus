package ephemeralaead

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestRecordSealOpenAndKeyZero(t *testing.T) {
	k, err := NewKey()
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	plain := []byte(`{"output_text":"confidential transient payload"}`)
	aad := []byte("NSOutputDelivery\x00s1|t1")

	sealed, err := SealRecord(k, aad, plain)
	if err != nil {
		t.Fatalf("SealRecord: %v", err)
	}
	if !HasRecordMagic(sealed) {
		t.Fatal("sealed record missing magic prefix")
	}
	if bytes.Contains(sealed, []byte("confidential transient payload")) {
		t.Fatal("sealed record leaked plaintext bytes")
	}

	got, err := OpenRecord(k, aad, sealed)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("OpenRecord = %q, %v", got, err)
	}
	if _, err := OpenRecord(k, []byte("wrong-aad"), sealed); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("OpenRecord with wrong AAD = %v, want ErrDecrypt", err)
	}

	k.Zero()
	if !k.IsZeroed() {
		t.Fatal("key must report zeroed after Zero()")
	}
	if _, err := OpenRecord(k, aad, sealed); !errors.Is(err, ErrKeyZeroed) {
		t.Fatalf("OpenRecord after Zero() = %v, want ErrKeyZeroed", err)
	}
}

func TestChunkedFileRandomAccessAndSecureRemove(t *testing.T) {
	k, err := NewKey()
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	defer k.Zero()

	dir := t.TempDir()
	path := filepath.Join(dir, "blob.bin")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	fw, err := NewFileWriter(f, k)
	if err != nil {
		t.Fatalf("NewFileWriter: %v", err)
	}

	// Span >2 frames (e.g. 150 KiB) with non-aligned writes.
	const marker = "MULTI_FRAME_TRANSIENT_BLOB_CONTENT_0123456789ABCDEF"
	payload := bytes.Repeat([]byte(marker), 3000)
	for off := 0; off < len(payload); off += 7777 {
		end := off + 7777
		if end > len(payload) {
			end = len(payload)
		}
		if _, err := fw.Write(payload[off:end]); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	if err := fw.Close(); err != nil {
		t.Fatalf("fw.Close: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("f.Close: %v", err)
	}

	rawDisk, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if uint64(len(rawDisk)) != ExpectedEncryptedFileSize(uint64(len(payload))) {
		t.Fatalf("encrypted size = %d, want %d", len(rawDisk), ExpectedEncryptedFileSize(uint64(len(payload))))
	}
	if bytes.Contains(rawDisk, []byte(marker)) {
		t.Fatal("raw file on disk contained plaintext marker")
	}

	// Cross-frame boundary range read (spanning frame 0 -> frame 1 -> frame 2).
	rf, err := os.Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	const start = FramePlainBytes - 137
	const span = FramePlainBytes + 519
	rc, err := OpenFileReadCloser(rf, k, uint64(len(payload)), start, span)
	if err != nil {
		_ = rf.Close()
		t.Fatalf("OpenFileReadCloser: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, payload[start:start+span]) {
		t.Fatalf("cross-frame range mismatch: len=%d err=%v", len(got), err)
	}

	if err := SecureRemoveFile(path); err != nil {
		t.Fatalf("SecureRemoveFile: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file still exists after SecureRemoveFile: %v", err)
	}
	if err := SecureRemoveFile(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("SecureRemoveFile on missing file = %v, want os.ErrNotExist", err)
	}
}

func TestStreamFrameEncryptionAndTranscodeToBlob(t *testing.T) {
	master, err := NewKey()
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	defer master.Zero()
	if master.ID() == "" {
		t.Fatal("expected non-empty key ID")
	}

	dir := t.TempDir()
	streamPath := filepath.Join(dir, "active.stream")
	blobPath := filepath.Join(dir, "sealed.blob")

	sf, err := os.OpenFile(streamPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("OpenFile: %v", err)
	}
	baseNonce, err := InitStreamFile(sf)
	if err != nil {
		_ = sf.Close()
		t.Fatalf("InitStreamFile: %v", err)
	}
	sub, err := master.DeriveSubkey("stream", "spool-01")
	if err != nil {
		_ = sf.Close()
		t.Fatalf("DeriveSubkey: %v", err)
	}
	defer sub.Zero()

	const marker = "ACTIVE_STREAM_TOKEN_MARKER_99887766"
	records := [][]byte{
		[]byte(marker + "_PART_0|"),
		[]byte(marker + "_PART_1|"),
		[]byte(marker + "_PART_2"),
	}
	offsets := make([]uint64, len(records))
	curOff := uint64(StreamHeaderSize)
	var totalPlain uint64
	for i, rec := range records {
		sealed, sErr := SealStreamFrame(sub, baseNonce, "stream", "spool-01", uint64(i), rec)
		if sErr != nil {
			_ = sf.Close()
			t.Fatalf("SealStreamFrame(%d): %v", i, sErr)
		}
		if _, wErr := sf.Write(sealed); wErr != nil {
			_ = sf.Close()
			t.Fatalf("Write(%d): %v", i, wErr)
		}
		offsets[i] = curOff
		curOff += uint64(len(sealed))
		totalPlain += uint64(len(rec))
	}
	if err := sf.Sync(); err != nil {
		_ = sf.Close()
		t.Fatalf("Sync: %v", err)
	}

	rawStream, err := os.ReadFile(streamPath)
	if err != nil {
		_ = sf.Close()
		t.Fatalf("ReadFile: %v", err)
	}
	if bytes.Contains(rawStream, []byte(marker)) {
		_ = sf.Close()
		t.Fatal("active stream file leaked plaintext bytes on disk")
	}

	for i, want := range records {
		got, rErr := ReadStreamFrameAt(sf, master, "stream", "spool-01", offsets[i], uint64(i), uint32(len(want)))
		if rErr != nil || !bytes.Equal(got, want) {
			_ = sf.Close()
			t.Fatalf("ReadStreamFrameAt(%d) = %q, %v", i, got, rErr)
		}
	}
	// Wrong streamID or wrong sequence must fail authentication.
	if _, err := ReadStreamFrameAt(sf, master, "stream", "other-spool", offsets[0], 0, uint32(len(records[0]))); !errors.Is(err, ErrDecrypt) {
		_ = sf.Close()
		t.Fatalf("wrong streamID err = %v, want ErrDecrypt", err)
	}
	if _, err := ReadStreamFrameAt(sf, master, "stream", "spool-01", offsets[1], 0, uint32(len(records[1]))); !errors.Is(err, ErrDecrypt) {
		_ = sf.Close()
		t.Fatalf("wrong seq err = %v, want ErrDecrypt", err)
	}
	_ = sf.Close()

	if err := TranscodeStreamToBlobFile(streamPath, blobPath, master, "stream", "spool-01", uint64(len(records)), totalPlain, nil); err != nil {
		t.Fatalf("TranscodeStreamToBlobFile: %v", err)
	}
	rawBlob, err := os.ReadFile(blobPath)
	if err != nil {
		t.Fatalf("ReadFile blob: %v", err)
	}
	if bytes.Contains(rawBlob, []byte(marker)) {
		t.Fatal("transcoded blob file leaked plaintext bytes on disk")
	}
	bf, err := os.Open(blobPath)
	if err != nil {
		t.Fatalf("Open blob: %v", err)
	}
	rc, err := OpenFileReadCloser(bf, master, totalPlain, 0, totalPlain)
	if err != nil {
		_ = bf.Close()
		t.Fatalf("OpenFileReadCloser: %v", err)
	}
	gotAll, err := io.ReadAll(rc)
	_ = rc.Close()
	wantAll := bytes.Join(records, nil)
	if err != nil || !bytes.Equal(gotAll, wantAll) {
		t.Fatalf("transcoded blob read = %q, want %q, err=%v", gotAll, wantAll, err)
	}
}
