// Package ephemeralaead provides process-ephemeral AES-256-GCM encryption for
// transient records and content-addressed files, plus zero-wipe file removal.
package ephemeralaead

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

const (
	// KeySize is the AES-256 key length in bytes.
	KeySize = 32
	// NonceSize is the standard GCM 96-bit nonce length in bytes.
	NonceSize = 12
	// GCMTagSize is the standard GCM 128-bit authentication tag length in bytes.
	GCMTagSize = 16

	// RecordMagic prefixes encrypted key-value records so pre-upgrade plaintext
	// JSON payloads remain distinguishable during rolling upgrades.
	RecordMagic = "\x89TOOD_AEAD_V1\x00"

	// FileMagic prefixes encrypted transient blob/spool files.
	FileMagic = "\x89TOTD_AEAD_V1\r\n\x1a"

	// StreamMagic prefixes per-record encrypted active stream and attachment spool files.
	StreamMagic = "\x89TOOS_AEAD_V1\r\n\x1a"

	// FileHeaderSize is len(FileMagic) (16) + NonceSize (12) = 28 bytes.
	FileHeaderSize = 16 + NonceSize

	// StreamHeaderSize is len(StreamMagic) (16) + NonceSize (12) = 28 bytes.
	StreamHeaderSize = 16 + NonceSize

	// StreamFrameOverhead is uint32be(plainLen) (4) + GCMTagSize (16) = 20 bytes.
	StreamFrameOverhead = 4 + GCMTagSize

	// FramePlainBytes is the plaintext chunk size per authenticated file frame.
	FramePlainBytes = 64 * 1024
	// FrameCipherBytes is the ciphertext byte size of a full frame on disk.
	FrameCipherBytes = FramePlainBytes + GCMTagSize
)

var (
	// ErrKeyZeroed indicates that the ephemeral key has been cleared from memory.
	ErrKeyZeroed = errors.New("ephemeralaead: ephemeral key has been zeroed")
	// ErrDecrypt indicates authentication failure or malformed ciphertext.
	ErrDecrypt = errors.New("ephemeralaead: authentication failed or malformed ciphertext")
)

// Key holds a 32-byte AES-256 key in process memory only.
type Key struct {
	mu     sync.RWMutex
	raw    [KeySize]byte
	id     string
	zeroed bool
}

var (
	processKeyOnce sync.Once
	processKeyInst *Key
)

func computeKeyID(raw [KeySize]byte) string {
	mac := hmac.New(sha256.New, raw[:])
	_, _ = mac.Write([]byte("ephemeralaead:key_id:v1"))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

// NewKey generates a fresh 32-byte key from crypto/rand in memory.
func NewKey() (*Key, error) {
	k := &Key{}
	if _, err := io.ReadFull(rand.Reader, k.raw[:]); err != nil {
		return nil, fmt.Errorf("ephemeralaead: generate random key: %w", err)
	}
	k.id = computeKeyID(k.raw)
	return k, nil
}

// ProcessKey returns the lazily initialized process-lifetime in-memory key.
func ProcessKey() *Key {
	processKeyOnce.Do(func() {
		k, err := NewKey()
		if err != nil {
			panic(err)
		}
		processKeyInst = k
	})
	return processKeyInst
}

// Zero overwrites the 32-byte key material in memory and marks the key unusable.
func (k *Key) Zero() {
	if k == nil {
		return
	}
	k.mu.Lock()
	for i := range k.raw {
		k.raw[i] = 0
	}
	k.zeroed = true
	k.mu.Unlock()
}

// IsZeroed reports whether Zero has been called on k.
func (k *Key) IsZeroed() bool {
	if k == nil {
		return true
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.zeroed
}

// ID returns an opaque non-secret identifier for this ephemeral key instance,
// or empty string when k is nil or zeroed.
func (k *Key) ID() string {
	if k == nil {
		return ""
	}
	k.mu.RLock()
	defer k.mu.RUnlock()
	if k.zeroed {
		return ""
	}
	return k.id
}

// DeriveSubkey derives an independent in-memory 256-bit key scoped to (domain, streamID).
func (k *Key) DeriveSubkey(domain, streamID string) (*Key, error) {
	if k == nil {
		return nil, ErrKeyZeroed
	}
	k.mu.RLock()
	if k.zeroed {
		k.mu.RUnlock()
		return nil, ErrKeyZeroed
	}
	var copyKey [KeySize]byte
	copy(copyKey[:], k.raw[:])
	k.mu.RUnlock()
	defer clearBytes(copyKey[:])

	mac := hmac.New(sha256.New, copyKey[:])
	_, _ = mac.Write([]byte("ephemeralaead:subkey:v1\x00"))
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(streamID))
	sum := mac.Sum(nil)
	defer clearBytes(sum)

	sub := &Key{}
	copy(sub.raw[:], sum[:KeySize])
	sub.id = computeKeyID(sub.raw)
	return sub, nil
}

func (k *Key) newGCM() (cipher.AEAD, error) {
	if k == nil {
		return nil, ErrKeyZeroed
	}
	k.mu.RLock()
	if k.zeroed {
		k.mu.RUnlock()
		return nil, ErrKeyZeroed
	}
	var copyKey [KeySize]byte
	copy(copyKey[:], k.raw[:])
	k.mu.RUnlock()
	defer func() {
		for i := range copyKey {
			copyKey[i] = 0
		}
	}()
	block, err := aes.NewCipher(copyKey[:])
	if err != nil {
		return nil, fmt.Errorf("ephemeralaead: init cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("ephemeralaead: init gcm: %w", err)
	}
	return aead, nil
}

// HasRecordMagic reports whether raw carries the RecordMagic header.
func HasRecordMagic(raw []byte) bool {
	return len(raw) >= len(RecordMagic) && string(raw[:len(RecordMagic)]) == RecordMagic
}

// SealRecord encrypts plaintext with a fresh random 12-byte nonce and prefixes RecordMagic.
func SealRecord(k *Key, aad, plaintext []byte) ([]byte, error) {
	aead, err := k.newGCM()
	if err != nil {
		return nil, err
	}
	var nonce [NonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, fmt.Errorf("ephemeralaead: generate record nonce: %w", err)
	}
	out := make([]byte, 0, len(RecordMagic)+NonceSize+len(plaintext)+GCMTagSize)
	out = append(out, RecordMagic...)
	out = append(out, nonce[:]...)
	out = aead.Seal(out, nonce[:], plaintext, aad)
	return out, nil
}

// OpenRecord decrypts a RecordMagic-prefixed record.
func OpenRecord(k *Key, aad, raw []byte) ([]byte, error) {
	if !HasRecordMagic(raw) {
		return nil, ErrDecrypt
	}
	body := raw[len(RecordMagic):]
	if len(body) < NonceSize+GCMTagSize {
		return nil, ErrDecrypt
	}
	aead, err := k.newGCM()
	if err != nil {
		return nil, err
	}
	nonce := body[:NonceSize]
	ciphertext := body[NonceSize:]
	plain, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

// HasFileMagic reports whether header starts with FileMagic.
func HasFileMagic(header []byte) bool {
	return len(header) >= len(FileMagic) && string(header[:len(FileMagic)]) == FileMagic
}

// HasStreamMagic reports whether header starts with StreamMagic.
func HasStreamMagic(header []byte) bool {
	return len(header) >= len(StreamMagic) && string(header[:len(StreamMagic)]) == StreamMagic
}

// FileHasStreamMagic reports whether path exists and begins with a complete StreamMagic + nonce header.
func FileHasStreamMagic(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	_, err = ReadStreamFileHeader(f)
	return err == nil
}

// InitStreamFile writes a fresh StreamMagic + random 12-byte baseNonce header at offset 0 of f.
func InitStreamFile(f *os.File) ([NonceSize]byte, error) {
	var baseNonce [NonceSize]byte
	if f == nil {
		return baseNonce, fmt.Errorf("ephemeralaead: nil stream file")
	}
	if _, err := io.ReadFull(rand.Reader, baseNonce[:]); err != nil {
		return baseNonce, fmt.Errorf("ephemeralaead: generate stream nonce: %w", err)
	}
	var hdr [StreamHeaderSize]byte
	copy(hdr[:len(StreamMagic)], StreamMagic)
	copy(hdr[len(StreamMagic):], baseNonce[:])
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return baseNonce, err
	}
	if _, err := f.Write(hdr[:]); err != nil {
		return baseNonce, err
	}
	return baseNonce, nil
}

// ReadStreamFileHeader reads and validates the 28-byte StreamMagic + baseNonce header at offset 0.
func ReadStreamFileHeader(f *os.File) ([NonceSize]byte, error) {
	var baseNonce [NonceSize]byte
	if f == nil {
		return baseNonce, ErrDecrypt
	}
	var hdr [StreamHeaderSize]byte
	n, err := f.ReadAt(hdr[:], 0)
	if n < StreamHeaderSize || (err != nil && !errors.Is(err, io.EOF)) || !HasStreamMagic(hdr[:len(StreamMagic)]) {
		return baseNonce, ErrDecrypt
	}
	copy(baseNonce[:], hdr[len(StreamMagic):StreamHeaderSize])
	return baseNonce, nil
}

func buildStreamFrameAAD(domain, streamID string, seq uint64, plainLen uint32) []byte {
	aad := make([]byte, 0, 14+len(domain)+1+len(streamID)+1+8+4)
	aad = append(aad, "TOOS_AEAD_V1\x00"...)
	aad = append(aad, domain...)
	aad = append(aad, 0)
	aad = append(aad, streamID...)
	aad = append(aad, 0)
	aad = binary.BigEndian.AppendUint64(aad, seq)
	aad = binary.BigEndian.AppendUint32(aad, plainLen)
	return aad
}

// SealStreamFrame encrypts one stream record with subkey, per-stream baseNonce, monotonic seq,
// and AAD binding (domain, streamID, seq, len(plain)), returning uint32be(len(plain)) || ciphertext || tag.
func SealStreamFrame(subkey *Key, baseNonce [NonceSize]byte, domain, streamID string, seq uint64, plain []byte) ([]byte, error) {
	if uint64(len(plain)) > uint64(^uint32(0)) {
		return nil, fmt.Errorf("ephemeralaead: stream frame exceeds uint32 length")
	}
	aead, err := subkey.newGCM()
	if err != nil {
		return nil, err
	}
	plainLen := uint32(len(plain))
	nonce := deriveFrameNonce(baseNonce, seq)
	aad := buildStreamFrameAAD(domain, streamID, seq, plainLen)
	out := make([]byte, 4, 4+len(plain)+GCMTagSize)
	binary.BigEndian.PutUint32(out[:4], plainLen)
	out = aead.Seal(out, nonce[:], plain, aad)
	return out, nil
}

// ReadStreamFrameAt reads and authenticates one encrypted stream record at diskOffset in f.
func ReadStreamFrameAt(f *os.File, masterKey *Key, domain, streamID string, diskOffset uint64, seq uint64, expectedPlainLen uint32) ([]byte, error) {
	baseNonce, err := ReadStreamFileHeader(f)
	if err != nil {
		return nil, err
	}
	subkey, err := masterKey.DeriveSubkey(domain, streamID)
	if err != nil {
		return nil, err
	}
	defer subkey.Zero()
	aead, err := subkey.newGCM()
	if err != nil {
		return nil, err
	}
	totalLen := int(expectedPlainLen) + StreamFrameOverhead
	buf := make([]byte, totalLen)
	if _, err := io.ReadFull(io.NewSectionReader(f, int64(diskOffset), int64(totalLen)), buf); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint32(buf[:4]) != expectedPlainLen {
		return nil, ErrDecrypt
	}
	nonce := deriveFrameNonce(baseNonce, seq)
	aad := buildStreamFrameAAD(domain, streamID, seq, expectedPlainLen)
	plain, err := aead.Open(nil, nonce[:], buf[4:], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

// HashStreamFrames sequentially decrypts and authenticates frameCount records from f into dst,
// verifying the cumulative plaintext byte count equals expectedTotalPlain.
func HashStreamFrames(f *os.File, masterKey *Key, domain, streamID string, frameCount, expectedTotalPlain uint64, dst io.Writer) error {
	baseNonce, err := ReadStreamFileHeader(f)
	if err != nil {
		return err
	}
	subkey, err := masterKey.DeriveSubkey(domain, streamID)
	if err != nil {
		return err
	}
	defer subkey.Zero()
	aead, err := subkey.newGCM()
	if err != nil {
		return err
	}
	off := int64(StreamHeaderSize)
	var totalPlain uint64
	var lenBuf [4]byte
	for seq := uint64(0); seq < frameCount; seq++ {
		if _, err := io.ReadFull(io.NewSectionReader(f, off, 4), lenBuf[:]); err != nil {
			return err
		}
		plainLen := binary.BigEndian.Uint32(lenBuf[:])
		cipherLen := int64(plainLen) + GCMTagSize
		cipherBuf := make([]byte, cipherLen)
		if _, err := io.ReadFull(io.NewSectionReader(f, off+4, cipherLen), cipherBuf); err != nil {
			return err
		}
		nonce := deriveFrameNonce(baseNonce, seq)
		aad := buildStreamFrameAAD(domain, streamID, seq, plainLen)
		plain, openErr := aead.Open(nil, nonce[:], cipherBuf, aad)
		if openErr != nil {
			return ErrDecrypt
		}
		if dst != nil {
			_, wErr := dst.Write(plain)
			clearBytes(plain)
			if wErr != nil {
				return wErr
			}
		} else {
			clearBytes(plain)
		}
		totalPlain += uint64(plainLen)
		off += 4 + cipherLen
	}
	if totalPlain != expectedTotalPlain {
		return ErrDecrypt
	}
	return nil
}

// TranscodeStreamToBlobFile streams authenticated frames from an encrypted StreamMagic spool file
// directly in memory into a 64 KiB-framed FileMagic encrypted blob file without writing plaintext to disk.
func TranscodeStreamToBlobFile(
	srcPath, dstPath string,
	masterKey *Key,
	domain, streamID string,
	frameCount, expectedTotalPlain uint64,
	syncFn func(*os.File) error,
) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = dst.Close()
			_ = SecureRemoveFile(dstPath)
		}
	}()

	fw, err := NewFileWriter(dst, masterKey)
	if err != nil {
		return err
	}
	if err := HashStreamFrames(src, masterKey, domain, streamID, frameCount, expectedTotalPlain, fw); err != nil {
		fw.Discard()
		return err
	}
	if err := fw.Close(); err != nil {
		return err
	}
	if syncFn != nil {
		if err := syncFn(dst); err != nil {
			return err
		}
	} else if err := dst.Sync(); err != nil {
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

// ExpectedEncryptedFileSize returns the exact on-disk byte size for an encrypted file
// holding plainSize bytes of plaintext.
func ExpectedEncryptedFileSize(plainSize uint64) uint64 {
	if plainSize == 0 {
		return FileHeaderSize
	}
	frames := (plainSize + FramePlainBytes - 1) / FramePlainBytes
	return FileHeaderSize + plainSize + frames*GCMTagSize
}

// PlainSizeFromEncryptedSize inverts ExpectedEncryptedFileSize, returning false if
// encSize cannot represent a valid encrypted frame sequence.
func PlainSizeFromEncryptedSize(encSize uint64) (uint64, bool) {
	if encSize < FileHeaderSize {
		return 0, false
	}
	body := encSize - FileHeaderSize
	if body == 0 {
		return 0, true
	}
	fullFrames := body / FrameCipherBytes
	tail := body % FrameCipherBytes
	if tail == 0 {
		return fullFrames * FramePlainBytes, true
	}
	if tail <= GCMTagSize {
		return 0, false
	}
	return fullFrames*FramePlainBytes + (tail - GCMTagSize), true
}

func deriveFrameNonce(base [NonceSize]byte, frameIdx uint64) [NonceSize]byte {
	var out [NonceSize]byte
	copy(out[:], base[:])
	lo := binary.BigEndian.Uint64(out[4:12])
	binary.BigEndian.PutUint64(out[4:12], lo^frameIdx)
	return out
}

func deriveFrameAAD(frameIdx uint64) [22]byte {
	var aad [22]byte
	copy(aad[:14], "TOTD_AEAD_V1\x00\x00")
	binary.BigEndian.PutUint64(aad[14:22], frameIdx)
	return aad
}

// FileWriter streams plaintext chunks into chunked AES-256-GCM frames on w.
type FileWriter struct {
	w         io.Writer
	aead      cipher.AEAD
	baseNonce [NonceSize]byte
	headerOut bool
	frameIdx  uint64
	buf       []byte
	closed    bool
}

// NewFileWriter wraps w with a streaming chunked AES-256-GCM writer.
func NewFileWriter(w io.Writer, k *Key) (*FileWriter, error) {
	if w == nil {
		return nil, fmt.Errorf("ephemeralaead: nil writer")
	}
	aead, err := k.newGCM()
	if err != nil {
		return nil, err
	}
	fw := &FileWriter{
		w:    w,
		aead: aead,
		buf:  make([]byte, 0, FramePlainBytes),
	}
	if _, err := io.ReadFull(rand.Reader, fw.baseNonce[:]); err != nil {
		return nil, fmt.Errorf("ephemeralaead: generate file nonce: %w", err)
	}
	return fw, nil
}

func (fw *FileWriter) ensureHeader() error {
	if fw.headerOut {
		return nil
	}
	var hdr [FileHeaderSize]byte
	copy(hdr[:len(FileMagic)], FileMagic)
	copy(hdr[len(FileMagic):], fw.baseNonce[:])
	if _, err := fw.w.Write(hdr[:]); err != nil {
		return err
	}
	fw.headerOut = true
	return nil
}

func (fw *FileWriter) flushFrame(plain []byte) error {
	if err := fw.ensureHeader(); err != nil {
		return err
	}
	nonce := deriveFrameNonce(fw.baseNonce, fw.frameIdx)
	aad := deriveFrameAAD(fw.frameIdx)
	sealed := fw.aead.Seal(nil, nonce[:], plain, aad[:])
	if _, err := fw.w.Write(sealed); err != nil {
		return err
	}
	fw.frameIdx++
	return nil
}

// Write buffers up to FramePlainBytes in memory and writes full encrypted frames to w.
func (fw *FileWriter) Write(p []byte) (int, error) {
	if fw.closed {
		return 0, fmt.Errorf("ephemeralaead: writer closed")
	}
	total := len(p)
	for len(p) > 0 {
		space := FramePlainBytes - len(fw.buf)
		take := len(p)
		if take > space {
			take = space
		}
		fw.buf = append(fw.buf, p[:take]...)
		p = p[take:]
		if len(fw.buf) == FramePlainBytes {
			if err := fw.flushFrame(fw.buf); err != nil {
				return 0, err
			}
			clearBytes(fw.buf)
			fw.buf = fw.buf[:0]
		}
	}
	return total, nil
}

// Close flushes any trailing partial frame and clears internal plaintext buffers.
func (fw *FileWriter) Close() error {
	if fw.closed {
		return nil
	}
	fw.closed = true
	defer func() {
		clearBytes(fw.buf)
		fw.buf = nil
	}()
	if err := fw.ensureHeader(); err != nil {
		return err
	}
	if len(fw.buf) > 0 {
		if err := fw.flushFrame(fw.buf); err != nil {
			return err
		}
	}
	return nil
}

// Discard clears internal plaintext buffers without flushing remaining bytes.
func (fw *FileWriter) Discard() {
	if fw == nil || fw.closed {
		return
	}
	fw.closed = true
	clearBytes(fw.buf)
	fw.buf = nil
}

// EncryptFile encrypts srcPath into dstPath with k and syncs dstPath before closing.
func EncryptFile(srcPath, dstPath string, k *Key, syncFn func(*os.File) error) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	ok := false
	defer func() {
		if !ok {
			_ = dst.Close()
			_ = SecureRemoveFile(dstPath)
		}
	}()

	fw, err := NewFileWriter(dst, k)
	if err != nil {
		return err
	}
	buf := make([]byte, FramePlainBytes)
	defer clearBytes(buf)
	if _, err := io.CopyBuffer(fw, src, buf); err != nil {
		fw.Discard()
		return err
	}
	if err := fw.Close(); err != nil {
		return err
	}
	if syncFn != nil {
		if err := syncFn(dst); err != nil {
			return err
		}
	} else if err := dst.Sync(); err != nil {
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	ok = true
	return nil
}

// MatchesBlobFile inspects an existing blob file on disk to determine whether it
// already holds valid ciphertext under k for plainSize bytes, or has a size conflict.
func MatchesBlobFile(path string, plainSize uint64, k *Key) (validSameKey bool, sizeConflict bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return false, false, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return false, false, err
	}
	diskSize := uint64(info.Size())

	var magicBuf [len(FileMagic)]byte
	n, readErr := io.ReadFull(f, magicBuf[:])
	if readErr == nil && n == len(FileMagic) && HasFileMagic(magicBuf[:]) {
		if diskSize != ExpectedEncryptedFileSize(plainSize) {
			return false, true, nil
		}
		if plainSize == 0 {
			return k != nil && !k.IsZeroed(), false, nil
		}
		firstLen := plainSize
		if firstLen > FramePlainBytes {
			firstLen = FramePlainBytes
		}
		rc, openErr := OpenFileReadCloser(f, k, plainSize, 0, firstLen)
		if openErr != nil {
			return false, false, nil
		}
		buf := make([]byte, firstLen)
		defer clearBytes(buf)
		_, fullErr := io.ReadFull(rc, buf)
		if fullErr != nil {
			return false, false, nil
		}
		return true, false, nil
	}

	// Legacy unencrypted file on disk: verify size matches plainSize, but return
	// validSameKey=false so the caller atomically upgrades it to an encrypted blob.
	if diskSize != plainSize {
		return false, true, nil
	}
	return false, false, nil
}

// OpenFileReadCloser opens [offset, offset+length) of plaintext from file.
// If file does not carry FileMagic, it falls back to reading raw bytes for
// pre-upgrade plaintext compatibility. Closing the returned ReadCloser closes file.
func OpenFileReadCloser(file *os.File, k *Key, plainSize, offset, length uint64) (io.ReadCloser, error) {
	if offset > plainSize || length > plainSize-offset {
		return nil, io.ErrUnexpectedEOF
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	diskSize := uint64(info.Size())

	var hdr [FileHeaderSize]byte
	n, readErr := file.ReadAt(hdr[:], 0)
	if n >= len(FileMagic) && HasFileMagic(hdr[:len(FileMagic)]) {
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, readErr
		}
		if n < FileHeaderSize || diskSize != ExpectedEncryptedFileSize(plainSize) {
			return nil, ErrDecrypt
		}
		aead, err := k.newGCM()
		if err != nil {
			return nil, err
		}
		var baseNonce [NonceSize]byte
		copy(baseNonce[:], hdr[len(FileMagic):FileHeaderSize])
		return &encryptedSectionReadCloser{
			file:      file,
			aead:      aead,
			baseNonce: baseNonce,
			plainSize: plainSize,
			cur:       offset,
			rem:       length,
			cachedIdx: ^uint64(0),
		}, nil
	}

	if diskSize < offset+length {
		return nil, io.ErrUnexpectedEOF
	}
	return &plainSectionReadCloser{
		Reader: io.NewSectionReader(file, int64(offset), int64(length)),
		closer: file,
	}, nil
}

// ReadFileSection reads [offset, offset+length) from file without closing file.
// If file carries FileMagic, it transparently decrypts the covering frames; otherwise
// it reads raw bytes directly (for active unsealed stream spools or legacy files).
func ReadFileSection(file *os.File, k *Key, offset, length uint64) ([]byte, error) {
	if length == 0 {
		return []byte{}, nil
	}
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	diskSize := uint64(info.Size())

	var hdr [FileHeaderSize]byte
	n, _ := file.ReadAt(hdr[:], 0)
	if n >= len(FileMagic) && HasFileMagic(hdr[:len(FileMagic)]) {
		if n < FileHeaderSize {
			return nil, ErrDecrypt
		}
		plainSize, ok := PlainSizeFromEncryptedSize(diskSize)
		if !ok {
			return nil, ErrDecrypt
		}
		if offset > plainSize || length > plainSize-offset {
			return nil, io.ErrUnexpectedEOF
		}
		aead, err := k.newGCM()
		if err != nil {
			return nil, err
		}
		var baseNonce [NonceSize]byte
		copy(baseNonce[:], hdr[len(FileMagic):FileHeaderSize])
		r := &encryptedSectionReadCloser{
			file:      file,
			aead:      aead,
			baseNonce: baseNonce,
			plainSize: plainSize,
			cur:       offset,
			rem:       length,
			cachedIdx: ^uint64(0),
		}
		defer clearBytes(r.cached)
		out := make([]byte, length)
		if _, err := io.ReadFull(r, out); err != nil {
			return nil, err
		}
		return out, nil
	}

	out := make([]byte, length)
	if _, err := file.ReadAt(out, int64(offset)); err != nil {
		return nil, err
	}
	return out, nil
}

type plainSectionReadCloser struct {
	io.Reader
	closer io.Closer
}

func (r *plainSectionReadCloser) Close() error { return r.closer.Close() }

type encryptedSectionReadCloser struct {
	file      *os.File
	aead      cipher.AEAD
	baseNonce [NonceSize]byte
	plainSize uint64
	cur       uint64
	rem       uint64
	cachedIdx uint64
	cached    []byte
	closed    bool
}

func (r *encryptedSectionReadCloser) Read(p []byte) (int, error) {
	if r.closed {
		return 0, os.ErrClosed
	}
	if r.rem == 0 {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	frameIdx := r.cur / FramePlainBytes
	inFrameOff := r.cur % FramePlainBytes
	if r.cachedIdx != frameIdx {
		clearBytes(r.cached)
		r.cached = nil
		frameStart := frameIdx * FramePlainBytes
		framePlainLen := uint64(FramePlainBytes)
		if r.plainSize-frameStart < framePlainLen {
			framePlainLen = r.plainSize - frameStart
		}
		diskOff := int64(FileHeaderSize + frameIdx*FrameCipherBytes)
		diskLen := int(framePlainLen + GCMTagSize)
		cipherBuf := make([]byte, diskLen)
		if _, err := io.ReadFull(io.NewSectionReader(r.file, diskOff, int64(diskLen)), cipherBuf); err != nil {
			return 0, err
		}
		nonce := deriveFrameNonce(r.baseNonce, frameIdx)
		aad := deriveFrameAAD(frameIdx)
		plain, err := r.aead.Open(nil, nonce[:], cipherBuf, aad[:])
		if err != nil {
			return 0, ErrDecrypt
		}
		r.cached = plain
		r.cachedIdx = frameIdx
	}
	avail := r.cached[inFrameOff:]
	take := uint64(len(avail))
	if take > r.rem {
		take = r.rem
	}
	if take > uint64(len(p)) {
		take = uint64(len(p))
	}
	copy(p[:take], avail[:take])
	r.cur += take
	r.rem -= take
	return int(take), nil
}

func (r *encryptedSectionReadCloser) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	clearBytes(r.cached)
	r.cached = nil
	return r.file.Close()
}

// SecureRemoveFile overwrites an existing regular file's bytes with zeros, truncates
// it to zero length, syncs it, and unlinks the path. If path does not exist, it
// returns the os.ErrNotExist error from os.Remove.
func SecureRemoveFile(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return os.Remove(path)
		}
		_ = os.Truncate(path, 0)
		return os.Remove(path)
	}
	if info, statErr := f.Stat(); statErr == nil && info.Mode().IsRegular() && info.Size() > 0 {
		var zeroBuf [FramePlainBytes]byte
		rem := info.Size()
		if _, seekErr := f.Seek(0, io.SeekStart); seekErr == nil {
			for rem > 0 {
				chunk := int64(len(zeroBuf))
				if rem < chunk {
					chunk = rem
				}
				n, wErr := f.Write(zeroBuf[:chunk])
				if wErr != nil || n == 0 {
					break
				}
				rem -= int64(n)
			}
		}
		_ = f.Truncate(0)
		_ = f.Sync()
	}
	_ = f.Close()
	return os.Remove(path)
}

func clearBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	copy(b, bytes.Repeat([]byte{0}, len(b)))
}
