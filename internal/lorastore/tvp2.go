package lorastore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"strings"
	"unicode/utf8"

	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

const (
	// TVP2EnvelopeMagic is the 4-byte prefix of asymmetric per-recipient MediaCAS TVP2 envelopes.
	TVP2EnvelopeMagic = dispatch.TVP2EnvelopeMagic
	// TVP2AlgSecp256k1HKDFAES256GCM identifies single-shot ephemeral-secp256k1 ECDH + HKDF-SHA256 + AES-256-GCM.
	TVP2AlgSecp256k1HKDFAES256GCM byte = dispatch.TVP2AlgECDHSecp256k1AES256GCM
	// TVP2AlgSecp256k1ChunkedAES256GCM identifies streaming 4 MiB chunked TVP2 envelopes (R2-NW-03).
	TVP2AlgSecp256k1ChunkedAES256GCM byte = dispatch.TVP2AlgECDHSecp256k1ChunkedAES256GCM
	// TVP2HeaderBytes = 4 ("TVP2") + 1 (alg) + 33 (ephem_pub33) + 12 (nonce12) = 50 bytes.
	TVP2HeaderBytes = dispatch.TVP2HeaderBytes
	// TVP2GCMTagBytes is the 16-byte AES-256-GCM authentication tag length.
	TVP2GCMTagBytes = dispatch.TVP2GCMTagBytes
	// TVP2MinEnvelopeBytes is the minimum byte length of a valid TVP2 envelope (empty plaintext).
	TVP2MinEnvelopeBytes = TVP2HeaderBytes + TVP2GCMTagBytes

	// AtRestDefaultChunkBytes bounds streaming AES-256-GCM at-rest chunks to 4 MiB (R2-NW-03).
	AtRestDefaultChunkBytes = 4 << 20
	// AtRestMaxChunkBytes caps the maximum chunk frame size accepted when reading at-rest files.
	AtRestMaxChunkBytes = 16 << 20
	// AtRestFrameHeaderBytes = u32_be(plainChunkLen) + u8(isFinal).
	AtRestFrameHeaderBytes = 5
	atRestDEKRecordVersion = 2
)

var (
	// ErrInvalidTVP2 indicates a malformed or authentication-failed TVP2 asymmetric envelope.
	ErrInvalidTVP2 = errors.New("invalid or unauthentic TVP2 envelope")
	// ErrUnwrappedDEK indicates a plaintext or legacy unwrapped DEK record on disk (R2-NW-04).
	ErrUnwrappedDEK = errors.New("unwrapped or legacy at-rest DEK rejected")
	// ErrOwnerConflict indicates an attempt to bind or overwrite an existing asset under a conflicting owner.
	ErrOwnerConflict = errors.New("cas asset owner conflict")
	// ErrBadAudioFormat indicates a malformed WAV/RIFF audio upload or invalid chunk count.
	ErrBadAudioFormat = errors.New("malformed audio-in payload or chunk metadata")
	// ErrBadVoiceFormat indicates a malformed voice prompt JSON upload.
	ErrBadVoiceFormat = errors.New("malformed voice prompt JSON payload")
)

// SealTVP2Envelope seals plaintext into a single-shot per-recipient asymmetric TVP2 envelope
// addressed to recipientPub33, verifying SHA-256(plaintext) == plainShaHex.
func SealTVP2Envelope(recipientPub33 []byte, kind, plainShaHex string, plaintext []byte) ([]byte, error) {
	normSHA := strings.ToLower(strings.TrimSpace(plainShaHex))
	if !ValidName(normSHA) {
		return nil, fmt.Errorf("%w: plainShaHex must be 64 lowercase hex digits", ErrInvalidTVP2)
	}
	normKind := strings.ToLower(strings.TrimSpace(kind))
	if !IsSupportedCASKind(normKind) {
		return nil, fmt.Errorf("%w: unsupported kind %q", ErrInvalidTVP2, kind)
	}
	env, gotSHA, err := dispatch.SealTVP2Envelope(recipientPub33, normKind, plaintext)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidTVP2, err)
	}
	if hex.EncodeToString(gotSHA[:]) != normSHA {
		return nil, fmt.Errorf("%w: plaintext sha256 mismatch", ErrInvalidTVP2)
	}
	return env, nil
}

// OpenTVP2Envelope decrypts and authenticates either a TVP2 alg=0x01 single-shot or alg=0x02
// chunked streaming envelope using recipientPriv, verifying SHA-256(plaintext) == plainShaHex.
func OpenTVP2Envelope(recipientPriv *secp256k1.PrivateKey, kind, plainShaHex string, envelope []byte) ([]byte, error) {
	if recipientPriv == nil {
		return nil, fmt.Errorf("%w: nil recipient private key", ErrInvalidTVP2)
	}
	normSHA := strings.ToLower(strings.TrimSpace(plainShaHex))
	if !ValidName(normSHA) {
		return nil, fmt.Errorf("%w: invalid plainShaHex", ErrInvalidTVP2)
	}
	normKind := strings.ToLower(strings.TrimSpace(kind))
	if !IsSupportedCASKind(normKind) {
		return nil, fmt.Errorf("%w: unsupported kind %q", ErrInvalidTVP2, kind)
	}
	rawSHA, _ := hex.DecodeString(normSHA)
	var expectedSHA [32]byte
	copy(expectedSHA[:], rawSHA)

	var out bytes.Buffer
	if _, err := dispatch.OpenTVP2Stream(&out, bytes.NewReader(envelope), recipientPriv, normKind, expectedSHA); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidTVP2, err)
	}
	return out.Bytes(), nil
}

// atRestDEKRecord persists ONLY a master-key AES-256-GCM wrapped DEK on disk — raw plaintext DEK
// hex is never stored next to ciphertext (R2-NW-04).
type atRestDEKRecord struct {
	Version       int    `json:"version"`
	Alg           string `json:"alg"`
	ChunkBytes    int    `json:"chunk_bytes"`
	BaseNonceHex  string `json:"base_nonce_hex"`
	WrapNonceHex  string `json:"wrap_nonce_hex"`
	WrappedDEKHex string `json:"wrapped_dek_hex"`
}

func isZeroKey32(k [32]byte) bool {
	var acc byte
	for _, b := range k {
		acc |= b
	}
	return acc == 0
}

func newAESGCMFromKey32(key [32]byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func wrapAtRestDEK(masterKey [32]byte, kind, sha string, dek [32]byte, baseNonce [12]byte, chunkBytes int) ([]byte, error) {
	if isZeroKey32(masterKey) {
		return nil, errors.New("at-rest master key is not initialized")
	}
	wrapAEAD, err := newAESGCMFromKey32(masterKey)
	if err != nil {
		return nil, err
	}
	var wrapNonce [12]byte
	if _, err := io.ReadFull(rand.Reader, wrapNonce[:]); err != nil {
		return nil, err
	}
	wrapAAD := []byte("TRUEOPEN_CAS_DEK_WRAP_V2:" + strings.ToLower(kind) + ":" + strings.ToLower(sha))
	wrappedDEK := wrapAEAD.Seal(nil, wrapNonce[:], dek[:], wrapAAD)
	return json.Marshal(atRestDEKRecord{
		Version:       atRestDEKRecordVersion,
		Alg:           "AES-256-GCM-CHUNKED",
		ChunkBytes:    chunkBytes,
		BaseNonceHex:  hex.EncodeToString(baseNonce[:]),
		WrapNonceHex:  hex.EncodeToString(wrapNonce[:]),
		WrappedDEKHex: hex.EncodeToString(wrappedDEK),
	})
}

func unwrapAtRestDEK(masterKey [32]byte, kind, sha string, dekJSON []byte) (dek [32]byte, baseNonce [12]byte, chunkBytes int, err error) {
	if isZeroKey32(masterKey) {
		return dek, baseNonce, 0, errors.New("at-rest master key is not initialized")
	}
	var rawFields map[string]json.RawMessage
	if err := json.Unmarshal(dekJSON, &rawFields); err != nil {
		return dek, baseNonce, 0, fmt.Errorf("parse at-rest DEK record: %w", err)
	}
	if _, hasPlainDEK := rawFields["dek_hex"]; hasPlainDEK {
		return dek, baseNonce, 0, ErrUnwrappedDEK
	}
	var rec atRestDEKRecord
	if err := json.Unmarshal(dekJSON, &rec); err != nil {
		return dek, baseNonce, 0, fmt.Errorf("parse at-rest DEK record: %w", err)
	}
	if rec.Version != atRestDEKRecordVersion || rec.WrappedDEKHex == "" {
		return dek, baseNonce, 0, ErrUnwrappedDEK
	}
	if rec.ChunkBytes <= 0 || rec.ChunkBytes > AtRestMaxChunkBytes {
		return dek, baseNonce, 0, fmt.Errorf("invalid at-rest chunk_bytes %d", rec.ChunkBytes)
	}
	rawBaseNonce, err := hex.DecodeString(rec.BaseNonceHex)
	if err != nil || len(rawBaseNonce) != 12 {
		return dek, baseNonce, 0, errors.New("invalid at-rest base_nonce_hex")
	}
	copy(baseNonce[:], rawBaseNonce)

	wrapNonce, err := hex.DecodeString(rec.WrapNonceHex)
	if err != nil || len(wrapNonce) != 12 {
		return dek, baseNonce, 0, errors.New("invalid at-rest wrap_nonce_hex")
	}
	wrappedBytes, err := hex.DecodeString(rec.WrappedDEKHex)
	if err != nil || len(wrappedBytes) != 32+TVP2GCMTagBytes {
		return dek, baseNonce, 0, errors.New("invalid at-rest wrapped_dek_hex")
	}
	wrapAEAD, err := newAESGCMFromKey32(masterKey)
	if err != nil {
		return dek, baseNonce, 0, err
	}
	wrapAAD := []byte("TRUEOPEN_CAS_DEK_WRAP_V2:" + strings.ToLower(kind) + ":" + strings.ToLower(sha))
	plainDEK, err := wrapAEAD.Open(nil, wrapNonce, wrappedBytes, wrapAAD)
	if err != nil || len(plainDEK) != 32 {
		return dek, baseNonce, 0, fmt.Errorf("unwrap at-rest DEK failed: %w", err)
	}
	copy(dek[:], plainDEK)
	clear(plainDEK)
	return dek, baseNonce, rec.ChunkBytes, nil
}

// atRestChunkEncryptWriter streams plaintext into 4 MiB AES-256-GCM frames on disk in O(chunkBytes) RAM (R2-NW-03).
type atRestChunkEncryptWriter struct {
	dst        io.Writer
	aead       cipher.AEAD
	baseAAD    []byte
	baseNonce  [12]byte
	chunkBytes int
	buf        []byte // chunkBytes + 1 lookahead so isFinal is known deterministically
	buffered   int
	ctBuf      []byte
	chunkIdx   uint64
	closed     bool
}

func newAtRestEncryptStream(dst io.Writer, masterKey [32]byte, kind, sha string, chunkBytes int) (*atRestChunkEncryptWriter, []byte, error) {
	if chunkBytes <= 0 {
		chunkBytes = AtRestDefaultChunkBytes
	}
	if chunkBytes > AtRestMaxChunkBytes {
		return nil, nil, fmt.Errorf("at-rest chunk size %d exceeds max %d", chunkBytes, AtRestMaxChunkBytes)
	}
	var dek [32]byte
	var baseNonce [12]byte
	if _, err := io.ReadFull(rand.Reader, dek[:]); err != nil {
		return nil, nil, err
	}
	defer clear(dek[:])
	if _, err := io.ReadFull(rand.Reader, baseNonce[:]); err != nil {
		return nil, nil, err
	}
	dekJSON, err := wrapAtRestDEK(masterKey, kind, sha, dek, baseNonce, chunkBytes)
	if err != nil {
		return nil, nil, err
	}
	aead, err := newAESGCMFromKey32(dek)
	if err != nil {
		return nil, nil, err
	}
	return &atRestChunkEncryptWriter{
		dst:        dst,
		aead:       aead,
		baseAAD:    []byte("TRUEOPEN_CAS_ATREST_V2:" + strings.ToLower(kind) + ":" + strings.ToLower(sha)),
		baseNonce:  baseNonce,
		chunkBytes: chunkBytes,
		buf:        make([]byte, chunkBytes+1),
		ctBuf:      make([]byte, 0, AtRestFrameHeaderBytes+chunkBytes+TVP2GCMTagBytes),
	}, dekJSON, nil
}

func (w *atRestChunkEncryptWriter) emitChunk(plain []byte, isFinal bool) error {
	nonce := dispatch.DeriveTVP2ChunkNonce(w.baseNonce, w.chunkIdx, isFinal)
	aad := dispatch.DeriveTVP2ChunkAAD(w.baseAAD, w.chunkIdx, isFinal)
	w.ctBuf = w.ctBuf[:0]
	w.ctBuf = binary.BigEndian.AppendUint32(w.ctBuf, uint32(len(plain)))
	if isFinal {
		w.ctBuf = append(w.ctBuf, 0x01)
	} else {
		w.ctBuf = append(w.ctBuf, 0x00)
	}
	w.ctBuf = w.aead.Seal(w.ctBuf, nonce[:], plain, aad)
	if _, err := w.dst.Write(w.ctBuf); err != nil {
		return err
	}
	if !isFinal {
		if w.chunkIdx == math.MaxUint64 {
			return errors.New("at-rest chunk index overflow")
		}
		w.chunkIdx++
	}
	return nil
}

func (w *atRestChunkEncryptWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("write to closed at-rest encrypt stream")
	}
	totalWritten := 0
	for len(p) > 0 {
		space := len(w.buf) - w.buffered
		take := len(p)
		if take > space {
			take = space
		}
		copy(w.buf[w.buffered:], p[:take])
		w.buffered += take
		p = p[take:]
		totalWritten += take

		if w.buffered > w.chunkBytes {
			if err := w.emitChunk(w.buf[:w.chunkBytes], false); err != nil {
				return totalWritten, err
			}
			w.buf[0] = w.buf[w.chunkBytes]
			w.buffered = 1
		}
	}
	return totalWritten, nil
}

func (w *atRestChunkEncryptWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	defer func() {
		clear(w.buf)
		clear(w.ctBuf)
	}()
	return w.emitChunk(w.buf[:w.buffered], true)
}

// atRestChunkDecryptReader streams and authenticates 4 MiB AES-256-GCM frames from disk in O(chunkBytes) RAM,
// verifying SHA-256(plaintext) == expectedSHA upon reaching the terminal frame (R2-NW-03).
type atRestChunkDecryptReader struct {
	src         io.ReadCloser
	aead        cipher.AEAD
	baseAAD     []byte
	baseNonce   [12]byte
	maxChunk    int
	expectedSHA [32]byte
	hasher      hash.Hash
	ctBuf       []byte
	plainBuf    []byte
	plainOff    int
	chunkIdx    uint64
	sawFinal    bool
}

func newAtRestDecryptStream(src io.ReadCloser, masterKey [32]byte, kind, sha string, dekJSON []byte) (io.ReadCloser, error) {
	rawSHA, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(sha)))
	if err != nil || len(rawSHA) != 32 {
		_ = src.Close()
		return nil, ErrBadHash
	}
	var expectedSHA [32]byte
	copy(expectedSHA[:], rawSHA)

	dek, baseNonce, chunkBytes, err := unwrapAtRestDEK(masterKey, kind, sha, dekJSON)
	if err != nil {
		_ = src.Close()
		return nil, err
	}
	defer clear(dek[:])

	aead, err := newAESGCMFromKey32(dek)
	if err != nil {
		_ = src.Close()
		return nil, err
	}
	return &atRestChunkDecryptReader{
		src:         src,
		aead:        aead,
		baseAAD:     []byte("TRUEOPEN_CAS_ATREST_V2:" + strings.ToLower(kind) + ":" + strings.ToLower(sha)),
		baseNonce:   baseNonce,
		maxChunk:    chunkBytes,
		expectedSHA: expectedSHA,
		hasher:      sha256.New(),
	}, nil
}

func (r *atRestChunkDecryptReader) Read(p []byte) (int, error) {
	for r.plainOff >= len(r.plainBuf) {
		if r.sawFinal {
			return 0, io.EOF
		}
		var hdr [AtRestFrameHeaderBytes]byte
		if _, err := io.ReadFull(r.src, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		plainLen := int(binary.BigEndian.Uint32(hdr[:4]))
		flag := hdr[4]
		if flag != 0x00 && flag != 0x01 {
			return 0, fmt.Errorf("invalid at-rest chunk finality flag 0x%02x", flag)
		}
		isFinal := flag == 0x01
		if plainLen > r.maxChunk || (!isFinal && plainLen == 0) {
			return 0, fmt.Errorf("invalid at-rest chunk length %d", plainLen)
		}
		ctLen := plainLen + TVP2GCMTagBytes
		if cap(r.ctBuf) < ctLen {
			r.ctBuf = make([]byte, ctLen)
		} else {
			r.ctBuf = r.ctBuf[:ctLen]
		}
		if _, err := io.ReadFull(r.src, r.ctBuf); err != nil {
			if errors.Is(err, io.EOF) {
				return 0, io.ErrUnexpectedEOF
			}
			return 0, err
		}
		nonce := dispatch.DeriveTVP2ChunkNonce(r.baseNonce, r.chunkIdx, isFinal)
		aad := dispatch.DeriveTVP2ChunkAAD(r.baseAAD, r.chunkIdx, isFinal)
		var openErr error
		r.plainBuf, openErr = r.aead.Open(r.plainBuf[:0], nonce[:], r.ctBuf, aad)
		if openErr != nil {
			return 0, fmt.Errorf("decrypt at-rest MediaCAS chunk %d: %w", r.chunkIdx, openErr)
		}
		_, _ = r.hasher.Write(r.plainBuf)
		r.plainOff = 0
		if isFinal {
			var extra [1]byte
			nExtra, tailErr := r.src.Read(extra[:])
			if nExtra > 0 || (tailErr != nil && !errors.Is(tailErr, io.EOF)) {
				return 0, errors.New("trailing unauthenticated data after final at-rest chunk")
			}
			var gotSHA [32]byte
			copy(gotSHA[:], r.hasher.Sum(nil))
			if gotSHA != r.expectedSHA {
				return 0, ErrBadHash
			}
			r.sawFinal = true
			if len(r.plainBuf) == 0 {
				return 0, io.EOF
			}
		} else {
			if r.chunkIdx == math.MaxUint64 {
				return 0, errors.New("at-rest chunk index overflow")
			}
			r.chunkIdx++
		}
	}
	n := copy(p, r.plainBuf[r.plainOff:])
	r.plainOff += n
	return n, nil
}

func (r *atRestChunkDecryptReader) Close() error {
	clear(r.plainBuf)
	clear(r.ctBuf)
	return r.src.Close()
}

// inspectWAVPlaintext inspects a RIFF/WAVE audio-in payload. If raw does not start with a RIFF/WAVE
// signature, it returns (false, 0, 0, nil). If raw starts with RIFF/WAVE, it strictly validates the
// fmt and data chunks (clamped to actual file length so spoofed headers cannot misreport duration)
// and computes durationMs and 30-second audioChunks (>= 1).
func inspectWAVPlaintext(raw []byte) (isWAV bool, durationMs uint64, chunks30s uint64, err error) {
	if len(raw) < 12 || !bytes.Equal(raw[:4], []byte("RIFF")) || !bytes.Equal(raw[8:12], []byte("WAVE")) {
		return false, 0, 0, nil
	}
	if len(raw) < 44 {
		return true, 0, 0, fmt.Errorf("%w: truncated RIFF/WAVE header (%d bytes)", ErrBadAudioFormat, len(raw))
	}
	var (
		sawFmt       bool
		sawData      bool
		channels     uint16
		sampleRate   uint32
		blockAlign   uint16
		bitsPerSamp  uint16
		actualDataSz uint64
	)
	pos := 12
	for pos+8 <= len(raw) {
		chunkID := string(raw[pos : pos+4])
		chunkLen := int(binary.LittleEndian.Uint32(raw[pos+4 : pos+8]))
		pos += 8
		remaining := len(raw) - pos
		switch chunkID {
		case "fmt ":
			if chunkLen < 16 || remaining < chunkLen {
				return true, 0, 0, fmt.Errorf("%w: invalid WAV fmt chunk", ErrBadAudioFormat)
			}
			audioFmt := binary.LittleEndian.Uint16(raw[pos : pos+2])
			if audioFmt != 1 && audioFmt != 3 && audioFmt != 0xFFFE {
				return true, 0, 0, fmt.Errorf("%w: unsupported WAV format tag %d", ErrBadAudioFormat, audioFmt)
			}
			channels = binary.LittleEndian.Uint16(raw[pos+2 : pos+4])
			sampleRate = binary.LittleEndian.Uint32(raw[pos+4 : pos+8])
			blockAlign = binary.LittleEndian.Uint16(raw[pos+12 : pos+14])
			bitsPerSamp = binary.LittleEndian.Uint16(raw[pos+14 : pos+16])
			if channels == 0 || channels > 16 || sampleRate < 4000 || sampleRate > 384000 || bitsPerSamp == 0 || bitsPerSamp%8 != 0 {
				return true, 0, 0, fmt.Errorf("%w: invalid WAV fmt parameters", ErrBadAudioFormat)
			}
			expectedAlign := channels * (bitsPerSamp / 8)
			if blockAlign != expectedAlign {
				return true, 0, 0, fmt.Errorf("%w: WAV blockAlign %d does not match channels*bitsPerSample/8 (%d)", ErrBadAudioFormat, blockAlign, expectedAlign)
			}
			sawFmt = true
		case "data":
			if !sawFmt {
				return true, 0, 0, fmt.Errorf("%w: WAV data chunk precedes fmt chunk", ErrBadAudioFormat)
			}
			// Clamp data size: if header under-reports while trailing PCM exists without valid chunks,
			// or over-reports beyond EOF, bound against real bytes to defeat spoofed 1s headers!
			clamped := chunkLen
			if clamped > remaining {
				clamped = remaining
			}
			// If header declared tiny data (e.g. 1s) while >64 KiB of unparsed trailing bytes remain,
			// inspect whether trailing bytes are valid RIFF chunks; if not, treat remaining bytes as PCM data!
			if remaining > clamped && remaining-clamped > 64<<10 {
				nextOff := pos + clamped
				if clamped%2 == 1 {
					nextOff++
				}
				if !looksLikeValidRIFFTail(raw, nextOff) {
					clamped = remaining
				}
			}
			if clamped <= 0 || uint64(clamped) < uint64(blockAlign) {
				return true, 0, 0, fmt.Errorf("%w: empty WAV data chunk", ErrBadAudioFormat)
			}
			actualDataSz = uint64(clamped)
			sawData = true
		}
		if sawData {
			break
		}
		if chunkLen > remaining {
			break
		}
		pos += chunkLen
		if chunkLen%2 == 1 && pos < len(raw) {
			pos++
		}
	}
	if !sawFmt || !sawData || blockAlign == 0 || sampleRate == 0 {
		return true, 0, 0, fmt.Errorf("%w: WAV missing valid fmt or data chunk", ErrBadAudioFormat)
	}
	frames := actualDataSz / uint64(blockAlign)
	if frames == 0 {
		return true, 0, 0, fmt.Errorf("%w: WAV contains 0 sample frames", ErrBadAudioFormat)
	}
	// durationMs = ceil(frames * 1000 / sampleRate)
	durMs := (frames*1000 + uint64(sampleRate) - 1) / uint64(sampleRate)
	if durMs == 0 {
		durMs = 1
	}
	const chunkMs = 30_000
	chunks := (durMs + chunkMs - 1) / chunkMs
	if chunks == 0 {
		chunks = 1
	}
	return true, durMs, chunks, nil
}

func looksLikeValidRIFFTail(raw []byte, offset int) bool {
	if offset == len(raw) {
		return true
	}
	if offset+8 > len(raw) {
		return false
	}
	for i := 0; i < 4; i++ {
		c := raw[offset+i]
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	sz := int(binary.LittleEndian.Uint32(raw[offset+4 : offset+8]))
	rem := len(raw) - (offset + 8)
	return sz >= 0 && sz <= rem
}

// inspectVoiceJSONPlaintext validates that if a voice upload looks like JSON (starts with '{' or '['),
// it is valid UTF-8 JSON object carrying a canonical voice_prompt shape ({mode: "xvec"|"icl", spk_emb: ...}).
func inspectVoiceJSONPlaintext(raw []byte) (isJSON bool, validShape bool, err error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return false, false, fmt.Errorf("%w: empty voice payload", ErrBadVoiceFormat)
	}
	if trimmed[0] != '{' && trimmed[0] != '[' {
		return false, false, nil
	}
	if !utf8.Valid(raw) {
		return true, false, fmt.Errorf("%w: voice JSON is not valid UTF-8", ErrBadVoiceFormat)
	}
	var fields map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&fields); err != nil {
		return true, false, fmt.Errorf("%w: %v", ErrBadVoiceFormat, err)
	}
	mode, _ := fields["mode"].(string)
	spkEmb, _ := fields["spk_emb"].(string)
	if (mode != "xvec" && mode != "icl") || strings.TrimSpace(spkEmb) == "" {
		return true, false, fmt.Errorf("%w: voice JSON requires mode in {xvec, icl} and non-empty spk_emb", ErrBadVoiceFormat)
	}
	if mode == "icl" {
		refCodes, _ := fields["ref_codes"].(string)
		refText, _ := fields["ref_text"].(string)
		if strings.TrimSpace(refCodes) == "" || strings.TrimSpace(refText) == "" {
			return true, false, fmt.Errorf("%w: icl voice JSON requires ref_codes and ref_text", ErrBadVoiceFormat)
		}
		if len(fields) != 4 {
			return true, false, fmt.Errorf("%w: icl voice JSON must have exact 4 keys", ErrBadVoiceFormat)
		}
	} else if len(fields) != 2 {
		return true, false, fmt.Errorf("%w: xvec voice JSON must have exact 2 keys", ErrBadVoiceFormat)
	}
	return true, true, nil
}
