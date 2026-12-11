package lorastore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

const (
	// TVP2EnvelopeMagic is the 4-byte prefix of asymmetric per-recipient MediaCAS TVP2 envelopes.
	TVP2EnvelopeMagic = "TVP2"
	// TVP2AlgSecp256k1HKDFAES256GCM identifies ephemeral-secp256k1 ECDH + HKDF-SHA256 + AES-256-GCM.
	TVP2AlgSecp256k1HKDFAES256GCM byte = 0x01
	// TVP2HeaderBytes = 4 ("TVP2") + 1 (alg) + 33 (ephem_pub33) + 12 (nonce12) = 50 bytes.
	TVP2HeaderBytes = 4 + 1 + 33 + 12
	// TVP2GCMTagBytes is the 16-byte AES-256-GCM authentication tag length.
	TVP2GCMTagBytes = 16
	// TVP2MinEnvelopeBytes is the minimum byte length of a valid TVP2 envelope (empty plaintext).
	TVP2MinEnvelopeBytes = TVP2HeaderBytes + TVP2GCMTagBytes
)

var (
	// ErrInvalidTVP2 indicates a malformed or authentication-failed TVP2 asymmetric envelope.
	ErrInvalidTVP2 = errors.New("invalid or unauthentic TVP2 envelope")
	// ErrOwnerConflict indicates an attempt to bind or overwrite an existing asset under a conflicting owner.
	ErrOwnerConflict = errors.New("cas asset owner conflict")
	// ErrBadAudioFormat indicates a malformed WAV/RIFF audio upload or invalid chunk count.
	ErrBadAudioFormat = errors.New("malformed audio-in payload or chunk metadata")
	// ErrBadVoiceFormat indicates a malformed voice prompt JSON upload.
	ErrBadVoiceFormat = errors.New("malformed voice prompt JSON payload")
)

func deriveTVP2AEADKeyAndAAD(x32 [32]byte, ephemPub33, recipientPub33 []byte, kind, plainShaHex string) ([]byte, []byte) {
	normKind := strings.ToLower(strings.TrimSpace(kind))
	normSHA := strings.ToLower(strings.TrimSpace(plainShaHex))

	saltH := sha256.New()
	saltH.Write([]byte("TRUEOPEN_CAS_TVP2_SALT_V1"))
	saltH.Write(ephemPub33)
	saltH.Write(recipientPub33)
	salt := saltH.Sum(nil) // 32 bytes

	info := []byte("TRUEOPEN_CAS_TVP2_KEY_V1:" + normKind + ":" + normSHA)

	// RFC 5869 HKDF-SHA256 Extract + Expand (L=32 => single block 0x01).
	prkMAC := hmac.New(sha256.New, salt)
	prkMAC.Write(x32[:])
	prk := prkMAC.Sum(nil)

	keyMAC := hmac.New(sha256.New, prk)
	keyMAC.Write(info)
	keyMAC.Write([]byte{0x01})
	aeadKey := keyMAC.Sum(nil)

	aadPrefix := []byte("TRUEOPEN_CAS_V2:" + normKind + ":" + normSHA)
	aad := make([]byte, 0, len(aadPrefix)+len(ephemPub33)+len(recipientPub33))
	aad = append(aad, aadPrefix...)
	aad = append(aad, ephemPub33...)
	aad = append(aad, recipientPub33...)
	return aeadKey, aad
}

func computeSecp256k1ECDHX32(priv *secp256k1.PrivateKey, pub *secp256k1.PublicKey) ([32]byte, error) {
	var zero [32]byte
	if priv == nil || pub == nil || priv.Key.IsZero() {
		return zero, fmt.Errorf("%w: invalid secp256k1 key", ErrInvalidTVP2)
	}
	var point, result secp256k1.JacobianPoint
	pub.AsJacobian(&point)
	secp256k1.ScalarMultNonConst(&priv.Key, &point, &result)
	result.ToAffine()
	if result.Z.IsZero() || (result.X.IsZero() && result.Y.IsZero()) {
		return zero, fmt.Errorf("%w: ECDH shared point at infinity", ErrInvalidTVP2)
	}
	return *result.X.Bytes(), nil
}

// SealTVP2Envelope seals plaintext into a per-recipient asymmetric TVP2 envelope addressed to
// recipientPub33 (33-byte compressed secp256k1 public key):
//
//	"TVP2" (4B) || 0x01 (1B) || ephem_pub33 (33B) || nonce12 (12B) || aes_256_gcm_ciphertext || gcm_tag16 (16B)
func SealTVP2Envelope(recipientPub33 []byte, kind, plainShaHex string, plaintext []byte) ([]byte, error) {
	if len(recipientPub33) != secp256k1.PubKeyBytesLenCompressed {
		return nil, fmt.Errorf("%w: recipient pubkey must be 33-byte compressed secp256k1", ErrInvalidTVP2)
	}
	recipientPub, err := secp256k1.ParsePubKey(recipientPub33)
	if err != nil {
		return nil, fmt.Errorf("%w: parse recipient pubkey: %v", ErrInvalidTVP2, err)
	}
	normSHA := strings.ToLower(strings.TrimSpace(plainShaHex))
	if !ValidName(normSHA) {
		return nil, fmt.Errorf("%w: plainShaHex must be 64 lowercase hex digits", ErrInvalidTVP2)
	}
	normKind := strings.ToLower(strings.TrimSpace(kind))
	if !IsSupportedCASKind(normKind) {
		return nil, fmt.Errorf("%w: unsupported kind %q", ErrInvalidTVP2, kind)
	}

	ephemPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral secp256k1 key: %w", err)
	}
	ephemPub33 := ephemPriv.PubKey().SerializeCompressed()

	x32, err := computeSecp256k1ECDHX32(ephemPriv, recipientPub)
	if err != nil {
		return nil, err
	}

	var nonce12 [12]byte
	if _, err := rand.Read(nonce12[:]); err != nil {
		return nil, fmt.Errorf("generate TVP2 nonce: %w", err)
	}

	canonicalRecipient33 := recipientPub.SerializeCompressed()
	aeadKey, aad := deriveTVP2AEADKeyAndAAD(x32, ephemPub33, canonicalRecipient33, normKind, normSHA)

	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, TVP2HeaderBytes+len(plaintext)+TVP2GCMTagBytes)
	out = append(out, TVP2EnvelopeMagic...)
	out = append(out, TVP2AlgSecp256k1HKDFAES256GCM)
	out = append(out, ephemPub33...)
	out = append(out, nonce12[:]...)
	out = gcm.Seal(out, nonce12[:], plaintext, aad)
	return out, nil
}

// OpenTVP2Envelope decrypts and authenticates a TVP2 asymmetric envelope using recipientPriv,
// verifying both the AES-256-GCM tag (over AAD binding kind, plainShaHex, ephemPub33, and
// recipientPub33) and SHA-256(plaintext) == plainShaHex.
func OpenTVP2Envelope(recipientPriv *secp256k1.PrivateKey, kind, plainShaHex string, envelope []byte) ([]byte, error) {
	if recipientPriv == nil {
		return nil, fmt.Errorf("%w: nil recipient private key", ErrInvalidTVP2)
	}
	if len(envelope) < TVP2MinEnvelopeBytes {
		return nil, fmt.Errorf("%w: envelope length %d < %d", ErrInvalidTVP2, len(envelope), TVP2MinEnvelopeBytes)
	}
	if string(envelope[:4]) != TVP2EnvelopeMagic || envelope[4] != TVP2AlgSecp256k1HKDFAES256GCM {
		return nil, fmt.Errorf("%w: unsupported magic or algorithm", ErrInvalidTVP2)
	}
	normSHA := strings.ToLower(strings.TrimSpace(plainShaHex))
	if !ValidName(normSHA) {
		return nil, fmt.Errorf("%w: invalid plainShaHex", ErrInvalidTVP2)
	}
	normKind := strings.ToLower(strings.TrimSpace(kind))
	if !IsSupportedCASKind(normKind) {
		return nil, fmt.Errorf("%w: unsupported kind %q", ErrInvalidTVP2, kind)
	}

	ephemPub33 := envelope[5:38]
	ephemPub, err := secp256k1.ParsePubKey(ephemPub33)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid ephemeral pubkey: %v", ErrInvalidTVP2, err)
	}
	nonce12 := envelope[38:50]
	ciphertextAndTag := envelope[50:]

	x32, err := computeSecp256k1ECDHX32(recipientPriv, ephemPub)
	if err != nil {
		return nil, err
	}
	recipientPub33 := recipientPriv.PubKey().SerializeCompressed()
	aeadKey, aad := deriveTVP2AEADKeyAndAAD(x32, ephemPub33, recipientPub33, normKind, normSHA)

	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	plaintext, err := gcm.Open(nil, nonce12, ciphertextAndTag, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: AES-256-GCM open failed: %v", ErrInvalidTVP2, err)
	}
	sum := sha256.Sum256(plaintext)
	if hex.EncodeToString(sum[:]) != normSHA {
		return nil, fmt.Errorf("%w: decrypted plaintext SHA-256 mismatch", ErrInvalidTVP2)
	}
	return plaintext, nil
}

type atRestDEKRecord struct {
	Alg      string `json:"alg"`
	DEKHex   string `json:"dek_hex"`
	NonceHex string `json:"nonce_hex"`
}

func sealAtRestPlaintext(kind, sha string, plaintext []byte) (ciphertext []byte, dekJSON []byte, err error) {
	var dek [32]byte
	var nonce [12]byte
	if _, err := rand.Read(dek[:]); err != nil {
		return nil, nil, err
	}
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(dek[:])
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	aad := []byte("TRUEOPEN_CAS_ATREST_V1:" + strings.ToLower(kind) + ":" + strings.ToLower(sha))
	ct := gcm.Seal(nil, nonce[:], plaintext, aad)
	recBytes, err := json.Marshal(atRestDEKRecord{
		Alg:      "AES-256-GCM",
		DEKHex:   hex.EncodeToString(dek[:]),
		NonceHex: hex.EncodeToString(nonce[:]),
	})
	if err != nil {
		return nil, nil, err
	}
	return ct, recBytes, nil
}

func openAtRestCiphertext(kind, sha string, ciphertext, dekJSON []byte) ([]byte, error) {
	var rec atRestDEKRecord
	if err := json.Unmarshal(dekJSON, &rec); err != nil {
		return nil, fmt.Errorf("parse at-rest DEK record: %w", err)
	}
	dek, err := hex.DecodeString(rec.DEKHex)
	if err != nil || len(dek) != 32 {
		return nil, errors.New("invalid at-rest DEK length")
	}
	nonce, err := hex.DecodeString(rec.NonceHex)
	if err != nil || len(nonce) != 12 {
		return nil, errors.New("invalid at-rest nonce length")
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := []byte("TRUEOPEN_CAS_ATREST_V1:" + strings.ToLower(kind) + ":" + strings.ToLower(sha))
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt at-rest MediaCAS object: %w", err)
	}
	sum := sha256.Sum256(plain)
	if hex.EncodeToString(sum[:]) != strings.ToLower(sha) {
		return nil, ErrBadHash
	}
	return plain, nil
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
			if blockAlign == 0 {
				blockAlign = expectedAlign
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
