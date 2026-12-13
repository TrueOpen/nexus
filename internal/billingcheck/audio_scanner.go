package billingcheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/http"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

const (
	// AudioHeadTailRangeBytes is the 64 KiB head/tail HTTP Range window read
	// from same-DC SeaweedFS / S3 storage for >8 MiB ASR inputs and >2 MiB TTS
	// outputs before any full-object frame scan fallback (C6 §3.2 / N-12).
	AudioHeadTailRangeBytes = uint64(64 << 10)

	// AudioDurationFloorMs is the 500 ms minimum tolerance floor paired with
	// audio_duration_header_tolerance_bps (C6 §2.3 & §3.2).
	AudioDurationFloorMs = uint64(500)

	basisPointsDenominator = uint64(10_000)
)

// AudioContainerFormat identifies the recognized container or frame stream.
type AudioContainerFormat string

const (
	AudioFormatUnknown AudioContainerFormat = "UNKNOWN"
	AudioFormatWAV     AudioContainerFormat = "WAV"
	AudioFormatFLAC    AudioContainerFormat = "FLAC"
	AudioFormatMP4     AudioContainerFormat = "MP4"
	AudioFormatOgg     AudioContainerFormat = "OGG"
	AudioFormatMP3     AudioContainerFormat = "MP3"
	AudioFormatADTS    AudioContainerFormat = "ADTS_AAC"
)

// AudioScanResult reports the coarse duration scan of an inline or stored audio object.
type AudioScanResult struct {
	Format            AudioContainerFormat
	DurationMs        uint64
	Recognized        bool
	UsedRangeOnly     bool
	UsedStreamScan    bool
	RangeRequestsMade int
	CanonicalSHA256   [32]byte
	HasCanonicalHash  bool
}

// ObjectRangeSource abstracts an S3/SeaweedFS object reader supporting byte-range
// reads and streaming full-object GETs (C6 §3.2 / N-12).
type ObjectRangeSource interface {
	// ReadRange fetches [offset, offset+length) of objectURI.
	ReadRange(ctx context.Context, objectURI string, offset, length uint64) ([]byte, error)
	// OpenStream opens a streaming GET reader over the full objectURI without writing to disk.
	OpenStream(ctx context.Context, objectURI string) (io.ReadCloser, error)
}

// HTTPObjectRangeSource implements ObjectRangeSource over standard HTTP/S3 Range requests.
type HTTPObjectRangeSource struct {
	Client      *http.Client
	BearerToken string
}

func (s *HTTPObjectRangeSource) client() *http.Client {
	if s != nil && s.Client != nil {
		return s.Client
	}
	return http.DefaultClient
}

func (s *HTTPObjectRangeSource) ReadRange(ctx context.Context, objectURI string, offset, length uint64) ([]byte, error) {
	if length == 0 {
		return nil, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, objectURI, nil)
	if err != nil {
		return nil, err
	}
	end := offset + length - 1
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", offset, end))
	if s.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.BearerToken)
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent && resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("billingcheck: range GET %s [%d-%d] HTTP %d", objectURI, offset, end, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, int64(length)))
}

func (s *HTTPObjectRangeSource) OpenStream(ctx context.Context, objectURI string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, objectURI, nil)
	if err != nil {
		return nil, err
	}
	if s.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.BearerToken)
	}
	resp, err := s.client().Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("billingcheck: stream GET %s HTTP %d", objectURI, resp.StatusCode)
	}
	return resp.Body, nil
}

// AudioDurationWithinTolerance checks |minerMs - scannedMs| <= max(500 ms, floor(scannedMs * toleranceBps / 10000))
// using exact overflow-safe integer arithmetic (zero floats).
func AudioDurationWithinTolerance(minerDurationMs, scannedDurationMs uint64, toleranceBps uint32) (bool, error) {
	if toleranceBps < 10 || toleranceBps > 2_000 {
		return false, fmt.Errorf("billingcheck: audio_duration_header_tolerance_bps %d outside [10, 2000]", toleranceBps)
	}
	hi, lo := bits.Mul64(scannedDurationMs, uint64(toleranceBps))
	bpsAllow, _ := bits.Div64(hi, lo, basisPointsDenominator)
	allow := max(AudioDurationFloorMs, bpsAllow)
	var diff uint64
	if minerDurationMs >= scannedDurationMs {
		diff = minerDurationMs - scannedDurationMs
	} else {
		diff = scannedDurationMs - minerDurationMs
	}
	return diff <= allow, nil
}

// ScanInlineAudio parses container headers or scans frame sync headers in memory
// for inline audio (<= 8 MiB ASR input or <= 2 MiB TTS output, C6 §3.2 / N-12).
func ScanInlineAudio(raw []byte) AudioScanResult {
	sum := sha256.Sum256(raw)
	head := raw
	if uint64(len(head)) > AudioHeadTailRangeBytes {
		head = raw[:AudioHeadTailRangeBytes]
	}
	var tail []byte
	if uint64(len(raw)) > AudioHeadTailRangeBytes {
		tail = raw[uint64(len(raw))-AudioHeadTailRangeBytes:]
	} else {
		tail = raw
	}
	if format, durMs, ok := parseContainerDurationFromHeadTail(head, tail, uint64(len(raw))); ok {
		return AudioScanResult{
			Format:           format,
			DurationMs:       durMs,
			Recognized:       true,
			UsedRangeOnly:    true,
			CanonicalSHA256:  sum,
			HasCanonicalHash: true,
		}
	}
	if format, durMs, ok, err := scanFrameStreamDuration(bytes.NewReader(raw)); err == nil && ok {
		return AudioScanResult{
			Format:           format,
			DurationMs:       durMs,
			Recognized:       true,
			UsedStreamScan:   true,
			CanonicalSHA256:  sum,
			HasCanonicalHash: true,
		}
	}
	return AudioScanResult{
		Format:           AudioFormatUnknown,
		Recognized:       false,
		CanonicalSHA256:  sum,
		HasCanonicalHash: true,
	}
}

// ScanLargeAudioObject inspects an audio object (> 8 MiB ASR input or > 2 MiB
// TTS output that bypassed nexus-media-relay) via head/tail 64 KiB Range reads
// first, falling back to a single zero-disk streaming frame-header scan only
// for headerless VBR MP3 / ADTS AAC streams (C6 §3.2 / N-12).
func ScanLargeAudioObject(
	ctx context.Context,
	source ObjectRangeSource,
	objectURI string,
	totalSizeBytes uint64,
	knownObjectSHA256 [32]byte,
	hasKnownHash bool,
) (AudioScanResult, error) {
	if source == nil {
		return AudioScanResult{}, errors.New("billingcheck: nil ObjectRangeSource")
	}
	if totalSizeBytes == 0 {
		return AudioScanResult{Format: AudioFormatUnknown}, nil
	}

	headLen := min(totalSizeBytes, AudioHeadTailRangeBytes)
	head, err := source.ReadRange(ctx, objectURI, 0, headLen)
	if err != nil {
		return AudioScanResult{}, err
	}
	rangeCount := 1
	tail := head
	if totalSizeBytes > AudioHeadTailRangeBytes {
		tailOffset := totalSizeBytes - AudioHeadTailRangeBytes
		tail, err = source.ReadRange(ctx, objectURI, tailOffset, AudioHeadTailRangeBytes)
		if err != nil {
			return AudioScanResult{}, err
		}
		rangeCount++
	}

	if format, durMs, ok := parseContainerDurationFromHeadTail(head, tail, totalSizeBytes); ok {
		return AudioScanResult{
			Format:            format,
			DurationMs:        durMs,
			Recognized:        true,
			UsedRangeOnly:     true,
			RangeRequestsMade: rangeCount,
			CanonicalSHA256:   knownObjectSHA256,
			HasCanonicalHash:  hasKnownHash,
		}, nil
	}

	// Fallback for headerless VBR MP3 / ADTS AAC: stream once without writing to disk.
	rc, err := source.OpenStream(ctx, objectURI)
	if err != nil {
		return AudioScanResult{}, err
	}
	defer rc.Close()

	hasher := sha256.New()
	tee := io.TeeReader(rc, hasher)
	format, durMs, ok, err := scanFrameStreamDuration(tee)
	if err != nil {
		return AudioScanResult{}, err
	}
	// Drain any trailing ID3v1/padding bytes so canonical SHA-256 covers the full file.
	if _, err := io.Copy(io.Discard, tee); err != nil {
		return AudioScanResult{}, err
	}
	var sum [32]byte
	copy(sum[:], hasher.Sum(nil))
	if hasKnownHash {
		sum = knownObjectSHA256
	}
	if ok {
		return AudioScanResult{
			Format:            format,
			DurationMs:        durMs,
			Recognized:        true,
			UsedStreamScan:    true,
			RangeRequestsMade: rangeCount,
			CanonicalSHA256:   sum,
			HasCanonicalHash:  true,
		}, nil
	}
	return AudioScanResult{
		Format:            AudioFormatUnknown,
		Recognized:        false,
		RangeRequestsMade: rangeCount,
		CanonicalSHA256:   sum,
		HasCanonicalHash:  true,
	}, nil
}

// EvaluateAudioBillingCheck turns an AudioScanResult and the Worker's reported
// duration into a C6 CheckOutcome (VERIFIED, PENDING+SUSPECTED_MISMATCH, or
// PENDING+RULE_UNCOVERED per N-11 & N-12).
func EvaluateAudioBillingCheck(
	chainID string,
	taskID [32]byte,
	minerDurationMs uint64,
	scan AudioScanResult,
	toleranceBps uint32,
	ruleVersion uint32,
) (CheckOutcome, error) {
	if ruleVersion == 0 {
		ruleVersion = 1
	}
	if !scan.Recognized {
		// N-12 unified rule: proprietary/unrecognized container -> PENDING + RULE_UNCOVERED (100% draw,
		// skip digest comparison per N-11, 0 increment in worker anomaly-rate numerator).
		return CheckOutcome{
			Status:               taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING,
			AttestedBillingUnits: minerDurationMs,
			AnomalyClass:         taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED,
			Reason:               "audio container has no global duration header and no recognized frame sync",
		}, nil
	}
	within, err := AudioDurationWithinTolerance(minerDurationMs, scan.DurationMs, toleranceBps)
	if err != nil {
		return CheckOutcome{}, err
	}
	if within {
		return CheckOutcome{
			Status:               taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_VERIFIED,
			AttestedBillingUnits: minerDurationMs,
			AnomalyClass:         taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED,
		}, nil
	}
	if !scan.HasCanonicalHash {
		return CheckOutcome{}, errors.New("billingcheck: SUSPECTED_MISMATCH audio check requires canonical file SHA-256")
	}
	digest, err := ComputeBillingAttestDigestV2(
		chainID, taskID, UnitKindAudioDurationUnits, scan.DurationMs, scan.CanonicalSHA256, ruleVersion,
	)
	if err != nil {
		return CheckOutcome{}, err
	}
	return CheckOutcome{
		Status:                taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING,
		AttestedBillingUnits:  scan.DurationMs,
		AttestedBillingDigest: digest[:],
		AnomalyClass:          taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
		Reason:                fmt.Sprintf("audio duration mismatch: miner=%dms scanned=%dms", minerDurationMs, scan.DurationMs),
	}, nil
}

func mulDivU64(a, b, den uint64) (uint64, bool) {
	if den == 0 {
		return 0, false
	}
	hi, lo := bits.Mul64(a, b)
	if hi >= den {
		return 0, false
	}
	q, _ := bits.Div64(hi, lo, den)
	return q, true
}

func parseContainerDurationFromHeadTail(head, tail []byte, totalSize uint64) (AudioContainerFormat, uint64, bool) {
	if dur, ok := parseWAVDurationMs(head, totalSize); ok {
		return AudioFormatWAV, dur, true
	}
	if dur, ok := parseFLACDurationMs(head); ok {
		return AudioFormatFLAC, dur, true
	}
	if dur, ok := parseMP4DurationMs(head, tail); ok {
		return AudioFormatMP4, dur, true
	}
	if dur, ok := parseOggDurationMs(head, tail); ok {
		return AudioFormatOgg, dur, true
	}
	return AudioFormatUnknown, 0, false
}

// parseWAVDurationMs parses RIFF....WAVE fmt + data headers in O(1).
func parseWAVDurationMs(head []byte, totalSize uint64) (uint64, bool) {
	if len(head) < 44 || string(head[0:4]) != "RIFF" || string(head[8:12]) != "WAVE" {
		return 0, false
	}
	var byteRate uint32
	var dataBytes uint64
	haveData := false
	pos := 12
	for pos+8 <= len(head) {
		chunkID := string(head[pos : pos+4])
		chunkSize := binary.LittleEndian.Uint32(head[pos+4 : pos+8])
		bodyStart := pos + 8
		if chunkID == "fmt " && bodyStart+16 <= len(head) {
			byteRate = binary.LittleEndian.Uint32(head[bodyStart+8 : bodyStart+12])
		} else if chunkID == "data" {
			dataBytes = uint64(chunkSize)
			if chunkSize == 0xFFFFFFFF && totalSize > uint64(bodyStart) {
				dataBytes = totalSize - uint64(bodyStart)
			}
			haveData = true
			break
		}
		next := bodyStart + int(chunkSize)
		if chunkSize%2 == 1 {
			next++
		}
		if next <= pos {
			break
		}
		pos = next
	}
	if byteRate == 0 || !haveData {
		return 0, false
	}
	return mulDivU64(dataBytes, 1000, uint64(byteRate))
}

// parseFLACDurationMs parses fLaC STREAMINFO block (20-bit sample_rate, 36-bit total_samples).
func parseFLACDurationMs(head []byte) (uint64, bool) {
	if len(head) < 42 || string(head[0:4]) != "fLaC" {
		return 0, false
	}
	blockType := head[4] & 0x7F
	blockLen := int(head[5])<<16 | int(head[6])<<8 | int(head[7])
	if blockType != 0 || blockLen < 34 || len(head) < 8+34 {
		return 0, false
	}
	info := head[8 : 8+34]
	// Bytes 10..17 of STREAMINFO: 20-bit sample rate, 3-bit channels-1, 5-bit bps-1, 36-bit total samples.
	sampleRate := uint64(info[10])<<12 | uint64(info[11])<<4 | uint64(info[12]>>4)
	totalSamples := (uint64(info[13]&0x0F) << 32) |
		(uint64(info[14]) << 24) |
		(uint64(info[15]) << 16) |
		(uint64(info[16]) << 8) |
		uint64(info[17])
	if sampleRate == 0 || totalSamples == 0 {
		return 0, false
	}
	return mulDivU64(totalSamples, 1000, sampleRate)
}

// parseMP4DurationMs locates ISO-BMFF moov -> mvhd in head (faststart) or tail (trailing moov).
func parseMP4DurationMs(head, tail []byte) (uint64, bool) {
	if !looksLikeISOBMFF(head) {
		return 0, false
	}
	if dur, ok := findMVHDDurationMs(head); ok {
		return dur, true
	}
	if len(tail) > 0 && !bytes.Equal(head, tail) {
		if dur, ok := findMVHDDurationMs(tail); ok {
			return dur, true
		}
	}
	return 0, false
}

func looksLikeISOBMFF(head []byte) bool {
	if len(head) < 8 {
		return false
	}
	typ := string(head[4:8])
	return typ == "ftyp" || typ == "moov" || typ == "mdat" || typ == "styp"
}

func findMVHDDurationMs(buf []byte) (uint64, bool) {
	// Search for an 'mvhd' box header [size:4]['m','v','h','d'][version:1][flags:3]...
	idx := 0
	tag := []byte("mvhd")
	for idx+8 <= len(buf) {
		rel := bytes.Index(buf[idx:], tag)
		if rel < 0 {
			return 0, false
		}
		boxTypePos := idx + rel
		idx = boxTypePos + 4
		if boxTypePos < 4 {
			continue
		}
		boxStart := boxTypePos - 4
		boxSize := binary.BigEndian.Uint32(buf[boxStart:boxTypePos])
		body := buf[boxTypePos+4:]
		if len(body) < 20 {
			continue
		}
		ver := body[0]
		switch ver {
		case 0:
			if boxSize < 32 || len(body) < 20 {
				continue
			}
			timescale := uint64(binary.BigEndian.Uint32(body[12:16]))
			duration := uint64(binary.BigEndian.Uint32(body[16:20]))
			if timescale == 0 || duration == 0 || duration == 0xFFFFFFFF {
				continue
			}
			if ms, ok := mulDivU64(duration, 1000, timescale); ok {
				return ms, true
			}
		case 1:
			if boxSize < 44 || len(body) < 32 {
				continue
			}
			timescale := uint64(binary.BigEndian.Uint32(body[20:24]))
			duration := binary.BigEndian.Uint64(body[24:32])
			if timescale == 0 || duration == 0 || duration == ^uint64(0) {
				continue
			}
			if ms, ok := mulDivU64(duration, 1000, timescale); ok {
				return ms, true
			}
		}
	}
	return 0, false
}

// parseOggDurationMs extracts sample rate from the first OggS identification page
// (OpusHead -> 48000 Hz, or Vorbis \x01vorbis) and last valid granule_position from tail.
func parseOggDurationMs(head, tail []byte) (uint64, bool) {
	if len(head) < 36 || string(head[0:4]) != "OggS" {
		return 0, false
	}
	numSegs := int(head[26])
	if len(head) < 27+numSegs {
		return 0, false
	}
	payloadOffset := 27 + numSegs
	payload := head[payloadOffset:]
	var sampleRate uint64
	var preSkip uint64
	switch {
	case len(payload) >= 12 && string(payload[0:8]) == "OpusHead":
		sampleRate = 48_000 // RFC 7845: Ogg Opus granulepos always ticks at 48 kHz
		preSkip = uint64(binary.LittleEndian.Uint16(payload[10:12]))
	case len(payload) >= 16 && payload[0] == 0x01 && string(payload[1:7]) == "vorbis":
		sampleRate = uint64(binary.LittleEndian.Uint32(payload[12:16]))
	default:
		return 0, false
	}
	if sampleRate == 0 {
		return 0, false
	}

	// Scan tail backwards for the last complete OggS page with non-negative granule_position.
	magic := []byte("OggS")
	var lastGranule uint64
	found := false
	for pos := len(tail) - 27; pos >= 0; pos-- {
		if !bytes.Equal(tail[pos:pos+4], magic) || tail[pos+4] != 0 {
			continue
		}
		segs := int(tail[pos+26])
		if pos+27+segs > len(tail) {
			continue
		}
		gp := binary.LittleEndian.Uint64(tail[pos+6 : pos+14])
		if gp == ^uint64(0) || gp == 0 {
			continue
		}
		lastGranule = gp
		found = true
		break
	}
	if !found || lastGranule <= preSkip {
		return 0, false
	}
	return mulDivU64(lastGranule-preSkip, 1000, sampleRate)
}

var (
	mp3BitratesV1L3 = [16]uint32{0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0}
	mp3BitratesV2L3 = [16]uint32{0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0}
	mp3SampleRates  = [4][4]uint32{
		{11025, 12000, 8000, 0},  // MPEG 2.5
		{0, 0, 0, 0},             // reserved
		{22050, 24000, 16000, 0}, // MPEG 2
		{44100, 48000, 32000, 0}, // MPEG 1
	}
	adtsSampleRates = [16]uint32{
		96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050,
		16000, 12000, 11025, 8000, 7350, 0, 0, 0,
	}
)

// scanFrameStreamDuration performs a single streaming zero-DSP frame-header scan
// over VBR/CBR MP3 (Layer III) or ADTS AAC streams.
func scanFrameStreamDuration(r io.Reader) (AudioContainerFormat, uint64, bool, error) {
	const bufCap = 64 << 10
	buf := make([]byte, 0, bufCap)
	tmp := make([]byte, 32<<10)
	eof := false

	fill := func(need int) error {
		for len(buf) < need && !eof {
			n, err := r.Read(tmp)
			if n > 0 {
				buf = append(buf, tmp[:n]...)
			}
			if err == io.EOF {
				eof = true
				break
			}
			if err != nil {
				return err
			}
		}
		return nil
	}

	if err := fill(16); err != nil {
		return AudioFormatUnknown, 0, false, err
	}
	// Skip leading ID3v2 tag if present.
	if len(buf) >= 10 && string(buf[0:3]) == "ID3" {
		tagSize := (int(buf[6]&0x7F) << 21) | (int(buf[7]&0x7F) << 14) | (int(buf[8]&0x7F) << 7) | int(buf[9]&0x7F)
		skip := 10 + tagSize
		for skip > 0 {
			if len(buf) == 0 {
				if eof {
					break
				}
				if err := fill(min(skip, 32<<10)); err != nil {
					return AudioFormatUnknown, 0, false, err
				}
			}
			drop := min(skip, len(buf))
			buf = buf[drop:]
			skip -= drop
		}
	}

	var (
		detectedFormat AudioContainerFormat
		totalSamples   uint64
		streamRate     uint64
		frameCount     uint64
	)

	for {
		if err := fill(16); err != nil {
			return AudioFormatUnknown, 0, false, err
		}
		if len(buf) < 4 {
			break
		}
		// Trailing ID3v1 tag (128 bytes starting with "TAG").
		if frameCount > 0 && len(buf) >= 3 && string(buf[0:3]) == "TAG" {
			break
		}

		// Try ADTS AAC frame first if undetected or ADTS.
		if detectedFormat == "" || detectedFormat == AudioFormatADTS {
			if frameLen, sr, samples, ok := parseADTSHeader(buf); ok {
				if err := fill(frameLen + 2); err != nil {
					return AudioFormatUnknown, 0, false, err
				}
				// Require either EOF right after frame or next valid ADTS sync word on first frame.
				if frameCount > 0 || len(buf) == frameLen || (len(buf) >= frameLen+2 && buf[frameLen] == 0xFF && (buf[frameLen+1]&0xF6) == 0xF0) {
					detectedFormat = AudioFormatADTS
					if streamRate == 0 {
						streamRate = uint64(sr)
					}
					totalSamples += uint64(samples)
					frameCount++
					buf = buf[frameLen:]
					continue
				}
			}
		}

		// Try MP3 Layer III frame if undetected or MP3.
		if detectedFormat == "" || detectedFormat == AudioFormatMP3 {
			if frameLen, sr, samples, isInfoFrame, ok := parseMP3Layer3Header(buf); ok {
				if err := fill(frameLen + 2); err != nil {
					return AudioFormatUnknown, 0, false, err
				}
				if frameCount > 0 || len(buf) == frameLen || (len(buf) >= frameLen+2 && buf[frameLen] == 0xFF && (buf[frameLen+1]&0xE0) == 0xE0) {
					detectedFormat = AudioFormatMP3
					if streamRate == 0 {
						streamRate = uint64(sr)
					}
					if !isInfoFrame {
						totalSamples += uint64(samples)
					}
					frameCount++
					buf = buf[frameLen:]
					continue
				}
			}
		}

		if frameCount == 0 {
			return AudioFormatUnknown, 0, false, nil
		}
		// Advance 1 byte to resync over minor padding at tail.
		buf = buf[1:]
	}

	if frameCount == 0 || streamRate == 0 || totalSamples == 0 {
		return AudioFormatUnknown, 0, false, nil
	}
	durMs, ok := mulDivU64(totalSamples, 1000, streamRate)
	if !ok {
		return AudioFormatUnknown, 0, false, nil
	}
	return detectedFormat, durMs, true, nil
}

func parseADTSHeader(b []byte) (frameLen int, sampleRate uint32, samples uint32, ok bool) {
	if len(b) < 7 {
		return 0, 0, 0, false
	}
	// Syncword 0xFFF (12 bits), layer bits (bits 13..14) MUST be 00 for ADTS AAC!
	if b[0] != 0xFF || (b[1]&0xF6) != 0xF0 {
		return 0, 0, 0, false
	}
	sfIdx := (b[2] >> 2) & 0x0F
	sr := adtsSampleRates[sfIdx]
	if sr == 0 {
		return 0, 0, 0, false
	}
	fl := (int(b[3]&0x03) << 11) | (int(b[4]) << 3) | int((b[5]>>5)&0x07)
	if fl < 7 || fl > 8192 {
		return 0, 0, 0, false
	}
	blocksMinusOne := uint32(b[6] & 0x03)
	return fl, sr, (blocksMinusOne + 1) * 1024, true
}

func parseMP3Layer3Header(b []byte) (frameLen int, sampleRate uint32, samples uint32, isXingInfo bool, ok bool) {
	if len(b) < 4 {
		return 0, 0, 0, false, false
	}
	if b[0] != 0xFF || (b[1]&0xE0) != 0xE0 {
		return 0, 0, 0, false, false
	}
	verID := (b[1] >> 3) & 0x03
	layer := (b[1] >> 1) & 0x03
	if verID == 1 || layer != 1 { // Layer III is 01
		return 0, 0, 0, false, false
	}
	brIdx := (b[2] >> 4) & 0x0F
	srIdx := (b[2] >> 2) & 0x03
	padding := int((b[2] >> 1) & 0x01)
	sr := mp3SampleRates[verID][srIdx]
	if sr == 0 {
		return 0, 0, 0, false, false
	}
	var kbps uint32
	if verID == 3 { // MPEG 1
		kbps = mp3BitratesV1L3[brIdx]
		samples = 1152
		frameLen = int(144*uint64(kbps)*1000/uint64(sr)) + padding
	} else { // MPEG 2 or 2.5
		kbps = mp3BitratesV2L3[brIdx]
		samples = 576
		frameLen = int(72*uint64(kbps)*1000/uint64(sr)) + padding
	}
	if kbps == 0 || frameLen < 24 || frameLen > 4096 {
		return 0, 0, 0, false, false
	}
	// Exclude Xing / Info silent VBR metadata header frame from audio sample sum.
	channelMode := (b[3] >> 6) & 0x03
	sideInfoLen := 32
	if verID == 3 {
		if channelMode == 3 {
			sideInfoLen = 17
		}
	} else {
		if channelMode == 3 {
			sideInfoLen = 9
		} else {
			sideInfoLen = 17
		}
	}
	xingOff := 4 + sideInfoLen
	if len(b) >= xingOff+4 {
		tag := string(b[xingOff : xingOff+4])
		if tag == "Xing" || tag == "Info" {
			isXingInfo = true
		}
	}
	return frameLen, sr, samples, isXingInfo, true
}
