package billingcheck

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

func TestTC602BillingAttestDigestV2GoldenAndSSEInvariance(t *testing.T) {
	sseA := []byte(
		": keep-alive\n" +
			"data: {\"id\":\"chatcmpl-1\",\"created\":1700000001,\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"先思考\"}}]}\n\n" +
			"data: {\"created\":1700000002,\"id\":\"chatcmpl-1\",\"choices\":[{\"index\":0,\"delta\":{\"reasoning_content\":\"再回答\",\"content\":\"你好，\"}}]}\n\n" +
			"data: {\"id\":\"chatcmpl-1\",\"created\":1700000003,\"choices\":[{\"index\":0,\"delta\":{\"content\":\"世界🌍！\",\"tool_calls\":[{\"index\":0,\"function\":{\"name\":\"get_weather\",\"arguments\":\"{\\\"city\\\":\"}}]}}]}\n\n" +
			"data: {\"id\":\"chatcmpl-1\",\"created\":1700000004,\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"Tokyo\\\"}\"}}]}}]}\n\n" +
			"data: [DONE]\n\n",
	)
	sseB := []byte(
		"data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"先思考再回答\",\"content\":\"你好，世界\"},\"index\":0}],\"created\":1999999999,\"id\":\"other-id\"}\r\n\r\n" +
			"data: {\"choices\":[{\"delta\":{\"content\":\"🌍！\",\"tool_calls\":[{\"function\":{\"arguments\":\"{\\\"city\\\":\\\"Tokyo\\\"}\",\"name\":\"get_weather\"},\"index\":0}]},\"index\":0}],\"created\":2000000055}\r\n\r\n" +
			"data: [DONE]\r\n\r\n",
	)

	visA, reasA, callsA, err := ExtractCanonicalSSEContentV2(sseA)
	if err != nil {
		t.Fatalf("ExtractCanonicalSSEContentV2(A): %v", err)
	}
	visB, reasB, callsB, err := ExtractCanonicalSSEContentV2(sseB)
	if err != nil {
		t.Fatalf("ExtractCanonicalSSEContentV2(B): %v", err)
	}

	hashA := CanonicalTextContentHashV2(visA, reasA, callsA)
	hashB := CanonicalTextContentHashV2(visB, reasB, callsB)
	if hashA != hashB {
		t.Fatalf("SSE chunking/timestamp changed canonical content hash: %x vs %x", hashA, hashB)
	}

	var taskID [32]byte
	for i := range taskID {
		taskID[i] = byte(i + 1)
	}
	digest, err := ComputeBillingAttestDigestV2("trueopen-1", taskID, UnitKindTextOutputTokens, 42, hashA, 1)
	if err != nil {
		t.Fatalf("ComputeBillingAttestDigestV2: %v", err)
	}

	// Verify exact byte-level parity with raw H_FIELDS_V1 framing used in wire and node.
	var rawPreimage []byte
	for _, field := range [][]byte{
		[]byte("TRUEOPEN_BILLING_ATTEST_V2"),
		[]byte("trueopen-1"),
		taskID[:],
		binary.BigEndian.AppendUint32(nil, 1),
		binary.BigEndian.AppendUint64(nil, 42),
		hashA[:],
		binary.BigEndian.AppendUint32(nil, 1),
	} {
		rawPreimage = binary.BigEndian.AppendUint64(rawPreimage, uint64(len(field)))
		rawPreimage = append(rawPreimage, field...)
	}
	want := sha256.Sum256(rawPreimage)
	if digest != want {
		t.Fatalf("digest %x != raw H_FIELDS_V1 preimage hash %x", digest, want)
	}
}

func TestTC602CheckTextReceiptBillingMultiByteUTF8StopAndTruncation(t *testing.T) {
	thinkStart := uint32(1)
	thinkEnd := uint32(2)
	// Multi-byte Emoji '🌍' = F0 9F 8C 8D split across token 5 ([F0 9F]) and token 6 ([8C 8D]).
	spec := &TextTemplateSpecV1{
		RuleVersion:       1,
		ThinkStartTokenID: &thinkStart,
		ThinkEndTokenID:   &thinkEnd,
		StopTokenIDs:      map[uint32]bool{7: true},
		EmptySpecialTokenIDs: map[uint32]bool{
			8: true,
		},
		MaxEdgeSpecialTokens: 1,
		StopSequences:        [][]byte{[]byte("<|stop|>")},
		PromptOverheadTokens: 16,
		VocabRawBytes: [][]byte{
			0: nil,
			1: []byte("<think>"),
			2: []byte("</think>"),
			3: []byte("思考"),
			4: []byte("你好"),
			5: {0xF0, 0x9F},
			6: {0x8C, 0x8D},
			7: []byte("<|eot_id|>"),
			8: nil,
			9: []byte("<|stop|>"),
		},
	}

	var taskID [32]byte
	taskID[0] = 0x42

	// 1. Honest multi-byte UTF-8 split + thinking block + stop token -> VERIFIED.
	tokens := []uint32{1, 3, 2, 4, 5, 6, 7}
	forwardedHash := CanonicalTextContentHashV2([]byte("你好🌍"), []byte("思考"), nil)
	out, err := CheckTextReceiptBilling(spec, TextReceiptCheckInput{
		ChainID:               "trueopen-1",
		TaskID:                taskID,
		ReceiptGeneratedUnits: uint64(len(tokens)),
		MaxOutputTokens:       64,
		ExpectedTokenIDsHash:  GeneratedTokenIDsHashV1(tokens),
		TokenIDs:              tokens,
		ForwardedContentHash:  forwardedHash,
		MinerInputTokens:      20,
		PromptUTF8Bytes:       12,
	})
	if err != nil {
		t.Fatalf("CheckTextReceiptBilling honest: %v", err)
	}
	if out.Status != taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_VERIFIED ||
		out.AnomalyClass != taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED ||
		len(out.AttestedBillingDigest) != 0 {
		t.Fatalf("expected VERIFIED with empty digest, got %+v", out)
	}

	// 2. max_output_tokens truncating 4-byte Emoji mid-character (leaves [F0 9F] at tail) -> VERIFIED (0% false alarm).
	truncTokens := []uint32{4, 5} // "你好" + [F0 9F]
	truncHash := CanonicalTextContentHashV2([]byte("你好"), nil, nil)
	outTrunc, err := CheckTextReceiptBilling(spec, TextReceiptCheckInput{
		ChainID:               "trueopen-1",
		TaskID:                taskID,
		ReceiptGeneratedUnits: 2,
		MaxOutputTokens:       2,
		ExpectedTokenIDsHash:  GeneratedTokenIDsHashV1(truncTokens),
		TokenIDs:              truncTokens,
		ForwardedContentHash:  truncHash,
	})
	if err != nil {
		t.Fatalf("CheckTextReceiptBilling truncated UTF-8: %v", err)
	}
	if outTrunc.Status != taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_VERIFIED {
		t.Fatalf("expected half-character UTF-8 truncation at max_output_tokens to pass VERIFIED, got %+v", outTrunc)
	}

	// 3. Protocol stop_sequences ("<|stop|>") stripped from forwarded SSE stream -> VERIFIED.
	stopSeqTokens := []uint32{4, 9}
	outStopSeq, err := CheckTextReceiptBilling(spec, TextReceiptCheckInput{
		ChainID:               "trueopen-1",
		TaskID:                taskID,
		ReceiptGeneratedUnits: 2,
		MaxOutputTokens:       64,
		ExpectedTokenIDsHash:  GeneratedTokenIDsHashV1(stopSeqTokens),
		TokenIDs:              stopSeqTokens,
		ForwardedContentHash:  CanonicalTextContentHashV2([]byte("你好"), nil, nil),
	})
	if err != nil || outStopSeq.Status != taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_VERIFIED {
		t.Fatalf("expected stop_sequences match to pass VERIFIED, got %+v err=%v", outStopSeq, err)
	}

	// 4. Negative: Miner appends trailing garbage tokens after stop token 7 -> PENDING + SUSPECTED_MISMATCH + 32B digest.
	paddedTokens := []uint32{4, 7, 4, 4}
	outPad, err := CheckTextReceiptBilling(spec, TextReceiptCheckInput{
		ChainID:               "trueopen-1",
		TaskID:                taskID,
		ReceiptGeneratedUnits: uint64(len(paddedTokens)),
		MaxOutputTokens:       64,
		ExpectedTokenIDsHash:  GeneratedTokenIDsHashV1(paddedTokens),
		TokenIDs:              paddedTokens,
		ForwardedContentHash:  CanonicalTextContentHashV2([]byte("你好"), nil, nil),
	})
	if err != nil {
		t.Fatalf("CheckTextReceiptBilling trailing stop inflation: %v", err)
	}
	if outPad.Status != taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING ||
		outPad.AnomalyClass != taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH ||
		outPad.AttestedBillingUnits != 2 ||
		len(outPad.AttestedBillingDigest) != 32 {
		t.Fatalf("expected PENDING + SUSPECTED_MISMATCH (units=2, 32B digest), got %+v", outPad)
	}
	batchEntry := outPad.ApplyToBatchEntry(nil, false)
	if len(batchEntry.GetAttestedBillingDigest()) != 32 ||
		batchEntry.GetBillingAnomalyClass() != taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH {
		t.Fatalf("BatchReceiptEntryV1 C6 fields (tags 5, 6) not populated: %+v", batchEntry)
	}
	slowAtt := outPad.ApplyToSlowAttestation(taskID[:], false)
	if len(slowAtt.GetAttestedBillingDigest()) != 32 ||
		slowAtt.GetBillingAnomalyClass() != taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH {
		t.Fatalf("SlowReceiptAttestationV1 C6 fields (tags 10, 11) not populated: %+v", slowAtt)
	}

	// 5. Negative: Prompt input token inflation above utf8_bytes + template_overhead -> SUSPECTED_MISMATCH.
	outPrompt, err := CheckTextReceiptBilling(spec, TextReceiptCheckInput{
		ChainID:               "trueopen-1",
		TaskID:                taskID,
		ReceiptGeneratedUnits: uint64(len(tokens)),
		TokenIDs:              tokens,
		ForwardedContentHash:  forwardedHash,
		MinerInputTokens:      100,
		PromptUTF8Bytes:       12, // max allowed = 12 + 16 = 28
	})
	if err != nil || outPrompt.AnomalyClass != taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH {
		t.Fatalf("expected prompt token inflation to flag SUSPECTED_MISMATCH, got %+v err=%v", outPrompt, err)
	}

	// 6. Uncovered rule / open model circuit breaker -> PENDING + RULE_UNCOVERED (empty digest per N-11).
	outBreaker, err := CheckTextReceiptBilling(spec, TextReceiptCheckInput{
		ChainID:               "trueopen-1",
		TaskID:                taskID,
		ReceiptGeneratedUnits: uint64(len(paddedTokens)),
		TokenIDs:              paddedTokens,
		ForwardedContentHash:  forwardedHash,
		ModelBreakerOpen:      true,
	})
	if err != nil {
		t.Fatalf("CheckTextReceiptBilling breaker open: %v", err)
	}
	if outBreaker.Status != taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING ||
		outBreaker.AnomalyClass != taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED ||
		len(outBreaker.AttestedBillingDigest) != 0 {
		t.Fatalf("expected PENDING + RULE_UNCOVERED with empty digest when breaker open, got %+v", outBreaker)
	}
}

func buildSyntheticWAV(byteRate, dataBytes uint32) []byte {
	buf := make([]byte, 44+128) // header + small sample slice
	copy(buf[0:4], "RIFF")
	binary.LittleEndian.PutUint32(buf[4:8], 36+dataBytes)
	copy(buf[8:12], "WAVE")
	copy(buf[12:16], "fmt ")
	binary.LittleEndian.PutUint32(buf[16:20], 16)
	binary.LittleEndian.PutUint16(buf[20:22], 1) // PCM
	binary.LittleEndian.PutUint16(buf[22:24], 1) // mono
	binary.LittleEndian.PutUint32(buf[24:28], byteRate/2)
	binary.LittleEndian.PutUint32(buf[28:32], byteRate)
	binary.LittleEndian.PutUint16(buf[32:34], 2)
	binary.LittleEndian.PutUint16(buf[34:36], 16)
	copy(buf[36:40], "data")
	binary.LittleEndian.PutUint32(buf[40:44], dataBytes)
	return buf
}

func buildSyntheticFLAC(sampleRate uint32, totalSamples uint64) []byte {
	buf := make([]byte, 42)
	copy(buf[0:4], "fLaC")
	buf[4] = 0x80 // last-metadata-block + STREAMINFO (0)
	buf[5], buf[6], buf[7] = 0, 0, 34
	info := buf[8:42]
	info[10] = byte(sampleRate >> 12)
	info[11] = byte(sampleRate >> 4)
	info[12] = byte((sampleRate & 0x0F) << 4)
	info[13] = byte((totalSamples >> 32) & 0x0F)
	info[14] = byte(totalSamples >> 24)
	info[15] = byte(totalSamples >> 16)
	info[16] = byte(totalSamples >> 8)
	info[17] = byte(totalSamples)
	return buf
}

func buildSyntheticOggOpus(granulePos uint64, preSkip uint16) []byte {
	// Page 1: OpusHead identification header
	opusHead := make([]byte, 19)
	copy(opusHead[0:8], "OpusHead")
	opusHead[8] = 1 // version
	opusHead[9] = 2 // channels
	binary.LittleEndian.PutUint16(opusHead[10:12], preSkip)
	binary.LittleEndian.PutUint32(opusHead[12:16], 48000)

	page1 := make([]byte, 28+len(opusHead))
	copy(page1[0:4], "OggS")
	page1[5] = 0x02 // BOS
	page1[26] = 1   // 1 segment
	page1[27] = byte(len(opusHead))
	copy(page1[28:], opusHead)

	// Page 2: EOS audio page carrying granulePos
	page2 := make([]byte, 28+16)
	copy(page2[0:4], "OggS")
	page2[5] = 0x04 // EOS
	binary.LittleEndian.PutUint64(page2[6:14], granulePos)
	page2[26] = 1
	page2[27] = 16
	return append(page1, page2...)
}

func buildMVHDBox(timescale, duration uint32) []byte {
	mvhd := make([]byte, 32)
	binary.BigEndian.PutUint32(mvhd[0:4], 32)
	copy(mvhd[4:8], "mvhd")
	// version 0: body[12:16] = timescale, body[16:20] = duration -> offsets 20..28
	binary.BigEndian.PutUint32(mvhd[20:24], timescale)
	binary.BigEndian.PutUint32(mvhd[24:28], duration)

	moov := make([]byte, 8+len(mvhd))
	binary.BigEndian.PutUint32(moov[0:4], uint32(len(moov)))
	copy(moov[4:8], "moov")
	copy(moov[8:], mvhd)
	return moov
}

// buildMPEG1Layer3Frame constructs a valid 417-byte MPEG-1 Layer III 128 kbps 44100 Hz frame (1152 samples).
func buildMPEG1Layer3Frame() []byte {
	// frameLen = int(144 * 128000 / 44100) = 417 bytes
	frame := make([]byte, 417)
	frame[0] = 0xFF
	frame[1] = 0xFB // sync 111 + MPEG1 (11) + Layer III (01) + no CRC (1)
	frame[2] = 0x90 // brIdx=9 (128 kbps), srIdx=0 (44100 Hz), padding=0
	frame[3] = 0x00 // stereo
	for i := 4; i < len(frame); i++ {
		frame[i] = byte(i & 0x7F)
	}
	return frame
}

// buildADTSFrame constructs a valid 256-byte ADTS AAC 48000 Hz frame (1024 samples).
func buildADTSFrame() []byte {
	const fl = 256
	frame := make([]byte, fl)
	frame[0] = 0xFF
	frame[1] = 0xF1 // sync 0xFFF, MPEG-4, layer 00, no CRC
	frame[2] = (1 << 6) | (3 << 2) // AAC-LC, sfIdx=3 (48000 Hz)
	frame[3] = (2 << 6) | byte((fl>>11)&0x03)
	frame[4] = byte((fl >> 3) & 0xFF)
	frame[5] = byte((fl&0x07)<<5) | 0x1F
	frame[6] = 0xFC // blocksMinusOne = 0 -> 1024 samples
	return frame
}

func TestTC603AudioDurationInlineAndLargeObjectRangeAndStreamScan(t *testing.T) {
	var taskID [32]byte
	taskID[0] = 0x99

	// 1. Inline audio formats: WAV (10s), FLAC (12s), Ogg Opus (8s), ADTS AAC (~6.4s), Proprietary (RULE_UNCOVERED).
	wavScan := ScanInlineAudio(buildSyntheticWAV(32000, 320000))
	if !wavScan.Recognized || wavScan.Format != AudioFormatWAV || wavScan.DurationMs != 10_000 {
		t.Fatalf("unexpected WAV scan: %+v", wavScan)
	}
	flacScan := ScanInlineAudio(buildSyntheticFLAC(48000, 48000*12))
	if !flacScan.Recognized || flacScan.Format != AudioFormatFLAC || flacScan.DurationMs != 12_000 {
		t.Fatalf("unexpected FLAC scan: %+v", flacScan)
	}
	oggScan := ScanInlineAudio(buildSyntheticOggOpus(48000*8+312, 312))
	if !oggScan.Recognized || oggScan.Format != AudioFormatOgg || oggScan.DurationMs != 8_000 {
		t.Fatalf("unexpected Ogg Opus scan: %+v", oggScan)
	}
	adtsRaw := bytes.Repeat(buildADTSFrame(), 300) // 300 * 1024 / 48000 = 6.4s = 6400 ms
	adtsScan := ScanInlineAudio(adtsRaw)
	if !adtsScan.Recognized || adtsScan.Format != AudioFormatADTS || adtsScan.DurationMs != 6_400 {
		t.Fatalf("unexpected ADTS scan: %+v", adtsScan)
	}
	unknownScan := ScanInlineAudio([]byte("PROPRIETARY_CODEC_V9_NO_HEADER_BYTES_0123456789"))
	if unknownScan.Recognized {
		t.Fatalf("expected unknown codec to be unrecognized: %+v", unknownScan)
	}
	unkOutcome, err := EvaluateAudioBillingCheck("trueopen-1", taskID, 15_000, unknownScan, 200, 1)
	if err != nil || unkOutcome.Status != taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING ||
		unkOutcome.AnomalyClass != taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED ||
		len(unkOutcome.AttestedBillingDigest) != 0 {
		t.Fatalf("expected unknown audio codec -> PENDING + RULE_UNCOVERED (empty digest), got %+v err=%v", unkOutcome, err)
	}

	// 2. Large 24 MiB (> 8 MiB) M4A with moov/mvhd placed at the TAIL after a 24 MiB mdat box (N-12)!
	// Must issue ONLY two 64 KiB HTTP Range GETs and ZERO full-object GETs!
	const largeM4ASize = 24 << 20 // 25,165,824 bytes (> 8 MiB)
	ftyp := make([]byte, 24)
	binary.BigEndian.PutUint32(ftyp[0:4], 24)
	copy(ftyp[4:8], "ftyp")
	copy(ftyp[8:12], "M4A ")
	moovTail := buildMVHDBox(48000, 48000*180) // 180,000 ms (3 minutes)
	knownM4AHash := sha256.Sum256([]byte("virtual-24mib-m4a-object-digest"))

	var m4aRangeReqs, m4aFullReqs atomic.Int32
	m4aSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rng := r.Header.Get("Range")
		if rng == "" {
			m4aFullReqs.Add(1)
			http.Error(w, "unexpected full object GET on M4A", http.StatusInternalServerError)
			return
		}
		m4aRangeReqs.Add(1)
		parts := strings.Split(strings.TrimPrefix(rng, "bytes="), "-")
		start, _ := strconv.ParseUint(parts[0], 10, 64)
		end, _ := strconv.ParseUint(parts[1], 10, 64)
		out := make([]byte, end-start+1)
		for pos := start; pos <= end; pos++ {
			switch {
			case pos < uint64(len(ftyp)):
				out[pos-start] = ftyp[pos]
			case pos >= uint64(largeM4ASize-len(moovTail)):
				out[pos-start] = moovTail[pos-uint64(largeM4ASize-len(moovTail))]
			default:
				out[pos-start] = 0
			}
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, largeM4ASize))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(out)
	}))
	defer m4aSrv.Close()

	src := &HTTPObjectRangeSource{Client: m4aSrv.Client()}
	m4aScan, err := ScanLargeAudioObject(context.Background(), src, m4aSrv.URL+"/asr_24m.m4a", largeM4ASize, knownM4AHash, true)
	if err != nil {
		t.Fatalf("ScanLargeAudioObject(24 MiB tail-moov M4A): %v", err)
	}
	if !m4aScan.Recognized || m4aScan.Format != AudioFormatMP4 || !m4aScan.UsedRangeOnly || m4aScan.DurationMs != 180_000 {
		t.Fatalf("unexpected 24 MiB M4A scan result: %+v", m4aScan)
	}
	if gotRange, gotFull := m4aRangeReqs.Load(), m4aFullReqs.Load(); gotRange != 2 || gotFull != 0 {
		t.Fatalf("expected exactly 2 64KiB Range GETs and 0 full GETs on 24 MiB M4A, got range=%d full=%d", gotRange, gotFull)
	}

	// Honest miner reports 181,500 ms (within 200 bps = 3,600 ms of 180,000 ms) -> VERIFIED.
	okAudio, err := EvaluateAudioBillingCheck("trueopen-1", taskID, 181_500, m4aScan, 200, 1)
	if err != nil || okAudio.Status != taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_VERIFIED {
		t.Fatalf("expected honest 24 MiB M4A duration within 200 bps to pass VERIFIED, got %+v err=%v", okAudio, err)
	}
	// Dishonest miner inflates duration to 240,000 ms (+33%) -> PENDING + SUSPECTED_MISMATCH + 32B digest.
	badAudio, err := EvaluateAudioBillingCheck("trueopen-1", taskID, 240_000, m4aScan, 200, 1)
	if err != nil || badAudio.Status != taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING ||
		badAudio.AnomalyClass != taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH ||
		badAudio.AttestedBillingUnits != 180_000 || len(badAudio.AttestedBillingDigest) != 32 {
		t.Fatalf("expected inflated audio duration -> PENDING + SUSPECTED_MISMATCH, got %+v err=%v", badAudio, err)
	}

	// 3. Large > 8 MiB headerless MP3 object (22,000 frames * 417 B = 9,174,000 B > 8 MiB):
	// Head/tail 64 KiB Range check finds no container header and falls back to 1 zero-disk streaming scan!
	oneFrame := buildMPEG1Layer3Frame()
	const mp3Frames = 22_000
	mp3Bytes := bytes.Repeat(oneFrame, mp3Frames)
	wantMP3Hash := sha256.Sum256(mp3Bytes)
	wantMP3Ms := uint64(mp3Frames) * 1152 * 1000 / 44100 // 574,693 ms

	var mp3RangeReqs, mp3StreamReqs atomic.Int32
	mp3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rng := r.Header.Get("Range")
		if rng != "" {
			mp3RangeReqs.Add(1)
			parts := strings.Split(strings.TrimPrefix(rng, "bytes="), "-")
			start, _ := strconv.ParseUint(parts[0], 10, 64)
			end, _ := strconv.ParseUint(parts[1], 10, 64)
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(mp3Bytes[start : end+1])
			return
		}
		mp3StreamReqs.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(mp3Bytes)
	}))
	defer mp3Srv.Close()

	mp3Scan, err := ScanLargeAudioObject(context.Background(), &HTTPObjectRangeSource{Client: mp3Srv.Client()}, mp3Srv.URL+"/asr_9m.mp3", uint64(len(mp3Bytes)), [32]byte{}, false)
	if err != nil {
		t.Fatalf("ScanLargeAudioObject(9 MiB MP3): %v", err)
	}
	if !mp3Scan.Recognized || mp3Scan.Format != AudioFormatMP3 || !mp3Scan.UsedStreamScan ||
		mp3Scan.DurationMs != wantMP3Ms || mp3Scan.CanonicalSHA256 != wantMP3Hash {
		t.Fatalf("unexpected 9 MiB MP3 stream scan: got %+v, want dur=%d hash=%x", mp3Scan, wantMP3Ms, wantMP3Hash)
	}
	if mp3RangeReqs.Load() != 2 || mp3StreamReqs.Load() != 1 {
		t.Fatalf("expected 2 Range probes + 1 streaming fallback GET for 9 MiB headerless MP3, got range=%d stream=%d",
			mp3RangeReqs.Load(), mp3StreamReqs.Load())
	}
}

func TestTC604WorkerAnomalyTrackerPassWriteBackOutageExemptionAndModelBreaker(t *testing.T) {
	// 1. Default-off tracker always returns 10000 bps and unpaused.
	off := NewAnomalyTracker(AnomalyTrackerConfig{Enabled: false})
	stOff := off.RecordOrder(OrderBillingSample{
		TaskID:       "t0",
		Worker:       "w1",
		ModelID:      "m1",
		Height:       100,
		AnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
	})
	if stOff.MultiplierBps != PriorityMultiplierNormalBps || stOff.Paused || off.IsModelBreakerOpen("m1") {
		t.Fatalf("disabled tracker must be a pure no-op: %+v", stOff)
	}

	tr := NewAnomalyTracker(AnomalyTrackerConfig{
		Enabled:                true,
		MinSamples:             100,
		WindowOrders:           500,
		ModelBreakerMinWorkers: 3,
		ModelBreakerShareBps:   2500,
	})

	// 2. Minimum sample floor (< 100 orders): even 20 anomalies in 99 orders stays at 10000 bps.
	for i := 0; i < 99; i++ {
		cls := taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED
		if i < 20 {
			cls = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH
		}
		st := tr.RecordOrder(OrderBillingSample{
			TaskID:       fmt.Sprintf("warm-%d", i),
			Worker:       "w-under-100",
			ModelID:      "model-A",
			Height:       100,
			AnomalyClass: cls,
		})
		if st.MultiplierBps != PriorityMultiplierNormalBps || st.Paused {
			t.Fatalf("below MinSamples=100 must never demote (i=%d): %+v", i, st)
		}
	}

	// 3. Outage/disconnect slow-channel self-rescue receipts and RULE_UNCOVERED samples count 0 in numerator.
	for i := 0; i < 120; i++ {
		var sample OrderBillingSample
		sample.TaskID = fmt.Sprintf("exempt-%d", i)
		sample.Worker = "w-exempt"
		sample.ModelID = "model-A"
		sample.Height = 200
		if i%2 == 0 {
			sample.IsUnforwardedSlowReceipt = true
			sample.DuringOutageOrDisconnect = true
		} else {
			sample.AnomalyClass = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED
		}
		st := tr.RecordOrder(sample)
		if st.AnomalyCount != 0 || st.MultiplierBps != PriorityMultiplierNormalBps {
			t.Fatalf("outage self-rescue & RULE_UNCOVERED must count 0 anomalies: %+v", st)
		}
	}

	// 4. Exact binomial demotion tiers + EventTaskAuditConcluded(PASS) write-back recovery!
	// Seed 3 clean reference workers on model-A so model median baseline stays 0.5% (5000 ppm).
	for _, refW := range []string{"w-clean-1", "w-clean-2", "w-clean-3", "w-clean-4"} {
		for i := 0; i < 100; i++ {
			tr.RecordOrder(OrderBillingSample{
				TaskID:  fmt.Sprintf("%s-%d", refW, i),
				Worker:  refW,
				ModelID: "model-A",
				Height:  300,
			})
		}
	}

	// Worker w-target: 95 clean + 5 SUSPECTED_MISMATCH:
	//   - At 4/99..100: Pr[Binom(100, 0.005) >= 4] = 0.001666 > 1e-3 -> stays 10000 bps (proving exact binomial tail!)
	//   - At 5/100 (5.0% = 50,000 ppm): Pr[Binom(100, 0.005) >= 5] = 0.000172 < 1e-3 (and >= 1e-5) -> Mild demotion (5000 bps / 0.5x).
	for i := 0; i < 95; i++ {
		tr.RecordOrder(OrderBillingSample{
			TaskID:  fmt.Sprintf("wt-clean-%d", i),
			Worker:  "w-target",
			ModelID: "model-A",
			Height:  300,
		})
	}
	var st WorkerBillingStatus
	for i := 0; i < 5; i++ {
		st = tr.RecordOrder(OrderBillingSample{
			TaskID:       fmt.Sprintf("wt-sus-%d", i),
			Worker:       "w-target",
			ModelID:      "model-A",
			Height:       300,
			AnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
		})
	}
	if st.MultiplierBps != PriorityMultiplierMildBps || st.Paused {
		t.Fatalf("expected 5/100 anomalies (P_tail=1.72e-4 < 1e-3) -> 5000 bps mild demotion, got %+v", st)
	}

	// Chain concludes PASS on 4 of those 5 suspected orders -> write-back decrements AnomalyCount from 5 to 1 -> 10000 bps!
	for i := 0; i < 4; i++ {
		st = tr.OnAuditConcluded(
			"model-A", "w-target", fmt.Sprintf("wt-sus-%d", i),
			taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS, false, 310,
		)
	}
	if st.AnomalyCount != 1 || st.MultiplierBps != PriorityMultiplierNormalBps || st.Paused {
		t.Fatalf("expected PASS write-back to restore AnomalyCount=1 and 10000 bps, got %+v", st)
	}

	// Push w-target to Heavy demotion (1000 bps / 0.1x) at 7/106 (~6.6%, excess > 4.0%, P_tail=1.44e-6 < 1e-5) and then Pause (>10.5%, P_tail < 1e-7):
	for i := 0; i < 6; i++ {
		st = tr.RecordOrder(OrderBillingSample{
			TaskID:       fmt.Sprintf("wt-heavy-%d", i),
			Worker:       "w-target",
			ModelID:      "model-A",
			Height:       320,
			AnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
		})
	}
	if st.MultiplierBps != PriorityMultiplierHeavyBps || st.Paused {
		t.Fatalf("expected heavy demotion 1000 bps, got %+v", st)
	}

	// Push past +10.0% excess -> first pause trip (3,600 blocks = 30 min), then post-cooldown repeat trip (172,800 blocks = 24h + AlertP1).
	for i := 0; i < 8; i++ {
		st = tr.RecordOrder(OrderBillingSample{
			TaskID:       fmt.Sprintf("wt-pause-%d", i),
			Worker:       "w-target",
			ModelID:      "model-A",
			Height:       400,
			AnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
		})
	}
	if !st.Paused || st.MultiplierBps != PriorityMultiplierPausedBps || st.PausedUntilBlock != 400+DefaultPauseFirstBlocks {
		t.Fatalf("expected 30-min first pause until %d, got %+v", 400+DefaultPauseFirstBlocks, st)
	}
	// After first pause expires at height 4001, another confirmed anomaly trips 24h repeat pause + AlertP1!
	stRepeat := tr.RecordOrder(OrderBillingSample{
		TaskID:       "wt-repeat-trip",
		Worker:       "w-target",
		ModelID:      "model-A",
		Height:       400 + DefaultPauseFirstBlocks + 5,
		AnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
	})
	wantRepeatEnd := 400 + DefaultPauseFirstBlocks + 5 + DefaultPauseRepeatBlocks
	if !stRepeat.Paused || !stRepeat.AlertP1 || stRepeat.PausedUntilBlock != wantRepeatEnd {
		t.Fatalf("expected 24h repeat pause until %d with AlertP1=true, got %+v", wantRepeatEnd, stRepeat)
	}

	// 5. Model-level rule circuit breaker (C6 §3.3.2): when an engine/tokenizer rule bug causes
	// >= 3 workers (>= 25% of active workers on model-B) to simultaneously exceed threshold,
	// ModelBillingRuleBreaker("model-B") opens and protects ALL honest miners at 10000 bps!
	for _, wName := range []string{"mB-w1", "mB-w2", "mB-w3", "mB-w4"} {
		for i := 0; i < 100; i++ {
			cls := taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED
			if wName != "mB-w4" && i < 8 { // 3 of 4 workers (75% >= 25%, count 3 >= 3) report 8% mismatch
				cls = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH
			}
			tr.RecordOrder(OrderBillingSample{
				TaskID:       fmt.Sprintf("%s-%d", wName, i),
				Worker:       wName,
				ModelID:      "model-B",
				Height:       500,
				AnomalyClass: cls,
			})
		}
	}
	if !tr.IsModelBreakerOpen("model-B") {
		t.Fatal("expected ModelBillingRuleBreaker(model-B) to open when 3 of 4 workers trip simultaneously")
	}
	for _, wName := range []string{"mB-w1", "mB-w2", "mB-w3", "mB-w4"} {
		stB := tr.Status("model-B", wName, 500)
		if stB.Paused || stB.MultiplierBps != PriorityMultiplierNormalBps || !stB.ModelBreakerOpen {
			t.Fatalf("expected open model breaker to restore %s to 10000 bps unpaused, got %+v", wName, stB)
		}
	}
}
