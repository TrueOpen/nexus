package diffusion

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
)

// Speech generation (task type SPEECH_GENERATION, registry entry kind "speech") follows wire's
// docs/ANCHOR_SPEECH_GENERATION_V1.md: the same profile class, receipt and whole-file upload as
// image and video, with a phoneme order input, input length tiers, a canonical WAV file and an
// "AUD1" file leaf in a tree sized by the file's sample count.

const (
	// KindSpeech is the registry entry kind of a text-to-speech model.
	KindSpeech = "speech"
	// SpeechInputPhonemes is the only speech input form of this contract version.
	SpeechInputPhonemes = "phonemes"
	// MediaTypeAudioWAV is the required OUTPUT media type for SPEECH_GENERATION orders.
	MediaTypeAudioWAV = "audio/wav"

	// WAVHeaderBytes is the length of the canonical WAV header.
	WAVHeaderBytes = 44
	// maxWAVDataBytes keeps the RIFF size field (36 + D) inside 32 bits.
	maxWAVDataBytes = math.MaxUint32 - 36
)

// SpeechParams is the verified `speech` block of a speech registry entry.
type SpeechParams struct {
	Input        string
	SampleRate   uint64
	Channels     uint64
	ChunkSamples uint64
	Voices       []string
	Alphabet     string

	// The members of the text input forms (lengths in weighted units): languages, the longest
	// instruction, and for qwen-clone the voice profile's shape and bounds.
	Languages       []string
	InstructMax     uint64
	SpkEmbDim       uint64
	SpkEmbAbsMax    uint64
	CodebookSize    uint64
	RefFramesMin    uint64
	RefFramesMax    uint64
	RefTextMaxUnits uint64
	// SamplesPerFrame (text forms) is the number of sample frames one model frame decodes to.
	SamplesPerFrame uint64
	// VoicePromptPolicy is the optional voice_prompt_policy of a qwen-clone entry ("", "adr0047", or "legacy").
	VoicePromptPolicy string
}

// SpeechInput is a validated speech order input: phonemes and voice for the phonemes form, or
// text, language and the members of a text form (Form names it, empty for phonemes).
type SpeechInput struct {
	Phonemes string
	Voice    string
	Seed     int64

	Form              string
	Text              string
	Language          string
	Instruct          *string
	VoicePrompt       *VoicePrompt
	VoicePromptSHA256 string
}

// RequestError reports why a task has no checker request (wire contract section 4), with the
// contract's refusal code.
type RequestError struct {
	Code   string
	Detail string
}

func (e *RequestError) Error() string {
	return fmt.Sprintf("%s: %s: %s", ErrInvalidOrder.Error(), e.Code, e.Detail)
}

// Unwrap allows callers to match RequestError against ErrInvalidOrder.
func (e *RequestError) Unwrap() error { return ErrInvalidOrder }

// The refusal codes of a speech request, in the order they are checked.
const (
	RequestWorkUnitsNotRegistered = "work_units_not_registered"
	RequestSpecTaskTypeMismatch   = "spec_does_not_match_task_type"
	RequestVoiceNotRegistered     = "voice_not_registered"
	RequestPhonemeNotInAlphabet   = "phoneme_not_in_alphabet"
	RequestLengthNotInSpec        = "length_not_in_spec"
)

// IsSpeech reports whether the entry is a speech entry.
func (e Entry) IsSpeech() bool { return e.Kind == KindSpeech }

// ParseSpeechOrderInput strictly validates a speech order input JSON payload in the contract's
// rejection order:
//  1. invalid_utf8 (raw bytes)
//  2. not_json
//  3. not_object
//  4. duplicate_key
//  5. unknown_key, then missing_key
//  6. wrong_type (every member is a string)
//  7. invalid_utf8 (unpaired surrogate escape)
//  8. phonemes_empty, then voice_empty, then seed_format, then seed_range
//
// The rules that need the registry (voice, alphabet, length) are CheckSpeechRequest's.
func ParseSpeechOrderInput(raw []byte) (SpeechInput, error) {
	if !utf8.Valid(raw) {
		return SpeechInput{}, &InputError{Code: "invalid_utf8", Detail: "input bytes are not valid UTF-8"}
	}
	p := jsonParser{src: raw}
	val, err := p.parseValue()
	if err != nil {
		return SpeechInput{}, &InputError{Code: "not_json", Detail: err.Error()}
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return SpeechInput{}, &InputError{Code: "not_json", Detail: "trailing data after JSON value"}
	}
	obj, ok := val.(*jsonObject)
	if !ok {
		return SpeechInput{}, &InputError{Code: "not_object", Detail: "input must be a JSON object"}
	}
	members := make(map[string]jsonMember, len(obj.members))
	for _, m := range obj.members {
		if _, exists := members[m.key]; exists {
			return SpeechInput{}, &InputError{Code: "duplicate_key", Detail: fmt.Sprintf("duplicate member %q", m.key)}
		}
		members[m.key] = m
	}
	keys := []string{"phonemes", "voice", "seed"}
	for _, m := range obj.members {
		if m.key != keys[0] && m.key != keys[1] && m.key != keys[2] {
			return SpeechInput{}, &InputError{Code: "unknown_key", Detail: fmt.Sprintf("unknown member %q", m.key)}
		}
	}
	for _, required := range keys {
		if _, exists := members[required]; !exists {
			return SpeechInput{}, &InputError{Code: "missing_key", Detail: fmt.Sprintf("missing member %q", required)}
		}
	}
	values := make(map[string]jsonString, len(keys))
	for _, key := range keys {
		text, ok := members[key].val.(jsonString)
		if !ok {
			return SpeechInput{}, &InputError{Code: "wrong_type", Detail: key + " must be a string"}
		}
		values[key] = text
	}
	for _, key := range keys {
		if values[key].badSurrogate {
			return SpeechInput{}, &InputError{Code: "invalid_utf8", Detail: "unpaired surrogate in string value"}
		}
	}
	if values["phonemes"].value == "" {
		return SpeechInput{}, &InputError{Code: "phonemes_empty", Detail: "phonemes must not be empty"}
	}
	if values["voice"].value == "" {
		return SpeechInput{}, &InputError{Code: "voice_empty", Detail: "voice must not be empty"}
	}
	seed := values["seed"].value
	if !isCanonicalUnsignedDecimal(seed) {
		return SpeechInput{}, &InputError{Code: "seed_format", Detail: "seed must be a canonical unsigned decimal string"}
	}
	seedVal, err := strconv.ParseUint(seed, 10, 64)
	if err != nil || seedVal > math.MaxInt64 {
		return SpeechInput{}, &InputError{Code: "seed_range", Detail: "seed must be in [0, 2^63)"}
	}
	return SpeechInput{Phonemes: values["phonemes"].value, Voice: values["voice"].value, Seed: int64(seedVal)}, nil
}

// CheckSpeechRequest applies the request rules of the contract's section 4 to a parsed input: it
// returns the spec the order's W names and the input's length in units, or a *RequestError naming
// the first refusal. Units are Unicode code points of phonemes.
func (e Entry) CheckSpeechRequest(w uint64, taskType sharedv1.TaskType, input SpeechInput) (Spec, uint64, error) {
	spec, err := e.SpecByWorkUnits(w, taskType)
	if err != nil {
		return Spec{}, 0, err
	}
	if !e.IsSpeech() || e.IsTranscribe() || e.Speech == nil {
		return Spec{}, 0, &RequestError{Code: RequestSpecTaskTypeMismatch, Detail: fmt.Sprintf("entry %q is not a speech generation entry", e.Name)}
	}
	if IsQwenSpeechForm(e.Speech.Input) || input.Form != "" {
		units, err := e.checkQwenRequest(input)
		if err != nil {
			return Spec{}, 0, err
		}
		return e.speechSpecFits(spec, units, w)
	}
	known := false
	for _, voice := range e.Speech.Voices {
		if voice == input.Voice {
			known = true
			break
		}
	}
	if !known {
		return Spec{}, 0, &RequestError{Code: RequestVoiceNotRegistered, Detail: fmt.Sprintf("voice %q is not registered by entry %q", input.Voice, e.Name)}
	}
	var units uint64
	for _, r := range input.Phonemes {
		if !strings.ContainsRune(e.Speech.Alphabet, r) {
			return Spec{}, 0, &RequestError{Code: RequestPhonemeNotInAlphabet, Detail: fmt.Sprintf("phoneme %U is outside the registered alphabet", r)}
		}
		units++
	}
	return e.speechSpecFits(spec, units, w)
}

// speechSpecFits refuses an input longer than the spec, or one a smaller open spec also holds.
func (e Entry) speechSpecFits(spec Spec, units, w uint64) (Spec, uint64, error) {
	if units > spec.MaxUnits {
		return Spec{}, 0, &RequestError{Code: RequestLengthNotInSpec, Detail: fmt.Sprintf("input of %d units exceeds max_units %d of W=%d", units, spec.MaxUnits, w)}
	}
	for _, other := range e.Specs {
		if other.WorkUnits != nil && other.MaxUnits < spec.MaxUnits && other.MaxUnits >= units {
			return Spec{}, 0, &RequestError{Code: RequestLengthNotInSpec,
				Detail: fmt.Sprintf("input of %d units fits the smaller open spec max_units %d (W=%d)", units, other.MaxUnits, *other.WorkUnits)}
		}
	}
	return spec, units, nil
}

// CanonicalWAVHeader returns the 44-byte header of the canonical WAV (16-bit PCM, little-endian)
// with the given channel count, sample rate and data length.
func CanonicalWAVHeader(channels, sampleRate, dataBytes uint64) ([WAVHeaderBytes]byte, error) {
	var header [WAVHeaderBytes]byte
	if channels == 0 || channels > math.MaxUint16/2 || sampleRate == 0 || sampleRate > math.MaxUint32/(channels*2) ||
		dataBytes > maxWAVDataBytes {
		return header, fmt.Errorf("%w: WAV parameters out of range", ErrInvalidProof)
	}
	copy(header[0:4], "RIFF")
	binary.LittleEndian.PutUint32(header[4:8], uint32(36+dataBytes))
	copy(header[8:16], "WAVEfmt ")
	binary.LittleEndian.PutUint32(header[16:20], 16)
	binary.LittleEndian.PutUint16(header[20:22], 1)
	binary.LittleEndian.PutUint16(header[22:24], uint16(channels))
	binary.LittleEndian.PutUint32(header[24:28], uint32(sampleRate))
	binary.LittleEndian.PutUint32(header[28:32], uint32(sampleRate*channels*2))
	binary.LittleEndian.PutUint16(header[32:34], uint16(channels*2))
	binary.LittleEndian.PutUint16(header[34:36], 16)
	copy(header[36:40], "data")
	binary.LittleEndian.PutUint32(header[40:44], uint32(dataBytes))
	return header, nil
}

// WAVSampleFrames returns the sample frame count of a canonical WAV of fileBytes bytes: the file is
// at least 45 bytes and its data length is a positive multiple of channels x 2 that fits the RIFF
// size field.
func WAVSampleFrames(fileBytes, channels uint64) (uint64, error) {
	if channels == 0 || channels > math.MaxUint16/2 {
		return 0, fmt.Errorf("%w: WAV channel count out of range", ErrInvalidProof)
	}
	if fileBytes <= WAVHeaderBytes {
		return 0, fmt.Errorf("%w: WAV file of %d bytes holds no sample", ErrInvalidProof, fileBytes)
	}
	data := fileBytes - WAVHeaderBytes
	if data > maxWAVDataBytes || data%(channels*2) != 0 {
		return 0, fmt.Errorf("%w: WAV data length %d is not a whole number of %d-channel 16-bit frames", ErrInvalidProof, data, channels)
	}
	return data / (channels * 2), nil
}

// CheckCanonicalWAV verifies that file is the canonical WAV for the entry's channel count and
// sample rate and returns its sample frame count.
func CheckCanonicalWAV(file []byte, channels, sampleRate uint64) (uint64, error) {
	frames, err := WAVSampleFrames(uint64(len(file)), channels)
	if err != nil {
		return 0, err
	}
	header, err := CanonicalWAVHeader(channels, sampleRate, uint64(len(file))-WAVHeaderBytes)
	if err != nil {
		return 0, err
	}
	if !bytes.Equal(file[:WAVHeaderBytes], header[:]) {
		return 0, fmt.Errorf("%w: WAV header is not the canonical header", ErrInvalidProof)
	}
	return frames, nil
}

// SpeechFileLeafHash computes the FILE leaf hash of a speech task's delivered file:
//
//	SHA-256(0x00 || "AUD1" || 0x04 || u32_be(len(request_id)) || request_id || u32_be(0) || file_sha256)
func SpeechFileLeafHash(taskIDHex string, fileSHA256 [32]byte) ([32]byte, error) {
	return fileLeafHash("AUD1", taskIDHex, fileSHA256)
}

// SpeechLeafCount returns the leaf count of a speech order's tree: one head leaf, one leaf per
// PCM chunk of chunkSamples sample frames, and the file leaf.
func SpeechLeafCount(sampleFrames, chunkSamples uint64) (uint64, error) {
	if sampleFrames == 0 || chunkSamples == 0 {
		return 0, fmt.Errorf("%w: invalid speech tree sample_frames=%d chunk_samples=%d", ErrInvalidProof, sampleFrames, chunkSamples)
	}
	chunks := sampleFrames / chunkSamples
	if sampleFrames%chunkSamples != 0 {
		chunks++
	}
	return chunks + 2, nil
}

// VerifySpeechFileAuditPath verifies that auditPath links the delivered WAV (by fileSHA256) as the
// last leaf of the tree of n = ceil(sampleFrames / chunkSamples) + 2 leaves to expectedRoot.
func VerifySpeechFileAuditPath(
	taskIDHex string, sampleFrames, chunkSamples uint64, fileSHA256 [32]byte, auditPath [][]byte, expectedRoot [32]byte,
) error {
	n, err := SpeechLeafCount(sampleFrames, chunkSamples)
	if err != nil {
		return err
	}
	leaf, err := SpeechFileLeafHash(taskIDHex, fileSHA256)
	if err != nil {
		return err
	}
	root, err := RootFromAuditPath(leaf, n-1, n, auditPath)
	if err != nil {
		return err
	}
	if root != expectedRoot {
		return fmt.Errorf("%w: delivered file audit path root does not match receipt anchor root", ErrInvalidProof)
	}
	return nil
}

func fileLeafHash(prefix, taskIDHex string, fileSHA256 [32]byte) ([32]byte, error) {
	if !isLowerHex64(taskIDHex) || len(prefix) != 4 {
		return [32]byte{}, fmt.Errorf("%w: task_id must be 64 lowercase hex characters", ErrInvalidProof)
	}
	var preimage [1 + 4 + 1 + 4 + 64 + 4 + 32]byte
	preimage[0] = 0x00
	copy(preimage[1:5], prefix)
	preimage[5] = 0x04
	binary.BigEndian.PutUint32(preimage[6:10], uint32(len(taskIDHex)))
	copy(preimage[10:74], taskIDHex)
	binary.BigEndian.PutUint32(preimage[74:78], 0)
	copy(preimage[78:110], fileSHA256[:])
	return sha256.Sum256(preimage[:]), nil
}

func parseSpeechParams(name string, raw any) (*SpeechParams, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("registry entry %q speech must be an object", name)
	}
	input, _ := m["input"].(string)
	if input != SpeechInputPhonemes && !IsQwenSpeechForm(input) && input != SpeechInputTranscribe {
		return nil, fmt.Errorf("registry entry %q speech.input %q is not supported", name, input)
	}
	if input == SpeechInputTranscribe {
		sampleRate := uint64(16000)
		if rawSR, present := m["sample_rate"]; present && rawSR != nil {
			var err error
			if sampleRate, err = parsePositiveUint64(rawSR); err != nil {
				return nil, fmt.Errorf("registry entry %q speech.sample_rate: %w", name, err)
			}
		}
		channels := uint64(1)
		if rawCh, present := m["channels"]; present && rawCh != nil {
			var err error
			if channels, err = parsePositiveUint64(rawCh); err != nil {
				return nil, fmt.Errorf("registry entry %q speech.channels: %w", name, err)
			}
		}
		chunk := uint64(480000)
		if rawChunk, present := m["chunk_samples"]; present && rawChunk != nil {
			var err error
			if chunk, err = parsePositiveUint64(rawChunk); err != nil {
				return nil, fmt.Errorf("registry entry %q speech.chunk_samples: %w", name, err)
			}
		}
		if _, err := CanonicalWAVHeader(channels, sampleRate, 0); err != nil {
			return nil, fmt.Errorf("registry entry %q speech sample_rate or channels out of range", name)
		}
		return &SpeechParams{Input: input, SampleRate: sampleRate, Channels: channels, ChunkSamples: chunk}, nil
	}
	sampleRate, err := parsePositiveUint64(m["sample_rate"])
	if err != nil {
		return nil, fmt.Errorf("registry entry %q speech.sample_rate: %w", name, err)
	}
	channels, err := parsePositiveUint64(m["channels"])
	if err != nil {
		return nil, fmt.Errorf("registry entry %q speech.channels: %w", name, err)
	}
	chunk, err := parsePositiveUint64(m["chunk_samples"])
	if err != nil {
		return nil, fmt.Errorf("registry entry %q speech.chunk_samples: %w", name, err)
	}
	if _, err := CanonicalWAVHeader(channels, sampleRate, 0); err != nil {
		return nil, fmt.Errorf("registry entry %q speech sample_rate or channels out of range", name)
	}
	if IsQwenSpeechForm(input) {
		params := &SpeechParams{Input: input, SampleRate: sampleRate, Channels: channels, ChunkSamples: chunk}
		if err := parseQwenSpeechParams(name, m, params); err != nil {
			return nil, err
		}
		return params, nil
	}
	alphabet, _ := m["alphabet"].(string)
	if alphabet == "" {
		return nil, fmt.Errorf("registry entry %q speech.alphabet must be a non-empty string", name)
	}
	rawVoices, ok := m["voices"].([]any)
	if !ok || len(rawVoices) == 0 {
		return nil, fmt.Errorf("registry entry %q speech.voices must be a non-empty array", name)
	}
	voices := make([]string, 0, len(rawVoices))
	seen := make(map[string]struct{}, len(rawVoices))
	for i, item := range rawVoices {
		voice, ok := item.(string)
		if !ok || voice == "" {
			return nil, fmt.Errorf("registry entry %q speech.voices[%d] must be a non-empty string", name, i)
		}
		if _, dup := seen[voice]; dup {
			return nil, fmt.Errorf("registry entry %q duplicate voice %q", name, voice)
		}
		seen[voice] = struct{}{}
		voices = append(voices, voice)
	}
	return &SpeechParams{Input: input, SampleRate: sampleRate, Channels: channels, ChunkSamples: chunk, Voices: voices, Alphabet: alphabet}, nil
}

func extractSpeechEntry(name, envClassID, modelID string, entryMap map[string]any) (Entry, error) {
	speech, err := parseSpeechParams(name, entryMap["speech"])
	if err != nil {
		return Entry{}, err
	}
	if speech.Input == SpeechInputTranscribe {
		return extractTranscribeEntry(name, envClassID, modelID, speech, entryMap)
	}
	rawSpecs, ok := entryMap["specs"].([]any)
	if !ok || len(rawSpecs) == 0 {
		return Entry{}, fmt.Errorf("registry entry %q specs must be a non-empty array", name)
	}
	specs := make([]Spec, 0, len(rawSpecs))
	seenW := make(map[uint64]struct{}, len(rawSpecs))
	seenUnits := make(map[uint64]struct{}, len(rawSpecs))
	for i, item := range rawSpecs {
		m, ok := item.(map[string]any)
		if !ok {
			return Entry{}, fmt.Errorf("registry entry %q specs[%d] must be an object", name, i)
		}
		maxUnits, err := parsePositiveUint64(m["max_units"])
		if err != nil {
			return Entry{}, fmt.Errorf("registry entry %q specs[%d].max_units: %w", name, i, err)
		}
		if _, dup := seenUnits[maxUnits]; dup {
			return Entry{}, fmt.Errorf("registry entry %q duplicate max_units %d", name, maxUnits)
		}
		seenUnits[maxUnits] = struct{}{}
		batchCap, err := parsePositiveUint64(m["batch_cap"])
		if err != nil {
			return Entry{}, fmt.Errorf("registry entry %q specs[%d].batch_cap: %w", name, i, err)
		}
		var wPtr *uint64
		if rawW, present := m["work_units"]; present && rawW != nil {
			w, err := parsePositiveUint64(rawW)
			if err != nil {
				return Entry{}, fmt.Errorf("registry entry %q specs[%d].work_units: %w", name, i, err)
			}
			if _, dup := seenW[w]; dup {
				return Entry{}, fmt.Errorf("registry entry %q duplicate work_units %d", name, w)
			}
			seenW[w] = struct{}{}
			wPtr = &w
		}
		var maxFrames uint64
		if IsQwenSpeechForm(speech.Input) {
			// A text-form spec registers its frame cap: the delivered file holds at most that many frames.
			if maxFrames, err = parsePositiveUint64(m["max_frames"]); err != nil {
				return Entry{}, fmt.Errorf("registry entry %q specs[%d].max_frames: %w", name, i, err)
			}
		}
		specs = append(specs, Spec{MaxUnits: maxUnits, BatchCap: batchCap, WorkUnits: wPtr, MaxFrames: maxFrames})
	}
	if IsQwenSpeechForm(speech.Input) {
		if speech.SamplesPerFrame, err = parsePositiveUint64(entryMap["samples_per_frame"]); err != nil {
			return Entry{}, fmt.Errorf("registry entry %q samples_per_frame: %w", name, err)
		}
	}
	return Entry{Name: name, EnvClassID: envClassID, ModelID: modelID, Kind: KindSpeech, Speech: speech, Specs: specs}, nil
}

// CheckSpeechSampleCount refuses a delivered WAV of a text-form entry that does not hold whole
// model frames, or holds more than the frame cap of the order's spec. Other entries register no
// frame size and pass.
func (e Entry) CheckSpeechSampleCount(spec Spec, sampleFrames uint64) error {
	if e.Speech == nil || !IsQwenSpeechForm(e.Speech.Input) {
		return nil
	}
	spf := e.Speech.SamplesPerFrame
	if spf == 0 || spec.MaxFrames == 0 {
		return fmt.Errorf("%w: speech entry %q registers no frame size or cap", ErrInvalidProof, e.Name)
	}
	if sampleFrames%spf != 0 || sampleFrames/spf > spec.MaxFrames {
		return fmt.Errorf("%w: a WAV of %d sample frames is not whole frames of %d within the cap of %d frames", ErrInvalidProof, sampleFrames, spf, spec.MaxFrames)
	}
	return nil
}
