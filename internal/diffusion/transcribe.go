package diffusion

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"unicode/utf8"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
)

const (
	// SpeechInputTranscribe is speech.input for SPEECH_TRANSCRIBE_V1 ASR entries.
	SpeechInputTranscribe = "speech-transcribe-v1"

	TranscribeTaskTranscribe = "transcribe"
	TranscribeTaskTranslate  = "translate"

	InputInlineAudioForbidden  = "inline_audio_forbidden"
	InputAudioHashFormat       = "audio_hash_format"
	InputTaskNotSupported      = "task_not_supported"
	InputLanguageEmpty         = "language_empty"
	InputTemperatureMustBeZero = "temperature_must_be_zero"

	RequestTaskNotSupported       = "task_not_supported"
	RequestAudioUnavailable       = "audio_unavailable"
	RequestAudioChunksUnavailable = "audio_chunks_unavailable"
)

// TranscribeParams is the verified `transcribe` block of a SPEECH_TRANSCRIBE_V1 registry entry.
type TranscribeParams struct {
	Languages        []string
	Tasks            []string
	NMels            uint64
	ChunkSeconds     uint64
	TemperatureMilli int64
}

// TranscribeInput is a validated 4-member SPEECH_TRANSCRIBE_V1 TaskOrder.input payload.
type TranscribeInput struct {
	AudioSHA256      string
	Language         string
	Task             string
	TemperatureMilli int64
}

// IsTranscribe reports whether the entry is a SPEECH_TRANSCRIBE_V1 ASR entry.
func (e Entry) IsTranscribe() bool {
	return e.Kind == KindSpeech &&
		((e.Speech != nil && e.Speech.Input == SpeechInputTranscribe) || e.Transcribe != nil)
}

// ParseTranscribeOrderInput strictly validates a SPEECH_TRANSCRIBE_V1 order input JSON payload:
// exact 4 keys {"audio_sha256", "language", "task", "temperature_milli"} with no duplicate or
// unknown keys, 64 lowercase hex audio_sha256, task in {"transcribe", "translate"}, non-empty
// language, and exact integer temperature_milli == 0.
func ParseTranscribeOrderInput(raw []byte) (TranscribeInput, error) {
	fail := func(code, detail string) (TranscribeInput, error) {
		return TranscribeInput{}, &InputError{Code: code, Detail: detail}
	}
	if !utf8.Valid(raw) {
		return fail("invalid_utf8", "input bytes are not valid UTF-8")
	}
	p := jsonParser{src: raw}
	val, err := p.parseValue()
	if err != nil {
		return fail("not_json", err.Error())
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return fail("not_json", "trailing data after JSON value")
	}
	obj, ok := val.(*jsonObject)
	if !ok {
		return fail("not_object", "input must be a JSON object")
	}
	if duplicateAtAnyDepth(obj) {
		return fail("duplicate_key", "a member name appears twice in one object")
	}

	required := []string{"audio_sha256", "language", "task", "temperature_milli"}
	members := make(map[string]jsonMember, len(obj.members))
	for _, m := range obj.members {
		members[m.key] = m
		if !m.keyBadSurrogate && (m.key == "audio" || m.key == "audio_b64" || m.key == "audio_bytes") {
			return fail(InputInlineAudioForbidden, "inline audio is forbidden; pass audio_sha256")
		}
	}
	for _, m := range obj.members {
		if m.keyBadSurrogate || !containsString(required, m.key) {
			return fail("unknown_key", fmt.Sprintf("unknown member %q", m.key))
		}
	}
	for _, key := range required {
		if _, exists := members[key]; !exists {
			return fail("missing_key", fmt.Sprintf("missing member %q", key))
		}
	}

	audioStr, ok1 := members["audio_sha256"].val.(jsonString)
	langStr, ok2 := members["language"].val.(jsonString)
	taskStr, ok3 := members["task"].val.(jsonString)
	tempNum, ok4 := members["temperature_milli"].val.(jsonNumber)
	if !ok1 || !ok2 || !ok3 || !ok4 || !tempNum.isInteger() {
		return fail("wrong_type", "audio_sha256, language, task must be strings and temperature_milli an integer")
	}
	if audioStr.badSurrogate || langStr.badSurrogate || taskStr.badSurrogate {
		return fail("invalid_utf8", "unpaired surrogate in string value")
	}
	if !isLowerHex64(audioStr.value) {
		return fail(InputAudioHashFormat, "audio_sha256 must be 64 lowercase hex characters")
	}
	if taskStr.value != TranscribeTaskTranscribe && taskStr.value != TranscribeTaskTranslate {
		return fail(InputTaskNotSupported, fmt.Sprintf("task %q must be transcribe or translate", taskStr.value))
	}
	if langStr.value == "" {
		return fail(InputLanguageEmpty, "language must not be empty")
	}
	tempVal, err := strconv.ParseInt(tempNum.raw, 10, 64)
	if err != nil || tempVal != 0 || tempNum.raw != "0" {
		return fail(InputTemperatureMustBeZero, "temperature_milli must be exact integer 0")
	}

	return TranscribeInput{
		AudioSHA256:      audioStr.value,
		Language:         langStr.value,
		Task:             taskStr.value,
		TemperatureMilli: 0,
	}, nil
}

// CheckTranscribeRequest validates a parsed SPEECH_TRANSCRIBE_V1 order input against the registry entry.
func (e Entry) CheckTranscribeRequest(w uint64, taskType sharedv1.TaskType, input TranscribeInput) (Spec, error) {
	spec, err := e.SpecByWorkUnits(w, taskType)
	if err != nil {
		return Spec{}, err
	}
	if !e.IsTranscribe() || e.Transcribe == nil {
		return Spec{}, &RequestError{
			Code:   RequestSpecTaskTypeMismatch,
			Detail: fmt.Sprintf("entry %q is not a speech-transcribe-v1 entry", e.Name),
		}
	}
	if !isLowerHex64(input.AudioSHA256) {
		return Spec{}, &InputError{Code: InputAudioHashFormat, Detail: "audio_sha256 must be 64 lowercase hex characters"}
	}
	if !containsString(e.Transcribe.Languages, input.Language) {
		return Spec{}, &RequestError{
			Code:   RequestLanguageNotRegistered,
			Detail: fmt.Sprintf("language %q is not registered by entry %q", input.Language, e.Name),
		}
	}
	if !containsString(e.Transcribe.Tasks, input.Task) {
		return Spec{}, &RequestError{
			Code:   RequestTaskNotSupported,
			Detail: fmt.Sprintf("task %q is not registered by entry %q", input.Task, e.Name),
		}
	}
	if input.TemperatureMilli != e.Transcribe.TemperatureMilli {
		return Spec{}, &InputError{Code: InputTemperatureMustBeZero, Detail: "temperature_milli must be 0"}
	}
	return spec, nil
}

// CheckTranscribeAudioChunks enforces stored MediaCAS audio_chunks > 0, audio_chunks <= spec.MaxChunks,
// and the minimum fitting open tier rule (matching speechSpecFits) before admitting an ASR order (NX-S2).
func (e Entry) CheckTranscribeAudioChunks(spec Spec, audioChunks, w uint64) error {
	if audioChunks == 0 {
		return &RequestError{
			Code:   RequestAudioChunksUnavailable,
			Detail: "MediaCAS audio-in asset lacks validated audio_chunks metadata",
		}
	}
	if audioChunks > spec.MaxChunks {
		return &RequestError{
			Code:   RequestLengthNotInSpec,
			Detail: fmt.Sprintf("audio of %d chunks exceeds max_chunks %d of W=%d", audioChunks, spec.MaxChunks, w),
		}
	}
	for _, other := range e.Specs {
		if other.WorkUnits != nil && other.MaxChunks > 0 && other.MaxChunks < spec.MaxChunks && other.MaxChunks >= audioChunks {
			return &RequestError{
				Code:   RequestLengthNotInSpec,
				Detail: fmt.Sprintf("audio of %d chunks fits the smaller open spec max_chunks %d (W=%d)", audioChunks, other.MaxChunks, *other.WorkUnits),
			}
		}
	}
	return nil
}

// TranscribeFileLeafHash computes the FILE leaf hash of a SPEECH_TRANSCRIBE_V1 task's delivered .transcript.json:
//
//	SHA-256(0x00 || "ASR1" || 0x04 || u32_be(64) || task_id_hex || u32_be(0) || file_sha256)
func TranscribeFileLeafHash(taskIDHex string, fileSHA256 [32]byte) ([32]byte, error) {
	return fileLeafHash("ASR1", taskIDHex, fileSHA256)
}

// TranscribeLeafCount returns the leaf count of a SPEECH_TRANSCRIBE_V1 tree of chunks 30s audio chunks:
// leaves = [HEAD(1), CHUNK_0 .. CHUNK_{K-1}(K), FILE(1)], n_leaves = K + 2.
func TranscribeLeafCount(chunks uint64) (uint64, error) {
	if chunks == 0 || chunks > math.MaxUint64-2 {
		return 0, fmt.Errorf("%w: invalid transcribe chunk count %d", ErrInvalidProof, chunks)
	}
	return chunks + 2, nil
}

// VerifyTranscribeFileAuditPath checks at header admission time that at least one valid chunk count
// k in [1, maxChunks] links the "ASR1" FILE leaf (at index k+1 of tree size k+2) to expectedRoot,
// and returns the set of matching chunk counts k to cross-check against len(segments) on commit.
func VerifyTranscribeFileAuditPath(
	taskIDHex string, maxChunks uint64, fileSHA256 [32]byte, auditPath [][]byte, expectedRoot [32]byte,
) ([]uint64, error) {
	if maxChunks == 0 {
		return nil, fmt.Errorf("%w: invalid transcribe spec max_chunks=0", ErrInvalidProof)
	}
	leaf, err := TranscribeFileLeafHash(taskIDHex, fileSHA256)
	if err != nil {
		return nil, err
	}
	var validKs []uint64
	for k := uint64(1); k <= maxChunks; k++ {
		n, err := TranscribeLeafCount(k)
		if err != nil {
			continue
		}
		root, err := RootFromAuditPath(leaf, n-1, n, auditPath)
		if err == nil && root == expectedRoot {
			validKs = append(validKs, k)
		}
	}
	if len(validKs) == 0 {
		return nil, fmt.Errorf("%w: delivered transcript audit path does not match receipt anchor root for any chunk count in 1..%d", ErrInvalidProof, maxChunks)
	}
	return validKs, nil
}

// VerifyTranscriptJSON validates the delivered .transcript.json bytes before committing to disk:
// strict UTF-8 JSON object with no duplicate keys or unpaired surrogates, exact 6 canonical keys
// {"audio_sha256","language","model","segments","task","text"}, and uint64(len(segments)) matching
// a chunk count k authorized by VerifyTranscribeFileAuditPath.
func VerifyTranscriptJSON(raw []byte, validChunks []uint64) error {
	return VerifyTranscriptJSONForOrder(raw, validChunks, nil)
}

// VerifyTranscriptJSONForOrder validates .transcript.json via VerifyTranscriptJSON and, when expected
// is non-nil, verifies that audio_sha256, language, and task match the order's actual input values (NX-F3).
func VerifyTranscriptJSONForOrder(raw []byte, validChunks []uint64, expected *TranscribeInput) error {
	if len(raw) == 0 || len(raw) > MaxDiffusionInputBytes {
		return fmt.Errorf("%w: transcript JSON size %d out of bounds", ErrInvalidProof, len(raw))
	}
	if len(validChunks) == 0 {
		return fmt.Errorf("%w: no authorized transcribe chunk count", ErrInvalidProof)
	}
	if !utf8.Valid(raw) {
		return fmt.Errorf("%w: transcript bytes are not valid UTF-8", ErrInvalidProof)
	}
	p := jsonParser{src: raw}
	val, err := p.parseValue()
	if err != nil {
		return fmt.Errorf("%w: transcript is not valid JSON: %v", ErrInvalidProof, err)
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return fmt.Errorf("%w: trailing data after transcript JSON", ErrInvalidProof)
	}
	obj, ok := val.(*jsonObject)
	if !ok {
		return fmt.Errorf("%w: transcript must be a JSON object", ErrInvalidProof)
	}
	if duplicateAtAnyDepth(obj) {
		return fmt.Errorf("%w: transcript JSON contains duplicate keys", ErrInvalidProof)
	}
	if badSurrogateAtAnyDepth(obj) {
		return fmt.Errorf("%w: transcript JSON contains unpaired surrogate", ErrInvalidProof)
	}

	wantKeys := []string{"audio_sha256", "language", "model", "segments", "task", "text"}
	members := make(map[string]any, len(obj.members))
	for _, m := range obj.members {
		if !containsString(wantKeys, m.key) {
			return fmt.Errorf("%w: transcript JSON contains unexpected key %q", ErrInvalidProof, m.key)
		}
		members[m.key] = m.val
	}
	for _, key := range wantKeys {
		if _, exists := members[key]; !exists {
			return fmt.Errorf("%w: transcript JSON missing required key %q", ErrInvalidProof, key)
		}
	}

	audioSHA, ok := members["audio_sha256"].(jsonString)
	if !ok || !isLowerHex64(audioSHA.value) {
		return fmt.Errorf("%w: transcript audio_sha256 must be 64 lowercase hex characters", ErrInvalidProof)
	}
	lang, ok := members["language"].(jsonString)
	if !ok || lang.value == "" {
		return fmt.Errorf("%w: transcript language must be a non-empty string", ErrInvalidProof)
	}
	model, ok := members["model"].(jsonString)
	if !ok || model.value == "" {
		return fmt.Errorf("%w: transcript model must be a non-empty string", ErrInvalidProof)
	}
	task, ok := members["task"].(jsonString)
	if !ok || (task.value != TranscribeTaskTranscribe && task.value != TranscribeTaskTranslate) {
		return fmt.Errorf("%w: transcript task must be transcribe or translate", ErrInvalidProof)
	}
	if _, ok := members["text"].(jsonString); !ok {
		return fmt.Errorf("%w: transcript text must be a string", ErrInvalidProof)
	}
	segments, ok := members["segments"].([]any)
	if !ok || len(segments) == 0 {
		return fmt.Errorf("%w: transcript segments must be a non-empty array", ErrInvalidProof)
	}
	for i, seg := range segments {
		if _, ok := seg.(*jsonObject); !ok {
			return fmt.Errorf("%w: transcript segments[%d] must be an object", ErrInvalidProof, i)
		}
	}
	if expected != nil {
		if expected.AudioSHA256 != "" && audioSHA.value != expected.AudioSHA256 {
			return fmt.Errorf("%w: transcript audio_sha256 %q does not match order input %q", ErrInvalidProof, audioSHA.value, expected.AudioSHA256)
		}
		if expected.Language != "" && lang.value != expected.Language {
			return fmt.Errorf("%w: transcript language %q does not match order input %q", ErrInvalidProof, lang.value, expected.Language)
		}
		if expected.Task != "" && task.value != expected.Task {
			return fmt.Errorf("%w: transcript task %q does not match order input %q", ErrInvalidProof, task.value, expected.Task)
		}
	}
	chunkCount := uint64(len(segments))
	if !slices.Contains(validChunks, chunkCount) {
		return fmt.Errorf("%w: transcript segments length %d does not match committed ASR1 tree chunk count %v", ErrInvalidProof, chunkCount, validChunks)
	}
	return nil
}

func badSurrogateAtAnyDepth(v any) bool {
	switch t := v.(type) {
	case jsonString:
		return t.badSurrogate
	case *jsonObject:
		for _, m := range t.members {
			if m.keyBadSurrogate || badSurrogateAtAnyDepth(m.val) {
				return true
			}
		}
	case []any:
		for _, item := range t {
			if badSurrogateAtAnyDepth(item) {
				return true
			}
		}
	}
	return false
}

func parseTranscribeParams(name string, raw any) (*TranscribeParams, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("registry entry %q transcribe must be an object", name)
	}
	strs := func(key string) ([]string, error) {
		list, ok := m[key].([]any)
		if !ok || len(list) == 0 {
			return nil, fmt.Errorf("registry entry %q transcribe.%s must be a non-empty array", name, key)
		}
		out := make([]string, 0, len(list))
		for i, item := range list {
			text, ok := item.(string)
			if !ok || text == "" || containsString(out, text) {
				return nil, fmt.Errorf("registry entry %q transcribe.%s[%d] must be a distinct non-empty string", name, key, i)
			}
			out = append(out, text)
		}
		return out, nil
	}
	languages, err := strs("languages")
	if err != nil {
		return nil, err
	}
	tasks, err := strs("tasks")
	if err != nil {
		return nil, err
	}
	for _, task := range tasks {
		if task != TranscribeTaskTranscribe && task != TranscribeTaskTranslate {
			return nil, fmt.Errorf("registry entry %q transcribe.tasks contains unsupported task %q", name, task)
		}
	}
	nMels, err := parsePositiveUint64(m["n_mels"])
	if err != nil {
		return nil, fmt.Errorf("registry entry %q transcribe.n_mels: %w", name, err)
	}
	chunkSeconds, err := parsePositiveUint64(m["chunk_seconds"])
	if err != nil {
		return nil, fmt.Errorf("registry entry %q transcribe.chunk_seconds: %w", name, err)
	}
	tempNum, ok := m["temperature_milli"].(json.Number)
	if !ok || string(tempNum) != "0" {
		return nil, fmt.Errorf("registry entry %q transcribe.temperature_milli must be 0", name)
	}
	return &TranscribeParams{
		Languages:        languages,
		Tasks:            tasks,
		NMels:            nMels,
		ChunkSeconds:     chunkSeconds,
		TemperatureMilli: 0,
	}, nil
}

func extractTranscribeEntry(name, envClassID, modelID string, speech *SpeechParams, entryMap map[string]any) (Entry, error) {
	transcribe, err := parseTranscribeParams(name, entryMap["transcribe"])
	if err != nil {
		return Entry{}, err
	}
	rawSpecs, ok := entryMap["specs"].([]any)
	if !ok || len(rawSpecs) == 0 {
		return Entry{}, fmt.Errorf("registry entry %q specs must be a non-empty array", name)
	}
	specs := make([]Spec, 0, len(rawSpecs))
	seenW := make(map[uint64]struct{}, len(rawSpecs))
	seenChunks := make(map[uint64]struct{}, len(rawSpecs))
	for i, item := range rawSpecs {
		m, ok := item.(map[string]any)
		if !ok {
			return Entry{}, fmt.Errorf("registry entry %q specs[%d] must be an object", name, i)
		}
		maxChunks, err := parsePositiveUint64(m["max_chunks"])
		if err != nil {
			return Entry{}, fmt.Errorf("registry entry %q specs[%d].max_chunks: %w", name, i, err)
		}
		if _, dup := seenChunks[maxChunks]; dup {
			return Entry{}, fmt.Errorf("registry entry %q duplicate max_chunks %d", name, maxChunks)
		}
		seenChunks[maxChunks] = struct{}{}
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
		specs = append(specs, Spec{
			MaxChunks: maxChunks,
			BatchCap:  batchCap,
			WorkUnits: wPtr,
		})
	}
	return Entry{
		Name:       name,
		EnvClassID: envClassID,
		ModelID:    modelID,
		Kind:       KindSpeech,
		Speech:     speech,
		Transcribe: transcribe,
		Specs:      specs,
	}, nil
}
