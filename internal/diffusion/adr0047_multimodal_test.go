package diffusion

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
)

func buildTestRegistryEntry(t *testing.T, name string, entryDoc map[string]any) Entry {
	t.Helper()
	envClass := map[string]any{"cuda": "12.8", "gpu": "l40s", "torch": "2.5.1"}
	envIDBytes, err := EnvClassID(envClass)
	if err != nil {
		t.Fatalf("EnvClassID: %v", err)
	}
	envClassID := hex.EncodeToString(envIDBytes[:])
	modelIDBytes, err := ModelID(envClassID, entryDoc)
	if err != nil {
		t.Fatalf("ModelID: %v", err)
	}
	modelIDHex := hex.EncodeToString(modelIDBytes[:])
	regBytes, err := json.Marshal(map[string]any{
		"format":       RegistryFormatV1,
		"env_class":    envClass,
		"env_class_id": envClassID,
		"models":       map[string]any{name: entryDoc},
	})
	if err != nil {
		t.Fatalf("marshal registry: %v", err)
	}
	regSHA := sha256.Sum256(regBytes)
	entry, err := ParseRegistry(regBytes, hex.EncodeToString(regSHA[:]), name, envClassID, modelIDHex)
	if err != nil {
		t.Fatalf("ParseRegistry(%s): %v", name, err)
	}
	return entry
}

func computeRFC6962RootAndAuditPath(leaves [][32]byte, idx int) ([32]byte, [][]byte) {
	var root func(lo, hi int) [32]byte
	root = func(lo, hi int) [32]byte {
		n := hi - lo
		if n == 1 {
			return leaves[lo]
		}
		k := 1
		for k*2 < n {
			k *= 2
		}
		left := root(lo, lo+k)
		right := root(lo+k, hi)
		var buf [65]byte
		buf[0] = 0x01
		copy(buf[1:33], left[:])
		copy(buf[33:65], right[:])
		return sha256.Sum256(buf[:])
	}
	var path func(m, lo, hi int) [][]byte
	path = func(m, lo, hi int) [][]byte {
		n := hi - lo
		if n == 1 {
			return nil
		}
		k := 1
		for k*2 < n {
			k *= 2
		}
		if m < k {
			sub := path(m, lo, lo+k)
			sib := root(lo+k, hi)
			return append(sub, sib[:])
		}
		sub := path(m-k, lo+k, hi)
		sib := root(lo, lo+k)
		return append(sub, sib[:])
	}
	return root(0, len(leaves)), path(idx, 0, len(leaves))
}

func TestADR0047QwenCloneVoicePromptSHA256(t *testing.T) {
	validSHA := strings.Repeat("a1b2c3d4", 8)
	validCASJSON := `{"language":"English","seed":"42","text":"Hello TrueOpen","voice_prompt_sha256":"` + validSHA + `"}`

	// Build a minimal valid xvec inline voice_prompt (dim=4 -> 8 bf16 bytes) for legacy/fallback checks.
	var spkBuf [8]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint16(spkBuf[i*2:], 0x3f80) // 1.0 in bf16
	}
	spkB64 := base64.StdEncoding.EncodeToString(spkBuf[:])
	validLegacyJSON := `{"language":"English","seed":"42","text":"Hello TrueOpen","voice_prompt":{"mode":"xvec","spk_emb":"` + spkB64 + `"}}`

	makeCloneEntryDoc := func(form, policy string) map[string]any {
		speech := map[string]any{
			"input":              form,
			"sample_rate":        24000,
			"channels":           1,
			"chunk_samples":      48000,
			"units":              SpeechUnitsWeighted,
			"languages":          []any{"Auto", "Chinese", "English"},
			"spk_emb_dim":        4,
			"spk_emb_abs_max":    64,
			"codebook_size":      2048,
			"ref_text_max_units": 600,
			"ref_frames":         []any{25, 150},
		}
		if policy != "" {
			speech["voice_prompt_policy"] = policy
		}
		return map[string]any{
			"kind":              KindSpeech,
			"samples_per_frame": 1920,
			"speech":            speech,
			"specs": []any{
				map[string]any{"max_units": 16, "batch_cap": 1, "max_frames": 88, "work_units": 120},
				map[string]any{"max_units": 32, "batch_cap": 1, "max_frames": 136, "work_units": 200},
			},
		}
	}

	t.Run("policy=adr0047 enforces 4-key voice_prompt_sha256 and forbids inline voice_prompt", func(t *testing.T) {
		entry := buildTestRegistryEntry(t, "qwen3tts-clone", makeCloneEntryDoc(SpeechInputQwenClone, VoicePromptPolicyADR0047))
		if entry.Speech.VoicePromptPolicy != VoicePromptPolicyADR0047 {
			t.Fatalf("VoicePromptPolicy = %q, want %q", entry.Speech.VoicePromptPolicy, VoicePromptPolicyADR0047)
		}

		parsed, err := ParseSpeechOrderInputFormWithPolicy([]byte(validCASJSON), entry.Speech.Input, entry.Speech.VoicePromptPolicy)
		if err != nil {
			t.Fatalf("ParseSpeechOrderInputFormWithPolicy(valid): %v", err)
		}
		if parsed.VoicePromptSHA256 != validSHA || parsed.VoicePrompt != nil || parsed.Seed != 42 {
			t.Fatalf("unexpected parsed input: %+v", parsed)
		}
		spec, units, err := entry.CheckSpeechRequest(120, sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION, parsed)
		if err != nil || spec.MaxUnits != 16 || units != uint64(len("Hello TrueOpen")) {
			t.Fatalf("CheckSpeechRequest = (%+v, %d, %v)", spec, units, err)
		}
		// Oversized W when smaller tier fits must fail RequestLengthNotInSpec.
		if _, _, err := entry.CheckSpeechRequest(200, sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION, parsed); err == nil {
			t.Fatal("expected smaller open tier refusal")
		}

		badCases := []struct {
			name string
			raw  string
			code string
		}{
			{
				name: "inline voice_prompt alone",
				raw:  validLegacyJSON,
				code: InputInlineVoicePromptForbidden,
			},
			{
				name: "inline voice_prompt alongside voice_prompt_sha256",
				raw:  `{"language":"English","seed":"42","text":"Hello","voice_prompt":{"mode":"xvec","spk_emb":"` + spkB64 + `"},"voice_prompt_sha256":"` + validSHA + `"}`,
				code: InputInlineVoicePromptForbidden,
			},
			{
				name: "extra voice_prompt_cas key",
				raw:  `{"language":"English","seed":"42","text":"Hello","voice_prompt_sha256":"` + validSHA + `","voice_prompt_cas":"cas/voice/` + validSHA + `"}`,
				code: "unknown_key",
			},
			{
				name: "missing voice_prompt_sha256",
				raw:  `{"language":"English","seed":"42","text":"Hello"}`,
				code: "missing_key",
			},
			{
				name: "non-string voice_prompt_sha256",
				raw:  `{"language":"English","seed":"42","text":"Hello","voice_prompt_sha256":123}`,
				code: "wrong_type",
			},
			{
				name: "uppercase hex voice_prompt_sha256",
				raw:  `{"language":"English","seed":"42","text":"Hello","voice_prompt_sha256":"` + strings.ToUpper(validSHA) + `"}`,
				code: InputVoicePromptSHA256Invalid,
			},
			{
				name: "0x-prefixed voice_prompt_sha256",
				raw:  `{"language":"English","seed":"42","text":"Hello","voice_prompt_sha256":"0x` + validSHA[:62] + `"}`,
				code: InputVoicePromptSHA256Invalid,
			},
			{
				name: "short voice_prompt_sha256",
				raw:  `{"language":"English","seed":"42","text":"Hello","voice_prompt_sha256":"abcd"}`,
				code: InputVoicePromptSHA256Invalid,
			},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := ParseSpeechOrderInputFormWithPolicy([]byte(tc.raw), SpeechInputQwenClone, VoicePromptPolicyADR0047)
				var ie *InputError
				if !errors.As(err, &ie) || ie.Code != tc.code || !errors.Is(err, ErrInvalidOrder) {
					t.Fatalf("err = %v, want InputError(%q)", err, tc.code)
				}
			})
		}
	})

	t.Run("form=qwen-clone-cas implies policy=adr0047", func(t *testing.T) {
		entry := buildTestRegistryEntry(t, "qwen3tts-clone-cas", makeCloneEntryDoc(SpeechInputQwenCloneCAS, ""))
		if entry.Speech.VoicePromptPolicy != VoicePromptPolicyADR0047 {
			t.Fatalf("VoicePromptPolicy = %q, want %q", entry.Speech.VoicePromptPolicy, VoicePromptPolicyADR0047)
		}
		parsed, err := ParseSpeechOrderInputForm([]byte(validCASJSON), SpeechInputQwenCloneCAS)
		if err != nil || parsed.VoicePromptSHA256 != validSHA {
			t.Fatalf("ParseSpeechOrderInputForm(qwen-clone-cas) = %+v, %v", parsed, err)
		}
		if _, _, err := entry.CheckSpeechRequest(120, sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION, parsed); err != nil {
			t.Fatalf("CheckSpeechRequest(qwen-clone-cas): %v", err)
		}
		_, err = ParseSpeechOrderInputForm([]byte(validLegacyJSON), SpeechInputQwenCloneCAS)
		var ie *InputError
		if !errors.As(err, &ie) || ie.Code != InputInlineVoicePromptForbidden {
			t.Fatalf("inline voice_prompt on qwen-clone-cas = %v, want %q", err, InputInlineVoicePromptForbidden)
		}
	})

	t.Run("policy=legacy preserves v0.4 inline voice_prompt and rejects voice_prompt_sha256", func(t *testing.T) {
		entry := buildTestRegistryEntry(t, "qwen3tts-clone-legacy", makeCloneEntryDoc(SpeechInputQwenClone, VoicePromptPolicyLegacy))
		parsed, err := ParseSpeechOrderInputFormWithPolicy([]byte(validLegacyJSON), SpeechInputQwenClone, VoicePromptPolicyLegacy)
		if err != nil || parsed.VoicePrompt == nil {
			t.Fatalf("legacy valid = %+v, %v", parsed, err)
		}
		if _, _, err := entry.CheckSpeechRequest(120, sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION, parsed); err != nil {
			t.Fatalf("legacy CheckSpeechRequest: %v", err)
		}
		_, err = ParseSpeechOrderInputFormWithPolicy([]byte(validCASJSON), SpeechInputQwenClone, VoicePromptPolicyLegacy)
		var ie *InputError
		if !errors.As(err, &ie) || ie.Code != "unknown_key" {
			t.Fatalf("voice_prompt_sha256 under legacy = %v, want unknown_key", err)
		}
	})

	t.Run("unannotated policy='' seamlessly accepts both ADR-0047 voice_prompt_sha256 and historical v0.4 vectors", func(t *testing.T) {
		entry := buildTestRegistryEntry(t, "qwen3tts-clone-compat", makeCloneEntryDoc(SpeechInputQwenClone, ""))
		casParsed, err := ParseSpeechOrderInputFormWithPolicy([]byte(validCASJSON), SpeechInputQwenClone, "")
		if err != nil || casParsed.VoicePromptSHA256 != validSHA {
			t.Fatalf("compat CAS = %+v, %v", casParsed, err)
		}
		if _, _, err := entry.CheckSpeechRequest(120, sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION, casParsed); err != nil {
			t.Fatalf("compat CheckSpeechRequest(CAS): %v", err)
		}
		legParsed, err := ParseSpeechOrderInputFormWithPolicy([]byte(validLegacyJSON), SpeechInputQwenClone, "")
		if err != nil || legParsed.VoicePrompt == nil {
			t.Fatalf("compat legacy = %+v, %v", legParsed, err)
		}
		if _, _, err := entry.CheckSpeechRequest(120, sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION, legParsed); err != nil {
			t.Fatalf("compat CheckSpeechRequest(legacy): %v", err)
		}
		// Neither key present -> missing_key (matches v0.4 golden expectation).
		_, err = ParseSpeechOrderInputFormWithPolicy([]byte(`{"language":"English","seed":"42","text":"Hello"}`), SpeechInputQwenClone, "")
		var ie *InputError
		if !errors.As(err, &ie) || ie.Code != "missing_key" {
			t.Fatalf("missing both under compat = %v, want missing_key", err)
		}
	})
}

func TestADR0047SpeechTranscribeRegistryInputAndASR1Tree(t *testing.T) {
	if !IsDiffusionTaskType(sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION) {
		t.Fatal("TASK_TYPE_SPEECH_TRANSCRIPTION must be a diffusion/panel task type")
	}
	mt, err := ExpectedMediaType(sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION)
	if err != nil || mt != MediaTypeApplicationJSON {
		t.Fatalf("ExpectedMediaType(SPEECH_TRANSCRIPTION) = %q, %v", mt, err)
	}

	entryDoc := map[string]any{
		"repo":     "openai/whisper-large-v3-turbo",
		"revision": "41f01f3fe87f28c78e2fbf8b568835947dd65ed9",
		"kind":     KindSpeech,
		"line":     "ASR-1",
		"engine":   "transcribe",
		"dtype":    "fp16",
		"delivery": "json-transcript-v1",
		"speech": map[string]any{
			"input":         SpeechInputTranscribe,
			"sample_rate":   16000,
			"channels":      1,
			"chunk_samples": 480000,
		},
		"transcribe": map[string]any{
			"languages":         []any{"en", "zh", "ja", "English", "Chinese"},
			"tasks":             []any{"transcribe", "translate"},
			"n_mels":            128,
			"chunk_seconds":     30,
			"temperature_milli": 0,
		},
		"specs": []any{
			map[string]any{"max_chunks": 1, "batch_cap": 1, "work_units": 80},
			map[string]any{"max_chunks": 4, "batch_cap": 1, "work_units": 260},
			map[string]any{"max_chunks": 10, "batch_cap": 1},
		},
	}
	entry := buildTestRegistryEntry(t, "whisper-large-v3-turbo", entryDoc)
	if !entry.IsTranscribe() {
		t.Fatal("expected entry.IsTranscribe() == true")
	}

	// TaskType cross-check on SpecByWorkUnits.
	spec, err := entry.SpecByWorkUnits(260, sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION)
	if err != nil || spec.MaxChunks != 4 {
		t.Fatalf("SpecByWorkUnits(260, SPEECH_TRANSCRIPTION) = %+v, %v", spec, err)
	}
	for _, wrongTT := range []sharedv1.TaskType{
		sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION,
		sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
		sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION,
	} {
		_, err := entry.SpecByWorkUnits(260, wrongTT)
		var re *RequestError
		if !errors.As(err, &re) || re.Code != RequestSpecTaskTypeMismatch {
			t.Fatalf("SpecByWorkUnits(%s) = %v, want %q", wrongTT, err, RequestSpecTaskTypeMismatch)
		}
	}

	audioSHA := strings.Repeat("9f8e7d6c", 8)
	validInput := `{"audio_sha256":"` + audioSHA + `","language":"zh","task":"transcribe","temperature_milli":0}`
	in, err := ParseTranscribeOrderInput([]byte(validInput))
	if err != nil {
		t.Fatalf("ParseTranscribeOrderInput(valid): %v", err)
	}
	if _, err := entry.CheckTranscribeRequest(260, sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION, in); err != nil {
		t.Fatalf("CheckTranscribeRequest(valid): %v", err)
	}

	// Input rejections.
	badInputs := []struct {
		name string
		raw  string
		code string
	}{
		{"inline audio", `{"audio_sha256":"` + audioSHA + `","audio_b64":"AAAA","language":"en","task":"transcribe","temperature_milli":0}`, InputInlineAudioForbidden},
		{"extra audio_cas", `{"audio_sha256":"` + audioSHA + `","audio_cas":"cas/audio-in/` + audioSHA + `","language":"en","task":"transcribe","temperature_milli":0}`, "unknown_key"},
		{"extra track", `{"audio_sha256":"` + audioSHA + `","track":"SPEECH_TRANSCRIBE_V1","language":"en","task":"transcribe","temperature_milli":0}`, "unknown_key"},
		{"duplicate key", `{"audio_sha256":"` + audioSHA + `","language":"en","language":"en","task":"transcribe","temperature_milli":0}`, "duplicate_key"},
		{"missing temperature_milli", `{"audio_sha256":"` + audioSHA + `","language":"en","task":"transcribe"}`, "missing_key"},
		{"temperature_milli as string", `{"audio_sha256":"` + audioSHA + `","language":"en","task":"transcribe","temperature_milli":"0"}`, "wrong_type"},
		{"temperature_milli as float", `{"audio_sha256":"` + audioSHA + `","language":"en","task":"transcribe","temperature_milli":0.0}`, "wrong_type"},
		{"non-zero temperature_milli", `{"audio_sha256":"` + audioSHA + `","language":"en","task":"transcribe","temperature_milli":200}`, InputTemperatureMustBeZero},
		{"negative-zero temperature_milli", `{"audio_sha256":"` + audioSHA + `","language":"en","task":"transcribe","temperature_milli":-0}`, InputTemperatureMustBeZero},
		{"bad audio_sha256", `{"audio_sha256":"ABCD","language":"en","task":"transcribe","temperature_milli":0}`, InputAudioHashFormat},
		{"bad task", `{"audio_sha256":"` + audioSHA + `","language":"en","task":"summarize","temperature_milli":0}`, InputTaskNotSupported},
		{"empty language", `{"audio_sha256":"` + audioSHA + `","language":"","task":"transcribe","temperature_milli":0}`, InputLanguageEmpty},
	}
	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseTranscribeOrderInput([]byte(tc.raw))
			var ie *InputError
			if !errors.As(err, &ie) || ie.Code != tc.code || !errors.Is(err, ErrInvalidOrder) {
				t.Fatalf("err = %v, want InputError(%q)", err, tc.code)
			}
		})
	}

	// Unregistered language (e.g. "auto" when not in entry.Transcribe.Languages) -> RequestLanguageNotRegistered.
	autoIn, err := ParseTranscribeOrderInput([]byte(`{"audio_sha256":"` + audioSHA + `","language":"auto","task":"transcribe","temperature_milli":0}`))
	if err != nil {
		t.Fatalf("ParseTranscribeOrderInput(auto): %v", err)
	}
	_, err = entry.CheckTranscribeRequest(260, sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION, autoIn)
	var re *RequestError
	if !errors.As(err, &re) || re.Code != RequestLanguageNotRegistered {
		t.Fatalf("CheckTranscribeRequest(auto) = %v, want %q", err, RequestLanguageNotRegistered)
	}

	// Test "ASR1" Merkle commitment & VerifyTranscriptJSON for K = 1, 2, 3, 4 on max_chunks = 4.
	taskID := strings.Repeat("12345678", 8)
	for k := uint64(1); k <= 4; k++ {
		segments := make([]map[string]any, int(k))
		for i := range segments {
			segments[i] = map[string]any{
				"chunk_index": i,
				"start_ms":    i * 30000,
				"end_ms":      (i + 1) * 30000,
				"text":        "hello world",
			}
		}
		transcriptBytes, err := json.Marshal(map[string]any{
			"audio_sha256": audioSHA,
			"language":     "zh",
			"model":        "whisper-large-v3-turbo",
			"segments":     segments,
			"task":         "transcribe",
			"text":         "hello world",
		})
		if err != nil {
			t.Fatal(err)
		}
		fileSHA := sha256.Sum256(transcriptBytes)
		asrLeaf, err := TranscribeFileLeafHash(taskID, fileSHA)
		if err != nil {
			t.Fatalf("TranscribeFileLeafHash: %v", err)
		}
		audLeaf, _ := SpeechFileLeafHash(taskID, fileSHA)
		if asrLeaf == audLeaf {
			t.Fatal("ASR1 leaf must differ from AUD1 leaf")
		}

		// leaves = [HEAD(1), CHUNK_0..CHUNK_{K-1}(K), FILE(1)], total K + 2.
		leaves := make([][32]byte, 0, int(k)+2)
		leaves = append(leaves, sha256.Sum256([]byte("\x00ASR1\x01head")))
		for c := uint64(0); c < k; c++ {
			leaves = append(leaves, sha256.Sum256([]byte{0x00, 'A', 'S', 'R', '1', 0x02, byte(c)}))
		}
		leaves = append(leaves, asrLeaf)
		root, path := computeRFC6962RootAndAuditPath(leaves, len(leaves)-1)

		validKs, err := VerifyTranscribeFileAuditPath(taskID, 4, fileSHA, path, root)
		if err != nil {
			t.Fatalf("K=%d VerifyTranscribeFileAuditPath: %v", k, err)
		}
		if err := VerifyTranscriptJSON(transcriptBytes, validKs); err != nil {
			t.Fatalf("K=%d VerifyTranscriptJSON: %v", k, err)
		}
	}

	// Reject malformed transcript JSON payloads.
	badTranscripts := []string{
		`not json`,
		`[]`,
		`{"audio_sha256":"` + audioSHA + `","language":"zh","model":"m","segments":[{}],"task":"transcribe"}`, // missing text
		`{"audio_sha256":"` + audioSHA + `","language":"zh","model":"m","segments":[{}],"task":"transcribe","text":"ok","extra":1}`,
		`{"audio_sha256":"` + audioSHA + `","language":"zh","model":"m","segments":[],"task":"transcribe","text":"ok"}`,
		`{"audio_sha256":"bad","language":"zh","model":"m","segments":[{}],"task":"transcribe","text":"ok"}`,
		`{"audio_sha256":"` + audioSHA + `","language":"zh","model":"m","segments":[{},{}],"task":"transcribe","text":"ok"}`, // 2 segments vs validChunks=[1]
	}
	for i, bad := range badTranscripts {
		if err := VerifyTranscriptJSON([]byte(bad), []uint64{1}); err == nil {
			t.Fatalf("badTranscript[%d] unexpectedly passed: %s", i, bad)
		}
	}
}

func TestADR0047IVC4DistilledVideoGuidanceAnd21LeafTree(t *testing.T) {
	ivc4Doc := map[string]any{
		"repo":               "Wan-AI/Wan2.2-FastWan-Diffusers",
		"revision":           "20261210a0b1c2d3e4f50123456789abcdef0124",
		"pipeline":           "WanPipeline",
		"denoiser":           "transformer",
		"dtype":              "bf16",
		"cfg_rule":           "none",
		"calls_per_step":     1,
		"leaf_dtype":         "bf16",
		"kind":               "video",
		"profile":            RuntimeClassIVC4,
		"b_lat":              2,
		"w_warmup":           2,
		"min_psnr_db":        36,
		"fps":                16,
		"crf":                18,
		"guidance_milli_min": 1000,
		"guidance_milli_max": 20000,
		"specs": []any{
			map[string]any{"width": 832, "height": 480, "frames": 121, "steps": 4, "batch_cap": 1, "work_units": 2200},
			map[string]any{"width": 1280, "height": 720, "frames": 121, "steps": 4, "batch_cap": 1, "work_units": 5800},
		},
	}
	ivc4Entry := buildTestRegistryEntry(t, "wan2.2-fastwan", ivc4Doc)
	if !ivc4Entry.IsIVC4() || ivc4Entry.BLat != 2 || ivc4Entry.WWarmup != 2 ||
		ivc4Entry.GuidanceMilliMin != 1000 || ivc4Entry.GuidanceMilliMax != 20000 {
		t.Fatalf("unexpected ivc4 entry: %+v", ivc4Entry)
	}

	legacyEntry := buildTestRegistryEntry(t, "legacy-video", map[string]any{
		"kind":           "video",
		"cfg_rule":       "separate",
		"calls_per_step": 2,
		"specs": []any{
			map[string]any{"width": 832, "height": 480, "frames": 33, "steps": 30, "batch_cap": 1, "work_units": 4300},
		},
	})

	g1000 := []byte(`{"prompt":"cinematic ocean sunrise","negative_prompt":"","seed":"7","guidance_milli":1000}`)
	// Standalone ParseOrderInput and legacy ivc1/2/3 entries continue to reject guidance_milli=1000.
	if _, err := ParseOrderInput(g1000); err == nil {
		t.Fatal("ParseOrderInput must preserve legacy >1000 rejection for golden vector compatibility")
	}
	if _, err := ParseOrderInputForEntry(g1000, legacyEntry); err == nil {
		t.Fatal("legacy ivc1/2/3 entry must reject guidance_milli=1000")
	}
	// ivc4 entry accepts guidance_milli=1000 and 20000, and rejects 999 and 20001.
	parsed, err := ParseOrderInputForEntry(g1000, ivc4Entry)
	if err != nil || parsed.GuidanceMilli != 1000 {
		t.Fatalf("ParseOrderInputForEntry(ivc4, 1000) = %+v, %v", parsed, err)
	}
	for _, bad := range []string{
		`{"prompt":"ocean","negative_prompt":"","seed":"7","guidance_milli":999}`,
		`{"prompt":"ocean","negative_prompt":"","seed":"7","guidance_milli":20001}`,
	} {
		_, err := ParseOrderInputForEntry([]byte(bad), ivc4Entry)
		var ie *InputError
		if !errors.As(err, &ie) || ie.Code != "guidance_range" {
			t.Fatalf("bad ivc4 guidance = %v, want guidance_range", err)
		}
	}

	// Verify 21-leaf "IVC4" commitment tree for frames=121, steps=4, calls_per_step=1, b_lat=2.
	chunks, err := IVC4ChunkCount(121, 2)
	if err != nil || chunks != 15 {
		t.Fatalf("IVC4ChunkCount(121, 2) = %d, %v; want 15", chunks, err)
	}
	nLeaves, err := IVC4LeafCount(4, 1, 121, 2)
	if err != nil || nLeaves != 21 {
		t.Fatalf("IVC4LeafCount(4, 1, 121, 2) = %d, %v; want 21", nLeaves, err)
	}
	if _, err := IVC4ChunkCount(120, 2); err == nil {
		t.Fatal("expected non-(1+4k) frames=120 to fail")
	}

	taskID := strings.Repeat("abcdef01", 8)
	mp4Bytes := []byte("ftypisom-bt709-h264-121-frames-mp4")
	mp4SHA := sha256.Sum256(mp4Bytes)
	ivc4FileLeaf, err := IVC4FileLeafHash(taskID, mp4SHA)
	if err != nil {
		t.Fatalf("IVC4FileLeafHash: %v", err)
	}
	ivc1FileLeaf, _ := FileLeafHash(taskID, mp4SHA)
	if ivc4FileLeaf == ivc1FileLeaf {
		t.Fatal("IVC4 file leaf must differ from IVC1 file leaf")
	}

	leaves := make([][32]byte, 21)
	for i := 0; i < 20; i++ {
		leaves[i] = sha256.Sum256([]byte{0x00, 'I', 'V', 'C', '4', byte(i)})
	}
	leaves[20] = ivc4FileLeaf
	root, path := computeRFC6962RootAndAuditPath(leaves, 20)

	if err := VerifyIVC4FileAuditPath(taskID, 4, 1, 121, 2, mp4SHA, path, root); err != nil {
		t.Fatalf("VerifyIVC4FileAuditPath: %v", err)
	}
	// Wrong leaf count (e.g. legacy VerifyFileAuditPath expects 4*1 + 4 + 2 = 10 leaves) must fail.
	if err := VerifyFileAuditPath(taskID, 4, 1, mp4SHA, path, root); err == nil {
		t.Fatal("IVC1 VerifyFileAuditPath must reject IVC4 21-leaf proof")
	}
	// Tampered MP4 hash must fail.
	badSHA := mp4SHA
	badSHA[0] ^= 0xff
	if err := VerifyIVC4FileAuditPath(taskID, 4, 1, 121, 2, badSHA, path, root); err == nil {
		t.Fatal("VerifyIVC4FileAuditPath must reject tampered MP4 hash")
	}
}
