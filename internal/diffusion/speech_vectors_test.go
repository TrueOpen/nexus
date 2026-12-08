package diffusion

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/wirefixture"
)

type speechFixtureFile struct {
	RegistryFileUTF8  string `json:"registry_file_utf8"`
	RegistrySHA256Hex string `json:"registry_sha256_hex"`
	ModelIDs          []struct {
		Entry      string `json:"entry"`
		EnvClassID string `json:"env_class_id"`
		ModelIDHex string `json:"model_id_hex"`
	} `json:"model_ids"`
	InputCases []struct {
		Name     string `json:"name"`
		InputHex string `json:"input_hex"`
		Valid    bool   `json:"valid"`
		Reason   string `json:"reason"`
	} `json:"input_cases"`
	RequestCases []struct {
		Name                string  `json:"name"`
		RegistrationHashHex string  `json:"registration_hash_hex"`
		TaskType            string  `json:"task_type"`
		MaxOutputTokens     uint64  `json:"max_output_tokens"`
		TaskIDHex           string  `json:"task_id_hex"`
		InputCase           string  `json:"input_case"`
		Units               uint64  `json:"units"`
		RequestJSON         *string `json:"request_json"`
		Reason              string  `json:"reason"`
	} `json:"request_cases"`
	WAVCases []struct {
		Name         string `json:"name"`
		Channels     uint64 `json:"channels"`
		SampleRate   uint64 `json:"sample_rate"`
		FileHex      string `json:"file_hex"`
		Valid        bool   `json:"valid"`
		SampleFrames uint64 `json:"sample_frames"`
		HeaderHex    string `json:"header_hex"`
	} `json:"wav_cases"`
	FilePathCases []struct {
		Name              string   `json:"name"`
		TaskIDHex         string   `json:"task_id_hex"`
		SampleFrames      uint64   `json:"sample_frames"`
		ChunkSamples      uint64   `json:"chunk_samples"`
		Chunks            uint64   `json:"chunks"`
		LeafCount         uint64   `json:"leaf_count"`
		FileLeafIndex     uint64   `json:"file_leaf_index"`
		FileHex           string   `json:"file_hex"`
		FileSHA256Hex     string   `json:"file_sha256_hex"`
		FileLeafHashHex   string   `json:"file_leaf_hash_hex"`
		OutputFilePathHex []string `json:"output_file_path_hex"`
		AnchorRootHex     string   `json:"anchor_root_hex"`
	} `json:"file_path_cases"`
}

func loadSpeechFixture(t *testing.T) speechFixtureFile {
	t.Helper()
	raw := wirefixture.ReadFile(t, "testdata/v1/task/anchor_speech_v1.json")
	var fx speechFixtureFile
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("unmarshal anchor_speech_v1.json: %v", err)
	}
	if len(fx.InputCases) == 0 || len(fx.RequestCases) == 0 || len(fx.WAVCases) == 0 || len(fx.FilePathCases) == 0 {
		t.Fatal("anchor_speech_v1.json is missing a case list")
	}
	return fx
}

func speechFixtureEntries(t *testing.T, fx speechFixtureFile) map[string]Entry {
	t.Helper()
	entries := make(map[string]Entry, len(fx.ModelIDs))
	for _, m := range fx.ModelIDs {
		entry, err := ParseRegistry([]byte(fx.RegistryFileUTF8), fx.RegistrySHA256Hex, m.Entry, m.EnvClassID, m.ModelIDHex)
		if err != nil {
			t.Fatalf("ParseRegistry(%s): %v", m.Entry, err)
		}
		entries[m.ModelIDHex] = entry
	}
	return entries
}

func TestSpeechRegistryEntryMatchesWireVectors(t *testing.T) {
	fx := loadSpeechFixture(t)
	sawSpeech := false
	for _, entry := range speechFixtureEntries(t, fx) {
		if !entry.IsSpeech() {
			if entry.Speech != nil || entry.CallsPerStep == 0 {
				t.Fatalf("entry %q: an image entry keeps calls_per_step and has no speech block", entry.Name)
			}
			continue
		}
		sawSpeech = true
		speech := entry.Speech
		if speech == nil || speech.Input != SpeechInputPhonemes || speech.SampleRate != 24000 || speech.Channels != 1 ||
			speech.ChunkSamples != 4 || len(speech.Voices) != 2 || speech.Alphabet == "" || entry.CallsPerStep != 0 {
			t.Fatalf("entry %q: unexpected speech block %+v", entry.Name, speech)
		}
		open := 0
		for _, spec := range entry.Specs {
			if spec.MaxUnits == 0 || spec.BatchCap == 0 || spec.Steps != 0 || spec.Width != 0 {
				t.Fatalf("entry %q: unexpected speech spec %+v", entry.Name, spec)
			}
			if spec.WorkUnits != nil {
				open++
			}
		}
		if len(entry.Specs) != 4 || open != 3 {
			t.Fatalf("entry %q: %d specs, %d open; want 4 and 3", entry.Name, len(entry.Specs), open)
		}
	}
	if !sawSpeech {
		t.Fatal("the fixture registry has no speech entry")
	}
}

func TestSpeechInputCasesMatchWireVectors(t *testing.T) {
	fx := loadSpeechFixture(t)
	for _, tc := range fx.InputCases {
		t.Run(tc.Name, func(t *testing.T) {
			raw, err := hex.DecodeString(tc.InputHex)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ParseSpeechOrderInput(raw)
			if tc.Valid {
				if err != nil {
					t.Fatalf("ParseSpeechOrderInput: %v", err)
				}
				return
			}
			var inputErr *InputError
			if !errors.As(err, &inputErr) || inputErr.Code != tc.Reason || !errors.Is(err, ErrInvalidOrder) {
				t.Fatalf("ParseSpeechOrderInput error = %v, want code %q", err, tc.Reason)
			}
		})
	}
}

func TestSpeechRequestCasesMatchWireVectors(t *testing.T) {
	fx := loadSpeechFixture(t)
	entries := speechFixtureEntries(t, fx)
	inputs := map[string][]byte{}
	for _, tc := range fx.InputCases {
		raw, _ := hex.DecodeString(tc.InputHex)
		inputs[tc.Name] = raw
	}
	taskTypes := map[string]sharedv1.TaskType{
		"IMAGE_GENERATION":  sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
		"VIDEO_GENERATION":  sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION,
		"SPEECH_GENERATION": sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION,
	}
	for _, tc := range fx.RequestCases {
		t.Run(tc.Name, func(t *testing.T) {
			entry, ok := entries[tc.RegistrationHashHex]
			taskType, known := taskTypes[tc.TaskType]
			if !ok || !known {
				t.Fatalf("unknown registration hash or task type %q", tc.TaskType)
			}
			input, err := ParseSpeechOrderInput(inputs[tc.InputCase])
			if err != nil {
				t.Fatalf("input case %q: %v", tc.InputCase, err)
			}
			spec, units, err := entry.CheckSpeechRequest(tc.MaxOutputTokens, taskType, input)
			if tc.RequestJSON == nil {
				var requestErr *RequestError
				if !errors.As(err, &requestErr) || requestErr.Code != tc.Reason || !errors.Is(err, ErrInvalidOrder) {
					t.Fatalf("CheckSpeechRequest error = %v, want code %q", err, tc.Reason)
				}
				// The header check alone must already refuse the refusals that need no input.
				_, headerErr := entry.SpecByWorkUnits(tc.MaxOutputTokens, taskType)
				needsInput := tc.Reason != RequestWorkUnitsNotRegistered && tc.Reason != RequestSpecTaskTypeMismatch
				if (headerErr == nil) != needsInput {
					t.Fatalf("SpecByWorkUnits error = %v for refusal %q", headerErr, tc.Reason)
				}
				return
			}
			if err != nil {
				t.Fatalf("CheckSpeechRequest: %v", err)
			}
			var want struct {
				Model     string      `json:"model"`
				MaxUnits  uint64      `json:"max_units"`
				RequestID string      `json:"request_id"`
				Phonemes  string      `json:"phonemes"`
				Voice     string      `json:"voice"`
				Seed      json.Number `json:"seed"`
			}
			if err := json.Unmarshal([]byte(*tc.RequestJSON), &want); err != nil {
				t.Fatal(err)
			}
			if entry.Name != want.Model || spec.MaxUnits != want.MaxUnits || units != tc.Units || tc.TaskIDHex != want.RequestID ||
				input.Phonemes != want.Phonemes || input.Voice != want.Voice || strconv.FormatInt(input.Seed, 10) != want.Seed.String() {
				t.Fatalf("request mismatch: spec %+v units %d input %+v, want %s", spec, units, input, *tc.RequestJSON)
			}
		})
	}
}

func TestSpeechWAVCasesMatchWireVectors(t *testing.T) {
	fx := loadSpeechFixture(t)
	for _, tc := range fx.WAVCases {
		t.Run(tc.Name, func(t *testing.T) {
			file, err := hex.DecodeString(tc.FileHex)
			if err != nil {
				t.Fatal(err)
			}
			frames, err := CheckCanonicalWAV(file, tc.Channels, tc.SampleRate)
			if !tc.Valid {
				if err == nil || !errors.Is(err, ErrInvalidProof) {
					t.Fatalf("CheckCanonicalWAV = %d, %v; want a refusal", frames, err)
				}
				return
			}
			if err != nil || frames != tc.SampleFrames {
				t.Fatalf("CheckCanonicalWAV = %d, %v; want %d frames", frames, err, tc.SampleFrames)
			}
			// What the upload path computes from the declared size alone must agree.
			sized, err := WAVSampleFrames(uint64(len(file)), tc.Channels)
			header, headerErr := CanonicalWAVHeader(tc.Channels, tc.SampleRate, uint64(len(file))-WAVHeaderBytes)
			if err != nil || headerErr != nil || sized != frames || hex.EncodeToString(header[:]) != tc.HeaderHex {
				t.Fatalf("size-derived frames %d (%v) or header %x (%v) differ", sized, err, header, headerErr)
			}
		})
	}
}

func TestSpeechFilePathCasesMatchWireVectors(t *testing.T) {
	fx := loadSpeechFixture(t)
	for _, tc := range fx.FilePathCases {
		t.Run(tc.Name, func(t *testing.T) {
			file, err := hex.DecodeString(tc.FileHex)
			if err != nil {
				t.Fatal(err)
			}
			frames, err := CheckCanonicalWAV(file, 1, 24000)
			if err != nil || frames != tc.SampleFrames {
				t.Fatalf("CheckCanonicalWAV = %d, %v", frames, err)
			}
			n, err := SpeechLeafCount(frames, tc.ChunkSamples)
			if err != nil || n != tc.LeafCount || n-1 != tc.FileLeafIndex || n-2 != tc.Chunks {
				t.Fatalf("SpeechLeafCount = %d, %v; want %d", n, err, tc.LeafCount)
			}
			fileSHA := sha256.Sum256(file)
			if hex.EncodeToString(fileSHA[:]) != tc.FileSHA256Hex {
				t.Fatal("file_sha256_hex mismatch")
			}
			leaf, err := SpeechFileLeafHash(tc.TaskIDHex, fileSHA)
			if err != nil || hex.EncodeToString(leaf[:]) != tc.FileLeafHashHex {
				t.Fatalf("SpeechFileLeafHash = %x, %v; want %s", leaf, err, tc.FileLeafHashHex)
			}
			if ivc, _ := FileLeafHash(tc.TaskIDHex, fileSHA); ivc == leaf {
				t.Fatal("the AUD1 and IVC1 file leaves must differ")
			}
			var siblings [][]byte
			for _, s := range tc.OutputFilePathHex {
				b, err := hex.DecodeString(s)
				if err != nil {
					t.Fatal(err)
				}
				siblings = append(siblings, b)
			}
			var root [32]byte
			rootBytes, _ := hex.DecodeString(tc.AnchorRootHex)
			copy(root[:], rootBytes)
			if err := VerifySpeechFileAuditPath(tc.TaskIDHex, frames, tc.ChunkSamples, fileSHA, siblings, root); err != nil {
				t.Fatalf("VerifySpeechFileAuditPath: %v", err)
			}
			badSHA := fileSHA
			badSHA[0] ^= 1
			if err := VerifySpeechFileAuditPath(tc.TaskIDHex, frames, tc.ChunkSamples, badSHA, siblings, root); err == nil {
				t.Fatal("expected a tampered file hash to be refused")
			}
			// A file of one more chunk has another tree: the same path must not verify.
			if err := VerifySpeechFileAuditPath(tc.TaskIDHex, frames+tc.ChunkSamples, tc.ChunkSamples, fileSHA, siblings, root); err == nil {
				t.Fatal("expected the path to be refused in a tree of one more chunk")
			}
			if err := VerifySpeechFileAuditPath(tc.TaskIDHex, frames, tc.ChunkSamples, fileSHA, siblings[:len(siblings)-1], root); err == nil {
				t.Fatal("expected a truncated path to be refused")
			}
		})
	}
}

func TestSpeechExpectedMediaTypeAndTaskTypeGate(t *testing.T) {
	media, err := ExpectedMediaType(sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION)
	if err != nil || media != "audio/wav" {
		t.Fatalf("ExpectedMediaType(SPEECH_GENERATION) = %q, %v", media, err)
	}
	if !IsDiffusionTaskType(sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION) {
		t.Fatal("SPEECH_GENERATION must be a diffusion-profile task type")
	}
	if IsDiffusionTaskType(sharedv1.TaskType_TASK_TYPE_AUDIO_GENERATION) {
		t.Fatal("AUDIO_GENERATION is reserved and must not be accepted")
	}
	if _, err := ExpectedMediaType(sharedv1.TaskType_TASK_TYPE_AUDIO_GENERATION); err == nil {
		t.Fatal("AUDIO_GENERATION has no media type")
	}
}
