package diffusion

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
)

// anchor_speech_qwen_v1.json holds the text input forms of the speech contract: the input of each
// form, the request and every refusal in the contract's order, and the weighted length.
type speechQwenFixture struct {
	RegistryFileUTF8  string `json:"registry_file_utf8"`
	RegistrySHA256Hex string `json:"registry_sha256_hex"`
	ModelIDs          []struct {
		Entry      string `json:"entry"`
		EnvClassID string `json:"env_class_id"`
		ModelIDHex string `json:"model_id_hex"`
	} `json:"model_ids"`
	InputCases []struct {
		Name     string `json:"name"`
		Form     string `json:"form"`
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
	UnitCases []struct {
		Text  string `json:"text"`
		Units uint64 `json:"units"`
	} `json:"units_cases"`
	FileCases []struct {
		Name           string   `json:"name"`
		Entry          string   `json:"entry"`
		MaxUnits       uint64   `json:"max_units"`
		SampleFrames   uint64   `json:"sample_frames"`
		Accepted       bool     `json:"accepted"`
		FileHex        string   `json:"file_hex"`
		TaskIDHex      string   `json:"task_id_hex"`
		Chunks         uint64   `json:"chunks"`
		LeafCount      uint64   `json:"leaf_count"`
		FileLeafIndex  uint64   `json:"file_leaf_index"`
		FileSHA256Hex  string   `json:"file_sha256_hex"`
		FileLeafHash   string   `json:"file_leaf_hash_hex"`
		OutputFilePath []string `json:"output_file_path_hex"`
		AnchorRootHex  string   `json:"anchor_root_hex"`
	} `json:"file_cases"`
}

func loadSpeechQwenFixture(t *testing.T) (speechQwenFixture, map[string]Entry) {
	t.Helper()
	raw, err := os.ReadFile("testdata/anchor_speech_qwen3tts_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx speechQwenFixture
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	entries := map[string]Entry{}
	for _, m := range fx.ModelIDs {
		entry, err := ParseRegistry([]byte(fx.RegistryFileUTF8), fx.RegistrySHA256Hex, m.Entry, m.EnvClassID, m.ModelIDHex)
		if err != nil {
			t.Fatalf("ParseRegistry(%s): %v", m.Entry, err)
		}
		entries[m.ModelIDHex] = entry
	}
	if len(entries) != 4 || len(fx.InputCases) == 0 || len(fx.RequestCases) == 0 || len(fx.UnitCases) == 0 {
		t.Fatal("fixture is missing a section")
	}
	return fx, entries
}

func TestSpeechQwenInputCases(t *testing.T) {
	fx, _ := loadSpeechQwenFixture(t)
	for _, tc := range fx.InputCases {
		t.Run(tc.Name, func(t *testing.T) {
			raw, _ := hex.DecodeString(tc.InputHex)
			input, err := ParseSpeechOrderInputForm(raw, tc.Form)
			if tc.Valid {
				if err != nil || input.Form != tc.Form || input.Text == "" {
					t.Fatalf("ParseSpeechOrderInputForm = %+v, %v", input, err)
				}
				return
			}
			var inputErr *InputError
			if !errors.As(err, &inputErr) || inputErr.Code != tc.Reason || !errors.Is(err, ErrInvalidOrder) {
				t.Fatalf("error = %v, want code %q", err, tc.Reason)
			}
		})
	}
}

func TestSpeechQwenRequestCases(t *testing.T) {
	fx, entries := loadSpeechQwenFixture(t)
	inputs := map[string][]byte{}
	for _, tc := range fx.InputCases {
		inputs[tc.Name], _ = hex.DecodeString(tc.InputHex)
	}
	taskTypes := map[string]sharedv1.TaskType{
		"IMAGE_GENERATION":  sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
		"SPEECH_GENERATION": sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION,
	}
	for _, tc := range fx.RequestCases {
		t.Run(tc.Name, func(t *testing.T) {
			entry, known := entries[tc.RegistrationHashHex]
			if !known {
				// A registration that names no entry has no request before its input is read.
				if tc.Reason != RequestWorkUnitsNotRegistered {
					t.Fatalf("unknown registration, want %q", tc.Reason)
				}
				return
			}
			input, err := ParseSpeechOrderInputForm(inputs[tc.InputCase], entry.Speech.Input)
			var spec Spec
			var units uint64
			if err == nil {
				spec, units, err = entry.CheckSpeechRequest(tc.MaxOutputTokens, taskTypes[tc.TaskType], input)
			}
			if tc.RequestJSON == nil {
				var requestErr *RequestError
				var inputErr *InputError
				switch {
				case errors.As(err, &requestErr):
					if requestErr.Code != tc.Reason {
						t.Fatalf("refusal = %q, want %q", requestErr.Code, tc.Reason)
					}
				case errors.As(err, &inputErr):
					if inputErr.Code != tc.Reason {
						t.Fatalf("input error = %q, want %q", inputErr.Code, tc.Reason)
					}
				default:
					t.Fatalf("error = %v, want %q", err, tc.Reason)
				}
				if !errors.Is(err, ErrInvalidOrder) {
					t.Fatalf("error %v is not an invalid order", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("CheckSpeechRequest: %v", err)
			}
			var want struct {
				Model       string  `json:"model"`
				MaxUnits    uint64  `json:"max_units"`
				RequestID   string  `json:"request_id"`
				Text        string  `json:"text"`
				Language    string  `json:"language"`
				Voice       string  `json:"voice"`
				Instruct    *string `json:"instruct"`
				VoicePrompt *struct {
					Mode     string `json:"mode"`
					SpkEmb   string `json:"spk_emb"`
					RefCodes string `json:"ref_codes"`
					RefText  string `json:"ref_text"`
				} `json:"voice_prompt"`
				Seed json.Number `json:"seed"`
			}
			if err := json.Unmarshal([]byte(*tc.RequestJSON), &want); err != nil {
				t.Fatal(err)
			}
			if entry.Name != want.Model || spec.MaxUnits != want.MaxUnits || units != tc.Units || tc.TaskIDHex != want.RequestID ||
				input.Text != want.Text || input.Language != want.Language || input.Voice != want.Voice ||
				(input.Instruct == nil) != (want.Instruct == nil) || (input.Instruct != nil && *input.Instruct != *want.Instruct) ||
				string(want.Seed) != jsonInt(input.Seed) {
				t.Fatalf("request mismatch: entry %q spec %+v units %d input %+v, want %s", entry.Name, spec, units, input, *tc.RequestJSON)
			}
			if (input.VoicePrompt == nil) != (want.VoicePrompt == nil) {
				t.Fatalf("voice prompt presence mismatch")
			}
			if p := input.VoicePrompt; p != nil {
				w := want.VoicePrompt
				if p.Mode != w.Mode || base64.StdEncoding.EncodeToString(p.SpkEmb) != w.SpkEmb || p.RefText != w.RefText ||
					(p.RefCodes != nil && base64.StdEncoding.EncodeToString(p.RefCodes) != w.RefCodes) {
					t.Fatalf("voice prompt %+v, want %+v", p, w)
				}
			}
		})
	}
}

func jsonInt(v int64) string { b, _ := json.Marshal(v); return string(b) }

func TestSpeechQwenUnitCases(t *testing.T) {
	fx, _ := loadSpeechQwenFixture(t)
	for _, tc := range fx.UnitCases {
		if got := SpeechTextUnits(tc.Text); got != tc.Units {
			t.Errorf("units(%q) = %d, want %d", tc.Text, got, tc.Units)
		}
	}
}

// A delivered WAV of a text-form entry holds whole frames and at most the tier's frame cap.
func TestSpeechQwenFileCases(t *testing.T) {
	fx, entries := loadSpeechQwenFixture(t)
	byName := map[string]Entry{}
	for _, e := range entries {
		byName[e.Name] = e
	}
	if len(fx.FileCases) == 0 {
		t.Fatal("no file case")
	}
	for _, tc := range fx.FileCases {
		entry := byName[tc.Entry]
		var spec Spec
		for _, s := range entry.Specs {
			if s.MaxUnits == tc.MaxUnits {
				spec = s
			}
		}
		file, _ := hex.DecodeString(tc.FileHex)
		frames, err := CheckCanonicalWAV(file, entry.Speech.Channels, entry.Speech.SampleRate)
		if err != nil || frames != tc.SampleFrames {
			t.Fatalf("%s: sample frames = %d (%v), want %d", tc.Name, frames, err, tc.SampleFrames)
		}
		err = entry.CheckSpeechSampleCount(spec, tc.SampleFrames)
		if (err == nil) != tc.Accepted {
			t.Fatalf("%s: accepted = %v (%v), want %v", tc.Name, err == nil, err, tc.Accepted)
		}
		if !tc.Accepted {
			continue
		}
		// The leaf count, the file leaf, its audit path and the root, as the Builder checks a delivery.
		n, err := SpeechLeafCount(frames, entry.Speech.ChunkSamples)
		if err != nil || n != tc.LeafCount || n != tc.Chunks+2 || tc.FileLeafIndex != n-1 {
			t.Fatalf("%s: leaves = %d (%v), want %d = chunks %d + 2 with the file leaf at %d", tc.Name, n, err, tc.LeafCount, tc.Chunks, tc.FileLeafIndex)
		}
		sum := sha256.Sum256(file)
		if hex.EncodeToString(sum[:]) != tc.FileSHA256Hex {
			t.Fatalf("%s: file sha256 %x, want %s", tc.Name, sum, tc.FileSHA256Hex)
		}
		leaf, err := SpeechFileLeafHash(tc.TaskIDHex, sum)
		if err != nil || hex.EncodeToString(leaf[:]) != tc.FileLeafHash {
			t.Fatalf("%s: file leaf %x (%v), want %s", tc.Name, leaf, err, tc.FileLeafHash)
		}
		path := make([][]byte, len(tc.OutputFilePath))
		for i, sibling := range tc.OutputFilePath {
			path[i], _ = hex.DecodeString(sibling)
		}
		var root [32]byte
		rawRoot, _ := hex.DecodeString(tc.AnchorRootHex)
		copy(root[:], rawRoot)
		if err := VerifySpeechFileAuditPath(tc.TaskIDHex, frames, entry.Speech.ChunkSamples, sum, path, root); err != nil {
			t.Fatalf("%s: the audit path does not rebuild the root: %v", tc.Name, err)
		}
		if other, err := RootFromAuditPath(leaf, tc.FileLeafIndex-1, n, path); err == nil && other == root {
			t.Fatalf("%s: the audit path verifies from another index", tc.Name)
		}
		var wrong [32]byte
		if err := VerifySpeechFileAuditPath(tc.TaskIDHex, frames, entry.Speech.ChunkSamples, sum, path, wrong); err == nil {
			t.Fatalf("%s: the audit path verified against another root", tc.Name)
		}
	}
}
