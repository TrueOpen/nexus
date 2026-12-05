package diffusion

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/wirefixture"
)

type diffusionFixtureFile struct {
	RegistryFileUTF8  string `json:"registry_file_utf8"`
	RegistrySHA256Hex string `json:"registry_sha256_hex"`
	ModelIDs          []struct {
		Entry                string `json:"entry"`
		EnvClassID           string `json:"env_class_id"`
		CheckerCanonicalUTF8 string `json:"checker_canonical_utf8"`
		ModelIDHex           string `json:"model_id_hex"`
	} `json:"model_ids"`
	InputCases []struct {
		Name      string `json:"name"`
		InputUTF8 string `json:"input_utf8"`
		InputHex  string `json:"input_hex"`
		Valid     bool   `json:"valid"`
		Reason    string `json:"reason"`
		Parsed    *struct {
			Prompt         string `json:"prompt"`
			NegativePrompt string `json:"negative_prompt"`
			Seed           string `json:"seed"`
			GuidanceMilli  int64  `json:"guidance_milli"`
		} `json:"parsed"`
	} `json:"input_cases"`
	RequestCases []struct {
		Name                string  `json:"name"`
		RegistrationHashHex string  `json:"registration_hash_hex"`
		TaskType            string  `json:"task_type"`
		MaxOutputTokens     uint64  `json:"max_output_tokens"`
		TaskIDHex           string  `json:"task_id_hex"`
		InputCase           string  `json:"input_case"`
		RequestJSON         *string `json:"request_json"`
		Reject              string  `json:"reject"`
	} `json:"request_cases"`
	FilePathCases []struct {
		Name              string   `json:"name"`
		TaskIDHex         string   `json:"task_id_hex"`
		Steps             uint64   `json:"steps"`
		CallsPerStep      uint64   `json:"calls_per_step"`
		LeafCount         uint64   `json:"leaf_count"`
		FileLeafIndex     uint64   `json:"file_leaf_index"`
		FileHex           string   `json:"file_hex"`
		FileSHA256Hex     string   `json:"file_sha256_hex"`
		FileLeafHashHex   string   `json:"file_leaf_hash_hex"`
		OutputFilePathHex []string `json:"output_file_path_hex"`
		AnchorRootHex     string   `json:"anchor_root_hex"`
	} `json:"file_path_cases"`
}

func loadDiffusionFixture(t *testing.T) diffusionFixtureFile {
	t.Helper()
	raw := wirefixture.ReadFile(t, "testdata/v1/task/anchor_diffusion_v1.json")
	var fx diffusionFixtureFile
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("unmarshal anchor_diffusion_v1.json: %v", err)
	}
	return fx
}

func TestDiffusionModelIDsAndRegistryMatchWireVectors(t *testing.T) {
	fx := loadDiffusionFixture(t)
	regBytes := []byte(fx.RegistryFileUTF8)

	var regObj map[string]any
	dec := json.NewDecoder(bytes.NewReader(regBytes))
	dec.UseNumber()
	if err := dec.Decode(&regObj); err != nil {
		t.Fatalf("decode registry: %v", err)
	}
	models := regObj["models"].(map[string]any)

	for _, tc := range fx.ModelIDs {
		t.Run(tc.Entry, func(t *testing.T) {
			canon, err := CheckerCanonicalJSON([]any{tc.EnvClassID, models[tc.Entry]})
			if err != nil {
				t.Fatalf("CheckerCanonicalJSON: %v", err)
			}
			if string(canon) != tc.CheckerCanonicalUTF8 {
				t.Fatalf("canonical JSON mismatch:\ngot:  %s\nwant: %s", canon, tc.CheckerCanonicalUTF8)
			}
			id, err := ModelID(tc.EnvClassID, models[tc.Entry])
			if err != nil {
				t.Fatalf("ModelID: %v", err)
			}
			if hex.EncodeToString(id[:]) != tc.ModelIDHex {
				t.Fatalf("model_id = %x, want %s", id, tc.ModelIDHex)
			}
			entry, err := ParseRegistry(regBytes, fx.RegistrySHA256Hex, tc.Entry, tc.EnvClassID, tc.ModelIDHex)
			if err != nil {
				t.Fatalf("ParseRegistry: %v", err)
			}
			if entry.Name != tc.Entry || entry.ModelID != tc.ModelIDHex || entry.EnvClassID != tc.EnvClassID {
				t.Fatalf("unexpected entry: %+v", entry)
			}
		})
	}
}

func TestDiffusionInputCasesMatchWireVectors(t *testing.T) {
	fx := loadDiffusionFixture(t)
	if len(fx.InputCases) == 0 {
		t.Fatal("fixture has no input_cases")
	}
	for _, tc := range fx.InputCases {
		t.Run(tc.Name, func(t *testing.T) {
			var raw []byte
			if tc.InputHex != "" {
				var err error
				raw, err = hex.DecodeString(tc.InputHex)
				if err != nil {
					t.Fatalf("decode input_hex: %v", err)
				}
			} else {
				raw = []byte(tc.InputUTF8)
			}
			parsed, err := ParseOrderInput(raw)
			if !tc.Valid {
				if err == nil {
					t.Fatalf("expected reject %q, got valid input %+v", tc.Reason, parsed)
				}
				var inputErr *InputError
				if !errors.As(err, &inputErr) {
					t.Fatalf("expected *InputError, got %T (%v)", err, err)
				}
				if inputErr.Code != tc.Reason {
					t.Fatalf("reject code = %q, want %q (err=%v)", inputErr.Code, tc.Reason, err)
				}
				if !errors.Is(err, ErrInvalidOrder) {
					t.Fatalf("expected ErrInvalidOrder wrapping, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseOrderInput unexpected error: %v", err)
			}
			if tc.Parsed != nil {
				if parsed.Prompt != tc.Parsed.Prompt ||
					parsed.NegativePrompt != tc.Parsed.NegativePrompt ||
					fmt.Sprintf("%d", parsed.Seed) != tc.Parsed.Seed ||
					parsed.GuidanceMilli != tc.Parsed.GuidanceMilli {
					t.Fatalf("parsed = %+v, want %+v", parsed, tc.Parsed)
				}
			}
		})
	}
}

func TestDiffusionRequestCasesMatchWireVectors(t *testing.T) {
	fx := loadDiffusionFixture(t)
	regBytes := []byte(fx.RegistryFileUTF8)
	entriesByRegHash := make(map[string]Entry, len(fx.ModelIDs))
	for _, m := range fx.ModelIDs {
		entry, err := ParseRegistry(regBytes, fx.RegistrySHA256Hex, m.Entry, m.EnvClassID, m.ModelIDHex)
		if err != nil {
			t.Fatalf("ParseRegistry(%s): %v", m.Entry, err)
		}
		entriesByRegHash[m.ModelIDHex] = entry
	}
	taskTypeOf := func(name string, entry Entry) sharedv1.TaskType {
		switch name {
		case "IMAGE_GENERATION":
			return sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION
		case "VIDEO_GENERATION":
			return sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION
		default:
			if entry.Kind == "video" {
				return sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION
			}
			return sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION
		}
	}

	for _, tc := range fx.RequestCases {
		t.Run(tc.Name, func(t *testing.T) {
			entry, ok := entriesByRegHash[tc.RegistrationHashHex]
			if !ok {
				t.Fatalf("unknown registration_hash %s", tc.RegistrationHashHex)
			}
			tt := taskTypeOf(tc.TaskType, entry)
			spec, err := entry.SpecByWorkUnits(tc.MaxOutputTokens, tt)
			if tc.RequestJSON == nil {
				if err == nil {
					t.Fatalf("expected spec lookup failure for W=%d task_type=%s, got %+v", tc.MaxOutputTokens, tt, spec)
				}
				return
			}
			if err != nil {
				t.Fatalf("SpecByWorkUnits(W=%d, %s): %v", tc.MaxOutputTokens, tt, err)
			}
			var want struct {
				Width  int64  `json:"width"`
				Height int64  `json:"height"`
				Frames *int64 `json:"frames"`
				Steps  uint64 `json:"steps"`
			}
			if err := json.Unmarshal([]byte(*tc.RequestJSON), &want); err != nil {
				t.Fatalf("unmarshal request_json: %v", err)
			}
			if spec.Width != want.Width || spec.Height != want.Height || spec.Steps != want.Steps ||
				(spec.Frames == nil) != (want.Frames == nil) ||
				(spec.Frames != nil && *spec.Frames != *want.Frames) {
				t.Fatalf("spec = %+v, want %+v", spec, want)
			}
		})
	}
}

func TestDiffusionFileAuditPathsMatchWireVectors(t *testing.T) {
	fx := loadDiffusionFixture(t)
	for _, tc := range fx.FilePathCases {
		t.Run(tc.Name, func(t *testing.T) {
			fileBytes, err := hex.DecodeString(tc.FileHex)
			if err != nil {
				t.Fatalf("decode file_hex: %v", err)
			}
			fileSHA := sha256.Sum256(fileBytes)
			if hex.EncodeToString(fileSHA[:]) != tc.FileSHA256Hex {
				t.Fatalf("file sha256 = %x, want %s", fileSHA, tc.FileSHA256Hex)
			}
			leaf, err := FileLeafHash(tc.TaskIDHex, fileSHA)
			if err != nil {
				t.Fatalf("FileLeafHash: %v", err)
			}
			if hex.EncodeToString(leaf[:]) != tc.FileLeafHashHex {
				t.Fatalf("file leaf = %x, want %s", leaf, tc.FileLeafHashHex)
			}
			siblings := make([][]byte, len(tc.OutputFilePathHex))
			for i, h := range tc.OutputFilePathHex {
				b, err := hex.DecodeString(h)
				if err != nil {
					t.Fatalf("decode sibling[%d]: %v", i, err)
				}
				siblings[i] = b
			}
			rootBytes, err := hex.DecodeString(tc.AnchorRootHex)
			if err != nil {
				t.Fatalf("decode anchor_root_hex: %v", err)
			}
			var root [32]byte
			copy(root[:], rootBytes)
			if err := VerifyFileAuditPath(tc.TaskIDHex, tc.Steps, tc.CallsPerStep, fileSHA, siblings, root); err != nil {
				t.Fatalf("VerifyFileAuditPath: %v", err)
			}
			// Tampered file hash must fail.
			badSHA := fileSHA
			badSHA[0] ^= 0xff
			if err := VerifyFileAuditPath(tc.TaskIDHex, tc.Steps, tc.CallsPerStep, badSHA, siblings, root); err == nil {
				t.Fatal("expected VerifyFileAuditPath to reject tampered file hash")
			}
			// Truncated path must fail.
			if err := VerifyFileAuditPath(tc.TaskIDHex, tc.Steps, tc.CallsPerStep, fileSHA, siblings[:len(siblings)-1], root); err == nil {
				t.Fatal("expected VerifyFileAuditPath to reject truncated path")
			}
		})
	}
}

type mapFetcher struct {
	files map[string][]byte
	calls int
}

func (f *mapFetcher) Fetch(_ context.Context, uri string, _ int64) ([]byte, error) {
	f.calls++
	b, ok := f.files[uri]
	if !ok {
		return nil, fmt.Errorf("%w: missing %s", ErrUnavailable, uri)
	}
	return b, nil
}

func TestDiffusionManifestAndLoaderMatchWireFixture(t *testing.T) {
	raw := wirefixture.ReadFile(t, "testdata/v1/hub/model_profile_diffusion_v1.json")
	var fx struct {
		Vectors []struct {
			Name        string `json:"name"`
			PayloadUTF8 string `json:"payload_utf8"`
			DigestHex   string `json:"digest_hex"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatalf("unmarshal model_profile_diffusion_v1.json: %v", err)
	}
	var manifestPayload, manifestDigest string
	for _, v := range fx.Vectors {
		if v.Name == "diffusion_model_manifest_v1" {
			manifestPayload = v.PayloadUTF8
			manifestDigest = v.DigestHex
			break
		}
	}
	if manifestPayload == "" {
		t.Fatal("diffusion_model_manifest_v1 vector not found")
	}

	diffFx := loadDiffusionFixture(t)
	regHash := diffFx.ModelIDs[0].ModelIDHex
	ref, err := ParseManifest([]byte(manifestPayload), manifestDigest, regHash)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if ref.Entry != "image-a" || ref.RegistrySHA256 != diffFx.RegistrySHA256Hex {
		t.Fatalf("unexpected ivc_registry ref: %+v", ref)
	}

	fetcher := &mapFetcher{files: map[string][]byte{
		"https://models.trueopen.example/diffusion/image-a/manifest-v1.json": []byte(manifestPayload),
		ref.RegistryURI: []byte(diffFx.RegistryFileUTF8),
	}}
	loader := NewLoader(fetcher)
	profileRef := ProfileRef{
		ModelID:          "cfbddb216a4a8690107ab361219c3be1731240c6648051f4d30e58471ad688fa",
		ProfileVersion:   1,
		ManifestURI:      "https://models.trueopen.example/diffusion/image-a/manifest-v1.json",
		ManifestHash:     manifestDigest,
		RegistrationHash: regHash,
	}
	entry, err := loader.LoadEntry(context.Background(), profileRef)
	if err != nil {
		t.Fatalf("LoadEntry: %v", err)
	}
	if entry.Name != "image-a" || entry.CallsPerStep != 1 || len(entry.Specs) != 2 {
		t.Fatalf("unexpected loaded entry: %+v", entry)
	}
	// Second call must hit cache without calling fetcher again.
	callsBefore := fetcher.calls
	if _, err := loader.LoadEntry(context.Background(), profileRef); err != nil {
		t.Fatalf("LoadEntry cached: %v", err)
	}
	if fetcher.calls != callsBefore {
		t.Fatalf("expected cache hit; fetcher calls went from %d to %d", callsBefore, fetcher.calls)
	}
}

func TestValidateOrderGenerationParamsAndPanelParams(t *testing.T) {
	validOrder := &taskv1.TaskOrderV3{
		PayloadMode: taskv1.PayloadModeV1_PAYLOAD_MODE_V1_PLAINTEXT,
		TaskType:    sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
		GenerationParams: &taskv1.GenerationParamsV1{
			GenerationParamsSchemaVersion: 1,
			MaxOutputTokens:               420,
			MaxOutputDuration:             4200,
			DecodingParams: &taskv1.DecodingParamsV1{
				TopPPpm:              1_000_000,
				RepetitionPenaltyPpm: 1_000_000,
			},
		},
	}
	w, err := ValidateOrderGenerationParams(validOrder, []sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION})
	if err != nil || w != 420 {
		t.Fatalf("ValidateOrderGenerationParams = (%d, %v), want (420, nil)", w, err)
	}
	// Wrong duration fails.
	badDur := &taskv1.TaskOrderV3{
		PayloadMode: taskv1.PayloadModeV1_PAYLOAD_MODE_V1_PLAINTEXT,
		TaskType:    sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
		GenerationParams: &taskv1.GenerationParamsV1{
			MaxOutputTokens:   420,
			MaxOutputDuration: 4201,
			DecodingParams:    &taskv1.DecodingParamsV1{TopPPpm: 1_000_000, RepetitionPenaltyPpm: 1_000_000},
		},
	}
	if _, err := ValidateOrderGenerationParams(badDur, nil); err == nil {
		t.Fatal("expected mismatch max_output_duration to fail")
	}
	// Non-zero seed in decoding_params fails.
	badSeed := &taskv1.TaskOrderV3{
		PayloadMode: taskv1.PayloadModeV1_PAYLOAD_MODE_V1_PLAINTEXT,
		TaskType:    sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
		GenerationParams: &taskv1.GenerationParamsV1{
			MaxOutputTokens:   420,
			MaxOutputDuration: 4200,
			DecodingParams:    &taskv1.DecodingParamsV1{TopPPpm: 1_000_000, RepetitionPenaltyPpm: 1_000_000, Seed: 1},
		},
	}
	if _, err := ValidateOrderGenerationParams(badSeed, nil); err == nil {
		t.Fatal("expected non-zero decoding seed to fail")
	}

	// Panel params validation (size in [1,15], threshold == ceil(2*size/3), window >= 2).
	if err := ValidatePanelParams(1, 1, 2); err != nil {
		t.Fatalf("ValidatePanelParams(1,1,2): %v", err)
	}
	if err := ValidatePanelParams(3, 2, 10); err != nil {
		t.Fatalf("ValidatePanelParams(3,2,10): %v", err)
	}
	if err := ValidatePanelParams(0, 0, 10); err == nil {
		t.Fatal("expected panel_size=0 to fail")
	}
	if err := ValidatePanelParams(3, 3, 10); err == nil {
		t.Fatal("expected wrong panel_threshold to fail")
	}
	if err := ValidatePanelParams(3, 2, 1); err == nil {
		t.Fatal("expected vote_window=1 to fail")
	}

	// Panel-mode retention must strictly exceed PanelAuditLifeBlocks.
	base := PanelRetentionParams{
		VoteWindowBlocks:           30,
		OpenWindowBlocks:           1800,
		ProofWindowBlocks:          1800,
		VerdictWindowBlocks:        7200,
		PublicationWindowBlocks:    100,
		LateWindowBlocks:           600,
		CandidateWindowDelayBlocks: 10,
		HandraiseWindowBlocks:      20,
		AssignmentDelayBlocks:      15,
	}
	// span = 10 + 20 + 15 + 15 + 30 + 1 = 91
	// effectiveVerdict = 7200 + 2*91 + 100 + 600 + 91 = 8173
	// life = 1800 + 1800 + 1800 (fallback list) + 8 (fallback beacon) + 256 + 8173 = 13837
	if got := PanelAuditLifeBlocks(base); got != 13837 {
		t.Fatalf("PanelAuditLifeBlocks = %d, want 13837", got)
	}
	base.TaskTerminalSummaryRetentionBlocks = 13837
	if err := ValidatePanelRetention(base); err == nil {
		t.Fatal("expected retention == panel audit life to fail")
	}
	base.TaskTerminalSummaryRetentionBlocks = 13838
	if err := ValidatePanelRetention(base); err != nil {
		t.Fatalf("expected retention == panel audit life + 1 to pass: %v", err)
	}
}
