package taskdata

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/diffusion"
)

func newMultimodalUploadEnv(
	t *testing.T,
	runtimeClass string,
	entryName string,
	entryDoc map[string]any,
	taskType sharedv1.TaskType,
) *diffusionTestEnv {
	t.Helper()
	env := newDiffusionTestEnv(t)
	const manifestURI = "https://registry.example/adr0047/manifest.json"
	const registryURI = "https://registry.example/adr0047/registry.json"

	envClass := map[string]any{"gpu": "l40s", "torch": "2.5.1"}
	envClassIDBytes, err := diffusion.EnvClassID(envClass)
	if err != nil {
		t.Fatal(err)
	}
	envClassID := hex.EncodeToString(envClassIDBytes[:])
	modelIDBytes, err := diffusion.ModelID(envClassID, entryDoc)
	if err != nil {
		t.Fatal(err)
	}
	regHash := hex.EncodeToString(modelIDBytes[:])

	registryBytes, err := json.Marshal(map[string]any{
		"format":       diffusion.RegistryFormatV1,
		"env_class_id": envClassID,
		"env_class":    envClass,
		"models":       map[string]any{entryName: entryDoc},
	})
	if err != nil {
		t.Fatal(err)
	}
	regSHA := sha256.Sum256(registryBytes)
	manifestBytes, err := json.Marshal(map[string]any{
		"manifest_version": 1,
		"ivc_registry": map[string]any{
			"registry_uri":    registryURI,
			"registry_sha256": "0x" + hex.EncodeToString(regSHA[:]),
			"entry":           entryName,
			"model_id":        "0x" + regHash,
			"env_class_id":    envClassID,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	manDigest := diffusion.ManifestDigest(manifestBytes)

	env.fx.authority.profile.RuntimeClass = runtimeClass
	env.fx.authority.profile.ManifestURI = manifestURI
	env.fx.authority.profile.ManifestHash = hex.EncodeToString(manDigest[:])
	env.fx.authority.profile.AnchorRegistrationHash = regHash
	env.fx.authority.profile.TaskTypes = []sharedv1.TaskType{taskType}
	env.fx.authority.task.Assignment.TaskType = taskType

	cfg := env.fx.authorizer.cfg
	cfg.DiffusionLoader = diffusion.NewLoader(staticManifestFetcher{files: map[string][]byte{
		manifestURI: manifestBytes,
		registryURI: registryBytes,
	}})
	authorizer, err := NewAuthorizer(cfg, env.fx.backend, env.fx.authority, env.fx.service)
	if err != nil {
		t.Fatalf("new authorizer: %v", err)
	}
	env.fx.authorizer = authorizer
	service, err := NewService(env.store, authorizer)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	env.service = service
	return env
}

func storeTranscribeOrderInput(t *testing.T, env *diffusionTestEnv, orderInput []byte) {
	t.Helper()
	ctx := context.Background()
	inSum := sha256.Sum256(orderInput)
	inHex := hex.EncodeToString(inSum[:])
	inHeader := UploadHeader{
		Key: ObjectKey{
			SessionID:   testSessionID,
			TaskID:      testTaskID,
			TaskHash:    testTaskHash,
			Kind:        ObjectKindInput,
			ContentHash: inHex,
		},
		SizeBytes:         uint64(len(orderInput)),
		SemanticHash:      inHex,
		MediaType:         "application/json",
		RetainUntilHeight: 500,
	}
	inUp, err := env.service.BeginInput(ctx, inHeader)
	if err != nil {
		t.Fatalf("BeginInput: %v", err)
	}
	if err := inUp.WriteChunk(orderInput); err != nil {
		t.Fatalf("WriteChunk input: %v", err)
	}
	if _, err := env.service.PrepareInput(ctx, inUp); err != nil {
		t.Fatalf("PrepareInput: %v", err)
	}
	if _, err := env.service.MarkInputReady(ctx, inHeader.Key); err != nil {
		t.Fatalf("MarkInputReady: %v", err)
	}
}

func newTranscribeTestEnvWithoutInput(t *testing.T, maxChunks int) *diffusionTestEnv {
	t.Helper()
	entryDoc := map[string]any{
		"kind": diffusion.KindSpeech,
		"speech": map[string]any{
			"input":         diffusion.SpeechInputTranscribe,
			"sample_rate":   16000,
			"channels":      1,
			"chunk_samples": 480000,
		},
		"transcribe": map[string]any{
			"languages":         []any{"en", "zh", "ja"},
			"tasks":             []any{"transcribe", "translate"},
			"n_mels":            128,
			"chunk_seconds":     30,
			"temperature_milli": 0,
		},
		"specs": []any{
			map[string]any{"max_chunks": maxChunks, "batch_cap": 1, "work_units": 20},
		},
	}
	return newMultimodalUploadEnv(
		t,
		diffusion.RuntimeClassSpeechTranscribe,
		"whisper-large-v3-turbo",
		entryDoc,
		sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION,
	)
}

func newTranscribeTestEnv(t *testing.T, maxChunks int) *diffusionTestEnv {
	t.Helper()
	env := newTranscribeTestEnvWithoutInput(t, maxChunks)
	defaultInput := []byte(`{"audio_sha256":"` + strings.Repeat("55aa33cc", 8) + `","language":"zh","task":"transcribe","temperature_milli":0}`)
	storeTranscribeOrderInput(t, env, defaultInput)
	return env
}

func newIVC4TestEnv(t *testing.T) *diffusionTestEnv {
	t.Helper()
	entryDoc := map[string]any{
		"kind":               "video",
		"profile":            diffusion.RuntimeClassIVC4,
		"cfg_rule":           "none",
		"calls_per_step":     1,
		"b_lat":              2,
		"w_warmup":           2,
		"guidance_milli_min": 1000,
		"guidance_milli_max": 20000,
		"specs": []any{
			map[string]any{"width": 832, "height": 480, "frames": 121, "steps": 4, "batch_cap": 1, "work_units": 20},
		},
	}
	return newMultimodalUploadEnv(
		t,
		diffusion.RuntimeClassIVC4,
		"wan2.2-fastwan",
		entryDoc,
		sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION,
	)
}

func buildTranscribeJSON(t *testing.T, numChunks int) []byte {
	t.Helper()
	segments := make([]map[string]any, numChunks)
	for i := 0; i < numChunks; i++ {
		segments[i] = map[string]any{
			"chunk_index": i,
			"start_ms":    i * 30000,
			"end_ms":      (i + 1) * 30000,
			"text":        "deterministic ASR transcript chunk",
		}
	}
	raw, err := json.Marshal(map[string]any{
		"audio_sha256": strings.Repeat("55aa33cc", 8),
		"language":     "zh",
		"model":        "whisper-large-v3-turbo",
		"segments":     segments,
		"task":         "transcribe",
		"text":         "deterministic ASR transcript chunk",
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func buildASR1Tree(t *testing.T, payload []byte, chunks int) (root [32]byte, path [][]byte) {
	t.Helper()
	fileLeaf, err := diffusion.TranscribeFileLeafHash(testTaskID, sha256.Sum256(payload))
	if err != nil {
		t.Fatal(err)
	}
	leaves := make([][32]byte, 0, chunks+2)
	leaves = append(leaves, sha256.Sum256([]byte("\x00ASR1\x01head")))
	for i := 0; i < chunks; i++ {
		leaves = append(leaves, sha256.Sum256([]byte{0x00, 'A', 'S', 'R', '1', 0x02, byte(i)}))
	}
	leaves = append(leaves, fileLeaf)
	return computeRFC6962RootAndPath(leaves, len(leaves)-1)
}

func buildIVC4Tree(t *testing.T, payload []byte, steps, callsPerStep, frames, bLat int) (root [32]byte, path [][]byte) {
	t.Helper()
	nLeaves, err := diffusion.IVC4LeafCount(uint64(steps), uint64(callsPerStep), int64(frames), uint64(bLat))
	if err != nil {
		t.Fatal(err)
	}
	fileLeaf, err := diffusion.IVC4FileLeafHash(testTaskID, sha256.Sum256(payload))
	if err != nil {
		t.Fatal(err)
	}
	leaves := make([][32]byte, 0, int(nLeaves))
	for i := 0; i < int(nLeaves)-1; i++ {
		leaves = append(leaves, sha256.Sum256([]byte{0x00, 'I', 'V', 'C', '4', byte(i)}))
	}
	leaves = append(leaves, fileLeaf)
	return computeRFC6962RootAndPath(leaves, len(leaves)-1)
}

func TestSpeechTranscribeUploadStoresVerifiedTranscriptJSON(t *testing.T) {
	ctx := context.Background()
	// max_chunks=4 with K=2 chunks specifically tests popcount(3)==popcount(5)==2 disambiguation at commit.
	env := newTranscribeTestEnv(t, 4)
	ticketHash := hex.EncodeToString(make([]byte, 32))

	transcript := buildTranscribeJSON(t, 2)
	root, path := buildASR1Tree(t, transcript, 2)
	req, header := env.signedDiffusionUpload(t, transcript, diffusion.MediaTypeApplicationJSON, ticketHash, 1, root, path)

	upload, err := env.service.BeginUpload(ctx, req, header)
	if err != nil {
		t.Fatalf("BeginUpload ASR transcript: %v", err)
	}
	mid := len(transcript) / 2
	for _, part := range [][]byte{transcript[:mid], transcript[mid:]} {
		if err := upload.WriteChunk(part); err != nil {
			t.Fatalf("WriteChunk: %v", err)
		}
	}
	meta, confirm, idempotent, err := env.service.CommitDiffusionUpload(ctx, upload)
	if err != nil || idempotent {
		t.Fatalf("CommitDiffusionUpload = idempotent %v, %v", idempotent, err)
	}
	if meta.State != StateStored || meta.MediaType != diffusion.MediaTypeApplicationJSON ||
		meta.SizeBytes != uint64(len(transcript)) || len(confirm.Signature) == 0 {
		t.Fatalf("unexpected stored ASR transcript metadata: %+v", meta)
	}

	// Idempotent retry returns identical storage confirmation.
	reqRetry, headerRetry := env.signedDiffusionUpload(t, transcript, diffusion.MediaTypeApplicationJSON, ticketHash, 1, root, path)
	retry, err := env.service.BeginUpload(ctx, reqRetry, headerRetry)
	if err != nil {
		t.Fatalf("BeginUpload retry: %v", err)
	}
	if err := retry.WriteChunk(transcript); err != nil {
		t.Fatalf("WriteChunk retry: %v", err)
	}
	if _, confirmRetry, idempotentRetry, err := env.service.CommitDiffusionUpload(ctx, retry); err != nil || !idempotentRetry ||
		hex.EncodeToString(confirmRetry.Signature) != hex.EncodeToString(confirm.Signature) {
		t.Fatalf("retry = idempotent %v, %v", idempotentRetry, err)
	}
}

func TestSpeechTranscribeUploadRefusalsAndTamperInterception(t *testing.T) {
	ctx := context.Background()
	ticketHash := hex.EncodeToString(make([]byte, 32))

	t.Run("wrong media_type rejected at BeginUpload", func(t *testing.T) {
		env := newTranscribeTestEnv(t, 4)
		transcript := buildTranscribeJSON(t, 1)
		root, path := buildASR1Tree(t, transcript, 1)
		req, header := env.signedDiffusionUpload(t, transcript, diffusion.MediaTypeAudioWAV, ticketHash, 1, root, path)
		if _, err := env.service.BeginUpload(ctx, req, header); !errors.Is(err, ErrMalformed) {
			t.Fatalf("BeginUpload(audio/wav on SPEECH_TRANSCRIPTION) = %v, want ErrMalformed", err)
		}
	})

	t.Run("AUD1 prefix instead of ASR1 rejected at BeginUpload", func(t *testing.T) {
		env := newTranscribeTestEnv(t, 4)
		transcript := buildTranscribeJSON(t, 1)
		root, path := buildSpeechTree(t, transcript, 1) // uses AUD1
		req, header := env.signedDiffusionUpload(t, transcript, diffusion.MediaTypeApplicationJSON, ticketHash, 1, root, path)
		if _, err := env.service.BeginUpload(ctx, req, header); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("BeginUpload(AUD1 leaf) = %v, want ErrUnauthorized", err)
		}
	})

	t.Run("tree chunk count exceeding max_chunks rejected at BeginUpload", func(t *testing.T) {
		env := newTranscribeTestEnv(t, 2) // max_chunks=2 allows popcount(2)=1 or popcount(3)=2; K=6 -> m=7=0b111 has 3 siblings
		transcript := buildTranscribeJSON(t, 6)
		root, path := buildASR1Tree(t, transcript, 6)
		req, header := env.signedDiffusionUpload(t, transcript, diffusion.MediaTypeApplicationJSON, ticketHash, 1, root, path)
		if _, err := env.service.BeginUpload(ctx, req, header); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("BeginUpload(K=6 > max_chunks=2) = %v, want ErrUnauthorized", err)
		}
	})

	t.Run("tampered streamed JSON bytes rejected with ErrHashMismatch", func(t *testing.T) {
		env := newTranscribeTestEnv(t, 4)
		transcript := buildTranscribeJSON(t, 1)
		root, path := buildASR1Tree(t, transcript, 1)
		req, header := env.signedDiffusionUpload(t, transcript, diffusion.MediaTypeApplicationJSON, ticketHash, 1, root, path)
		upload, err := env.service.BeginUpload(ctx, req, header)
		if err != nil {
			t.Fatalf("BeginUpload: %v", err)
		}
		tampered := append([]byte(nil), transcript...)
		tampered[len(tampered)-3] ^= 0x01
		if err := upload.WriteChunk(tampered); err != nil {
			t.Fatalf("WriteChunk: %v", err)
		}
		if _, _, _, err := env.service.CommitDiffusionUpload(ctx, upload); !errors.Is(err, ErrHashMismatch) {
			t.Fatalf("CommitDiffusionUpload(tampered bytes) = %v, want ErrHashMismatch", err)
		}
	})

	t.Run("signed ASR1 commitment over malformed or chunk-mismatched JSON intercepted before commit", func(t *testing.T) {
		malformedPayloads := []struct {
			name   string
			raw    []byte
			chunks int
		}{
			{
				name:   "missing canonical key text",
				raw:    []byte(`{"audio_sha256":"` + strings.Repeat("aa", 32) + `","language":"en","model":"whisper","segments":[{"chunk_index":0}],"task":"transcribe"}`),
				chunks: 1,
			},
			{
				name:   "extra unauthorized key",
				raw:    []byte(`{"audio_sha256":"` + strings.Repeat("aa", 32) + `","language":"en","model":"whisper","segments":[{"chunk_index":0}],"task":"transcribe","text":"hi","injected":true}`),
				chunks: 1,
			},
			{
				name:   "segments count=1 does not match committed 2-chunk ASR1 tree",
				raw:    buildTranscribeJSON(t, 1),
				chunks: 2, // K=2 -> m=3=0b11 (2 siblings), validKs=[2, 4], so len(segments)=1 is caught!
			},
		}
		for _, tc := range malformedPayloads {
			t.Run(tc.name, func(t *testing.T) {
				env := newTranscribeTestEnv(t, 4)
				root, path := buildASR1Tree(t, tc.raw, tc.chunks)
				req, header := env.signedDiffusionUpload(t, tc.raw, diffusion.MediaTypeApplicationJSON, ticketHash, 1, root, path)
				upload, err := env.service.BeginUpload(ctx, req, header)
				if err != nil {
					t.Fatalf("BeginUpload: %v", err)
				}
				if err := upload.WriteChunk(tc.raw); err != nil {
					t.Fatalf("WriteChunk: %v", err)
				}
				if _, _, _, err := env.service.CommitDiffusionUpload(ctx, upload); !errors.Is(err, ErrMalformed) {
					t.Fatalf("CommitDiffusionUpload(%s) = %v, want ErrMalformed", tc.name, err)
				}
				// Ensure nothing reached persistent metadata.
				if _, err := env.store.Metadata(ctx, header.Key); !errors.Is(err, ErrNotFound) {
					t.Fatalf("malformed transcript must not be persisted, got err=%v", err)
				}
			})
		}
	})
	t.Run("transcript audio_sha256, language, or task mismatching stored order input rejected (NX-F3)", func(t *testing.T) {
		orderAudioSHA := strings.Repeat("55aa33cc", 8)
		orderInput := []byte(`{"audio_sha256":"` + orderAudioSHA + `","language":"zh","task":"transcribe","temperature_milli":0}`)

		for _, tc := range []struct {
			name       string
			transcript []byte
		}{
			{
				name:       "mismatched audio_sha256",
				transcript: []byte(`{"audio_sha256":"` + strings.Repeat("99", 32) + `","language":"zh","model":"whisper","segments":[{"chunk_index":0}],"task":"transcribe","text":"ok"}`),
			},
			{
				name:       "mismatched language",
				transcript: []byte(`{"audio_sha256":"` + orderAudioSHA + `","language":"en","model":"whisper","segments":[{"chunk_index":0}],"task":"transcribe","text":"ok"}`),
			},
			{
				name:       "mismatched task",
				transcript: []byte(`{"audio_sha256":"` + orderAudioSHA + `","language":"zh","model":"whisper","segments":[{"chunk_index":0}],"task":"translate","text":"ok"}`),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env := newTranscribeTestEnvWithoutInput(t, 4)
				storeTranscribeOrderInput(t, env, orderInput)

				root, path := buildASR1Tree(t, tc.transcript, 1)
				req, header := env.signedDiffusionUpload(t, tc.transcript, diffusion.MediaTypeApplicationJSON, ticketHash, 1, root, path)
				upload, err := env.service.BeginUpload(ctx, req, header)
				if err != nil {
					t.Fatalf("BeginUpload: %v", err)
				}
				if err := upload.WriteChunk(tc.transcript); err != nil {
					t.Fatalf("WriteChunk: %v", err)
				}
				if _, _, _, err := env.service.CommitDiffusionUpload(ctx, upload); !errors.Is(err, ErrMalformed) {
					t.Fatalf("CommitDiffusionUpload(%s) = %v, want ErrMalformed (NX-F3)", tc.name, err)
				}
			})
		}

		t.Run("missing stored order input rejected with ErrNotReady/Unavailable at BeginUpload (NX-F3)", func(t *testing.T) {
			env := newTranscribeTestEnvWithoutInput(t, 4)
			transcript := buildTranscribeJSON(t, 1)
			root, path := buildASR1Tree(t, transcript, 1)
			req, header := env.signedDiffusionUpload(t, transcript, diffusion.MediaTypeApplicationJSON, ticketHash, 1, root, path)
			if _, err := env.service.BeginUpload(ctx, req, header); !errors.Is(err, ErrNotReady) {
				t.Fatalf("BeginUpload without stored ASR order input = %v, want ErrNotReady / CodeUnavailable (NX-F3)", err)
			}
		})
	})
}

func TestIVC4UploadVerifies21LeafTreeAndStoresMP4(t *testing.T) {
	ctx := context.Background()
	env := newIVC4TestEnv(t)
	ticketHash := hex.EncodeToString(make([]byte, 32))

	mp4 := []byte("ftypisom-bt709-h264-121-frames-fastwan-mp4-payload")
	// steps=4, calls_per_step=1, frames=121, b_lat=2 -> 21 leaves, last leaf at index 20.
	root, path := buildIVC4Tree(t, mp4, 4, 1, 121, 2)
	req, header := env.signedDiffusionUpload(t, mp4, diffusion.MediaTypeVideoMP4, ticketHash, 1, root, path)

	upload, err := env.service.BeginUpload(ctx, req, header)
	if err != nil {
		t.Fatalf("BeginUpload ivc4 MP4: %v", err)
	}
	if err := upload.WriteChunk(mp4); err != nil {
		t.Fatalf("WriteChunk: %v", err)
	}
	meta, confirm, idempotent, err := env.service.CommitDiffusionUpload(ctx, upload)
	if err != nil || idempotent {
		t.Fatalf("CommitDiffusionUpload = idempotent %v, %v", idempotent, err)
	}
	if meta.State != StateStored || meta.MediaType != diffusion.MediaTypeVideoMP4 || len(confirm.Signature) == 0 {
		t.Fatalf("unexpected stored ivc4 MP4: %+v", meta)
	}

	// Legacy IVC1 10-leaf tree (4*1 + 4 + 2 = 10 leaves) must be rejected on an ivc4 profile.
	envLegacyProof := newIVC4TestEnv(t)
	badRoot, badPath, _ := buildDiffusionTree(t, mp4, 4)
	reqBad, headerBad := envLegacyProof.signedDiffusionUpload(t, mp4, diffusion.MediaTypeVideoMP4, ticketHash, 1, badRoot, badPath)
	if _, err := envLegacyProof.service.BeginUpload(ctx, reqBad, headerBad); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("BeginUpload(IVC1 proof on ivc4 profile) = %v, want ErrUnauthorized", err)
	}

	// 21-leaf tree using IVC1 leaf prefix instead of IVC4 must also be rejected.
	envWrongPrefix := newIVC4TestEnv(t)
	ivc1Leaf, err := diffusion.FileLeafHash(testTaskID, sha256.Sum256(mp4))
	if err != nil {
		t.Fatal(err)
	}
	leaves21 := make([][32]byte, 21)
	for i := 0; i < 20; i++ {
		leaves21[i] = sha256.Sum256([]byte{0x00, 'I', 'V', 'C', '4', byte(i)})
	}
	leaves21[20] = ivc1Leaf
	wrongPrefixRoot, wrongPrefixPath := computeRFC6962RootAndPath(leaves21, 20)
	reqWP, headerWP := envWrongPrefix.signedDiffusionUpload(t, mp4, diffusion.MediaTypeVideoMP4, ticketHash, 1, wrongPrefixRoot, wrongPrefixPath)
	if _, err := envWrongPrefix.service.BeginUpload(ctx, reqWP, headerWP); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("BeginUpload(IVC1 prefix in 21-leaf tree) = %v, want ErrUnauthorized", err)
	}
}
