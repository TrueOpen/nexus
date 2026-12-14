package taskdata

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"testing"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/diffusion"
)

const (
	speechTestChunkSamples = 100
	speechTestSampleRate   = 24000
)

// newSpeechTestEnv is newDiffusionTestEnv with the profile's registry entry replaced by a speech
// entry (kind "speech", W=20 for inputs of up to 64 units) and the task typed SPEECH_GENERATION.
func newSpeechTestEnv(t *testing.T) *diffusionTestEnv {
	t.Helper()
	env := newDiffusionTestEnv(t)
	const manifestURI = "https://registry.example/speech/manifest.json"
	const registryURI = "https://registry.example/speech/registry.json"

	envClass := map[string]any{"gpu": "l40s", "torch": "2.5.1"}
	envClassIDBytes, err := diffusion.EnvClassID(envClass)
	if err != nil {
		t.Fatal(err)
	}
	envClassID := hex.EncodeToString(envClassIDBytes[:])
	entryDoc := map[string]any{
		"kind": diffusion.KindSpeech,
		"speech": map[string]any{
			"input": "phonemes", "sample_rate": speechTestSampleRate, "channels": 1, "chunk_samples": speechTestChunkSamples,
			"voices": []any{"af_heart"}, "alphabet": "abc",
		},
		"specs": []any{map[string]any{"max_units": 64, "batch_cap": 1, "work_units": 20}},
	}
	modelIDBytes, err := diffusion.ModelID(envClassID, entryDoc)
	if err != nil {
		t.Fatal(err)
	}
	regHash := hex.EncodeToString(modelIDBytes[:])
	registryBytes, err := json.Marshal(map[string]any{
		"format": diffusion.RegistryFormatV1, "env_class_id": envClassID, "env_class": envClass,
		"models": map[string]any{"speech-test": entryDoc},
	})
	if err != nil {
		t.Fatal(err)
	}
	regSHA := sha256.Sum256(registryBytes)
	manifestBytes, err := json.Marshal(map[string]any{
		"manifest_version": 1,
		"ivc_registry": map[string]any{
			"registry_uri": registryURI, "registry_sha256": "0x" + hex.EncodeToString(regSHA[:]),
			"entry": "speech-test", "model_id": "0x" + regHash, "env_class_id": envClassID,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	manDigest := diffusion.ManifestDigest(manifestBytes)

	speech := sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION
	env.fx.authority.profile.ManifestURI = manifestURI
	env.fx.authority.profile.ManifestHash = hex.EncodeToString(manDigest[:])
	env.fx.authority.profile.AnchorRegistrationHash = regHash
	env.fx.authority.profile.TaskTypes = []sharedv1.TaskType{speech}
	env.fx.authority.task.Assignment.TaskType = speech

	cfg := env.fx.authorizer.cfg
	cfg.DiffusionLoader = diffusion.NewLoader(staticManifestFetcher{files: map[string][]byte{
		manifestURI: manifestBytes, registryURI: registryBytes,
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

// speechTestWAV returns the canonical mono 16-bit WAV of the given number of sample frames.
func speechTestWAV(t *testing.T, frames int) []byte {
	t.Helper()
	header, err := diffusion.CanonicalWAVHeader(1, speechTestSampleRate, uint64(frames*2))
	if err != nil {
		t.Fatal(err)
	}
	file := append([]byte(nil), header[:]...)
	for i := 0; i < frames; i++ {
		file = binary.LittleEndian.AppendUint16(file, uint16(i*7919))
	}
	return file
}

// buildSpeechTree builds the tree of a speech order: a head leaf, one leaf per PCM chunk and the
// AUD1 file leaf last, and returns the root and the file leaf's audit path.
func buildSpeechTree(t *testing.T, file []byte, chunks int) (root [32]byte, path [][]byte) {
	t.Helper()
	fileLeaf, err := diffusion.SpeechFileLeafHash(testTaskID, sha256.Sum256(file))
	if err != nil {
		t.Fatal(err)
	}
	leaves := make([][32]byte, 0, chunks+2)
	for i := 0; i < chunks+1; i++ {
		leaves = append(leaves, sha256.Sum256([]byte{0x00, 'A', byte(i)}))
	}
	leaves = append(leaves, fileLeaf)
	return computeRFC6962RootAndPath(leaves, len(leaves)-1)
}

func TestSpeechUploadStoresCanonicalWAV(t *testing.T) {
	ctx := context.Background()
	env := newSpeechTestEnv(t)
	ticketHash := hex.EncodeToString(make([]byte, 32))

	// 250 frames at 100 frames per chunk: three chunks, five leaves.
	file := speechTestWAV(t, 250)
	root, path := buildSpeechTree(t, file, 3)
	req, header := env.signedDiffusionUpload(t, file, diffusion.MediaTypeAudioWAV, ticketHash, 1, root, path)
	upload, err := env.service.BeginUpload(ctx, req, header)
	if err != nil {
		t.Fatalf("BeginUpload speech output: %v", err)
	}
	// The header straddles the first two chunks, so the prefix check must hold across them.
	for _, part := range [][]byte{file[:10], file[10:60], file[60:]} {
		if err := upload.WriteChunk(part); err != nil {
			t.Fatalf("WriteChunk: %v", err)
		}
	}
	meta, confirm, idempotent, err := env.service.CommitDiffusionUpload(ctx, upload)
	if err != nil || idempotent {
		t.Fatalf("CommitDiffusionUpload = idempotent %v, %v", idempotent, err)
	}
	if meta.State != StateStored || meta.MediaType != diffusion.MediaTypeAudioWAV || meta.SizeBytes != uint64(len(file)) || len(confirm.Signature) == 0 {
		t.Fatalf("unexpected stored speech output: %+v", meta)
	}

	// The D5 audio scan reads the WAV's head right after the commit, before the object is READY:
	// the serving range read refuses it, the Builder's own stored-range read serves it.
	if _, err := env.store.OpenRange(ctx, meta.Key, 0, 44); !errors.Is(err, ErrNotFound) {
		t.Fatalf("OpenRange(STORED) = %v, want ErrNotFound", err)
	}
	rc, err := env.store.OpenStoredRange(ctx, meta.Key, 0, 44)
	if err != nil {
		t.Fatalf("OpenStoredRange(STORED) = %v", err)
	}
	head, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(head) != string(file[:44]) {
		t.Fatalf("OpenStoredRange returned %x, want the WAV header", head)
	}

	// An exact retry returns the same confirmation.
	reqRetry, headerRetry := env.signedDiffusionUpload(t, file, diffusion.MediaTypeAudioWAV, ticketHash, 1, root, path)
	retry, err := env.service.BeginUpload(ctx, reqRetry, headerRetry)
	if err != nil {
		t.Fatalf("BeginUpload retry: %v", err)
	}
	if err := retry.WriteChunk(file); err != nil {
		t.Fatalf("WriteChunk retry: %v", err)
	}
	if _, confirmRetry, idempotentRetry, err := env.service.CommitDiffusionUpload(ctx, retry); err != nil || !idempotentRetry ||
		hex.EncodeToString(confirmRetry.Signature) != hex.EncodeToString(confirm.Signature) {
		t.Fatalf("retry = idempotent %v, %v", idempotentRetry, err)
	}
}

func TestSpeechUploadRefusals(t *testing.T) {
	ctx := context.Background()
	ticketHash := hex.EncodeToString(make([]byte, 32))
	file := func(t *testing.T) []byte { return speechTestWAV(t, 250) }

	t.Run("media type of another task type", func(t *testing.T) {
		env := newSpeechTestEnv(t)
		payload := file(t)
		root, path := buildSpeechTree(t, payload, 3)
		req, header := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeImagePNG, ticketHash, 1, root, path)
		if _, err := env.service.BeginUpload(ctx, req, header); !errors.Is(err, ErrMalformed) {
			t.Fatalf("BeginUpload = %v, want ErrMalformed", err)
		}
	})

	t.Run("tree of another chunk count", func(t *testing.T) {
		env := newSpeechTestEnv(t)
		payload := file(t)
		// The Worker commits a four-chunk tree for a file whose sample count gives three.
		root, path := buildSpeechTree(t, payload, 4)
		req, header := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeAudioWAV, ticketHash, 1, root, path)
		if _, err := env.service.BeginUpload(ctx, req, header); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("BeginUpload = %v, want ErrUnauthorized", err)
		}
	})

	t.Run("file leaf under the image prefix", func(t *testing.T) {
		env := newSpeechTestEnv(t)
		payload := file(t)
		// buildDiffusionTree hashes the file under IVC1; steps=1 gives 4 leaves, so use the speech
		// leaf count with the wrong prefix instead.
		ivcLeaf, err := diffusion.FileLeafHash(testTaskID, sha256.Sum256(payload))
		if err != nil {
			t.Fatal(err)
		}
		leaves := [][32]byte{sha256.Sum256([]byte{0}), sha256.Sum256([]byte{1}), sha256.Sum256([]byte{2}), sha256.Sum256([]byte{3}), ivcLeaf}
		root, path := computeRFC6962RootAndPath(leaves, 4)
		req, header := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeAudioWAV, ticketHash, 1, root, path)
		if _, err := env.service.BeginUpload(ctx, req, header); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("BeginUpload = %v, want ErrUnauthorized", err)
		}
	})

	t.Run("size that is no whole number of frames", func(t *testing.T) {
		env := newSpeechTestEnv(t)
		payload := append(file(t), 0x00)
		root, path := buildSpeechTree(t, payload, 3)
		req, header := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeAudioWAV, ticketHash, 1, root, path)
		if _, err := env.service.BeginUpload(ctx, req, header); !errors.Is(err, ErrMalformed) {
			t.Fatalf("BeginUpload = %v, want ErrMalformed", err)
		}
	})

	t.Run("header only", func(t *testing.T) {
		env := newSpeechTestEnv(t)
		payload := file(t)[:diffusion.WAVHeaderBytes]
		root, path := buildSpeechTree(t, payload, 1)
		req, header := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeAudioWAV, ticketHash, 1, root, path)
		if _, err := env.service.BeginUpload(ctx, req, header); !errors.Is(err, ErrMalformed) {
			t.Fatalf("BeginUpload = %v, want ErrMalformed", err)
		}
	})

	for name, corrupt := range map[string]func([]byte){
		"header with another sample rate": func(b []byte) { binary.LittleEndian.PutUint32(b[24:28], 22050) },
		"header with a float format tag":  func(b []byte) { binary.LittleEndian.PutUint16(b[20:22], 3) },
		"header with a short data size":   func(b []byte) { binary.LittleEndian.PutUint32(b[40:44], 4) },
	} {
		t.Run(name, func(t *testing.T) {
			env := newSpeechTestEnv(t)
			payload := file(t)
			corrupt(payload)
			// Hash, size, receipt, signature and audit path all bind the corrupted file correctly:
			// only the canonical header check can refuse it.
			root, path := buildSpeechTree(t, payload, 3)
			req, header := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeAudioWAV, ticketHash, 1, root, path)
			upload, err := env.service.BeginUpload(ctx, req, header)
			if err != nil {
				t.Fatalf("BeginUpload: %v", err)
			}
			err = upload.WriteChunk(payload[:20])
			if err == nil {
				err = upload.WriteChunk(payload[20:])
			}
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("WriteChunk = %v, want ErrMalformed", err)
			}
			if _, _, _, err := env.service.CommitDiffusionUpload(ctx, upload); err == nil {
				t.Fatal("a file with a non-canonical WAV header must not be committed")
			}
		})
	}
}

// TestV1SpeechReceiptCountsTheWAVMilliseconds: under V1 the Worker signs the WAV's duration in ms
// (cortex diffusionReceiptUnits), not the order's W; the upload takes exactly that duration (package
// A round 1, real-chain case 7), and still takes W (V1 off).
func TestV1SpeechReceiptCountsTheWAVMilliseconds(t *testing.T) {
	ctx := context.Background()
	ticketHash := hex.EncodeToString(make([]byte, 32))
	// 2400 frames at 24 kHz = 100 ms; 24 chunks of 100 frames.
	for _, c := range []struct {
		name  string
		count uint64
		ok    bool
	}{{"the WAV's milliseconds", 100, true}, {"the order's W", 20, true}, {"one ms more", 101, false}, {"one ms less", 99, false}} {
		t.Run(c.name, func(t *testing.T) {
			env := newSpeechTestEnv(t)
			payload := speechTestWAV(t, 2400)
			root, path := buildSpeechTree(t, payload, 24)
			req, header := env.signedDiffusionUploadCount(t, payload, diffusion.MediaTypeAudioWAV, ticketHash, 1, root, path, c.count)
			_, err := env.service.BeginUpload(ctx, req, header)
			if c.ok && err != nil {
				t.Fatalf("BeginUpload(count %d) = %v", c.count, err)
			}
			if !c.ok && !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("BeginUpload(count %d) = %v, want ErrUnauthorized", c.count, err)
			}
		})
	}
}

// TestImageReceiptStillCountsW: the millisecond rule is for speech task types only.
func TestImageReceiptStillCountsW(t *testing.T) {
	env := newDiffusionTestEnv(t)
	payload := []byte("fake-png-bytes-for-diffusion-test")
	root, path, _ := buildDiffusionTree(t, payload, 20)
	req, header := env.signedDiffusionUploadCount(t, payload, diffusion.MediaTypeImagePNG, hex.EncodeToString(make([]byte, 32)), 1, root, path, 21)
	if _, err := env.service.BeginUpload(context.Background(), req, header); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("BeginUpload(image, count != W) = %v, want ErrUnauthorized", err)
	}
}

// TestImageUploadKeepsNoRequiredPrefix pins that the image path is unchanged: an image order's
// file has no required prefix and its tree is the IVC1 tree fixed by the spec.
func TestImageUploadKeepsNoRequiredPrefix(t *testing.T) {
	ctx := context.Background()
	env := newDiffusionTestEnv(t)
	payload := []byte("fake-png-bytes-for-diffusion-test")
	root, path, _ := buildDiffusionTree(t, payload, 20)
	req, header := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeImagePNG, hex.EncodeToString(make([]byte, 32)), 1, root, path)
	_, _, prefix, err := env.fx.authorizer.authorizeDiffusionUploadPrefix(ctx, req, header)
	if err != nil || prefix != nil {
		t.Fatalf("authorizeDiffusionUploadPrefix(image) = prefix %x, %v", prefix, err)
	}
}
