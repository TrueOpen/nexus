package ingress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/diffusion"
	"github.com/TrueOpen/nexus/internal/lorastore"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func newTestDiffusionCheckerWithRuntimeClass(
	t *testing.T,
	runtimeClass string,
	entryName string,
	entryDoc map[string]any,
	taskTypes []sharedv1.TaskType,
) (*DiffusionChecker, []byte) {
	t.Helper()
	panel := chaincli.AnchorPanelParams{
		PanelSize: 3, PanelThreshold: 2, VoteWindowBlocks: 30, OpenWindowBlocks: 1800, ProofWindowBlocks: 1800,
		VerdictWindowBlocks: 7200, PublicationWindowBlocks: 100, LateWindowBlocks: 600, CandidateWindowDelayBlocks: 10,
		HandraiseWindowBlocks: 20, AssignmentDelayBlocks: 15, TaskTerminalSummaryRetentionBlocks: 60480,
		GenerationMaxOutputTokens: 10000,
	}
	buckets := []chaincli.TimeoutBucketEntry{{MaxWorkUnits: 10000, TimeoutBlocks: 300}}
	modelID, err := hex.DecodeString("7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b")
	if err != nil {
		t.Fatal(err)
	}
	const manifestURI = "https://registry.example/adr0047/manifest.json"
	const registryURI = "https://registry.example/adr0047/registry.json"

	envClass := map[string]any{"cuda": "12.8", "gpu": "l40s"}
	envClassIDBytes, err := diffusion.EnvClassID(envClass)
	if err != nil {
		t.Fatal(err)
	}
	envClassID := hex.EncodeToString(envClassIDBytes[:])
	regModelIDBytes, err := diffusion.ModelID(envClassID, entryDoc)
	if err != nil {
		t.Fatal(err)
	}
	regHash := hex.EncodeToString(regModelIDBytes[:])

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

	profile := chaincli.ProfileState{
		ModelID:                       hex.EncodeToString(modelID),
		ProfileVersion:                1,
		Status:                        "ACTIVE",
		RuntimeClass:                  runtimeClass,
		ManifestURI:                   manifestURI,
		ManifestHash:                  hex.EncodeToString(manDigest[:]),
		TaskTypes:                     taskTypes,
		AnchorCommitmentSchemaVersion: diffusion.CommitmentSchemaVersionV3,
		AnchorRegistrationHash:        regHash,
	}
	loader := diffusion.NewLoader(staticDiffusionFetcher{
		files: map[string][]byte{
			manifestURI: manifestBytes,
			registryURI: registryBytes,
		},
	})
	return NewDiffusionChecker(
		fakeDiffusionProfiles{profile: profile},
		fakeDiffusionPanelParams{params: panel},
		fakeDiffusionTimeouts{bucket: chaincli.TimeoutBucketState{Entries: buckets}},
		loader,
	), modelID
}

func TestIngressQwenCloneADR0047VoicePromptSHA256(t *testing.T) {
	ctx := context.Background()
	validSHA := strings.Repeat("c0ffee11", 8)
	var spkBuf [8]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint16(spkBuf[i*2:], 0x3f80)
	}
	spkB64 := base64.StdEncoding.EncodeToString(spkBuf[:])

	entryDoc := map[string]any{
		"kind":              diffusion.KindSpeech,
		"samples_per_frame": 1920,
		"speech": map[string]any{
			"input":               diffusion.SpeechInputQwenClone,
			"voice_prompt_policy": diffusion.VoicePromptPolicyADR0047,
			"sample_rate":         24000,
			"channels":            1,
			"chunk_samples":       48000,
			"units":               diffusion.SpeechUnitsWeighted,
			"languages":           []any{"Auto", "Chinese", "English"},
			"spk_emb_dim":         4,
			"spk_emb_abs_max":     64,
			"codebook_size":       2048,
			"ref_text_max_units":  600,
			"ref_frames":          []any{25, 150},
		},
		"specs": []any{
			map[string]any{"max_units": 32, "batch_cap": 1, "max_frames": 136, "work_units": 150},
		},
	}
	tt := sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION
	checker, modelID := newTestDiffusionCheckerWithRuntimeClass(
		t, diffusion.RuntimeClassV1, "qwen3tts-clone", entryDoc, []sharedv1.TaskType{tt},
	)

	order := makeDiffusionOrder(modelID, tt, 150)
	isDiff, err := checker.CheckHeader(ctx, order)
	if err != nil || !isDiff {
		t.Fatalf("CheckHeader(qwen3tts-clone) = %v, %v", isDiff, err)
	}

	validInput := `{"language":"English","seed":"99","text":"Clone voice over CAS","voice_prompt_sha256":"` + validSHA + `"}`
	if err := checker.CheckOrderInput(ctx, order, []byte(validInput)); err != nil {
		t.Fatalf("CheckOrderInput(valid voice_prompt_sha256): %v", err)
	}

	inlineInput := `{"language":"English","seed":"99","text":"Inline leak","voice_prompt":{"mode":"xvec","spk_emb":"` + spkB64 + `"}}`
	err = checker.CheckOrderInput(ctx, order, []byte(inlineInput))
	if !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), diffusion.InputInlineVoicePromptForbidden) {
		t.Fatalf("CheckOrderInput(inline voice_prompt) = %v, want %q", err, diffusion.InputInlineVoicePromptForbidden)
	}

	badHashInput := `{"language":"English","seed":"99","text":"Bad hash","voice_prompt_sha256":"not-hex"}`
	err = checker.CheckOrderInput(ctx, order, []byte(badHashInput))
	if !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), diffusion.InputVoicePromptSHA256Invalid) {
		t.Fatalf("CheckOrderInput(bad sha) = %v, want %q", err, diffusion.InputVoicePromptSHA256Invalid)
	}
}

func TestIngressSpeechTranscriptionTaskType10(t *testing.T) {
	ctx := context.Background()
	audioSHA := strings.Repeat("deadbeef", 8)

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
			map[string]any{"max_chunks": 1, "batch_cap": 1, "work_units": 90},
			map[string]any{"max_chunks": 4, "batch_cap": 1, "work_units": 300},
		},
	}
	asrTT := sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION
	ttsTT := sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION
	checker, modelID := newTestDiffusionCheckerWithRuntimeClass(
		t, diffusion.RuntimeClassSpeechTranscribe, "whisper-large-v3-turbo", entryDoc,
		[]sharedv1.TaskType{ttsTT, asrTT},
	)

	order := makeDiffusionOrder(modelID, asrTT, 300)
	isDiff, err := checker.CheckHeader(ctx, order)
	if err != nil || !isDiff {
		t.Fatalf("CheckHeader(SPEECH_TRANSCRIPTION) = %v, %v", isDiff, err)
	}
	// SPEECH_GENERATION against a SPEECH_TRANSCRIBE_V1 entry must fail spec task_type mismatch.
	if _, err := checker.CheckHeader(ctx, makeDiffusionOrder(modelID, ttsTT, 300)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestSpecTaskTypeMismatch) {
		t.Fatalf("CheckHeader(SPEECH_GENERATION on ASR entry) = %v", err)
	}

	valid := `{"audio_sha256":"` + audioSHA + `","language":"zh","task":"transcribe","temperature_milli":0}`
	if err := checker.CheckOrderInput(ctx, order, []byte(valid)); err != nil {
		t.Fatalf("CheckOrderInput(valid ASR): %v", err)
	}

	for _, bad := range []struct {
		name, raw, code string
	}{
		{"unregistered language auto", `{"audio_sha256":"` + audioSHA + `","language":"auto","task":"transcribe","temperature_milli":0}`, diffusion.RequestLanguageNotRegistered},
		{"non-zero temperature_milli", `{"audio_sha256":"` + audioSHA + `","language":"en","task":"transcribe","temperature_milli":100}`, diffusion.InputTemperatureMustBeZero},
		{"extra audio_cas key", `{"audio_sha256":"` + audioSHA + `","audio_cas":"cas/audio-in/` + audioSHA + `","language":"en","task":"transcribe","temperature_milli":0}`, "unknown_key"},
	} {
		err := checker.CheckOrderInput(ctx, order, []byte(bad.raw))
		if !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), bad.code) {
			t.Fatalf("CheckOrderInput(%s) = %v, want %q", bad.name, err, bad.code)
		}
	}
}

func TestIngressIVC4DistilledVideoGuidance1000(t *testing.T) {
	ctx := context.Background()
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
			map[string]any{"width": 832, "height": 480, "frames": 121, "steps": 4, "batch_cap": 1, "work_units": 2200},
		},
	}
	vidTT := sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION
	checker, modelID := newTestDiffusionCheckerWithRuntimeClass(
		t, diffusion.RuntimeClassIVC4, "wan2.2-fastwan", entryDoc, []sharedv1.TaskType{vidTT},
	)

	order := makeDiffusionOrder(modelID, vidTT, 2200)
	isDiff, err := checker.CheckHeader(ctx, order)
	if err != nil || !isDiff {
		t.Fatalf("CheckHeader(ivc4) = %v, %v", isDiff, err)
	}

	g1000 := `{"prompt":"fastwan distilled video","negative_prompt":"","seed":"1","guidance_milli":1000}`
	if err := checker.CheckOrderInput(ctx, order, []byte(g1000)); err != nil {
		t.Fatalf("CheckOrderInput(ivc4 guidance_milli=1000): %v", err)
	}
	g999 := `{"prompt":"fastwan distilled video","negative_prompt":"","seed":"1","guidance_milli":999}`
	if err := checker.CheckOrderInput(ctx, order, []byte(g999)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), "guidance_range") {
		t.Fatalf("CheckOrderInput(ivc4 guidance_milli=999) = %v, want guidance_range", err)
	}
}

type ingressCASDispatchMap map[string]string // "session/task" -> winner operator

func (m ingressCASDispatchMap) IsWinningDispatchWorker(sessionID, taskID, operator string) bool {
	return m[sessionID+"/"+taskID] == operator
}

type ingressCASPanelMap map[string][3]string // "session/task" -> {V1, V2, V3}

func (m ingressCASPanelMap) IsTaskParticipant(_ context.Context, sessionID, taskID, operator string) (bool, error) {
	panel, ok := m[sessionID+"/"+taskID]
	if !ok {
		return false, nil
	}
	for _, member := range panel {
		if member != "" && member == operator {
			return true, nil
		}
	}
	return false, nil
}

type mockAddRefOnlyStore struct {
	recorded []string
}

func (m *mockAddRefOnlyStore) Meta(string) (lorastore.Meta, error) {
	return lorastore.Meta{}, lorastore.ErrNotFound
}

func (m *mockAddRefOnlyStore) AddRef(sha, sessionID, taskID string) error {
	m.recorded = append(m.recorded, sha+":"+sessionID+":"+taskID)
	return nil
}

func makeIngressCASIdentity(t *testing.T, seed byte) (string, *secp256k1.PrivateKey) {
	t.Helper()
	raw := sha256.Sum256([]byte{'i', 'n', 'g', 'r', 'e', 's', 's', '-', 'c', 'a', 's', seed})
	sg, err := signer.NewFromBytes(raw[:], "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	return sg.Address(), secp256k1.PrivKeyFromBytes(raw[:])
}

// TestIngressMediaCASRefBindingClosedLoopEndToEnd exercises the full production flow through
// lorastore HTTP routes + DiffusionChecker.CheckOrderInputFor WITHOUT any manual st.AddRef:
//  1. PUT /v1/cas/voice/<voiceSHA> & PUT /v1/cas/audio-in/<audioSHA> with TVP1 ciphertexts (no task header -> Refs==[], GET==403).
//  2. Real DiffusionChecker.CheckOrderInputFor binds (sessionID, taskID) for qwen3tts-clone (voice_prompt_sha256)
//     and TaskType=10 ASR (audio_sha256).
//  3. WinnerWorker & drawn 3-Verifier Panel fetch verbatim TVP1 ciphertexts via TRUEOPEN_CAS_AUTH_V1 -> 200 OK.
//  4. Non-participants, cross-task probes (taskID_A -> voiceSHA_B), and pending-order cross-kind spoofing -> 403 Forbidden.
func TestIngressMediaCASRefBindingClosedLoopEndToEnd(t *testing.T) {
	ctx := context.Background()
	const token = "ingress-cas-upload-secret"

	winnerVoiceAddr, winnerVoicePriv := makeIngressCASIdentity(t, 1)
	winnerASRAddr, winnerASRPriv := makeIngressCASIdentity(t, 2)
	panelV1Addr, panelV1Priv := makeIngressCASIdentity(t, 3)
	panelV2Addr, _ := makeIngressCASIdentity(t, 4)
	panelV3Addr, _ := makeIngressCASIdentity(t, 5)
	outsiderAddr, outsiderPriv := makeIngressCASIdentity(t, 99)

	st, err := lorastore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	sessVoice := strings.Repeat("a1", 32)
	taskVoiceID := sha256.Sum256([]byte("ingress-task-voice-a"))
	taskVoice := hex.EncodeToString(taskVoiceID[:])

	sessASR := strings.Repeat("b2", 32)
	taskASRID := sha256.Sum256([]byte("ingress-task-asr-a"))
	taskASR := hex.EncodeToString(taskASRID[:])

	sessSpoof := strings.Repeat("c3", 32)
	taskSpoofID := sha256.Sum256([]byte("ingress-task-pending-cross-kind-spoof"))
	taskSpoof := hex.EncodeToString(taskSpoofID[:])

	keyBook := &lorastore.DirectSecp256k1KeyBook{
		OperatorPubs: map[string][]byte{
			winnerVoiceAddr: winnerVoicePriv.PubKey().SerializeCompressed(),
			winnerASRAddr:   winnerASRPriv.PubKey().SerializeCompressed(),
			panelV1Addr:     panelV1Priv.PubKey().SerializeCompressed(),
			outsiderAddr:    outsiderPriv.PubKey().SerializeCompressed(),
		},
	}
	authorizer := &lorastore.StrictTaskParticipantAuthorizer{
		Store: st,
		Verifier: keyBook,
		DispatchTickets: ingressCASDispatchMap{
			sessVoice + "/" + taskVoice: winnerVoiceAddr,
			sessASR + "/" + taskASR:     winnerASRAddr,
			sessSpoof + "/" + taskSpoof: outsiderAddr,
		},
		Panel: ingressCASPanelMap{
			sessVoice + "/" + taskVoice: {panelV1Addr, panelV2Addr, panelV3Addr},
			sessASR + "/" + taskASR:     {panelV1Addr, panelV2Addr, panelV3Addr},
		},
	}
	mux := http.NewServeMux()
	for p, h := range (&lorastore.Handlers{
		Store:              st,
		Token:              token,
		DownloadAuth:       authorizer,
		RequireParticipant: true,
	}).Routes() {
		mux.Handle(p, h)
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()

	cloneEntryDoc := map[string]any{
		"kind":              diffusion.KindSpeech,
		"samples_per_frame": 1920,
		"speech": map[string]any{
			"input":               diffusion.SpeechInputQwenClone,
			"voice_prompt_policy": diffusion.VoicePromptPolicyADR0047,
			"sample_rate":         24000,
			"channels":            1,
			"chunk_samples":       48000,
			"units":               diffusion.SpeechUnitsWeighted,
			"languages":           []any{"Auto", "Chinese", "English"},
			"spk_emb_dim":         4,
			"spk_emb_abs_max":     64,
			"codebook_size":       2048,
			"ref_text_max_units":  600,
			"ref_frames":          []any{25, 150},
		},
		"specs": []any{
			map[string]any{"max_units": 64, "batch_cap": 1, "max_frames": 136, "work_units": 150},
		},
	}
	asrEntryDoc := map[string]any{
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
			map[string]any{"max_chunks": 4, "batch_cap": 1, "work_units": 300},
		},
	}

	ttsTT := sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION
	asrTT := sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION
	cloneChecker, cloneModelID := newTestDiffusionCheckerWithRuntimeClass(t, diffusion.RuntimeClassV1, "qwen3tts-clone", cloneEntryDoc, []sharedv1.TaskType{ttsTT})
	cloneChecker.SetLoraStore(st)
	asrChecker, asrModelID := newTestDiffusionCheckerWithRuntimeClass(t, diffusion.RuntimeClassSpeechTranscribe, "whisper-large-v3-turbo", asrEntryDoc, []sharedv1.TaskType{asrTT})
	asrChecker.SetLoraStore(st)

	putTVP1 := func(path string, body []byte) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPut, srv.URL+path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PUT %s failed: %d", path, resp.StatusCode)
		}
	}
	getCAS := func(path, kind string, plainSHA, tid [32]byte, role string, priv *secp256k1.PrivateKey) (int, []byte) {
		t.Helper()
		ts := uint64(time.Now().Unix())
		sig := dispatch.SignCASParticipantAuth(priv, kind, plainSHA, tid, role, ts)
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set(dispatch.HeaderCASPubKey, hex.EncodeToString(priv.PubKey().SerializeCompressed()))
		req.Header.Set(dispatch.HeaderCASTaskID, hex.EncodeToString(tid[:]))
		req.Header.Set(dispatch.HeaderCASRole, role)
		req.Header.Set(dispatch.HeaderCASTimestamp, strconv.FormatUint(ts, 10))
		req.Header.Set(dispatch.HeaderCASSignature, hex.EncodeToString(sig))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, b
	}

	cek := sha256.Sum256([]byte("ingress-e2e-tvp1-cek"))
	voiceEnvA, voiceSHAA, err := dispatch.SealTVP1Envelope(dispatch.TVP1AlgChaCha20Poly1305, cek, lorastore.AssetKindVoice, []byte("voice-prompt-a-tvp1"))
	if err != nil {
		t.Fatal(err)
	}
	voiceHexA := hex.EncodeToString(voiceSHAA[:])

	voiceEnvB, voiceSHAB, err := dispatch.SealTVP1Envelope(dispatch.TVP1AlgChaCha20Poly1305, cek, lorastore.AssetKindVoice, []byte("voice-prompt-b-tvp1"))
	if err != nil {
		t.Fatal(err)
	}
	voiceHexB := hex.EncodeToString(voiceSHAB[:])

	audioEnvA, audioSHAA, err := dispatch.SealTVP1Envelope(dispatch.TVP1AlgAES256GCM, cek, lorastore.AssetKindAudioIn, []byte("audio-in-a-tvp1"))
	if err != nil {
		t.Fatal(err)
	}
	audioHexA := hex.EncodeToString(audioSHAA[:])

	// 1. Pre-order PUTs (Refs == []): WinnerWorker gets 403 Forbidden before CheckOrderInputFor!
	putTVP1("/v1/cas/voice/"+voiceHexA, voiceEnvA)
	putTVP1("/v1/cas/voice/"+voiceHexB, voiceEnvB)
	putTVP1("/v1/cas/audio-in/"+audioHexA, audioEnvA)

	if code, _ := getCAS("/v1/cas/voice/"+voiceHexA, lorastore.AssetKindVoice, voiceSHAA, taskVoiceID, dispatch.CASRoleWinnerWorker, winnerVoicePriv); code != http.StatusForbidden {
		t.Fatalf("pre-CheckOrderInputFor GET voice returned %d, want 403", code)
	}
	if code, _ := getCAS("/v1/cas/audio-in/"+audioHexA, lorastore.AssetKindAudioIn, audioSHAA, taskASRID, dispatch.CASRoleWinnerWorker, winnerASRPriv); code != http.StatusForbidden {
		t.Fatalf("pre-CheckOrderInputFor GET audio-in returned %d, want 403", code)
	}

	// 2. Real CheckOrderInputFor binds (sessionID, taskID) for qwen3tts-clone and TaskType=10 ASR!
	cloneOrder := makeDiffusionOrder(cloneModelID, ttsTT, 150)
	cloneRaw := []byte(`{"language":"English","seed":"42","text":"Clone via ingress ref","voice_prompt_sha256":"` + voiceHexA + `"}`)
	if err := cloneChecker.CheckOrderInputFor(ctx, cloneOrder, cloneRaw, sessVoice, taskVoice); err != nil {
		t.Fatalf("CheckOrderInputFor(qwen3tts-clone): %v", err)
	}

	asrOrder := makeDiffusionOrder(asrModelID, asrTT, 300)
	asrRaw := []byte(`{"audio_sha256":"` + audioHexA + `","language":"en","task":"transcribe","temperature_milli":0}`)
	if err := asrChecker.CheckOrderInputFor(ctx, asrOrder, asrRaw, sessASR, taskASR); err != nil {
		t.Fatalf("CheckOrderInputFor(TaskType=10 ASR): %v", err)
	}

	// 3. WinnerWorker & PanelVerifier receive 200 OK with exact TVP1 ciphertext bytes!
	if code, got := getCAS("/v1/cas/voice/"+voiceHexA, lorastore.AssetKindVoice, voiceSHAA, taskVoiceID, dispatch.CASRoleWinnerWorker, winnerVoicePriv); code != http.StatusOK || !bytes.Equal(got, voiceEnvA) {
		t.Fatalf("WinnerWorker GET voice status=%d match=%v", code, bytes.Equal(got, voiceEnvA))
	}
	if code, got := getCAS("/v1/cas/voice/"+voiceHexA, lorastore.AssetKindVoice, voiceSHAA, taskVoiceID, dispatch.CASRolePanelVerifier, panelV1Priv); code != http.StatusOK || !bytes.Equal(got, voiceEnvA) {
		t.Fatalf("PanelVerifier GET voice status=%d match=%v", code, bytes.Equal(got, voiceEnvA))
	}
	if code, got := getCAS("/v1/cas/audio-in/"+audioHexA, lorastore.AssetKindAudioIn, audioSHAA, taskASRID, dispatch.CASRoleWinnerWorker, winnerASRPriv); code != http.StatusOK || !bytes.Equal(got, audioEnvA) {
		t.Fatalf("WinnerWorker GET audio-in status=%d match=%v", code, bytes.Equal(got, audioEnvA))
	}
	if code, got := getCAS("/v1/cas/audio-in/"+audioHexA, lorastore.AssetKindAudioIn, audioSHAA, taskASRID, dispatch.CASRolePanelVerifier, panelV1Priv); code != http.StatusOK || !bytes.Equal(got, audioEnvA) {
		t.Fatalf("PanelVerifier GET audio-in status=%d match=%v", code, bytes.Equal(got, audioEnvA))
	}

	// 4. Outsiders and taskID_A probing unreferenced voiceSHA_B MUST get 403 Forbidden!
	if code, _ := getCAS("/v1/cas/voice/"+voiceHexA, lorastore.AssetKindVoice, voiceSHAA, taskVoiceID, dispatch.CASRoleWinnerWorker, outsiderPriv); code != http.StatusForbidden {
		t.Fatalf("outsider GET voice returned %d, want 403", code)
	}
	if code, _ := getCAS("/v1/cas/audio-in/"+audioHexA, lorastore.AssetKindAudioIn, audioSHAA, taskASRID, dispatch.CASRolePanelVerifier, outsiderPriv); code != http.StatusForbidden {
		t.Fatalf("outsider GET audio-in returned %d, want 403", code)
	}
	if code, _ := getCAS("/v1/cas/voice/"+voiceHexB, lorastore.AssetKindVoice, voiceSHAB, taskVoiceID, dispatch.CASRoleWinnerWorker, winnerVoicePriv); code != http.StatusForbidden {
		t.Fatalf("taskVoice WinnerWorker probing unreferenced voiceSHA_B returned %d, want 403", code)
	}

	// 5. Pending cross-kind spoof: attacker submits voice order naming victimAudioHex BEFORE victim PUTs /v1/cas/audio-in/<victimAudioHex>.
	victimAudioEnv, victimAudioSHA, err := dispatch.SealTVP1Envelope(dispatch.TVP1AlgChaCha20Poly1305, cek, lorastore.AssetKindAudioIn, []byte("victim-delayed-audio"))
	if err != nil {
		t.Fatal(err)
	}
	victimAudioHex := hex.EncodeToString(victimAudioSHA[:])
	spoofVoiceRaw := []byte(`{"language":"English","seed":"1","text":"Pre-bind voice kind","voice_prompt_sha256":"` + victimAudioHex + `"}`)
	if err := cloneChecker.CheckOrderInputFor(ctx, cloneOrder, spoofVoiceRaw, sessSpoof, taskSpoof); err != nil {
		t.Fatalf("pre-PUT CheckOrderInputFor: %v", err)
	}
	putTVP1("/v1/cas/audio-in/"+victimAudioHex, victimAudioEnv)
	// Because pending ref was kind-pinned to "voice", attacker MUST get 403 Forbidden on /v1/cas/audio-in/!
	if code, _ := getCAS("/v1/cas/audio-in/"+victimAudioHex, lorastore.AssetKindAudioIn, victimAudioSHA, taskSpoofID, dispatch.CASRoleWinnerWorker, outsiderPriv); code != http.StatusForbidden {
		t.Fatalf("pre-PUT cross-kind spoof GET /v1/cas/audio-in/ returned %d, want 403 Forbidden", code)
	}

	// 6. Custom LoraRefRecorder-only store compatibility: recorder.AddRef is invoked for both voice and audio-in!
	mockRec := &mockAddRefOnlyStore{}
	cloneChecker.SetLoraStore(mockRec)
	asrChecker.SetLoraStore(mockRec)
	if err := cloneChecker.CheckOrderInputFor(ctx, cloneOrder, cloneRaw, "s-v", "t-v"); err != nil {
		t.Fatalf("CheckOrderInputFor with LoraRefRecorder-only store (voice): %v", err)
	}
	if err := asrChecker.CheckOrderInputFor(ctx, asrOrder, asrRaw, "s-a", "t-a"); err != nil {
		t.Fatalf("CheckOrderInputFor with LoraRefRecorder-only store (audio-in): %v", err)
	}
	if len(mockRec.recorded) != 2 || mockRec.recorded[0] != voiceHexA+":s-v:t-v" || mockRec.recorded[1] != audioHexA+":s-a:t-a" {
		t.Fatalf("LoraRefRecorder.AddRef calls = %v", mockRec.recorded)
	}
}
