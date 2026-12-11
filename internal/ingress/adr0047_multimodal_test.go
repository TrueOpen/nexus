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

func makeValidXVecVoiceJSON(spkDim int) []byte {
	buf := make([]byte, spkDim*2)
	for i := 0; i < spkDim; i++ {
		binary.LittleEndian.PutUint16(buf[i*2:], 0x3f80) // 1.0 in bf16
	}
	b64 := base64.StdEncoding.EncodeToString(buf)
	raw, _ := json.Marshal(map[string]string{
		"mode":    "xvec",
		"spk_emb": b64,
	})
	return raw
}

func makeCanonicalWAV(sampleRate uint32, durationSeconds int) []byte {
	channels := uint16(1)
	bitsPerSample := uint16(16)
	blockAlign := channels * (bitsPerSample / 8)
	dataBytes := int(sampleRate) * durationSeconds * int(blockAlign)
	buf := make([]byte, 44+dataBytes)
	copy(buf[0:4], "RIFF")
	binary.LittleEndian.PutUint32(buf[4:8], uint32(36+dataBytes))
	copy(buf[8:16], "WAVEfmt ")
	binary.LittleEndian.PutUint32(buf[16:20], 16)
	binary.LittleEndian.PutUint16(buf[20:22], 1)
	binary.LittleEndian.PutUint16(buf[22:24], channels)
	binary.LittleEndian.PutUint32(buf[24:28], sampleRate)
	binary.LittleEndian.PutUint32(buf[28:32], sampleRate*uint32(blockAlign))
	binary.LittleEndian.PutUint16(buf[32:34], blockAlign)
	binary.LittleEndian.PutUint16(buf[34:36], bitsPerSample)
	copy(buf[36:40], "data")
	binary.LittleEndian.PutUint32(buf[40:44], uint32(dataBytes))
	return buf
}

func TestIngressQwenCloneADR0047VoicePromptSHA256(t *testing.T) {
	ctx := context.Background()
	st, err := lorastore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	voiceJSON := makeValidXVecVoiceJSON(4)
	voiceSum := sha256.Sum256(voiceJSON)
	validSHA := hex.EncodeToString(voiceSum[:])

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

	// NX-S1: Without MediaCAS store or before voice_prompt_sha256 is uploaded, order MUST fail voice_unavailable!
	if err := checker.CheckOrderInput(ctx, order, []byte(validInput)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestVoiceUnavailable) {
		t.Fatalf("CheckOrderInput(no store) = %v, want %s", err, diffusion.RequestVoiceUnavailable)
	}
	checker.SetLoraStore(st)
	if err := checker.CheckOrderInput(ctx, order, []byte(validInput)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestVoiceUnavailable) {
		t.Fatalf("CheckOrderInput(missing voice in store) = %v, want %s", err, diffusion.RequestVoiceUnavailable)
	}

	// Upload verified voice prompt JSON -> order succeeds!
	if _, err := st.PutVoiceAs(validSHA, bytes.NewReader(voiceJSON), nil, "acct-voice"); err != nil {
		t.Fatal(err)
	}
	if err := checker.CheckOrderInput(ctx, order, []byte(validInput)); err != nil {
		t.Fatalf("CheckOrderInput(valid voice_prompt_sha256): %v", err)
	}

	// NX-S2: Upload voice prompt JSON with wrong spk_emb_dim=2 (entry requires 4) -> rejected on CPU before dispatch!
	badDimJSON := makeValidXVecVoiceJSON(2)
	badDimSum := sha256.Sum256(badDimJSON)
	badDimSHA := hex.EncodeToString(badDimSum[:])
	if _, err := st.PutVoiceAs(badDimSHA, bytes.NewReader(badDimJSON), nil, "acct-voice"); err != nil {
		t.Fatal(err)
	}
	badDimInput := `{"language":"English","seed":"99","text":"Clone voice over CAS","voice_prompt_sha256":"` + badDimSHA + `"}`
	if err := checker.CheckOrderInput(ctx, order, []byte(badDimInput)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestSpkEmbDim) {
		t.Fatalf("CheckOrderInput(bad spk_emb_dim voice in CAS) = %v, want %s (NX-S2)", err, diffusion.RequestSpkEmbDim)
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
	st, err := lorastore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// 45s WAV -> 2 chunks (fits W=300 max_chunks=4, does NOT fit W=90 max_chunks=1).
	wav2Chunks := makeCanonicalWAV(16000, 45)
	wav2Sum := sha256.Sum256(wav2Chunks)
	audioSHA := hex.EncodeToString(wav2Sum[:])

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
	checker.SetLoraStore(st)

	order := makeDiffusionOrder(modelID, asrTT, 300)
	isDiff, err := checker.CheckHeader(ctx, order)
	if err != nil || !isDiff {
		t.Fatalf("CheckHeader(SPEECH_TRANSCRIPTION) = %v, %v", isDiff, err)
	}
	if _, err := checker.CheckHeader(ctx, makeDiffusionOrder(modelID, ttsTT, 300)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestSpecTaskTypeMismatch) {
		t.Fatalf("CheckHeader(SPEECH_GENERATION on ASR entry) = %v", err)
	}

	valid := `{"audio_sha256":"` + audioSHA + `","language":"zh","task":"transcribe","temperature_milli":0}`

	// NX-S1: Missing audio_sha256 in MediaCAS MUST be rejected with audio_unavailable!
	if err := checker.CheckOrderInput(ctx, order, []byte(valid)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestAudioUnavailable) {
		t.Fatalf("CheckOrderInput(missing audio_sha256) = %v, want %s (NX-S1)", err, diffusion.RequestAudioUnavailable)
	}

	// Upload 45s (2-chunk) WAV -> nexus inspects WAV duration & chunks automatically!
	if _, err := st.PutKindAs(audioSHA, lorastore.AssetKindAudioIn, bytes.NewReader(wav2Chunks), nil, "acct-asr"); err != nil {
		t.Fatal(err)
	}
	if err := checker.CheckOrderInput(ctx, order, []byte(valid)); err != nil {
		t.Fatalf("CheckOrderInput(valid 2-chunk ASR at W=300): %v", err)
	}

	// NX-S2: Underpaying W=90 (max_chunks=1) for 2-chunk audio MUST fail length_not_in_spec!
	underpaidOrder := makeDiffusionOrder(modelID, asrTT, 90)
	if err := checker.CheckOrderInput(ctx, underpaidOrder, []byte(valid)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestLengthNotInSpec) {
		t.Fatalf("CheckOrderInput(2-chunk audio at W=90 max_chunks=1) = %v, want %s (NX-S2)", err, diffusion.RequestLengthNotInSpec)
	}

	// NX-S2: Overpaying W=300 (max_chunks=4) for 10s (1-chunk) audio when W=90 fits MUST fail length_not_in_spec!
	wav1Chunk := makeCanonicalWAV(16000, 10)
	wav1Sum := sha256.Sum256(wav1Chunk)
	wav1Hex := hex.EncodeToString(wav1Sum[:])
	if _, err := st.PutKindAs(wav1Hex, lorastore.AssetKindAudioIn, bytes.NewReader(wav1Chunk), nil, "acct-asr"); err != nil {
		t.Fatal(err)
	}
	input1Chunk := `{"audio_sha256":"` + wav1Hex + `","language":"zh","task":"transcribe","temperature_milli":0}`
	if err := checker.CheckOrderInput(ctx, order, []byte(input1Chunk)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestLengthNotInSpec) {
		t.Fatalf("CheckOrderInput(1-chunk audio at W=300 when W=90 fits) = %v, want %s (NX-S2)", err, diffusion.RequestLengthNotInSpec)
	}
	if err := checker.CheckOrderInput(ctx, underpaidOrder, []byte(input1Chunk)); err != nil {
		t.Fatalf("CheckOrderInput(1-chunk audio at W=90): %v", err)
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
	metas    map[string]lorastore.Meta
	recorded []string
}

func (m *mockAddRefOnlyStore) Meta(sha string) (lorastore.Meta, error) {
	meta, ok := m.metas[sha]
	if !ok {
		return lorastore.Meta{}, lorastore.ErrNotFound
	}
	return meta, nil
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

func TestIngressMediaCASRefBindingClosedLoopEndToEnd(t *testing.T) {
	ctx := context.Background()
	const token = "ingress-cas-upload-secret"

	aliceOwnerAddr, _ := makeIngressCASIdentity(t, 11)
	bobAttackerAddr, _ := makeIngressCASIdentity(t, 12)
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

	keyBook := &lorastore.DirectSecp256k1KeyBook{
		OperatorPubs: map[string][]byte{
			winnerVoiceAddr: winnerVoicePriv.PubKey().SerializeCompressed(),
			winnerASRAddr:   winnerASRPriv.PubKey().SerializeCompressed(),
			panelV1Addr:     panelV1Priv.PubKey().SerializeCompressed(),
			outsiderAddr:    outsiderPriv.PubKey().SerializeCompressed(),
		},
	}
	authorizer := &lorastore.StrictTaskParticipantAuthorizer{
		Store:    st,
		Verifier: keyBook,
		DispatchTickets: ingressCASDispatchMap{
			sessVoice + "/" + taskVoice: winnerVoiceAddr,
			sessASR + "/" + taskASR:     winnerASRAddr,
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

	putPlaintext := func(path string, body []byte, owner string, chunks string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPut, srv.URL+path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		if owner != "" {
			req.Header.Set(lorastore.CASOwnerHeader, owner)
		}
		if chunks != "" {
			req.Header.Set(lorastore.CASAudioChunksHeader, chunks)
		}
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

	voicePlainA := makeValidXVecVoiceJSON(4)
	voiceSHAA := sha256.Sum256(voicePlainA)
	voiceHexA := hex.EncodeToString(voiceSHAA[:])

	voicePlainB := append(bytes.TrimSuffix(makeValidXVecVoiceJSON(4), []byte("}")), []byte(" }")...)
	voiceSHAB := sha256.Sum256(voicePlainB)
	voiceHexB := hex.EncodeToString(voiceSHAB[:])

	audioPlainA := makeCanonicalWAV(16000, 35) // 2 chunks
	audioSHAA := sha256.Sum256(audioPlainA)
	audioHexA := hex.EncodeToString(audioSHAA[:])

	// 1. Pre-order PUTs with X-Cas-Owner bound to Alice:
	putPlaintext("/v1/cas/voice/"+voiceHexA, voicePlainA, aliceOwnerAddr, "")
	putPlaintext("/v1/cas/voice/"+voiceHexB, voicePlainB, aliceOwnerAddr, "")
	putPlaintext("/v1/cas/audio-in/"+audioHexA, audioPlainA, aliceOwnerAddr, "2")

	if code, _ := getCAS("/v1/cas/voice/"+voiceHexA, lorastore.AssetKindVoice, voiceSHAA, taskVoiceID, dispatch.CASRoleWinnerWorker, winnerVoicePriv); code != http.StatusForbidden {
		t.Fatalf("pre-CheckOrderInputFor GET voice returned %d, want 403", code)
	}

	// 2. NX-S3: Unrelated user Bob attempting to bind Alice's private voice_prompt_sha256 or audio_sha256 MUST fail cas_owner_mismatch!
	bobCloneOrder := makeDiffusionOrder(cloneModelID, ttsTT, 150)
	bobCloneOrder.UserAddress = bobAttackerAddr
	cloneRaw := []byte(`{"language":"English","seed":"42","text":"Clone via ingress ref","voice_prompt_sha256":"` + voiceHexA + `"}`)
	if err := cloneChecker.CheckOrderInputFor(ctx, bobCloneOrder, cloneRaw, sessVoice, taskVoice); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestCASOwnerMismatch) {
		t.Fatalf("Bob stealing Alice's voice_prompt_sha256 = %v, want %s (NX-S3)", err, diffusion.RequestCASOwnerMismatch)
	}

	// 3. Alice's orders succeed and bind refs!
	aliceCloneOrder := makeDiffusionOrder(cloneModelID, ttsTT, 150)
	aliceCloneOrder.UserAddress = aliceOwnerAddr
	if err := cloneChecker.CheckOrderInputFor(ctx, aliceCloneOrder, cloneRaw, sessVoice, taskVoice); err != nil {
		t.Fatalf("CheckOrderInputFor(Alice qwen3tts-clone): %v", err)
	}

	aliceASROrder := makeDiffusionOrder(asrModelID, asrTT, 300)
	aliceASROrder.UserAddress = aliceOwnerAddr
	asrRaw := []byte(`{"audio_sha256":"` + audioHexA + `","language":"en","task":"transcribe","temperature_milli":0}`)
	if err := asrChecker.CheckOrderInputFor(ctx, aliceASROrder, asrRaw, sessASR, taskASR); err != nil {
		t.Fatalf("CheckOrderInputFor(Alice TaskType=10 ASR): %v", err)
	}

	// 4. WinnerWorker & PanelVerifier receive 200 OK with per-recipient asymmetric TVP2 envelopes!
	code, gotEnvW := getCAS("/v1/cas/voice/"+voiceHexA, lorastore.AssetKindVoice, voiceSHAA, taskVoiceID, dispatch.CASRoleWinnerWorker, winnerVoicePriv)
	if code != http.StatusOK {
		t.Fatalf("WinnerWorker GET voice status=%d", code)
	}
	if plain, err := lorastore.OpenTVP2Envelope(winnerVoicePriv, lorastore.AssetKindVoice, voiceHexA, gotEnvW); err != nil || !bytes.Equal(plain, voicePlainA) {
		t.Fatalf("WinnerWorker OpenTVP2Envelope(voice): %v", err)
	}

	code, gotEnvV := getCAS("/v1/cas/voice/"+voiceHexA, lorastore.AssetKindVoice, voiceSHAA, taskVoiceID, dispatch.CASRolePanelVerifier, panelV1Priv)
	if code != http.StatusOK {
		t.Fatalf("PanelVerifier GET voice status=%d", code)
	}
	if plain, err := lorastore.OpenTVP2Envelope(panelV1Priv, lorastore.AssetKindVoice, voiceHexA, gotEnvV); err != nil || !bytes.Equal(plain, voicePlainA) {
		t.Fatalf("PanelVerifier OpenTVP2Envelope(voice): %v", err)
	}

	code, gotAudioW := getCAS("/v1/cas/audio-in/"+audioHexA, lorastore.AssetKindAudioIn, audioSHAA, taskASRID, dispatch.CASRoleWinnerWorker, winnerASRPriv)
	if code != http.StatusOK {
		t.Fatalf("WinnerWorker GET audio-in status=%d", code)
	}
	if plain, err := lorastore.OpenTVP2Envelope(winnerASRPriv, lorastore.AssetKindAudioIn, audioHexA, gotAudioW); err != nil || !bytes.Equal(plain, audioPlainA) {
		t.Fatalf("WinnerWorker OpenTVP2Envelope(audio-in): %v", err)
	}

	// 5. Outsiders and unreferenced voiceSHA_B probes MUST get 403 Forbidden!
	if code, _ := getCAS("/v1/cas/voice/"+voiceHexA, lorastore.AssetKindVoice, voiceSHAA, taskVoiceID, dispatch.CASRoleWinnerWorker, outsiderPriv); code != http.StatusForbidden {
		t.Fatalf("outsider GET voice returned %d, want 403", code)
	}
	if code, _ := getCAS("/v1/cas/voice/"+voiceHexB, lorastore.AssetKindVoice, voiceSHAB, taskVoiceID, dispatch.CASRoleWinnerWorker, winnerVoicePriv); code != http.StatusForbidden {
		t.Fatalf("taskVoice WinnerWorker probing unreferenced voiceSHA_B returned %d, want 403", code)
	}

	// 6. Custom LoraRefRecorder-only store compatibility: recorder.AddRef is invoked when asset exists in meta!
	mockRec := &mockAddRefOnlyStore{
		metas: map[string]lorastore.Meta{
			voiceHexA: {SHA256: voiceHexA, Kind: lorastore.AssetKindVoice, VoiceChecked: true, Owner: aliceOwnerAddr},
			audioHexA: {SHA256: audioHexA, Kind: lorastore.AssetKindAudioIn, AudioChunks: 2, Owner: aliceOwnerAddr},
		},
	}
	cloneChecker.SetLoraStore(mockRec)
	asrChecker.SetLoraStore(mockRec)
	if err := cloneChecker.CheckOrderInputFor(ctx, aliceCloneOrder, cloneRaw, "s-v", "t-v"); err != nil {
		t.Fatalf("CheckOrderInputFor with LoraRefRecorder-only store (voice): %v", err)
	}
	if err := asrChecker.CheckOrderInputFor(ctx, aliceASROrder, asrRaw, "s-a", "t-a"); err != nil {
		t.Fatalf("CheckOrderInputFor with LoraRefRecorder-only store (audio-in): %v", err)
	}
	if len(mockRec.recorded) != 2 || mockRec.recorded[0] != voiceHexA+":s-v:t-v" || mockRec.recorded[1] != audioHexA+":s-a:t-a" {
		t.Fatalf("LoraRefRecorder.AddRef calls = %v", mockRec.recorded)
	}
}
