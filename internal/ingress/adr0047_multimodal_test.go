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
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/nexus/v1/nexusv1connect"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/diffusion"
	"github.com/TrueOpen/nexus/internal/taskdata"
	"github.com/TrueOpen/nexus/internal/inflight"
	"github.com/TrueOpen/nexus/internal/lorastore"
	"github.com/TrueOpen/nexus/internal/middleware"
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
	orderOwner, _ := makeIngressCASIdentity(t, 71)
	order.UserAddress = orderOwner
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

	// R2-NW-07: Ownerless voice record in store MUST be rejected with cas_owner_mismatch!
	if _, err := st.PutVoiceAs(validSHA, bytes.NewReader(voiceJSON), nil, "acct-voice"); err != nil {
		t.Fatal(err)
	}
	if err := checker.CheckOrderInput(ctx, order, []byte(validInput)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestCASOwnerMismatch) {
		t.Fatalf("CheckOrderInput(ownerless voice) = %v, want %s (R2-NW-07)", err, diffusion.RequestCASOwnerMismatch)
	}

	// Bind owner to order.UserAddress -> order succeeds!
	if _, err := st.PutKindWithOptions(validSHA, lorastore.AssetKindVoice, bytes.NewReader(voiceJSON), lorastore.PutOptions{
		Uploader: "acct-voice",
		Owner:    orderOwner,
		Private:  true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := checker.CheckOrderInput(ctx, order, []byte(validInput)); err != nil {
		t.Fatalf("CheckOrderInput(valid voice_prompt_sha256): %v", err)
	}

	// NX-S2: Upload voice prompt JSON with wrong spk_emb_dim=2 (entry requires 4) -> rejected on CPU before dispatch!
	badDimJSON := makeValidXVecVoiceJSON(2)
	badDimSum := sha256.Sum256(badDimJSON)
	badDimSHA := hex.EncodeToString(badDimSum[:])
	if _, err := st.PutKindWithOptions(badDimSHA, lorastore.AssetKindVoice, bytes.NewReader(badDimJSON), lorastore.PutOptions{
		Uploader: "acct-voice",
		Owner:    orderOwner,
		Private:  true,
	}); err != nil {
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
	asrOwner, _ := makeIngressCASIdentity(t, 72)
	order.UserAddress = asrOwner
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

	// Upload 45s (2-chunk) WAV bound to asrOwner -> nexus inspects WAV duration & chunks automatically!
	if _, err := st.PutKindWithOptions(audioSHA, lorastore.AssetKindAudioIn, bytes.NewReader(wav2Chunks), lorastore.PutOptions{
		Uploader: "acct-asr",
		Owner:    asrOwner,
		Private:  true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := checker.CheckOrderInput(ctx, order, []byte(valid)); err != nil {
		t.Fatalf("CheckOrderInput(valid 2-chunk ASR at W=300): %v", err)
	}

	// NX-S2: Underpaying W=90 (max_chunks=1) for 2-chunk audio MUST fail length_not_in_spec!
	underpaidOrder := makeDiffusionOrder(modelID, asrTT, 90)
	underpaidOrder.UserAddress = asrOwner
	if err := checker.CheckOrderInput(ctx, underpaidOrder, []byte(valid)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestLengthNotInSpec) {
		t.Fatalf("CheckOrderInput(2-chunk audio at W=90 max_chunks=1) = %v, want %s (NX-S2)", err, diffusion.RequestLengthNotInSpec)
	}

	// NX-S2: Overpaying W=300 (max_chunks=4) for 10s (1-chunk) audio when W=90 fits MUST fail length_not_in_spec!
	wav1Chunk := makeCanonicalWAV(16000, 10)
	wav1Sum := sha256.Sum256(wav1Chunk)
	wav1Hex := hex.EncodeToString(wav1Sum[:])
	if _, err := st.PutKindWithOptions(wav1Hex, lorastore.AssetKindAudioIn, bytes.NewReader(wav1Chunk), lorastore.PutOptions{
		Uploader: "acct-asr",
		Owner:    asrOwner,
		Private:  true,
	}); err != nil {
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

func TestR2NW01AndR2NW07MediaCASOwnerBindingStreamingAuthAndTVP1Purge(t *testing.T) {
	ctx := context.Background()
	const uploadToken = "r2-cas-upload-token"

	aliceCustodialAddr, _ := makeIngressCASIdentity(t, 21)
	eveAttackerAddr, _ := makeIngressCASIdentity(t, 22)
	bobOtherUserAddr, _ := makeIngressCASIdentity(t, 23)

	// Part 1 (R2-NW-01): Client-streaming OpenTask MUST enforce apiKeyInterceptor and ipWhitelistInterceptor!
	h := newRegisteredKeyHeader(t)
	h.signEnvelopeWithWallet(t)
	auth := h.svc.auth
	auth.Precheck = &fakePrechecker{result: inflight.Result{Existing: &inflight.Entry{Sequence: 9, State: inflight.StateAccepted}}}

	srvKeyed, err := New(
		slog.New(slog.DiscardHandler),
		config.IngressConfig{ListenAddr: "127.0.0.1:0", APIKeys: []string{"gw-secret-key"}},
		auth,
		&fakeHandler{},
		func(s *Server) { s.taskData = &fakeTaskDataAPI{chunkSize: 4096} },
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := srvKeyed.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvKeyed.Stop(ctx) }()

	keyedClient := nexusv1connect.NewIngressAPIClient(http.DefaultClient, "http://"+srvKeyed.Addr())
	// Missing X-Api-Key on client-streaming OpenTask -> CodeUnauthenticated!
	unauthStream := keyedClient.OpenTask(ctx)
	_ = unauthStream.Send(&nexusv1.OpenTaskRequest{Frame: &nexusv1.OpenTaskRequest_Header{Header: h.header}})
	if _, err := unauthStream.CloseAndReceive(); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("client-streaming OpenTask without X-Api-Key got %v, want CodeUnauthenticated (R2-NW-01)", err)
	}
	// Valid X-Api-Key on client-streaming OpenTask -> admitted!
	authStream := keyedClient.OpenTask(ctx)
	authStream.RequestHeader().Set(middleware.HeaderAPIKey, "gw-secret-key")
	if err := authStream.Send(&nexusv1.OpenTaskRequest{Frame: &nexusv1.OpenTaskRequest_Header{Header: h.header}}); err != nil {
		t.Fatal(err)
	}
	if _, err := authStream.CloseAndReceive(); err != nil {
		t.Fatalf("client-streaming OpenTask with valid X-Api-Key failed: %v", err)
	}

	// Non-matching IP allowlist on client-streaming OpenTask -> CodePermissionDenied!
	srvIPBlocked, err := New(
		slog.New(slog.DiscardHandler),
		config.IngressConfig{ListenAddr: "127.0.0.1:0", IPWhitelist: []string{"10.0.0.0/8"}},
		auth,
		&fakeHandler{},
		func(s *Server) { s.taskData = &fakeTaskDataAPI{chunkSize: 4096} },
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := srvIPBlocked.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvIPBlocked.Stop(ctx) }()

	ipClient := nexusv1connect.NewIngressAPIClient(http.DefaultClient, "http://"+srvIPBlocked.Addr())
	ipStream := ipClient.OpenTask(ctx)
	_ = ipStream.Send(&nexusv1.OpenTaskRequest{Frame: &nexusv1.OpenTaskRequest_Header{Header: h.header}})
	if _, err := ipStream.CloseAndReceive(); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("client-streaming OpenTask outside IPWhitelist got %v, want CodePermissionDenied (R2-NW-01)", err)
	}

	// Part 2 (R2-NW-01 Scenarios A & B + R2-NW-07):
	casDir := t.TempDir()
	st, err := lorastore.Open(casDir)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	for p, handler := range (&lorastore.Handlers{Store: st, Token: uploadToken}).Routes() {
		mux.Handle(p, handler)
	}
	casSrv := httptest.NewServer(mux)
	defer casSrv.Close()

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
			"languages":           []any{"Auto", "English"},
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
			"languages":         []any{"en"},
			"tasks":             []any{"transcribe"},
			"n_mels":            128,
			"chunk_seconds":     30,
			"temperature_milli": 0,
		},
		"specs": []any{
			map[string]any{"max_chunks": 4, "batch_cap": 1, "work_units": 300},
		},
	}
	imgEntryDoc := loraTestEntry()

	ttsTT := sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION
	asrTT := sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION
	imgTT := sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION

	cloneChecker, cloneModelID := newTestDiffusionCheckerWithRuntimeClass(t, diffusion.RuntimeClassV1, "qwen3tts-clone", cloneEntryDoc, []sharedv1.TaskType{ttsTT})
	cloneChecker.SetLoraStore(st)
	asrChecker, asrModelID := newTestDiffusionCheckerWithRuntimeClass(t, diffusion.RuntimeClassSpeechTranscribe, "whisper-large-v3-turbo", asrEntryDoc, []sharedv1.TaskType{asrTT})
	asrChecker.SetLoraStore(st)
	imgChecker, imgModelID, imgRegHash := newTestDiffusionCheckerEntry(
		t, imgEntryDoc, []sharedv1.TaskType{imgTT}, chaincli.AnchorPanelParams{},
		[]chaincli.TimeoutBucketEntry{{MaxWorkUnits: 1000, TimeoutBlocks: 100}},
	)
	imgChecker.SetLoraStore(st)

	putCAS := func(path string, body []byte, ownerHdr, checkedHdr, chunksHdr string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPut, casSrv.URL+path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+uploadToken)
		if ownerHdr != "" {
			req.Header.Set(lorastore.CASOwnerHeader, ownerHdr)
		}
		if checkedHdr != "" {
			req.Header.Set(lorastore.CheckedRegistrationsHeader, checkedHdr)
		}
		if chunksHdr != "" {
			req.Header.Set(lorastore.CASAudioChunksHeader, chunksHdr)
		}
		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			t.Fatal(doErr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(raw)
	}

	voicePlain := makeValidXVecVoiceJSON(4)
	voiceSHA := sha256.Sum256(voicePlain)
	voiceHex := hex.EncodeToString(voiceSHA[:])

	audioPlain := makeCanonicalWAV(16000, 35)
	audioSHA := sha256.Sum256(audioPlain)
	audioHex := hex.EncodeToString(audioSHA[:])

	privLoraPlain := []byte("private-owned-lora-safetensors-payload")
	privLoraSHA := sha256.Sum256(privLoraPlain)
	privLoraHex := hex.EncodeToString(privLoraSHA[:])

	// R2-NW-07: Ownerless PUT to /v1/cas/voice/ and /v1/cas/audio-in/ MUST fail 400 missing_cas_owner!
	if code, msg := putCAS("/v1/cas/voice/"+voiceHex, voicePlain, "", "", ""); code != http.StatusBadRequest || !strings.Contains(msg, "missing_cas_owner") {
		t.Fatalf("ownerless PUT voice got %d %q, want 400 missing_cas_owner (R2-NW-07)", code, msg)
	}
	if code, msg := putCAS("/v1/cas/audio-in/"+audioHex, audioPlain, "", "", "2"); code != http.StatusBadRequest || !strings.Contains(msg, "missing_cas_owner") {
		t.Fatalf("ownerless PUT audio-in got %d %q, want 400 missing_cas_owner (R2-NW-07)", code, msg)
	}

	// Scenario A (R2-NW-01): Gateway initially mirrors with X-Cas-Owner: acct-alice.
	// Eve submitting an order signed by eveAttackerAddr MUST be rejected with cas_owner_mismatch!
	if code, msg := putCAS("/v1/cas/voice/"+voiceHex, voicePlain, "acct-alice", "", ""); code != http.StatusOK {
		t.Fatalf("PUT voice acct-alice: %d %s", code, msg)
	}
	if code, msg := putCAS("/v1/cas/audio-in/"+audioHex, audioPlain, "acct-alice", "", "2"); code != http.StatusOK {
		t.Fatalf("PUT audio-in acct-alice: %d %s", code, msg)
	}
	if code, msg := putCAS("/v1/cas/lora/"+privLoraHex, privLoraPlain, "acct-alice", imgRegHash, ""); code != http.StatusOK {
		t.Fatalf("PUT private lora acct-alice: %d %s", code, msg)
	}

	cloneRaw := []byte(`{"language":"English","seed":"42","text":"Hello","voice_prompt_sha256":"` + voiceHex + `"}`)
	asrRaw := []byte(`{"audio_sha256":"` + audioHex + `","language":"en","task":"transcribe","temperature_milli":0}`)
	imgRaw := loraInput(privLoraHex)

	eveVoiceOrder := makeDiffusionOrder(cloneModelID, ttsTT, 150)
	eveVoiceOrder.UserAddress = eveAttackerAddr
	if err := cloneChecker.CheckOrderInputFor(ctx, eveVoiceOrder, cloneRaw, "s1", "t1"); !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), diffusion.RequestCASOwnerMismatch) {
		t.Fatalf("Scenario A: Eve voice order against acct-alice = %v, want cas_owner_mismatch", err)
	}
	eveASROrder := makeDiffusionOrder(asrModelID, asrTT, 300)
	eveASROrder.UserAddress = eveAttackerAddr
	if err := asrChecker.CheckOrderInputFor(ctx, eveASROrder, asrRaw, "s2", "t2"); !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), diffusion.RequestCASOwnerMismatch) {
		t.Fatalf("Scenario A: Eve ASR order against acct-alice = %v, want cas_owner_mismatch", err)
	}
	eveImgOrder := makeDiffusionOrder(imgModelID, imgTT, 10)
	eveImgOrder.UserAddress = eveAttackerAddr
	if err := imgChecker.CheckOrderInputFor(ctx, eveImgOrder, imgRaw, "s3", "t3"); !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), diffusion.RequestCASOwnerMismatch) {
		t.Fatalf("Scenario A: Eve LoRA order against acct-alice = %v, want cas_owner_mismatch", err)
	}

	// Scenario B (R2-NW-01): Gateway idempotently binds Alice's custodial chain address via X-Cas-Owner
	// ("acct-alice, <aliceCustodialAddr>") before OpenTask -> Alice's order is ACCEPTED, while Bob's wallet is REJECTED!
	commaOwners := "acct-alice, " + aliceCustodialAddr
	if code, msg := putCAS("/v1/cas/voice/"+voiceHex, voicePlain, commaOwners, "", ""); code != http.StatusOK {
		t.Fatalf("idempotent owner-merge PUT voice: %d %s", code, msg)
	}
	if code, msg := putCAS("/v1/cas/audio-in/"+audioHex, audioPlain, aliceCustodialAddr, "", "2"); code != http.StatusOK {
		t.Fatalf("idempotent owner-merge PUT audio-in: %d %s", code, msg)
	}
	if code, msg := putCAS("/v1/cas/lora/"+privLoraHex, privLoraPlain, commaOwners, imgRegHash, ""); code != http.StatusOK {
		t.Fatalf("idempotent owner-merge PUT lora: %d %s", code, msg)
	}

	aliceVoiceOrder := makeDiffusionOrder(cloneModelID, ttsTT, 150)
	aliceVoiceOrder.UserAddress = aliceCustodialAddr
	if err := cloneChecker.CheckOrderInputFor(ctx, aliceVoiceOrder, cloneRaw, "sa1", "ta1"); err != nil {
		t.Fatalf("Scenario B: Alice custodial voice order failed: %v", err)
	}
	aliceASROrder := makeDiffusionOrder(asrModelID, asrTT, 300)
	aliceASROrder.UserAddress = aliceCustodialAddr
	if err := asrChecker.CheckOrderInputFor(ctx, aliceASROrder, asrRaw, "sa2", "ta2"); err != nil {
		t.Fatalf("Scenario B: Alice custodial ASR order failed: %v", err)
	}
	aliceImgOrder := makeDiffusionOrder(imgModelID, imgTT, 10)
	aliceImgOrder.UserAddress = aliceCustodialAddr
	if err := imgChecker.CheckOrderInputFor(ctx, aliceImgOrder, imgRaw, "sa3", "ta3"); err != nil {
		t.Fatalf("Scenario B: Alice custodial LoRA order failed: %v", err)
	}

	bobVoiceOrder := makeDiffusionOrder(cloneModelID, ttsTT, 150)
	bobVoiceOrder.UserAddress = bobOtherUserAddr
	if err := cloneChecker.CheckOrderInputFor(ctx, bobVoiceOrder, cloneRaw, "sb1", "tb1"); !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), diffusion.RequestCASOwnerMismatch) {
		t.Fatalf("Scenario B: Bob referencing Alice's bound voice = %v, want cas_owner_mismatch", err)
	}
	bobASROrder := makeDiffusionOrder(asrModelID, asrTT, 300)
	bobASROrder.UserAddress = bobOtherUserAddr
	if err := asrChecker.CheckOrderInputFor(ctx, bobASROrder, asrRaw, "sb2", "tb2"); !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), diffusion.RequestCASOwnerMismatch) {
		t.Fatalf("Scenario B: Bob referencing Alice's bound audio-in = %v, want cas_owner_mismatch", err)
	}
	bobImgOrder := makeDiffusionOrder(imgModelID, imgTT, 10)
	bobImgOrder.UserAddress = bobOtherUserAddr
	if err := imgChecker.CheckOrderInputFor(ctx, bobImgOrder, imgRaw, "sb3", "tb3"); !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), diffusion.RequestCASOwnerMismatch) {
		t.Fatalf("Scenario B: Bob referencing Alice's bound private LoRA = %v, want cas_owner_mismatch", err)
	}

	// R2-NW-07: Legacy pre-upgrade TVP1 record on disk is rejected as unavailable at admission AND purged on Open!
	legacyTVP1Hex := strings.Repeat("e7", 32)
	if err := os.WriteFile(filepath.Join(casDir, legacyTVP1Hex+".safetensors"), []byte("TVP1\x02stale-unreadable-ciphertext"), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyMetaBytes, _ := json.Marshal(lorastore.Meta{
		SHA256:       legacyTVP1Hex,
		Size:         32,
		Kind:         lorastore.AssetKindVoice,
		TVP1:         true,
		Owner:        aliceCustodialAddr,
		Owners:       []string{aliceCustodialAddr},
		VoiceChecked: true,
	})
	if err := os.WriteFile(filepath.Join(casDir, legacyTVP1Hex+".json"), legacyMetaBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	legacyCloneRaw := []byte(`{"language":"English","seed":"42","text":"Hello","voice_prompt_sha256":"` + legacyTVP1Hex + `"}`)
	if err := cloneChecker.CheckOrderInputFor(ctx, aliceVoiceOrder, legacyCloneRaw, "stvp1", "ttvp1"); !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), diffusion.RequestVoiceUnavailable) {
		t.Fatalf("legacy TVP1 blob admission got %v, want voice_unavailable (R2-NW-07)", err)
	}
	reopened, err := lorastore.Open(casDir)
	if err != nil {
		t.Fatalf("reopen store with legacy TVP1 object: %v", err)
	}
	if _, err := reopened.Meta(legacyTVP1Hex); !errors.Is(err, lorastore.ErrNotFound) {
		t.Fatalf("expected legacy TVP1 object purged on Open, got err=%v (R2-NW-07)", err)
	}
}

func TestR3NW05WorkerProceduresBypassAPIKeysAndASRMissingInputMapsToUnavailable(t *testing.T) {
	ctx := context.Background()

	// 1. NX-F3 error classification: Builder failure reading stored ASR order input maps to CodeUnavailable!
	mappedErr := mapTaskDataError(fmt.Errorf("%w: resolve ASR order input", taskdata.ErrNotReady))
	if connect.CodeOf(mappedErr) != connect.CodeUnavailable {
		t.Fatalf("mapTaskDataError(ErrNotReady) = %v, want CodeUnavailable (NX-F3)", connect.CodeOf(mappedErr))
	}

	// 2. R3-NW-05: When ingress.api_keys is configured, client/gateway RPCs require X-API-Key,
	//    while Cortex Worker/Verifier service-key RPCs pass through apiKeyInterceptor to their
	//    own cryptographic handlers without needing X-API-Key!
	srv, err := New(
		slog.New(slog.DiscardHandler),
		config.IngressConfig{ListenAddr: "127.0.0.1:0", APIKeys: []string{"gateway-only-key"}},
		AuthParams{Chain: testUserChain},
		&fakeHandler{},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop(ctx) }()

	client := nexusv1connect.NewIngressAPIClient(http.DefaultClient, "http://"+srv.Addr())

	// Client/SDK unary GetTaskStatus without X-API-Key -> rejected by apiKeyInterceptor ("missing or invalid api key").
	_, statusErr := client.GetTaskStatus(ctx, connect.NewRequest(&nexusv1.GetTaskStatusRequest{TaskId: "t1"}))
	if connect.CodeOf(statusErr) != connect.CodeUnauthenticated || !strings.Contains(statusErr.Error(), "missing or invalid api key") {
		t.Fatalf("GetTaskStatus without X-API-Key = %v, want Unauthenticated missing or invalid api key", statusErr)
	}

	// Dual-caller GetTaskDataMetadata: USER without X-API-Key is rejected by apiKeyInterceptor,
	// whereas CORTEX_SERVICE bypasses apiKeyInterceptor (reaching taskData nil -> CodeUnavailable)!
	_, userMetaErr := client.GetTaskDataMetadata(ctx, connect.NewRequest(&nexusv1.GetTaskDataMetadataRequest{
		RequestAuth: &nexusv1.TaskDataRequestAuthV1{
			RequesterKind: nexusv1.TaskDataRequesterKindV1_TASK_DATA_REQUESTER_KIND_V1_USER,
		},
	}))
	if connect.CodeOf(userMetaErr) != connect.CodeUnauthenticated || !strings.Contains(userMetaErr.Error(), "missing or invalid api key") {
		t.Fatalf("USER GetTaskDataMetadata without X-API-Key = %v, want Unauthenticated api key error", userMetaErr)
	}
	_, workerMetaErr := client.GetTaskDataMetadata(ctx, connect.NewRequest(&nexusv1.GetTaskDataMetadataRequest{
		RequestAuth: &nexusv1.TaskDataRequestAuthV1{
			RequesterKind: nexusv1.TaskDataRequesterKindV1_TASK_DATA_REQUESTER_KIND_V1_CORTEX_SERVICE,
		},
	}))
	if strings.Contains(fmt.Sprint(workerMetaErr), "missing or invalid api key") {
		t.Fatalf("CORTEX_SERVICE GetTaskDataMetadata blocked by apiKeyInterceptor: %v (R3-NW-05)", workerMetaErr)
	}

	// Dual-caller GetDispatchRoster: RequestEnvelope without X-API-Key is rejected by apiKeyInterceptor,
	// whereas RosterRequest bypasses apiKeyInterceptor (reaching Unimplemented when rosters not configured)!
	_, userRosterErr := client.GetDispatchRoster(ctx, connect.NewRequest(&nexusv1.GetDispatchRosterRequest{}))
	if connect.CodeOf(userRosterErr) != connect.CodeUnauthenticated || !strings.Contains(userRosterErr.Error(), "missing or invalid api key") {
		t.Fatalf("user GetDispatchRoster without X-API-Key = %v, want Unauthenticated api key error", userRosterErr)
	}
	_, workerRosterErr := client.GetDispatchRoster(ctx, connect.NewRequest(&nexusv1.GetDispatchRosterRequest{
		Authentication: &nexusv1.GetDispatchRosterRequest_RosterRequest{
			RosterRequest: &nexusv1.DispatchRosterRequestV1{},
		},
	}))
	if connect.CodeOf(workerRosterErr) != connect.CodeUnimplemented {
		t.Fatalf("worker RosterRequest GetDispatchRoster without X-API-Key = %v, want CodeUnimplemented (bypassed apiKeyInterceptor)", workerRosterErr)
	}

	// Pure Worker streaming DispatchStream without X-API-Key bypasses apiKeyInterceptor (reaches Unimplemented on bare server)!
	ds := client.DispatchStream(ctx)
	_ = ds.CloseRequest()
	_, dsErr := ds.Receive()
	if strings.Contains(fmt.Sprint(dsErr), "missing or invalid api key") {
		t.Fatalf("Worker DispatchStream blocked by apiKeyInterceptor: %v (R3-NW-05)", dsErr)
	}

	// Pure Worker FinalizeTaskResult without X-API-Key bypasses apiKeyInterceptor!
	_, finErr := client.FinalizeTaskResult(ctx, connect.NewRequest(&nexusv1.FinalizeTaskResultRequest{}))
	if strings.Contains(fmt.Sprint(finErr), "missing or invalid api key") {
		t.Fatalf("Worker FinalizeTaskResult blocked by apiKeyInterceptor: %v (R3-NW-05)", finErr)
	}
}
