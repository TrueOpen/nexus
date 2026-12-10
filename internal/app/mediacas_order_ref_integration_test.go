package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/diffusion"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/lorastore"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

type mediaCASTestFetcher map[string][]byte

func (f mediaCASTestFetcher) Fetch(_ context.Context, uri string, _ int64) ([]byte, error) {
	b, ok := f[uri]
	if !ok {
		return nil, errors.New("missing uri: " + uri)
	}
	return append([]byte(nil), b...), nil
}

type mediaCASTestProfiles map[string]chaincli.ProfileState

func (m mediaCASTestProfiles) QueryProfile(_ context.Context, modelID string, version uint32) (chaincli.ProfileState, error) {
	p, ok := m[modelID+"@"+strconv.FormatUint(uint64(version), 10)]
	if !ok {
		return chaincli.ProfileState{}, chaincli.ErrNotFound
	}
	return p, nil
}

type mediaCASTestPanelParams struct{ params chaincli.AnchorPanelParams }

func (p mediaCASTestPanelParams) QueryAnchorPanelParams(context.Context) (chaincli.AnchorPanelParams, error) {
	return p.params, nil
}

type mediaCASTestTimeouts struct{ bucket chaincli.TimeoutBucketState }

func (t mediaCASTestTimeouts) QueryTimeoutBucket(context.Context, string, uint64, uint64) (chaincli.TimeoutBucketState, error) {
	return t.bucket, nil
}

type mediaCASTestServiceKeys map[string]chaincli.ServiceKeyState

func (m mediaCASTestServiceKeys) QueryCurrentServiceKey(_ context.Context, participantType, operator string) (chaincli.ServiceKeyState, error) {
	sk, ok := m[participantType+"|"+operator]
	if !ok {
		return chaincli.ServiceKeyState{}, chaincli.ErrNotFound
	}
	return sk, nil
}

type mediaCASTestAttempts struct {
	mu     sync.RWMutex
	byTask map[string]attempt.Attempt
}

func (m *mediaCASTestAttempts) Set(taskID string, a attempt.Attempt) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.byTask[taskID] = a
}

func (m *mediaCASTestAttempts) Current(taskID string) (attempt.Attempt, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.byTask[taskID]
	return a, ok
}

type mediaCASTestPanels struct {
	mu     sync.RWMutex
	byTask map[string]chaincli.AnchorPanel
}

func (m *mediaCASTestPanels) Set(taskID string, p chaincli.AnchorPanel) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.byTask[taskID] = p
}

func (m *mediaCASTestPanels) QueryAnchorPanel(_ context.Context, taskID string) (chaincli.AnchorPanel, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.byTask[taskID]
	if !ok {
		return chaincli.AnchorPanel{}, chaincli.ErrNotFound
	}
	return p, nil
}

func buildMediaCASTestProfile(
	t *testing.T,
	modelSeed byte,
	runtimeClass string,
	entryName string,
	entryDoc map[string]any,
	taskTypes []sharedv1.TaskType,
	files mediaCASTestFetcher,
) ([]byte, chaincli.ProfileState) {
	t.Helper()
	modelRaw := sha256.Sum256([]byte{'m', 'o', 'd', 'e', 'l', modelSeed})
	modelHex := hex.EncodeToString(modelRaw[:])
	manifestURI := "https://registry.example/" + entryName + "/manifest.json"
	registryURI := "https://registry.example/" + entryName + "/registry.json"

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
	files[manifestURI] = manifestBytes
	files[registryURI] = registryBytes

	return modelRaw[:], chaincli.ProfileState{
		ModelID:                       modelHex,
		ProfileVersion:                1,
		Status:                        "ACTIVE",
		RuntimeClass:                  runtimeClass,
		ManifestURI:                   manifestURI,
		ManifestHash:                  hex.EncodeToString(manDigest[:]),
		TaskTypes:                     taskTypes,
		AnchorCommitmentSchemaVersion: diffusion.CommitmentSchemaVersionV3,
		AnchorRegistrationHash:        regHash,
	}
}

func makeMediaCASOrder(modelID []byte, taskType sharedv1.TaskType, w uint64) *taskv1.TaskOrderV3 {
	return &taskv1.TaskOrderV3{
		ModelId:              append([]byte(nil), modelID...),
		ProfileVersion:       1,
		TaskType:             taskType,
		PayloadMode:          taskv1.PayloadModeV1_PAYLOAD_MODE_V1_PLAINTEXT,
		TimeoutBucketVersion: 1,
		GenerationParams: &taskv1.GenerationParamsV1{
			GenerationParamsSchemaVersion: 1,
			MaxOutputTokens:               w,
			MaxOutputDuration:             w * 10,
			DecodingParams: &taskv1.DecodingParamsV1{
				TemperatureMilli:      0,
				TopPPpm:               1_000_000,
				TopK:                  0,
				Seed:                  0,
				PresencePenaltyMilli:  0,
				FrequencyPenaltyMilli: 0,
				RepetitionPenaltyPpm:  1_000_000,
			},
		},
	}
}

// TestMediaCASVoiceAndAudioInIngressOrderRefBindingEndToEnd verifies the full production closed loop
// for [P0-R3-CAS-01A] WITHOUT any manual st.AddRef or upload-time X-TrueOpen-Cas-Task-Id headers:
//  1. Gateway uploads TVP1 ciphertext via PUT /v1/cas/voice/<voiceSHA> and PUT /v1/cas/audio-in/<audioSHA>
//     before any TaskOrder exists (Refs == [], so GET returns 403 Forbidden even to valid miners).
//  2. Client opens qwen3tts-clone (voice_prompt_sha256) and TaskType=10 ASR (audio_sha256) orders,
//     processed through real DiffusionChecker.CheckOrderInputFor(ctx, order, raw, sessionID, taskID).
//  3. Assigned winner_worker (both operator-signed and Cortex service-key-signed) and drawn H+2
//     3-Verifier panel_verifier fetch GET /v1/cas/{voice|audio-in}/<sha> with TRUEOPEN_CAS_AUTH_V1
//     and receive 200 OK with verbatim TVP1 ciphertext bytes.
//  4. Non-participant miners, role spoofers, cross-kind spoofers, and taskID_A probing unreferenced
//     voiceSHA_B all receive 403 Forbidden.
//  5. Delayed-mirror ordering (CheckOrderInputFor before PUT) and GC sweep retention also work cleanly.
func TestMediaCASVoiceAndAudioInIngressOrderRefBindingEndToEnd(t *testing.T) {
	ctx := context.Background()
	const uploadToken = "gateway-3110-cas-mirror-token"

	// Distinct operator identities AND distinct registered Cortex hot service keys (matching real production).
	workerVoiceOp, workerVoiceOpPriv, _ := testDaemonKey(t, 21)
	workerVoiceSvc, workerVoiceSvcPriv, _ := testDaemonKey(t, 22)

	workerASROp, _, _ := testDaemonKey(t, 23)
	workerASRSvc, workerASRSvcPriv, _ := testDaemonKey(t, 24)

	verifierV1Op, _, _ := testDaemonKey(t, 31)
	verifierV1Svc, verifierV1SvcPriv, _ := testDaemonKey(t, 32)
	verifierV2Op, verifierV2OpPriv, _ := testDaemonKey(t, 33)
	verifierV3Op, _, _ := testDaemonKey(t, 34)

	outsiderOp, _, _ := testDaemonKey(t, 91)
	outsiderSvc, outsiderSvcPriv, _ := testDaemonKey(t, 92)

	// Open real lorastore.Store and wire real app loraDownloadAuth + ingress.DiffusionChecker.
	st, err := lorastore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	attempts := &mediaCASTestAttempts{byTask: map[string]attempt.Attempt{}}
	panels := &mediaCASTestPanels{byTask: map[string]chaincli.AnchorPanel{}}
	serviceKeys := mediaCASTestServiceKeys{
		"CORTEX|" + workerVoiceOp.Address(): {
			ParticipantType: "CORTEX",
			OperatorAddress: workerVoiceOp.Address(),
			ServiceAddress:  workerVoiceSvc.Address(),
			ServicePubKey:   hex.EncodeToString(workerVoiceSvc.PubKeyCompressed()),
			Status:          "ACTIVE",
		},
		"CORTEX|" + workerASROp.Address(): {
			ParticipantType: "CORTEX",
			OperatorAddress: workerASROp.Address(),
			ServiceAddress:  workerASRSvc.Address(),
			ServicePubKey:   hex.EncodeToString(workerASRSvc.PubKeyCompressed()),
			Status:          "ACTIVE",
		},
		"CORTEX|" + verifierV1Op.Address(): {
			ParticipantType: "CORTEX",
			OperatorAddress: verifierV1Op.Address(),
			ServiceAddress:  verifierV1Svc.Address(),
			ServicePubKey:   hex.EncodeToString(verifierV1Svc.PubKeyCompressed()),
			Status:          "ACTIVE",
		},
		"CORTEX|" + outsiderOp.Address(): {
			ParticipantType: "CORTEX",
			OperatorAddress: outsiderOp.Address(),
			ServiceAddress:  outsiderSvc.Address(),
			ServicePubKey:   hex.EncodeToString(outsiderSvc.PubKeyCompressed()),
			Status:          "ACTIVE",
		},
	}

	parts := loraParticipantSource{
		attempts:     attempts,
		panels:       panels,
		serviceKeys:  serviceKeys,
		bech32Prefix: "trueopen",
	}
	handlers := &lorastore.Handlers{
		Store: st,
		Token: uploadToken,
		DownloadAuth: loraDownloadAuth{
			refs:         st,
			participants: parts,
		},
		Participant:        parts.participant,
		RequireParticipant: true,
	}
	mux := http.NewServeMux()
	for pattern, h := range handlers.Routes() {
		mux.Handle(pattern, h)
	}
	casSrv := httptest.NewServer(mux)
	defer casSrv.Close()

	// Build verified qwen3tts-clone (TASK_TYPE_SPEECH_GENERATION) and whisper-large-v3-turbo (TaskType=10) profiles.
	files := mediaCASTestFetcher{}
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

	cloneModelID, cloneProfile := buildMediaCASTestProfile(t, 1, diffusion.RuntimeClassV1, "qwen3tts-clone", cloneEntryDoc, []sharedv1.TaskType{ttsTT}, files)
	asrModelID, asrProfile := buildMediaCASTestProfile(t, 2, diffusion.RuntimeClassSpeechTranscribe, "whisper-large-v3-turbo", asrEntryDoc, []sharedv1.TaskType{asrTT}, files)

	profiles := mediaCASTestProfiles{
		cloneProfile.ModelID + "@1": cloneProfile,
		asrProfile.ModelID + "@1":   asrProfile,
	}
	panelParams := chaincli.AnchorPanelParams{
		PanelSize: 3, PanelThreshold: 2, VoteWindowBlocks: 30, OpenWindowBlocks: 1800, ProofWindowBlocks: 1800,
		VerdictWindowBlocks: 7200, PublicationWindowBlocks: 100, LateWindowBlocks: 600, CandidateWindowDelayBlocks: 10,
		HandraiseWindowBlocks: 20, AssignmentDelayBlocks: 15, TaskTerminalSummaryRetentionBlocks: 60480,
		GenerationMaxOutputTokens: 10000,
	}
	checker := ingress.NewDiffusionChecker(
		profiles,
		mediaCASTestPanelParams{params: panelParams},
		mediaCASTestTimeouts{bucket: chaincli.TimeoutBucketState{Entries: []chaincli.TimeoutBucketEntry{{MaxWorkUnits: 10000, TimeoutBlocks: 300}}}},
		diffusion.NewLoader(files),
	)
	// Exact production wiring (internal/app/app.go:613):
	checker.SetLoraStore(st)

	// Helper to upload TVP1 ciphertext via HTTP PUT WITHOUT any task binding header (exact :3110 gateway behavior).
	putTVP1WithoutTask := func(path string, envelope []byte) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPut, casSrv.URL+path, bytes.NewReader(envelope))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+uploadToken)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PUT %s status=%d body=%s", path, resp.StatusCode, string(body))
		}
	}

	// Helper to fetch MediaCAS via standard TRUEOPEN_CAS_AUTH_V1 headers.
	getWithCASAuth := func(path, kind string, plainSHA, taskID [32]byte, role string, priv *secp256k1.PrivateKey, optSessionHdr string) (int, []byte) {
		t.Helper()
		ts := uint64(time.Now().Unix())
		sig := dispatch.SignCASParticipantAuth(priv, kind, plainSHA, taskID, role, ts)
		req, err := http.NewRequest(http.MethodGet, casSrv.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(dispatch.HeaderCASPubKey, hex.EncodeToString(priv.PubKey().SerializeCompressed()))
		req.Header.Set(dispatch.HeaderCASTaskID, hex.EncodeToString(taskID[:]))
		req.Header.Set(dispatch.HeaderCASRole, role)
		req.Header.Set(dispatch.HeaderCASTimestamp, strconv.FormatUint(ts, 10))
		req.Header.Set(dispatch.HeaderCASSignature, hex.EncodeToString(sig))
		if optSessionHdr != "" {
			req.Header.Set(lorastore.SessionIDHeader, optSessionHdr)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, got
	}

	// =========================================================================
	// STEP 1: Gateway uploads TVP1 ciphertexts BEFORE any TaskOrder is opened.
	// =========================================================================
	cekVoiceA := sha256.Sum256([]byte("cek-voice-a"))
	rawVoiceA := []byte("qwen3tts-clone-biometric-spk-emb-2048d-and-ref-codes-voice-A")
	envVoiceA, voiceSHAA, err := dispatch.SealTVP1Envelope(dispatch.TVP1AlgChaCha20Poly1305, cekVoiceA, lorastore.AssetKindVoice, rawVoiceA)
	if err != nil {
		t.Fatal(err)
	}
	voiceHexA := hex.EncodeToString(voiceSHAA[:])

	cekVoiceB := sha256.Sum256([]byte("cek-voice-b"))
	rawVoiceB := []byte("qwen3tts-clone-biometric-spk-emb-2048d-and-ref-codes-voice-B-unreferenced")
	envVoiceB, voiceSHAB, err := dispatch.SealTVP1Envelope(dispatch.TVP1AlgChaCha20Poly1305, cekVoiceB, lorastore.AssetKindVoice, rawVoiceB)
	if err != nil {
		t.Fatal(err)
	}
	voiceHexB := hex.EncodeToString(voiceSHAB[:])

	cekAudioA := sha256.Sum256([]byte("cek-audio-a"))
	rawAudioA := []byte("whisper-large-v3-turbo-customer-speech-pcm16-frames-audio-A")
	envAudioA, audioSHAA, err := dispatch.SealTVP1Envelope(dispatch.TVP1AlgAES256GCM, cekAudioA, lorastore.AssetKindAudioIn, rawAudioA)
	if err != nil {
		t.Fatal(err)
	}
	audioHexA := hex.EncodeToString(audioSHAA[:])

	putTVP1WithoutTask("/v1/cas/voice/"+voiceHexA, envVoiceA)
	putTVP1WithoutTask("/v1/cas/voice/"+voiceHexB, envVoiceB)
	putTVP1WithoutTask("/v1/cas/audio-in/"+audioHexA, envAudioA)

	for _, sha := range []string{voiceHexA, voiceHexB, audioHexA} {
		refs, rErr := st.Refs(sha)
		if rErr != nil || len(refs) != 0 {
			t.Fatalf("expected empty Refs immediately after pre-order PUT for %s, got %+v err=%v", sha, refs, rErr)
		}
	}

	// Register winning attempts & drawn H+2 3-Verifier Panels for taskVoiceA and taskAudioA.
	sessVoiceRaw := sha256.Sum256([]byte("session-voice-a"))
	sessVoiceHex := hex.EncodeToString(sessVoiceRaw[:])
	taskVoiceID := sha256.Sum256([]byte("task-voice-a"))
	taskVoiceHex := hex.EncodeToString(taskVoiceID[:])

	sessAudioRaw := sha256.Sum256([]byte("session-audio-a"))
	sessAudioHex := hex.EncodeToString(sessAudioRaw[:])
	taskAudioID := sha256.Sum256([]byte("task-audio-a"))
	taskAudioHex := hex.EncodeToString(taskAudioID[:])

	attempts.Set(taskVoiceHex, attempt.Attempt{SessionID: sessVoiceHex, TaskID: taskVoiceHex, Worker: workerVoiceOp.Address(), Status: attempt.Pending})
	panels.Set(taskVoiceHex, chaincli.AnchorPanel{
		AuditMode: chaincli.AnchorAuditModePanel,
		Round:     1,
		Rounds: []chaincli.AnchorPanelRound{{
			Round:            1,
			AssignmentHeight: 120,
			Members:          []string{verifierV1Op.Address(), verifierV2Op.Address(), verifierV3Op.Address()},
		}},
	})

	attempts.Set(taskAudioHex, attempt.Attempt{SessionID: sessAudioHex, TaskID: taskAudioHex, Worker: workerASROp.Address(), Status: attempt.Pending})
	panels.Set(taskAudioHex, chaincli.AnchorPanel{
		AuditMode: chaincli.AnchorAuditModePanel,
		Round:     1,
		Rounds: []chaincli.AnchorPanelRound{{
			Round:            1,
			AssignmentHeight: 122,
			Members:          []string{verifierV1Op.Address(), verifierV2Op.Address(), verifierV3Op.Address()},
		}},
	})

	// While Refs == [], GET MUST return 403 Forbidden even to the assigned WinnerWorker and PanelVerifier!
	if code, _ := getWithCASAuth("/v1/cas/voice/"+voiceHexA, lorastore.AssetKindVoice, voiceSHAA, taskVoiceID, dispatch.CASRoleWinnerWorker, workerVoiceSvcPriv, ""); code != http.StatusForbidden {
		t.Fatalf("pre-OpenTask WinnerWorker GET /v1/cas/voice/%s returned %d, want 403 Forbidden", voiceHexA, code)
	}
	if code, _ := getWithCASAuth("/v1/cas/audio-in/"+audioHexA, lorastore.AssetKindAudioIn, audioSHAA, taskAudioID, dispatch.CASRoleWinnerWorker, workerASRSvcPriv, ""); code != http.StatusForbidden {
		t.Fatalf("pre-OpenTask WinnerWorker GET /v1/cas/audio-in/%s returned %d, want 403 Forbidden", audioHexA, code)
	}

	// =========================================================================
	// STEP 2: OpenTask runs real DiffusionChecker.CheckOrderInputFor (NO st.AddRef!).
	// =========================================================================
	cloneOrder := makeMediaCASOrder(cloneModelID, ttsTT, 150)
	if isDiff, err := checker.CheckHeader(ctx, cloneOrder); err != nil || !isDiff {
		t.Fatalf("CheckHeader(qwen3tts-clone) = %v, %v", isDiff, err)
	}
	cloneInput := []byte(`{"language":"English","seed":"7","text":"Production CAS voice clone","voice_prompt_sha256":"` + voiceHexA + `"}`)
	if err := checker.CheckOrderInputFor(ctx, cloneOrder, cloneInput, sessVoiceHex, taskVoiceHex); err != nil {
		t.Fatalf("CheckOrderInputFor(qwen3tts-clone) failed: %v", err)
	}

	asrOrder := makeMediaCASOrder(asrModelID, asrTT, 300)
	if isDiff, err := checker.CheckHeader(ctx, asrOrder); err != nil || !isDiff {
		t.Fatalf("CheckHeader(SPEECH_TRANSCRIPTION) = %v, %v", isDiff, err)
	}
	asrInput := []byte(`{"audio_sha256":"` + audioHexA + `","language":"zh","task":"transcribe","temperature_milli":0}`)
	if err := checker.CheckOrderInputFor(ctx, asrOrder, asrInput, sessAudioHex, taskAudioHex); err != nil {
		t.Fatalf("CheckOrderInputFor(SPEECH_TRANSCRIPTION) failed: %v", err)
	}

	// =========================================================================
	// STEP 3: WinnerWorker & drawn H+2 PanelVerifier fetch TVP1 via TRUEOPEN_CAS_AUTH_V1 -> 200 OK!
	// =========================================================================
	// 3a. Voice clone task: WinnerWorker (via registered Cortex service key AND operator key, with 0x session header too) + PanelVerifiers.
	for _, tc := range []struct {
		name string
		path string
		role string
		priv *secp256k1.PrivateKey
		sess string
	}{
		{"winner_worker (cortex service key)", "/v1/cas/voice/" + voiceHexA, dispatch.CASRoleWinnerWorker, workerVoiceSvcPriv, ""},
		{"winner_worker (operator key + 0x session hdr)", "/cas/voice/" + voiceHexA, dispatch.CASRoleWinnerWorker, workerVoiceOpPriv, "0x" + sessVoiceHex},
		{"panel_verifier V1 (cortex service key)", "/v1/cas/voice/" + voiceHexA, dispatch.CASRolePanelVerifier, verifierV1SvcPriv, ""},
		{"panel_verifier V2 (operator key)", "/cas/voice/" + voiceHexA, dispatch.CASRolePanelVerifier, verifierV2OpPriv, sessVoiceHex},
	} {
		code, got := getWithCASAuth(tc.path, lorastore.AssetKindVoice, voiceSHAA, taskVoiceID, tc.role, tc.priv, tc.sess)
		if code != http.StatusOK || !bytes.Equal(got, envVoiceA) {
			t.Fatalf("voice %s GET %s: status=%d byteMatch=%v (gotLen=%d wantLen=%d)",
				tc.name, tc.path, code, bytes.Equal(got, envVoiceA), len(got), len(envVoiceA))
		}
		plain, err := dispatch.OpenTVP1Envelope(cekVoiceA, lorastore.AssetKindVoice, voiceSHAA, got)
		if err != nil || !bytes.Equal(plain, rawVoiceA) {
			t.Fatalf("voice %s OpenTVP1Envelope failed: %v", tc.name, err)
		}
	}

	// 3b. Speech transcription (TaskType=10) task: WinnerWorker + PanelVerifiers fetch audio-in TVP1 -> 200 OK!
	for _, tc := range []struct {
		name string
		path string
		role string
		priv *secp256k1.PrivateKey
		sess string
	}{
		{"winner_worker (cortex service key)", "/v1/cas/audio-in/" + audioHexA, dispatch.CASRoleWinnerWorker, workerASRSvcPriv, ""},
		{"winner_worker (/cas alias + 0x session hdr)", "/cas/audio-in/" + audioHexA, dispatch.CASRoleWinnerWorker, workerASRSvcPriv, "0x" + sessAudioHex},
		{"panel_verifier V1 (cortex service key)", "/v1/cas/audio-in/" + audioHexA, dispatch.CASRolePanelVerifier, verifierV1SvcPriv, ""},
		{"panel_verifier V2 (operator key)", "/v1/cas/audio-in/" + audioHexA, dispatch.CASRolePanelVerifier, verifierV2OpPriv, ""},
	} {
		code, got := getWithCASAuth(tc.path, lorastore.AssetKindAudioIn, audioSHAA, taskAudioID, tc.role, tc.priv, tc.sess)
		if code != http.StatusOK || !bytes.Equal(got, envAudioA) {
			t.Fatalf("audio-in %s GET %s: status=%d byteMatch=%v (gotLen=%d wantLen=%d)",
				tc.name, tc.path, code, bytes.Equal(got, envAudioA), len(got), len(envAudioA))
		}
		plain, err := dispatch.OpenTVP1Envelope(cekAudioA, lorastore.AssetKindAudioIn, audioSHAA, got)
		if err != nil || !bytes.Equal(plain, rawAudioA) {
			t.Fatalf("audio-in %s OpenTVP1Envelope failed: %v", tc.name, err)
		}
	}

	// =========================================================================
	// STEP 4: Unauthorized miners, cross-task probes (taskID_A -> voiceSHA_B),
	//         role spoofing, and cross-kind spoofing ALL return 403 / refusal!
	// =========================================================================
	// 4a. Non-participant miner on voiceSHA_A & audioSHA_A -> 403 Forbidden.
	for _, role := range []string{dispatch.CASRoleWinnerWorker, dispatch.CASRolePanelVerifier} {
		if code, _ := getWithCASAuth("/v1/cas/voice/"+voiceHexA, lorastore.AssetKindVoice, voiceSHAA, taskVoiceID, role, outsiderSvcPriv, ""); code != http.StatusForbidden {
			t.Fatalf("outsider (%s) on voiceSHA_A returned %d, want 403 Forbidden", role, code)
		}
		if code, _ := getWithCASAuth("/v1/cas/audio-in/"+audioHexA, lorastore.AssetKindAudioIn, audioSHAA, taskAudioID, role, outsiderSvcPriv, ""); code != http.StatusForbidden {
			t.Fatalf("outsider (%s) on audioSHA_A returned %d, want 403 Forbidden", role, code)
		}
	}

	// 4b. Cross-task Workers: ASR WinnerWorker probing voiceSHA_A, and Voice WinnerWorker probing audioSHA_A -> 403 Forbidden.
	if code, _ := getWithCASAuth("/v1/cas/voice/"+voiceHexA, lorastore.AssetKindVoice, voiceSHAA, taskVoiceID, dispatch.CASRoleWinnerWorker, workerASRSvcPriv, ""); code != http.StatusForbidden {
		t.Fatalf("ASR worker probing taskVoiceA voiceSHA_A returned %d, want 403 Forbidden", code)
	}
	if code, _ := getWithCASAuth("/v1/cas/audio-in/"+audioHexA, lorastore.AssetKindAudioIn, audioSHAA, taskAudioID, dispatch.CASRoleWinnerWorker, workerVoiceSvcPriv, ""); code != http.StatusForbidden {
		t.Fatalf("Voice worker probing taskAudioA audioSHA_A returned %d, want 403 Forbidden", code)
	}

	// 4c. Valid taskVoiceA WinnerWorker & PanelVerifier presenting taskVoiceA to probe unreferenced voiceSHA_B -> 403 Forbidden!
	if code, _ := getWithCASAuth("/v1/cas/voice/"+voiceHexB, lorastore.AssetKindVoice, voiceSHAB, taskVoiceID, dispatch.CASRoleWinnerWorker, workerVoiceSvcPriv, ""); code != http.StatusForbidden {
		t.Fatalf("taskVoiceA WinnerWorker probing unreferenced voiceSHA_B returned %d, want 403 Forbidden", code)
	}
	if code, _ := getWithCASAuth("/v1/cas/voice/"+voiceHexB, lorastore.AssetKindVoice, voiceSHAB, taskVoiceID, dispatch.CASRolePanelVerifier, verifierV1SvcPriv, ""); code != http.StatusForbidden {
		t.Fatalf("taskVoiceA PanelVerifier probing unreferenced voiceSHA_B returned %d, want 403 Forbidden", code)
	}

	// 4d. Even after voiceSHA_B is bound to a separate order taskVoiceB (won by workerASROp), taskVoiceA participants STILL get 403 on voiceSHA_B!
	sessVoiceBRaw := sha256.Sum256([]byte("session-voice-b"))
	sessVoiceBHex := hex.EncodeToString(sessVoiceBRaw[:])
	taskVoiceBID := sha256.Sum256([]byte("task-voice-b"))
	taskVoiceBHex := hex.EncodeToString(taskVoiceBID[:])
	attempts.Set(taskVoiceBHex, attempt.Attempt{SessionID: sessVoiceBHex, TaskID: taskVoiceBHex, Worker: workerASROp.Address(), Status: attempt.Pending})
	cloneInputB := []byte(`{"language":"Chinese","seed":"8","text":"Second task voice B","voice_prompt_sha256":"` + voiceHexB + `"}`)
	if err := checker.CheckOrderInputFor(ctx, cloneOrder, cloneInputB, sessVoiceBHex, taskVoiceBHex); err != nil {
		t.Fatalf("CheckOrderInputFor(voiceSHA_B): %v", err)
	}
	if code, _ := getWithCASAuth("/v1/cas/voice/"+voiceHexB, lorastore.AssetKindVoice, voiceSHAB, taskVoiceID, dispatch.CASRoleWinnerWorker, workerVoiceSvcPriv, ""); code != http.StatusForbidden {
		t.Fatalf("taskVoiceA WinnerWorker using taskVoiceA on taskVoiceB's voiceSHA_B returned %d, want 403 Forbidden", code)
	}
	if code, _ := getWithCASAuth("/v1/cas/voice/"+voiceHexB, lorastore.AssetKindVoice, voiceSHAB, taskVoiceBID, dispatch.CASRoleWinnerWorker, workerVoiceSvcPriv, ""); code != http.StatusForbidden {
		t.Fatalf("taskVoiceA WinnerWorker using taskVoiceB on voiceSHA_B returned %d, want 403 Forbidden", code)
	}
	if code, got := getWithCASAuth("/v1/cas/voice/"+voiceHexB, lorastore.AssetKindVoice, voiceSHAB, taskVoiceBID, dispatch.CASRoleWinnerWorker, workerASRSvcPriv, ""); code != http.StatusOK || !bytes.Equal(got, envVoiceB) {
		t.Fatalf("taskVoiceB WinnerWorker reading voiceSHA_B failed: status=%d", code)
	}

	// 4e. Cross-kind spoofing: attempting to open a qwen3tts-clone order naming audioSHA_A (an "audio-in" asset) MUST fail closed!
	forgedTaskID := sha256.Sum256([]byte("forged-cross-kind-task"))
	forgedTaskHex := hex.EncodeToString(forgedTaskID[:])
	attempts.Set(forgedTaskHex, attempt.Attempt{SessionID: sessVoiceHex, TaskID: forgedTaskHex, Worker: outsiderOp.Address(), Status: attempt.Pending})
	crossKindInput := []byte(`{"language":"English","seed":"9","text":"Steal audio-in via voice order","voice_prompt_sha256":"` + audioHexA + `"}`)
	if err := checker.CheckOrderInputFor(ctx, cloneOrder, crossKindInput, sessVoiceHex, forgedTaskHex); !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), "cas_kind_conflict") {
		t.Fatalf("cross-kind voice order referencing audio-in SHA = %v, want ErrInvalidOrder(cas_kind_conflict)", err)
	}
	if code, _ := getWithCASAuth("/v1/cas/audio-in/"+audioHexA, lorastore.AssetKindAudioIn, audioSHAA, forgedTaskID, dispatch.CASRoleWinnerWorker, outsiderSvcPriv, ""); code != http.StatusForbidden {
		t.Fatalf("attacker fetching audioSHA_A after refused cross-kind order got %d, want 403 Forbidden", code)
	}

	// =========================================================================
	// STEP 5: Delayed-mirror boundary timing (CheckOrderInputFor BEFORE PUT)
	//         + GC retention verification.
	// =========================================================================
	cekDelayed := sha256.Sum256([]byte("cek-audio-delayed"))
	rawDelayed := []byte("delayed-gateway-mirror-asr-audio-frames")
	envDelayed, delayedSHA, err := dispatch.SealTVP1Envelope(dispatch.TVP1AlgChaCha20Poly1305, cekDelayed, lorastore.AssetKindAudioIn, rawDelayed)
	if err != nil {
		t.Fatal(err)
	}
	delayedHex := hex.EncodeToString(delayedSHA[:])
	sessDelayedRaw := sha256.Sum256([]byte("session-delayed"))
	sessDelayedHex := hex.EncodeToString(sessDelayedRaw[:])
	taskDelayedID := sha256.Sum256([]byte("task-delayed"))
	taskDelayedHex := hex.EncodeToString(taskDelayedID[:])

	attempts.Set(taskDelayedHex, attempt.Attempt{SessionID: sessDelayedHex, TaskID: taskDelayedHex, Worker: workerASROp.Address(), Status: attempt.Pending})
	panels.Set(taskDelayedHex, chaincli.AnchorPanel{
		AuditMode: chaincli.AnchorAuditModePanel,
		Round:     1,
		Rounds: []chaincli.AnchorPanelRound{{
			Round:            1,
			AssignmentHeight: 130,
			Members:          []string{verifierV1Op.Address(), verifierV2Op.Address(), verifierV3Op.Address()},
		}},
	})

	// Order arrives on Nexus BEFORE gateway finishes PUT /v1/cas/audio-in/<delayedHex>:
	delayedInput := []byte(`{"audio_sha256":"` + delayedHex + `","language":"en","task":"translate","temperature_milli":0}`)
	if err := checker.CheckOrderInputFor(ctx, asrOrder, delayedInput, sessDelayedHex, taskDelayedHex); err != nil {
		t.Fatalf("CheckOrderInputFor(delayed mirror audio-in before PUT): %v", err)
	}
	if code, _ := getWithCASAuth("/v1/cas/audio-in/"+delayedHex, lorastore.AssetKindAudioIn, delayedSHA, taskDelayedID, dispatch.CASRoleWinnerWorker, workerASRSvcPriv, ""); code != http.StatusNotFound {
		t.Fatalf("GET before delayed PUT returned %d, want 404 Not Found", code)
	}

	// Gateway mirrors PUT /v1/cas/audio-in/<delayedHex> WITHOUT any task header:
	putTVP1WithoutTask("/v1/cas/audio-in/"+delayedHex, envDelayed)

	// Immediately accessible to WinnerWorker and PanelVerifier, and 403 to outsiders!
	if code, got := getWithCASAuth("/v1/cas/audio-in/"+delayedHex, lorastore.AssetKindAudioIn, delayedSHA, taskDelayedID, dispatch.CASRoleWinnerWorker, workerASRSvcPriv, ""); code != http.StatusOK || !bytes.Equal(got, envDelayed) {
		t.Fatalf("delayed-mirror WinnerWorker GET returned %d", code)
	}
	if code, got := getWithCASAuth("/v1/cas/audio-in/"+delayedHex, lorastore.AssetKindAudioIn, delayedSHA, taskDelayedID, dispatch.CASRolePanelVerifier, verifierV1SvcPriv, ""); code != http.StatusOK || !bytes.Equal(got, envDelayed) {
		t.Fatalf("delayed-mirror PanelVerifier GET returned %d", code)
	}
	if code, _ := getWithCASAuth("/v1/cas/audio-in/"+delayedHex, lorastore.AssetKindAudioIn, delayedSHA, taskDelayedID, dispatch.CASRoleWinnerWorker, outsiderSvcPriv, ""); code != http.StatusForbidden {
		t.Fatalf("delayed-mirror outsider GET returned %d, want 403 Forbidden", code)
	}

	// GC sweep past OrphanTTL MUST NOT delete voiceSHA_A, audioSHA_A, or delayedHex while their tasks remain open on chain!
	gcTasks := fakeLoraTasks{
		height: 500,
		tasks: map[string]chaincli.OnChainTask{
			taskVoiceHex:   {},
			taskVoiceBHex:  {},
			taskAudioHex:   {},
			taskDelayedHex: {},
		},
	}
	collector := newLoraCollector(st, gcTasks, config.LoraStoreConfig{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	collector.now = func() time.Time { return time.Now().Add(config.DefaultLoraOrphanTTL + 2*time.Hour) }
	if deleted := collector.sweep(ctx); deleted != 0 {
		t.Fatalf("loraCollector deleted %d active MediaCAS assets referenced by open speech/ASR tasks", deleted)
	}

	// Verify pending ref without uploaded blob is pruned once >24h old and absent on chain.
	neverUploadedHex := strings.Repeat("7e", 32)
	neverUploadedInput := []byte(`{"audio_sha256":"` + neverUploadedHex + `","language":"zh","task":"transcribe","temperature_milli":0}`)
	if err := checker.CheckOrderInputFor(ctx, asrOrder, neverUploadedInput, sessAudioHex, strings.Repeat("9a", 32)); err != nil {
		t.Fatalf("CheckOrderInputFor(never-uploaded pending ref): %v", err)
	}
	if pending, err := st.PendingRefSHAs(); err != nil || !containsStr(pending, neverUploadedHex) {
		t.Fatalf("expected %s in PendingRefSHAs, got %v %v", neverUploadedHex, pending, err)
	}
	collector.now = func() time.Time { return time.Now().Add(26 * time.Hour) }
	collector.sweep(ctx)
	if pending, err := st.PendingRefSHAs(); err != nil || containsStr(pending, neverUploadedHex) {
		t.Fatalf("expected expired pending ref %s pruned by sweep, got %v %v", neverUploadedHex, pending, err)
	}
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
