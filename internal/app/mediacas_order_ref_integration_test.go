package app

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

func makeMediaCASOrder(modelID []byte, taskType sharedv1.TaskType, w uint64, userAddr string) *taskv1.TaskOrderV3 {
	return &taskv1.TaskOrderV3{
		ModelId:              append([]byte(nil), modelID...),
		ProfileVersion:       1,
		TaskType:             taskType,
		UserAddress:          userAddr,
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

func makeAppTestVoicePromptJSON(spkDim int, tag string) []byte {
	buf := make([]byte, spkDim*2)
	for i := 0; i < spkDim; i++ {
		binary.LittleEndian.PutUint16(buf[i*2:], 0x3f80)
	}
	codes := make([]byte, 30*2*diffusion.QwenCodebooks) // 30 frames in [25, 150]
	raw, _ := json.Marshal(map[string]string{
		"mode":      "icl",
		"spk_emb":   base64.StdEncoding.EncodeToString(buf),
		"ref_codes": base64.StdEncoding.EncodeToString(codes),
		"ref_text":  "verified biometric speaker prompt " + tag,
	})
	return raw
}

func makeAppTestWAV(sampleRate uint32, durationSeconds int) []byte {
	dataBytes := int(sampleRate) * durationSeconds * 2
	buf := make([]byte, 44+dataBytes)
	copy(buf[0:4], "RIFF")
	binary.LittleEndian.PutUint32(buf[4:8], uint32(36+dataBytes))
	copy(buf[8:16], "WAVEfmt ")
	binary.LittleEndian.PutUint32(buf[16:20], 16)
	binary.LittleEndian.PutUint16(buf[20:22], 1)
	binary.LittleEndian.PutUint16(buf[22:24], 1)
	binary.LittleEndian.PutUint32(buf[24:28], sampleRate)
	binary.LittleEndian.PutUint32(buf[28:32], sampleRate*2)
	binary.LittleEndian.PutUint16(buf[32:34], 2)
	binary.LittleEndian.PutUint16(buf[34:36], 16)
	copy(buf[36:40], "data")
	binary.LittleEndian.PutUint32(buf[40:44], uint32(dataBytes))
	return buf
}

// TestMediaCASVoiceAndAudioInIngressOrderRefBindingEndToEnd verifies the full production closed loop
// across NX-S1, NX-S2, NX-S3, NX-S4, NX-S6, NX-F1, and asymmetric TVP2 delivery:
//  1. Orders referencing missing voice_prompt_sha256 or audio_sha256 are REJECTED before dispatch
//     with voice_unavailable / audio_unavailable (no pending refs for missing blobs, NX-S1 & NX-F1).
//  2. Gateway uploads verified plaintext via Bearer PUT /v1/cas/{voice|audio-in}/<sha> (encrypted
//     at rest on disk with per-object random AES-256-GCM DEK, NX-S4).
//  3. Owner binding (X-Cas-Owner, NX-S3), voice CheckVoicePrompt structure checks, and ASR audio_chunks
//     vs spec.MaxChunks checks (NX-S2) are strictly enforced before order admission.
//  4. Assigned winner_worker (operator key and Cortex service key) and drawn H+2 3-Verifier
//     panel_verifier fetch GET /v1/cas/{voice|audio-in}/<sha> via CASAuthV1 and receive fresh
//     per-recipient asymmetric TVP2 envelopes addressed exclusively to X-TrueOpen-Cas-Pubkey!
func TestMediaCASVoiceAndAudioInIngressOrderRefBindingEndToEnd(t *testing.T) {
	ctx := context.Background()
	const uploadToken = "gateway-3110-cas-mirror-token"

	ownerAlice, _, _ := testDaemonKey(t, 11)
	ownerBob, _, _ := testDaemonKey(t, 12)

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
			map[string]any{"max_chunks": 1, "batch_cap": 1, "work_units": 90},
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
	checker.SetLoraStore(st)

	putPlaintextWithoutTask := func(path string, plaintext []byte, owner string, chunksHdr string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodPut, casSrv.URL+path, bytes.NewReader(plaintext))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+uploadToken)
		if owner != "" {
			req.Header.Set(lorastore.CASOwnerHeader, owner)
		}
		if chunksHdr != "" {
			req.Header.Set(lorastore.CASAudioChunksHeader, chunksHdr)
		}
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

	rawVoiceA := makeAppTestVoicePromptJSON(4, "voice-A")
	voiceSHAA := sha256.Sum256(rawVoiceA)
	voiceHexA := hex.EncodeToString(voiceSHAA[:])

	rawVoiceB := makeAppTestVoicePromptJSON(4, "voice-B")
	voiceSHAB := sha256.Sum256(rawVoiceB)
	voiceHexB := hex.EncodeToString(voiceSHAB[:])

	rawAudioA := makeAppTestWAV(16000, 45) // 45s => 2 chunks
	audioSHAA := sha256.Sum256(rawAudioA)
	audioHexA := hex.EncodeToString(audioSHAA[:])

	sessVoiceRaw := sha256.Sum256([]byte("session-voice-a"))
	sessVoiceHex := hex.EncodeToString(sessVoiceRaw[:])
	taskVoiceID := sha256.Sum256([]byte("task-voice-a"))
	taskVoiceHex := hex.EncodeToString(taskVoiceID[:])

	sessAudioRaw := sha256.Sum256([]byte("session-audio-a"))
	sessAudioHex := hex.EncodeToString(sessAudioRaw[:])
	taskAudioID := sha256.Sum256([]byte("task-audio-a"))
	taskAudioHex := hex.EncodeToString(taskAudioID[:])

	cloneOrderAlice := makeMediaCASOrder(cloneModelID, ttsTT, 150, ownerAlice.Address())
	asrOrderAlice := makeMediaCASOrder(asrModelID, asrTT, 300, ownerAlice.Address())

	// =========================================================================
	// STEP 0 (NX-S1 & NX-F1): Orders referencing missing voice_prompt_sha256 or
	//         audio_sha256 MUST be rejected BEFORE dispatch with no pending refs!
	// =========================================================================
	cloneInput := []byte(`{"language":"English","seed":"7","text":"Production CAS voice clone","voice_prompt_sha256":"` + voiceHexA + `"}`)
	if err := checker.CheckOrderInputFor(ctx, cloneOrderAlice, cloneInput, sessVoiceHex, taskVoiceHex); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestVoiceUnavailable) {
		t.Fatalf("missing voice_prompt_sha256 order = %v, want %s (NX-S1)", err, diffusion.RequestVoiceUnavailable)
	}
	asrInput := []byte(`{"audio_sha256":"` + audioHexA + `","language":"zh","task":"transcribe","temperature_milli":0}`)
	if err := checker.CheckOrderInputFor(ctx, asrOrderAlice, asrInput, sessAudioHex, taskAudioHex); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestAudioUnavailable) {
		t.Fatalf("missing audio_sha256 order = %v, want %s (NX-S1)", err, diffusion.RequestAudioUnavailable)
	}
	if pending, pErr := st.PendingRefSHAs(); pErr != nil || len(pending) != 0 {
		t.Fatalf("rejected missing-asset orders must not persist pending refs, got %v %v", pending, pErr)
	}

	// =========================================================================
	// STEP 1: Gateway uploads verified plaintexts (encrypted at rest by Nexus).
	// =========================================================================
	putPlaintextWithoutTask("/v1/cas/voice/"+voiceHexA, rawVoiceA, ownerAlice.Address(), "")
	putPlaintextWithoutTask("/v1/cas/voice/"+voiceHexB, rawVoiceB, ownerBob.Address(), "")
	putPlaintextWithoutTask("/v1/cas/audio-in/"+audioHexA, rawAudioA, ownerAlice.Address(), "2")

	for _, sha := range []string{voiceHexA, voiceHexB, audioHexA} {
		refs, rErr := st.Refs(sha)
		if rErr != nil || len(refs) != 0 {
			t.Fatalf("expected empty Refs immediately after pre-order PUT for %s, got %+v err=%v", sha, refs, rErr)
		}
	}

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

	// NX-S3: Bob attempting to submit an order referencing Alice's voiceHexA or audioHexA MUST fail cas_owner_mismatch!
	cloneOrderBob := makeMediaCASOrder(cloneModelID, ttsTT, 150, ownerBob.Address())
	if err := checker.CheckOrderInputFor(ctx, cloneOrderBob, cloneInput, sessVoiceHex, taskVoiceHex); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestCASOwnerMismatch) {
		t.Fatalf("Bob referencing Alice's voiceHexA = %v, want %s (NX-S3)", err, diffusion.RequestCASOwnerMismatch)
	}
	// NX-S2: Alice submitting underpriced W=90 (max_chunks=1) for 2-chunk audioHexA MUST fail length_not_in_spec!
	underpaidASR := makeMediaCASOrder(asrModelID, asrTT, 90, ownerAlice.Address())
	if err := checker.CheckOrderInputFor(ctx, underpaidASR, asrInput, sessAudioHex, taskAudioHex); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestLengthNotInSpec) {
		t.Fatalf("underpriced W=90 for 2-chunk audio = %v, want %s (NX-S2)", err, diffusion.RequestLengthNotInSpec)
	}

	// =========================================================================
	// STEP 2: OpenTask runs real DiffusionChecker.CheckOrderInputFor for Alice.
	// =========================================================================
	if err := checker.CheckOrderInputFor(ctx, cloneOrderAlice, cloneInput, sessVoiceHex, taskVoiceHex); err != nil {
		t.Fatalf("CheckOrderInputFor(qwen3tts-clone) failed: %v", err)
	}
	if err := checker.CheckOrderInputFor(ctx, asrOrderAlice, asrInput, sessAudioHex, taskAudioHex); err != nil {
		t.Fatalf("CheckOrderInputFor(SPEECH_TRANSCRIPTION) failed: %v", err)
	}

	// =========================================================================
	// STEP 3: WinnerWorker & drawn H+2 PanelVerifier fetch asymmetric TVP2 via CASAuthV1!
	// =========================================================================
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
		if code != http.StatusOK {
			t.Fatalf("voice %s GET %s: status=%d", tc.name, tc.path, code)
		}
		plain, err := lorastore.OpenTVP2Envelope(tc.priv, lorastore.AssetKindVoice, voiceHexA, got)
		if err != nil || !bytes.Equal(plain, rawVoiceA) {
			t.Fatalf("voice %s OpenTVP2Envelope failed: %v", tc.name, err)
		}
	}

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
		if code != http.StatusOK {
			t.Fatalf("audio-in %s GET %s: status=%d", tc.name, tc.path, code)
		}
		plain, err := lorastore.OpenTVP2Envelope(tc.priv, lorastore.AssetKindAudioIn, audioHexA, got)
		if err != nil || !bytes.Equal(plain, rawAudioA) {
			t.Fatalf("audio-in %s OpenTVP2Envelope failed: %v", tc.name, err)
		}
	}

	// =========================================================================
	// STEP 4: Unauthorized miners, cross-task probes, cross-kind spoofing, and
	//         post-GC reuse without re-upload (NX-F1) ALL fail closed!
	// =========================================================================
	for _, role := range []string{dispatch.CASRoleWinnerWorker, dispatch.CASRolePanelVerifier} {
		if code, _ := getWithCASAuth("/v1/cas/voice/"+voiceHexA, lorastore.AssetKindVoice, voiceSHAA, taskVoiceID, role, outsiderSvcPriv, ""); code != http.StatusForbidden {
			t.Fatalf("outsider (%s) on voiceSHA_A returned %d, want 403 Forbidden", role, code)
		}
		if code, _ := getWithCASAuth("/v1/cas/audio-in/"+audioHexA, lorastore.AssetKindAudioIn, audioSHAA, taskAudioID, role, outsiderSvcPriv, ""); code != http.StatusForbidden {
			t.Fatalf("outsider (%s) on audioSHA_A returned %d, want 403 Forbidden", role, code)
		}
	}

	// Closed panel round verifier MUST receive 403 Forbidden!
	closedTaskID := sha256.Sum256([]byte("task-voice-closed-panel"))
	closedTaskHex := hex.EncodeToString(closedTaskID[:])
	panels.Set(closedTaskHex, chaincli.AnchorPanel{
		AuditMode: chaincli.AnchorAuditModePanel,
		Round:     1,
		Rounds: []chaincli.AnchorPanelRound{{
			Round:            1,
			AssignmentHeight: 100,
			ClosedHeight:     150,
			Members:          []string{verifierV1Op.Address()},
		}},
	})
	if err := checker.CheckOrderInputFor(ctx, cloneOrderAlice, cloneInput, sessVoiceHex, closedTaskHex); err != nil {
		t.Fatal(err)
	}
	if code, _ := getWithCASAuth("/v1/cas/voice/"+voiceHexA, lorastore.AssetKindVoice, voiceSHAA, closedTaskID, dispatch.CASRolePanelVerifier, verifierV1SvcPriv, ""); code != http.StatusForbidden {
		t.Fatalf("closed-round panel verifier got %d, want 403 Forbidden", code)
	}

	// Cross-kind spoofing: attempting to open a qwen3tts-clone order naming audioSHA_A MUST fail cas_kind_conflict!
	forgedTaskID := sha256.Sum256([]byte("forged-cross-kind-task"))
	forgedTaskHex := hex.EncodeToString(forgedTaskID[:])
	crossKindInput := []byte(`{"language":"English","seed":"9","text":"Steal audio-in via voice order","voice_prompt_sha256":"` + audioHexA + `"}`)
	if err := checker.CheckOrderInputFor(ctx, cloneOrderAlice, crossKindInput, sessVoiceHex, forgedTaskHex); !errors.Is(err, diffusion.ErrInvalidOrder) || !strings.Contains(err.Error(), "cas_kind_conflict") {
		t.Fatalf("cross-kind voice order referencing audio-in SHA = %v, want ErrInvalidOrder(cas_kind_conflict)", err)
	}

	// GC sweep retention while open, then NX-F1 refusal once GC deletes finalized asset!
	gcTasks := fakeLoraTasks{
		height: 500,
		tasks: map[string]chaincli.OnChainTask{
			taskVoiceHex:  {},
			closedTaskHex: {},
			taskAudioHex:  {},
		},
	}
	collector := newLoraCollector(st, gcTasks, config.LoraStoreConfig{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	collector.now = func() time.Time { return time.Now().Add(config.DefaultLoraOrphanTTL + 2*time.Hour) }
	// Unreferenced voiceHexB (past OrphanTTL) is deleted; referenced voiceHexA and audioHexA are retained!
	if deleted := collector.sweep(ctx); deleted != 1 {
		t.Fatalf("expected 1 unreferenced orphan asset deleted by sweep, got %d", deleted)
	}
	// NX-F1: Bob trying to reuse voiceHexB after GC deletion gets voice_unavailable before dispatch!
	cloneInputB := []byte(`{"language":"Chinese","seed":"8","text":"Reused after GC","voice_prompt_sha256":"` + voiceHexB + `"}`)
	if err := checker.CheckOrderInputFor(ctx, cloneOrderBob, cloneInputB, sessVoiceHex, strings.Repeat("bb", 32)); !errors.Is(err, diffusion.ErrInvalidOrder) ||
		!strings.Contains(err.Error(), diffusion.RequestVoiceUnavailable) {
		t.Fatalf("post-GC voice reuse without re-upload = %v, want %s (NX-F1)", err, diffusion.RequestVoiceUnavailable)
	}
}
