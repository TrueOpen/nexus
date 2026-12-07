package ingress

import (
	"connectrpc.com/connect"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/diffusion"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/taskdata"
)

type fakeDiffusionProfiles struct {
	profile chaincli.ProfileState
	err     error
}

func (f fakeDiffusionProfiles) QueryProfile(context.Context, string, uint32) (chaincli.ProfileState, error) {
	if f.err != nil {
		return chaincli.ProfileState{}, f.err
	}
	return f.profile, nil
}

type fakeDiffusionPanelParams struct {
	params chaincli.AnchorPanelParams
	err    error
}

func (f fakeDiffusionPanelParams) QueryAnchorPanelParams(context.Context) (chaincli.AnchorPanelParams, error) {
	if f.err != nil {
		return chaincli.AnchorPanelParams{}, f.err
	}
	return f.params, nil
}

type fakeDiffusionTimeouts struct {
	bucket chaincli.TimeoutBucketState
	err    error
}

func (f fakeDiffusionTimeouts) QueryTimeoutBucket(_ context.Context, bucketKey string, version, _ uint64) (chaincli.TimeoutBucketState, error) {
	if f.err != nil {
		return chaincli.TimeoutBucketState{}, f.err
	}
	if bucketKey != defaultTimeoutBucketKey {
		return chaincli.TimeoutBucketState{}, chaincli.ErrNotFound
	}
	b := f.bucket
	if b.Version == 0 {
		b.Version = version
	}
	return b, nil
}

type staticDiffusionFetcher struct {
	files map[string][]byte
}

func (f staticDiffusionFetcher) Fetch(_ context.Context, uri string, _ int64) ([]byte, error) {
	raw, ok := f.files[uri]
	if !ok {
		return nil, errors.New("uri not found: " + uri)
	}
	return append([]byte(nil), raw...), nil
}

func newTestDiffusionChecker(
	t *testing.T,
	kind string,
	specs []any,
	taskTypes []sharedv1.TaskType,
	panel chaincli.AnchorPanelParams,
	timeoutEntries []chaincli.TimeoutBucketEntry,
) (*DiffusionChecker, []byte) {
	t.Helper()
	entryDoc := map[string]any{
		"kind":           kind,
		"calls_per_step": 1,
		"specs":          specs,
	}
	if kind == diffusion.KindSpeech {
		entryDoc = map[string]any{
			"kind":  kind,
			"specs": specs,
			"speech": map[string]any{
				"input": "phonemes", "sample_rate": 24000, "channels": 1, "chunk_samples": 24000,
				"voices": []any{"af_heart", "bm_george"}, "alphabet": " ,.abdehklorstwəɛɔˈ",
			},
		}
	}
	checker, modelID, _ := newTestDiffusionCheckerEntry(t, entryDoc, taskTypes, panel, timeoutEntries)
	return checker, modelID
}

// newTestDiffusionCheckerEntry builds a checker whose profile registers entryDoc; it also returns
// the profile's registration hash.
func newTestDiffusionCheckerEntry(
	t *testing.T,
	entryDoc map[string]any,
	taskTypes []sharedv1.TaskType,
	panel chaincli.AnchorPanelParams,
	timeoutEntries []chaincli.TimeoutBucketEntry,
) (*DiffusionChecker, []byte, string) {
	t.Helper()
	modelID, err := hex.DecodeString("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a")
	if err != nil {
		t.Fatal(err)
	}
	const manifestURI = "https://registry.example/diffusion/manifest.json"
	const registryURI = "https://registry.example/diffusion/registry.json"

	envClass := map[string]any{"cuda": "12.8", "gpu": "rtx-pro-6000"}
	envClassIDBytes, err := diffusion.EnvClassID(envClass)
	if err != nil {
		t.Fatalf("EnvClassID: %v", err)
	}
	envClassID := hex.EncodeToString(envClassIDBytes[:])
	regModelIDBytes, err := diffusion.ModelID(envClassID, entryDoc)
	if err != nil {
		t.Fatalf("ModelID: %v", err)
	}
	regHash := hex.EncodeToString(regModelIDBytes[:])

	registryBytes, err := json.Marshal(map[string]any{
		"format":       diffusion.RegistryFormatV1,
		"env_class_id": envClassID,
		"env_class":    envClass,
		"models":       map[string]any{"diff-entry": entryDoc},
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
			"entry":           "diff-entry",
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
		RuntimeClass:                  diffusion.RuntimeClassV1,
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
		fakeDiffusionTimeouts{bucket: chaincli.TimeoutBucketState{Entries: timeoutEntries}},
		loader,
	), modelID, regHash
}

func makeDiffusionOrder(modelID []byte, taskType sharedv1.TaskType, w uint64) *taskv1.TaskOrderV3 {
	return &taskv1.TaskOrderV3{
		ModelId:              modelID,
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

func TestDiffusionCheckerPreDispatchValidation(t *testing.T) {
	validPanel := chaincli.AnchorPanelParams{
		PanelSize:                          3,
		PanelThreshold:                     2,
		VoteWindowBlocks:                   30,
		OpenWindowBlocks:                   1800,
		ProofWindowBlocks:                  1800,
		VerdictWindowBlocks:                7200,
		PublicationWindowBlocks:            100,
		LateWindowBlocks:                   600,
		CandidateWindowDelayBlocks:         10,
		HandraiseWindowBlocks:              20,
		AssignmentDelayBlocks:              15,
		TaskTerminalSummaryRetentionBlocks: 60480,
		GenerationMaxOutputTokens:          1000,
	}
	validBuckets := []chaincli.TimeoutBucketEntry{
		{MaxWorkUnits: 500, TimeoutBlocks: 60},
	}
	imageSpecs := []any{
		map[string]any{"width": 512, "height": 512, "steps": 20, "batch_cap": 1, "work_units": 20},
	}
	videoSpecs := []any{
		map[string]any{"width": 480, "height": 480, "frames": 16, "steps": 30, "batch_cap": 1, "work_units": 480},
	}

	imageChecker, modelID := newTestDiffusionChecker(
		t, "image", imageSpecs,
		[]sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION},
		validPanel, validBuckets,
	)
	videoChecker, videoModelID := newTestDiffusionChecker(
		t, "video", videoSpecs,
		[]sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION},
		validPanel, validBuckets,
	)

	t.Run("valid image order", func(t *testing.T) {
		isDiff, err := imageChecker.CheckHeader(context.Background(), makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 20))
		if err != nil || !isDiff {
			t.Fatalf("CheckHeader valid image = (%v, %v), want (true, nil)", isDiff, err)
		}
	})

	t.Run("valid video order", func(t *testing.T) {
		isDiff, err := videoChecker.CheckHeader(context.Background(), makeDiffusionOrder(videoModelID, sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION, 480))
		if err != nil || !isDiff {
			t.Fatalf("CheckHeader valid video = (%v, %v), want (true, nil)", isDiff, err)
		}
	})

	t.Run("unknown W rejected", func(t *testing.T) {
		_, err := imageChecker.CheckHeader(context.Background(), makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 99))
		if !errors.Is(err, diffusion.ErrInvalidOrder) {
			t.Fatalf("unknown W err = %v, want ErrInvalidOrder", err)
		}
	})

	t.Run("task_type mismatched with spec frames rejected", func(t *testing.T) {
		// Profile declares both types, but video spec has frames=16 which cannot satisfy IMAGE_GENERATION.
		mixedChecker, mid := newTestDiffusionChecker(
			t, "", videoSpecs,
			[]sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION},
			validPanel, validBuckets,
		)
		_, err := mixedChecker.CheckHeader(context.Background(), makeDiffusionOrder(mid, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 480))
		if !errors.Is(err, diffusion.ErrInvalidOrder) {
			t.Fatalf("frames/task_type mismatch err = %v, want ErrInvalidOrder", err)
		}
	})

	t.Run("non-zero decoding param rejected", func(t *testing.T) {
		order := makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 20)
		order.GenerationParams.DecodingParams.Seed = 7
		_, err := imageChecker.CheckHeader(context.Background(), order)
		if !errors.Is(err, diffusion.ErrInvalidOrder) {
			t.Fatalf("non-zero seed err = %v, want ErrInvalidOrder", err)
		}
	})

	t.Run("uncovered timeout bucket rejected", func(t *testing.T) {
		smallBucketChecker, mid := newTestDiffusionChecker(
			t, "image", imageSpecs,
			[]sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION},
			validPanel, []chaincli.TimeoutBucketEntry{{MaxWorkUnits: 10, TimeoutBlocks: 20}},
		)
		_, err := smallBucketChecker.CheckHeader(context.Background(), makeDiffusionOrder(mid, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 20))
		if !errors.Is(err, diffusion.ErrInvalidOrder) {
			t.Fatalf("uncovered timeout bucket err = %v, want ErrInvalidOrder", err)
		}
	})

	t.Run("disabled panel params rejected", func(t *testing.T) {
		disabledPanel := validPanel
		disabledPanel.PanelSize = 0
		badPanelChecker, mid := newTestDiffusionChecker(
			t, "image", imageSpecs,
			[]sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION},
			disabledPanel, validBuckets,
		)
		_, err := badPanelChecker.CheckHeader(context.Background(), makeDiffusionOrder(mid, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 20))
		if !errors.Is(err, diffusion.ErrInvalidOrder) {
			t.Fatalf("disabled panel params err = %v, want ErrInvalidOrder", err)
		}
	})

	t.Run("short task retention rejected", func(t *testing.T) {
		shortRetention := validPanel
		shortRetention.TaskTerminalSummaryRetentionBlocks = 10000 // below panel audit life (13837)
		shortChecker, mid := newTestDiffusionChecker(
			t, "image", imageSpecs,
			[]sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION},
			shortRetention, validBuckets,
		)
		_, err := shortChecker.CheckHeader(context.Background(), makeDiffusionOrder(mid, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 20))
		if !errors.Is(err, diffusion.ErrInvalidOrder) {
			t.Fatalf("short task retention err = %v, want ErrInvalidOrder", err)
		}
	})

	t.Run("strict 4-key input validation", func(t *testing.T) {
		if err := imageChecker.CheckInput([]byte(`{"prompt":"sunset","seed":"42","negative_prompt":"","guidance_milli":7500}`)); err != nil {
			t.Fatalf("valid input rejected: %v", err)
		}
		if err := imageChecker.CheckInput([]byte(`{"prompt":"sunset","seed":"42","negative_prompt":"","guidance_milli":7500,"extra":1}`)); err == nil {
			t.Fatal("extra key input must be rejected")
		}
	})
}

func TestUploadHeaderFromPBDiffusionValidation(t *testing.T) {
	hash32 := func(b byte) []byte {
		out := make([]byte, 32)
		for i := range out {
			out[i] = b
		}
		return out
	}
	hex32 := func(b byte) string {
		return "0x" + hex.EncodeToString(hash32(b))
	}
	baseHeader := func(kind nexusv1.TaskDataObjectKind) *nexusv1.UploadTaskResultObjectHeaderV1 {
		return &nexusv1.UploadTaskResultObjectHeaderV1{
			ObjectRef: &nexusv1.TaskDataObjectRefV1{
				TaskHash:    hex32(0x11),
				SessionId:   hex32(0x22),
				TaskId:      hex32(0x33),
				ObjectKind:  kind,
				ContentHash: hex32(0x44),
			},
			SizeBytes:   128,
			MediaType:   diffusion.MediaTypeImagePNG,
			RequestAuth: testAuthPB("UploadTaskResultObject", 1),
		}
	}
	sampleReceipt := &taskv1.InferReceiptV3{
		SchemaVersion:             nodecontract.InferReceiptSchemaVersionV3,
		ChainId:                   "trueopen-test",
		TaskId:                    hash32(0x33),
		TaskHash:                  hash32(0x11),
		WorkerOperatorAddress:     testPBCaller,
		ServiceAuthorizationNonce: 1,
		GenerationParamsDigest:    hash32(0x55),
		ExpiryHeight:              1200,
		OutputHash:                hash32(0x44),
		OutputSizeBytes:           128,
		OutputLeafCount:           1,
		GeneratedTokenCount:       20,
		DispatchTicketHash:        hash32(0x66),
		OutputKeyCommitment:       make([]byte, 32),
		WorkerTokenKeyCommitment:  make([]byte, 32),
		WorkerValueKeyCommitment:  make([]byte, 32),
		CiphertextOutputRoot:      make([]byte, 32),
		ServiceSignature:          make([]byte, 64),
		RequiredEvidenceCommitments: []*taskv1.EvidenceCommitmentV1{{
			EvidenceKind:       sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING,
			EvidenceHashOrRoot: hash32(0x77),
			EncodedSizeBytes:   4096,
		}},
	}

	t.Run("valid version-3 diffusion header parses cleanly", func(t *testing.T) {
		pb := baseHeader(nexusv1.TaskDataObjectKind_TASK_DATA_OBJECT_KIND_OUTPUT)
		pb.InferReceipt = sampleReceipt
		pb.OutputFilePath = [][]byte{hash32(0x88)}
		got, _, err := uploadHeaderFromPB(pb, "trueopen-test")
		if err != nil {
			t.Fatalf("uploadHeaderFromPB: %v", err)
		}
		if got.Receipt == nil || !taskdata.IsDiffusionReceipt(*got.Receipt) {
			t.Fatalf("expected diffusion receipt on UploadHeader")
		}
		if len(got.OutputFilePath) != 1 || got.OutputLeafCount != 1 {
			t.Fatalf("path=%d leafCount=%d, want 1 / 1", len(got.OutputFilePath), got.OutputLeafCount)
		}
		sub, err := diffusionReceiptSubmission(got.Key.SessionID, sampleReceipt, "trueopen-test")
		if err != nil || sub.TaskID != strings.Repeat("33", 32) {
			t.Fatalf("diffusionReceiptSubmission = (%+v, %v)", sub, err)
		}
	})

	t.Run("missing output_file_path rejected", func(t *testing.T) {
		pb := baseHeader(nexusv1.TaskDataObjectKind_TASK_DATA_OBJECT_KIND_OUTPUT)
		pb.InferReceipt = sampleReceipt
		if _, _, err := uploadHeaderFromPB(pb, "trueopen-test"); !errors.Is(err, taskdata.ErrMalformed) {
			t.Fatalf("missing output_file_path err = %v, want ErrMalformed", err)
		}
	})

	t.Run("infer_receipt on non-OUTPUT rejected", func(t *testing.T) {
		pb := baseHeader(nexusv1.TaskDataObjectKind_TASK_DATA_OBJECT_KIND_EVIDENCE_ARTIFACT)
		pb.ObjectRef.EvidenceProducerKind = nexusv1.EvidenceProducerKindV1_EVIDENCE_PRODUCER_KIND_V1_WORKER
		pb.ObjectRef.EvidenceKind = sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_VALUE_OPENING
		pb.InferReceipt = sampleReceipt
		pb.OutputFilePath = [][]byte{hash32(0x88)}
		if _, _, err := uploadHeaderFromPB(pb, "trueopen-test"); !errors.Is(err, taskdata.ErrMalformed) || !strings.Contains(err.Error(), "OUTPUT") {
			t.Fatalf("non-OUTPUT infer_receipt err = %v, want OUTPUT ErrMalformed", err)
		}
	})
}

// The timeout the chain finds for W (the first entry covering it, in table order) must cover what an
// honest Worker needs: W x 10 ms of generation, the GPU queue it may wait in and the upload, check and
// inclusion allowance. An entry that merely exists is not enough.
func TestDiffusionCheckerTimeoutCoversTheWork(t *testing.T) {
	panel := chaincli.AnchorPanelParams{
		PanelSize: 3, PanelThreshold: 2, VoteWindowBlocks: 30, OpenWindowBlocks: 1800, ProofWindowBlocks: 1800,
		VerdictWindowBlocks: 7200, PublicationWindowBlocks: 100, LateWindowBlocks: 600, CandidateWindowDelayBlocks: 10,
		HandraiseWindowBlocks: 20, AssignmentDelayBlocks: 15, TaskTerminalSummaryRetentionBlocks: 60480,
		GenerationMaxOutputTokens: 100000,
	}
	specs := []any{
		map[string]any{"width": 512, "height": 512, "steps": 20, "batch_cap": 1, "work_units": 20},
		map[string]any{"width": 1024, "height": 1024, "steps": 30, "batch_cap": 1, "work_units": 6000},
	}
	// 20 blocks for W <= 100, then 400 blocks; a later, longer entry covering W=20 must not count.
	buckets := []chaincli.TimeoutBucketEntry{{MaxWorkUnits: 100, TimeoutBlocks: 20}, {MaxWorkUnits: 10000, TimeoutBlocks: 400}}
	image := []sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION}
	check := func(timing DiffusionTiming, w uint64) error {
		checker, modelID := newTestDiffusionChecker(t, "image", specs, image, panel, buckets)
		_, err := checker.WithTiming(timing).CheckHeader(context.Background(),
			makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, w))
		return err
	}
	devnet := DiffusionTiming{BlockInterval: time.Second, Allowance: 10 * time.Second}
	if err := check(devnet, 20); err != nil {
		t.Fatalf("20 s for 0.2 s of work + 10 s: %v", err)
	}
	if err := check(devnet, 6000); err != nil {
		t.Fatalf("400 s for 60 s of work + 10 s: %v", err)
	}
	queued := devnet
	queued.QueueWait = 6 * time.Minute
	err := check(queued, 20)
	if err == nil || !strings.Contains(err.Error(), "honest Worker needs") {
		t.Fatalf("20 s for a 6 min GPU queue was accepted: %v", err)
	}
	if code := connect.CodeOf(mapDiffusionErr(err)); code != connect.CodeFailedPrecondition {
		t.Fatalf("a too-short timeout maps to %v, want FailedPrecondition", code)
	}
	if err := check(queued, 6000); err == nil {
		t.Fatal("400 s for 60 s of work + 6 min queue + 10 s was accepted")
	}
	if err := check(DiffusionTiming{}, 6000); err != nil {
		t.Fatalf("without a block interval only coverage is checked: %v", err)
	}
	if got := (DiffusionTiming{QueueWait: time.Minute, Allowance: time.Second}).Need(math.MaxUint64); got != math.MaxInt64 {
		t.Fatalf("Need saturates: %v", got)
	}
}

// ingress.diffusion_timeout.work_factor scales the registered generation time W x 10 ms, so the
// estimate grows with W and not only by a constant (regression 2026-12-08: a Wan 720p order,
// W = 74000 or 12.3 min registered, took about 27 min on a shared devnet GPU).
func TestDiffusionCheckerWorkFactorScalesWithW(t *testing.T) {
	panel := chaincli.AnchorPanelParams{
		PanelSize: 3, PanelThreshold: 2, VoteWindowBlocks: 30, OpenWindowBlocks: 1800, ProofWindowBlocks: 1800,
		VerdictWindowBlocks: 7200, PublicationWindowBlocks: 100, LateWindowBlocks: 600, CandidateWindowDelayBlocks: 10,
		HandraiseWindowBlocks: 20, AssignmentDelayBlocks: 15, TaskTerminalSummaryRetentionBlocks: 60480,
		GenerationMaxOutputTokens: 100000,
	}
	specs := []any{
		map[string]any{"width": 512, "height": 512, "steps": 20, "batch_cap": 1, "work_units": 28},
		map[string]any{"width": 1280, "height": 704, "steps": 30, "batch_cap": 1, "work_units": 74000},
	}
	video := []sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION}
	check := func(timing DiffusionTiming, buckets []chaincli.TimeoutBucketEntry, w uint64) error {
		checker, modelID := newTestDiffusionChecker(t, "image", specs, video, panel, buckets)
		_, err := checker.WithTiming(timing).CheckHeader(context.Background(),
			makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, w))
		return err
	}

	// The estimate itself: W x 10 ms x factor + queue + allowance.
	devnet := DiffusionTiming{BlockInterval: 800 * time.Millisecond, Allowance: 10 * time.Second, QueueWait: 30 * time.Minute, WorkFactor: 3}
	if got, want := devnet.Need(74000), 3*740*time.Second+30*time.Minute+10*time.Second; got != want {
		t.Fatalf("Need(74000) = %v, want %v", got, want)
	}
	if got, want := devnet.Need(28), 840*time.Millisecond+30*time.Minute+10*time.Second; got != want {
		t.Fatalf("Need(28) = %v, want %v", got, want)
	}
	one := devnet
	one.WorkFactor = 0
	if got, want := one.Need(74000), 740*time.Second+30*time.Minute+10*time.Second; got != want {
		t.Fatalf("factor 0 counts as 1: Need(74000) = %v, want %v", got, want)
	}
	if got := (DiffusionTiming{WorkFactor: 100}).Need(math.MaxUint64); got != math.MaxInt64 {
		t.Fatalf("Need saturates with a factor: %v", got)
	}

	// Devnet: one bucket entry of 100000 blocks for every W, 0.8 s blocks (22.2 h): factor 3 and a
	// 30 min queue pass for the smallest speech W and for Wan 720p.
	devnetBucket := []chaincli.TimeoutBucketEntry{{MaxWorkUnits: math.MaxUint64, TimeoutBlocks: 100000}}
	for _, w := range []uint64{28, 74000} {
		if err := check(devnet, devnetBucket, w); err != nil {
			t.Fatalf("devnet bucket, W=%d: %v", w, err)
		}
	}

	// A bucket of 1500 blocks (20 min at 0.8 s): enough for 720p at the registered time (12.3 min +
	// 10 s), not at three times it (37 min); a small W passes either way.
	tight := []chaincli.TimeoutBucketEntry{{MaxWorkUnits: math.MaxUint64, TimeoutBlocks: 1500}}
	registered := DiffusionTiming{BlockInterval: 800 * time.Millisecond, Allowance: 10 * time.Second, WorkFactor: 1}
	if err := check(registered, tight, 74000); err != nil {
		t.Fatalf("factor 1, 720p in 20 min: %v", err)
	}
	slow := registered
	slow.WorkFactor = 3
	err := check(slow, tight, 74000)
	if err == nil || !strings.Contains(err.Error(), "work factor 3") {
		t.Fatalf("factor 3, 720p in 20 min was accepted: %v", err)
	}
	if code := connect.CodeOf(mapDiffusionErr(err)); code != connect.CodeFailedPrecondition {
		t.Fatalf("a too-short timeout maps to %v, want FailedPrecondition", code)
	}
	if err := check(slow, tight, 28); err != nil {
		t.Fatalf("factor 3, W=28 in 20 min: %v", err)
	}
}
