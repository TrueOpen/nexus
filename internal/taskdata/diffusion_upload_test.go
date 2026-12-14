package taskdata

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/diffusion"
	"github.com/TrueOpen/nexus/internal/nodecontract"
)

type fakeAnchorPanels struct {
	panel chaincli.AnchorPanel
	err   error
}

func (f *fakeAnchorPanels) QueryAnchorPanel(context.Context, string) (chaincli.AnchorPanel, error) {
	if f.err != nil {
		return chaincli.AnchorPanel{}, f.err
	}
	return f.panel, nil
}

type fakeTaskBudgets struct {
	budget chaincli.TaskBudgetState
	err    error
}

func (f *fakeTaskBudgets) QueryTaskBudget(context.Context, string) (chaincli.TaskBudgetState, error) {
	if f.err != nil {
		return chaincli.TaskBudgetState{}, f.err
	}
	return f.budget, nil
}

type fakeAttemptSource struct {
	byTask map[string]attempt.Attempt
}

func (f *fakeAttemptSource) Current(taskID string) (attempt.Attempt, bool) {
	a, ok := f.byTask[taskID]
	return a, ok
}

type staticManifestFetcher struct {
	files map[string][]byte
}

func (f staticManifestFetcher) Fetch(_ context.Context, uri string, _ int64) ([]byte, error) {
	raw, ok := f.files[uri]
	if !ok {
		return nil, errors.New("uri not found: " + uri)
	}
	return append([]byte(nil), raw...), nil
}

func buildTestDiffusionRegistryAndManifest(t *testing.T, manifestURI, registryURI string) (manifestBytes, registryBytes []byte, manifestHash, registrationHash string) {
	t.Helper()
	envClass := map[string]any{
		"cuda":  "12.8",
		"gpu":   "rtx-pro-6000",
		"torch": "2.6.0",
	}
	envClassIDBytes, err := diffusion.EnvClassID(envClass)
	if err != nil {
		t.Fatalf("EnvClassID: %v", err)
	}
	envClassID := hex.EncodeToString(envClassIDBytes[:])

	entryDoc := map[string]any{
		"kind":           "image",
		"calls_per_step": 1,
		"specs": []any{
			map[string]any{
				"width":      512,
				"height":     512,
				"steps":      20,
				"batch_cap":  1,
				"work_units": 20,
			},
		},
	}
	modelIDBytes, err := diffusion.ModelID(envClassID, entryDoc)
	if err != nil {
		t.Fatalf("ModelID: %v", err)
	}
	registrationHash = hex.EncodeToString(modelIDBytes[:])

	registryDoc := map[string]any{
		"format":       diffusion.RegistryFormatV1,
		"env_class_id": envClassID,
		"env_class":    envClass,
		"models": map[string]any{
			"flux-test": entryDoc,
		},
	}
	registryBytes, err = json.Marshal(registryDoc)
	if err != nil {
		t.Fatalf("marshal registry: %v", err)
	}
	regSHA := sha256.Sum256(registryBytes)

	manifestDoc := map[string]any{
		"manifest_version": 1,
		"ivc_registry": map[string]any{
			"registry_uri":    registryURI,
			"registry_sha256": "0x" + hex.EncodeToString(regSHA[:]),
			"entry":           "flux-test",
			"model_id":        "0x" + registrationHash,
			"env_class_id":    envClassID,
		},
	}
	manifestBytes, err = json.Marshal(manifestDoc)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	manDigest := diffusion.ManifestDigest(manifestBytes)
	manifestHash = hex.EncodeToString(manDigest[:])
	return manifestBytes, registryBytes, manifestHash, registrationHash
}

type diffusionTestEnv struct {
	fx        *authorizerFixture
	store     *Store
	service   *Service
	attempts  *fakeAttemptSource
	panels    *fakeAnchorPanels
	budgets   *fakeTaskBudgets
	localMeta LocalTaskMeta
	hasLocal  bool
	nonce     byte
}

func newDiffusionTestEnv(t *testing.T) *diffusionTestEnv {
	t.Helper()
	fx := newAuthorizerFixture(t)
	const manifestURI = "https://registry.example/diffusion/manifest.json"
	const registryURI = "https://registry.example/diffusion/registry.json"
	manifestBytes, registryBytes, manifestHash, regHash := buildTestDiffusionRegistryAndManifest(t, manifestURI, registryURI)

	loader := diffusion.NewLoader(staticManifestFetcher{
		files: map[string][]byte{
			manifestURI: manifestBytes,
			registryURI: registryBytes,
		},
	})

	paramsDigest := hashV1(DomainTaskGenerationParamsV1, []byte(`{"max_output_tokens":20}`))
	fx.authority.profile = chaincli.ProfileState{
		ModelID:                       finalizeModelID,
		ProfileVersion:                3,
		Status:                        "ACTIVE",
		RuntimeClass:                  diffusion.RuntimeClassV1,
		ManifestURI:                   manifestURI,
		ManifestHash:                  manifestHash,
		TaskTypes:                     []sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION},
		AnchorCommitmentSchemaVersion: diffusion.CommitmentSchemaVersionV3,
		AnchorMaxEncodedSizeBytes:     1 << 20,
		AnchorRegistrationHash:        regHash,
	}
	fx.authority.task.Assignment.ModelID = finalizeModelID
	fx.authority.task.Assignment.ProfileVersion = 3
	fx.authority.task.Assignment.TaskType = sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION
	fx.authority.task.Assignment.AcceptedTaskHash = testTaskHash
	fx.authority.task.Assignment.GenerationParamsDigest = hex.EncodeToString(paramsDigest[:])

	attempts := &fakeAttemptSource{byTask: map[string]attempt.Attempt{}}
	panels := &fakeAnchorPanels{}
	budgets := &fakeTaskBudgets{
		budget: chaincli.TaskBudgetState{
			TaskID:          testTaskID,
			MaxOutputTokens: 20,
		},
	}

	env := &diffusionTestEnv{
		fx:       fx,
		attempts: attempts,
		panels:   panels,
		budgets:  budgets,
	}

	cfg := fx.authorizer.cfg
	cfg.Attempts = attempts
	cfg.AnchorPanels = panels
	cfg.TaskBudgets = budgets
	cfg.DiffusionLoader = loader
	cfg.LocalTaskMeta = func(sessionID, taskID string) (LocalTaskMeta, bool) {
		if env.hasLocal && sessionID == testSessionID && taskID == testTaskID {
			return env.localMeta, true
		}
		return LocalTaskMeta{}, false
	}

	authorizer, err := NewAuthorizer(cfg, fx.backend, fx.authority, fx.service)
	if err != nil {
		t.Fatalf("new authorizer: %v", err)
	}
	fx.authorizer = authorizer

	store, err := NewStore(slog.New(slog.NewTextHandler(io.Discard, nil)), t.TempDir(), fx.backend, Config{
		InlineMaxBytes:             1024,
		ChunkSizeBytes:             64 * 1024,
		MaxRangeBytes:              1024 * 1024,
		MaxBlobBytes:               16 * 1024 * 1024,
		SpoolReservationBytes:      32 * 1024 * 1024,
		DiskAcceptWatermarkPercent: 95,
	})
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	service, err := NewService(store, authorizer)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	env.store = store
	env.service = service
	return env
}

func buildDiffusionTree(t *testing.T, payload []byte, steps int) (root [32]byte, path [][]byte, leafCount uint64) {
	t.Helper()
	fileHash := sha256.Sum256(payload)
	fileLeaf, err := diffusion.FileLeafHash(testTaskID, fileHash)
	if err != nil {
		t.Fatalf("FileLeafHash: %v", err)
	}
	// With calls_per_step=1, total leaves n = steps*1 + steps + 2, and the file leaf is at index n-1.
	totalLeaves := steps*2 + 2
	leaves := make([][32]byte, 0, totalLeaves)
	for i := 0; i < totalLeaves-1; i++ {
		var leaf [32]byte
		leaf[0] = byte(i + 1)
		leaves = append(leaves, sha256.Sum256(append([]byte{0x00}, leaf[:]...)))
	}
	leaves = append(leaves, fileLeaf)
	root, path = computeRFC6962RootAndPath(leaves, totalLeaves-1)
	return root, path, uint64(len(leaves))
}

func computeRFC6962RootAndPath(leaves [][32]byte, target int) ([32]byte, [][]byte) {
	if len(leaves) == 1 {
		return leaves[0], nil
	}
	k := 1
	for k<<1 < len(leaves) {
		k <<= 1
	}
	if target < k {
		leftRoot, leftPath := computeRFC6962RootAndPath(leaves[:k], target)
		rightRoot, _ := computeRFC6962RootAndPath(leaves[k:], 0)
		return hashRFC6962Node(leftRoot, rightRoot), append(leftPath, rightRoot[:])
	}
	leftRoot, _ := computeRFC6962RootAndPath(leaves[:k], 0)
	rightRoot, rightPath := computeRFC6962RootAndPath(leaves[k:], target-k)
	return hashRFC6962Node(leftRoot, rightRoot), append(rightPath, leftRoot[:])
}

func hashRFC6962Node(left, right [32]byte) [32]byte {
	var buf [1 + 64]byte
	buf[0] = 0x01
	copy(buf[1:33], left[:])
	copy(buf[33:65], right[:])
	return sha256.Sum256(buf[:])
}

func (e *diffusionTestEnv) signedDiffusionUpload(
	t *testing.T,
	payload []byte,
	mediaType string,
	ticketHash string,
	leafCount uint64,
	root [32]byte,
	path [][]byte,
) (RequestAuth, UploadHeader) {
	t.Helper()
	return e.signedDiffusionUploadCount(t, payload, mediaType, ticketHash, leafCount, root, path, 20)
}

// signedDiffusionUploadCount is signedDiffusionUpload with the receipt's generated_token_count given.
func (e *diffusionTestEnv) signedDiffusionUploadCount(
	t *testing.T,
	payload []byte,
	mediaType string,
	ticketHash string,
	leafCount uint64,
	root [32]byte,
	path [][]byte,
	count uint64,
) (RequestAuth, UploadHeader) {
	t.Helper()
	e.nonce++
	fileHash := sha256.Sum256(payload)
	key := ObjectKey{
		TaskHash:    testTaskHash,
		SessionID:   testSessionID,
		TaskID:      testTaskID,
		Kind:        ObjectKindOutput,
		ContentHash: hex.EncodeToString(fileHash[:]),
	}
	receipt := SignedInferReceipt{
		SchemaVersion:             nodecontract.InferReceiptSchemaVersionV3,
		ChainID:                   testChainID,
		TaskID:                    testTaskID,
		TaskHash:                  testTaskHash,
		WorkerOperatorAddress:     e.fx.worker.Address(),
		ServiceAuthorizationNonce: 1,
		GenerationParamsDigest:    e.fx.authority.task.Assignment.GenerationParamsDigest,
		ExpiryHeight:              1200,
		OutputHash:                hex.EncodeToString(fileHash[:]),
		OutputSizeBytes:           uint64(len(payload)),
		OutputLeafCount:           1,
		GeneratedTokenCount:       count,
		DispatchTicketHash:        ticketHash,
		OutputKeyCommitment:       diffusionZeroHash32Hex,
		WorkerTokenKeyCommitment:  diffusionZeroHash32Hex,
		WorkerValueKeyCommitment:  diffusionZeroHash32Hex,
		CiphertextOutputRoot:      diffusionZeroHash32Hex,
		ServiceSignature:          strings.Repeat("0", 128),
		EvidenceCommitments: []EvidenceCommitment{{
			Kind:             uint32(sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING),
			HashOrRoot:       hex.EncodeToString(root[:]),
			EncodedSizeBytes: 4096,
		}},
	}
	digest, err := receiptDigest(receipt)
	if err != nil {
		t.Fatalf("infer receipt digest: %v", err)
	}
	sig, err := e.fx.workerService.SignDigest(digest)
	if err != nil {
		t.Fatalf("sign infer receipt: %v", err)
	}
	receipt.ServiceSignature = hex.EncodeToString(sig)

	header := UploadHeader{
		Key:             key,
		SemanticHash:    key.ContentHash,
		SizeBytes:       uint64(len(payload)),
		MediaType:       mediaType,
		Receipt:         &receipt,
		OutputFilePath:  path,
		OutputLeafCount: 1,
	}
	bodyDigest, err := TaskDataUploadBodyDigest(key, header.SizeBytes, header.MediaType)
	if err != nil {
		t.Fatalf("upload body digest: %v", err)
	}
	req := e.fx.fixtureRequest(t, e.fx.worker, MethodUpload, key, bodyDigest[:], e.nonce, e.fx.authority.height+10)
	return req, header
}

func TestDiffusionPreRecordUploadHoldPromoteAndRetry(t *testing.T) {
	env := newDiffusionTestEnv(t)
	ctx := context.Background()

	// Chain does not know the task yet: pending local attempt must authorize the upload.
	env.fx.authority.taskErr = chaincli.ErrNotFound
	var ticketBytes [32]byte
	for i := range ticketBytes {
		ticketBytes[i] = 0xbb
	}
	ticketHash := hex.EncodeToString(ticketBytes[:])
	env.attempts.byTask[testTaskID] = attempt.Attempt{
		SessionID:  testSessionID,
		TaskID:     testTaskID,
		TaskHash:   testTaskHash,
		Worker:     env.fx.worker.Address(),
		TicketHash: ticketBytes,
		Status:     attempt.Pending,
	}
	env.hasLocal = true
	env.localMeta = LocalTaskMeta{
		ModelID:                finalizeModelID,
		ProfileVersion:         3,
		TaskType:               sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
		GenerationParamsDigest: env.fx.authority.task.Assignment.GenerationParamsDigest,
		MaxOutputTokens:        20,
	}

	payload := []byte("fake-png-bytes-for-diffusion-test")
	root, path, leafCount := buildDiffusionTree(t, payload, 20)
	req, header := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeImagePNG, ticketHash, leafCount, root, path)

	upload, err := env.service.BeginUpload(ctx, req, header)
	if err != nil {
		t.Fatalf("BeginUpload pre-record diffusion output: %v", err)
	}
	if err := upload.WriteChunk(payload); err != nil {
		t.Fatalf("WriteChunk: %v", err)
	}
	meta, confirm, idempotent, err := env.service.CommitDiffusionUpload(ctx, upload)
	if err != nil {
		t.Fatalf("CommitDiffusionUpload: %v", err)
	}
	if idempotent {
		t.Fatalf("first CommitDiffusionUpload reported idempotent=true")
	}
	if meta.State != StateStored {
		t.Fatalf("state after CommitDiffusionUpload = %s, want STORED", meta.State)
	}
	if confirm.RetentionUntilHeight != env.fx.authority.height+50 || len(confirm.Signature) == 0 {
		t.Fatalf("unexpected storage confirmation: %+v", confirm)
	}

	// Exact retry must return the same persisted confirmation without re-signing, even if height advances.
	env.fx.authority.height += 5
	reqRetry, headerRetry := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeImagePNG, ticketHash, leafCount, root, path)
	uploadRetry, err := env.service.BeginUpload(ctx, reqRetry, headerRetry)
	if err != nil {
		t.Fatalf("BeginUpload exact retry: %v", err)
	}
	if err := uploadRetry.WriteChunk(payload); err != nil {
		t.Fatalf("WriteChunk retry: %v", err)
	}
	_, confirmRetry, idempotentRetry, err := env.service.CommitDiffusionUpload(ctx, uploadRetry)
	if err != nil {
		t.Fatalf("CommitDiffusionUpload retry: %v", err)
	}
	if !idempotentRetry {
		t.Fatalf("exact retry reported idempotent=false")
	}
	if !reflect.DeepEqual(confirmRetry, confirm) {
		t.Fatalf("exact retry confirmation mismatch:\ngot  %+v\nwant %+v", confirmRetry, confirm)
	}

	// Chain admits task (record accepted), receipt NOT accepted yet: user fetch must stay blocked (ErrNotReady).
	env.fx.authority.taskErr = nil
	env.fx.authority.task.ReceiptAccepted = false
	env.nonce++
	fetchBody, err := TaskDataFetchBodyDigest(meta.Key, nil)
	if err != nil {
		t.Fatalf("fetch body digest: %v", err)
	}
	userFetchReq := env.fx.fixtureRequest(t, env.fx.user, MethodFetch, meta.Key, fetchBody[:], env.nonce, env.fx.authority.height+10)
	if _, _, _, err := env.service.OpenFetch(ctx, userFetchReq, nil); !errors.Is(err, ErrNotReady) {
		t.Fatalf("OpenFetch before chain receipt acceptance = %v, want ErrNotReady", err)
	}

	// Chain accepts the matching InferReceipt: OpenFetch promotes STORED -> READY and serves exact bytes.
	receiptHash, err := receiptDigest(*header.Receipt)
	if err != nil {
		t.Fatalf("receipt hash: %v", err)
	}

	// QueryTask says RECEIPT_ACCEPTED but, as on the real chain, carries no receipt hashes: the
	// Builder reads them with QueryInferReceipt. Unreadable: still not ready (retriable).
	env.fx.authority.task.ReceiptAccepted = true
	env.nonce++
	if _, _, _, err := env.service.OpenFetch(ctx, env.fx.fixtureRequest(t, env.fx.user, MethodFetch, meta.Key, fetchBody[:], env.nonce, env.fx.authority.height+10), nil); !errors.Is(err, ErrNotReady) {
		t.Fatalf("OpenFetch with an unreadable accepted receipt = %v, want ErrNotReady", err)
	}
	// An accepted receipt for other bytes is a conflict, and the OUTPUT is not promoted.
	otherOutput := sha256.Sum256([]byte("other output"))
	env.fx.authority.acceptedReceipt = &chaincli.AcceptedInferReceipt{OutputHash: otherOutput[:], InferReceiptHash: receiptHash[:]}
	env.nonce++
	if _, _, _, err := env.service.OpenFetch(ctx, env.fx.fixtureRequest(t, env.fx.user, MethodFetch, meta.Key, fetchBody[:], env.nonce, env.fx.authority.height+10), nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("OpenFetch with a different accepted output = %v, want ErrConflict", err)
	}
	// The matching accepted receipt promotes the OUTPUT and the exact bytes are served.
	acceptedOutput, err := hex.DecodeString(header.Receipt.OutputHash)
	if err != nil {
		t.Fatalf("output hash: %v", err)
	}
	env.fx.authority.acceptedReceipt = &chaincli.AcceptedInferReceipt{OutputHash: acceptedOutput, InferReceiptHash: receiptHash[:]}
	env.nonce++
	queried, _, queriedMeta, err := env.service.OpenFetch(ctx, env.fx.fixtureRequest(t, env.fx.user, MethodFetch, meta.Key, fetchBody[:], env.nonce, env.fx.authority.height+10), nil)
	if err != nil {
		t.Fatalf("OpenFetch after QueryInferReceipt shows the receipt accepted: %v", err)
	}
	queriedBytes, err := io.ReadAll(queried)
	queried.Close()
	if err != nil || !bytes.Equal(queriedBytes, payload) || queriedMeta.State != StateReady {
		t.Fatalf("served %q (err %v, state %s), want the output READY", queriedBytes, err, queriedMeta.State)
	}

	env.fx.authority.task.ReceiptAccepted = true
	env.fx.authority.task.InferReceipt = chaincli.InferReceiptState{
		InferReceiptHash:      hex.EncodeToString(receiptHash[:]),
		AcceptedItemHash:      meta.Key.ContentHash,
		WorkerOperatorAddress: header.Receipt.WorkerOperatorAddress,
		OutputHash:            header.Receipt.OutputHash,
		ServiceSignature:      header.Receipt.ServiceSignature,
	}
	env.nonce++
	userFetchReq2 := env.fx.fixtureRequest(t, env.fx.user, MethodFetch, meta.Key, fetchBody[:], env.nonce, env.fx.authority.height+10)
	reader, _, servedMeta, err := env.service.OpenFetch(ctx, userFetchReq2, nil)
	if err != nil {
		t.Fatalf("OpenFetch after chain receipt acceptance: %v", err)
	}
	defer reader.Close()
	gotBytes, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read output: %v", err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("served bytes mismatch: got %q, want %q", gotBytes, payload)
	}
	if servedMeta.State != StateReady {
		t.Fatalf("served state = %s, want READY", servedMeta.State)
	}
}

func TestDiffusionUploadRejectsBadMerkleMediaTypeStaleTicketAndTamperedBytes(t *testing.T) {
	ctx := context.Background()

	t.Run("bad merkle path rejected", func(t *testing.T) {
		env := newDiffusionTestEnv(t)
		payload := []byte("image-payload-merkle")
		root, path, leafCount := buildDiffusionTree(t, payload, 20)
		badPath := make([][]byte, len(path))
		for i := range path {
			badPath[i] = append([]byte(nil), path[i]...)
		}
		badPath[0][0] ^= 0xff
		req, header := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeImagePNG, strings.Repeat("d", 64), leafCount, root, badPath)
		if _, err := env.service.BeginUpload(ctx, req, header); err == nil || !strings.Contains(err.Error(), "merkle") && !strings.Contains(err.Error(), "root") && !strings.Contains(err.Error(), "PROOF") {
			t.Fatalf("bad merkle path err = %v, want merkle/proof rejection", err)
		}
	})

	t.Run("mismatched media_type rejected", func(t *testing.T) {
		env := newDiffusionTestEnv(t)
		payload := []byte("image-payload-media")
		root, path, leafCount := buildDiffusionTree(t, payload, 20)
		req, header := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeVideoMP4, strings.Repeat("d", 64), leafCount, root, path)
		if _, err := env.service.BeginUpload(ctx, req, header); !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "media_type") {
			t.Fatalf("mismatched media_type err = %v, want media_type ErrMalformed", err)
		}
	})

	t.Run("stale pre-record dispatch ticket rejected", func(t *testing.T) {
		env := newDiffusionTestEnv(t)
		env.fx.authority.taskErr = chaincli.ErrNotFound
		var liveTicket [32]byte
		for i := range liveTicket {
			liveTicket[i] = 0xaa
		}
		env.attempts.byTask[testTaskID] = attempt.Attempt{
			SessionID:  testSessionID,
			TaskID:     testTaskID,
			TaskHash:   testTaskHash,
			Worker:     env.fx.worker.Address(),
			TicketHash: liveTicket,
			Status:     attempt.Pending,
		}
		payload := []byte("image-payload-stale")
		root, path, leafCount := buildDiffusionTree(t, payload, 20)
		req, header := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeImagePNG, strings.Repeat("f", 64), leafCount, root, path)
		if _, err := env.service.BeginUpload(ctx, req, header); !errors.Is(err, ErrAttemptStale) {
			t.Fatalf("stale ticket err = %v, want ErrAttemptStale", err)
		}
	})

	t.Run("tampered body bytes fail hash check and retain nothing", func(t *testing.T) {
		env := newDiffusionTestEnv(t)
		payload := []byte("clean-image-bytes")
		root, path, leafCount := buildDiffusionTree(t, payload, 20)
		req, header := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeImagePNG, strings.Repeat("d", 64), leafCount, root, path)
		upload, err := env.service.BeginUpload(ctx, req, header)
		if err != nil {
			t.Fatalf("BeginUpload: %v", err)
		}
		tampered := []byte("dirty-image-bytes")
		if err := upload.WriteChunk(tampered); err != nil {
			t.Fatalf("WriteChunk: %v", err)
		}
		if _, _, _, err := env.service.CommitDiffusionUpload(ctx, upload); !errors.Is(err, ErrHashMismatch) {
			t.Fatalf("CommitDiffusionUpload tampered bytes = %v, want ErrHashMismatch", err)
		}
		if _, err := env.store.Metadata(ctx, header.Key); !errors.Is(err, ErrNotFound) {
			t.Fatalf("tampered object metadata = %v, want ErrNotFound", err)
		}
	})

	t.Run("discard unaccepted diffusion output removes stored object", func(t *testing.T) {
		env := newDiffusionTestEnv(t)
		payload := []byte("discard-me-bytes")
		root, path, leafCount := buildDiffusionTree(t, payload, 20)
		req, header := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeImagePNG, strings.Repeat("d", 64), leafCount, root, path)
		upload, err := env.service.BeginUpload(ctx, req, header)
		if err != nil {
			t.Fatalf("BeginUpload: %v", err)
		}
		if err := upload.WriteChunk(payload); err != nil {
			t.Fatalf("WriteChunk: %v", err)
		}
		meta, _, _, err := env.service.CommitDiffusionUpload(ctx, upload)
		if err != nil {
			t.Fatalf("CommitDiffusionUpload: %v", err)
		}
		if err := env.service.DiscardUnacceptedDiffusionOutput(ctx, testSessionID, testTaskID, testTaskHash); err != nil {
			t.Fatalf("DiscardUnacceptedDiffusionOutput: %v", err)
		}
		if _, err := env.store.Metadata(ctx, meta.Key); !errors.Is(err, ErrNotFound) {
			t.Fatalf("metadata after discard = %v, want ErrNotFound", err)
		}
	})

	t.Run("concurrent different output_hash rejected at CommitDiffusionUpload without overwriting index", func(t *testing.T) {
		env := newDiffusionTestEnv(t)
		payload1 := []byte("first-concurrent-png-bytes")
		payload2 := []byte("second-conflicting-png-bytes")
		root1, path1, lc1 := buildDiffusionTree(t, payload1, 20)
		root2, path2, lc2 := buildDiffusionTree(t, payload2, 20)
		req1, header1 := env.signedDiffusionUpload(t, payload1, diffusion.MediaTypeImagePNG, strings.Repeat("d", 64), lc1, root1, path1)
		req2, header2 := env.signedDiffusionUpload(t, payload2, diffusion.MediaTypeImagePNG, strings.Repeat("d", 64), lc2, root2, path2)

		// Both streams pass BeginUpload concurrently before either commits.
		upload1, err := env.service.BeginUpload(ctx, req1, header1)
		if err != nil {
			t.Fatalf("BeginUpload 1: %v", err)
		}
		upload2, err := env.service.BeginUpload(ctx, req2, header2)
		if err != nil {
			t.Fatalf("BeginUpload 2: %v", err)
		}
		if err := upload1.WriteChunk(payload1); err != nil {
			t.Fatalf("WriteChunk 1: %v", err)
		}
		if err := upload2.WriteChunk(payload2); err != nil {
			t.Fatalf("WriteChunk 2: %v", err)
		}
		meta1, confirm1, idempotent1, err := env.service.CommitDiffusionUpload(ctx, upload1)
		if err != nil || idempotent1 || len(confirm1.Signature) == 0 {
			t.Fatalf("CommitDiffusionUpload 1 = (idempotent=%v, sig=%d, err=%v)", idempotent1, len(confirm1.Signature), err)
		}
		if _, _, _, err := env.service.CommitDiffusionUpload(ctx, upload2); !errors.Is(err, ErrConflict) {
			t.Fatalf("CommitDiffusionUpload 2 err = %v, want ErrConflict", err)
		}
		// Index must still point to header1, and header2 must not be stored.
		if _, err := env.store.Metadata(ctx, header2.Key); !errors.Is(err, ErrNotFound) {
			t.Fatalf("conflicting object 2 metadata = %v, want ErrNotFound", err)
		}
		if gotMeta1, err := env.store.Metadata(ctx, meta1.Key); err != nil || gotMeta1.State != StateStored {
			t.Fatalf("first object metadata = (%+v, %v), want STORED", gotMeta1, err)
		}
	})

	t.Run("mismatched receipt service_authorization_nonce rejected", func(t *testing.T) {
		env := newDiffusionTestEnv(t)
		payload := []byte("wrong-nonce-png-bytes")
		root, path, leafCount := buildDiffusionTree(t, payload, 20)
		req, header := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeImagePNG, strings.Repeat("d", 64), leafCount, root, path)
		// Re-sign receipt with nonce 9 while current registered service key nonce is 1.
		header.Receipt.ServiceAuthorizationNonce = 9
		header.Receipt.ServiceSignature = strings.Repeat("0", 128)
		digest, err := receiptDigest(*header.Receipt)
		if err != nil {
			t.Fatalf("receiptDigest: %v", err)
		}
		sig, err := env.fx.workerService.SignDigest(digest)
		if err != nil {
			t.Fatalf("SignDigest: %v", err)
		}
		header.Receipt.ServiceSignature = hex.EncodeToString(sig)
		if _, err := env.service.BeginUpload(ctx, req, header); !errors.Is(err, ErrUnauthorized) || !strings.Contains(err.Error(), "service_authorization_nonce") {
			t.Fatalf("wrong receipt nonce err = %v, want service_authorization_nonce ErrUnauthorized", err)
		}
	})

	t.Run("pre-record mismatched generation_params_digest rejected", func(t *testing.T) {
		env := newDiffusionTestEnv(t)
		env.fx.authority.taskErr = chaincli.ErrNotFound
		var ticketBytes [32]byte
		for i := range ticketBytes {
			ticketBytes[i] = 0xce
		}
		ticketHash := hex.EncodeToString(ticketBytes[:])
		env.attempts.byTask[testTaskID] = attempt.Attempt{
			SessionID: testSessionID, TaskID: testTaskID, TaskHash: testTaskHash,
			Worker: env.fx.worker.Address(), TicketHash: ticketBytes, Status: attempt.Pending,
		}
		env.hasLocal = true
		env.localMeta = LocalTaskMeta{
			ModelID:                finalizeModelID,
			ProfileVersion:         3,
			TaskType:               sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
			MaxOutputTokens:        20,
			GenerationParamsDigest: strings.Repeat("e", 64),
		}
		payload := []byte("wrong-params-digest-png-bytes")
		root, path, leafCount := buildDiffusionTree(t, payload, 20)
		req, header := env.signedDiffusionUpload(t, payload, diffusion.MediaTypeImagePNG, ticketHash, leafCount, root, path)
		if _, err := env.service.BeginUpload(ctx, req, header); !errors.Is(err, ErrUnauthorized) || !strings.Contains(err.Error(), "generation_params_digest") {
			t.Fatalf("wrong pre-record generation_params_digest err = %v, want generation_params_digest ErrUnauthorized", err)
		}
	})
}

func TestAnchorPanelMemberAuthorizedForInputAndOutput(t *testing.T) {
	env := newDiffusionTestEnv(t)
	ctx := context.Background()

	// Remove verifier from legacy Verifiers/VerifierRounds so authorization MUST come from AnchorPanel.
	panelMember := env.fx.other
	env.fx.authority.task.Verifiers = nil
	env.fx.authority.task.VerifierRounds = nil
	env.panels.panel = chaincli.AnchorPanel{
		AuditMode: chaincli.AnchorAuditModePanel,
		Rounds: []chaincli.AnchorPanelRound{{
			Round:   1,
			Members: []string{panelMember.Address()},
		}},
	}

	// Put READY INPUT and READY OUTPUT into the store.
	inputPayload := []byte(`{"prompt":"a cat","seed":42,"negative_prompt":"","guidance_scale":7.5}`)
	inputHash := sha256.Sum256(inputPayload)
	inputKey := ObjectKey{
		TaskHash:    testTaskHash,
		SessionID:   testSessionID,
		TaskID:      testTaskID,
		Kind:        ObjectKindInput,
		ContentHash: hex.EncodeToString(inputHash[:]),
	}
	inUpload, err := env.store.Begin(ctx, UploadHeader{
		Key:               inputKey,
		Uploader:          env.fx.authority.task.Assignment.UserAddress,
		SemanticHash:      inputKey.ContentHash,
		SizeBytes:         uint64(len(inputPayload)),
		MediaType:         "application/json",
		RetainUntilHeight: 200,
	})
	if err != nil {
		t.Fatalf("store input: %v", err)
	}
	if err := inUpload.WriteChunk(inputPayload); err != nil {
		t.Fatalf("write input: %v", err)
	}
	if _, err := inUpload.Prepare(ctx); err != nil {
		t.Fatalf("prepare input: %v", err)
	}
	if _, err := env.store.MarkReady(ctx, inputKey); err != nil {
		t.Fatalf("mark input ready: %v", err)
	}

	outputPayload := []byte("verified-png-output")
	root, path, leafCount := buildDiffusionTree(t, outputPayload, 20)
	upReq, upHeader := env.signedDiffusionUpload(t, outputPayload, diffusion.MediaTypeImagePNG, strings.Repeat("d", 64), leafCount, root, path)
	outUpload, err := env.service.BeginUpload(ctx, upReq, upHeader)
	if err != nil {
		t.Fatalf("begin output upload: %v", err)
	}
	if err := outUpload.WriteChunk(outputPayload); err != nil {
		t.Fatalf("write output: %v", err)
	}
	outMeta, _, _, err := env.service.CommitDiffusionUpload(ctx, outUpload)
	if err != nil {
		t.Fatalf("commit output: %v", err)
	}
	receiptHash, err := receiptDigest(*upHeader.Receipt)
	if err != nil {
		t.Fatalf("receipt hash: %v", err)
	}
	env.fx.authority.task.ReceiptAccepted = true
	env.fx.authority.task.InferReceipt = chaincli.InferReceiptState{
		InferReceiptHash:      hex.EncodeToString(receiptHash[:]),
		AcceptedItemHash:      outMeta.Key.ContentHash,
		WorkerOperatorAddress: upHeader.Receipt.WorkerOperatorAddress,
		OutputHash:            upHeader.Receipt.OutputHash,
		ServiceSignature:      upHeader.Receipt.ServiceSignature,
	}

	// Panel member can read metadata and fetch both INPUT and OUTPUT, and fetch receipts are recorded.
	for _, tc := range []struct {
		name    string
		key     ObjectKey
		payload []byte
	}{
		{"input", inputKey, inputPayload},
		{"output", outMeta.Key, outputPayload},
	} {
		env.nonce++
		metaReq := env.fx.fixtureRequest(t, panelMember, MethodGetMetadata, tc.key, nil, env.nonce, env.fx.authority.height+10)
		gotMeta, exists, err := env.service.GetMetadata(ctx, metaReq)
		if err != nil || !exists || gotMeta.State != StateReady {
			t.Fatalf("panel member GetMetadata(%s): meta=%+v exists=%v err=%v", tc.name, gotMeta, exists, err)
		}

		env.nonce++
		fetchBody, err := TaskDataFetchBodyDigest(tc.key, nil)
		if err != nil {
			t.Fatalf("fetch body: %v", err)
		}
		fetchReq := env.fx.fixtureRequest(t, panelMember, MethodFetch, tc.key, fetchBody[:], env.nonce, env.fx.authority.height+10)
		reader, _, _, err := env.service.OpenFetch(ctx, fetchReq, nil)
		if err != nil {
			t.Fatalf("panel member OpenFetch(%s): %v", tc.name, err)
		}
		data, err := io.ReadAll(reader)
		_ = reader.Close()
		if err != nil || !bytes.Equal(data, tc.payload) {
			t.Fatalf("panel member OpenFetch(%s) bytes mismatch: err=%v", tc.name, err)
		}
	}

	sets, err := env.service.FetchReceipts(ctx, testSessionID, testTaskID)
	if err != nil {
		t.Fatalf("FetchReceipts: %v", err)
	}
	var panelReceipts int
	for _, set := range sets {
		if set.Requester == panelMember.Address() {
			panelReceipts += len(set.Receipts)
		}
	}
	if panelReceipts != 2 {
		t.Fatalf("panel member fetch receipt count = %d, want 2", panelReceipts)
	}

	// Non-member candidate must still be denied.
	env.nonce++
	deniedReq := env.fx.fixtureRequest(t, env.fx.candidate, MethodGetMetadata, inputKey, nil, env.nonce, env.fx.authority.height+10)
	if _, _, err := env.service.GetMetadata(ctx, deniedReq); !deniedAccess(err) {
		t.Fatalf("non-member GetMetadata err = %v, want denial", err)
	}
}
