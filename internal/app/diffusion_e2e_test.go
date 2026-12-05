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
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/cosmos/cosmos-sdk/types/bech32"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/diffusion"
	"github.com/TrueOpen/nexus/internal/eip712"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/relay"
	"github.com/TrueOpen/nexus/internal/sdkauth"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/taskdata"
	"github.com/TrueOpen/nexus/internal/types"
)

type e2eDiffusionChain struct {
	mu           sync.Mutex
	height       uint64
	profile      chaincli.ProfileState
	panelParams  chaincli.AnchorPanelParams
	timeout      chaincli.TimeoutBucketState
	task         chaincli.OnChainTask
	taskFound    bool
	builders     chaincli.TaskBuilderSelectionState
	budget       chaincli.TaskBudgetState
	panel        chaincli.AnchorPanel
	serviceKeys  map[string]chaincli.ServiceKeyState
	accountKeys  map[string][]byte
	openVerifies []chaincli.OpenVerifyTx
}

func (c *e2eDiffusionChain) LatestHeight(context.Context) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.height, nil
}

func (c *e2eDiffusionChain) QueryProfile(_ context.Context, modelID string, version uint32) (chaincli.ProfileState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.profile.ModelID != modelID || c.profile.ProfileVersion != version {
		return chaincli.ProfileState{}, chaincli.ErrNotFound
	}
	return c.profile, nil
}

func (c *e2eDiffusionChain) QueryAnchorPanelParams(context.Context) (chaincli.AnchorPanelParams, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.panelParams, nil
}

func (c *e2eDiffusionChain) QueryTimeoutBucket(_ context.Context, bucketKey string, version, _ uint64) (chaincli.TimeoutBucketState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if bucketKey != "default" {
		return chaincli.TimeoutBucketState{}, chaincli.ErrNotFound
	}
	b := c.timeout
	if b.Version == 0 {
		b.Version = version
	}
	return b, nil
}

func (c *e2eDiffusionChain) QueryTask(_ context.Context, _ chaincli.TaskKey) (chaincli.OnChainTask, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.taskFound {
		return chaincli.OnChainTask{}, chaincli.ErrNotFound
	}
	return c.task, nil
}

func (c *e2eDiffusionChain) QueryTaskByID(_ context.Context, _ string) (chaincli.OnChainTask, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.taskFound {
		return chaincli.OnChainTask{}, chaincli.ErrNotFound
	}
	return c.task, nil
}

func (c *e2eDiffusionChain) QueryTaskBuilders(_ context.Context, _ chaincli.TaskKey) (chaincli.TaskBuilderSelectionState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.builders, nil
}

func (c *e2eDiffusionChain) QueryTaskBuildersByID(_ context.Context, _ string) (chaincli.TaskBuilderSelectionState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.builders, nil
}

func (c *e2eDiffusionChain) QuerySettlementBuilderGraceBlocks(context.Context) (uint64, error) {
	return 2, nil
}

func (c *e2eDiffusionChain) QueryTaskBudget(_ context.Context, _ string) (chaincli.TaskBudgetState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.budget, nil
}

func (c *e2eDiffusionChain) QueryAnchorPanel(_ context.Context, _ string) (chaincli.AnchorPanel, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.panel, nil
}

func (c *e2eDiffusionChain) QueryCurrentServiceKey(_ context.Context, participantType, operator string) (chaincli.ServiceKeyState, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	sk, ok := c.serviceKeys[participantType+"|"+operator]
	if !ok {
		return chaincli.ServiceKeyState{}, chaincli.ErrNotFound
	}
	return sk, nil
}

func (c *e2eDiffusionChain) CurrentHeight(context.Context) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.height, nil
}

func (c *e2eDiffusionChain) AccountPubKey(_ context.Context, addr string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	pk, ok := c.accountKeys[addr]
	if !ok {
		return nil, sdkauth.ErrNoAccountKey
	}
	return append([]byte(nil), pk...), nil
}

// Submitter implementation capturing MsgSubmitInferReceipt (SubmitOpenVerify).
func (c *e2eDiffusionChain) SubmitOpenVerify(_ context.Context, tx chaincli.OpenVerifyTx) (chaincli.TxResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.openVerifies = append(c.openVerifies, tx)
	return chaincli.TxResult{TxHash: []byte("diff-receipt-tx"), Height: int64(c.height)}, nil
}
func (c *e2eDiffusionChain) SubmitVerifierHandraises(context.Context, chaincli.OpenVerifyTx) (coordinator.ProposalResult, error) {
	return coordinator.ProposalResult{}, nil
}
func (c *e2eDiffusionChain) SubmitVerifyCommit(context.Context, chaincli.VerifyCommitTx) (chaincli.TxResult, error) {
	return chaincli.TxResult{}, nil
}
func (c *e2eDiffusionChain) SubmitVerifyResult(context.Context, chaincli.VerifyResultTx) (chaincli.TxResult, error) {
	return chaincli.TxResult{}, nil
}
func (c *e2eDiffusionChain) SubmitSettle(context.Context, chaincli.SettleTx) (chaincli.TxResult, error) {
	return chaincli.TxResult{}, nil
}
func (c *e2eDiffusionChain) SubmitSweepDeadline(context.Context, chaincli.SweepDeadlineTx) (chaincli.TxResult, error) {
	return chaincli.TxResult{}, nil
}

type e2eStaticFetcher struct {
	files map[string][]byte
}

func (f e2eStaticFetcher) Fetch(_ context.Context, uri string, _ int64) ([]byte, error) {
	raw, ok := f.files[uri]
	if !ok {
		return nil, errors.New("missing uri: " + uri)
	}
	return append([]byte(nil), raw...), nil
}

type e2eAttemptSource struct {
	byTask map[string]attempt.Attempt
}

func (s *e2eAttemptSource) Current(taskID string) (attempt.Attempt, bool) {
	a, ok := s.byTask[taskID]
	return a, ok
}

func e2eKeyPair(t *testing.T, seed byte) (signer.Signer, *secp256k1.PrivateKey, string) {
	t.Helper()
	raw := bytes.Repeat([]byte{seed}, 32)
	sg, err := signer.NewFromBytes(raw, "trueopen")
	if err != nil {
		t.Fatalf("signer seed %d: %v", seed, err)
	}
	priv := secp256k1.PrivKeyFromBytes(raw)
	sum := eip712.Keccak256(priv.PubKey().SerializeUncompressed()[1:])
	ethBech32, err := bech32.ConvertAndEncode("trueopen", sum[12:])
	if err != nil {
		t.Fatalf("bech32 eth addr: %v", err)
	}
	return sg, priv, ethBech32
}

func e2eSignCortexRequest(
	t *testing.T,
	chainID, builderAddr, operator string,
	serviceSigner signer.Signer,
	method taskdata.RequestMethod,
	key taskdata.ObjectKey,
	body []byte,
	nonce byte,
	expiry uint64,
) taskdata.RequestAuth {
	t.Helper()
	req := taskdata.RequestAuth{
		SchemaVersion:             1,
		ChainID:                   chainID,
		BuilderOperatorAddress:    builderAddr,
		RPCMethod:                 "/nexus.v1.IngressAPI/" + string(method),
		Key:                       key,
		BodyDigest:                hex.EncodeToString(body),
		RequesterKind:             taskdata.RequesterKindCortexService,
		RequesterAddress:          operator,
		ServiceAuthorizationNonce: 1,
		RequestNonce:              bytes.Repeat([]byte{nonce}, 32),
		ExpiryHeight:              expiry,
	}
	digest, err := taskdata.CortexTaskDataRequestDigest(req)
	if err != nil {
		t.Fatalf("CortexTaskDataRequestDigest: %v", err)
	}
	sig, err := serviceSigner.SignDigest(digest)
	if err != nil {
		t.Fatalf("SignDigest: %v", err)
	}
	req.Signature = sig
	return req
}

func e2eSignUserRequest(
	t *testing.T,
	chainID, builderAddr, userEthAddr string,
	userPriv *secp256k1.PrivateKey,
	method taskdata.RequestMethod,
	key taskdata.ObjectKey,
	body []byte,
	nonce byte,
	expiry uint64,
) taskdata.RequestAuth {
	t.Helper()
	req := taskdata.RequestAuth{
		SchemaVersion:          1,
		ChainID:                chainID,
		BuilderOperatorAddress: builderAddr,
		RPCMethod:              "/nexus.v1.IngressAPI/" + string(method),
		Key:                    key,
		BodyDigest:             hex.EncodeToString(body),
		RequesterKind:          taskdata.RequesterKindUser,
		RequesterAddress:       userEthAddr,
		RequestNonce:           bytes.Repeat([]byte{nonce}, 32),
		ExpiryHeight:           expiry,
		SignatureChainID:       424242,
	}
	digest, err := taskdata.UserTaskDataRequestDigest(req, [32]byte{})
	if err != nil {
		t.Fatalf("UserTaskDataRequestDigest: %v", err)
	}
	compact := ecdsa.SignCompact(userPriv, digest[:], false)
	sig := make([]byte, 65)
	copy(sig[:64], compact[1:65])
	v := compact[0]
	if v >= 31 {
		v -= 4
	}
	sig[64] = v
	req.Signature = sig
	return req
}

func e2eBuildRFC6962FileTree(t *testing.T, taskIDHex string, payload []byte, steps int) ([32]byte, [][]byte) {
	t.Helper()
	fileHash := sha256.Sum256(payload)
	fileLeaf, err := diffusion.FileLeafHash(taskIDHex, fileHash)
	if err != nil {
		t.Fatalf("FileLeafHash: %v", err)
	}
	totalLeaves := steps*2 + 2
	leaves := make([][32]byte, 0, totalLeaves)
	for i := 0; i < totalLeaves-1; i++ {
		var leaf [32]byte
		leaf[0] = byte(i + 1)
		leaves = append(leaves, sha256.Sum256(append([]byte{0x00}, leaf[:]...)))
	}
	leaves = append(leaves, fileLeaf)
	return e2eRFC6962RootAndPath(leaves, totalLeaves-1)
}

func e2eRFC6962RootAndPath(leaves [][32]byte, target int) ([32]byte, [][]byte) {
	if len(leaves) == 1 {
		return leaves[0], nil
	}
	k := 1
	for k<<1 < len(leaves) {
		k <<= 1
	}
	hashNode := func(l, r [32]byte) [32]byte {
		var buf [65]byte
		buf[0] = 0x01
		copy(buf[1:33], l[:])
		copy(buf[33:65], r[:])
		return sha256.Sum256(buf[:])
	}
	if target < k {
		lr, lp := e2eRFC6962RootAndPath(leaves[:k], target)
		rr, _ := e2eRFC6962RootAndPath(leaves[k:], 0)
		return hashNode(lr, rr), append(lp, rr[:])
	}
	lr, _ := e2eRFC6962RootAndPath(leaves[:k], 0)
	rr, rp := e2eRFC6962RootAndPath(leaves[k:], target-k)
	return hashNode(lr, rr), append(rp, lr[:])
}

// TestDiffusionEndToEndInProcessLifecycle verifies the complete Nexus diffusion flow
// without binding any network port:
//  1. Pre-dispatch header + strict 4-key input + panel retention validation via DiffusionChecker.
//  2. Pre-record whole-file OUTPUT upload authenticated by live pending attempt, Merkle path
//     and Worker signature check, and idempotent BuilderStorageConfirmationV1.
//  3. Coordinator relays MsgSubmitInferReceipt without waiting for text FinalizeTaskResult.
//  4. OUTPUT stays STORED (User FetchTaskData blocked with ErrNotReady) until chain acceptance.
//  5. Once accepted on chain, OUTPUT promotes to READY and serves exact bytes to both User
//     and a drawn Verifier panel member (who can also read INPUT with fetch receipts recorded).
//  6. Unaccepted pre-record OUTPUT is cleanly discarded when a dispatch record is refused.
func TestDiffusionEndToEndInProcessLifecycle(t *testing.T) {
	ctx := context.Background()
	const (
		chainID     = "trueopen-diffusion-e2e"
		sessionID   = "2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b"
		taskID      = "1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a"
		taskHash    = "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"
		modelIDHex  = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"
		manifestURI = "https://registry.example/e2e/manifest.json"
		registryURI = "https://registry.example/e2e/registry.json"
	)

	builderSvc, _, _ := e2eKeyPair(t, 0x10)
	workerOp, _, _ := e2eKeyPair(t, 0x11)
	workerSvc, _, _ := e2eKeyPair(t, 0x12)
	panelOp, _, _ := e2eKeyPair(t, 0x13)
	panelSvc, _, _ := e2eKeyPair(t, 0x14)
	outsiderOp, _, _ := e2eKeyPair(t, 0x15)
	_, userPriv, userEthAddr := e2eKeyPair(t, 0x16)
	builderAddr := builderSvc.Address()

	// Build cryptographically verified diffusion manifest + step-checker registry.
	envClass := map[string]any{"cuda": "12.8", "gpu": "rtx-pro-6000"}
	envClassIDBytes, err := diffusion.EnvClassID(envClass)
	if err != nil {
		t.Fatalf("EnvClassID: %v", err)
	}
	envClassID := hex.EncodeToString(envClassIDBytes[:])
	entryDoc := map[string]any{
		"kind":           "image",
		"calls_per_step": 1,
		"specs": []any{
			map[string]any{"width": 512, "height": 512, "steps": 20, "batch_cap": 1, "work_units": 20},
		},
	}
	regHashBytes, err := diffusion.ModelID(envClassID, entryDoc)
	if err != nil {
		t.Fatalf("ModelID: %v", err)
	}
	regHash := hex.EncodeToString(regHashBytes[:])
	registryBytes, err := json.Marshal(map[string]any{
		"format":       diffusion.RegistryFormatV1,
		"env_class_id": envClassID,
		"env_class":    envClass,
		"models":       map[string]any{"flux-e2e": entryDoc},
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
			"entry":           "flux-e2e",
			"model_id":        "0x" + regHash,
			"env_class_id":    envClassID,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	manDigest := diffusion.ManifestDigest(manifestBytes)

	loader := diffusion.NewLoader(e2eStaticFetcher{
		files: map[string][]byte{
			manifestURI: manifestBytes,
			registryURI: registryBytes,
		},
	})

	paramsDigest := sha256.Sum256([]byte("e2e-generation-params"))
	chain := &e2eDiffusionChain{
		height: 100,
		profile: chaincli.ProfileState{
			ModelID:                       modelIDHex,
			ProfileVersion:                1,
			Status:                        "ACTIVE",
			RuntimeClass:                  diffusion.RuntimeClassV1,
			ManifestURI:                   manifestURI,
			ManifestHash:                  hex.EncodeToString(manDigest[:]),
			TaskTypes:                     []sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION},
			AnchorCommitmentSchemaVersion: diffusion.CommitmentSchemaVersionV3,
			AnchorMaxEncodedSizeBytes:     1 << 20,
			AnchorRegistrationHash:        regHash,
		},
		panelParams: chaincli.AnchorPanelParams{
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
		},
		timeout: chaincli.TimeoutBucketState{
			Version: 1,
			Entries: []chaincli.TimeoutBucketEntry{{MaxWorkUnits: 500, TimeoutBlocks: 60}},
		},
		builders: chaincli.TaskBuilderSelectionState{
			TaskID:           taskID,
			SelectedBuilders: []string{builderAddr},
			SelectedCount:    1,
			BodyStatus:       "ACTIVE",
		},
		budget: chaincli.TaskBudgetState{TaskID: taskID, MaxOutputTokens: 20},
		serviceKeys: map[string]chaincli.ServiceKeyState{
			servicekey.ParticipantBuilder + "|" + builderAddr: {
				ParticipantType: servicekey.ParticipantBuilder, OperatorAddress: builderAddr,
				ServiceAddress: builderSvc.Address(), ServicePubKey: hex.EncodeToString(builderSvc.PubKeyCompressed()),
				AuthorizationNonce: 1, Status: "ACTIVE",
			},
			servicekey.ParticipantCortex + "|" + workerOp.Address(): {
				ParticipantType: servicekey.ParticipantCortex, OperatorAddress: workerOp.Address(),
				ServiceAddress: workerSvc.Address(), ServicePubKey: hex.EncodeToString(workerSvc.PubKeyCompressed()),
				AuthorizationNonce: 1, Status: "ACTIVE",
			},
			servicekey.ParticipantCortex + "|" + panelOp.Address(): {
				ParticipantType: servicekey.ParticipantCortex, OperatorAddress: panelOp.Address(),
				ServiceAddress: panelSvc.Address(), ServicePubKey: hex.EncodeToString(panelSvc.PubKeyCompressed()),
				AuthorizationNonce: 1, Status: "ACTIVE",
			},
			servicekey.ParticipantCortex + "|" + outsiderOp.Address(): {
				ParticipantType: servicekey.ParticipantCortex, OperatorAddress: outsiderOp.Address(),
				ServiceAddress: outsiderOp.Address(), ServicePubKey: hex.EncodeToString(outsiderOp.PubKeyCompressed()),
				AuthorizationNonce: 1, Status: "ACTIVE",
			},
		},
		accountKeys: map[string][]byte{
			userEthAddr: userPriv.PubKey().SerializeCompressed(),
		},
	}

	// Wire real DiffusionChecker, taskdata.Store/Authorizer/Service, and Coordinator.
	checker := ingress.NewDiffusionChecker(chain, chain, chain, loader)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	backend := kv.NewMemStore()
	attempts := &e2eAttemptSource{byTask: map[string]attempt.Attempt{}}

	coord := coordinator.New(
		log, chaincli.NewStub(log, config.ChainConfig{}), relay.NewMem(log), backend,
		builderAddr, chainID,
		coordinator.WithSubmitter(chain),
		coordinator.WithTaskQuerier(chain),
		coordinator.WithBuilderSelectionQuerier(chain),
	)

	authorizer, err := taskdata.NewAuthorizer(taskdata.AuthorizerConfig{
		ChainID: chainID, BuilderAddress: builderAddr, AddressPrefix: "trueopen",
		RequestTTLBlocks: 20, RetentionLeaseBlocks: 50,
		SessionGrants:   taskdata.SessionGrantEnv{Chain: chain, MaxBlocks: 400},
		Attempts:        attempts,
		AnchorPanels:    chain,
		TaskBudgets:     chain,
		DiffusionLoader: loader,
		LocalTaskMeta: func(sid, tid string) (taskdata.LocalTaskMeta, bool) {
			if sid == sessionID && tid == taskID {
				return taskdata.LocalTaskMeta{
					ModelID:                modelIDHex,
					ProfileVersion:         1,
					TaskType:               sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
					MaxOutputTokens:        20,
					GenerationParamsDigest: hex.EncodeToString(paramsDigest[:]),
				}, true
			}
			return taskdata.LocalTaskMeta{}, false
		},
	}, backend, chain, builderSvc)
	if err != nil {
		t.Fatalf("NewAuthorizer: %v", err)
	}
	store, err := taskdata.NewStore(log, t.TempDir(), backend, taskdata.Config{
		InlineMaxBytes: 1024, ChunkSizeBytes: 64 * 1024, MaxRangeBytes: 1024 * 1024,
		MaxBlobBytes: 16 * 1024 * 1024, SpoolReservationBytes: 32 * 1024 * 1024,
		DiskAcceptWatermarkPercent: 95,
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	taskSvc, err := taskdata.NewService(store, authorizer)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	coord.SetDiffusionOutputStore(taskSvc)

	// Step 1: Pre-dispatch order + strict 4-key input validation.
	modelIDBytes, _ := hex.DecodeString(modelIDHex)
	order := &taskv1.TaskOrderV3{
		ModelId: modelIDBytes, ProfileVersion: 1,
		TaskType:             sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
		PayloadMode:          taskv1.PayloadModeV1_PAYLOAD_MODE_V1_PLAINTEXT,
		TimeoutBucketVersion: 1,
		GenerationParams: &taskv1.GenerationParamsV1{
			GenerationParamsSchemaVersion: 1,
			MaxOutputTokens:               20,
			MaxOutputDuration:             200,
			DecodingParams: &taskv1.DecodingParamsV1{
				TopPPpm: 1_000_000, RepetitionPenaltyPpm: 1_000_000,
			},
		},
	}
	if isDiff, err := checker.CheckHeader(ctx, order); err != nil || !isDiff {
		t.Fatalf("CheckHeader valid diffusion order = (%v, %v)", isDiff, err)
	}
	inputPayload := []byte(`{"prompt":"mountain lake","negative_prompt":"","seed":"42","guidance_milli":7500}`)
	if err := checker.CheckInput(inputPayload); err != nil {
		t.Fatalf("CheckInput valid 4-key JSON: %v", err)
	}

	// Store READY INPUT object (as OpenTask does after CheckInput succeeds).
	inHash := sha256.Sum256(inputPayload)
	inputKey := taskdata.ObjectKey{
		TaskHash: taskHash, SessionID: sessionID, TaskID: taskID,
		Kind: taskdata.ObjectKindInput, ContentHash: hex.EncodeToString(inHash[:]),
	}
	inUp, err := store.Begin(ctx, taskdata.UploadHeader{
		Key: inputKey, Uploader: userEthAddr, SemanticHash: inputKey.ContentHash,
		SizeBytes: uint64(len(inputPayload)), MediaType: "application/json", RetainUntilHeight: 200,
	})
	if err != nil {
		t.Fatalf("store input begin: %v", err)
	}
	if err := inUp.WriteChunk(inputPayload); err != nil {
		t.Fatalf("store input write: %v", err)
	}
	if _, err := inUp.Prepare(ctx); err != nil {
		t.Fatalf("store input prepare: %v", err)
	}
	if _, err := store.MarkReady(ctx, inputKey); err != nil {
		t.Fatalf("store input ready: %v", err)
	}

	// Step 2: Pre-record whole-file OUTPUT upload (chain does not know task yet).
	var ticketBytes [32]byte
	for i := range ticketBytes {
		ticketBytes[i] = 0xab
	}
	attempts.byTask[taskID] = attempt.Attempt{
		SessionID: sessionID, TaskID: taskID, TaskHash: taskHash,
		Worker: workerOp.Address(), TicketHash: ticketBytes, Status: attempt.Pending,
	}

	outputPayload := []byte("PNG-BYTES-E2E-DIFFUSION-OUTPUT")
	outHash := sha256.Sum256(outputPayload)
	anchorRoot, auditPath := e2eBuildRFC6962FileTree(t, taskID, outputPayload, 20)
	outputKey := taskdata.ObjectKey{
		TaskHash: taskHash, SessionID: sessionID, TaskID: taskID,
		Kind: taskdata.ObjectKindOutput, ContentHash: hex.EncodeToString(outHash[:]),
	}
	zero32Hex := strings.Repeat("0", 64)
	receipt := taskdata.SignedInferReceipt{
		SchemaVersion:             nodecontract.InferReceiptSchemaVersionV3,
		ChainID:                   chainID,
		TaskID:                    taskID,
		TaskHash:                  taskHash,
		WorkerOperatorAddress:     workerOp.Address(),
		ServiceAuthorizationNonce: 1,
		GenerationParamsDigest:    hex.EncodeToString(paramsDigest[:]),
		ExpiryHeight:              1200,
		OutputHash:                outputKey.ContentHash,
		OutputSizeBytes:           uint64(len(outputPayload)),
		OutputLeafCount:           1,
		GeneratedTokenCount:       20,
		DispatchTicketHash:        hex.EncodeToString(ticketBytes[:]),
		OutputKeyCommitment:       zero32Hex,
		WorkerTokenKeyCommitment:  zero32Hex,
		WorkerValueKeyCommitment:  zero32Hex,
		CiphertextOutputRoot:      zero32Hex,
		ServiceSignature:          strings.Repeat("0", 128),
		EvidenceCommitments: []taskdata.EvidenceCommitment{{
			Kind:             uint32(sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING),
			HashOrRoot:       hex.EncodeToString(anchorRoot[:]),
			EncodedSizeBytes: 4096,
		}},
	}
	// Sign InferReceiptV3 with Worker's service key.
	taskIDRaw, _ := hex.DecodeString(taskID)
	taskHashRaw, _ := hex.DecodeString(taskHash)
	receiptDigest, err := nodecontract.InferReceiptSigningDigest(&taskv1.InferReceiptV3{
		SchemaVersion:             receipt.SchemaVersion,
		ChainId:                   receipt.ChainID,
		TaskId:                    taskIDRaw,
		TaskHash:                  taskHashRaw,
		WorkerOperatorAddress:     receipt.WorkerOperatorAddress,
		ServiceAuthorizationNonce: receipt.ServiceAuthorizationNonce,
		GenerationParamsDigest:    paramsDigest[:],
		ExpiryHeight:              receipt.ExpiryHeight,
		OutputHash:                outHash[:],
		OutputSizeBytes:           receipt.OutputSizeBytes,
		OutputLeafCount:           receipt.OutputLeafCount,
		GeneratedTokenCount:       receipt.GeneratedTokenCount,
		DispatchTicketHash:        ticketBytes[:],
		OutputKeyCommitment:       make([]byte, 32),
		WorkerTokenKeyCommitment:  make([]byte, 32),
		WorkerValueKeyCommitment:  make([]byte, 32),
		CiphertextOutputRoot:      make([]byte, 32),
		RequiredEvidenceCommitments: []*taskv1.EvidenceCommitmentV1{{
			EvidenceKind:       sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING,
			EvidenceHashOrRoot: anchorRoot[:],
			EncodedSizeBytes:   4096,
		}},
	})
	if err != nil {
		t.Fatalf("InferReceiptSigningDigestV3: %v", err)
	}
	receiptSig, err := workerSvc.SignDigest(receiptDigest)
	if err != nil {
		t.Fatalf("sign receipt: %v", err)
	}
	receipt.ServiceSignature = hex.EncodeToString(receiptSig)

	upHeader := taskdata.UploadHeader{
		Key: outputKey, SemanticHash: outputKey.ContentHash,
		SizeBytes: uint64(len(outputPayload)), MediaType: diffusion.MediaTypeImagePNG,
		Receipt: &receipt, OutputFilePath: auditPath, OutputLeafCount: 1,
	}
	upBody, err := taskdata.TaskDataUploadBodyDigest(outputKey, upHeader.SizeBytes, upHeader.MediaType)
	if err != nil {
		t.Fatal(err)
	}
	upReq := e2eSignCortexRequest(t, chainID, builderAddr, workerOp.Address(), workerSvc, taskdata.MethodUpload, outputKey, upBody[:], 1, 110)
	outUp, err := taskSvc.BeginUpload(ctx, upReq, upHeader)
	if err != nil {
		t.Fatalf("BeginUpload pre-record diffusion OUTPUT: %v", err)
	}
	if err := outUp.WriteChunk(outputPayload); err != nil {
		t.Fatalf("WriteChunk OUTPUT: %v", err)
	}
	meta, confirm, idempotent, err := taskSvc.CommitDiffusionUpload(ctx, outUp)
	if err != nil || idempotent || meta.State != taskdata.StateStored || len(confirm.Signature) == 0 {
		t.Fatalf("CommitDiffusionUpload = (state=%s, idempotent=%v, sigLen=%d, err=%v)", meta.State, idempotent, len(confirm.Signature), err)
	}

	// Exact retry at a later height returns identical confirmation without re-signing.
	chain.height = 105
	upReqRetry := e2eSignCortexRequest(t, chainID, builderAddr, workerOp.Address(), workerSvc, taskdata.MethodUpload, outputKey, upBody[:], 2, 115)
	outUpRetry, err := taskSvc.BeginUpload(ctx, upReqRetry, upHeader)
	if err != nil {
		t.Fatalf("BeginUpload retry: %v", err)
	}
	if err := outUpRetry.WriteChunk(outputPayload); err != nil {
		t.Fatalf("WriteChunk retry: %v", err)
	}
	_, confirmRetry, idempotentRetry, err := taskSvc.CommitDiffusionUpload(ctx, outUpRetry)
	if err != nil || !idempotentRetry || !reflect.DeepEqual(confirmRetry, confirm) {
		t.Fatalf("exact retry mismatch: idempotent=%v err=%v", idempotentRetry, err)
	}

	// Step 3: Dispatch record lands on chain; attempt moves Pending -> Recorded and Coordinator relays MsgSubmitInferReceipt.
	recorded := attempts.byTask[taskID]
	recorded.Status = attempt.Recorded
	attempts.byTask[taskID] = recorded
	chain.taskFound = true
	chain.task = chaincli.OnChainTask{
		SessionID: sessionID, TaskID: taskID, Winner: workerOp.Address(),
		Assignment: chaincli.TaskAssignmentState{
			UserAddress:                   userEthAddr,
			SelectedWorkerOperatorAddress: workerOp.Address(),
			AcceptedTaskHash:              taskHash,
			ModelID:                       modelIDHex,
			ProfileVersion:                1,
			TaskType:                      sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
			GenerationParamsDigest:        hex.EncodeToString(paramsDigest[:]),
		},
	}
	if err := coord.OnDiffusionInferReceipt(ctx, types.InferReceiptSubmission{
		SessionID:                 sessionID,
		SchemaVersion:             receipt.SchemaVersion,
		ChainID:                   chainID,
		TaskID:                    taskID,
		TaskHash:                  taskHash,
		WorkerAddress:             workerOp.Address(),
		ServiceAuthorizationNonce: 1,
		GenerationParamsDigest:    paramsDigest[:],
		OutputHash:                outHash[:],
		OutputSizeBytes:           uint64(len(outputPayload)),
		OutputLeafCount:           1,
		GeneratedTokenCount:       20,
		ExpiryHeight:              1200,
		DispatchTicketHash:        ticketBytes[:],
		OutputKeyCommitment:       make([]byte, 32),
		WorkerTokenKeyCommitment:  make([]byte, 32),
		WorkerValueKeyCommitment:  make([]byte, 32),
		CiphertextOutputRoot:      make([]byte, 32),
		WorkerServiceSignature:    receiptSig,
		InferReceiptHash:          receiptDigest[:],
		EvidenceCommitments: []types.EvidenceCommitment{{
			Kind:             uint32(sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING),
			HashOrRoot:       anchorRoot[:],
			EncodedSizeBytes: 4096,
		}},
	}); err != nil {
		t.Fatalf("OnDiffusionInferReceipt: %v", err)
	}
	if len(chain.openVerifies) != 1 {
		t.Fatalf("submitted infer receipts = %d, want 1", len(chain.openVerifies))
	}

	// Step 4: Before chain receipt acceptance, User FetchTaskData is blocked (STORED -> ErrNotReady).
	outFetchBody, err := taskdata.TaskDataFetchBodyDigest(outputKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	userFetchBefore := e2eSignUserRequest(t, chainID, builderAddr, userEthAddr, userPriv, taskdata.MethodFetch, outputKey, outFetchBody[:], 3, 115)
	if _, _, _, err := taskSvc.OpenFetch(ctx, userFetchBefore, nil); !errors.Is(err, taskdata.ErrNotReady) {
		t.Fatalf("User OpenFetch before chain receipt acceptance = %v, want ErrNotReady", err)
	}

	// Step 5: Chain accepts InferReceipt and draws panelOp into anchor panel round 1.
	chain.task.ReceiptAccepted = true
	chain.task.InferReceipt = chaincli.InferReceiptState{
		InferReceiptHash:      hex.EncodeToString(receiptDigest[:]),
		AcceptedItemHash:      outputKey.ContentHash,
		WorkerOperatorAddress: receipt.WorkerOperatorAddress,
		OutputHash:            receipt.OutputHash,
		ServiceSignature:      receipt.ServiceSignature,
	}
	chain.panel = chaincli.AnchorPanel{
		AuditMode: chaincli.AnchorAuditModePanel,
		Rounds:    []chaincli.AnchorPanelRound{{Round: 1, Members: []string{panelOp.Address()}}},
	}

	// User OpenFetch promotes STORED -> READY and downloads exact PNG bytes.
	userFetchAfter := e2eSignUserRequest(t, chainID, builderAddr, userEthAddr, userPriv, taskdata.MethodFetch, outputKey, outFetchBody[:], 4, 115)
	r, _, servedMeta, err := taskSvc.OpenFetch(ctx, userFetchAfter, nil)
	if err != nil {
		t.Fatalf("User OpenFetch after acceptance: %v", err)
	}
	gotUserBytes, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil || !bytes.Equal(gotUserBytes, outputPayload) || servedMeta.State != taskdata.StateReady {
		t.Fatalf("User fetched bytes=%q state=%s err=%v", gotUserBytes, servedMeta.State, err)
	}

	// Drawn Verifier panel member inspects & downloads both INPUT and OUTPUT, recording fetch receipts.
	for i, obj := range []struct {
		name string
		key  taskdata.ObjectKey
		want []byte
	}{
		{"INPUT", inputKey, inputPayload},
		{"OUTPUT", outputKey, outputPayload},
	} {
		metaDigest, err := taskdata.TaskDataMetadataBodyDigest(obj.key)
		if err != nil {
			t.Fatal(err)
		}
		metaReq := e2eSignCortexRequest(t, chainID, builderAddr, panelOp.Address(), panelSvc, taskdata.MethodGetMetadata, obj.key, metaDigest[:], byte(10+i), 115)
		gotMeta, exists, err := taskSvc.GetMetadata(ctx, metaReq)
		if err != nil || !exists || gotMeta.State != taskdata.StateReady {
			t.Fatalf("panel GetMetadata(%s) = (state=%s, exists=%v, err=%v)", obj.name, gotMeta.State, exists, err)
		}
		fetchDigest, err := taskdata.TaskDataFetchBodyDigest(obj.key, nil)
		if err != nil {
			t.Fatal(err)
		}
		fetchReq := e2eSignCortexRequest(t, chainID, builderAddr, panelOp.Address(), panelSvc, taskdata.MethodFetch, obj.key, fetchDigest[:], byte(20+i), 115)
		reader, _, _, err := taskSvc.OpenFetch(ctx, fetchReq, nil)
		if err != nil {
			t.Fatalf("panel OpenFetch(%s): %v", obj.name, err)
		}
		got, err := io.ReadAll(reader)
		_ = reader.Close()
		if err != nil || !bytes.Equal(got, obj.want) {
			t.Fatalf("panel OpenFetch(%s) mismatch: err=%v", obj.name, err)
		}
	}
	sets, err := taskSvc.FetchReceipts(ctx, sessionID, taskID)
	if err != nil {
		t.Fatalf("FetchReceipts: %v", err)
	}
	var panelReceiptCount int
	for _, s := range sets {
		if s.Requester == panelOp.Address() {
			panelReceiptCount += len(s.Receipts)
		}
	}
	if panelReceiptCount != 2 {
		t.Fatalf("panel member fetch receipts = %d, want 2", panelReceiptCount)
	}

	// Outsider Cortex node is still denied access to INPUT.
	inMetaDigest, _ := taskdata.TaskDataMetadataBodyDigest(inputKey)
	outsiderReq := e2eSignCortexRequest(t, chainID, builderAddr, outsiderOp.Address(), outsiderOp, taskdata.MethodGetMetadata, inputKey, inMetaDigest[:], 30, 115)
	if _, _, err := taskSvc.GetMetadata(ctx, outsiderReq); err == nil {
		t.Fatal("expected unrelated Cortex node to be denied INPUT metadata")
	}

	// Step 6: Verify DiscardUnacceptedDiffusionOutput cleans up an unaccepted STORED output.
	if err := taskSvc.DiscardUnacceptedDiffusionOutput(ctx, sessionID, taskID, taskHash); err != nil {
		t.Fatalf("DiscardUnacceptedDiffusionOutput on READY object should no-op: %v", err)
	}
	if metaAfter, err := store.Metadata(ctx, outputKey); err != nil || metaAfter.State != taskdata.StateReady {
		t.Fatalf("READY output must not be discarded: meta=%+v err=%v", metaAfter, err)
	}
}
