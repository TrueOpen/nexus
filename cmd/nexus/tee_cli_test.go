package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TrueOpen/wire/dispatch"
	voied25519 "github.com/oasisprotocol/curve25519-voi/primitives/ed25519"
	"github.com/oasisprotocol/curve25519-voi/primitives/ed25519/extra/ecvrf"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/dispatchdraw"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/tee"
)

type cliTestSealer struct{}

func (cliTestSealer) DeriveSealingKey(fieldSelect uint64) ([32]byte, error) {
	return sha256.Sum256(fmt.Appendf(nil, "cli-test-sealer:%d", fieldSelect)), nil
}

type fakeCLINonceReader struct {
	svc    *chaincli.ServiceKeyState
	svcErr error
	vrf    *chaincli.VrfKey
	vrfErr error
}

func (f *fakeCLINonceReader) QueryCurrentServiceKey(context.Context, string, string) (chaincli.ServiceKeyState, error) {
	if f.svcErr != nil {
		return chaincli.ServiceKeyState{}, f.svcErr
	}
	if f.svc == nil {
		return chaincli.ServiceKeyState{}, chaincli.ErrNotFound
	}
	return *f.svc, nil
}

func (f *fakeCLINonceReader) QueryVrfKey(context.Context, string, string) (chaincli.VrfKey, error) {
	if f.vrfErr != nil {
		return chaincli.VrfKey{}, f.vrfErr
	}
	if f.vrf == nil {
		return chaincli.VrfKey{}, chaincli.ErrNotFound
	}
	return *f.vrf, nil
}

func (f *fakeCLINonceReader) Stop(context.Context) error { return nil }

func setupTEERamfsTestConfig(t *testing.T, generateAccountKey bool, coldBuilderAddr string, grpcAddr string) (yamlPath, keyDir string) {
	t.Helper()
	root := t.TempDir()
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	ramDir := filepath.Join(realRoot, "ramfs")
	dataDir := filepath.Join(realRoot, "ramfs", "data")
	keyDir = filepath.Join(ramDir, "keys")
	cacheDir := filepath.Join(ramDir, "cache")
	loraDir := filepath.Join(ramDir, "loras")
	sealFile := filepath.Join(realRoot, "persist", "keys.sealed")

	mountsFile := filepath.Join(realRoot, "mounts")
	mountsBody := fmt.Sprintf(
		"/dev/sda1 / ext4 rw 0 0\nramfs %s ramfs rw,nosuid,nodev,mode=700 0 0\n",
		ramDir,
	)
	if err := os.WriteFile(mountsFile, []byte(mountsBody), 0o600); err != nil {
		t.Fatal(err)
	}

	prevProvider := newTEEHardwareProvider
	prevMounts := teeMountsFileOverride
	newTEEHardwareProvider = func(config.TEEConfig) (tee.QuoteProvider, tee.SealingKeyDeriver, error) {
		return nil, cliTestSealer{}, nil
	}
	teeMountsFileOverride = mountsFile
	t.Cleanup(func() {
		newTEEHardwareProvider = prevProvider
		teeMountsFileOverride = prevMounts
	})

	if grpcAddr == "" {
		grpcAddr = "https://rpc.trueopen.example:9090"
	}
	yamlBody := fmt.Sprintf(`data_dir: %q
security:
  mode: production
log:
  level: info
  format: json
chain:
  grpc_addr: %q
  chain_id: "trueopen-hub-localnet"
identity:
  bech32_prefix: "trueopen"
  builder_address: %q
  public_endpoint: "https://builder.example:8080"
ingress:
  listen_addr: "127.0.0.1:0"
  require_sdk_envelope: true
  tls:
    enabled: true
diffusion:
  lora_store:
    dir: %q
tee:
  enabled: true
  provider: "sev-guest"
  key_dir: %q
  cache_dir: %q
  seal_file: %q
  auto_generate_keys: true
  generate_account_key: %v
`, dataDir, grpcAddr, coldBuilderAddr, loraDir, keyDir, cacheDir, sealFile, generateAccountKey)

	yamlPath = filepath.Join(realRoot, "nexus.tee.yaml")
	if err := os.WriteFile(yamlPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	return yamlPath, keyDir
}

func TestTEEBootstrapAndPubkeysExportColdOperatorPoPsAndQueryNonces(t *testing.T) {
	coldOperator, err := signer.NewFromHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	yamlPath, keyDir := setupTEERamfsTestConfig(t, false, "", "")

	// 1. Cold-operator mode without builder_address must fail fast with actionable guidance.
	if _, err := executeBuilderCommand("--config", yamlPath, "tee", "bootstrap"); err == nil || !strings.Contains(err.Error(), "builder_address") {
		t.Fatalf("expected missing builder_address error, got %v", err)
	}

	// 2. Cold-operator `tee bootstrap --builder-address` generates hot keys in ramfs and exports valid PoPs.
	bootOut, err := executeBuilderCommand("--config", yamlPath, "tee", "bootstrap", "--builder-address", coldOperator.Address())
	if err != nil {
		t.Fatalf("tee bootstrap failed: %v\n%s", err, bootOut)
	}
	var bootSum tee.PublicIdentitySummary
	if err := json.Unmarshal([]byte(bootOut), &bootSum); err != nil {
		t.Fatalf("unmarshal bootstrap summary: %v\n%s", err, bootOut)
	}
	if bootSum.AccountPubKeyHex != "" {
		t.Fatalf("cold-operator bootstrap must NOT generate an in-TEE account key, got %q", bootSum.AccountPubKeyHex)
	}
	if bootSum.BuilderAddress != coldOperator.Address() || bootSum.ServiceAddress == "" || bootSum.ServiceAddress == coldOperator.Address() {
		t.Fatalf("unexpected identity summary: %+v", bootSum)
	}
	if bootSum.ServiceKeyProofHex == "" || bootSum.NextServiceKeyProofHex == "" || bootSum.VRFKeyPoPHex == "" {
		t.Fatalf("expected all registration proofs populated, got %+v", bootSum)
	}
	if bootSum.RegisterBuilderPayload == nil || bootSum.RegisterVRFKeyPayload == nil || bootSum.RotateServiceKeyPayload == nil {
		t.Fatalf("expected unsigned registration payload templates populated, got %+v", bootSum)
	}

	// Verify cryptographic validity of all three exported proofs against TrueOpen chain domains.
	svcPub, _ := hex.DecodeString(bootSum.ServicePubKeyHex)
	svcProof, _ := hex.DecodeString(bootSum.ServiceKeyProofHex)
	regDigest, err := nodecontract.ServiceRegistrationBytes(
		"trueopen-hub-localnet",
		sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER,
		coldOperator.Address(),
		svcPub,
		1,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatch.VerifyDigestSignature(svcPub, regDigest, svcProof); err != nil {
		t.Fatalf("service_key_proof_hex failed TRUEOPEN_SERVICE_REGISTRATION_V1 verification: %v", err)
	}

	nextPub, _ := hex.DecodeString(bootSum.NextServicePubKeyHex)
	nextProof, _ := hex.DecodeString(bootSum.NextServiceKeyProofHex)
	rotDigest, err := nodecontract.ServiceKeyRotationBytes(
		"trueopen-hub-localnet",
		sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER,
		coldOperator.Address(),
		nextPub,
		1,
		2,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatch.VerifyDigestSignature(nextPub, rotDigest, nextProof); err != nil {
		t.Fatalf("next_service_key_proof_hex failed TRUEOPEN_SERVICE_KEY_ROTATION_V1 verification: %v", err)
	}

	vrfPub, _ := hex.DecodeString(bootSum.VRFPubKeyHex)
	vrfPoP, _ := hex.DecodeString(bootSum.VRFKeyPoPHex)
	vrfDigest1, err := dispatchdraw.VRFKeyPoPDigest("trueopen-hub-localnet", coldOperator.Address(), vrfPub, 1)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := ecvrf.Verify(voied25519.PublicKey(vrfPub), vrfPoP, vrfDigest1[:]); !ok {
		t.Fatal("vrf_key_pop_hex failed ECVRF PoP nonce=1 verification")
	}

	// 3. Simulate host migration / new TEE keypair while chain already holds nonce=1 with an older service/VRF key:
	// `nexus tee pubkeys --query-nonces` must resolve existing ramfs keys (or unseal from seal_file after ramfs wipe!)
	// and export `service_rotation_proof_hex` (1 -> 2) plus VRF nonce=2 PoP.
	if err := os.RemoveAll(keyDir); err != nil {
		t.Fatal(err)
	}
	oldOnChainSvc, _ := signer.NewFromHex(strings.Repeat("55", 32), "trueopen")
	oldOnChainVRF := bytes.Repeat([]byte{0x77}, ed25519.PublicKeySize)
	prevReader := newTEENonceReader
	newTEENonceReader = func(*slog.Logger, config.ChainConfig) teeNonceReader {
		return &fakeCLINonceReader{
			svc: &chaincli.ServiceKeyState{
				ParticipantType:    servicekey.ParticipantBuilder,
				OperatorAddress:    coldOperator.Address(),
				ServicePubKey:      hex.EncodeToString(oldOnChainSvc.PubKeyCompressed()),
				AuthorizationNonce: 1,
			},
			vrf: &chaincli.VrfKey{
				ActivePubKey:       oldOnChainVRF,
				ActiveFromEpoch:    3,
				AuthorizationNonce: 1,
			},
		}
	}
	t.Cleanup(func() { newTEENonceReader = prevReader })

	pubOut, err := executeBuilderCommand("--config", yamlPath, "tee", "pubkeys", "--builder-address", coldOperator.Address(), "--query-nonces")
	if err != nil {
		t.Fatalf("tee pubkeys --query-nonces failed: %v\n%s", err, pubOut)
	}
	var pubSum tee.PublicIdentitySummary
	if err := json.Unmarshal([]byte(pubOut), &pubSum); err != nil {
		t.Fatalf("unmarshal pubkeys summary: %v\n%s", err, pubOut)
	}
	if pubSum.ServicePubKeyHex != bootSum.ServicePubKeyHex {
		t.Fatalf("unsealed service pubkey %q != bootstrapped %q", pubSum.ServicePubKeyHex, bootSum.ServicePubKeyHex)
	}
	if pubSum.ServiceRotationProofHex == "" || pubSum.RotateServiceKeyPayload == nil || pubSum.RotateServiceKeyPayload.NewServicePubKeyHex != bootSum.ServicePubKeyHex {
		t.Fatalf("expected post-migration RotateServiceKeyPayload for active local service key, got %+v", pubSum.RotateServiceKeyPayload)
	}
	migProof, _ := hex.DecodeString(pubSum.ServiceRotationProofHex)
	migDigest, err := nodecontract.ServiceKeyRotationBytes(
		"trueopen-hub-localnet",
		sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER,
		coldOperator.Address(),
		svcPub,
		1,
		2,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatch.VerifyDigestSignature(svcPub, migDigest, migProof); err != nil {
		t.Fatalf("service_rotation_proof_hex failed TRUEOPEN_SERVICE_KEY_ROTATION_V1 (1 -> 2) verification: %v", err)
	}
	if pubSum.VRFAuthorizationNonce != 2 {
		t.Fatalf("VRFAuthorizationNonce = %d, want 2", pubSum.VRFAuthorizationNonce)
	}
	vrfPoP2, _ := hex.DecodeString(pubSum.VRFKeyPoPHex)
	vrfDigest2, err := dispatchdraw.VRFKeyPoPDigest("trueopen-hub-localnet", coldOperator.Address(), vrfPub, 2)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := ecvrf.Verify(voied25519.PublicKey(vrfPub), vrfPoP2, vrfDigest2[:]); !ok {
		t.Fatal("rotated vrf_key_pop_hex failed nonce=2 verification")
	}

	// 4. In cold-operator mode, `nexus builder register` refuses with clear cold-wallet PoP export instructions.
	if _, err := executeBuilderCommand("--config", yamlPath, "builder", "register"); err == nil || !strings.Contains(err.Error(), "cold-operator mode") {
		t.Fatalf("expected cold-operator guidance on `builder register`, got %v", err)
	}
}

func TestBuilderRegisterAndRegisterVRFKeyResolveTEEKeyPaths(t *testing.T) {
	hubNode := &fakeStartNode{accept: true, chainID: "trueopen-hub-localnet"}
	hubGRPC, stopHub := startFakeStartNode(t, hubNode)
	defer stopHub()

	yamlPath, _ := setupTEERamfsTestConfig(t, true, "", hubGRPC)

	bootOut, err := executeBuilderCommand("--config", yamlPath, "tee", "bootstrap")
	if err != nil {
		t.Fatalf("self-contained tee bootstrap failed: %v\n%s", err, bootOut)
	}
	var sum tee.PublicIdentitySummary
	if err := json.Unmarshal([]byte(bootOut), &sum); err != nil {
		t.Fatal(err)
	}
	if sum.AccountPubKeyHex == "" || sum.AccountPubKeyHex == sum.ServicePubKeyHex {
		t.Fatalf("expected distinct account and service keys, got account=%q service=%q", sum.AccountPubKeyHex, sum.ServicePubKeyHex)
	}

	// 1. `nexus --config <tee.yaml> builder register` resolves account.keystore AND service.keystore from tee.key_dir
	// even though identity.* file fields are omitted in nexus.tee.yaml, and registers service_pubkey (NOT account_pubkey!).
	regOut, err := executeBuilderCommand("--config", yamlPath, "builder", "register")
	if err != nil {
		t.Fatalf("builder register with tee.enabled=true failed: %v\n%s", err, regOut)
	}
	hubNode.mu.Lock()
	registeredSvcPubHex := hex.EncodeToString(hubNode.servicePubKey)
	hubNode.mu.Unlock()
	if !strings.EqualFold(registeredSvcPubHex, sum.ServicePubKeyHex) {
		t.Fatalf("MsgRegisterBuilder service_pubkey = %q, want hot service key %q (account key was %q)",
			registeredSvcPubHex, sum.ServicePubKeyHex, sum.AccountPubKeyHex)
	}

	// 2. `builder register-vrf-key` with tee.enabled=true also resolves vrf.keystore + account.keystore automatically.
	cfg, _, err := loadCommandConfig(yamlPath, true, configOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	vrfHub := &fakeTEEVRFHub{expectedBuilder: sum.BuilderAddress}
	cmd := newBuilderCmdWithDeps(builderCommandDeps{
		newChain: func(*slog.Logger, config.ChainConfig) chaincli.Client { return vrfHub },
	})
	ctx := context.WithValue(context.Background(), cfgKey, cfg)
	ctx = context.WithValue(ctx, logKey, slog.New(slog.NewTextHandler(io.Discard, nil)))
	cmd.SetContext(ctx)
	var vrfOut bytes.Buffer
	cmd.SetOut(&vrfOut)
	cmd.SetErr(&vrfOut)
	cmd.SetArgs([]string{"register-vrf-key"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("builder register-vrf-key with tee.enabled=true failed: %v\n%s", err, vrfOut.String())
	}
	if !strings.Contains(vrfOut.String(), "vrf_pubkey: "+strings.ToLower(sum.VRFPubKeyHex)) {
		t.Fatalf("unexpected register-vrf-key output:\n%s", vrfOut.String())
	}
}

type fakeTEEVRFHub struct {
	chaincli.Client
	expectedBuilder string
	row             *chaincli.VrfKey
	broadcasts      [][]byte
}

func (h *fakeTEEVRFHub) QueryVrfKey(context.Context, string, string) (chaincli.VrfKey, error) {
	if h.row == nil {
		return chaincli.VrfKey{}, chaincli.ErrNotFound
	}
	return *h.row, nil
}

func (h *fakeTEEVRFHub) Simulate(context.Context, []byte) (chaincli.SimResult, error) {
	return chaincli.SimResult{}, chaincli.ErrNotSupportedOnChain
}

func (h *fakeTEEVRFHub) AccountInfo(context.Context, string) (chaincli.AccountInfo, error) {
	return chaincli.AccountInfo{AccountNumber: 1, Sequence: 0}, nil
}

func (h *fakeTEEVRFHub) BroadcastTx(_ context.Context, tx []byte) (chaincli.TxResult, error) {
	h.broadcasts = append(h.broadcasts, tx)
	sum := sha256.Sum256(tx)
	return chaincli.TxResult{TxHash: sum[:]}, nil
}

func (h *fakeTEEVRFHub) QueryTx(_ context.Context, txHash []byte) (chaincli.TxResult, error) {
	tx := h.broadcasts[len(h.broadcasts)-1]
	msg, err := chaincli.CheckRegisterVrfKeyTx(tx, h.expectedBuilder)
	if err != nil {
		return chaincli.TxResult{}, err
	}
	h.row = &chaincli.VrfKey{
		PendingPubKey:      msg.GetVrfPubkey(),
		PendingFromEpoch:   2,
		AuthorizationNonce: msg.GetVrfAuthorizationNonce(),
	}
	return chaincli.TxResult{TxHash: txHash, Height: 10, Code: 0}, nil
}
