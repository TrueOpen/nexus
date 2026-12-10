package lorastore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/TrueOpen/wire/dispatch"
	"github.com/cosmos/btcutil/bech32"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func makeTestOperator(t *testing.T, seed byte) (string, *secp256k1.PrivateKey) {
	t.Helper()
	privBytes := sha256.Sum256([]byte{'c', 'o', 'r', 't', 'e', 'x', seed})
	priv := secp256k1.PrivKeyFromBytes(privBytes[:])
	addrBytes := sha256.Sum256(priv.PubKey().SerializeCompressed())
	conv, err := bech32.ConvertBits(addrBytes[:20], 8, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := bech32.Encode("trueopen", conv)
	if err != nil {
		t.Fatal(err)
	}
	return addr, priv
}

type mockPreDispatch map[string]string

func (m mockPreDispatch) HasActivePreDispatchTicket(taskIDHex string, workerOperator string) bool {
	return m[strings.ToLower(taskIDHex)] == workerOperator
}

type mockDispatchTickets map[string]string // "session/task" -> worker

func (m mockDispatchTickets) IsWinningDispatchWorker(sessionID, taskID, operator string) bool {
	return m[sessionID+"/"+taskID] == operator
}

type mockHPlus2Panel map[string][3]string // "session/task" -> {V1, V2, V3}

func (m mockHPlus2Panel) IsTaskParticipant(_ context.Context, sessionID, taskID, operator string) (bool, error) {
	panel, ok := m[sessionID+"/"+taskID]
	if !ok {
		return false, nil
	}
	for _, v := range panel {
		if v == operator && v != "" {
			return true, nil
		}
	}
	return false, nil
}

func makeRealSignedGet(
	t *testing.T,
	url, sha, modelID string,
	version uint32,
	rpcMethod, chainID, builderAddr, requesterAddr string,
	priv *secp256k1.PrivateKey,
) *http.Request {
	t.Helper()
	bodyDigest, err := DownloadBodyDigest(rpcMethod, sha, modelID, version)
	if err != nil {
		t.Fatal(err)
	}
	auth := RequestAuthJSON{
		SchemaVersion:             1,
		ChainID:                   chainID,
		BuilderOperatorAddress:    builderAddr,
		RPCMethod:                 rpcMethod,
		BodyDigest:                hex.EncodeToString(bodyDigest[:]),
		RequesterAddress:          requesterAddr,
		ServiceAuthorizationNonce: 7,
		RequestNonce:              strings.Repeat("ab", 16),
		ExpiryHeight:              500,
	}
	sigDigest := SigningDigestForRequestAuth(auth)
	auth.Signature = hex.EncodeToString(dispatch.SignDigest(priv, sigDigest))

	encoded, err := EncodeRequestAuth(auth)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(RequestAuthHeader, encoded)
	req.Header.Set(ModelIDHeader, modelID)
	req.Header.Set(ProfileVersionHeader, "1")
	return req
}

func TestStrictTaskParticipantAuthForPrivateLoRAAndBiometricVoiceCAS(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	builderAddr, _ := makeTestOperator(t, 1)
	preDispatchWinner, preDispatchPriv := makeTestOperator(t, 2)
	dispatchWinner, dispatchPriv := makeTestOperator(t, 3)
	panelV1, panelV1Priv := makeTestOperator(t, 4)
	panelV2, _ := makeTestOperator(t, 5)
	panelV3, panelV3Priv := makeTestOperator(t, 6)
	// Registered staked miner who supports the exact model on chain, but is NOT on this task!
	otherRegisteredMiner, otherMinerPriv := makeTestOperator(t, 99)

	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	modelLoRA := strings.Repeat("aa", 32)
	modelVoice := strings.Repeat("bb", 32)

	keyBook := &DirectSecp256k1KeyBook{
		ChainID:     chainID,
		BuilderAddr: builderAddr,
		OperatorPubs: map[string][]byte{
			preDispatchWinner:    preDispatchPriv.PubKey().SerializeCompressed(),
			dispatchWinner:       dispatchPriv.PubKey().SerializeCompressed(),
			panelV1:              panelV1Priv.PubKey().SerializeCompressed(),
			panelV3:              panelV3Priv.PubKey().SerializeCompressed(),
			otherRegisteredMiner: otherMinerPriv.PubKey().SerializeCompressed(),
		},
		Registrations: map[string]string{
			modelLoRA + "@1":  regA,
			modelVoice + "@1": regB,
		},
	}

	taskLoRA := strings.Repeat("10", 32)
	taskVoice := strings.Repeat("20", 32)

	strictAuth := &StrictTaskParticipantAuthorizer{
		Store:              st,
		Verifier:           keyBook,
		PreDispatchTickets: mockPreDispatch{taskLoRA: preDispatchWinner},
		DispatchTickets:    mockDispatchTickets{"sess-voice/" + taskVoice: dispatchWinner},
		Panel: mockHPlus2Panel{
			"sess-lora/" + taskLoRA:   {panelV1, panelV2, panelV3},
			"sess-voice/" + taskVoice: {panelV1, panelV2, panelV3},
		},
	}

	h := &Handlers{
		Store:              st,
		Token:              "gateway-upload-token",
		DownloadAuth:       strictAuth,
		RequireParticipant: true,
	}
	srv := serve(t, h)

	// 1. Upload private LoRA via /v1/loras/{sha256} and encrypted biometric voice_prompt via /v1/cas/voice/{sha256}.
	loraBytes := []byte("private-customer-safetensors-lora-weights")
	loraSHA := hashOf(loraBytes)
	if code, _ := put(t, srv.URL+"/v1/loras/"+loraSHA, "gateway-upload-token", regA, loraBytes); code != http.StatusOK {
		t.Fatalf("PUT private LoRA failed: %d", code)
	}

	voiceBytes := []byte("encrypted-qwen3-tts-biometric-2048d-spk-emb-and-ref-codes")
	voiceSHA := hashOf(voiceBytes)
	if code, _ := put(t, srv.URL+"/v1/cas/voice/"+voiceSHA, "gateway-upload-token", regB, voiceBytes); code != http.StatusOK {
		t.Fatalf("PUT biometric cas/voice failed: %d", code)
	}

	// Cross-kind isolation: voice SHA must NOT be readable via /v1/loras/, nor LoRA via /v1/cas/voice/!
	if err := st.AddRef(loraSHA, "sess-lora", taskLoRA); err != nil {
		t.Fatal(err)
	}
	if code := status(t, makeRealSignedGet(t, srv.URL+"/v1/cas/voice/"+loraSHA, loraSHA, modelLoRA, 1, RPCMethodGetVoiceFile, chainID, builderAddr, preDispatchWinner, preDispatchPriv)); code != http.StatusNotFound {
		t.Fatalf("LoRA SHA accessed through cas/voice route returned %d, want 404", code)
	}

	// Before taskVoice names voiceSHA: even a valid miner must get 403 Forbidden (orphan private voice prompt).
	if code := status(t, makeRealSignedGet(t, srv.URL+"/v1/cas/voice/"+voiceSHA, voiceSHA, modelVoice, 1, RPCMethodGetVoiceFile, chainID, builderAddr, dispatchWinner, dispatchPriv)); code != http.StatusForbidden {
		t.Fatalf("unreferenced biometric voice prompt returned %d, want 403 Forbidden", code)
	}

	if err := st.AddRef(voiceSHA, "sess-voice", taskVoice); err != nil {
		t.Fatal(err)
	}

	// 2. Non-participant registered miner MUST receive 403 Forbidden on BOTH private LoRA and biometric cas/voice!
	for _, tc := range []struct {
		name, url, sha, model, rpc string
	}{
		{"LoRA file", srv.URL + "/v1/loras/" + loraSHA, loraSHA, modelLoRA, RPCMethodGetLoraFile},
		{"LoRA meta", srv.URL + "/v1/loras/" + loraSHA + "/meta", loraSHA, modelLoRA, RPCMethodGetLoraMeta},
		{"Voice file", srv.URL + "/v1/cas/voice/" + voiceSHA, voiceSHA, modelVoice, RPCMethodGetVoiceFile},
		{"Voice alias", srv.URL + "/cas/voice/" + voiceSHA, voiceSHA, modelVoice, RPCMethodGetVoiceFile},
		{"Voice meta", srv.URL + "/v1/cas/voice/" + voiceSHA + "/meta", voiceSHA, modelVoice, RPCMethodGetVoiceMeta},
	} {
		code := status(t, makeRealSignedGet(t, tc.url, tc.sha, tc.model, 1, tc.rpc, chainID, builderAddr, otherRegisteredMiner, otherMinerPriv))
		if code != http.StatusForbidden {
			t.Fatalf("%s: non-participant registered miner got HTTP %d, want 403 Forbidden", tc.name, code)
		}
	}

	// 3. WinnerWorker with PreDispatchTicket reads private LoRA (200 OK), but gets 403 Forbidden on another task's voice_prompt!
	resp, err := http.DefaultClient.Do(makeRealSignedGet(t, srv.URL+"/v1/loras/"+loraSHA, loraSHA, modelLoRA, 1, RPCMethodGetLoraFile, chainID, builderAddr, preDispatchWinner, preDispatchPriv))
	if err != nil {
		t.Fatal(err)
	}
	gotLoRA, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(gotLoRA, loraBytes) {
		t.Fatalf("PreDispatchTicket WinnerWorker failed LoRA read: status=%d", resp.StatusCode)
	}
	if code := status(t, makeRealSignedGet(t, srv.URL+"/v1/cas/voice/"+voiceSHA, voiceSHA, modelVoice, 1, RPCMethodGetVoiceFile, chainID, builderAddr, preDispatchWinner, preDispatchPriv)); code != http.StatusForbidden {
		t.Fatalf("LoRA WinnerWorker reading unrelated voice_prompt got %d, want 403", code)
	}

	// 4. WinnerWorker with DispatchTicket reads biometric cas/voice (200 OK)!
	respV, err := http.DefaultClient.Do(makeRealSignedGet(t, srv.URL+"/cas/voice/"+voiceSHA, voiceSHA, modelVoice, 1, RPCMethodGetVoiceFile, chainID, builderAddr, dispatchWinner, dispatchPriv))
	if err != nil {
		t.Fatal(err)
	}
	gotVoice, _ := io.ReadAll(respV.Body)
	_ = respV.Body.Close()
	if respV.StatusCode != http.StatusOK || !bytes.Equal(gotVoice, voiceBytes) {
		t.Fatalf("DispatchTicket WinnerWorker failed cas/voice read: status=%d", respV.StatusCode)
	}

	// 5. Drawn H+2 3-Verifier Panel members {V1, V3} read private LoRA & cas/voice concurrently under -race!
	var wg sync.WaitGroup
	for g := 0; g < 12; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%3 == 0 {
				// Non-participant attacker probing concurrently -> always 403!
				c := status(t, makeRealSignedGet(t, srv.URL+"/v1/cas/voice/"+voiceSHA, voiceSHA, modelVoice, 1, RPCMethodGetVoiceFile, chainID, builderAddr, otherRegisteredMiner, otherMinerPriv))
				if c != http.StatusForbidden {
					t.Errorf("concurrent non-participant got %d, want 403", c)
				}
				return
			}
			c1 := status(t, makeRealSignedGet(t, srv.URL+"/v1/loras/"+loraSHA, loraSHA, modelLoRA, 1, RPCMethodGetLoraFile, chainID, builderAddr, panelV1, panelV1Priv))
			c2 := status(t, makeRealSignedGet(t, srv.URL+"/v1/cas/voice/"+voiceSHA, voiceSHA, modelVoice, 1, RPCMethodGetVoiceFile, chainID, builderAddr, panelV3, panelV3Priv))
			if c1 != http.StatusOK || c2 != http.StatusOK {
				t.Errorf("concurrent H+2 panel verifier failed: lora=%d voice=%d", c1, c2)
			}
		}(g)
	}
	wg.Wait()
}
