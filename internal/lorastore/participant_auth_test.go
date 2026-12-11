package lorastore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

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
		DispatchTickets: mockDispatchTickets{
			"sess-lora/" + taskLoRA:   dispatchWinner,
			"sess-voice/" + taskVoice: dispatchWinner,
		},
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
		Limits:             Limits{MaxDownloadsPerRequester: 16},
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
	if code := status(t, makeRealSignedGet(t, srv.URL+"/v1/cas/voice/"+loraSHA, loraSHA, modelLoRA, 1, RPCMethodGetVoiceFile, chainID, builderAddr, dispatchWinner, dispatchPriv)); code != http.StatusNotFound {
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

	// 3. N-S4: PreDispatchTicket holder MUST NEVER gain download access (403 Forbidden), whereas genuine DispatchTicket WinnerWorker succeeds!
	if code := status(t, makeRealSignedGet(t, srv.URL+"/v1/loras/"+loraSHA, loraSHA, modelLoRA, 1, RPCMethodGetLoraFile, chainID, builderAddr, preDispatchWinner, preDispatchPriv)); code != http.StatusForbidden {
		t.Fatalf("PreDispatchTicket holder reading private LoRA got %d, want 403 Forbidden (N-S4)", code)
	}
	resp, err := http.DefaultClient.Do(makeRealSignedGet(t, srv.URL+"/v1/loras/"+loraSHA, loraSHA, modelLoRA, 1, RPCMethodGetLoraFile, chainID, builderAddr, dispatchWinner, dispatchPriv))
	if err != nil {
		t.Fatal(err)
	}
	gotLoRA, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Equal(gotLoRA, loraBytes) {
		t.Fatalf("DispatchTicket WinnerWorker failed LoRA read: status=%d", resp.StatusCode)
	}
	if code := status(t, makeRealSignedGet(t, srv.URL+"/v1/cas/voice/"+voiceSHA, voiceSHA, modelVoice, 1, RPCMethodGetVoiceFile, chainID, builderAddr, preDispatchWinner, preDispatchPriv)); code != http.StatusForbidden {
		t.Fatalf("PreDispatchTicket holder reading voice_prompt got %d, want 403", code)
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

func makeStandardCASAuthGet(
	t *testing.T,
	url, kind string,
	plainSHA [32]byte,
	taskID [32]byte,
	role string,
	priv *secp256k1.PrivateKey,
) *http.Request {
	t.Helper()
	ts := uint64(time.Now().Unix())
	sig := dispatch.SignCASParticipantAuth(priv, kind, plainSHA, taskID, role, ts)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(dispatch.HeaderCASPubKey, hex.EncodeToString(priv.PubKey().SerializeCompressed()))
	req.Header.Set(dispatch.HeaderCASTaskID, hex.EncodeToString(taskID[:]))
	req.Header.Set(dispatch.HeaderCASRole, role)
	req.Header.Set(dispatch.HeaderCASTimestamp, strconv.FormatUint(ts, 10))
	req.Header.Set(dispatch.HeaderCASSignature, hex.EncodeToString(sig))
	return req
}

func TestUnifiedMediaCASTVP1EnvelopeAndStandardCASAuthV1AcrossVoiceLoraAudioIn(t *testing.T) {
	winnerAddr, winnerPriv := makeTestOperator(t, 41)
	panelV1Addr, panelV1Priv := makeTestOperator(t, 42)
	panelV2Addr, _ := makeTestOperator(t, 43)
	panelV3Addr, _ := makeTestOperator(t, 44)
	outsiderAddr, outsiderPriv := makeTestOperator(t, 98)

	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	keyBook := &DirectSecp256k1KeyBook{
		OperatorPubs: map[string][]byte{
			winnerAddr:   winnerPriv.PubKey().SerializeCompressed(),
			panelV1Addr:  panelV1Priv.PubKey().SerializeCompressed(),
			outsiderAddr: outsiderPriv.PubKey().SerializeCompressed(),
		},
	}

	taskID := sha256.Sum256([]byte("task-unified-cas-tvp1"))
	taskHex := hex.EncodeToString(taskID[:])

	strictAuth := &StrictTaskParticipantAuthorizer{
		Store:              st,
		Verifier:           keyBook,
		PreDispatchTickets: mockPreDispatch{taskHex: outsiderAddr},
		DispatchTickets:    mockDispatchTickets{"/" + taskHex: winnerAddr, "*/" + taskHex: winnerAddr},
		Panel: mockHPlus2Panel{
			"*/" + taskHex: {panelV1Addr, panelV2Addr, panelV3Addr},
		},
	}

	h := &Handlers{
		Store:              st,
		Token:              "cas-gateway-token",
		DownloadAuth:       strictAuth,
		RequireParticipant: true,
	}
	srv := serve(t, h)

	cek := sha256.Sum256([]byte("tvp1-cek-secret"))

	for _, tc := range []struct {
		kind      string
		putPrefix string
		getPrefix string
		plaintext []byte
		alg       byte
	}{
		{
			kind:      AssetKindVoice,
			putPrefix: "/cas/voice/",
			getPrefix: "/v1/cas/voice/",
			plaintext: []byte("biometric-voice-prompt-2048d-embedding-raw"),
			alg:       dispatch.TVP1AlgChaCha20Poly1305,
		},
		{
			kind:      AssetKindLoRA,
			putPrefix: "/v1/cas/lora/",
			getPrefix: "/cas/lora/",
			plaintext: []byte("private-safetensors-rank16-lora-adapter"),
			alg:       dispatch.TVP1AlgAES256GCM,
		},
		{
			kind:      AssetKindAudioIn,
			putPrefix: "/cas/audio-in/",
			getPrefix: "/cas/audio-in/",
			plaintext: []byte("private-customer-speech-audio-in-pcm16"),
			alg:       dispatch.TVP1AlgChaCha20Poly1305,
		},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			envelope, plainSHA, err := dispatch.SealTVP1Envelope(tc.alg, cek, tc.kind, tc.plaintext)
			if err != nil {
				t.Fatal(err)
			}
			plainHex := hex.EncodeToString(plainSHA[:])

			// Upload TVP1 ciphertext envelope addressed by plainSHA with X-TrueOpen-Cas-Task-Id binding.
			putReq, _ := http.NewRequest(http.MethodPut, srv.URL+tc.putPrefix+plainHex, bytes.NewReader(envelope))
			putReq.Header.Set("Authorization", "Bearer cas-gateway-token")
			putReq.Header.Set(dispatch.HeaderCASTaskID, taskHex)
			putResp, err := http.DefaultClient.Do(putReq)
			if err != nil {
				t.Fatal(err)
			}
			_ = putResp.Body.Close()
			if putResp.StatusCode != http.StatusOK {
				t.Fatalf("PUT %s TVP1 failed: status=%d", tc.putPrefix, putResp.StatusCode)
			}

			// 1. WinnerWorker with TRUEOPEN_CAS_AUTH_V1 reads verbatim TVP1 envelope via both /cas/ and /v1/cas/!
			for _, prefix := range []string{"/cas/" + tc.kind + "/", "/v1/cas/" + tc.kind + "/"} {
				reqW := makeStandardCASAuthGet(t, srv.URL+prefix+plainHex, tc.kind, plainSHA, taskID, dispatch.CASRoleWinnerWorker, winnerPriv)
				respW, err := http.DefaultClient.Do(reqW)
				if err != nil {
					t.Fatal(err)
				}
				gotEnvelope, _ := io.ReadAll(respW.Body)
				_ = respW.Body.Close()
				if respW.StatusCode != http.StatusOK || !bytes.Equal(gotEnvelope, envelope) {
					t.Fatalf("WinnerWorker GET %s status=%d len=%d wantLen=%d", prefix, respW.StatusCode, len(gotEnvelope), len(envelope))
				}
				opened, openErr := dispatch.OpenTVP1Envelope(cek, tc.kind, plainSHA, gotEnvelope)
				if openErr != nil || !bytes.Equal(opened, tc.plaintext) {
					t.Fatalf("OpenTVP1Envelope failed: %v", openErr)
				}
			}

			// 2. Drawn H+2 3-Verifier Panel member reads verbatim TVP1 envelope via TRUEOPEN_CAS_AUTH_V1!
			reqV := makeStandardCASAuthGet(t, srv.URL+tc.getPrefix+plainHex, tc.kind, plainSHA, taskID, dispatch.CASRolePanelVerifier, panelV1Priv)
			if code := status(t, reqV); code != http.StatusOK {
				t.Fatalf("PanelVerifier GET %s status=%d, want 200", tc.getPrefix, code)
			}

			// 3. Non-participant miner MUST receive 403 Forbidden!
			reqOutW := makeStandardCASAuthGet(t, srv.URL+tc.getPrefix+plainHex, tc.kind, plainSHA, taskID, dispatch.CASRoleWinnerWorker, outsiderPriv)
			if code := status(t, reqOutW); code != http.StatusForbidden {
				t.Fatalf("non-participant claiming winner_worker got %d, want 403 Forbidden", code)
			}
			reqOutV := makeStandardCASAuthGet(t, srv.URL+tc.getPrefix+plainHex, tc.kind, plainSHA, taskID, dispatch.CASRolePanelVerifier, outsiderPriv)
			if code := status(t, reqOutV); code != http.StatusForbidden {
				t.Fatalf("non-participant claiming panel_verifier got %d, want 403 Forbidden", code)
			}

			// 4. Role spoofing (PanelVerifier claiming winner_worker) MUST receive 403 Forbidden!
			reqSpoof := makeStandardCASAuthGet(t, srv.URL+tc.getPrefix+plainHex, tc.kind, plainSHA, taskID, dispatch.CASRoleWinnerWorker, panelV1Priv)
			if code := status(t, reqSpoof); code != http.StatusForbidden {
				t.Fatalf("panel_verifier spoofing winner_worker got %d, want 403 Forbidden", code)
			}

			// 5. Tampered signature MUST receive 401 Unauthorized!
			reqBadSig := makeStandardCASAuthGet(t, srv.URL+tc.getPrefix+plainHex, tc.kind, plainSHA, taskID, dispatch.CASRoleWinnerWorker, winnerPriv)
			reqBadSig.Header.Set(dispatch.HeaderCASSignature, strings.Repeat("00", 64))
			if code := status(t, reqBadSig); code != http.StatusUnauthorized {
				t.Fatalf("forged CAS signature got %d, want 401 Unauthorized", code)
			}
		})
	}
}
