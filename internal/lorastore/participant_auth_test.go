package lorastore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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
	// R2-NW-07: Ownerless PUT /v1/cas/voice/<sha> MUST be rejected with 400 missing_cas_owner!
	if code, _ := put(t, srv.URL+"/v1/cas/voice/"+voiceSHA, "gateway-upload-token", regB, voiceBytes); code != http.StatusBadRequest {
		t.Fatalf("ownerless PUT cas/voice got %d, want 400 Bad Request (R2-NW-07)", code)
	}
	voicePutReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/cas/voice/"+voiceSHA, bytes.NewReader(voiceBytes))
	voicePutReq.Header.Set("Authorization", "Bearer gateway-upload-token")
	voicePutReq.Header.Set(CheckedRegistrationsHeader, regB)
	voicePutReq.Header.Set(CASOwnerHeader, builderAddr)
	if code := status(t, voicePutReq); code != http.StatusOK {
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

func TestUnifiedMediaCASTVP2AsymmetricEnvelopeAtRestEncryptionAndQuotas(t *testing.T) {
	winnerAddr, winnerPriv := makeTestOperator(t, 41)
	panelV1Addr, panelV1Priv := makeTestOperator(t, 42)
	panelV2Addr, _ := makeTestOperator(t, 43)
	panelV3Addr, _ := makeTestOperator(t, 44)
	outsiderAddr, outsiderPriv := makeTestOperator(t, 98)

	dir := t.TempDir()
	st, err := Open(dir)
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

	taskID := sha256.Sum256([]byte("task-unified-cas-tvp2"))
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

	// NX-S6: Unauthenticated and non-participant probes on nonexistent SHA MUST return 401/403 BEFORE 404!
	missingSHA := sha256.Sum256([]byte("never-uploaded-secret-recording"))
	missingHex := hex.EncodeToString(missingSHA[:])
	unauthReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v1/cas/audio-in/"+missingHex, nil)
	if code := status(t, unauthReq); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated probe on missing SHA got %d, want 401 Unauthorized (NX-S6)", code)
	}
	outsiderProbe := makeStandardCASAuthGet(t, srv.URL+"/v1/cas/audio-in/"+missingHex, AssetKindAudioIn, missingSHA, taskID, dispatch.CASRoleWinnerWorker, outsiderPriv)
	if code := status(t, outsiderProbe); code != http.StatusForbidden {
		t.Fatalf("authenticated non-participant probe on missing SHA got %d, want 403 Forbidden (NX-S6)", code)
	}

	// NX-S4: TVP1 magic-sniffing SHA-256 bypass MUST be rejected with 400 Bad Request!
	cek := sha256.Sum256([]byte("legacy-tvp1-cek"))
	tvp1Env, tvp1PlainSHA, err := dispatch.SealTVP1Envelope(dispatch.TVP1AlgAES256GCM, cek, AssetKindVoice, []byte("tvp1-bypass-attempt"))
	if err != nil {
		t.Fatal(err)
	}
	tvp1Hex := hex.EncodeToString(tvp1PlainSHA[:])
	badTVP1Req, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/cas/voice/"+tvp1Hex, bytes.NewReader(tvp1Env))
	badTVP1Req.Header.Set("Authorization", "Bearer cas-gateway-token")
	badTVP1Req.Header.Set(CASOwnerHeader, winnerAddr)
	if code := status(t, badTVP1Req); code != http.StatusBadRequest {
		t.Fatalf("PUT TVP1 envelope bypassing plaintext SHA-256 got %d, want 400 Bad Request (NX-S4)", code)
	}

	for _, tc := range []struct {
		kind      string
		putPrefix string
		getPrefix string
		plaintext []byte
	}{
		{
			kind:      AssetKindVoice,
			putPrefix: "/cas/voice/",
			getPrefix: "/v1/cas/voice/",
			plaintext: []byte("biometric-voice-prompt-2048d-embedding-raw"),
		},
		{
			kind:      AssetKindLoRA,
			putPrefix: "/v1/cas/lora/",
			getPrefix: "/cas/lora/",
			plaintext: []byte("private-safetensors-rank16-lora-adapter"),
		},
		{
			kind:      AssetKindAudioIn,
			putPrefix: "/cas/audio-in/",
			getPrefix: "/cas/audio-in/",
			plaintext: []byte("TVP1\x01-prefixed-raw-plaintext-whose-sha256-matches-url"),
		},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			plainSHA := sha256.Sum256(tc.plaintext)
			plainHex := hex.EncodeToString(plainSHA[:])

			putReq, _ := http.NewRequest(http.MethodPut, srv.URL+tc.putPrefix+plainHex, bytes.NewReader(tc.plaintext))
			putReq.Header.Set("Authorization", "Bearer cas-gateway-token")
			putReq.Header.Set(CASOwnerHeader, winnerAddr)
			putReq.Header.Set(dispatch.HeaderCASTaskID, taskHex)
			if tc.kind == AssetKindAudioIn {
				putReq.Header.Set(CASAudioChunksHeader, "2")
			}
			putResp, err := http.DefaultClient.Do(putReq)
			if err != nil {
				t.Fatal(err)
			}
			_ = putResp.Body.Close()
			if putResp.StatusCode != http.StatusOK {
				t.Fatalf("PUT %s plaintext failed: status=%d", tc.putPrefix, putResp.StatusCode)
			}

			// Verify private object is encrypted at rest on disk (not raw plaintext)!
			meta, err := st.Meta(plainHex)
			if err != nil || !meta.EncryptedAtRest {
				t.Fatalf("expected private %s encrypted at rest: meta=%+v err=%v", tc.kind, meta, err)
			}

			// 1. WinnerWorker with CASAuthV1 receives a fresh asymmetric TVP2 envelope addressed ONLY to winnerPriv!
			for _, prefix := range []string{"/cas/" + tc.kind + "/", "/v1/cas/" + tc.kind + "/"} {
				reqW := makeStandardCASAuthGet(t, srv.URL+prefix+plainHex, tc.kind, plainSHA, taskID, dispatch.CASRoleWinnerWorker, winnerPriv)
				respW, err := http.DefaultClient.Do(reqW)
				if err != nil {
					t.Fatal(err)
				}
				gotEnvelope, _ := io.ReadAll(respW.Body)
				_ = respW.Body.Close()
				if respW.StatusCode != http.StatusOK {
					t.Fatalf("WinnerWorker GET %s status=%d", prefix, respW.StatusCode)
				}
				if string(gotEnvelope[:4]) != TVP2EnvelopeMagic || gotEnvelope[4] != TVP2AlgSecp256k1ChunkedAES256GCM {
					t.Fatalf("expected TVP2 chunked streaming envelope magic+alg (0x02), got %x", gotEnvelope[:min(8, len(gotEnvelope))])
				}
				wantLen := TVP2HeaderBytes + dispatch.TVP2ChunkFrameHeaderBytes + len(tc.plaintext) + TVP2GCMTagBytes
				if len(gotEnvelope) != wantLen {
					t.Fatalf("TVP2 streaming envelope len=%d, want %d", len(gotEnvelope), wantLen)
				}
				opened, openErr := OpenTVP2Envelope(winnerPriv, tc.kind, plainHex, gotEnvelope)
				if openErr != nil || !bytes.Equal(opened, tc.plaintext) {
					t.Fatalf("OpenTVP2Envelope(winnerPriv) failed: %v", openErr)
				}
				// Another participant's key MUST NOT be able to decrypt winnerPriv's TVP2 envelope!
				if _, wrongKeyErr := OpenTVP2Envelope(panelV1Priv, tc.kind, plainHex, gotEnvelope); wrongKeyErr == nil {
					t.Fatal("panelV1Priv decrypted TVP2 envelope sealed for winnerPriv!")
				}
			}

			// 2. Drawn H+2 3-Verifier Panel member receives its own TVP2 envelope addressed to panelV1Priv!
			reqV := makeStandardCASAuthGet(t, srv.URL+tc.getPrefix+plainHex, tc.kind, plainSHA, taskID, dispatch.CASRolePanelVerifier, panelV1Priv)
			respV, err := http.DefaultClient.Do(reqV)
			if err != nil {
				t.Fatal(err)
			}
			verifierEnv, _ := io.ReadAll(respV.Body)
			_ = respV.Body.Close()
			if respV.StatusCode != http.StatusOK {
				t.Fatalf("PanelVerifier GET %s status=%d, want 200", tc.getPrefix, respV.StatusCode)
			}
			openedV, err := OpenTVP2Envelope(panelV1Priv, tc.kind, plainHex, verifierEnv)
			if err != nil || !bytes.Equal(openedV, tc.plaintext) {
				t.Fatalf("OpenTVP2Envelope(panelV1Priv) failed: %v", err)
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

	// NX-F2: Verify dedicated upload concurrency and quota separation by kind!
	// Occupy BOTH LoRA upload slots (DefaultMaxConcurrentUploads == 2), then confirm audio-in and voice uploads STILL succeed!
	h.uploads <- struct{}{}
	h.uploads <- struct{}{}
	defer func() {
		<-h.uploads
		<-h.uploads
	}()
	loraBlockedBody := []byte("third-concurrent-lora")
	loraBlockedReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/loras/"+hashOf(loraBlockedBody), bytes.NewReader(loraBlockedBody))
	loraBlockedReq.Header.Set("Authorization", "Bearer cas-gateway-token")
	loraBlockedReq.Header.Set(CheckedRegistrationsHeader, regA)
	if code := status(t, loraBlockedReq); code != http.StatusServiceUnavailable {
		t.Fatalf("3rd concurrent LoRA upload got %d, want 503", code)
	}
	fastAudioBody := []byte("unblocked-small-asr-audio")
	fastAudioReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/cas/audio-in/"+hashOf(fastAudioBody), bytes.NewReader(fastAudioBody))
	fastAudioReq.Header.Set("Authorization", "Bearer cas-gateway-token")
	fastAudioReq.Header.Set(CASOwnerHeader, winnerAddr)
	fastAudioReq.Header.Set(CASAudioChunksHeader, "1")
	if code := status(t, fastAudioReq); code != http.StatusOK {
		t.Fatalf("audio-in upload blocked by concurrent LoRA uploads: got %d, want 200 OK (NX-F2)", code)
	}
	// Oversized >32 MiB voice/audio-in Content-Length rejected with 413 Request Entity Too Large (NX-F2)!
	oversizedAudioReq := httptest.NewRequest(http.MethodPut, "/v1/cas/audio-in/"+strings.Repeat("1", 64), io.LimitReader(zeroReader{}, MaxAudioInFileBytes+1))
	oversizedAudioReq.ContentLength = MaxAudioInFileBytes + 1
	oversizedAudioReq.Header.Set("Authorization", "Bearer cas-gateway-token")
	oversizedRec := httptest.NewRecorder()
	srv.Config.Handler.ServeHTTP(oversizedRec, oversizedAudioReq)
	if oversizedRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf(">32 MiB audio-in upload got %d, want 413 (NX-F2)", oversizedRec.Code)
	}
	if _, err := st.PutKindAs(strings.Repeat("1", 64), AssetKindAudioIn, io.LimitReader(zeroReader{}, MaxAudioInFileBytes+1), nil, ""); err != ErrTooLarge {
		t.Fatalf("streamed >32 MiB audio-in PutKindAs got err=%v, want ErrTooLarge (NX-F2)", err)
	}
}

func TestCASAuthV2ReplayHardeningAnd5MinuteSkew(t *testing.T) {
	if MaxCASAuthClockSkew != 5*time.Minute {
		t.Fatalf("MaxCASAuthClockSkew = %v, want 5m (NX-S5)", MaxCASAuthClockSkew)
	}
	const chainID = "trueopen-devnet-1"
	winnerAddr, winnerPriv := makeTestOperator(t, 61)
	winnerPub := winnerPriv.PubKey().SerializeCompressed()

	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	voicePlain := []byte(`{"mode":"xvec","spk_emb":"AAAA"}`)
	voiceSHA := sha256.Sum256(voicePlain)
	voiceHex := hex.EncodeToString(voiceSHA[:])
	taskID := sha256.Sum256([]byte("task-casauth-v2"))
	taskHex := hex.EncodeToString(taskID[:])

	if _, err := st.PutKindWithOptions(voiceHex, AssetKindVoice, bytes.NewReader(voicePlain), PutOptions{
		Owner:        winnerAddr,
		Private:      true,
		VoiceChecked: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.BindTaskRefKind(voiceHex, AssetKindVoice, "*", taskHex); err != nil {
		t.Fatal(err)
	}

	keyBook := &DirectSecp256k1KeyBook{
		OperatorPubs: map[string][]byte{winnerAddr: winnerPub},
	}
	strictAuth := &StrictTaskParticipantAuthorizer{
		Store:           st,
		Verifier:        keyBook,
		DispatchTickets: mockDispatchTickets{"*/" + taskHex: winnerAddr},
	}
	h := &Handlers{
		Store:              st,
		Token:              "cas-v2-token",
		ChainID:            chainID,
		DownloadAuth:       strictAuth,
		RequireParticipant: true,
	}
	srv := serve(t, h)
	targetHost := strings.TrimPrefix(srv.URL, "http://")
	filePath := "/v1/cas/voice/" + voiceHex
	aliasPath := "/cas/voice/" + voiceHex
	metaPath := "/v1/cas/voice/" + voiceHex + "/meta"
	nowUnix := uint64(time.Now().Unix())

	makeV2Req := func(reqMethod, urlPath, sigChainID, sigHost, sigMethod, sigPath string, ts uint64) *http.Request {
		t.Helper()
		sig, sErr := dispatch.SignCASParticipantAuthV2(
			winnerPriv,
			sigChainID,
			sigHost,
			sigMethod,
			sigPath,
			AssetKindVoice,
			voiceSHA,
			taskID,
			dispatch.CASRoleWinnerWorker,
			winnerPub,
			ts,
		)
		if sErr != nil {
			t.Fatal(sErr)
		}
		req, rErr := http.NewRequest(reqMethod, srv.URL+urlPath, nil)
		if rErr != nil {
			t.Fatal(rErr)
		}
		req.Header.Set(dispatch.HeaderCASAuthVersion, dispatch.CASAuthVersionV2)
		req.Header.Set(HeaderCASChainID, sigChainID)
		req.Header.Set(dispatch.HeaderCASPubKey, hex.EncodeToString(winnerPub))
		req.Header.Set(dispatch.HeaderCASTaskID, taskHex)
		req.Header.Set(dispatch.HeaderCASRole, dispatch.CASRoleWinnerWorker)
		req.Header.Set(dispatch.HeaderCASTimestamp, strconv.FormatUint(ts, 10))
		req.Header.Set(dispatch.HeaderCASSignature, hex.EncodeToString(sig[:]))
		return req
	}

	// 1. Exact V2 signature (chainID + targetHost + GET + filePath, within 300s) succeeds and returns TVP2 envelope!
	okResp, err := http.DefaultClient.Do(makeV2Req(http.MethodGet, filePath, chainID, targetHost, http.MethodGet, filePath, nowUnix-30))
	if err != nil {
		t.Fatal(err)
	}
	okEnv, _ := io.ReadAll(okResp.Body)
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("valid CASAuthV2 GET status = %d, want 200 (body=%s)", okResp.StatusCode, string(okEnv))
	}
	opened, err := OpenTVP2Envelope(winnerPriv, AssetKindVoice, voiceHex, okEnv)
	if err != nil || !bytes.Equal(opened, voicePlain) {
		t.Fatalf("decrypt CASAuthV2 TVP2 response: err=%v got=%q", err, string(opened))
	}

	// 2. Cross-host replay rejected (401 Unauthorized)!
	if code := status(t, makeV2Req(http.MethodGet, filePath, chainID, "other-builder.example:8080", http.MethodGet, filePath, nowUnix)); code != http.StatusUnauthorized {
		t.Fatalf("cross-host V2 replay got %d, want 401", code)
	}

	// 3. Cross-method replay (HEAD signature replayed on GET) rejected (401 Unauthorized)!
	if code := status(t, makeV2Req(http.MethodGet, filePath, chainID, targetHost, http.MethodHead, filePath, nowUnix)); code != http.StatusUnauthorized {
		t.Fatalf("cross-method HEAD->GET V2 replay got %d, want 401", code)
	}

	// 4. Cross-path replay (/meta or /cas/ alias signature replayed on /v1/cas/ file) rejected (401 Unauthorized)!
	if code := status(t, makeV2Req(http.MethodGet, filePath, chainID, targetHost, http.MethodGet, metaPath, nowUnix)); code != http.StatusUnauthorized {
		t.Fatalf("cross-path meta->file V2 replay got %d, want 401", code)
	}
	if code := status(t, makeV2Req(http.MethodGet, filePath, chainID, targetHost, http.MethodGet, aliasPath, nowUnix)); code != http.StatusUnauthorized {
		t.Fatalf("cross-path alias->v1 V2 replay got %d, want 401", code)
	}

	// 5. Wrong chain_id rejected (401 Unauthorized)!
	if code := status(t, makeV2Req(http.MethodGet, filePath, "wrong-chain-99", targetHost, http.MethodGet, filePath, nowUnix)); code != http.StatusUnauthorized {
		t.Fatalf("wrong chain_id V2 replay got %d, want 401", code)
	}

	// 6. >300s timestamp skew (301s old, previously allowed under 15m window!) rejected on BOTH V2 and V1!
	if code := status(t, makeV2Req(http.MethodGet, filePath, chainID, targetHost, http.MethodGet, filePath, nowUnix-301)); code != http.StatusUnauthorized {
		t.Fatalf(">300s skewed V2 signature got %d, want 401", code)
	}
	staleV1Ts := nowUnix - 301
	staleV1Sig := dispatch.SignCASParticipantAuth(winnerPriv, AssetKindVoice, voiceSHA, taskID, dispatch.CASRoleWinnerWorker, staleV1Ts)
	staleV1Req, _ := http.NewRequest(http.MethodGet, srv.URL+filePath, nil)
	staleV1Req.Header.Set(dispatch.HeaderCASPubKey, hex.EncodeToString(winnerPub))
	staleV1Req.Header.Set(dispatch.HeaderCASTaskID, taskHex)
	staleV1Req.Header.Set(dispatch.HeaderCASRole, dispatch.CASRoleWinnerWorker)
	staleV1Req.Header.Set(dispatch.HeaderCASTimestamp, strconv.FormatUint(staleV1Ts, 10))
	staleV1Req.Header.Set(dispatch.HeaderCASSignature, hex.EncodeToString(staleV1Sig))
	if code := status(t, staleV1Req); code != http.StatusUnauthorized {
		t.Fatalf(">300s skewed V1 signature got %d, want 401", code)
	}
}

func TestR2NW03AndR2NW04MultiChunkStreamingAtRestWrappedDEKAndTVP2Stream(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	winnerAddr, winnerPriv := makeTestOperator(t, 81)
	winnerPub := winnerPriv.PubKey().SerializeCompressed()

	masterKeyA := sha256.Sum256([]byte("test-cas-master-key-alpha"))
	masterKeyB := sha256.Sum256([]byte("test-cas-master-key-beta"))

	dir := t.TempDir()
	st, err := OpenWithMasterKey(dir, masterKeyA[:])
	if err != nil {
		t.Fatal(err)
	}

	// 8.5 MiB payload spans 3 chunks (4 MiB + 4 MiB + 0.5 MiB) for both at-rest and TVP2 alg=0x02 streaming!
	multiChunkPlain := make([]byte, (8<<20)+(512<<10))
	for i := range multiChunkPlain {
		multiChunkPlain[i] = byte((i*31 + 17) & 0xff)
	}
	plainSHA := sha256.Sum256(multiChunkPlain)
	plainHex := hex.EncodeToString(plainSHA[:])
	taskID := sha256.Sum256([]byte("task-streaming-tvp2-multichunk"))
	taskHex := hex.EncodeToString(taskID[:])

	keyBook := &DirectSecp256k1KeyBook{
		OperatorPubs: map[string][]byte{winnerAddr: winnerPub},
	}
	strictAuth := &StrictTaskParticipantAuthorizer{
		Store:           st,
		Verifier:        keyBook,
		DispatchTickets: mockDispatchTickets{"*/" + taskHex: winnerAddr},
	}
	h := &Handlers{
		Store:              st,
		Token:              "cas-stream-token",
		ChainID:            chainID,
		DownloadAuth:       strictAuth,
		RequireParticipant: true,
	}
	srv := serve(t, h)
	targetHost := strings.TrimPrefix(srv.URL, "http://")
	casPath := "/v1/cas/lora/" + plainHex

	putReq, _ := http.NewRequest(http.MethodPut, srv.URL+casPath, bytes.NewReader(multiChunkPlain))
	putReq.Header.Set("Authorization", "Bearer cas-stream-token")
	putReq.Header.Set(CASOwnerHeader, winnerAddr)
	putReq.Header.Set(CheckedRegistrationsHeader, regA)
	putReq.Header.Set(dispatch.HeaderCASTaskID, taskHex)
	if code := status(t, putReq); code != http.StatusOK {
		t.Fatalf("PUT 8.5 MiB private LoRA got %d, want 200", code)
	}

	// R2-NW-04: Verify <sha>.dek on disk contains ONLY master-key wrapped_dek_hex (NEVER raw dek_hex)!
	dekBytes, err := os.ReadFile(filepath.Join(dir, plainHex+".dek"))
	if err != nil {
		t.Fatalf("read .dek file: %v", err)
	}
	if bytes.Contains(dekBytes, []byte(`"dek_hex"`)) || !bytes.Contains(dekBytes, []byte(`"wrapped_dek_hex"`)) {
		t.Fatalf(".dek file leaked unwrapped DEK or missing wrapped_dek_hex (R2-NW-04): %s", string(dekBytes))
	}

	// Re-opening store with wrong master key MUST fail decryption!
	stWrongKey, err := OpenWithMasterKey(dir, masterKeyB[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := stWrongKey.ReadPlaintextWithMeta(plainHex); err == nil {
		t.Fatal("expected decryption with wrong master key to fail (R2-NW-04)")
	}

	// Re-opening store with same master key succeeds!
	stSameKey, err := OpenWithMasterKey(dir, masterKeyA[:])
	if err != nil {
		t.Fatal(err)
	}
	rc, _, err := stSameKey.OpenPlaintextReader(plainHex)
	if err != nil {
		t.Fatalf("OpenPlaintextReader with matching master key: %v", err)
	}
	readBack, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(readBack, multiChunkPlain) {
		t.Fatalf("streaming at-rest readback mismatch: err=%v len=%d", err, len(readBack))
	}

	// R2-NW-03: CASAuthV2 GET streams TVP2 alg=0x02 chunks with Accept-Ranges: none, no static ETag, and ignores Range header!
	nowUnix := uint64(time.Now().Unix())
	sigV2, err := dispatch.SignCASParticipantAuthV2(
		winnerPriv, chainID, targetHost, http.MethodGet, casPath,
		AssetKindLoRA, plainSHA, taskID, dispatch.CASRoleWinnerWorker, winnerPub, nowUnix,
	)
	if err != nil {
		t.Fatal(err)
	}
	getReq, _ := http.NewRequest(http.MethodGet, srv.URL+casPath, nil)
	getReq.Header.Set(dispatch.HeaderCASAuthVersion, dispatch.CASAuthVersionV2)
	getReq.Header.Set(HeaderCASChainID, chainID)
	getReq.Header.Set(dispatch.HeaderCASPubKey, hex.EncodeToString(winnerPub))
	getReq.Header.Set(dispatch.HeaderCASTaskID, taskHex)
	getReq.Header.Set(dispatch.HeaderCASRole, dispatch.CASRoleWinnerWorker)
	getReq.Header.Set(dispatch.HeaderCASTimestamp, strconv.FormatUint(nowUnix, 10))
	getReq.Header.Set(dispatch.HeaderCASSignature, hex.EncodeToString(sigV2[:]))
	getReq.Header.Set("Range", "bytes=0-15") // must NOT return 206 Partial Content!

	resp, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("streaming TVP2 GET with Range header got %d, want 200 OK (no partial range splicing)", resp.StatusCode)
	}
	if resp.Header.Get("Accept-Ranges") != "none" || resp.Header.Get("ETag") != "" {
		t.Fatalf("expected Accept-Ranges=none and empty ETag on TVP2 response, got Accept-Ranges=%q ETag=%q",
			resp.Header.Get("Accept-Ranges"), resp.Header.Get("ETag"))
	}

	var decryptedBuf bytes.Buffer
	alg, err := dispatch.OpenTVP2Stream(&decryptedBuf, resp.Body, winnerPriv, AssetKindLoRA, plainSHA)
	if err != nil {
		t.Fatalf("OpenTVP2Stream failed: %v", err)
	}
	if alg != dispatch.TVP2AlgECDHSecp256k1ChunkedAES256GCM {
		t.Fatalf("expected TVP2 alg=0x02 chunked streaming envelope, got 0x%02x", alg)
	}
	if !bytes.Equal(decryptedBuf.Bytes(), multiChunkPlain) {
		t.Fatalf("decrypted 8.5 MiB TVP2 stream mismatch: got %d bytes, want %d", decryptedBuf.Len(), len(multiChunkPlain))
	}

	// R2-NW-04: Tampering <sha>.dek with legacy unwrapped "dek_hex" MUST fail with ErrUnwrappedDEK!
	if err := os.WriteFile(filepath.Join(dir, plainHex+".dek"), []byte(`{"alg":"AES-256-GCM","dek_hex":"`+strings.Repeat("11", 32)+`","nonce_hex":"`+strings.Repeat("22", 12)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.OpenPlaintextReader(plainHex); !errors.Is(err, ErrUnwrappedDEK) {
		t.Fatalf("unwrapped legacy dek_hex got err=%v, want ErrUnwrappedDEK (R2-NW-04)", err)
	}
}

func TestR2NW05WAVBlockAlignSpoofingRejected(t *testing.T) {
	ownerAddr, _ := makeTestOperator(t, 91)
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h := &Handlers{Store: st, Token: "wav-token"}
	srv := serve(t, h)

	makeWAV := func(channels uint16, bitsPerSample uint16, blockAlign uint16, pcmBytes int) []byte {
		var buf bytes.Buffer
		buf.WriteString("RIFF")
		_ = binary.Write(&buf, binary.LittleEndian, uint32(36+pcmBytes))
		buf.WriteString("WAVEfmt ")
		_ = binary.Write(&buf, binary.LittleEndian, uint32(16))
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // PCM
		_ = binary.Write(&buf, binary.LittleEndian, channels)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(16000))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(16000*uint32(channels)*(uint32(bitsPerSample)/8)))
		_ = binary.Write(&buf, binary.LittleEndian, blockAlign)
		_ = binary.Write(&buf, binary.LittleEndian, bitsPerSample)
		buf.WriteString("data")
		_ = binary.Write(&buf, binary.LittleEndian, uint32(pcmBytes))
		buf.Write(make([]byte, pcmBytes))
		return buf.Bytes()
	}

	// Spoofed blockAlign = 65535 on 1ch 16-bit PCM (expected 2) and blockAlign = 0 MUST both fail 400 Bad Request!
	for _, badAlign := range []uint16{65535, 0, 4} {
		badWAV := makeWAV(1, 16, badAlign, 65536)
		req, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/cas/audio-in/"+hashOf(badWAV), bytes.NewReader(badWAV))
		req.Header.Set("Authorization", "Bearer wav-token")
		req.Header.Set(CASOwnerHeader, ownerAddr)
		if code := status(t, req); code != http.StatusBadRequest {
			t.Fatalf("WAV with spoofed blockAlign=%d got %d, want 400 Bad Request (R2-NW-05)", badAlign, code)
		}
	}

	// Exact blockAlign = 2 on 1ch 16-bit PCM succeeds!
	goodWAV := makeWAV(1, 16, 2, 32000)
	goodReq, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/cas/audio-in/"+hashOf(goodWAV), bytes.NewReader(goodWAV))
	goodReq.Header.Set("Authorization", "Bearer wav-token")
	goodReq.Header.Set(CASOwnerHeader, ownerAddr)
	if code := status(t, goodReq); code != http.StatusOK {
		t.Fatalf("valid WAV with matching blockAlign=2 got %d, want 200 OK", code)
	}
}

func TestR3NW01PersistedMasterKeyAndUnreadableDEKQuarantine(t *testing.T) {
	dir := t.TempDir()
	ownerAddr, _ := makeTestOperator(t, 92)

	// 1. Open without explicit master key -> first encrypted write atomically persists <dir>/.master.key (mode 0600).
	st1, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	audioBody := []byte("asr-private-audio-payload-persisted-across-restart")
	audioSHA := hashOf(audioBody)
	if _, err := st1.PutKindWithOptions(audioSHA, AssetKindAudioIn, bytes.NewReader(audioBody), PutOptions{
		Owner:       ownerAddr,
		Owners:      []string{ownerAddr},
		Private:     true,
		AudioChunks: 2,
	}); err != nil {
		t.Fatal(err)
	}
	mkInfo, err := os.Stat(filepath.Join(dir, PersistedMasterKeyFilename))
	if err != nil {
		t.Fatalf("expected persisted %s in store root after encrypted write: %v", PersistedMasterKeyFilename, err)
	}
	if mkInfo.Mode().Perm() != 0o600 {
		t.Fatalf("%s perm = %o, want 0600", PersistedMasterKeyFilename, mkInfo.Mode().Perm())
	}

	loraBody := []byte("owned-private-lora-payload-persisted-across-restart")
	loraSHA := hashOf(loraBody)
	reg := strings.Repeat("c", 64)
	if _, err := st1.PutKindWithOptions(loraSHA, AssetKindLoRA, bytes.NewReader(loraBody), PutOptions{
		Checked: []string{reg},
		Owner:   ownerAddr,
		Owners:  []string{ownerAddr},
		Private: true,
	}); err != nil {
		t.Fatal(err)
	}

	// Simulate Builder process restart: fresh Open(dir) reloads <dir>/.master.key and decrypts both!
	st2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen store across restart: %v", err)
	}
	for _, tc := range []struct {
		sha  string
		kind string
		want []byte
	}{
		{audioSHA, AssetKindAudioIn, audioBody},
		{loraSHA, AssetKindLoRA, loraBody},
	} {
		if !st2.HasKind(tc.sha, tc.kind) {
			t.Fatalf("HasKind(%s, %s) = false after restart (R3-NW-01)", tc.sha, tc.kind)
		}
		gotPlain, err := st2.ReadPlaintext(tc.sha)
		if err != nil || !bytes.Equal(gotPlain, tc.want) {
			t.Fatalf("ReadPlaintext(%s) after restart err=%v len=%d", tc.sha, err, len(gotPlain))
		}
	}

	// 2. Runtime unreadable / legacy unwrapped DEK (R2-NW-07 + R3-NW-01):
	//    Meta, HasKind, and BindTaskRefKind MUST treat unreadable encrypted objects as ErrNotFound,
	//    and an authenticated PUT with verified plaintext MUST atomically replace data + wrapped DEK!
	legacyDEK := []byte(`{"alg":"AES-256-GCM","dek_hex":"` + strings.Repeat("aa", 32) + `","nonce_hex":"` + strings.Repeat("bb", 12) + `"}`)
	if err := os.WriteFile(filepath.Join(dir, audioSHA+".dek"), legacyDEK, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := st2.Meta(audioSHA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Meta on legacy unwrapped DEK got err=%v, want ErrNotFound (R2-NW-07 / R3-NW-01)", err)
	}
	if st2.HasKind(audioSHA, AssetKindAudioIn) {
		t.Fatal("HasKind must return false when DEK cannot be unwrapped")
	}
	if err := st2.BindTaskRefKind(audioSHA, AssetKindAudioIn, "sess-1", "task-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("BindTaskRefKind on unreadable DEK got err=%v, want ErrNotFound", err)
	}

	// Re-uploading SHA-256 verified plaintext atomically replaces both encrypted data and wrapped .dek!
	if _, err := st2.PutKindWithOptions(audioSHA, AssetKindAudioIn, bytes.NewReader(audioBody), PutOptions{
		Owner:       ownerAddr,
		Owners:      []string{ownerAddr},
		Private:     true,
		AudioChunks: 2,
	}); err != nil {
		t.Fatalf("PutKindWithOptions replacement of unreadable object failed: %v", err)
	}
	gotRecovered, err := st2.ReadPlaintext(audioSHA)
	if err != nil || !bytes.Equal(gotRecovered, audioBody) {
		t.Fatalf("ReadPlaintext after PUT recovery failed: err=%v", err)
	}

	// 3. Startup quarantine: corrupting loraSHA.dek (simulating wrong-key / legacy DEK) causes
	//    Open(dir) startup scan to log and purge the unreadable object while preserving audioSHA!
	if err := os.WriteFile(filepath.Join(dir, loraSHA+".dek"), legacyDEK, 0o600); err != nil {
		t.Fatal(err)
	}
	st3, err := Open(dir)
	if err != nil {
		t.Fatalf("Open with unreadable object should quarantine and succeed: %v", err)
	}
	if _, err := st3.Meta(loraSHA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected unreadable loraSHA purged on startup, got err=%v", err)
	}
	for _, ext := range []string{".json", ".safetensors", ".dek"} {
		if _, sErr := os.Stat(filepath.Join(dir, loraSHA+ext)); !os.IsNotExist(sErr) {
			t.Fatalf("expected %s%s removed on startup quarantine, stat=%v", loraSHA, ext, sErr)
		}
	}
	if !st3.HasKind(audioSHA, AssetKindAudioIn) {
		t.Fatal("healthy audioSHA must remain intact after startup quarantine of loraSHA")
	}
}

func TestR3NW02CASAuthV2AllowedHostsAndDisableV1(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ownerAddr, _ := makeTestOperator(t, 93)
	winnerAddr, winnerPriv := makeTestOperator(t, 94)
	winnerPub := winnerPriv.PubKey().SerializeCompressed()

	voiceBody := []byte("r3-nw-02-voice-payload")
	voiceHex := hashOf(voiceBody)
	var voiceSHA [32]byte
	rawSHA, _ := hex.DecodeString(voiceHex)
	copy(voiceSHA[:], rawSHA)
	if _, err := st.PutKindWithOptions(voiceHex, AssetKindVoice, bytes.NewReader(voiceBody), PutOptions{
		Owner:        ownerAddr,
		Owners:       []string{ownerAddr},
		Private:      true,
		VoiceChecked: true,
	}); err != nil {
		t.Fatal(err)
	}
	var taskID [32]byte
	taskID[0] = 0x77
	taskHex := hex.EncodeToString(taskID[:])
	if err := st.BindTaskRefKind(voiceHex, AssetKindVoice, "sess-r3", taskHex); err != nil {
		t.Fatal(err)
	}

	keyBook := &DirectSecp256k1KeyBook{
		OperatorPubs: map[string][]byte{winnerAddr: winnerPub},
	}
	strictAuth := &StrictTaskParticipantAuthorizer{
		Store:           st,
		Verifier:        keyBook,
		DispatchTickets: mockDispatchTickets{"sess-r3/" + taskHex: winnerAddr},
	}
	h := &Handlers{
		Store:              st,
		Token:              "tok",
		ChainID:            chainID,
		AllowedHosts:       []string{"builder.example:8080"},
		DisableCASAuthV1:   true,
		DownloadAuth:       strictAuth,
		RequireParticipant: true,
	}
	srv := serve(t, h)
	nowUnix := uint64(time.Now().Unix())
	path := "/v1/cas/voice/" + voiceHex

	// 1. Legacy CASAuthV1 rejected with 401 when DisableCASAuthV1 == true.
	v1Sig := dispatch.SignCASParticipantAuth(winnerPriv, AssetKindVoice, voiceSHA, taskID, dispatch.CASRoleWinnerWorker, nowUnix)
	v1Req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	v1Req.Host = "builder.example:8080"
	v1Req.Header.Set(dispatch.HeaderCASPubKey, hex.EncodeToString(winnerPub))
	v1Req.Header.Set(dispatch.HeaderCASTaskID, taskHex)
	v1Req.Header.Set(dispatch.HeaderCASRole, dispatch.CASRoleWinnerWorker)
	v1Req.Header.Set(dispatch.HeaderCASTimestamp, strconv.FormatUint(nowUnix, 10))
	v1Req.Header.Set(dispatch.HeaderCASSignature, hex.EncodeToString(v1Sig))
	if code := status(t, v1Req); code != http.StatusUnauthorized {
		t.Fatalf("CASAuthV1 with DisableCASAuthV1=true got %d, want 401 Unauthorized (R3-NW-02)", code)
	}

	// 2. CASAuthV2 signed for spoofed Host "other-builder.example:8080" rejected with 401 by AllowedHosts!
	spoofHost := "other-builder.example:8080"
	spoofSig, err := dispatch.SignCASParticipantAuthV2(
		winnerPriv, chainID, spoofHost, http.MethodGet, path, AssetKindVoice, voiceSHA, taskID, dispatch.CASRoleWinnerWorker, winnerPub, nowUnix,
	)
	if err != nil {
		t.Fatal(err)
	}
	spoofReq, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	spoofReq.Host = spoofHost
	spoofReq.Header.Set(dispatch.HeaderCASAuthVersion, dispatch.CASAuthVersionV2)
	spoofReq.Header.Set(HeaderCASChainID, chainID)
	spoofReq.Header.Set(dispatch.HeaderCASPubKey, hex.EncodeToString(winnerPub))
	spoofReq.Header.Set(dispatch.HeaderCASTaskID, taskHex)
	spoofReq.Header.Set(dispatch.HeaderCASRole, dispatch.CASRoleWinnerWorker)
	spoofReq.Header.Set(dispatch.HeaderCASTimestamp, strconv.FormatUint(nowUnix, 10))
	spoofReq.Header.Set(dispatch.HeaderCASSignature, hex.EncodeToString(spoofSig[:]))
	if code := status(t, spoofReq); code != http.StatusUnauthorized {
		t.Fatalf("CASAuthV2 with unlisted Host %q got %d, want 401 Unauthorized (R3-NW-02)", spoofHost, code)
	}

	// 3. CASAuthV2 signed for allowed Host "builder.example:8080" succeeds with 200 OK!
	goodHost := "builder.example:8080"
	goodSig, err := dispatch.SignCASParticipantAuthV2(
		winnerPriv, chainID, goodHost, http.MethodGet, path, AssetKindVoice, voiceSHA, taskID, dispatch.CASRoleWinnerWorker, winnerPub, nowUnix,
	)
	if err != nil {
		t.Fatal(err)
	}
	goodReq, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	goodReq.Host = goodHost
	goodReq.Header.Set(dispatch.HeaderCASAuthVersion, dispatch.CASAuthVersionV2)
	goodReq.Header.Set(HeaderCASChainID, chainID)
	goodReq.Header.Set(dispatch.HeaderCASPubKey, hex.EncodeToString(winnerPub))
	goodReq.Header.Set(dispatch.HeaderCASTaskID, taskHex)
	goodReq.Header.Set(dispatch.HeaderCASRole, dispatch.CASRoleWinnerWorker)
	goodReq.Header.Set(dispatch.HeaderCASTimestamp, strconv.FormatUint(nowUnix, 10))
	goodReq.Header.Set(dispatch.HeaderCASSignature, hex.EncodeToString(goodSig[:]))
	if code := status(t, goodReq); code != http.StatusOK {
		t.Fatalf("CASAuthV2 with allowed Host %q got %d, want 200 OK", goodHost, code)
	}
}
