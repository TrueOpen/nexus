package inlinemedia

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

// The Worker's client reads the whole response before it returns (io.ReadAll), so it is only
// released when the upload handler returns. A slow audio observer must not hold it.
func TestWorkerReadingTheWholeAnswerIsNotHeldByTheObserver(t *testing.T) {
	release := make(chan struct{})
	observed := make(chan struct{})
	f := newRelayFixture(t, config.InlineMediaConfig{}, func(d *Deps) {
		d.OnVerifiedAudio = func(string, string, dispatch.InlineMediaDeliveryProofV1, []byte) {
			close(observed)
			<-release
		}
	})
	defer close(release)
	payload := bytes.Repeat([]byte("RIFF"), 1000)
	task := f.task(0xc1)
	sum := sha256.Sum256(payload)
	proof := dispatch.InlineMediaDeliveryProofV1{
		ChainID: fixtureChainID, SessionID: "0x" + f.session, TaskID: "0x" + task, TaskHash: "0x" + f.taskHash,
		DispatchTicketHash: "0x" + hex.EncodeToString(f.ticket[:]), WorkerOperatorAddress: f.workerOp,
		ServiceAuthorizationNonce: 3, MediaType: "audio/wav", OutputHash: "0x" + hex.EncodeToString(sum[:]),
		OutputSizeBytes: uint64(len(payload)), WorkUnits: 240, AnchorRoot: "0x" + strings.Repeat("d6", 32),
		OpeningSizeBytes: 2048, OutputFilePath: []string{"0x" + strings.Repeat("e7", 32)}, MeasuredAudioDurationMS: 900,
	}
	d, _ := proof.SigningDigest()
	sig, _ := f.workerService.SignDigest(d)
	proof.ServiceSignature = hex.EncodeToString(sig)
	hdr, err := dispatch.EncodeInlineMediaProofHeader(proof)
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		code int
		body []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		// Exactly what cortex builderclient.DeliverInlineMedia does with the response.
		resp, err := f.post(task, bytes.NewReader(payload), hdr, "")
		if err != nil {
			done <- result{err: err}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		body, rErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		done <- result{code: resp.StatusCode, body: body, err: rErr}
	}()
	select {
	case r := <-done:
		if r.err != nil || r.code != http.StatusOK || !bytes.Contains(r.body, []byte(`"verified":true`)) {
			t.Fatalf("Worker answer: %d %s %v", r.code, r.body, r.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("a Worker that reads the whole answer waited for the Builder's own follow-up work")
	}
	select {
	case <-observed:
	case <-time.After(3 * time.Second):
		t.Fatal("audio observer was not called")
	}
}

// An 8 MiB video output goes through the relay like any other file once the ceiling allows it,
// and is refused (413, normal path) under a smaller ceiling.
func TestVideoSizedOutputIsRelayed(t *testing.T) {
	payload := make([]byte, 8<<20)
	for i := range payload {
		payload[i] = byte(i*31 + i>>11)
	}
	f := newRelayFixture(t, config.InlineMediaConfig{MaxOutputBytes: 8 << 20}, nil)
	task := f.task(0xd1)
	f.mustPost(task, payload, f.chunkSignature(f.workerService, payload), http.StatusOK)
	resp, body := f.get(task, f.authHeader(f.owner, task), 0)
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, payload) {
		t.Fatalf("download: %d, %d bytes", resp.StatusCode, len(body))
	}
	if resp.Trailer.Get(dispatch.InlineMediaVerifyTrailer) != dispatch.InlineMediaVerifyStatusOK {
		t.Fatalf("verify trailer = %q", resp.Trailer.Get(dispatch.InlineMediaVerifyTrailer))
	}

	small := newRelayFixture(t, config.InlineMediaConfig{MaxOutputBytes: 4 << 20}, nil)
	task = small.task(0xd2)
	small.mustPost(task, payload, "", http.StatusRequestEntityTooLarge)
	if small.counter("fallback_oversize") != 1 {
		t.Fatalf("fallback_oversize = %d", small.counter("fallback_oversize"))
	}
}

// With an allowlist only the listed Workers may use the relay; without one every authenticated
// Worker may.
func TestWorkerAllowlist(t *testing.T) {
	payload := bytes.Repeat([]byte("PNG"), 500)
	other := makeSigner(t, 0x99).Address()

	closed := newRelayFixture(t, config.InlineMediaConfig{AllowedWorkers: []string{other}}, nil)
	task := closed.task(0xe1)
	closed.mustPost(task, payload, "", http.StatusForbidden)
	if closed.counter("worker_not_allowed") != 1 {
		t.Fatalf("worker_not_allowed = %d", closed.counter("worker_not_allowed"))
	}
	if resp, _ := closed.get(task, closed.authHeader(closed.owner, task), 0); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("a refused Worker left an entry: %d", resp.StatusCode)
	}

	listed := newRelayFixture(t, config.InlineMediaConfig{AllowedWorkers: []string{" " + makeSigner(t, 0x51).Address() + " ", other}}, nil)
	task = listed.task(0xe2)
	listed.mustPost(task, payload, "", http.StatusOK)

	open := newRelayFixture(t, config.InlineMediaConfig{}, nil)
	task = open.task(0xe3)
	open.mustPost(task, payload, "", http.StatusOK)

	if err := (config.InlineMediaConfig{AllowedWorkers: []string{"not-an-address"}}).Validate(); err == nil {
		t.Fatal("a malformed allowlist entry passed validation")
	}
	if err := (config.InlineMediaConfig{AllowedWorkers: []string{other}}).Validate(); err != nil {
		t.Fatal(err)
	}
}

// TestCortexInlineDeliveryVector feeds the relay the exact bytes a cortex Worker sends
// (testdata/inline_delivery_vector.json, written by cortex internal/worker
// TestInlineDeliveryCrossRepoVector) and expects them accepted, verified and relayed verbatim.
func TestCortexInlineDeliveryVector(t *testing.T) {
	raw, err := os.ReadFile("testdata/inline_delivery_vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		ChainID              string `json:"chain_id"`
		WorkerServicePubkey  string `json:"worker_service_pubkey_hex"`
		FileHex              string `json:"file_hex"`
		FileSHA256           string `json:"file_sha256_hex"`
		ProofHeader          string `json:"proof_header"`
		ProofSigningDigest   string `json:"proof_signing_digest_hex"`
		OutputChunkDigest    string `json:"output_chunk_digest_hex"`
		OutputChunkSignature string `json:"output_chunk_signature_hex"`
		ChunkSignatureHeader string `json:"output_chunk_signature_header_name"`
		ProofHeaderName      string `json:"proof_header_name"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.ChunkSignatureHeader != OutputChunkSignatureHeader || v.ProofHeaderName != dispatch.InlineMediaProofHeader {
		t.Fatalf("header names differ: %q / %q", v.ChunkSignatureHeader, v.ProofHeaderName)
	}
	file, err := hex.DecodeString(v.FileHex)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := dispatch.DecodeInlineMediaProofHeader(v.ProofHeader)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := proof.SigningDigest()
	if err != nil || hex.EncodeToString(digest[:]) != v.ProofSigningDigest {
		t.Fatalf("proof signing digest = %x, %v", digest, err)
	}
	taskHash, _ := dispatch.ParseHexHash32(proof.TaskHash)
	ticket, _ := dispatch.ParseHexHash32(proof.DispatchTicketHash)
	if got := dispatch.OutputChunkDigest(v.ChainID, taskHash, ticket, 0, sha256.Sum256(file)); hex.EncodeToString(got[:]) != v.OutputChunkDigest {
		t.Fatalf("output chunk digest = %x", got)
	}
	// The vector's Worker signs with the fixed test service key 0x31..31.
	vectorKey := makeSigner(t, 0x31)
	if hex.EncodeToString(vectorKey.PubKeyCompressed()) != v.WorkerServicePubkey {
		t.Fatalf("the vector's service key is not the fixed test key: %s", v.WorkerServicePubkey)
	}
	session := strings.TrimPrefix(proof.SessionID, "0x")
	task := strings.TrimPrefix(proof.TaskID, "0x")
	f := newRelayFixture(t, config.InlineMediaConfig{RequireOutputChunkSignature: true}, func(d *Deps) {
		d.ChainID = v.ChainID
		d.ServiceKeys = mapKeys{
			servicekey.ParticipantCortex + "|" + proof.WorkerOperatorAddress: chaincli.ServiceKeyState{
				ParticipantType: servicekey.ParticipantCortex, OperatorAddress: proof.WorkerOperatorAddress,
				ServiceAddress: vectorKey.Address(),
				ServicePubKey:  v.WorkerServicePubkey, AuthorizationNonce: proof.ServiceAuthorizationNonce, Status: servicekey.StatusActive,
			},
		}
	})
	f.session = session
	f.attempts[task] = attempt.Attempt{SessionID: session, TaskID: task, TaskHash: strings.TrimPrefix(proof.TaskHash, "0x"),
		Worker: proof.WorkerOperatorAddress, TicketHash: ticket, Status: attempt.Pending}

	resp, err := f.post(task, bytes.NewReader(file), v.ProofHeader, v.OutputChunkSignature)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the cortex vector was refused: %d %s", resp.StatusCode, body)
	}
	// The download request is signed for the vector's chain.
	sid, _ := dispatch.ParseHexHash32(session)
	tid, _ := dispatch.ParseHexHash32(task)
	auth, err := f.owner.SignHTTPRequestAuth(v.ChainID, dispatch.MethodFetchInlineMedia, "0x"+session, "0x"+task,
		dispatch.FetchInlineMediaBodyDigest(sid, tid), time.Now().Add(time.Minute).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	got, served := f.get(task, auth, 0)
	if got.StatusCode != http.StatusOK || !bytes.Equal(served, file) {
		t.Fatalf("download: %d, %d bytes", got.StatusCode, len(served))
	}
	if got.Header.Get(dispatch.InlineMediaProofHeader) != v.ProofHeader || got.Header.Get(OutputChunkSignatureHeader) != v.OutputChunkSignature {
		t.Fatal("the proof or the output-chunk signature was not relayed verbatim")
	}
	if got.Header.Get(dispatch.InlineMediaOutputHashHeader) != "0x"+v.FileSHA256 {
		t.Fatalf("output hash header = %q", got.Header.Get(dispatch.InlineMediaOutputHashHeader))
	}

	// One flipped byte of the same upload is refused as a content mismatch.
	tampered := append([]byte(nil), file...)
	tampered[len(tampered)-1] ^= 1
	f2 := newRelayFixture(t, config.InlineMediaConfig{}, func(d *Deps) {
		d.ChainID = v.ChainID
		d.ServiceKeys = mapKeys{
			servicekey.ParticipantCortex + "|" + proof.WorkerOperatorAddress: chaincli.ServiceKeyState{
				ParticipantType: servicekey.ParticipantCortex, OperatorAddress: proof.WorkerOperatorAddress,
				ServiceAddress: vectorKey.Address(),
				ServicePubKey:  v.WorkerServicePubkey, AuthorizationNonce: proof.ServiceAuthorizationNonce, Status: servicekey.StatusActive,
			},
		}
	})
	f2.session = session
	f2.attempts[task] = f.attempts[task]
	resp, err = f2.post(task, bytes.NewReader(tampered), v.ProofHeader, v.OutputChunkSignature)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("tampered upload: %d, want 422", resp.StatusCode)
	}
}

// TestServeRelayForCrossRepoIntegration is the Builder end of the three-way integration run (Worker ->
// Builder -> API). Skipped unless NEXUS_INLINE_INTEG_ADDR (host:port) is set; then it serves the real
// relay handlers there until GET /ctl/stop (or 15 minutes). The relay knows one live dispatch attempt:
// the task, Worker and service key of the cross-repo vector, which is what the cortex Worker test harness
// produces. Downloads are authenticated by the real request-auth verifier; the order owner is the test
// user with key 0x41..41 (the API integration spec signs with the same key).
//
//	GET  /ctl/reset   a fresh relay (nothing uploaded)
//	GET  /ctl/stop    end the test
//	any  /hang/...    never answered (a Builder that hangs)
func TestServeRelayForCrossRepoIntegration(t *testing.T) {
	addr := os.Getenv("NEXUS_INLINE_INTEG_ADDR")
	if addr == "" {
		t.Skip("set NEXUS_INLINE_INTEG_ADDR=127.0.0.1:<port> to serve the relay for the cross-repo integration run")
	}
	raw, err := os.ReadFile("testdata/inline_delivery_vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		ChainID             string `json:"chain_id"`
		WorkerServicePubkey string `json:"worker_service_pubkey_hex"`
		ProofHeader         string `json:"proof_header"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	proof, err := dispatch.DecodeInlineMediaProofHeader(v.ProofHeader)
	if err != nil {
		t.Fatal(err)
	}
	ticket, _ := dispatch.ParseHexHash32(proof.DispatchTicketHash)
	session := strings.TrimPrefix(proof.SessionID, "0x")
	task := strings.TrimPrefix(proof.TaskID, "0x")
	build := func() *relayFixture {
		f := newRelayFixture(t, config.InlineMediaConfig{MaxOutputBytes: 8 << 20, RequireOutputChunkSignature: true}, func(d *Deps) {
			d.ChainID = v.ChainID
			d.ServiceKeys = mapKeys{
				servicekey.ParticipantCortex + "|" + proof.WorkerOperatorAddress: chaincli.ServiceKeyState{
					ParticipantType: servicekey.ParticipantCortex, OperatorAddress: proof.WorkerOperatorAddress,
					ServiceAddress: makeSigner(t, 0x31).Address(),
					ServicePubKey:  v.WorkerServicePubkey, AuthorizationNonce: proof.ServiceAuthorizationNonce, Status: servicekey.StatusActive,
				},
			}
		})
		f.session = session
		f.attempts[task] = attempt.Attempt{SessionID: session, TaskID: task, TaskHash: strings.TrimPrefix(proof.TaskHash, "0x"),
			Worker: proof.WorkerOperatorAddress, TicketHash: ticket, Status: attempt.Pending}
		return f
	}
	var mu sync.Mutex
	cur := build()
	relay := func() *Relay {
		mu.Lock()
		defer mu.Unlock()
		return cur.relay
	}
	stop := make(chan struct{})
	var stopOnce sync.Once
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/media/inline/{session_id}/{task_id}", func(w http.ResponseWriter, r *http.Request) {
		relay().UploadHandler().ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /v1/media/inline/{session_id}/{task_id}", func(w http.ResponseWriter, r *http.Request) {
		relay().DownloadHandler().ServeHTTP(w, r)
	})
	mux.HandleFunc("/hang/", func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	})
	mux.HandleFunc("GET /ctl/reset", func(w http.ResponseWriter, _ *http.Request) {
		next := build()
		mu.Lock()
		cur = next
		mu.Unlock()
		_, _ = w.Write([]byte(`{"reset":true}`))
	})
	mux.HandleFunc("GET /ctl/stop", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"stopping":true}`))
		stopOnce.Do(func() { close(stop) })
	})
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	t.Logf("relay serving on %s; chain %s; task 0x%s; worker %s; order owner %s", addr, v.ChainID, task, proof.WorkerOperatorAddress, cur.owner.Address)
	select {
	case <-stop:
	case err := <-errc:
		t.Fatalf("relay server: %v", err)
	case <-time.After(15 * time.Minute):
		t.Log("no /ctl/stop within 15 minutes")
	}
	_ = srv.Close()
}
