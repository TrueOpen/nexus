package inlinemedia

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/registeredkey"
	"github.com/TrueOpen/nexus/internal/sdkauth"
	"github.com/TrueOpen/nexus/internal/sdkauth/sdkauthtest"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
)

const fixtureChainID = "trueopen-1"

// blockingKeys answers a service key lookup only when its context ends, like a chain query that hangs.
type blockingKeys struct{}

func (blockingKeys) QueryCurrentServiceKey(ctx context.Context, _, _ string) (chaincli.ServiceKeyState, error) {
	<-ctx.Done()
	return chaincli.ServiceKeyState{}, ctx.Err()
}

type relayFixture struct {
	t             *testing.T
	relay         *Relay
	srv           *httptest.Server
	metrics       *opsmetrics.Registry
	owner         sdkauthtest.User
	stranger      sdkauthtest.User
	workerOp      string
	workerService signer.Signer
	session       string
	taskHash      string
	ticket        [32]byte
	attempts      mapAttempts
}

func newRelayFixture(t *testing.T, cfg config.InlineMediaConfig, tune func(*Deps)) *relayFixture {
	t.Helper()
	f := &relayFixture{
		t:             t,
		metrics:       opsmetrics.New(),
		owner:         sdkauthtest.NewUser(0x41, "trueopen"),
		stranger:      sdkauthtest.NewUser(0x42, "trueopen"),
		workerOp:      makeSigner(t, 0x51).Address(),
		workerService: makeSigner(t, 0x52),
		session:       strings.Repeat("a1", 32),
		taskHash:      strings.Repeat("c5", 32),
		attempts:      mapAttempts{},
	}
	for i := range f.ticket {
		f.ticket[i] = 0x5A
	}
	if cfg.MaxOutputBytes == 0 {
		cfg.MaxOutputBytes = dispatch.RecommendedInlineOutputMaxBytes
	}
	if cfg.RetentionTTL == 0 {
		cfg.RetentionTTL = time.Minute
	}
	deps := Deps{
		ChainID:       fixtureChainID,
		AddressPrefix: "trueopen",
		Attempts:      f.attempts,
		ServiceKeys: mapKeys{
			servicekey.ParticipantCortex + "|" + f.workerOp: {
				ParticipantType:    servicekey.ParticipantCortex,
				OperatorAddress:    f.workerOp,
				ServiceAddress:     f.workerService.Address(),
				ServicePubKey:      hex.EncodeToString(f.workerService.PubKeyCompressed()),
				AuthorizationNonce: 3,
				Status:             servicekey.StatusActive,
			},
		},
		RequestAuth: RequestAuthConfig{
			Chain: sdkauthtest.Chain{Height: 100, Keys: map[string][]byte{
				f.owner.Address: f.owner.PubKey, f.stranger.Address: f.stranger.PubKey,
			}},
			ReplayCache: sdkauth.NewMemoryReplayCache(),
			TaskOwner: func(context.Context, string, string) (string, error) {
				return f.owner.Address, nil
			},
		},
		Metrics: f.metrics,
	}
	if tune != nil {
		tune(&deps)
	}
	f.relay = New(cfg, deps)
	mux := http.NewServeMux()
	mux.Handle("POST /v1/media/inline/{session_id}/{task_id}", f.relay.UploadHandler())
	mux.Handle("GET /v1/media/inline/{session_id}/{task_id}", f.relay.DownloadHandler())
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// task registers a live attempt for a fresh task id and returns it (internal spelling).
func (f *relayFixture) task(seed byte) string {
	id := strings.Repeat(hex.EncodeToString([]byte{seed}), 32)
	f.attempts[id] = attempt.Attempt{SessionID: f.session, TaskID: id, TaskHash: f.taskHash, Worker: f.workerOp,
		TicketHash: f.ticket, Status: attempt.Pending}
	return id
}

func (f *relayFixture) url(task string) string {
	return f.srv.URL + "/v1/media/inline/0x" + f.session + "/0x" + task
}

func (f *relayFixture) proofHeader(task string, payload []byte) string {
	f.t.Helper()
	sum := sha256.Sum256(payload)
	proof := dispatch.InlineMediaDeliveryProofV1{
		ChainID: fixtureChainID, SessionID: "0x" + f.session, TaskID: "0x" + task, TaskHash: "0x" + f.taskHash,
		DispatchTicketHash: "0x" + hex.EncodeToString(f.ticket[:]), WorkerOperatorAddress: f.workerOp,
		ServiceAuthorizationNonce: 3, MediaType: "image/png", OutputHash: "0x" + hex.EncodeToString(sum[:]),
		OutputSizeBytes: uint64(len(payload)), WorkUnits: 240, AnchorRoot: "0x" + strings.Repeat("d6", 32),
		OpeningSizeBytes: 2048, OutputFilePath: []string{"0x" + strings.Repeat("e7", 32)},
	}
	d, err := proof.SigningDigest()
	if err != nil {
		f.t.Fatal(err)
	}
	sig, err := f.workerService.SignDigest(d)
	if err != nil {
		f.t.Fatal(err)
	}
	proof.ServiceSignature = hex.EncodeToString(sig)
	hdr, err := dispatch.EncodeInlineMediaProofHeader(proof)
	if err != nil {
		f.t.Fatal(err)
	}
	return hdr
}

// chunkSignature is the Worker's output-chunk signature for payload: exactly the statement the
// chain's output-chunk-equivocation evidence verifies for a one-leaf receipt.
func (f *relayFixture) chunkSignature(sg signer.Signer, payload []byte) string {
	f.t.Helper()
	taskHash, _ := dispatch.ParseHexHash32(f.taskHash)
	digest := dispatch.OutputChunkDigest(fixtureChainID, taskHash, f.ticket, 0, sha256.Sum256(payload))
	sig, err := sg.SignDigest(digest)
	if err != nil {
		f.t.Fatal(err)
	}
	return hex.EncodeToString(sig)
}

func (f *relayFixture) post(task string, body io.Reader, proofHdr, chunkSig string) (*http.Response, error) {
	req, _ := http.NewRequest(http.MethodPost, f.url(task), body)
	req.Header.Set(dispatch.InlineMediaProofHeader, proofHdr)
	if chunkSig != "" {
		req.Header.Set(OutputChunkSignatureHeader, chunkSig)
	}
	return http.DefaultClient.Do(req)
}

func (f *relayFixture) mustPost(task string, payload []byte, chunkSig string, want int) {
	f.t.Helper()
	resp, err := f.post(task, bytes.NewReader(payload), f.proofHeader(task, payload), chunkSig)
	if err != nil {
		f.t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != want {
		f.t.Fatalf("inline POST: got %d, want %d", resp.StatusCode, want)
	}
}

func (f *relayFixture) authHeader(user sdkauthtest.User, task string) string {
	f.t.Helper()
	sid, _ := dispatch.ParseHexHash32(f.session)
	tid, _ := dispatch.ParseHexHash32(task)
	hdr, err := user.SignHTTPRequestAuth(fixtureChainID, dispatch.MethodFetchInlineMedia, "0x"+f.session, "0x"+task,
		dispatch.FetchInlineMediaBodyDigest(sid, tid), time.Now().Add(time.Minute).UnixMilli())
	if err != nil {
		f.t.Fatal(err)
	}
	return hdr
}

func (f *relayFixture) get(task, authHdr string, waitMS int) (*http.Response, []byte) {
	f.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.url(task)+"?wait_ms="+strconv.Itoa(waitMS), nil)
	if authHdr != "" {
		req.Header.Set(dispatch.RequestAuthHeader, authHdr)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp, body
}

func (f *relayFixture) counter(label string) uint64 {
	return f.metrics.Snapshot().Counters[opsmetrics.CounterInlineMedia][label]
}

func TestOutputChunkSignatureVerifiedAndRelayed(t *testing.T) {
	f := newRelayFixture(t, config.InlineMediaConfig{}, nil)
	payload := bytes.Repeat([]byte("PNG"), 4000)

	t.Run("valid signature is relayed to the owner", func(t *testing.T) {
		task := f.task(0xb1)
		sig := f.chunkSignature(f.workerService, payload)
		f.mustPost(task, payload, "0x"+sig, http.StatusOK)
		resp, body := f.get(task, f.authHeader(f.owner, task), 0)
		if resp.StatusCode != http.StatusOK || !bytes.Equal(body, payload) {
			t.Fatalf("download: %d len=%d", resp.StatusCode, len(body))
		}
		if got := resp.Header.Get(OutputChunkSignatureHeader); got != sig {
			t.Fatalf("relayed chunk signature %q, want %q", got, sig)
		}
		if resp.Header.Get(dispatch.InlineMediaProofHeader) == "" {
			t.Fatal("delivery proof must be relayed with the file")
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("inline media must not be cacheable")
		}
	})

	t.Run("signature by another key is refused and nothing is stored", func(t *testing.T) {
		task := f.task(0xb2)
		f.mustPost(task, payload, f.chunkSignature(makeSigner(t, 0x77), payload), http.StatusUnauthorized)
		if resp, _ := f.get(task, f.authHeader(f.owner, task), 0); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("refused upload must leave no entry, got %d", resp.StatusCode)
		}
		if f.counter("chunk_signature_rejected") != 1 {
			t.Fatalf("chunk_signature_rejected = %d", f.counter("chunk_signature_rejected"))
		}
	})

	t.Run("signature over another hash is refused", func(t *testing.T) {
		task := f.task(0xb3)
		f.mustPost(task, payload, f.chunkSignature(f.workerService, []byte("other file")), http.StatusUnauthorized)
	})

	t.Run("malformed signature is refused", func(t *testing.T) {
		task := f.task(0xb4)
		f.mustPost(task, payload, "zz", http.StatusUnauthorized)
	})

	t.Run("absent signature is accepted by default and not relayed", func(t *testing.T) {
		task := f.task(0xb5)
		f.mustPost(task, payload, "", http.StatusOK)
		resp, _ := f.get(task, f.authHeader(f.owner, task), 0)
		if resp.StatusCode != http.StatusOK || resp.Header.Get(OutputChunkSignatureHeader) != "" {
			t.Fatalf("download without signature: %d %q", resp.StatusCode, resp.Header.Get(OutputChunkSignatureHeader))
		}
	})

	t.Run("idempotent retry adds the signature", func(t *testing.T) {
		task := f.task(0xb6)
		f.mustPost(task, payload, "", http.StatusOK)
		sig := f.chunkSignature(f.workerService, payload)
		f.mustPost(task, payload, sig, http.StatusOK)
		resp, _ := f.get(task, f.authHeader(f.owner, task), 0)
		if resp.Header.Get(OutputChunkSignatureHeader) != sig {
			t.Fatal("retry with a signature must upgrade the retained entry")
		}
	})
}

func TestOutputChunkSignatureRequired(t *testing.T) {
	f := newRelayFixture(t, config.InlineMediaConfig{RequireOutputChunkSignature: true}, nil)
	payload := []byte("tiny-wav")
	task := f.task(0xb1)
	f.mustPost(task, payload, "", http.StatusUnauthorized)
	f.mustPost(task, payload, f.chunkSignature(f.workerService, payload), http.StatusOK)
}

func TestDownloadOnlyForTaskOwnerPerRequest(t *testing.T) {
	f := newRelayFixture(t, config.InlineMediaConfig{}, nil)
	payload := []byte("the user's private image")
	task := f.task(0xb1)
	f.mustPost(task, payload, "", http.StatusOK)

	if resp, body := f.get(task, "", 0); resp.StatusCode != http.StatusUnauthorized || bytes.Contains(body, payload) {
		t.Fatalf("unsigned download: %d", resp.StatusCode)
	}
	if resp, body := f.get(task, f.authHeader(f.stranger, task), 0); resp.StatusCode != http.StatusForbidden || bytes.Contains(body, payload) {
		t.Fatalf("download signed by another wallet: %d", resp.StatusCode)
	}
	// A signature for one task opens no other task.
	other := f.task(0xb2)
	f.mustPost(other, payload, "", http.StatusOK)
	if resp, _ := f.get(other, f.authHeader(f.owner, task), 0); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("auth for another task: %d", resp.StatusCode)
	}
	hdr := f.authHeader(f.owner, task)
	if resp, body := f.get(task, hdr, 0); resp.StatusCode != http.StatusOK || !bytes.Equal(body, payload) {
		t.Fatalf("owner download: %d", resp.StatusCode)
	}
	if resp, body := f.get(task, hdr, 0); resp.StatusCode != http.StatusUnauthorized || bytes.Contains(body, payload) {
		t.Fatalf("replayed request auth: %d", resp.StatusCode)
	}
	// An unknown task answers the stranger exactly as a known one does: no existence oracle.
	if resp, _ := f.get(strings.Repeat("ee", 32), f.authHeader(f.stranger, strings.Repeat("ee", 32)), 0); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("stranger on unknown task: %d", resp.StatusCode)
	}
}

func TestCommittedOutputConflictKeepsSignedEvidence(t *testing.T) {
	fileA := bytes.Repeat([]byte("A"), 5000)
	fileB := bytes.Repeat([]byte("B"), 5000)
	hashA, hashB := sha256.Sum256(fileA), sha256.Sum256(fileB)

	t.Run("receipt output differs from the inline delivery", func(t *testing.T) {
		f := newRelayFixture(t, config.InlineMediaConfig{}, nil)
		task := f.task(0xb1)
		sig := f.chunkSignature(f.workerService, fileA)
		f.mustPost(task, fileA, sig, http.StatusOK)
		// The committed-output hook passes internal ids and an unprefixed content hash.
		f.relay.ObserveCommittedOutput(f.session, task, hex.EncodeToString(hashB[:]))
		rec, ok := f.relay.Conflict("0x"+f.session, "0x"+task)
		if !ok {
			t.Fatal("conflict must be recorded")
		}
		if rec.Kind != ConflictReceiptOutput || rec.InlineOutputHash != "0x"+hex.EncodeToString(hashA[:]) ||
			rec.OtherOutputHash != "0x"+hex.EncodeToString(hashB[:]) || rec.OutputChunkSignature != sig || !rec.InlineVerified {
			t.Fatalf("unexpected conflict record: %+v", rec)
		}
		proof, err := dispatch.DecodeInlineMediaProofHeader(rec.ProofHeader)
		if err != nil || proof.WorkerOperatorAddress != f.workerOp {
			t.Fatalf("conflict record must carry the signed proof: %v", err)
		}
		if f.counter("output_conflict") != 1 {
			t.Fatalf("output_conflict = %d", f.counter("output_conflict"))
		}
		// The inline file stays servable: the conflict is evidence, not a refusal.
		if resp, body := f.get(task, f.authHeader(f.owner, task), 0); resp.StatusCode != http.StatusOK || !bytes.Equal(body, fileA) {
			t.Fatalf("download after conflict: %d", resp.StatusCode)
		}
	})

	t.Run("matching receipt output records nothing", func(t *testing.T) {
		f := newRelayFixture(t, config.InlineMediaConfig{}, nil)
		task := f.task(0xb1)
		f.mustPost(task, fileA, "", http.StatusOK)
		f.relay.ObserveCommittedOutput("0x"+f.session, "0x"+task, "0x"+hex.EncodeToString(hashA[:]))
		if _, ok := f.relay.Conflict(f.session, task); ok {
			t.Fatal("no conflict expected")
		}
		if f.counter("output_conflict") != 0 || f.counter("receipt_output_match") != 1 {
			t.Fatalf("counters: conflict=%d match=%d", f.counter("output_conflict"), f.counter("receipt_output_match"))
		}
	})

	t.Run("inline delivery arrives after a different committed output", func(t *testing.T) {
		f := newRelayFixture(t, config.InlineMediaConfig{}, nil)
		task := f.task(0xb1)
		f.relay.ObserveCommittedOutput(f.session, task, hex.EncodeToString(hashB[:]))
		f.mustPost(task, fileA, "", http.StatusOK)
		rec, ok := f.relay.Conflict(f.session, task)
		if !ok || rec.Kind != ConflictReceiptOutput || rec.OtherOutputHash != "0x"+hex.EncodeToString(hashB[:]) {
			t.Fatalf("late inline delivery must be compared: ok=%v %+v", ok, rec)
		}
	})

	t.Run("second inline delivery with another hash keeps the first as evidence", func(t *testing.T) {
		f := newRelayFixture(t, config.InlineMediaConfig{}, nil)
		task := f.task(0xb1)
		sigA := f.chunkSignature(f.workerService, fileA)
		f.mustPost(task, fileA, sigA, http.StatusOK)
		f.mustPost(task, fileB, f.chunkSignature(f.workerService, fileB), http.StatusOK)
		rec, ok := f.relay.Conflict(f.session, task)
		if !ok || rec.Kind != ConflictInlineReupload || rec.InlineOutputHash != "0x"+hex.EncodeToString(hashA[:]) ||
			rec.OutputChunkSignature != sigA {
			t.Fatalf("first delivery must be kept: ok=%v %+v", ok, rec)
		}
	})

	t.Run("disabled or nil relay ignores observations", func(t *testing.T) {
		var nilRelay *Relay
		nilRelay.ObserveCommittedOutput("x", "y", "z")
		if _, ok := nilRelay.Conflict("x", "y"); ok {
			t.Fatal("nil relay has no conflicts")
		}
		off := New(config.InlineMediaConfig{}, Deps{ChainID: fixtureChainID})
		off.ObserveCommittedOutput(strings.Repeat("a1", 32), strings.Repeat("b1", 32), hex.EncodeToString(hashA[:]))
		if len(off.receipts) != 0 {
			t.Fatal("a disabled relay keeps no state")
		}
	})
}

func TestStalledUploadIsCutOffAndWorkerCanRetry(t *testing.T) {
	f := newRelayFixture(t, config.InlineMediaConfig{UploadTimeout: 300 * time.Millisecond}, nil)
	payload := bytes.Repeat([]byte("W"), 64<<10)
	task := f.task(0xb1)

	pr, pw := io.Pipe()
	go func() { _, _ = pw.Write(payload[:len(payload)/2]) }() // then stall
	start := time.Now()
	resp, err := f.post(task, pr, f.proofHeader(task, payload), "")
	elapsed := time.Since(start)
	_ = pw.Close()
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusRequestTimeout {
			t.Fatalf("stalled upload: got %d, want 408", resp.StatusCode)
		}
	}
	if elapsed > 5*time.Second {
		t.Fatalf("a stalled upload held the Worker for %s", elapsed)
	}
	if f.counter("upload_aborted") != 1 || f.counter("hash_mismatch_aborted") != 0 {
		t.Fatalf("counters: aborted=%d mismatch=%d", f.counter("upload_aborted"), f.counter("hash_mismatch_aborted"))
	}
	// A reader is told the upload broke off, not that the Worker's bytes contradicted its proof.
	got, body := f.get(task, f.authHeader(f.owner, task), 0)
	if got.StatusCode != http.StatusBadGateway || !bytes.Contains(body, []byte(errUploadAborted)) ||
		bytes.Contains(body, []byte("DATA_OUTPUT_HASH_MISMATCH")) {
		t.Fatalf("download after aborted upload: %d %s", got.StatusCode, body)
	}
	// The aborted entry holds no bytes and does not block an honest retry.
	f.relay.mu.Lock()
	retained := f.relay.retainedBytes
	f.relay.mu.Unlock()
	if retained != 0 {
		t.Fatalf("aborted upload still charges %d bytes", retained)
	}
	f.mustPost(task, payload, "", http.StatusOK)
	if got, body := f.get(task, f.authHeader(f.owner, task), 0); got.StatusCode != http.StatusOK || !bytes.Equal(body, payload) {
		t.Fatalf("download after retry: %d", got.StatusCode)
	}
}

func TestUploadAuthenticationIsBounded(t *testing.T) {
	f := newRelayFixture(t, config.InlineMediaConfig{UploadTimeout: 200 * time.Millisecond}, func(d *Deps) {
		d.ServiceKeys = blockingKeys{}
	})
	payload := []byte("file")
	task := f.task(0xb1)
	start := time.Now()
	f.mustPost(task, payload, "", http.StatusServiceUnavailable)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("a hanging key lookup held the Worker for %s", elapsed)
	}
	if f.counter("upload_auth_timeout") != 1 {
		t.Fatalf("upload_auth_timeout = %d", f.counter("upload_auth_timeout"))
	}
}

func TestRetainedBytesBudget(t *testing.T) {
	const size = 8 << 10
	f := newRelayFixture(t, config.InlineMediaConfig{MaxOutputBytes: size, MaxRetainedBytes: 2 * size}, nil)
	file := func(b byte) []byte { return bytes.Repeat([]byte{b}, size) }

	t1, t2, t3 := f.task(0xb1), f.task(0xb2), f.task(0xb3)
	f.mustPost(t1, file(1), "", http.StatusOK)
	f.mustPost(t2, file(2), "", http.StatusOK)
	// Finished entries make room, oldest first.
	f.mustPost(t3, file(3), "", http.StatusOK)
	if resp, _ := f.get(t1, f.authHeader(f.owner, t1), 0); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("oldest finished entry must be evicted, got %d", resp.StatusCode)
	}
	for _, kept := range []struct {
		task string
		b    byte
	}{{t2, 2}, {t3, 3}} {
		if resp, body := f.get(kept.task, f.authHeader(f.owner, kept.task), 0); resp.StatusCode != http.StatusOK || !bytes.Equal(body, file(kept.b)) {
			t.Fatalf("entry %d must still be served, got %d", kept.b, resp.StatusCode)
		}
	}

	// Uploads in progress are never evicted: with the budget held by two of them a third is
	// refused at once, and the Worker falls back to its normal upload.
	g := newRelayFixture(t, config.InlineMediaConfig{MaxOutputBytes: size, MaxRetainedBytes: 2 * size}, nil)
	hold := func(task string, payload []byte) *io.PipeWriter {
		pr, pw := io.Pipe()
		hdr := g.proofHeader(task, payload)
		go func() {
			resp, err := g.post(task, pr, hdr, "")
			if err == nil {
				_ = resp.Body.Close()
			}
		}()
		_, _ = pw.Write(payload[:16])
		return pw
	}
	g1, g2, g3 := g.task(0xc1), g.task(0xc2), g.task(0xc3)
	w1, w2 := hold(g1, file(1)), hold(g2, file(2))
	deadline := time.Now().Add(3 * time.Second)
	for {
		g.relay.mu.Lock()
		n := len(g.relay.entries)
		g.relay.mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("uploads did not start")
		}
		time.Sleep(5 * time.Millisecond)
	}
	start := time.Now()
	g.mustPost(g3, file(3), "", http.StatusServiceUnavailable)
	if time.Since(start) > 2*time.Second {
		t.Fatal("a full relay must refuse at once")
	}
	if g.counter("busy_rejected") != 1 {
		t.Fatalf("busy_rejected = %d", g.counter("busy_rejected"))
	}
	_ = w1.Close()
	_ = w2.Close()
}

func TestDownloadWaitersAreReleased(t *testing.T) {
	f := newRelayFixture(t, config.InlineMediaConfig{}, nil)
	task := f.task(0xb1)
	for i := 0; i < 3; i++ {
		if resp, _ := f.get(task, f.authHeader(f.owner, task), 20); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("wait on a missing task: %d", resp.StatusCode)
		}
	}
	f.relay.mu.Lock()
	n := len(f.relay.waiters)
	f.relay.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d waiter lists left behind", n)
	}
}

func TestWorkerIsAnsweredBeforeLocalFollowUp(t *testing.T) {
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
	task := f.task(0xb1)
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
	req, _ := http.NewRequest(http.MethodPost, f.url(task), bytes.NewReader(payload))
	req.Header.Set(dispatch.InlineMediaProofHeader, hdr)
	type result struct {
		code int
		body []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- result{err: err}
			return
		}
		// Read exactly the JSON answer: the handler is still inside the blocked observer.
		buf := make([]byte, len(`{"accepted":true,"verified":true}`))
		_, rErr := io.ReadFull(resp.Body, buf)
		done <- result{code: resp.StatusCode, body: buf, err: rErr}
	}()
	select {
	case r := <-done:
		if r.err != nil || r.code != http.StatusOK || !bytes.Contains(r.body, []byte(`"verified":true`)) {
			t.Fatalf("Worker answer: %d %s %v", r.code, r.body, r.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the Worker's answer waited for the Builder's own follow-up work")
	}
	select {
	case <-observed:
	case <-time.After(3 * time.Second):
		t.Fatal("audio observer was not called")
	}
}

func TestDownloadAcceptsSessionGrantAuth(t *testing.T) {
	f := newRelayFixture(t, config.InlineMediaConfig{}, func(d *Deps) {
		d.RequestAuth.MaxSessionGrantBlocks = 400
	})
	payload := []byte("inline-media-session-grant-download")
	task := f.task(0xc1)
	f.mustPost(task, payload, "", http.StatusOK)

	sessionSigner := sdkauthtest.NewUser(0x61, "trueopen")
	sid, _ := dispatch.ParseHexHash32(f.session)
	tid, _ := dispatch.ParseHexHash32(task)
	authHdr, err := f.owner.SignHTTPRequestAuthWithGrant(
		fixtureChainID,
		dispatch.MethodFetchInlineMedia,
		"0x"+f.session,
		"0x"+task,
		dispatch.FetchInlineMediaBodyDigest(sid, tid),
		time.Now().Add(time.Minute).UnixMilli(),
		sessionSigner,
		200,
	)
	if err != nil {
		t.Fatal(err)
	}
	resp, body := f.get(task, authHdr, 0)
	if resp.StatusCode != http.StatusOK || !bytes.Equal(body, payload) {
		t.Fatalf("session-grant download: status=%d body=%q", resp.StatusCode, string(body))
	}
}

// sessionKeyOf is the chain state of one session with a registered key; other sessions do not exist.
type sessionKeyOf struct {
	session string
	state   registeredkey.State
}

func (s sessionKeyOf) Lookup(_ context.Context, sessionID string, _ uint64) (registeredkey.State, error) {
	if sessionID != s.session {
		return registeredkey.State{}, nil
	}
	return s.state, nil
}

// A registered key downloads the tasks of its own session only, although the owner of the other
// session is the same user.
func TestDownloadWithRegisteredKeyIsLimitedToItsSession(t *testing.T) {
	sessionKey := sdkauthtest.NewUser(0x62, "trueopen")
	f := newRelayFixture(t, config.InlineMediaConfig{}, nil)
	keyed := f.session
	f.relay.deps.RequestAuth.SessionKeys = sessionKeyOf{session: keyed, state: registeredkey.State{
		Found: true, Owner: f.owner.Address, Key: &sessionKey.RawAddr, ExpiryHeight: 200,
	}}
	asOwner := sessionKey // signs with the session key in the owner's name, without a grant
	asOwner.Address = f.owner.Address

	payload := []byte("registered-key-download")
	task := f.task(0xc2)
	f.mustPost(task, payload, "", http.StatusOK)
	if resp, body := f.get(task, f.authHeader(asOwner, task), 0); resp.StatusCode != http.StatusOK || !bytes.Equal(body, payload) {
		t.Fatalf("download in the key's session: status=%d body=%q", resp.StatusCode, body)
	}

	f.session = strings.Repeat("b2", 32)
	other := f.task(0xc3)
	f.mustPost(other, payload, "", http.StatusOK)
	if resp, body := f.get(other, f.authHeader(asOwner, other), 0); resp.StatusCode != http.StatusUnauthorized || bytes.Contains(body, payload) {
		t.Fatalf("download in another session: status=%d body=%q, want 401", resp.StatusCode, body)
	}
}

// A session grant acts for the user who signed it: a grant of another user opens nothing.
func TestDownloadRefusesSessionGrantOfAnotherUser(t *testing.T) {
	f := newRelayFixture(t, config.InlineMediaConfig{}, func(d *Deps) {
		d.RequestAuth.MaxSessionGrantBlocks = 400
	})
	payload := []byte("inline-media-foreign-grant")
	task := f.task(0xc4)
	f.mustPost(task, payload, "", http.StatusOK)
	sid, _ := dispatch.ParseHexHash32(f.session)
	tid, _ := dispatch.ParseHexHash32(task)
	authHdr, err := f.stranger.SignHTTPRequestAuthWithGrant(fixtureChainID, dispatch.MethodFetchInlineMedia,
		"0x"+f.session, "0x"+task, dispatch.FetchInlineMediaBodyDigest(sid, tid),
		time.Now().Add(time.Minute).UnixMilli(), sdkauthtest.NewUser(0x61, "trueopen"), 200)
	if err != nil {
		t.Fatal(err)
	}
	if resp, body := f.get(task, authHdr, 0); resp.StatusCode != http.StatusForbidden || bytes.Contains(body, payload) {
		t.Fatalf("foreign grant: status=%d body=%q, want 403", resp.StatusCode, body)
	}
}
