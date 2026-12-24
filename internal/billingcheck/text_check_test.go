package billingcheck

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/sdkauth"
	"github.com/TrueOpen/nexus/internal/sdkauth/sdkauthtest"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
)

const testChainID = "trueopen-1"

// Token ids above the 256 byte tokens of byteVocab.
const (
	tokEOS    = 256 // "<|endoftext|>", profile stop token
	tokImEnd  = 257 // "<|im_end|>", special added token the profile does not list as a stop
	tokImSep  = 258 // "<|im_sep|>", special added token
	tokSilent = 259 // "", silent control token
)

// byteSpec is a profile spec whose vocabulary is one token per byte plus four control tokens, so
// any output can be tokenized byte by byte.
func byteSpec() dispatch.BillingTemplateSpecV1 {
	v := make([][]byte, 256, 260)
	for i := range v {
		v[i] = []byte{byte(i)}
	}
	v = append(v, []byte("<|endoftext|>"), []byte("<|im_end|>"), []byte("<|im_sep|>"), nil)
	return dispatch.BillingTemplateSpecV1{
		VocabRawBytes:       v,
		StopTokenIDs:        map[uint32]bool{tokEOS: true},
		SpecialSilentTokens: map[uint32]bool{tokSilent: true},
		SpecialAddedTokens:  map[uint32]bool{tokEOS: true, tokImEnd: true, tokImSep: true},
		ToolCallParser:      "hermes@1",
		ReasoningOpenTag:    []byte("<think>"),
		ReasoningCloseTag:   []byte("</think>"),
	}
}

func byteIDs(s string, extra ...uint32) []uint32 {
	out := make([]uint32, 0, len(s)+len(extra))
	for i := 0; i < len(s); i++ {
		out = append(out, uint32(s[i]))
	}
	return append(out, extra...)
}

type textFixture struct {
	t        *testing.T
	svc      *Service
	srv      *httptest.Server
	metrics  *opsmetrics.Registry
	user     sdkauthtest.User
	worker   signer.Signer
	workerOp string
	ticket   [32]byte
	modelID  string

	mu       sync.Mutex
	attempts staticAttempts
	maxOut   map[string]uint64
	models   map[string]string // task -> model id override (a model with no spec)
}

func (f *textFixture) Current(taskID string) (attempt.Attempt, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.attempts[taskID]
	return a, ok
}

type failingKeys struct{}

func (failingKeys) QueryCurrentServiceKey(context.Context, string, string) (chaincli.ServiceKeyState, error) {
	return chaincli.ServiceKeyState{}, errors.New("chain query timed out")
}

func newTextFixture(t *testing.T, keys ServiceKeyLookup) *textFixture {
	t.Helper()
	f := &textFixture{
		t:        t,
		metrics:  opsmetrics.New(),
		user:     sdkauthtest.NewUser(0x31, "trueopen"),
		worker:   testWorkerSigner(t, 0x22),
		workerOp: testWorkerSigner(t, 0x11).Address(),
		modelID:  strings.Repeat("99", 32),
		attempts: staticAttempts{},
		maxOut:   map[string]uint64{},
		models:   map[string]string{},
	}
	for i := range f.ticket {
		f.ticket[i] = 0x44
	}
	if keys == nil {
		keys = staticKeys{
			servicekey.ParticipantCortex + "|" + f.workerOp: {
				ParticipantType:    servicekey.ParticipantCortex,
				OperatorAddress:    f.workerOp,
				ServiceAddress:     f.worker.Address(),
				ServicePubKey:      hex.EncodeToString(f.worker.PubKeyCompressed()),
				AuthorizationNonce: 5,
				Status:             servicekey.StatusActive,
			},
		}
	}
	f.svc = New(config.BillingCheckConfig{Enabled: true, Workers: 2, PromptTemplateOverheadTokens: 64}, Deps{
		ChainID:       testChainID,
		AddressPrefix: "trueopen",
		Attempts:      f,
		ServiceKeys:   keys,
		TaskMeta: func(sID, tID string) (TaskMetaInfo, bool) {
			f.mu.Lock()
			defer f.mu.Unlock()
			model := f.modelID
			if m, ok := f.models[tID]; ok {
				model = m
			}
			return TaskMetaInfo{ModelID: model, ProfileVersion: 1, MaxOutputTokens: f.maxOut[tID], StopSequences: []string{"<STOP>"}}, true
		},
		RequestAuth: RequestAuthConfig{
			Chain:       sdkauthtest.Chain{Height: 100, Keys: map[string][]byte{f.user.Address: f.user.PubKey}},
			ReplayCache: sdkauth.NewMemoryReplayCache(),
			TaskOwner: func(_ context.Context, _, _ string) (string, error) {
				return f.user.Address, nil
			},
		},
		Metrics: f.metrics,
	})
	f.svc.RegisterTemplateSpec(f.modelID, 1, byteSpec())
	if err := f.svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.svc.Stop(context.Background()) })
	mux := http.NewServeMux()
	mux.Handle("POST /v1/billing/worker-meta/{session_id}/{task_id}", f.svc.WorkerMetaHandler())
	mux.Handle("GET /v1/billing/usage/{session_id}/{task_id}", f.svc.UsageHandler())
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

// task registers a live attempt for a fresh (session, task) and records its 100-byte input.
func (f *textFixture) task(n byte) (string, string) {
	s, tk := strings.Repeat(hex.EncodeToString([]byte{n}), 32), strings.Repeat(hex.EncodeToString([]byte{n + 1}), 32)
	f.mu.Lock()
	f.attempts[tk] = attempt.Attempt{SessionID: s, TaskID: tk, TaskHash: strings.Repeat("33", 32), Worker: f.workerOp, TicketHash: f.ticket, Status: attempt.Pending}
	f.mu.Unlock()
	f.svc.ObserveOrderInput(s, tk, 100)
	return s, tk
}

func (f *textFixture) setMaxOutput(tk string, n uint64) {
	f.mu.Lock()
	f.maxOut[tk] = n
	f.mu.Unlock()
}

// stream sends the frames as OutputChunkV1.text with seq firstSeq, firstSeq+1, ... and the Fin.
func (f *textFixture) stream(s, tk string, firstSeq uint64, frames ...string) {
	for i, fr := range frames {
		f.svc.ObserveOutputChunk(s, tk, firstSeq+uint64(i), []byte(fr))
	}
	f.svc.ObserveOutputFin(s, tk)
}

func (f *textFixture) postMeta(s, tk string, prompt uint64, ids []uint32, seg *dispatch.CanonicalTextSegmentsV1) int {
	f.t.Helper()
	genHash, err := dispatch.GeneratedTokenIDsHash(ids)
	if err != nil {
		f.t.Fatal(err)
	}
	proof := dispatch.WorkerBillingMetadataProofV1{
		ChainID: testChainID, SessionID: "0x" + s, TaskID: "0x" + tk, TaskHash: "0x" + strings.Repeat("33", 32),
		DispatchTicketHash: "0x" + hex.EncodeToString(f.ticket[:]), WorkerOperatorAddress: f.workerOp,
		ServiceAuthorizationNonce: 5, PromptTokens: prompt, GeneratedTokenCount: uint64(len(ids)),
		GeneratedTokenIDsHash: "0x" + hex.EncodeToString(genHash[:]),
	}
	digest, err := proof.SigningDigest()
	if err != nil {
		f.t.Fatal(err)
	}
	sig, err := f.worker.SignDigest(digest)
	if err != nil {
		f.t.Fatal(err)
	}
	proof.ServiceSignature = hex.EncodeToString(sig)
	hdr, err := dispatch.EncodeWorkerBillingMetaHeader(proof)
	if err != nil {
		f.t.Fatal(err)
	}
	body, err := dispatch.EncodeWorkerBillingMetaBody(ids, seg)
	if err != nil {
		f.t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/v1/billing/worker-meta/0x"+s+"/0x"+tk, bytes.NewReader(body))
	req.Header.Set(dispatch.BillingWorkerMetaProofHeader, hdr)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func (f *textFixture) usageWith(s, tk string, waitMS int, hdr string) (int, VerifiedUsageResponse) {
	f.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, f.srv.URL+"/v1/billing/usage/0x"+s+"/0x"+tk+"?wait_ms="+strconv.Itoa(waitMS), nil)
	if hdr != "" {
		req.Header.Set(dispatch.RequestAuthHeader, hdr)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out VerifiedUsageResponse
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			f.t.Fatal(err)
		}
	}
	return resp.StatusCode, out
}

func (f *textFixture) sign(u sdkauthtest.User, s, tk string) string {
	f.t.Helper()
	sid, _ := dispatch.ParseHexHash32(s)
	tid, _ := dispatch.ParseHexHash32(tk)
	hdr, err := u.SignHTTPRequestAuth(testChainID, dispatch.MethodGetBillingUsage, "0x"+s, "0x"+tk,
		dispatch.GetBillingUsageBodyDigest(sid, tid), time.Now().Add(time.Minute).UnixMilli())
	if err != nil {
		f.t.Fatal(err)
	}
	return hdr
}

func (f *textFixture) usage(s, tk string, waitMS int) (int, VerifiedUsageResponse) {
	return f.usageWith(s, tk, waitMS, f.sign(f.user, s, tk))
}

// await polls until the task's record satisfies done (a record exists, by default).
func (f *textFixture) await(s, tk string, done func(AttestationRecord) bool) AttestationRecord {
	f.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if rec, ok := f.svc.Attestation(s, tk); ok && (done == nil || done(rec)) {
			return rec
		}
		time.Sleep(2 * time.Millisecond)
	}
	rec, _ := f.svc.Attestation(s, tk)
	f.t.Fatalf("no matching billing record for task %s; last %+v", tk, rec)
	return AttestationRecord{}
}

func TestVerifiedUsageEndToEndWithPerRequestAuth(t *testing.T) {
	f := newTextFixture(t, nil)
	var mu sync.Mutex
	var outcomes []TaskBillingOutcome
	unsubscribe := f.svc.SubscribeOutcomes(func(o TaskBillingOutcome) {
		mu.Lock()
		outcomes = append(outcomes, o)
		mu.Unlock()
	})
	defer unsubscribe()

	s, tk := f.task(0x10)
	f.stream(s, tk, 0, "Zero ", "chain ", "wait!")
	if code := f.postMeta(s, tk, 24, byteIDs("Zero chain wait!", tokEOS), nil); code != http.StatusOK {
		t.Fatalf("worker-meta answered %d", code)
	}
	code, got := f.usage(s, tk, 500)
	if code != http.StatusOK || !got.Verified || got.PromptTokens == nil || *got.PromptTokens != 24 ||
		got.CompletionTokens == nil || *got.CompletionTokens != 17 || got.TotalTokens == nil || *got.TotalTokens != 41 {
		t.Fatalf("usage %d %+v", code, got)
	}

	// The record is what C6 reads: by task id alone and through the subscription.
	o, ok := f.svc.LookupTaskOutcome("0x" + tk)
	if !ok || o.BillingStatus != dispatch.BillingCheckStatusVerified || o.TaskID != "0x"+tk || o.VerifiedCompletionTokens == nil ||
		*o.VerifiedCompletionTokens != 17 || o.AttestedBillingDigest != ([32]byte{}) || o.RuleVersion == 0 {
		t.Fatalf("LookupTaskOutcome %v %+v", ok, o)
	}
	mu.Lock()
	n := len(outcomes)
	mu.Unlock()
	if n == 0 {
		t.Fatal("SubscribeOutcomes saw no outcome")
	}

	// Per-request auth (Issue 7): missing, foreign signer, and a replayed header are refused.
	if code, _ := f.usageWith(s, tk, 0, ""); code != http.StatusUnauthorized {
		t.Fatalf("unsigned usage read answered %d", code)
	}
	stranger := sdkauthtest.NewUser(0x77, "trueopen")
	if code, _ := f.usageWith(s, tk, 0, f.sign(stranger, s, tk)); code != http.StatusUnauthorized && code != http.StatusForbidden {
		t.Fatalf("stranger's usage read answered %d", code)
	}
	hdr := f.sign(f.user, s, tk)
	if code, _ := f.usageWith(s, tk, 0, hdr); code != http.StatusOK {
		t.Fatalf("first use of a header answered %d", code)
	}
	if code, _ := f.usageWith(s, tk, 0, hdr); code != http.StatusUnauthorized {
		t.Fatalf("replayed header answered %d", code)
	}
	// A header signed for another task is refused even with a valid signature.
	s2, tk2 := f.task(0x20)
	if code, _ := f.usageWith(s2, tk2, 0, f.sign(f.user, s, tk)); code != http.StatusUnauthorized {
		t.Fatalf("header for another task answered %d", code)
	}
}

// Issue 9: with no Worker metadata the usage read returns at once, whatever wait_ms says.
func TestUsageDoesNotWaitWithoutMetadata(t *testing.T) {
	f := newTextFixture(t, nil)
	s, tk := f.task(0x30)
	f.stream(s, tk, 0, "streamed but no metadata")
	start := time.Now()
	code, _ := f.usage(s, tk, 500)
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("usage read without metadata waited %v", elapsed)
	}
	if code != http.StatusNotFound {
		t.Fatalf("usage without metadata answered %d", code)
	}
}

// Issue 2: a chain read that cannot answer is a retryable 503, not a 401.
func TestWorkerMetaTransientChainFailureIs503(t *testing.T) {
	f := newTextFixture(t, failingKeys{})
	s, tk := f.task(0x40)
	if code := f.postMeta(s, tk, 1, byteIDs("x"), nil); code != http.StatusServiceUnavailable {
		t.Fatalf("worker-meta under a failing chain answered %d", code)
	}
}

// Item 3: none of Nexus's own decoding limits may mark an honest task SUSPECTED_MISMATCH.
func TestHonestMinerNeverSuspectedForNexusDecodingDifferences(t *testing.T) {
	f := newTextFixture(t, nil)
	thinkTool := "<think>\nUser wants the time.\n</think>\n\nChecking." +
		"<tool_call>\n{\"name\": \"get_time\", \"arguments\": {\"tz\":\"Asia/Tokyo\"}}\n</tool_call>"
	cases := []struct {
		name     string
		frames   []string
		ids      []uint32
		maxOut   uint64
		firstSeq uint64
		verified bool // VERIFIED; otherwise RULE_UNCOVERED
	}{
		{name: "special_token_rendered", frames: []string{"Hi<|im_sep|>", " there"}, ids: byteIDs("Hi", tokImSep, ' ', 't', 'h', 'e', 'r', 'e'), verified: true},
		{name: "special_token_skipped", frames: []string{"Hi", " there"}, ids: byteIDs("Hi", tokImSep, ' ', 't', 'h', 'e', 'r', 'e'), verified: true},
		{name: "eos_not_in_profile_stops", frames: []string{"Done."}, ids: byteIDs("Done.", tokImEnd), verified: true},
		{name: "order_stop_sequence_stripped", frames: []string{"answer"}, ids: byteIDs("answer<STOP>"), verified: true},
		{name: "thinking_and_tool_call", frames: []string{thinkTool[:20], thinkTool[20:]}, ids: byteIDs(thinkTool, tokEOS), verified: true},
		{name: "multibyte_rune_split_across_frames", frames: []string{"你", "\xe5", "\xa5\xbd"}, ids: byteIDs("你好"), verified: true},
		{name: "truncated_rune_streamed_as_ufffd", frames: []string{"你好�"}, ids: byteIDs("你好\xe4\xb8"), maxOut: 8, verified: true},
		{name: "truncated_rune_withheld", frames: []string{"你好"}, ids: byteIDs("你好\xe4\xb8"), maxOut: 8, verified: true},
		{name: "invalid_byte_replaced_mid_output", frames: []string{"ab�cd"}, ids: byteIDs("ab\xe4cd")},
		{name: "id_outside_loaded_vocabulary", frames: []string{"a"}, ids: []uint32{'a', 99_999}},
		{name: "tokens_after_eos_ignore_eos", frames: []string{"ab"}, ids: byteIDs("a", tokEOS, 'b')},
		{name: "detokenizer_space_cleanup", frames: []string{"Hello, world."}, ids: byteIDs("Hello , world .")},
		{name: "stream_joined_mid_way_after_restart", frames: []string{"tail only"}, ids: byteIDs("head and tail only"), firstSeq: 3},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, tk := f.task(byte(0x50 + 2*i))
			if tc.maxOut > 0 {
				f.setMaxOutput(tk, tc.maxOut)
			}
			f.stream(s, tk, tc.firstSeq, tc.frames...)
			if code := f.postMeta(s, tk, 10, tc.ids, nil); code != http.StatusOK {
				t.Fatalf("worker-meta answered %d", code)
			}
			rec := f.await(s, tk, nil)
			if rec.BillingAnomalyClass == dispatch.BillingAnomalySuspectedMismatch || rec.AttestedBillingDigest != ([32]byte{}) {
				t.Fatalf("honest task accused: %+v", rec)
			}
			if tc.verified && rec.BillingStatus != dispatch.BillingCheckStatusVerified {
				t.Fatalf("want VERIFIED, got %+v", rec)
			}
			if !tc.verified && (rec.BillingStatus != dispatch.BillingCheckStatusPending || rec.BillingAnomalyClass != dispatch.BillingAnomalyRuleUncovered) {
				t.Fatalf("want RULE_UNCOVERED, got %+v", rec)
			}
		})
	}
}

// A reconnect that replays the stream from seq 0 (or a new attempt) restarts the accumulation.
func TestStreamRestartFromSeqZeroResetsAccumulation(t *testing.T) {
	f := newTextFixture(t, nil)
	s, tk := f.task(0x90)
	f.svc.ObserveOutputChunk(s, tk, 0, []byte("Hel"))
	f.svc.ObserveOutputChunk(s, tk, 1, []byte("lo"))
	f.stream(s, tk, 0, "Hel", "lo", " again")
	if code := f.postMeta(s, tk, 10, byteIDs("Hello again"), nil); code != http.StatusOK {
		t.Fatalf("worker-meta answered %d", code)
	}
	if rec := f.await(s, tk, nil); rec.BillingStatus != dispatch.BillingCheckStatusVerified {
		t.Fatalf("restarted stream: %+v", rec)
	}
}

// A Worker that streams one thing and claims tokens for more is still held for reference review,
// and so is one that signs two different counts; neither gets usage.
func TestDishonestClaimsStillSuspected(t *testing.T) {
	f := newTextFixture(t, nil)

	s, tk := f.task(0xa0)
	f.stream(s, tk, 0, "The answer is 42.")
	if code := f.postMeta(s, tk, 10, byteIDs("The answer is 42."+strings.Repeat(" filler", 40)), nil); code != http.StatusOK {
		t.Fatalf("worker-meta answered %d", code)
	}
	rec := f.await(s, tk, nil)
	if rec.BillingAnomalyClass != dispatch.BillingAnomalySuspectedMismatch || rec.AttestedBillingDigest == ([32]byte{}) ||
		rec.SettlementDisposition != SettlementDispositionHoldReferenceReview {
		t.Fatalf("padded claim: %+v", rec)
	}
	if code, u := f.usage(s, tk, 0); code != http.StatusOK || u.Verified || u.PromptTokens != nil || u.CompletionTokens != nil {
		t.Fatalf("usage of a suspected task: %d %+v", code, u)
	}

	s2, tk2 := f.task(0xb0)
	f.stream(s2, tk2, 0, "ok")
	if code := f.postMeta(s2, tk2, 10, byteIDs("ok"), nil); code != http.StatusOK {
		t.Fatalf("worker-meta answered %d", code)
	}
	f.await(s2, tk2, func(r AttestationRecord) bool { return r.BillingStatus == dispatch.BillingCheckStatusVerified })
	f.svc.ObserveInferReceiptSubmission(s2, tk2, 50, nil, nil)
	rec2 := f.await(s2, tk2, func(r AttestationRecord) bool {
		return r.BillingAnomalyClass == dispatch.BillingAnomalySuspectedMismatch
	})
	if rec2.Reason != "worker_prechain_receipt_token_count_equivocation" || rec2.AttestedBillingDigest == ([32]byte{}) {
		t.Fatalf("equivocated count: %+v", rec2)
	}
	if f.metrics.Snapshot().Counters[opsmetrics.CounterBillingAlerts]["suspected_token_mismatch"] == 0 {
		t.Fatal("no suspected_token_mismatch alert counted")
	}
}

// Worker-declared segments that are not the split of the streamed bytes are not trusted.
func TestWorkerSegmentsDifferingFromStreamAreRuleUncovered(t *testing.T) {
	f := newTextFixture(t, nil)
	s, tk := f.task(0xc0)
	f.stream(s, tk, 0, "plain answer")
	seg := &dispatch.CanonicalTextSegmentsV1{VisibleUTF8: []byte("plain answer"), ReasoningUTF8: []byte("invented")}
	if code := f.postMeta(s, tk, 10, byteIDs("plain answer"), seg); code != http.StatusOK {
		t.Fatalf("worker-meta answered %d", code)
	}
	rec := f.await(s, tk, nil)
	if rec.BillingAnomalyClass != dispatch.BillingAnomalyRuleUncovered || rec.Reason != "worker_segments_differ_from_streamed_output" {
		t.Fatalf("differing segments: %+v", rec)
	}
}

// The wire cross-repo golden vectors, asserted through this Builder's own path: the raw committed
// output streamed in frames produces the pinned canonical content digests, and the attested digest
// over the pinned inputs is the pinned TRUEOPEN_BILLING_ATTEST_V2 value.
func TestCrossRepoGoldenVectorsThroughBuilderPath(t *testing.T) {
	f := newTextFixture(t, nil)
	renderings := map[string][]string{
		"thinking_and_tool_calls": {"<think>\nUser asked for Tokyo weather; call get_weather first.\n</think>\n\nHere is the weather query." +
			"<tool_call>\n{\"name\": \"get_weather\", \"arguments\": {\"city\":\"Tokyo\",\"unit\":\"celsius\"}}\n</tool_call>\n" +
			"<tool_call>\n{\"name\": \"get_time\", \"arguments\": {\"tz\":\"Asia/Tokyo\"}}\n</tool_call>"},
		"thinking_only":                      {"<think>\n6 * 7 = 42\n</think>\n\n42"},
		"truncation_dangling_utf8_and_ufffd": {"你好", "你好\xe4\xb8", "你好�"},
	}
	n := byte(0xd0)
	for _, v := range dispatch.CrossRepoBillingGoldenVectors() {
		for _, raw := range renderings[v.Name] {
			s, tk := f.task(n)
			n += 2
			ids := byteIDs(raw)
			if v.Name == "truncation_dangling_utf8_and_ufffd" {
				ids = byteIDs("你好\xe4\xb8")
				f.setMaxOutput(tk, uint64(len(ids)))
			}
			// Frame boundaries fall mid-rune on purpose.
			cut := len(raw) / 2
			f.stream(s, tk, 0, raw[:cut], raw[cut:])
			if code := f.postMeta(s, tk, 10, ids, nil); code != http.StatusOK {
				t.Fatalf("%s: worker-meta answered %d", v.Name, code)
			}
			rec := f.await(s, tk, nil)
			if got := hex.EncodeToString(rec.CanonicalContentSHA256[:]); got != v.CanonicalContentSHA256Hex {
				t.Fatalf("%s %q: canonical content %s, want %s (%+v)", v.Name, raw, got, v.CanonicalContentSHA256Hex, rec)
			}
		}
		content, _ := dispatch.ParseHexHash32(v.CanonicalContentSHA256Hex)
		att, err := dispatch.AttestedBillingDigest(dispatch.BillingCheckStatusPending, dispatch.BillingAnomalySuspectedMismatch,
			v.ChainID, v.TaskID, v.UnitKind, v.AttestedUnits, content, v.RuleVersion)
		if err != nil || hex.EncodeToString(att[:]) != v.AttestedBillingDigestHex {
			t.Fatalf("%s: attested digest %x (%v), want %s", v.Name, att, err, v.AttestedBillingDigestHex)
		}
	}
	ids0, _ := dispatch.GeneratedTokenIDsHash(dispatch.GoldenVector0TokenIDs())
	if hex.EncodeToString(ids0[:]) != dispatch.GoldenVector0GeneratedTokenIDsHashHex {
		t.Fatalf("generated token ids hash %x", ids0)
	}
}

// apiUsageRequestAuth is the Trueopen-Request-Auth header the api gateway's real signer and encoder
// produce for GetBillingUsage on (0x11.., 0x22..) with wallet key 0x31.., nonce 0x07.., expiry
// 2100-01-01 (api src/sessions/billing-usage-auth.spec.ts pins the same string).
const apiUsageRequestAuth = "eyJyZXF1ZXN0X2RvbWFpbiI6IlRSVUVPUEVOX1NES19SRVFVRVNUX1YyIiwiY2hhaW5faWQiOiJ0cnVlb3Blbi0xIiwibWV0aG9kIjoiR2V0QmlsbGluZ1VzYWdlIiwiZW5kcG9pbnQiOiIvbmV4dXMudjEuSW5ncmVzc0FQSS9HZXRCaWxsaW5nVXNhZ2UiLCJzZXNzaW9uX2lkIjoiMHgxMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExIiwidGFza19pZCI6IjB4MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMiIsInJlcXVlc3Rfbm9uY2UiOiIwNzA3MDcwNzA3MDcwNzA3MDcwNzA3MDcwNzA3MDcwNzA3MDcwNzA3MDcwNzA3MDcwNzA3MDcwNzA3MDcwNzA3IiwiZXhwaXJ5X2hlaWdodF9vcl90aW1lIjo0MTAyNDQ0ODAwMDAwLCJib2R5X2RpZ2VzdCI6IjUwMWVmMzJiMzIwNTBmMWRlYTI0NTU3NGU2ZDZhYzhiNzlkOTBiMzViMmMzNjUzMzA5MWI1YzIyMmM3MDcyNDYiLCJzaWduZXJfYWRkcmVzcyI6InRydWVvcGVuMXc3MmplNnB1NTA5ZG5hYWRlNzQ3bTJ6bTZ0Y2wyZ3FnNHBtMDJtIiwic2lnbmF0dXJlIjoiZWFlOTkwYjk1OGRlMWE5NDNjNWM3OGI0NzY2NTBjNTE4NjQ2Yzg1ZWM3N2ViMDE1NjU0ZmUzYzZhYWU5YTk4ZTdlODdmODFmNmY1YWYwZTJjMDY0MjhiMjgwOGE5MGEwMjg5ZmQ1OGQ4MTcwNTg1ODE0MDUzY2NhMDVjMDY2YzQxYyIsInNpZ25hdHVyZV9jaGFpbl9pZCI6MX0"

// The header the api builds is accepted by this Builder's real verification, and only for the
// task, chain and owner it names.
func TestAPISignedUsageHeaderVerifiesInNexus(t *testing.T) {
	user := sdkauthtest.NewUser(0x31, "trueopen")
	if user.Address != "trueopen1w72je6pu509dnaade747m2zm6tcl2gqg4pm02m" {
		t.Fatalf("fixture wallet address %s", user.Address)
	}
	s, tk := strings.Repeat("11", 32), strings.Repeat("22", 32)
	sid, _ := dispatch.ParseHexHash32(s)
	tid, _ := dispatch.ParseHexHash32(tk)
	verify := func(owner, chainID string) int {
		r := httptest.NewRequest(http.MethodGet, "/v1/billing/usage/0x"+s+"/0x"+tk, nil)
		r.Header.Set(dispatch.RequestAuthHeader, apiUsageRequestAuth)
		code, _ := sdkauth.VerifyHTTPRequest(context.Background(), r, s, tk, sdkauth.VerifyOpts{
			ChainID: chainID, Method: dispatch.MethodGetBillingUsage, NowMS: time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC).Add(-time.Minute).UnixMilli(),
			Body: dispatch.GetBillingUsageBodyDigest(sid, tid), Bech32Prefix: "trueopen", ReplayCache: sdkauth.NewMemoryReplayCache(),
			Chain: sdkauthtest.Chain{Height: 100, Keys: map[string][]byte{user.Address: user.PubKey}},
		}, func(context.Context, string, string) (string, error) { return owner, nil })
		return code
	}
	if code := verify(user.Address, "trueopen-1"); code != http.StatusOK {
		t.Fatalf("api-signed usage header refused: %d", code)
	}
	if code := verify("trueopen1someoneelse", "trueopen-1"); code != http.StatusForbidden {
		t.Fatalf("api-signed header for another owner answered %d", code)
	}
	if code := verify(user.Address, "trueopen-2"); code != http.StatusUnauthorized {
		t.Fatalf("api-signed header on another chain answered %d", code)
	}
}

// Round 2 (audit 2): the input upper bound never accuses without a spec, counts images at the
// patch_tokens the request states, and gives up on video/audio input.
func TestPromptUpperBoundHonestCasesThroughBuilderPath(t *testing.T) {
	f := newTextFixture(t, nil)

	s1, tk1 := f.task(0x10)
	f.mu.Lock()
	f.models[tk1] = "no-spec-model"
	f.mu.Unlock()
	f.stream(s1, tk1, 0, "ok")
	if code := f.postMeta(s1, tk1, 99_999, byteIDs("ok"), nil); code != http.StatusOK {
		t.Fatalf("worker-meta answered %d", code)
	}
	if rec := f.await(s1, tk1, nil); rec.BillingAnomalyClass != dispatch.BillingAnomalyRuleUncovered || rec.AttestedBillingDigest != ([32]byte{}) {
		t.Fatalf("no spec: %+v", rec)
	}

	s2, tk2 := f.task(0x20)
	f.svc.ObserveOrderInputMedia(s2, tk2, 300, MultimodalInputSummary{Images: []uint64{20_480}})
	f.stream(s2, tk2, 0, "a cat")
	if code := f.postMeta(s2, tk2, 20_000, byteIDs("a cat"), nil); code != http.StatusOK {
		t.Fatalf("worker-meta answered %d", code)
	}
	if rec := f.await(s2, tk2, nil); rec.BillingStatus != dispatch.BillingCheckStatusVerified {
		t.Fatalf("16-megapixel image with stated patch tokens: %+v", rec)
	}

	s3, tk3 := f.task(0x30)
	f.svc.ObserveOrderInputMedia(s3, tk3, 300, MultimodalInputSummary{UncountedMedia: true})
	f.stream(s3, tk3, 0, "a song")
	if code := f.postMeta(s3, tk3, 5_000, byteIDs("a song"), nil); code != http.StatusOK {
		t.Fatalf("worker-meta answered %d", code)
	}
	if rec := f.await(s3, tk3, nil); rec.BillingAnomalyClass != dispatch.BillingAnomalyRuleUncovered || rec.Reason != "multimodal_media_not_counted" {
		t.Fatalf("audio input: %+v", rec)
	}
}

func TestSummarizeMultimodalInput(t *testing.T) {
	raw := []byte(`{"messages":[{"role":"user","content":[{"type":"text","text":"hi"},` +
		`{"type":"image_url","image_url":{"url":"cas://x","patch_tokens":1234}},` +
		`{"type":"image_url","image_url":{"url":"https://y"}},{"type":"input_audio","input_audio":{"data":"..."}}]}]}`)
	got, ok := SummarizeMultimodalInputJSON(raw)
	if !ok || len(got.Images) != 2 || got.Images[0] != 1234 || got.Images[1] != 0 || !got.UncountedMedia {
		t.Fatalf("summary %+v ok=%v", got, ok)
	}
	var sc MultimodalMarkerScanner
	sc.Feed([]byte(`{"type":"image`))
	sc.Feed([]byte(`_url","image_url":{}}`))
	if sum := sc.Summary(); len(sum.Images) != 2 || sum.UncountedMedia {
		t.Fatalf("streamed markers %+v", sum)
	}
}

// Round 2 (audit 1): an audio output whose Worker reported no duration is rule uncovered.
func TestAudioWithoutReportedDurationIsRuleUncovered(t *testing.T) {
	f := newTextFixture(t, nil)
	s, tk := f.task(0x40)
	f.svc.ObserveAudioBilling(AudioVerifyJob{SessionID: s, TaskID: tk, RemoteURI: "http://127.0.0.1:9/a.wav", ExpectedTotalBytes: 44})
	rec := f.await(s, tk, nil)
	if rec.BillingAnomalyClass != dispatch.BillingAnomalyRuleUncovered || rec.Reason != "miner_audio_duration_not_reported" || rec.AttestedBillingDigest != ([32]byte{}) {
		t.Fatalf("unreported duration: %+v", rec)
	}
}

// Round 3 (new 3): with a spec declaring LLaVA's fixed 576 tokens per image, an honest small image
// (gateway patch_tokens 16) passes the input bound through the Builder path.
func TestPromptUpperBoundUsesSpecImageAlgorithm(t *testing.T) {
	f := newTextFixture(t, nil)
	spec := byteSpec()
	spec.ImageTokenAlgorithm = dispatch.ImageTokensFixed
	spec.ImageFixedTokens = 576
	f.svc.RegisterTemplateSpec("llava", 1, spec)
	s, tk := f.task(0x50)
	f.mu.Lock()
	f.models[tk] = "llava"
	f.mu.Unlock()
	f.svc.ObserveOrderInputMedia(s, tk, 40, MultimodalInputSummary{Images: []uint64{16}})
	f.stream(s, tk, 0, "a dog")
	if code := f.postMeta(s, tk, 600, byteIDs("a dog"), nil); code != http.StatusOK {
		t.Fatalf("worker-meta answered %d", code)
	}
	if rec := f.await(s, tk, nil); rec.BillingStatus != dispatch.BillingCheckStatusVerified {
		t.Fatalf("honest LLaVA small image: %+v", rec)
	}
}

// testPCMWAV is a 16 kHz mono 16-bit PCM WAV of ms milliseconds.
func testPCMWAV(ms int) []byte {
	data := make([]byte, 32*ms)
	h := make([]byte, 44)
	copy(h[0:], "RIFF")
	binary.LittleEndian.PutUint32(h[4:], uint32(36+len(data)))
	copy(h[8:], "WAVEfmt ")
	binary.LittleEndian.PutUint32(h[16:], 16)
	binary.LittleEndian.PutUint16(h[20:], 1)
	binary.LittleEndian.PutUint16(h[22:], 1)
	binary.LittleEndian.PutUint32(h[24:], 16000)
	binary.LittleEndian.PutUint32(h[28:], 32000)
	binary.LittleEndian.PutUint16(h[32:], 2)
	binary.LittleEndian.PutUint16(h[34:], 16)
	copy(h[36:], "data")
	binary.LittleEndian.PutUint32(h[40:], uint32(len(data)))
	return append(h, data...)
}

// Round 3, second revision: the Builder flags only over-reported audio. A Worker reporting less
// than the scanned duration (an ASR duration from the transcript's last segment) is VERIFIED at its
// own lower number; one reporting beyond scan + tolerance is still suspected.
func TestAudioCheckFlagsOnlyOverReporting(t *testing.T) {
	f := newTextFixture(t, nil)
	wav := testPCMWAV(6_000)
	cases := []struct {
		n        byte
		reported uint64
		verified bool
	}{{0x60, 4_100, true}, {0x62, 6_000, true}, {0x64, 9_000, false}}
	for _, c := range cases {
		s, tk := f.task(c.n)
		f.svc.ObserveAudioBilling(AudioVerifyJob{SessionID: s, TaskID: tk, MinerReportedMS: c.reported, InlineBytes: wav})
		rec := f.await(s, tk, nil)
		if c.verified && (rec.BillingStatus != dispatch.BillingCheckStatusVerified || rec.AttestedBillingUnits != c.reported) {
			t.Fatalf("reported %d of 6000 ms: %+v", c.reported, rec)
		}
		if !c.verified && rec.BillingAnomalyClass != dispatch.BillingAnomalySuspectedMismatch {
			t.Fatalf("over-reported %d of 6000 ms: %+v", c.reported, rec)
		}
	}
}
