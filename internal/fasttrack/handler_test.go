package fasttrack

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/config"
)

func TestSSEImmediateChunkFlushingAndTelemetry(t *testing.T) {
	firstChunkSent := make(chan struct{})
	allowSecondChunk := make(chan struct{})
	var upstreamAcceptEncoding string
	var upstreamAuth string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		upstreamAcceptEncoding = r.Header.Get("Accept-Encoding")
		upstreamAuth = r.Header.Get("Authorization")

		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Error("upstream ResponseWriter lacks http.Flusher")
			return
		}

		// Leading SSE keepalive comment should not prematurely trigger TTFT before real data.
		_, _ = io.WriteString(w, ": keepalive\n\n")
		flusher.Flush()
		time.Sleep(5 * time.Millisecond)

		// Chunk 1: real token delta.
		_, _ = io.WriteString(w, `data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{"content":"Hello"}}],"usage":null}`+"\n\n")
		flusher.Flush()
		close(firstChunkSent)

		// Hold stream open until client confirms it already received Chunk 1!
		select {
		case <-allowSecondChunk:
		case <-r.Context().Done():
			return
		}

		// Chunk 2 + final usage chunk + [DONE].
		_, _ = io.WriteString(w, `data: {"id":"chatcmpl-1","choices":[{"index":0,"delta":{"content":" world"}}],"usage":null}`+"\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, `data: {"id":"chatcmpl-1","choices":[],"usage":{"prompt_tokens":18,"completion_tokens":2,"total_tokens":20}}`+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	h, err := New(nil, config.FastTrackConfig{
		Enabled:                true,
		UpstreamURL:            upstream.URL + "/v1",
		UpstreamAPIKey:         "mesh-gpu-secret",
		AllowAnonymousDevOnly:  true,
		DefaultDisableThinking: true,
		StripLogprobs:          true,
		MaxConcurrent:          16,
		RequestTimeoutMs:       30_000,
	}, "trueopen1builderfasttrack000")
	if err != nil {
		t.Fatalf("New fasttrack handler: %v", err)
	}
	defer h.Close()

	proxy := httptest.NewServer(h.Mux())
	defer proxy.Close()

	reqBody := `{"model":"Qwen/Qwen3.8-27B-FP8","stream":true,"messages":[{"role":"user","content":"hi"}]}`
	req, err := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions", strings.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	// Even if caller advertises gzip, fasttrack must not request gzip from upstream.
	req.Header.Set("Accept-Encoding", "gzip")

	client := &http.Client{
		Transport: &http.Transport{DisableCompression: true},
		Timeout:   10 * time.Second,
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST /v1/chat/completions: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get(HeaderExecutionMode); got != "fast-track" {
		t.Fatalf("%s = %q, want fast-track", HeaderExecutionMode, got)
	}
	if got := resp.Header.Get(HeaderChainVerified); got != "false" {
		t.Fatalf("%s = %q, want false", HeaderChainVerified, got)
	}
	if got := resp.Header.Get(HeaderBuilder); got != "trueopen1builderfasttrack000" {
		t.Fatalf("%s = %q, want trueopen1builderfasttrack000", HeaderBuilder, got)
	}
	if got := resp.Header.Get(HeaderFastRequestID); len(got) != 32 {
		t.Fatalf("%s = %q, want 32-hex id", HeaderFastRequestID, got)
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/event-stream") {
		t.Fatalf("Content-Type = %q, want text/event-stream", got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("Cache-Control = %q, want no-cache", got)
	}
	if got := resp.Header.Get("X-Accel-Buffering"); got != "no" {
		t.Fatalf("X-Accel-Buffering = %q, want no", got)
	}

	<-firstChunkSent

	// Read lines while upstream is STILL holding allowSecondChunk blocked.
	// If Nexus buffered the response, this read would deadlock until timeout!
	reader := bufio.NewReader(resp.Body)
	firstDataCh := make(chan string, 1)
	readErrCh := make(chan error, 1)
	go func() {
		for {
			line, rErr := reader.ReadString('\n')
			if rErr != nil {
				readErrCh <- rErr
				return
			}
			if strings.HasPrefix(line, "data:") {
				firstDataCh <- strings.TrimSpace(line)
				return
			}
		}
	}()

	select {
	case line := <-firstDataCh:
		if !strings.Contains(line, `"Hello"`) {
			t.Fatalf("first SSE data line = %q, expected Hello delta", line)
		}
	case rErr := <-readErrCh:
		t.Fatalf("unexpected error reading first SSE chunk: %v", rErr)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first SSE chunk while upstream held stream open (buffering regression!)")
	}

	// Verify mid-stream telemetry while stream is still open!
	midStats := fetchStats(t, proxy.URL)
	if midStats.RequestsTotal != 1 || midStats.RequestsInflight != 1 {
		t.Fatalf("mid-stream stats = %+v, want total=1 inflight=1", midStats)
	}
	if midStats.TTFTLastMs <= 0 || midStats.TTFTAvgMs <= 0 || midStats.TTFTSamples != 1 {
		t.Fatalf("expected positive mid-stream TTFT telemetry, got %+v", midStats)
	}

	// Now unblock upstream to emit Chunk 2, usage chunk, and [DONE].
	close(allowSecondChunk)
	rest, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read remaining SSE stream: %v", err)
	}
	if !strings.Contains(string(rest), `" world"`) || !strings.Contains(string(rest), "data: [DONE]") {
		t.Fatalf("remaining SSE stream missing second chunk or [DONE]: %s", string(rest))
	}

	if upstreamAcceptEncoding != "" {
		t.Fatalf("upstream received Accept-Encoding=%q; expected empty (DisableCompression)", upstreamAcceptEncoding)
	}
	if upstreamAuth != "Bearer mesh-gpu-secret" {
		t.Fatalf("upstream Authorization = %q, want Bearer mesh-gpu-secret", upstreamAuth)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := h.FlushAudit(ctx); err != nil {
		t.Fatalf("FlushAudit: %v", err)
	}

	finalStats := fetchStats(t, proxy.URL)
	if !finalStats.Enabled ||
		finalStats.BuilderAddress != "trueopen1builderfasttrack000" ||
		finalStats.RequestsTotal != 1 ||
		finalStats.RequestsOK != 1 ||
		finalStats.RequestsFailed != 0 ||
		finalStats.RequestsInflight != 0 ||
		finalStats.SSEChunksTotal != 3 ||
		finalStats.PromptTokensTotal != 18 ||
		finalStats.CompletionTokensTotal != 2 ||
		finalStats.TotalTokensTotal != 20 {
		t.Fatalf("unexpected final stats: %+v", finalStats)
	}
}

func TestRequestMutationsThinkingAliasesAndStripLogprobs(t *testing.T) {
	var captured []byte
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var err error
		captured, err = io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"cmpl-1","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`))
	}))
	defer upstream.Close()

	h, err := New(nil, config.FastTrackConfig{
		Enabled:                true,
		UpstreamURL:            upstream.URL,
		AllowAnonymousDevOnly:  true,
		DefaultDisableThinking: true,
		StripLogprobs:          true,
		DefaultModel:           "Qwen/Qwen3.8-27B-FP8",
		ModelAliases: map[string]string{
			"chain/Qwen3.8-27B-FP8":  "Qwen/Qwen3.8-27B-FP8",
			"custom-mapped-thinking": "Qwen/Custom-Thinking-27B",
		},
	}, "trueopen1builder1")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	proxy := httptest.NewServer(h.Mux())
	defer proxy.Close()

	postJSON := func(t *testing.T, body string) map[string]any {
		t.Helper()
		resp, err := http.Post(proxy.URL+"/v1/chat/completions", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			raw, _ := io.ReadAll(resp.Body)
			t.Fatalf("status = %d, body = %s", resp.StatusCode, string(raw))
		}
		var decoded map[string]any
		dec := json.NewDecoder(bytes.NewReader(captured))
		dec.UseNumber()
		if err := dec.Decode(&decoded); err != nil {
			t.Fatalf("decode captured upstream payload: %v", err)
		}
		return decoded
	}

	// 1. Default thinking disabled + model alias remapped + logprobs/top_logprobs stripped + 64-bit seed & stream_options untouched.
	got := postJSON(t, `{
		"model": "chain/Qwen3.8-27B-FP8",
		"messages": [{"role":"user","content":"fast"}],
		"logprobs": true,
		"top_logprobs": 20,
		"seed": 9007199254740993,
		"stream_options": {"include_usage": true}
	}`)
	if got["model"] != "Qwen/Qwen3.8-27B-FP8" {
		t.Fatalf("model = %v, want Qwen/Qwen3.8-27B-FP8", got["model"])
	}
	if _, has := got["logprobs"]; has {
		t.Fatalf("expected logprobs stripped, got %v", got)
	}
	if _, has := got["top_logprobs"]; has {
		t.Fatalf("expected top_logprobs stripped, got %v", got)
	}
	kwargs, _ := got["chat_template_kwargs"].(map[string]any)
	if kwargs["enable_thinking"] != false {
		t.Fatalf("chat_template_kwargs = %v, want enable_thinking=false", kwargs)
	}
	if seedNum, _ := got["seed"].(json.Number); seedNum.String() != "9007199254740993" {
		t.Fatalf("64-bit seed precision lost: got %v", got["seed"])
	}
	streamOpts, _ := got["stream_options"].(map[string]any)
	if streamOpts["include_usage"] != true {
		t.Fatalf("stream_options not preserved: %v", got["stream_options"])
	}

	// 2. Caller explicitly sets chat_template_kwargs.enable_thinking = true -> preserved!
	got = postJSON(t, `{
		"model": "Qwen/Qwen3.8-27B-FP8",
		"messages": [{"role":"user","content":"reason"}],
		"chat_template_kwargs": {"enable_thinking": true, "extra_flag": "kept"}
	}`)
	kwargs, _ = got["chat_template_kwargs"].(map[string]any)
	if kwargs["enable_thinking"] != true || kwargs["extra_flag"] != "kept" {
		t.Fatalf("explicit chat_template_kwargs not preserved: %v", kwargs)
	}

	// 3. "-thinking" suffix strips suffix, resolves base alias, and forces enable_thinking=true.
	got = postJSON(t, `{
		"model": "chain/Qwen3.8-27B-FP8-thinking",
		"messages": [{"role":"user","content":"think deeply"}],
		"chat_template_kwargs": {"enable_thinking": false}
	}`)
	if got["model"] != "Qwen/Qwen3.8-27B-FP8" {
		t.Fatalf("expected -thinking stripped and aliased to Qwen/Qwen3.8-27B-FP8, got %v", got["model"])
	}
	kwargs, _ = got["chat_template_kwargs"].(map[string]any)
	if kwargs["enable_thinking"] != true {
		t.Fatalf("expected -thinking model suffix to force enable_thinking=true, got %v", kwargs)
	}

	// 4. Explicit alias for a "-thinking" model name keeps mapped target without stripping.
	got = postJSON(t, `{
		"model": "custom-mapped-thinking",
		"messages": [{"role":"user","content":"think"}]
	}`)
	if got["model"] != "Qwen/Custom-Thinking-27B" {
		t.Fatalf("expected explicit -thinking alias target Qwen/Custom-Thinking-27B, got %v", got["model"])
	}
	kwargs, _ = got["chat_template_kwargs"].(map[string]any)
	if kwargs["enable_thinking"] != true {
		t.Fatalf("expected enable_thinking=true, got %v", kwargs)
	}

	// 5. Empty model fills default_model; absent stream_options stays absent.
	got = postJSON(t, `{"messages": [{"role":"user","content":"default model"}]}`)
	if got["model"] != "Qwen/Qwen3.8-27B-FP8" {
		t.Fatalf("expected default_model fallback Qwen/Qwen3.8-27B-FP8, got %v", got["model"])
	}
	if _, has := got["stream_options"]; has {
		t.Fatalf("stream_options must remain absent when caller did not specify it: %v", got)
	}

	// 6. When strip_logprobs=false, logprobs are preserved.
	hKeepLP, err := New(nil, config.FastTrackConfig{
		Enabled:                true,
		UpstreamURL:            upstream.URL,
		AllowAnonymousDevOnly:  true,
		DefaultDisableThinking: false,
		StripLogprobs:          false,
	}, "trueopen1builder1")
	if err != nil {
		t.Fatal(err)
	}
	defer hKeepLP.Close()
	proxyKeepLP := httptest.NewServer(hKeepLP.Mux())
	defer proxyKeepLP.Close()

	resp, err := http.Post(proxyKeepLP.URL+"/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"m1","messages":[],"logprobs":true,"top_logprobs":5}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	var kept map[string]any
	if err := json.Unmarshal(captured, &kept); err != nil {
		t.Fatal(err)
	}
	if kept["logprobs"] != true || kept["top_logprobs"] != float64(5) {
		t.Fatalf("expected logprobs preserved when strip_logprobs=false, got %v", kept)
	}
	if _, has := kept["chat_template_kwargs"]; has {
		t.Fatalf("expected no chat_template_kwargs when default_disable_thinking=false, got %v", kept)
	}
}

func TestClientAuthCORSAndConcurrencyLimit(t *testing.T) {
	holdUpstream := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"Qwen/Qwen3.8-27B-FP8","object":"model"}]}`))
		case "/v1/chat/completions":
			<-holdUpstream
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"1","choices":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	h, err := New(nil, config.FastTrackConfig{
		Enabled:       true,
		UpstreamURL:   upstream.URL + "/v1",
		APIKeys:       []string{"secret-alpha", "secret-beta"},
		MaxConcurrent: 1,
	}, "trueopen1authbuilder")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	proxy := httptest.NewServer(h.Mux())
	defer proxy.Close()

	// OPTIONS CORS preflight succeeds without Authorization header.
	optReq, _ := http.NewRequest(http.MethodOptions, proxy.URL+"/v1/chat/completions", nil)
	optResp, err := http.DefaultClient.Do(optReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = optResp.Body.Close()
	if optResp.StatusCode != http.StatusNoContent {
		t.Fatalf("OPTIONS status = %d, want 204", optResp.StatusCode)
	}
	if got := optResp.Header.Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("CORS Allow-Origin = %q, want *", got)
	}

	// Missing Authorization -> 401 with exact standard OpenAI invalid_api_key JSON.
	const want401JSON = `{"error":{"message":"Invalid or missing API key.","type":"invalid_request_error","param":null,"code":"invalid_api_key"}}`
	unauthResp, err := http.Post(proxy.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"m","messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	unauthBody, _ := io.ReadAll(unauthResp.Body)
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST status = %d, want 401", unauthResp.StatusCode)
	}
	if string(unauthBody) != want401JSON {
		t.Fatalf("unauthenticated 401 JSON = %s, want %s", string(unauthBody), want401JSON)
	}
	if unauthResp.Header.Get(HeaderExecutionMode) != "fast-track" || unauthResp.Header.Get(HeaderChainVerified) != "false" {
		t.Fatalf("401 response missing channel headers: %v", unauthResp.Header)
	}

	// Wrong Bearer key -> 401.
	badReq, _ := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions", strings.NewReader(`{"model":"m","messages":[]}`))
	badReq.Header.Set("Authorization", "Bearer wrong-key")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	badBody, _ := io.ReadAll(badResp.Body)
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized || string(badBody) != want401JSON {
		t.Fatalf("wrong key POST = %d %s, want 401 %s", badResp.StatusCode, string(badBody), want401JSON)
	}

	// Valid Bearer key on GET /v1/models -> 200 with "fast_track": true and channel headers.
	modReq, _ := http.NewRequest(http.MethodGet, proxy.URL+"/v1/models", nil)
	modReq.Header.Set("Authorization", "Bearer secret-beta")
	modResp, err := http.DefaultClient.Do(modReq)
	if err != nil {
		t.Fatal(err)
	}
	modBytes, _ := io.ReadAll(modResp.Body)
	_ = modResp.Body.Close()
	if modResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/models status = %d, body = %s", modResp.StatusCode, string(modBytes))
	}
	if modResp.Header.Get(HeaderExecutionMode) != "fast-track" || modResp.Header.Get(HeaderChainVerified) != "false" {
		t.Fatalf("GET /v1/models missing channel headers: %v", modResp.Header)
	}
	var modelsJSON map[string]any
	if err := json.Unmarshal(modBytes, &modelsJSON); err != nil {
		t.Fatal(err)
	}
	if modelsJSON["fast_track"] != true || modelsJSON["object"] != "list" {
		t.Fatalf("unexpected /v1/models JSON: %v", modelsJSON)
	}

	// Concurrency limit = 1: start one blocked request, verify second returns 429 immediately.
	firstDone := make(chan int, 1)
	go func() {
		r1, _ := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions", strings.NewReader(`{"model":"m","messages":[]}`))
		r1.Header.Set("Authorization", "Bearer secret-alpha")
		res1, doErr := http.DefaultClient.Do(r1)
		if doErr != nil {
			firstDone <- -1
			return
		}
		_ = res1.Body.Close()
		firstDone <- res1.StatusCode
	}()

	// Unauthenticated /v1/fast-track/stats -> 401 (N-S6).
	unauthStResp, err := http.Get(proxy.URL + "/v1/fast-track/stats")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthStResp.Body.Close()
	if unauthStResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /v1/fast-track/stats = %d, want 401 (N-S6)", unauthStResp.StatusCode)
	}

	// Wait until requests_inflight reaches 1.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if fetchStatsWithAuth(t, proxy.URL, "secret-alpha").RequestsInflight == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	r2, _ := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions", strings.NewReader(`{"model":"m","messages":[]}`))
	r2.Header.Set("Authorization", "Bearer secret-alpha")
	res2, err := http.DefaultClient.Do(r2)
	if err != nil {
		t.Fatal(err)
	}
	_ = res2.Body.Close()
	if res2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second concurrent request status = %d, want 429", res2.StatusCode)
	}

	close(holdUpstream)
	if code := <-firstDone; code != http.StatusOK {
		t.Fatalf("first request status = %d, want 200", code)
	}

	stats := fetchStatsWithAuth(t, proxy.URL, "secret-alpha")
	// 2 unauthorized + 1 rate-limited = 3 failed; 1 ok = 4 total.
	if stats.RequestsTotal != 4 || stats.RequestsOK != 1 || stats.RequestsFailed != 3 || stats.RequestsInflight != 0 {
		t.Fatalf("unexpected stats after auth & concurrency checks: %+v", stats)
	}
}

func TestUpstreamTLSPubKeyHashAndInsecureSkipVerify(t *testing.T) {
	tlsUpstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"Qwen/Qwen3.8-27B-FP8"}]}`))
	}))
	defer tlsUpstream.Close()

	leaf := tlsUpstream.Certificate()
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	actualPin := hex.EncodeToString(sum[:])

	// 1. Matching SPKI SHA-256 pin succeeds against self-signed TLS upstream.
	hPinned, err := New(nil, config.FastTrackConfig{
		Enabled:               true,
		UpstreamURL:           tlsUpstream.URL + "/v1",
		AllowAnonymousDevOnly: true,
		TLSPubKeyHash:         actualPin,
	}, "trueopen1tls")
	if err != nil {
		t.Fatal(err)
	}
	defer hPinned.Close()
	srvPinned := httptest.NewServer(hPinned.Mux())
	defer srvPinned.Close()

	resp, err := http.Get(srvPinned.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pinned TLS GET /v1/models status = %d, want 200", resp.StatusCode)
	}

	// 2. Mismatched SPKI SHA-256 pin rejects peer certificate -> 502 Bad Gateway.
	wrongPin := strings.Repeat("a", 64)
	if wrongPin == actualPin {
		wrongPin = strings.Repeat("b", 64)
	}
	hWrongPin, err := New(nil, config.FastTrackConfig{
		Enabled:               true,
		UpstreamURL:           tlsUpstream.URL + "/v1",
		AllowAnonymousDevOnly: true,
		TLSPubKeyHash:         wrongPin,
	}, "trueopen1tls")
	if err != nil {
		t.Fatal(err)
	}
	defer hWrongPin.Close()
	srvWrongPin := httptest.NewServer(hWrongPin.Mux())
	defer srvWrongPin.Close()

	respWrong, err := http.Get(srvWrongPin.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	_ = respWrong.Body.Close()
	if respWrong.StatusCode != http.StatusBadGateway {
		t.Fatalf("mismatched pin GET /v1/models status = %d, want 502", respWrong.StatusCode)
	}

	// 3. tls_insecure_skip_verify=true succeeds against self-signed TLS upstream without pin.
	hSkipVerify, err := New(nil, config.FastTrackConfig{
		Enabled:               true,
		UpstreamURL:           tlsUpstream.URL + "/v1",
		AllowAnonymousDevOnly: true,
		TLSInsecureSkipVerify: true,
	}, "trueopen1tls")
	if err != nil {
		t.Fatal(err)
	}
	defer hSkipVerify.Close()
	srvSkipVerify := httptest.NewServer(hSkipVerify.Mux())
	defer srvSkipVerify.Close()

	respSkip, err := http.Get(srvSkipVerify.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	_ = respSkip.Body.Close()
	if respSkip.StatusCode != http.StatusOK {
		t.Fatalf("tls_insecure_skip_verify GET /v1/models status = %d, want 200", respSkip.StatusCode)
	}
}

func fetchStats(t *testing.T, baseURL string) Stats {
	t.Helper()
	return fetchStatsWithAuth(t, baseURL, "")
}

func fetchStatsWithAuth(t *testing.T, baseURL, bearer string) Stats {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+"/v1/fast-track/stats", nil)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /v1/fast-track/stats: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/v1/fast-track/stats status = %d", resp.StatusCode)
	}
	var st Stats
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("decode stats: %v", err)
	}
	return st
}

// TestHTTP2MultiplexingWithTLSPubKeyPinningAnd32ConcurrentStreams proves that:
//  1. ForceAttemptHTTP2 + TLSClientConfig (tls_pubkey_hash SPKI pinning) + custom DialContext (TCP_NODELAY)
//     negotiates HTTP/2 ("h2", ProtoMajor == 2) with an HTTPS H2 upstream.
//  2. 32 simultaneously active streaming SSE requests multiplex over the single pre-warmed TLS
//     connection (1 TLS handshake total instead of 32 TLS handshakes!).
func TestHTTP2MultiplexingWithTLSPubKeyPinningAnd32ConcurrentStreams(t *testing.T) {
	const concurrentStreams = 32

	var (
		tlsHandshakes atomic.Int64
		tcpConns      atomic.Int64
		arrived       atomic.Int64
		h2Requests    atomic.Int64
		remoteAddrs   sync.Map
	)
	allArrived := make(chan struct{})
	var closeBarrierOnce sync.Once

	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 2 {
			h2Requests.Add(1)
		}
		remoteAddrs.Store(r.RemoteAddr, struct{}{})

		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"Qwen/Qwen3.8-27B-FP8","object":"model"}]}`))
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher := w.(http.Flusher)
			_, _ = io.WriteString(w, `data: {"id":"h2-stream","choices":[{"index":0,"delta":{"content":"tok1"}}],"usage":null}`+"\n\n")
			flusher.Flush()

			if arrived.Add(1) == concurrentStreams {
				closeBarrierOnce.Do(func() { close(allArrived) })
			}
			// Hold all 32 streams open concurrently until every single stream has arrived!
			// Over HTTP/1.1 this barrier would force 32 separate TCP+TLS connections.
			select {
			case <-allArrived:
			case <-r.Context().Done():
				return
			}

			_, _ = io.WriteString(w, `data: {"id":"h2-stream","choices":[],"usage":{"prompt_tokens":8,"completion_tokens":1,"total_tokens":9}}`+"\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			flusher.Flush()
		default:
			http.NotFound(w, r)
		}
	}))
	upstream.EnableHTTP2 = true
	upstream.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			tcpConns.Add(1)
		}
	}
	upstream.TLS = &tls.Config{
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			tlsHandshakes.Add(1)
			return nil, nil
		},
	}
	upstream.StartTLS()
	defer upstream.Close()

	leaf := upstream.Certificate()
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	spkiPin := hex.EncodeToString(sum[:])

	// Direct transport sanity check: h.client itself negotiates resp.ProtoMajor == 2.
	h, err := New(nil, config.FastTrackConfig{
		Enabled:                true,
		UpstreamURL:            upstream.URL + "/v1",
		UpstreamAPIKey:         "devnet-h2-key",
		AllowAnonymousDevOnly:  true,
		TLSPubKeyHash:          spkiPin,
		DefaultDisableThinking: true,
		StripLogprobs:          true,
		MaxConcurrent:          128,
		WarmConnections:        4,
	}, "trueopen1h2builder")
	if err != nil {
		t.Fatalf("New fasttrack H2 handler: %v", err)
	}
	defer h.Close()

	// Proactive pre-warm already established the 1 HTTP/2 TLS connection before any client request!
	if got := tlsHandshakes.Load(); got != 1 {
		t.Fatalf("TLS handshakes after startup pre-warm = %d, want 1", got)
	}
	if st := h.SnapshotStats(); st.UpstreamProto != "h2" || st.WarmupsTotal < 1 {
		t.Fatalf("expected upstream_proto=h2 and warmups_total>=1 after pre-warm, got %+v", st)
	}

	// Also verify a direct RoundTrip through h.client observes resp.ProtoMajor == 2.
	directReq, err := http.NewRequest(http.MethodGet, h.modelsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	directResp, err := h.client.Do(directReq)
	if err != nil {
		t.Fatalf("direct h.client GET /v1/models: %v", err)
	}
	_, _ = io.Copy(io.Discard, directResp.Body)
	_ = directResp.Body.Close()
	if directResp.ProtoMajor != 2 {
		t.Fatalf("direct upstream resp.ProtoMajor = %d (%s), want 2 (HTTP/2)", directResp.ProtoMajor, directResp.Proto)
	}

	proxy := httptest.NewServer(h.Mux())
	defer proxy.Close()

	proxyClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			MaxIdleConnsPerHost: concurrentStreams * 2,
			DisableCompression:  true,
		},
	}
	defer proxyClient.CloseIdleConnections()

	errCh := make(chan error, concurrentStreams)
	var wg sync.WaitGroup
	wg.Add(concurrentStreams)
	for i := 0; i < concurrentStreams; i++ {
		go func(idx int) {
			defer wg.Done()
			payload := fmt.Sprintf(`{"model":"Qwen/Qwen3.8-27B-FP8","stream":true,"messages":[{"role":"user","content":"req-%d"}]}`, idx)
			resp, postErr := proxyClient.Post(proxy.URL+"/v1/chat/completions", "application/json", strings.NewReader(payload))
			if postErr != nil {
				errCh <- fmt.Errorf("stream %d POST error: %w", idx, postErr)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				raw, _ := io.ReadAll(resp.Body)
				errCh <- fmt.Errorf("stream %d status=%d body=%s", idx, resp.StatusCode, string(raw))
				return
			}
			bodyBytes, rErr := io.ReadAll(resp.Body)
			if rErr != nil {
				errCh <- fmt.Errorf("stream %d read body: %w", idx, rErr)
				return
			}
			text := string(bodyBytes)
			if !strings.Contains(text, `"tok1"`) || !strings.Contains(text, "data: [DONE]") {
				errCh <- fmt.Errorf("stream %d incomplete SSE body: %s", idx, text)
				return
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for streamErr := range errCh {
		t.Fatal(streamErr)
	}

	if got := tlsHandshakes.Load(); got != 1 {
		t.Fatalf("32 concurrent HTTP/2 streams used %d TLS handshakes, want 1!", got)
	}
	if got := tcpConns.Load(); got != 1 {
		t.Fatalf("32 concurrent HTTP/2 streams opened %d TCP connections, want 1!", got)
	}
	uniqueConns := 0
	remoteAddrs.Range(func(_, _ any) bool {
		uniqueConns++
		return true
	})
	if uniqueConns != 1 {
		t.Fatalf("upstream saw %d distinct client RemoteAddrs, want 1 multiplexed H2 socket", uniqueConns)
	}
	// 1 pre-warm + 1 direct sanity check + 32 concurrent streams = 34 HTTP/2 requests.
	if got := h2Requests.Load(); got < concurrentStreams+2 {
		t.Fatalf("expected all %d upstream requests over HTTP/2, got %d", concurrentStreams+2, got)
	}

	flushCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := h.FlushAudit(flushCtx); err != nil {
		t.Fatalf("FlushAudit: %v", err)
	}

	st := fetchStats(t, proxy.URL)
	if st.UpstreamProto != "h2" || st.RequestsTotal != concurrentStreams || st.RequestsOK != concurrentStreams ||
		st.TTFTSamples != concurrentStreams || st.TTFTP50Ms <= 0 || st.TTFTP95Ms <= 0 {
		t.Fatalf("unexpected stats after 32 H2 streams: %+v", st)
	}
}

// TestProactivePreWarmBeforeFirstClientRequestAndKeepAlive verifies both:
//  1. HTTPS HTTP/2 pre-warming + background keep-alive ticker before the first client request.
//  2. HTTPS HTTP/1.1 fallback parallel multi-socket pre-warming (4 warm TLS sockets before first request).
func TestProactivePreWarmBeforeFirstClientRequestAndKeepAlive(t *testing.T) {
	t.Run("https_h2_prewarm_and_keepalive", func(t *testing.T) {
		var handshakes atomic.Int64
		var modelsProbes atomic.Int64

		upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/models":
				modelsProbes.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"Qwen/Qwen3.8-27B-FP8"}]}`))
			case "/v1/chat/completions":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"1","choices":[{"message":{"role":"assistant","content":"warm"}}]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		upstream.EnableHTTP2 = true
		upstream.TLS = &tls.Config{
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				handshakes.Add(1)
				return nil, nil
			},
		}
		upstream.StartTLS()
		defer upstream.Close()

		leaf := upstream.Certificate()
		pinSum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)

		h, err := New(nil, config.FastTrackConfig{
			Enabled:               true,
			UpstreamURL:           upstream.URL + "/v1",
			AllowAnonymousDevOnly: true,
			TLSPubKeyHash:         hex.EncodeToString(pinSum[:]),
			WarmConnections:       4,
			KeepAliveIntervalMs:   50,
		}, "trueopen1warmer")
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()

		// Before ANY client request is sent, TLS connection #1 is already warm and /v1/models cached.
		if got := handshakes.Load(); got != 1 {
			t.Fatalf("handshakes before first client request = %d, want 1", got)
		}
		if st := h.SnapshotStats(); st.UpstreamProto != "h2" || st.WarmupsTotal < 1 {
			t.Fatalf("stats before first client request = %+v, want h2 and warmups_total>=1", st)
		}

		// Wait for at least one periodic keep-alive tick and confirm it reuses the same H2 TLS session.
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if h.SnapshotStats().WarmupsTotal >= 2 {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if st := h.SnapshotStats(); st.WarmupsTotal < 2 {
			t.Fatalf("expected background keep-alive warmer to increment warmups_total>=2, got %+v", st)
		}
		if got := handshakes.Load(); got != 1 {
			t.Fatalf("handshakes after keep-alive probe = %d, want 1", got)
		}

		// Now send the first client request: zero additional TLS handshakes occur!
		proxy := httptest.NewServer(h.Mux())
		defer proxy.Close()

		resp, err := http.Post(proxy.URL+"/v1/chat/completions", "application/json",
			strings.NewReader(`{"model":"Qwen/Qwen3.8-27B-FP8","messages":[{"role":"user","content":"hi"}]}`))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("first client request status = %d, want 200", resp.StatusCode)
		}
		if got := handshakes.Load(); got != 1 {
			t.Fatalf("handshakes after first client request = %d, want 1 (zero cold handshake)", got)
		}
	})

	t.Run("https_http11_fallback_multi_socket_prewarm", func(t *testing.T) {
		const warmTarget = 4
		var handshakes atomic.Int64
		var chatArrived atomic.Int64
		all4Barrier := make(chan struct{})
		var once sync.Once

		// Standard StartTLS without EnableHTTP2 speaks HTTPS HTTP/1.1 only.
		upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/models":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"Qwen/Qwen3.8-27B-FP8"}]}`))
			case "/v1/chat/completions":
				if chatArrived.Add(1) == warmTarget {
					once.Do(func() { close(all4Barrier) })
				}
				select {
				case <-all4Barrier:
				case <-r.Context().Done():
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"id":"1","choices":[{"message":{"role":"assistant","content":"ok"}}]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		upstream.TLS = &tls.Config{
			GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				handshakes.Add(1)
				return nil, nil
			},
		}
		upstream.StartTLS()
		defer upstream.Close()

		h, err := New(nil, config.FastTrackConfig{
			Enabled:               true,
			UpstreamURL:           upstream.URL + "/v1",
			AllowAnonymousDevOnly: true,
			TLSInsecureSkipVerify: true,
			WarmConnections:       warmTarget,
			KeepAliveIntervalMs:   -1,
		}, "trueopen1h11warmer")
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()

		// All 4 HTTP/1.1 TLS sockets were pre-warmed concurrently before the first client request!
		if got := handshakes.Load(); got != warmTarget {
			t.Fatalf("HTTP/1.1 pre-warmed TLS handshakes = %d, want %d", got, warmTarget)
		}
		if st := h.SnapshotStats(); st.UpstreamProto != "http/1.1" || st.WarmupsTotal != warmTarget {
			t.Fatalf("unexpected HTTP/1.1 pre-warm stats: %+v", st)
		}

		proxy := httptest.NewServer(h.Mux())
		defer proxy.Close()

		var wg sync.WaitGroup
		wg.Add(warmTarget)
		for i := 0; i < warmTarget; i++ {
			go func() {
				defer wg.Done()
				resp, postErr := http.Post(proxy.URL+"/v1/chat/completions", "application/json",
					strings.NewReader(`{"model":"Qwen/Qwen3.8-27B-FP8","messages":[{"role":"user","content":"hi"}]}`))
				if postErr != nil {
					t.Errorf("POST error: %v", postErr)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}()
		}
		wg.Wait()

		// 4 simultaneous HTTP/1.1 requests reused the 4 pre-warmed TLS sockets with ZERO new handshakes!
		if got := handshakes.Load(); got != warmTarget {
			t.Fatalf("handshakes after %d concurrent HTTP/1.1 requests = %d, want %d", warmTarget, got, warmTarget)
		}
	})
}

// TestModelsShortTTLCacheSubMillisecondAndErrorInvalidation proves that warm GET /v1/models hits
// respond in < 1 ms without paying upstream RTT, increment models_cache_hits, and invalidate on error.
func TestModelsShortTTLCacheSubMillisecondAndErrorInvalidation(t *testing.T) {
	var upstreamModelsHits atomic.Int64
	var failModels atomic.Bool

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		upstreamModelsHits.Add(1)
		if failModels.Load() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"backend restarting"}}`))
			return
		}
		// Simulate 45ms cross-region RTT on uncached upstream GET /v1/models.
		time.Sleep(45 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"Qwen/Qwen3.8-27B-FP8","object":"model"}]}`))
	}))
	defer upstream.Close()

	h, err := New(nil, config.FastTrackConfig{
		Enabled:               true,
		UpstreamURL:           upstream.URL + "/v1",
		AllowAnonymousDevOnly: true,
		WarmConnections:       1,
		KeepAliveIntervalMs:   -1,
		ModelsCacheTTLMs:      80,
	}, "trueopen1cachebuilder")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Startup pre-warm already populated the /v1/models cache once.
	if got := upstreamModelsHits.Load(); got != 1 {
		t.Fatalf("upstream /v1/models hits after pre-warm = %d, want 1", got)
	}

	proxy := httptest.NewServer(h.Mux())
	defer proxy.Close()

	warmClient := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{MaxIdleConnsPerHost: 16},
	}
	defer warmClient.CloseIdleConnections()

	// Prime the client->proxy loopback TCP socket with GET /v1/fast-track/stats so we measure
	// pure warm GET /v1/models handler latency without test-client socket dial jitter.
	primeResp, err := warmClient.Get(proxy.URL + "/v1/fast-track/stats")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, primeResp.Body)
	_ = primeResp.Body.Close()

	const warmRequests = 10
	var totalElapsed time.Duration
	for i := 0; i < warmRequests; i++ {
		t0 := time.Now()
		resp, getErr := warmClient.Get(proxy.URL + "/v1/models")
		if getErr != nil {
			t.Fatalf("warm GET /v1/models #%d: %v", i, getErr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		totalElapsed += time.Since(t0)

		if resp.StatusCode != http.StatusOK {
			t.Fatalf("warm GET /v1/models status = %d, body = %s", resp.StatusCode, string(raw))
		}
		if !strings.Contains(string(raw), `"fast_track":true`) {
			t.Fatalf("cached /v1/models missing fast_track=true: %s", string(raw))
		}
	}

	avgWarmLatency := totalElapsed / warmRequests
	// The sub-millisecond budget is a wall-clock property of an uninstrumented build;
	// under the race detector it is logged. The upstream hit count below still proves
	// every warm request was served from the cache.
	if avgWarmLatency >= time.Millisecond && raceDetectorOn {
		t.Logf("average warm GET /v1/models latency = %s under the race detector (<1ms not enforced)", avgWarmLatency)
	} else if avgWarmLatency >= time.Millisecond {
		t.Fatalf("average warm GET /v1/models latency = %s, want < 1ms (upstream sleeps 45ms)", avgWarmLatency)
	}
	if got := upstreamModelsHits.Load(); got != 1 {
		t.Fatalf("upstream /v1/models hits during %d warm cache requests = %d, want still 1", warmRequests, got)
	}
	st := fetchStats(t, proxy.URL)
	if st.ModelsCacheHits != warmRequests {
		t.Fatalf("models_cache_hits = %d, want %d", st.ModelsCacheHits, warmRequests)
	}

	// Wait for 80ms TTL to expire, then make upstream return 503 and verify cache invalidates cleanly.
	time.Sleep(100 * time.Millisecond)
	failModels.Store(true)

	errResp, err := warmClient.Get(proxy.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, errResp.Body)
	_ = errResp.Body.Close()
	if errResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status on upstream 503 = %d, want 503", errResp.StatusCode)
	}

	// Recover upstream -> next GET /v1/models fetches fresh 200 OK and re-populates cache.
	failModels.Store(false)
	recResp, err := warmClient.Get(proxy.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, recResp.Body)
	_ = recResp.Body.Close()
	if recResp.StatusCode != http.StatusOK {
		t.Fatalf("recovered GET /v1/models status = %d, want 200", recResp.StatusCode)
	}
}

// TestTTFTRingBufferPercentilesAndResponsesEndpoint verifies the 256-sample rolling TTFT p50/p95
// ring buffer and OpenAI POST /v1/responses streaming pass-through.
func TestTTFTRingBufferPercentilesAndResponsesEndpoint(t *testing.T) {
	var gotResponsesBody []byte
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[]}`))
		case "/v1/responses":
			var err error
			gotResponsesBody, err = io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read /v1/responses body: %v", err)
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher := w.(http.Flusher)
			_, _ = io.WriteString(w, `data: {"type":"response.output_text.delta","delta":"Fast!"}`+"\n\n")
			flusher.Flush()
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			flusher.Flush()
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	h, err := New(nil, config.FastTrackConfig{
		Enabled:               true,
		UpstreamURL:           upstream.URL + "/v1",
		AllowAnonymousDevOnly: true,
		DefaultModel:          "Qwen/Qwen3.8-27B-FP8",
		StripLogprobs:         true,
		WarmConnections:       -1,
		KeepAliveIntervalMs:   -1,
	}, "trueopen1statsbuilder")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// Feed 44 old huge outliers (9000ms) followed by 256 exact samples 1ms..256ms.
	// The 256-entry ring buffer must evict all 44 outliers!
	for i := 0; i < 44; i++ {
		h.recordTTFT(int64(9000 * time.Millisecond))
	}
	for ms := 1; ms <= ttftRingSize; ms++ {
		h.recordTTFT(int64(ms) * int64(time.Millisecond))
	}

	st := h.SnapshotStats()
	if st.TTFTSamples != 300 {
		t.Fatalf("ttft_samples = %d, want 300", st.TTFTSamples)
	}
	// Over sorted [1ms..256ms]: nearest-rank p50 = ceil(0.50*256)=128ms, p95 = ceil(0.95*256)=244ms.
	if st.TTFTP50Ms != 128.0 {
		t.Fatalf("ttft_p50_ms = %v, want 128", st.TTFTP50Ms)
	}
	if st.TTFTP95Ms != 244.0 {
		t.Fatalf("ttft_p95_ms = %v, want 244", st.TTFTP95Ms)
	}

	// Verify POST /v1/responses streams SSE, fills default_model, strips logprobs, and omits chat_template_kwargs.
	proxy := httptest.NewServer(h.Mux())
	defer proxy.Close()

	resp, err := http.Post(proxy.URL+"/v1/responses", "application/json",
		strings.NewReader(`{"input":"hello responses","stream":true,"top_logprobs":5}`))
	if err != nil {
		t.Fatal(err)
	}
	respBytes, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(respBytes), `"Fast!"`) {
		t.Fatalf("POST /v1/responses = %d %s", resp.StatusCode, string(respBytes))
	}
	var forwarded map[string]any
	if err := json.Unmarshal(gotResponsesBody, &forwarded); err != nil {
		t.Fatal(err)
	}
	if forwarded["model"] != "Qwen/Qwen3.8-27B-FP8" {
		t.Fatalf("expected default_model on /v1/responses, got %v", forwarded["model"])
	}
	if _, hasLP := forwarded["top_logprobs"]; hasLP {
		t.Fatalf("expected top_logprobs stripped on /v1/responses, got %v", forwarded)
	}
	if _, hasKw := forwarded["chat_template_kwargs"]; hasKw {
		t.Fatalf("unexpected chat_template_kwargs injected into /v1/responses: %v", forwarded)
	}
}

func TestClientAPIKeyFileServeHTTPAndHonestLosslessFP8ModelRouting(t *testing.T) {
	const want401JSON = `{"error":{"message":"Invalid or missing API key.","type":"invalid_request_error","param":null,"code":"invalid_api_key"}}`
	const clientBearer = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"

	dir := t.TempDir()
	clientKeyFile := filepath.Join(dir, "nexus-fasttrack-client.key")
	if err := os.WriteFile(clientKeyFile, []byte(clientBearer+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var lastForwardedModel string
	var lastEnableThinking any

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"Qwen3.5-9B-FP8","object":"model"}]}`))
		case "/v1/chat/completions":
			body, _ := io.ReadAll(r.Body)
			var payload map[string]any
			_ = json.Unmarshal(body, &payload)
			mu.Lock()
			lastForwardedModel, _ = payload["model"].(string)
			if kw, ok := payload["chat_template_kwargs"].(map[string]any); ok {
				lastEnableThinking = kw["enable_thinking"]
			} else {
				lastEnableThinking = nil
			}
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"cmpl-fp8","choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":6,"completion_tokens":1,"total_tokens":7}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	h, err := New(nil, config.FastTrackConfig{
		Enabled:                true,
		UpstreamURL:            upstream.URL + "/v1",
		ClientAPIKeyFile:       clientKeyFile,
		DefaultDisableThinking: true,
		StripLogprobs:          true,
		PrewarmConnections:     2,
		ModelsCacheTTLMs:       15_000,
		DefaultModel:           "Qwen3.5-9B-FP8",
		AllowedModels: []string{
			"Qwen3.5-9B-FP8",
			"RedHatAI/Qwen3.5-9B-FP8-dynamic",
			"qwen-fast-fp8",
			"qwen-fast",
		},
		ModelAliases: map[string]string{
			"RedHatAI/Qwen3.5-9B-FP8-dynamic": "Qwen3.5-9B-FP8",
			"qwen-fast-fp8":                   "Qwen3.5-9B-FP8",
			"qwen-fast":                       "Qwen3.5-9B-FP8",
		},
	}, "trueopen1fp8builder")
	if err != nil {
		t.Fatalf("New fasttrack handler: %v", err)
	}
	defer h.Close()

	if !h.ClientAuthEnabled() {
		t.Fatal("expected ClientAuthEnabled() == true when client_api_key_file is configured")
	}

	// Mount Handler directly via its http.Handler ServeHTTP implementation.
	proxy := httptest.NewServer(h)
	defer proxy.Close()

	// 1. Reject unauthenticated, wrong Bearer, Basic auth, and X-API-Key-only on /v1/models and /v1/chat/completions.
	for _, tc := range []struct {
		name   string
		method string
		path   string
		hdrKey string
		hdrVal string
	}{
		{"missing auth on chat", http.MethodPost, "/v1/chat/completions", "", ""},
		{"missing auth on models", http.MethodGet, "/v1/models", "", ""},
		{"wrong bearer on chat", http.MethodPost, "/v1/chat/completions", "Authorization", "Bearer deadbeef"},
		{"wrong bearer on models", http.MethodGet, "/v1/models", "Authorization", "Bearer deadbeef"},
		{"non-bearer scheme", http.MethodPost, "/v1/chat/completions", "Authorization", "Basic " + clientBearer},
		{"x-api-key header rejected", http.MethodPost, "/v1/chat/completions", "X-API-Key", clientBearer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var bodyReader io.Reader
			if tc.method == http.MethodPost {
				bodyReader = strings.NewReader(`{"model":"Qwen3.5-9B-FP8","messages":[{"role":"user","content":"hi"}]}`)
			}
			req, _ := http.NewRequest(tc.method, proxy.URL+tc.path, bodyReader)
			if tc.hdrKey != "" {
				req.Header.Set(tc.hdrKey, tc.hdrVal)
			}
			resp, doErr := http.DefaultClient.Do(req)
			if doErr != nil {
				t.Fatal(doErr)
			}
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized || string(raw) != want401JSON {
				t.Fatalf("got status=%d body=%s, want 401 %s", resp.StatusCode, string(raw), want401JSON)
			}
			if resp.Header.Get(HeaderExecutionMode) != "fast-track" || resp.Header.Get(HeaderChainVerified) != "false" {
				t.Fatalf("missing channel headers on 401: %v", resp.Header)
			}
		})
	}

	// 2. Authenticated GET /v1/models succeeds with explicit channel headers.
	modReq, _ := http.NewRequest(http.MethodGet, proxy.URL+"/v1/models", nil)
	modReq.Header.Set("Authorization", "Bearer "+clientBearer)
	modResp, err := http.DefaultClient.Do(modReq)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, modResp.Body)
	_ = modResp.Body.Close()
	if modResp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated GET /v1/models status = %d, want 200", modResp.StatusCode)
	}
	if modResp.Header.Get(HeaderExecutionMode) != "fast-track" || modResp.Header.Get(HeaderChainVerified) != "false" {
		t.Fatalf("GET /v1/models headers = %v", modResp.Header)
	}

	// 3. Every honest lossless model ID (plus omitted model and -thinking suffix) forwards cleanly to Qwen3.5-9B-FP8.
	for _, tc := range []struct {
		reqModel     string
		wantThinking bool
	}{
		{"", false},
		{"Qwen3.5-9B-FP8", false},
		{"RedHatAI/Qwen3.5-9B-FP8-dynamic", false},
		{"qwen-fast-fp8", false},
		{"qwen-fast", false},
		{"Qwen3.5-9B-FP8-thinking", true},
		{"qwen-fast-thinking", true},
	} {
		payload := `{"messages":[{"role":"user","content":"ping"}]}`
		if tc.reqModel != "" {
			payload = fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"ping"}]}`, tc.reqModel)
		}
		req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+clientBearer)
		req.Header.Set("Content-Type", "application/json")
		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			t.Fatal(doErr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("model %q status = %d body = %s", tc.reqModel, resp.StatusCode, string(raw))
		}
		if resp.Header.Get(HeaderExecutionMode) != "fast-track" || resp.Header.Get(HeaderChainVerified) != "false" {
			t.Fatalf("POST /v1/chat/completions missing channel headers: %v", resp.Header)
		}
		mu.Lock()
		gotModel := lastForwardedModel
		gotThink := lastEnableThinking
		mu.Unlock()
		if gotModel != "Qwen3.5-9B-FP8" {
			t.Fatalf("caller model %q forwarded as %q, want Qwen3.5-9B-FP8", tc.reqModel, gotModel)
		}
		if gotThink != tc.wantThinking {
			t.Fatalf("caller model %q enable_thinking = %v, want %v", tc.reqModel, gotThink, tc.wantThinking)
		}
	}

	// 4. Deceptive / unlisted model IDs (NVFP4, 27B-FP8, arbitrary) are rejected fail-closed with HTTP 400.
	for _, disallowed := range []string{
		"qwen3.5-9b-nvfp4-mtp",
		"Qwen/Qwen3.8-27B-FP8",
		"chain/Qwen3.8-27B-FP8",
		"gpt-4o",
	} {
		payload := fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"ping"}]}`, disallowed)
		req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+clientBearer)
		req.Header.Set("Content-Type", "application/json")
		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			t.Fatal(doErr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), `"model_not_found"`) {
			t.Fatalf("disallowed model %q returned status=%d body=%s, want 400 model_not_found", disallowed, resp.StatusCode, string(raw))
		}
	}
}

func TestSyncPoolConcurrentRewriteSafetyUnderRace(t *testing.T) {
	const workers = 48
	const rounds = 6

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var reqObj struct {
			Model    string `json:"model"`
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(body, &reqObj); err != nil || len(reqObj.Messages) != 1 {
			http.Error(w, "corrupt JSON body", http.StatusBadRequest)
			return
		}
		nonce := reqObj.Messages[0].Content
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		flusher := w.(http.Flusher)
		_, _ = fmt.Fprintf(w, "data: {\"id\":\"1\",\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{\"content\":%q}}],\"usage\":null}\n\n", reqObj.Model, nonce)
		flusher.Flush()
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer upstream.Close()

	h, err := New(nil, config.FastTrackConfig{
		Enabled:                true,
		UpstreamURL:            upstream.URL + "/v1",
		ClientAPIKey:           "race-test-bearer-key",
		DefaultDisableThinking: true,
		StripLogprobs:          true,
		MaxConcurrent:          256,
		PrewarmConnections:     -1,
		KeepAliveIntervalMs:    -1,
		DefaultModel:           "Qwen3.5-9B-FP8",
		AllowedModels:          []string{"Qwen3.5-9B-FP8", "qwen-fast"},
		ModelAliases:           map[string]string{"qwen-fast": "Qwen3.5-9B-FP8"},
	}, "trueopen1racebuilder")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	proxy := httptest.NewServer(h)
	defer proxy.Close()

	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{MaxIdleConnsPerHost: workers * 2, DisableCompression: true},
	}
	defer client.CloseIdleConnections()

	errCh := make(chan error, workers*rounds)
	var wg sync.WaitGroup
	wg.Add(workers)
	for wIdx := 0; wIdx < workers; wIdx++ {
		go func(workerID int) {
			defer wg.Done()
			for rIdx := 0; rIdx < rounds; rIdx++ {
				nonce := fmt.Sprintf("nonce-w%02d-r%02d-%s", workerID, rIdx, strings.Repeat("x", (workerID*37+rIdx*113)%512))
				model := "Qwen3.5-9B-FP8"
				extra := ""
				switch (workerID + rIdx) % 3 {
				case 1:
					model = "qwen-fast"
					extra = `,"logprobs":true,"top_logprobs":5`
				case 2:
					model = "qwen-fast-thinking"
				}
				payload := fmt.Sprintf(`{"model":%q,"stream":true,"messages":[{"role":"user","content":%q}]%s}`, model, nonce, extra)
				req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions", strings.NewReader(payload))
				req.Header.Set("Authorization", "Bearer race-test-bearer-key")
				req.Header.Set("Content-Type", "application/json")
				resp, doErr := client.Do(req)
				if doErr != nil {
					errCh <- doErr
					return
				}
				raw, rErr := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if rErr != nil {
					errCh <- rErr
					return
				}
				if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), nonce) || !strings.Contains(string(raw), `"Qwen3.5-9B-FP8"`) {
					errCh <- fmt.Errorf("worker %d round %d corrupted stream: status=%d body=%s", workerID, rIdx, resp.StatusCode, string(raw))
					return
				}
			}
		}(wIdx)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}
}

func BenchmarkMutateChatCompletionRequestFastPath(b *testing.B) {
	h := &Handler{
		defaultDisableThinking: true,
		stripLogprobs:          true,
		defaultModel:           "Qwen/Qwen3.8-27B-FP8",
		modelAliases:           map[string]string{"chain/Qwen": "Qwen/Qwen3.8-27B-FP8"},
		encodedModels:          map[string]json.RawMessage{"Qwen/Qwen3.8-27B-FP8": json.RawMessage(`"Qwen/Qwen3.8-27B-FP8"`)},
	}
	payload := []byte(`{"model":"Qwen/Qwen3.8-27B-FP8","messages":[{"role":"system","content":"You are a concise assistant."},{"role":"user","content":"Explain HTTP/2 stream multiplexing over TLS 1.3 in one sentence."}],"max_tokens":64,"temperature":0,"stream":true}`)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, model, stream, err := h.mutateChatCompletionRequest(payload)
		if err != nil || !stream || model != "Qwen/Qwen3.8-27B-FP8" || len(out) == 0 {
			b.Fatalf("unexpected result: err=%v stream=%v model=%s", err, stream, model)
		}
	}
}
