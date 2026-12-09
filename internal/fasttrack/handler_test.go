package fasttrack

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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

	// Missing Authorization -> 401.
	unauthResp, err := http.Post(proxy.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"model":"m","messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST status = %d, want 401", unauthResp.StatusCode)
	}

	// Wrong Bearer key -> 401.
	badReq, _ := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions", strings.NewReader(`{"model":"m","messages":[]}`))
	badReq.Header.Set("Authorization", "Bearer wrong-key")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong key POST status = %d, want 401", badResp.StatusCode)
	}

	// Valid Bearer key on GET /v1/models -> 200 with "fast_track": true and X-TrueOpen-Execution-Mode header.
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
	if modResp.Header.Get(HeaderExecutionMode) != "fast-track" {
		t.Fatalf("GET /v1/models missing %s header", HeaderExecutionMode)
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

	// Wait until requests_inflight reaches 1.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if fetchStats(t, proxy.URL).RequestsInflight == 1 {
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

	stats := fetchStats(t, proxy.URL)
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
		Enabled:       true,
		UpstreamURL:   tlsUpstream.URL + "/v1",
		TLSPubKeyHash: actualPin,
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
		Enabled:       true,
		UpstreamURL:   tlsUpstream.URL + "/v1",
		TLSPubKeyHash: wrongPin,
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
	resp, err := http.Get(baseURL + "/v1/fast-track/stats")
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
