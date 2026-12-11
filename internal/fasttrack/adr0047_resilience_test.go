package fasttrack

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/affinity"
	"github.com/TrueOpen/nexus/internal/config"
)

func TestADR0047StreamAccepted150msFailoverAndP2C(t *testing.T) {
	var primaryHits atomic.Uint64
	var primaryCanceled atomic.Bool
	var secondaryHits atomic.Uint64

	// Primary reads request body, then hangs without sending X-TrueOpen-Stream-Accepted: 1 (> 150ms).
	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[]}`)
			return
		}
		// Drain r.Body so Go's HTTP/1.1 server enables connReader.startBackgroundRead() for client FIN detection.
		_, _ = io.Copy(io.Discard, r.Body)
		primaryHits.Add(1)
		select {
		case <-r.Context().Done():
			primaryCanceled.Store(true)
		case <-time.After(2 * time.Second):
		}
	}))
	defer primarySrv.Close()

	// Secondary responds immediately with X-TrueOpen-Stream-Accepted: 1 and streams tokens.
	secondarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"object":"list","data":[]}`)
			return
		}
		secondaryHits.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set(HeaderStreamAccepted, "1")
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		_, _ = io.WriteString(w, `data: {"id":"cmpl-sec","choices":[{"index":0,"delta":{"content":"Recovered"}}],"usage":null}`+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
	}))
	defer secondarySrv.Close()

	router, err := affinity.NewRouter(affinity.RouterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	// Configure primary with lower load so deterministic selection picks w-primary first and w-secondary as P2C runner-up.
	router.UpsertWorkers(
		affinity.WorkerSpec{
			ID:             "w-primary",
			Endpoint:       primarySrv.URL + "/v1",
			Models:         []string{"Qwen/Qwen3.5-9B-FP8"},
			InflightTokens: 0,
			CapacityTokens: 32768,
			Healthy:        true,
		},
		affinity.WorkerSpec{
			ID:             "w-secondary",
			Endpoint:       secondarySrv.URL + "/v1",
			Models:         []string{"Qwen/Qwen3.5-9B-FP8"},
			InflightTokens: 1000,
			CapacityTokens: 32768,
			Healthy:        true,
		},
	)

	h, err := New(nil, config.FastTrackConfig{
		Enabled:                 true,
		UpstreamURL:             primarySrv.URL + "/v1",
		AllowAnonymousDevOnly:   true,
		StreamAcceptedTimeoutMs: 150,
		RetryBudgetRatioBps:     300,
		WarmConnections:         -1,
		KeepAliveIntervalMs:     -1,
	}, "trueopen1builder0047")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.SetAffinityRouter(router)

	// Flood CMS so R(f) = 2 (both workers in candidate set, w-primary chosen due to 0 inflight tokens).
	for i := 0; i < 10; i++ {
		k1 := affinity.TextPrimaryKey(router.Salt(), "tenant-a", "Qwen/Qwen3.5-9B-FP8", affinity.HashSystemPrompt([]byte("sys-1")), "")
		router.CMS().ObserveForPool(k1, 20, 2)
	}

	proxy := httptest.NewServer(h.Mux())
	defer proxy.Close()

	start := time.Now()
	req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"Qwen/Qwen3.5-9B-FP8","stream":true,"messages":[{"role":"system","content":"sys-1"},{"role":"user","content":"hi"}]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderTenantID, "tenant-a")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	elapsed := time.Since(start)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, string(body))
	}
	if !strings.Contains(string(body), "Recovered") {
		t.Fatalf("expected failover stream from secondary, got %s", string(body))
	}
	if resp.Header.Get(HeaderFailoverUsed) != "1" || resp.Header.Get(HeaderRoutedWorker) != "w-secondary" {
		t.Fatalf("unexpected failover headers: failover=%q worker=%q", resp.Header.Get(HeaderFailoverUsed), resp.Header.Get(HeaderRoutedWorker))
	}
	if elapsed < 130*time.Millisecond || elapsed > 600*time.Millisecond {
		t.Fatalf("expected ~150ms Stream-Accepted failover latency, got %v", elapsed)
	}
	if primaryHits.Load() != 1 || secondaryHits.Load() != 1 {
		t.Fatalf("expected 1 primary hit and 1 secondary hit, got p=%d s=%d", primaryHits.Load(), secondaryHits.Load())
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for !primaryCanceled.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !primaryCanceled.Load() {
		t.Fatal("stalled primary upstream context was not canceled upon 150ms failover")
	}
}

func TestADR0047StreamAcceptedHeaderPreventsFalseFailoverDuringLongPrefill(t *testing.T) {
	var secondaryHits atomic.Uint64

	// Primary sends X-TrueOpen-Stream-Accepted: 1 in 5ms, then simulates 220ms heavy prefill (> 150ms) before first token!
	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set(HeaderStreamAccepted, "1")
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		time.Sleep(220 * time.Millisecond)
		_, _ = io.WriteString(w, `data: {"id":"cmpl-pri","choices":[{"index":0,"delta":{"content":"HonestLongPrefill"}}],"usage":null}`+"\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
	}))
	defer primarySrv.Close()

	secondarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secondaryHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer secondarySrv.Close()

	router, _ := affinity.NewRouter(affinity.RouterConfig{})
	router.UpsertWorkers(
		affinity.WorkerSpec{ID: "w-pri", Endpoint: primarySrv.URL, Models: []string{"Qwen/Qwen3.8-27B-FP8"}, InflightTokens: 0, CapacityTokens: 32768, Healthy: true},
		affinity.WorkerSpec{ID: "w-sec", Endpoint: secondarySrv.URL, Models: []string{"Qwen/Qwen3.8-27B-FP8"}, InflightTokens: 5000, CapacityTokens: 32768, Healthy: true},
	)
	k1 := affinity.TextPrimaryKey(router.Salt(), "tenant-b", "Qwen/Qwen3.8-27B-FP8", affinity.HashSystemPrompt(nil), "")
	router.CMS().ObserveForPool(k1, 50, 2)

	h, err := New(nil, config.FastTrackConfig{
		Enabled:                 true,
		UpstreamURL:             primarySrv.URL,
		AllowAnonymousDevOnly:   true,
		StreamAcceptedTimeoutMs: 150,
		WarmConnections:         -1,
		KeepAliveIntervalMs:     -1,
	}, "trueopen1builder0047")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.SetAffinityRouter(router)

	proxy := httptest.NewServer(h.Mux())
	defer proxy.Close()

	req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"Qwen/Qwen3.8-27B-FP8","stream":true,"messages":[{"role":"user","content":"long prompt"}]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(HeaderTenantID, "tenant-b")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "HonestLongPrefill") {
		t.Fatalf("status=%d body=%s", resp.StatusCode, string(body))
	}
	if secondaryHits.Load() != 0 || resp.Header.Get(HeaderFailoverUsed) != "" {
		t.Fatalf("Stream-Accepted: 1 header must suppress false failover during 220ms prefill")
	}
}

func TestADR0047RetryBudgetTokenBucketStrict3PercentCap(t *testing.T) {
	bucket := NewRetryBudgetBucket(RetryBudgetConfig{
		RatioBps:       300, // 3.00%
		MaxBurstTokens: 32,
	})

	const totalRequests = 1000
	var wg sync.WaitGroup
	var allowed atomic.Uint64

	// Simulate 1,000 concurrent failing primary requests attempting to retry all at once.
	for g := 0; g < 20; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < totalRequests/20; i++ {
				bucket.RecordRequest()
				if bucket.TryAcquireRetry() {
					allowed.Add(1)
				}
			}
		}()
	}
	wg.Wait()

	snap := bucket.Snapshot()
	if snap.RequestsTotal != totalRequests {
		t.Fatalf("requests_total = %d, want %d", snap.RequestsTotal, totalRequests)
	}
	// Strictly <= 3.00% of 1000 = 30 retries!
	if allowed.Load() > 30 || snap.RetriesAllowed != allowed.Load() {
		t.Fatalf("retry budget exceeded 3%% cap: allowed=%d (max 30), snap=%+v", allowed.Load(), snap)
	}
	if allowed.Load() < 29 {
		t.Fatalf("retry budget under-allocated: allowed=%d, expected 30", allowed.Load())
	}
	if snap.RetriesThrottled != totalRequests-allowed.Load() {
		t.Fatalf("throttled mismatch: %+v", snap)
	}
}

func TestADR0047Bounded256KiBSSERingAndSlowClientZeroWindowBreaker(t *testing.T) {
	if DefaultSSERingBufferBytes != 256<<10 {
		t.Fatalf("DefaultSSERingBufferBytes = %d, want 262144 (256 KiB)", DefaultSSERingBufferBytes)
	}
	if DefaultSlowClientZeroWindowTimeout != 15*time.Second {
		t.Fatalf("DefaultSlowClientZeroWindowTimeout = %v, want 15s", DefaultSlowClientZeroWindowTimeout)
	}

	// Part A: Verify upstream GPU finishes streaming 128 KiB (< 256 KiB ring) immediately
	// without waiting for slow downstream client reads.
	upstreamDone := make(chan time.Duration, 1)
	allowClientDrain := make(chan struct{})

	fastGPUUpstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t0 := time.Now()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		line := fmt.Sprintf(`data: {"id":"1","choices":[{"index":0,"delta":{"content":%q}}],"usage":null}`+"\n\n", strings.Repeat("A", 1024))
		for i := 0; i < 80; i++ { // ~90 KiB < 256 KiB ring
			_, _ = io.WriteString(w, line)
			if fl != nil {
				fl.Flush()
			}
		}
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		if fl != nil {
			fl.Flush()
		}
		upstreamDone <- time.Since(t0)
	}))
	defer fastGPUUpstream.Close()

	hFast, err := New(nil, config.FastTrackConfig{
		Enabled:               true,
		UpstreamURL:           fastGPUUpstream.URL,
		AllowAnonymousDevOnly: true,
		DownstreamRingBytes:   DefaultSSERingBufferBytes,
		SlowClientTimeoutMs:   15_000,
		WarmConnections:       -1,
		KeepAliveIntervalMs:   -1,
	}, "trueopen1builder")
	if err != nil {
		t.Fatal(err)
	}
	defer hFast.Close()

	// Unit-test BoundedSSERingWriter directly with a controlled slow downstream writer to deterministically
	// verify both non-blocking 256 KiB absorption AND zero-window stall circuit breaking + partial settlement!
	slowDownstream := newControlledResponseWriter(allowClientDrain)
	var settledMu sync.Mutex
	var partialReceipts []PartialSettlementReceipt
	var upstreamAborted atomic.Bool

	ring := NewBoundedSSERingWriter(slowDownstream, BoundedSSERingConfig{
		RequestID:          "req-slow-mobile",
		Model:              "Qwen/Qwen3.8-27B-FP8",
		WorkerID:           "worker-007",
		CapacityBytes:      DefaultSSERingBufferBytes, // exact 256 KiB
		SlowClientTimeout:  120 * time.Millisecond,    // accelerated 120ms zero-window timeout for unit test speed
		PromptTokens:       100,
		PromptFeeMicro:     50,
		PricePerTokenMicro: 10,
		CancelUpstream: func() {
			upstreamAborted.Store(true)
		},
		OnPartialSettle: func(rec PartialSettlementReceipt) {
			settledMu.Lock()
			partialReceipts = append(partialReceipts, rec)
			settledMu.Unlock()
		},
	})

	// Allow downstream to consume the exact byte length of 3 SSE token delta lines, then freeze downstream (zero window)!
	var initBuf strings.Builder
	for i := 0; i < 3; i++ {
		initBuf.WriteString(fmt.Sprintf(`data: {"id":"1","choices":[{"index":0,"delta":{"content":"tok-%d"}}],"usage":null}`+"\n\n", i))
	}
	initBytes := []byte(initBuf.String())
	slowDownstream.AllowBytes(len(initBytes))
	if _, wErr := ring.Write(initBytes); wErr != nil {
		t.Fatalf("initial write failed: %v", wErr)
	}
	slowDownstream.WaitConsumedBytes(t, len(initBytes), time.Second)

	// Now downstream has 0 window (completely frozen!).
	// First, push 128 KiB (< 256 KiB ring): Write() MUST return in < 20ms without blocking!
	tWrite0 := time.Now()
	bigLine := fmt.Sprintf(`data: {"id":"1","choices":[{"index":0,"delta":{"content":%q}}],"usage":null}`+"\n\n", strings.Repeat("X", 4000))
	writtenBeforeBlock := 0
	for writtenBeforeBlock+len(bigLine) <= 128<<10 {
		n, wErr := ring.Write([]byte(bigLine))
		if wErr != nil {
			t.Fatalf("non-full 256KB ring write failed unexpectedly: %v", wErr)
		}
		writtenBeforeBlock += n
	}
	if elapsed := time.Since(tWrite0); elapsed > 50*time.Millisecond {
		t.Fatalf("expected 128KB write into 256KB ring to be non-blocking, took %v", elapsed)
	}

	// Now overflow the 256 KiB ring (> 512 KiB total) while downstream stays frozen:
	// MUST trip ErrSlowClientZeroWindowTimeout, cancel upstream, and settle ONLY the 3 consumed tokens!
	var overflowErr error
	for i := 0; i < 120; i++ {
		_, wErr := ring.Write([]byte(bigLine))
		if wErr != nil {
			overflowErr = wErr
			break
		}
	}
	if !errors.Is(overflowErr, ErrSlowClientZeroWindowTimeout) {
		t.Fatalf("expected ErrSlowClientZeroWindowTimeout when 256KB ring stalled, got %v", overflowErr)
	}

	// Unblock fake downstream writer socket (simulating write deadline closing TCP socket).
	close(allowClientDrain)
	rec, closeErr := ring.Close()
	if !errors.Is(closeErr, ErrSlowClientZeroWindowTimeout) {
		t.Fatalf("expected Close error ErrSlowClientZeroWindowTimeout, got %v", closeErr)
	}
	if !upstreamAborted.Load() {
		t.Fatal("expected CancelUpstream to be triggered immediately on slow-client circuit break")
	}

	// Crucial billing conservation invariant: downstream ONLY received 3 tokens before stalling
	// (the 256 KiB trapped in the ring buffer was NOT consumed and MUST NOT be billed as delivered,
	// or rather partial settlement strictly bills the 3 consumed output tokens = 50 + 3*10 = 80 micro!).
	if rec.Reason != PartialSettlementSlowClient15s || !rec.Aborted {
		t.Fatalf("unexpected receipt reason/aborted: %+v", rec)
	}
	if rec.ConsumedOutputTokens != 3 {
		t.Fatalf("expected partial settlement for exact 3 consumed tokens, got %d (dropped=%d)", rec.ConsumedOutputTokens, rec.DroppedBufferedBytes)
	}
	if rec.SettledFeeMicro != 50+3*10 {
		t.Fatalf("expected settled_fee_micro = 80, got %d", rec.SettledFeeMicro)
	}
	if rec.DroppedBufferedBytes == 0 {
		t.Fatalf("expected non-zero dropped ring buffer bytes, got 0")
	}
	settledMu.Lock()
	hookCount := len(partialReceipts)
	settledMu.Unlock()
	if hookCount != 1 {
		t.Fatalf("expected OnPartialSettle callback once, got %d", hookCount)
	}

	// Also exercise end-to-end HTTP stream through hFast to verify normal 90 KiB burst drains cleanly.
	proxy := httptest.NewServer(hFast.Mux())
	defer proxy.Close()
	resp, err := http.Post(proxy.URL+"/v1/chat/completions", "application/json",
		strings.NewReader(`{"model":"Qwen/Qwen3.8-27B-FP8","stream":true,"messages":[{"role":"user","content":"burst"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64<<10), 256<<10)
	lines := 0
	for scanner.Scan() {
		if strings.HasPrefix(scanner.Text(), "data:") {
			lines++
		}
	}
	_ = resp.Body.Close()
	if lines != 81 { // 80 token chunks + [DONE]
		t.Fatalf("expected 81 SSE data lines, got %d", lines)
	}
	select {
	case upDur := <-upstreamDone:
		if upDur > 500*time.Millisecond {
			t.Fatalf("upstream GPU took too long pushing 90KB into 256KB ring: %v", upDur)
		}
	case <-time.After(time.Second):
		t.Fatal("upstream did not report completion")
	}
}

type controlledResponseWriter struct {
	hdr           http.Header
	mu            sync.Mutex
	allowedBytes  int
	consumedBytes int
	notifyCh      chan struct{}
	unblockAll    <-chan struct{}
	deadline      atomic.Int64
}

func newControlledResponseWriter(unblockAll <-chan struct{}) *controlledResponseWriter {
	return &controlledResponseWriter{
		hdr:        make(http.Header),
		notifyCh:   make(chan struct{}, 16),
		unblockAll: unblockAll,
	}
}

func (c *controlledResponseWriter) Header() http.Header { return c.hdr }
func (c *controlledResponseWriter) WriteHeader(_ int)   {}
func (c *controlledResponseWriter) Flush()              {}

func (c *controlledResponseWriter) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.deadline.Store(0)
	} else {
		c.deadline.Store(t.UnixNano())
	}
	return nil
}

func (c *controlledResponseWriter) AllowBytes(n int) {
	c.mu.Lock()
	c.allowedBytes += n
	c.mu.Unlock()
}

func (c *controlledResponseWriter) WaitConsumedBytes(t *testing.T, target int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		got := c.consumedBytes
		c.mu.Unlock()
		if got >= target {
			return
		}
		select {
		case <-c.notifyCh:
		case <-time.After(5 * time.Millisecond):
		}
	}
	t.Fatalf("timed out waiting for %d bytes", target)
}

type timeoutNetErr struct{}

func (timeoutNetErr) Error() string   { return "i/o timeout" }
func (timeoutNetErr) Timeout() bool   { return true }
func (timeoutNetErr) Temporary() bool { return true }

func (c *controlledResponseWriter) Write(p []byte) (int, error) {
	c.mu.Lock()
	if c.allowedBytes > 0 {
		take := len(p)
		if take > c.allowedBytes {
			take = c.allowedBytes
		}
		c.allowedBytes -= take
		c.consumedBytes += take
		c.mu.Unlock()
		select {
		case c.notifyCh <- struct{}{}:
		default:
		}
		if take == len(p) {
			return take, nil
		}
		// Remaining bytes stall in TCP zero-window below!
		for {
			dl := c.deadline.Load()
			if dl > 0 && time.Now().UnixNano() >= dl {
				return take, timeoutNetErr{}
			}
			select {
			case <-c.unblockAll:
				return take, context.Canceled
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	c.mu.Unlock()

	// Simulate TCP zero-window stall until write deadline expires or unblockAll closes!
	for {
		dl := c.deadline.Load()
		if dl > 0 && time.Now().UnixNano() >= dl {
			return 0, timeoutNetErr{}
		}
		select {
		case <-c.unblockAll:
			return 0, context.Canceled
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func TestNF3SlowNonStreamingAndSlowVLLMPrefillAndExhaustedRetryBudget(t *testing.T) {
	var primaryHits atomic.Uint64
	var secondaryHits atomic.Uint64
	var primaryDrainMode atomic.Bool
	var primaryDelayHeadersMs atomic.Int64

	// Standard vLLM upstream WITHOUT custom X-TrueOpen-Stream-Accepted header:
	//   - non-streaming requests take 340ms (>300ms, >2x 150ms!)
	//   - streaming requests send 200 OK SSE headers immediately (unless primaryDelayHeadersMs > 0),
	//     then simulate 340ms GPU prefill (>300ms) before emitting the first SSE chunk!
	primarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		primaryHits.Add(1)
		if primaryDrainMode.Load() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":"draining"}`)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			if delayMs := primaryDelayHeadersMs.Load(); delayMs > 0 {
				select {
				case <-time.After(time.Duration(delayMs) * time.Millisecond):
				case <-r.Context().Done():
					return
				}
			}
			w.Header().Set("Content-Type", "text/event-stream")
			// Deliberately NO X-TrueOpen-Stream-Accepted header (stock vLLM)!
			w.WriteHeader(http.StatusOK)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-time.After(340 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
			_, _ = io.WriteString(w, `data: {"id":"cmpl-vllm","choices":[{"index":0,"delta":{"content":"StockVLLMPrefillOK"}}],"usage":null}`+"\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			return
		}
		// Non-streaming inference taking 340ms (>300ms)!
		select {
		case <-time.After(340 * time.Millisecond):
		case <-r.Context().Done():
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"id":"cmpl-nonstream","choices":[{"index":0,"message":{"role":"assistant","content":"NonStreamSlowOK"}}]}`)
	}))
	defer primarySrv.Close()

	secondarySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		secondaryHits.Add(1)
		if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `data: {"id":"cmpl-sec","choices":[{"index":0,"delta":{"content":"DrainFailoverOK"}}],"usage":null}`+"\n\n")
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"cmpl-sec-ns","choices":[{"index":0,"message":{"role":"assistant","content":"DrainFailoverNonStreamOK"}}]}`)
	}))
	defer secondarySrv.Close()

	router, err := affinity.NewRouter(affinity.RouterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	router.UpsertWorkers(
		affinity.WorkerSpec{ID: "w-pri", Endpoint: primarySrv.URL, Models: []string{"Qwen/Qwen3.8-27B-FP8"}, InflightTokens: 0, CapacityTokens: 32768, Healthy: true},
		affinity.WorkerSpec{ID: "w-sec", Endpoint: secondarySrv.URL, Models: []string{"Qwen/Qwen3.8-27B-FP8"}, InflightTokens: 5000, CapacityTokens: 32768, Healthy: true},
	)
	k1 := affinity.TextPrimaryKey(router.Salt(), "tenant-nf3", "Qwen/Qwen3.8-27B-FP8", affinity.HashSystemPrompt(nil), "")
	router.CMS().ObserveForPool(k1, 50, 2)

	const apiKey = "nf3-bearer-token"
	h, err := New(nil, config.FastTrackConfig{
		Enabled:                 true,
		UpstreamURL:             primarySrv.URL,
		ClientAPIKey:            apiKey,
		StreamAcceptedTimeoutMs: 120,
		RetryBudgetRatioBps:     300,
		WarmConnections:         -1,
		KeepAliveIntervalMs:     -1,
	}, "trueopen1builder0047")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	h.SetAffinityRouter(router)

	proxy := httptest.NewServer(h.Mux())
	defer proxy.Close()

	doChat := func(stream bool) (*http.Response, string) {
		t.Helper()
		payload := fmt.Sprintf(`{"model":"Qwen/Qwen3.8-27B-FP8","stream":%v,"messages":[{"role":"user","content":"long context"}]}`, stream)
		req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+apiKey)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(HeaderTenantID, "tenant-nf3")
		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			t.Fatal(doErr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, string(raw)
	}

	// 1. Slow non-streaming (>340ms without X-TrueOpen-Stream-Accepted) MUST NEVER hit a 150ms timeout!
	respNS, bodyNS := doChat(false)
	if respNS.StatusCode != http.StatusOK || !strings.Contains(bodyNS, "NonStreamSlowOK") {
		t.Fatalf("slow non-streaming (>340ms) failed: status=%d body=%s (N-F3)", respNS.StatusCode, bodyNS)
	}
	if secondaryHits.Load() != 0 || respNS.Header.Get(HeaderFailoverUsed) != "" {
		t.Fatalf("non-streaming must never trigger 150ms failover: secHits=%d", secondaryHits.Load())
	}

	// 2. Stock vLLM streaming with 340ms GPU prefill (>300ms, NO X-TrueOpen-Stream-Accepted header) MUST succeed 100%!
	respStream, bodyStream := doChat(true)
	if respStream.StatusCode != http.StatusOK || !strings.Contains(bodyStream, "StockVLLMPrefillOK") {
		t.Fatalf("stock vLLM 340ms streaming prefill failed: status=%d body=%s (N-F3)", respStream.StatusCode, bodyStream)
	}
	if secondaryHits.Load() != 0 || respStream.Header.Get(HeaderFailoverUsed) != "" {
		t.Fatalf("healthy vLLM streaming prefill after 200 OK headers must never be killed at 120ms: secHits=%d", secondaryHits.Load())
	}

	// 3. Upstream 503 Drain triggers immediate fast failover to secondary!
	primaryDrainMode.Store(true)
	respDrain, bodyDrain := doChat(true)
	primaryDrainMode.Store(false)
	if respDrain.StatusCode != http.StatusOK || !strings.Contains(bodyDrain, "DrainFailoverOK") || respDrain.Header.Get(HeaderFailoverUsed) != "1" {
		t.Fatalf("503 Drain fast failover failed: status=%d failover=%q body=%s", respDrain.StatusCode, respDrain.Header.Get(HeaderFailoverUsed), bodyDrain)
	}

	// 4. Exhaust retry budget completely (0 tokens left) AND delay primary response headers by 220ms (>120ms acceptTimeout):
	//    handler MUST wait on active primary context and succeed 200 OK rather than aborting with 504!
	h.retryBucket = NewRetryBudgetBucket(RetryBudgetConfig{RatioBps: 0, MaxBurstTokens: 1})
	_ = h.retryBucket.TryAcquireRetry() // drain initial burst token so retry budget is 0
	primaryDelayHeadersMs.Store(220)
	respThrottled, bodyThrottled := doChat(true)
	primaryDelayHeadersMs.Store(0)
	if respThrottled.StatusCode != http.StatusOK || !strings.Contains(bodyThrottled, "StockVLLMPrefillOK") {
		t.Fatalf("expected streaming request to wait on active primary when retry budget is exhausted instead of 504: status=%d body=%s (N-F3)", respThrottled.StatusCode, bodyThrottled)
	}
	if h.SnapshotStats().RetriesThrottledTotal == 0 {
		t.Fatal("expected RetriesThrottledTotal > 0 when retry budget was exhausted on delayed headers")
	}
}

func TestNS6FastTrackAuthAndNL5UpstreamBodyLimit(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// Stream 8 KiB body to test io.LimitReader cap (N-L5).
		_, _ = io.WriteString(w, `{"id":"big","data":"`+strings.Repeat("Z", 8192)+`"}`)
	}))
	defer upstream.Close()

	// N-S6: Refuses anonymous startup when client_api_key is omitted and allow_anonymous_dev_only is false.
	if _, err := New(nil, config.FastTrackConfig{
		Enabled:     true,
		UpstreamURL: upstream.URL,
	}, "trueopen1builder"); err == nil {
		t.Fatal("expected fasttrack.New without client_api_key or allow_anonymous_dev_only to fail (N-S6)")
	}

	h, err := New(nil, config.FastTrackConfig{
		Enabled:             true,
		UpstreamURL:         upstream.URL,
		ClientAPIKey:        "strict-stats-bearer",
		WarmConnections:     -1,
		KeepAliveIntervalMs: -1,
	}, "trueopen1builder")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	// Lower cap to 4 KiB in unit test to deterministically exercise MaxUpstreamResponseBytes io.LimitReader path (N-L5).
	h.maxUpstreamRespBytes = 4096

	proxy := httptest.NewServer(h.Mux())
	defer proxy.Close()

	// N-S6: Unauthenticated /v1/fast-track/stats MUST return 401 Unauthorized; authenticated returns 200 OK.
	unauthStats, err := http.Get(proxy.URL + "/v1/fast-track/stats")
	if err != nil {
		t.Fatal(err)
	}
	_ = unauthStats.Body.Close()
	if unauthStats.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /v1/fast-track/stats got %d, want 401 (N-S6)", unauthStats.StatusCode)
	}

	authStatsReq, _ := http.NewRequest(http.MethodGet, proxy.URL+"/v1/fast-track/stats", nil)
	authStatsReq.Header.Set("Authorization", "Bearer strict-stats-bearer")
	authStatsResp, err := http.DefaultClient.Do(authStatsReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = authStatsResp.Body.Close()
	if authStatsResp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated /v1/fast-track/stats got %d, want 200 (N-S6)", authStatsResp.StatusCode)
	}

	// N-L5: Oversized non-streaming upstream body capped by io.LimitReader returns 502 Bad Gateway.
	chatReq, _ := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions",
		strings.NewReader(`{"model":"Qwen/Qwen3.8-27B-FP8","stream":false,"messages":[{"role":"user","content":"hi"}]}`))
	chatReq.Header.Set("Authorization", "Bearer strict-stats-bearer")
	chatReq.Header.Set("Content-Type", "application/json")
	chatResp, err := http.DefaultClient.Do(chatReq)
	if err != nil {
		t.Fatal(err)
	}
	chatBody, _ := io.ReadAll(chatResp.Body)
	_ = chatResp.Body.Close()
	if chatResp.StatusCode != http.StatusBadGateway || !strings.Contains(string(chatBody), "upstream_response_too_large") {
		t.Fatalf("expected 502 upstream_response_too_large on oversized upstream body (N-L5), got %d %s", chatResp.StatusCode, string(chatBody))
	}
}

func TestNP1ActiveUpstreamHealthProbingAndAutoRecovery(t *testing.T) {
	var w0Down atomic.Bool
	var w0ChatHits atomic.Uint64
	var w1ChatHits atomic.Uint64

	makeWorkerSrv := func(downFlag *atomic.Bool, chatCounter *atomic.Uint64, label string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if downFlag != nil && downFlag.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			switch r.URL.Path {
			case "/v1/models":
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"object":"list","data":[{"id":"Qwen/Qwen3.8-27B-FP8"}]}`)
			case "/v1/chat/completions":
				chatCounter.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, fmt.Sprintf(`{"id":"%s","choices":[{"index":0,"message":{"role":"assistant","content":"%s"}}]}`, label, label))
			default:
				http.NotFound(w, r)
			}
		}))
	}

	w0Srv := makeWorkerSrv(&w0Down, &w0ChatHits, "worker-0-ok")
	defer w0Srv.Close()
	w1Srv := makeWorkerSrv(nil, &w1ChatHits, "worker-1-ok")
	defer w1Srv.Close()

	const apiKey = "np1-health-key"
	h, err := New(nil, config.FastTrackConfig{
		Enabled:               true,
		UpstreamURLs:          []string{w0Srv.URL + "/v1", w1Srv.URL + "/v1"},
		ClientAPIKey:          apiKey,
		WarmConnections:       -1,
		KeepAliveIntervalMs:   -1,
		HealthCheckIntervalMs: 35,
	}, "trueopen1np1builder")
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	router := h.AffinityRouter()
	if router == nil {
		t.Fatal("expected AffinityRouter initialized for multi-upstream config")
	}

	proxy := httptest.NewServer(h.Mux())
	defer proxy.Close()

	// 1. Bring worker-000 down AND quarantine it -> background health prober marks worker-000 Healthy=false!
	w0Down.Store(true)
	router.BlacklistWorker("worker-000", "transient_timeout")

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		snaps := router.AllWorkers()
		if len(snaps) == 2 && !snaps[0].Healthy && snaps[1].Healthy {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	snaps := router.AllWorkers()
	if len(snaps) != 2 || snaps[0].Healthy {
		t.Fatalf("expected worker-000 marked unhealthy by background prober (N-P1), got %+v", snaps)
	}

	// 2. While worker-000 is unhealthy, 10 commercial requests route 100% directly to worker-001 with ZERO failovers!
	w0Before := w0ChatHits.Load()
	failoversBefore := h.SnapshotStats().FailoversTotal
	for i := 0; i < 10; i++ {
		req, _ := http.NewRequest(http.MethodPost, proxy.URL+"/v1/chat/completions",
			strings.NewReader(fmt.Sprintf(`{"model":"Qwen/Qwen3.8-27B-FP8","stream":false,"messages":[{"role":"user","content":"req-%d"}]}`, i)))
		req.Header.Set("Authorization", "Bearer "+apiKey)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(HeaderTenantID, fmt.Sprintf("tenant-%d", i))
		resp, doErr := http.DefaultClient.Do(req)
		if doErr != nil {
			t.Fatal(doErr)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get(HeaderRoutedWorker) != "worker-001" {
			t.Fatalf("req #%d status=%d worker=%q body=%s", i, resp.StatusCode, resp.Header.Get(HeaderRoutedWorker), string(raw))
		}
	}
	if w0ChatHits.Load() != w0Before || h.SnapshotStats().FailoversTotal != failoversBefore {
		t.Fatalf("unhealthy worker-000 should not receive primary traffic or consume retry budget: w0Hits=%d->%d failovers=%d->%d",
			w0Before, w0ChatHits.Load(), failoversBefore, h.SnapshotStats().FailoversTotal)
	}

	// 3. Recover worker-000 -> after 2 consecutive healthy background probes (~70ms), worker-000 automatically
	//    restores Healthy=true AND clears its blacklist entry!
	w0Down.Store(false)
	recDeadline := time.Now().Add(time.Second)
	for time.Now().Before(recDeadline) {
		cur := router.AllWorkers()
		banned, _ := router.IsBlacklisted("worker-000")
		if len(cur) == 2 && cur[0].Healthy && !banned {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cur := router.AllWorkers()
	banned, _ := router.IsBlacklisted("worker-000")
	if !cur[0].Healthy || banned {
		t.Fatalf("expected worker-000 auto-recovered and unblacklisted (N-P1), got healthy=%v banned=%v", cur[0].Healthy, banned)
	}
}
