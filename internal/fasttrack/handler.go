// Package fasttrack implements the optimistic direct-streaming OpenAI-compatible HTTP
// fast path (/v1/chat/completions, /v1/models, /v1/fast-track/stats) for Devnet Nexus Builders.
//
// It bypasses synchronous pre-inference VRF/NATS/chain-admission and LMCV top-k logprobs while
// preserving Builder identity response headers, immediate chunk-by-chunk SSE flushing with
// zero response buffering, and non-blocking asynchronous audit telemetry.
package fasttrack

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/nexus/internal/config"
)

// Ingress HTTP route patterns (Go 1.22+ net/http.ServeMux).
const (
	RouteChatCompletions        = "POST /v1/chat/completions"
	RouteChatCompletionsOptions = "OPTIONS /v1/chat/completions"
	RouteModels                 = "GET /v1/models"
	RouteModelsOptions          = "OPTIONS /v1/models"
	RouteStats                  = "GET /v1/fast-track/stats"
	RouteStatsOptions           = "OPTIONS /v1/fast-track/stats"
)

// Response headers identifying fast-track Builder execution.
const (
	HeaderExecutionMode = "X-TrueOpen-Execution-Mode"
	HeaderBuilder       = "X-TrueOpen-Builder"
	HeaderFastRequestID = "X-TrueOpen-Fast-Request-Id"

	ExecutionModeValue = "fast-track"
)

const (
	// MaxRequestBodyBytes bounds incoming POST /v1/chat/completions JSON payloads (16 MiB).
	MaxRequestBodyBytes = 16 << 20
	// maxModelsResponseBytes bounds upstream GET /v1/models responses (4 MiB).
	maxModelsResponseBytes = 4 << 20
	// streamBufferBytes is the fixed read/write chunk buffer for zero-latency SSE pumping.
	streamBufferBytes = 32 << 10
	// maxScannerLineBytes bounds per-stream carryover when scanning SSE lines for async usage telemetry.
	maxScannerLineBytes = 256 << 10
	// auditQueueSize bounds the non-blocking async telemetry/audit channel.
	auditQueueSize = 1024
)

var streamBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, streamBufferBytes)
		return &b
	},
}

// Route pairs a ServeMux pattern with its handler for deterministic registration via ingress.WithRoute.
type Route struct {
	Pattern string
	Handler http.Handler
}

// Stats is the JSON payload served by GET /v1/fast-track/stats.
type Stats struct {
	Enabled               bool    `json:"enabled"`
	BuilderAddress        string  `json:"builder_address"`
	UpstreamURL           string  `json:"upstream_url"`
	RequestsTotal         uint64  `json:"requests_total"`
	RequestsOK            uint64  `json:"requests_ok"`
	RequestsFailed        uint64  `json:"requests_failed"`
	RequestsInflight      int64   `json:"requests_inflight"`
	TTFTLastMs            float64 `json:"ttft_last_ms"`
	TTFTAvgMs             float64 `json:"ttft_avg_ms"`
	TTFTSamples           uint64  `json:"ttft_samples"`
	SSEChunksTotal        uint64  `json:"sse_chunks_total"`
	PromptTokensTotal     uint64  `json:"prompt_tokens_total"`
	CompletionTokensTotal uint64  `json:"completion_tokens_total"`
	TotalTokensTotal      uint64  `json:"total_tokens_total"`
}

type auditEvent struct {
	reqID        string
	model        string
	stream       bool
	statusCode   int
	sseChunks    uint64
	ttftNs       int64
	durationNs   int64
	usagePayload []byte
	flushAck     chan struct{}
}

// Handler serves the fast-track endpoints using a persistent, zero-compression upstream transport.
type Handler struct {
	log            *slog.Logger
	builderAddress string
	upstreamRawURL string
	chatURL        string
	modelsURL      string
	upstreamAPIKey string

	apiKeyHashes           [][32]byte
	defaultDisableThinking bool
	stripLogprobs          bool
	defaultModel           string
	modelAliases           map[string]string
	requestTimeout         time.Duration

	sem       chan struct{}
	transport *http.Transport
	client    *http.Client

	reqIDPrefix [8]byte
	reqSeq      atomic.Uint64

	requestsTotal    atomic.Uint64
	requestsOK       atomic.Uint64
	requestsFailed   atomic.Uint64
	requestsInflight atomic.Int64

	ttftMu    sync.Mutex
	ttftLast  int64
	ttftSum   int64
	ttftCount uint64

	sseChunksTotal        atomic.Uint64
	promptTokensTotal     atomic.Uint64
	completionTokensTotal atomic.Uint64
	totalTokensTotal      atomic.Uint64

	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc
	auditCh        chan auditEvent
	auditStop      chan struct{}
	closeOnce      sync.Once
	auditDone      chan struct{}
}

// New validates cfg, builds the persistent TCP_NODELAY / DisableCompression upstream transport,
// and starts the background non-blocking audit worker.
func New(log *slog.Logger, cfg config.FastTrackConfig, builderAddress string) (*Handler, error) {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if !cfg.Enabled {
		cfg.Enabled = true
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	upstreamKey, err := cfg.ResolveUpstreamAPIKey()
	if err != nil {
		return nil, err
	}
	tlsCfg, err := buildUpstreamTLSConfig(cfg)
	if err != nil {
		return nil, err
	}

	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   256,
		MaxConnsPerHost:       0,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    true, // Never wrap SSE streams in a buffering gzip reader.
		TLSClientConfig:       tlsCfg,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, dialErr := dialer.DialContext(ctx, network, addr)
			if dialErr != nil {
				return nil, dialErr
			}
			if tcpConn, ok := conn.(*net.TCPConn); ok {
				_ = tcpConn.SetNoDelay(true)
			}
			return conn, nil
		},
	}

	chatURL, modelsURL := buildUpstreamEndpoints(cfg.UpstreamURL)

	keyHashes := make([][32]byte, 0, len(cfg.APIKeys))
	for _, k := range cfg.APIKeys {
		trimmed := strings.TrimSpace(k)
		if trimmed != "" {
			keyHashes = append(keyHashes, sha256.Sum256([]byte(trimmed)))
		}
	}

	aliases := make(map[string]string, len(cfg.ModelAliases))
	for src, dst := range cfg.ModelAliases {
		aliases[strings.TrimSpace(src)] = strings.TrimSpace(dst)
	}

	var prefix [8]byte
	if _, err := rand.Read(prefix[:]); err != nil {
		binary.BigEndian.PutUint64(prefix[:], uint64(time.Now().UnixNano()))
	}

	shutdownCtx, shutdownCancel := context.WithCancel(context.Background())

	h := &Handler{
		log:                    log,
		builderAddress:         strings.TrimSpace(builderAddress),
		upstreamRawURL:         strings.TrimSpace(cfg.UpstreamURL),
		chatURL:                chatURL,
		modelsURL:              modelsURL,
		upstreamAPIKey:         upstreamKey,
		apiKeyHashes:           keyHashes,
		defaultDisableThinking: cfg.DefaultDisableThinking,
		stripLogprobs:          cfg.StripLogprobs,
		defaultModel:           strings.TrimSpace(cfg.DefaultModel),
		modelAliases:           aliases,
		requestTimeout:         cfg.EffectiveRequestTimeout(),
		sem:                    make(chan struct{}, cfg.EffectiveMaxConcurrent()),
		transport:              transport,
		client:                 &http.Client{Transport: transport},
		reqIDPrefix:            prefix,
		shutdownCtx:            shutdownCtx,
		shutdownCancel:         shutdownCancel,
		auditCh:                make(chan auditEvent, auditQueueSize),
		auditStop:              make(chan struct{}),
		auditDone:              make(chan struct{}),
	}
	go h.runAuditWorker()
	return h, nil
}

func buildUpstreamEndpoints(rawBase string) (chatURL, modelsURL string) {
	base := strings.TrimRight(strings.TrimSpace(rawBase), "/")
	if strings.HasSuffix(base, "/v1") {
		return base + "/chat/completions", base + "/models"
	}
	return base + "/v1/chat/completions", base + "/v1/models"
}

func buildUpstreamTLSConfig(cfg config.FastTrackConfig) (*tls.Config, error) {
	pubKeyHash, err := cfg.NormalizedTLSPubKeyHash()
	if err != nil {
		return nil, err
	}
	if pubKeyHash != "" {
		return &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // CA chain bypassed; peer leaf SPKI SHA-256 verified below.
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("fast_track upstream tls: peer presented no certificate")
				}
				leaf, parseErr := x509.ParseCertificate(rawCerts[0])
				if parseErr != nil {
					return fmt.Errorf("fast_track upstream tls: parse leaf certificate: %w", parseErr)
				}
				sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
				got := hex.EncodeToString(sum[:])
				if subtle.ConstantTimeCompare([]byte(got), []byte(pubKeyHash)) != 1 {
					return fmt.Errorf("fast_track upstream tls: pubkey hash mismatch: got %s, want %s", got, pubKeyHash)
				}
				return nil
			},
		}, nil
	}
	if cfg.TLSInsecureSkipVerify {
		return &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true,
		}, nil
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
	}, nil
}

// Routes returns the HTTP routes to mount on Nexus ingress via ingress.WithRoute.
func (h *Handler) Routes() []Route {
	return []Route{
		{Pattern: RouteChatCompletions, Handler: http.HandlerFunc(h.handleChatCompletions)},
		{Pattern: RouteChatCompletionsOptions, Handler: http.HandlerFunc(h.handleOptions)},
		{Pattern: RouteModels, Handler: http.HandlerFunc(h.handleModels)},
		{Pattern: RouteModelsOptions, Handler: http.HandlerFunc(h.handleOptions)},
		{Pattern: RouteStats, Handler: http.HandlerFunc(h.handleStats)},
		{Pattern: RouteStatsOptions, Handler: http.HandlerFunc(h.handleOptions)},
	}
}

// Mux builds a standalone *http.ServeMux mounting all fast-track routes (useful in tests).
func (h *Handler) Mux() *http.ServeMux {
	mux := http.NewServeMux()
	for _, r := range h.Routes() {
		mux.Handle(r.Pattern, r.Handler)
	}
	return mux
}

// BeginStop cancels in-flight upstream requests so active SSE handlers exit promptly during server drain.
func (h *Handler) BeginStop() {
	h.shutdownCancel()
}

// Close cancels active upstream streams, drains the async audit worker, and closes idle upstream connections.
func (h *Handler) Close() {
	h.closeOnce.Do(func() {
		h.shutdownCancel()
		close(h.auditStop)
		<-h.auditDone
		h.transport.CloseIdleConnections()
	})
}

// FlushAudit waits for all queued async audit events up to this point to be processed (used by tests).
func (h *Handler) FlushAudit(ctx context.Context) error {
	ack := make(chan struct{})
	select {
	case h.auditCh <- auditEvent{flushAck: ack}:
	case <-ctx.Done():
		return ctx.Err()
	case <-h.auditDone:
		return nil
	}
	select {
	case <-ack:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-h.auditDone:
		return nil
	}
}

func (h *Handler) nextRequestID() string {
	seq := h.reqSeq.Add(1)
	var raw [16]byte
	copy(raw[:8], h.reqIDPrefix[:])
	binary.BigEndian.PutUint64(raw[8:], seq)
	return hex.EncodeToString(raw[:])
}

func (h *Handler) setCommonHeaders(w http.ResponseWriter, reqID string) {
	hdr := w.Header()
	hdr.Set(HeaderExecutionMode, ExecutionModeValue)
	hdr.Set(HeaderBuilder, h.builderAddress)
	if reqID != "" {
		hdr.Set(HeaderFastRequestID, reqID)
	}
	hdr.Set("Access-Control-Allow-Origin", "*")
	hdr.Set("Access-Control-Expose-Headers", HeaderExecutionMode+", "+HeaderBuilder+", "+HeaderFastRequestID)
}

func (h *Handler) handleOptions(w http.ResponseWriter, _ *http.Request) {
	h.setCommonHeaders(w, "")
	hdr := w.Header()
	hdr.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	hdr.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, X-API-Key, X-Requested-With")
	hdr.Set("Access-Control-Max-Age", "86400")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) authorizeClient(r *http.Request) bool {
	if len(h.apiKeyHashes) == 0 {
		return true
	}
	var candidate string
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		if len(auth) <= 7 || !strings.EqualFold(auth[:7], "Bearer ") {
			return false
		}
		candidate = strings.TrimSpace(auth[7:])
	} else if apiKey := strings.TrimSpace(r.Header.Get("X-API-Key")); apiKey != "" {
		candidate = apiKey
	}
	if candidate == "" {
		return false
	}
	sum := sha256.Sum256([]byte(candidate))
	matched := 0
	for i := range h.apiKeyHashes {
		matched |= subtle.ConstantTimeCompare(sum[:], h.apiKeyHashes[i][:])
	}
	return matched == 1
}

func (h *Handler) writeOpenAIError(w http.ResponseWriter, reqID string, status int, errType, code, msg string) {
	h.setCommonHeaders(w, reqID)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.WriteHeader(status)
	body, _ := json.Marshal(struct {
		Error struct {
			Message string `json:"message"`
			Type    string `json:"type"`
			Code    string `json:"code,omitempty"`
		} `json:"error"`
	}{
		Error: struct {
			Message string `json:"message"`
			Type    string `json:"type"`
			Code    string `json:"code,omitempty"`
		}{
			Message: msg,
			Type:    errType,
			Code:    code,
		},
	})
	_, _ = w.Write(body)
}

func (h *Handler) newUpstreamContext(r *http.Request) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(r.Context(), h.requestTimeout)
	stopAfter := context.AfterFunc(h.shutdownCtx, cancel)
	return ctx, func() {
		stopAfter()
		cancel()
	}
}

func (h *Handler) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	reqID := h.nextRequestID()
	h.requestsTotal.Add(1)

	if !h.authorizeClient(r) {
		h.requestsFailed.Add(1)
		h.writeOpenAIError(w, reqID, http.StatusUnauthorized, "authentication_error", "invalid_api_key", "Invalid or missing Bearer API key")
		return
	}

	select {
	case h.sem <- struct{}{}:
		defer func() { <-h.sem }()
	default:
		h.requestsFailed.Add(1)
		h.writeOpenAIError(w, reqID, http.StatusTooManyRequests, "rate_limit_error", "rate_limit_exceeded", "Fast-track concurrency limit reached")
		return
	}

	h.requestsInflight.Add(1)
	defer h.requestsInflight.Add(-1)

	limitedBody := http.MaxBytesReader(w, r.Body, MaxRequestBodyBytes)
	rawBody, err := io.ReadAll(limitedBody)
	_ = limitedBody.Close()
	if err != nil {
		h.requestsFailed.Add(1)
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			h.writeOpenAIError(w, reqID, http.StatusRequestEntityTooLarge, "invalid_request_error", "request_too_large", "Request body exceeds 16 MiB limit")
			return
		}
		h.writeOpenAIError(w, reqID, http.StatusBadRequest, "invalid_request_error", "body_read_error", "Failed to read request body")
		return
	}

	mutatedBody, resolvedModel, isStream, err := h.mutateChatCompletionRequest(rawBody)
	if err != nil {
		h.requestsFailed.Add(1)
		h.writeOpenAIError(w, reqID, http.StatusBadRequest, "invalid_request_error", "invalid_json", err.Error())
		return
	}

	ctx, cancel := h.newUpstreamContext(r)
	defer cancel()

	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, h.chatURL, bytes.NewReader(mutatedBody))
	if err != nil {
		h.requestsFailed.Add(1)
		h.writeOpenAIError(w, reqID, http.StatusInternalServerError, "server_error", "upstream_request_build_failed", "Failed to construct upstream request")
		return
	}
	upReq.Header.Set("Content-Type", "application/json")
	if isStream {
		upReq.Header.Set("Accept", "text/event-stream")
	} else {
		upReq.Header.Set("Accept", "application/json")
	}
	if h.upstreamAPIKey != "" {
		upReq.Header.Set("Authorization", "Bearer "+h.upstreamAPIKey)
	}
	upReq.Header.Set(HeaderFastRequestID, reqID)

	upResp, err := h.client.Do(upReq)
	if err != nil {
		h.requestsFailed.Add(1)
		if errors.Is(err, context.DeadlineExceeded) {
			h.writeOpenAIError(w, reqID, http.StatusGatewayTimeout, "upstream_error", "upstream_timeout", "Upstream inference timed out")
			return
		}
		h.writeOpenAIError(w, reqID, http.StatusBadGateway, "upstream_error", "upstream_unavailable", "Upstream inference endpoint unavailable")
		return
	}
	defer upResp.Body.Close()

	h.setCommonHeaders(w, reqID)

	upContentType := upResp.Header.Get("Content-Type")
	isSSEResponse := upResp.StatusCode >= 200 && upResp.StatusCode < 300 &&
		(isStream || strings.Contains(strings.ToLower(upContentType), "text/event-stream"))

	if isSSEResponse {
		h.pumpSSEStream(w, upResp, reqID, resolvedModel, start)
		return
	}

	// Non-streaming completion or upstream error response.
	if upContentType != "" {
		w.Header().Set("Content-Type", upContentType)
	} else {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}

	respBytes, readErr := io.ReadAll(upResp.Body)
	if readErr != nil {
		h.requestsFailed.Add(1)
		w.WriteHeader(http.StatusBadGateway)
		return
	}

	var ttftNs int64
	if upResp.StatusCode >= 200 && upResp.StatusCode < 300 {
		ttftNs = maxInt64(1, time.Since(start).Nanoseconds())
		h.recordTTFT(ttftNs)
	}

	w.WriteHeader(upResp.StatusCode)
	if _, writeErr := w.Write(respBytes); writeErr != nil || upResp.StatusCode >= 400 {
		h.requestsFailed.Add(1)
	} else {
		h.requestsOK.Add(1)
	}

	var usagePayload []byte
	if upResp.StatusCode >= 200 && upResp.StatusCode < 300 && hasNonNullUsageField(respBytes) {
		usagePayload = respBytes
	}
	h.enqueueAudit(auditEvent{
		reqID:        reqID,
		model:        resolvedModel,
		stream:       false,
		statusCode:   upResp.StatusCode,
		ttftNs:       ttftNs,
		durationNs:   time.Since(start).Nanoseconds(),
		usagePayload: usagePayload,
	})
}

func (h *Handler) pumpSSEStream(w http.ResponseWriter, upResp *http.Response, reqID, model string, start time.Time) {
	hdr := w.Header()
	hdr.Set("Content-Type", "text/event-stream; charset=utf-8")
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("X-Accel-Buffering", "no")

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.WriteHeader(upResp.StatusCode)
	_ = rc.Flush()

	bufPtr := streamBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer streamBufPool.Put(bufPtr)

	var (
		recordedTTFT bool
		ttftNs       int64
		atLineStart  = true
		inComment    = false
		streamFailed bool
		scanner      sseLineScanner
	)

	for {
		n, readErr := upResp.Body.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			if !recordedTTFT && chunkHasPayloadData(chunk, &atLineStart, &inComment) {
				recordedTTFT = true
				ttftNs = maxInt64(1, time.Since(start).Nanoseconds())
				h.recordTTFT(ttftNs)
			}
			if _, writeErr := w.Write(chunk); writeErr != nil {
				streamFailed = true
				break
			}
			_ = rc.Flush()
			scanner.feed(chunk)
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				streamFailed = true
			}
			break
		}
	}

	scanner.finish()
	if scanner.chunks > 0 {
		h.sseChunksTotal.Add(scanner.chunks)
	}
	if streamFailed {
		h.requestsFailed.Add(1)
	} else {
		h.requestsOK.Add(1)
	}

	h.enqueueAudit(auditEvent{
		reqID:        reqID,
		model:        model,
		stream:       true,
		statusCode:   upResp.StatusCode,
		sseChunks:    scanner.chunks,
		ttftNs:       ttftNs,
		durationNs:   time.Since(start).Nanoseconds(),
		usagePayload: scanner.usagePayload,
	})
}

// mutateChatCompletionRequest applies fast top-level JSON mutations without re-parsing messages/tools:
//   - model_aliases remapping, default_model fallback, and "-thinking" suffix handling;
//   - default_disable_thinking -> chat_template_kwargs.enable_thinking=false when not set by caller;
//   - strip_logprobs -> removes logprobs and top_logprobs so vLLM MTP speculative decoding stays active;
//   - leaves caller's stream_options and all other fields byte-for-byte intact.
func (h *Handler) mutateChatCompletionRequest(rawBody []byte) (mutated []byte, resolvedModel string, isStream bool, err error) {
	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, "", false, errors.New("request body must be a JSON object")
	}

	var payload map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return nil, "", false, fmt.Errorf("invalid JSON request body: %w", err)
	}
	if payload == nil {
		return nil, "", false, errors.New("request body must be a JSON object")
	}

	if rawStream, ok := payload["stream"]; ok && !isJSONNull(rawStream) {
		if err := json.Unmarshal(rawStream, &isStream); err != nil {
			return nil, "", false, fmt.Errorf("field \"stream\" must be a boolean: %w", err)
		}
	}

	var incomingModel string
	if rawModel, ok := payload["model"]; ok && !isJSONNull(rawModel) {
		if err := json.Unmarshal(rawModel, &incomingModel); err != nil {
			return nil, "", false, fmt.Errorf("field \"model\" must be a string: %w", err)
		}
	}
	incomingModel = strings.TrimSpace(incomingModel)

	var forceEnableThinking bool
	resolvedModel, forceEnableThinking = h.resolveModelAndThinking(incomingModel)
	if resolvedModel != "" && resolvedModel != incomingModel {
		encodedModel, marshalErr := json.Marshal(resolvedModel)
		if marshalErr != nil {
			return nil, "", false, marshalErr
		}
		payload["model"] = encodedModel
	}

	if forceEnableThinking || h.defaultDisableThinking {
		var kwargs map[string]json.RawMessage
		if rawKwargs, ok := payload["chat_template_kwargs"]; ok && !isJSONNull(rawKwargs) {
			if err := json.Unmarshal(rawKwargs, &kwargs); err != nil {
				return nil, "", false, fmt.Errorf("field \"chat_template_kwargs\" must be an object: %w", err)
			}
		}
		if forceEnableThinking {
			if kwargs == nil {
				kwargs = make(map[string]json.RawMessage, 1)
			}
			kwargs["enable_thinking"] = json.RawMessage("true")
			encodedKwargs, marshalErr := json.Marshal(kwargs)
			if marshalErr != nil {
				return nil, "", false, marshalErr
			}
			payload["chat_template_kwargs"] = encodedKwargs
		} else if h.defaultDisableThinking {
			rawEnable, hasEnable := kwargs["enable_thinking"]
			if !hasEnable || isJSONNull(rawEnable) {
				if kwargs == nil {
					kwargs = make(map[string]json.RawMessage, 1)
				}
				kwargs["enable_thinking"] = json.RawMessage("false")
				encodedKwargs, marshalErr := json.Marshal(kwargs)
				if marshalErr != nil {
					return nil, "", false, marshalErr
				}
				payload["chat_template_kwargs"] = encodedKwargs
			}
		}
	}

	if h.stripLogprobs {
		delete(payload, "logprobs")
		delete(payload, "top_logprobs")
	}

	out, err := json.Marshal(payload)
	if err != nil {
		return nil, "", false, fmt.Errorf("encode mutated JSON body: %w", err)
	}
	return out, resolvedModel, isStream, nil
}

func (h *Handler) resolveModelAndThinking(incoming string) (resolved string, forceThinking bool) {
	const thinkingSuffix = "-thinking"
	if incoming == "" {
		return h.defaultModel, false
	}

	hasThinkingSuffix := len(incoming) > len(thinkingSuffix) && strings.HasSuffix(incoming, thinkingSuffix)
	if hasThinkingSuffix {
		// Explicit alias on the full "-thinking" model name wins without stripping.
		if mapped, ok := h.modelAliases[incoming]; ok {
			return mapped, true
		}
		base := strings.TrimSuffix(incoming, thinkingSuffix)
		if mapped, ok := h.modelAliases[base]; ok {
			return mapped, true
		}
		if wildcard, ok := h.modelAliases["*"]; ok {
			return wildcard, true
		}
		return base, true
	}

	if mapped, ok := h.modelAliases[incoming]; ok {
		return mapped, false
	}
	if wildcard, ok := h.modelAliases["*"]; ok {
		return wildcard, false
	}
	return incoming, false
}

func (h *Handler) handleModels(w http.ResponseWriter, r *http.Request) {
	reqID := h.nextRequestID()
	if !h.authorizeClient(r) {
		h.writeOpenAIError(w, reqID, http.StatusUnauthorized, "authentication_error", "invalid_api_key", "Invalid or missing Bearer API key")
		return
	}

	ctx, cancel := h.newUpstreamContext(r)
	defer cancel()

	targetURL := h.modelsURL
	if r.URL.RawQuery != "" {
		targetURL += "?" + r.URL.RawQuery
	}
	upReq, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		h.writeOpenAIError(w, reqID, http.StatusInternalServerError, "server_error", "upstream_request_build_failed", "Failed to construct upstream models request")
		return
	}
	upReq.Header.Set("Accept", "application/json")
	if h.upstreamAPIKey != "" {
		upReq.Header.Set("Authorization", "Bearer "+h.upstreamAPIKey)
	}
	upReq.Header.Set(HeaderFastRequestID, reqID)

	upResp, err := h.client.Do(upReq)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			h.writeOpenAIError(w, reqID, http.StatusGatewayTimeout, "upstream_error", "upstream_timeout", "Upstream models endpoint timed out")
			return
		}
		h.writeOpenAIError(w, reqID, http.StatusBadGateway, "upstream_error", "upstream_unavailable", "Upstream models endpoint unavailable")
		return
	}
	defer upResp.Body.Close()

	rawBody, err := io.ReadAll(io.LimitReader(upResp.Body, maxModelsResponseBytes))
	if err != nil {
		h.writeOpenAIError(w, reqID, http.StatusBadGateway, "upstream_error", "upstream_read_failed", "Failed to read upstream models response")
		return
	}

	h.setCommonHeaders(w, reqID)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	if upResp.StatusCode == http.StatusOK {
		var obj map[string]json.RawMessage
		if json.Unmarshal(rawBody, &obj) == nil && obj != nil {
			obj["fast_track"] = json.RawMessage("true")
			if augmented, marshalErr := json.Marshal(obj); marshalErr == nil {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(augmented)
				return
			}
		}
	}

	if ct := upResp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(rawBody)
}

func (h *Handler) handleStats(w http.ResponseWriter, _ *http.Request) {
	h.setCommonHeaders(w, "")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	body, _ := json.Marshal(h.SnapshotStats())
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// SnapshotStats returns an atomic point-in-time view of fast-track telemetry.
func (h *Handler) SnapshotStats() Stats {
	h.ttftMu.Lock()
	lastNs := h.ttftLast
	sumNs := h.ttftSum
	samples := h.ttftCount
	h.ttftMu.Unlock()

	var lastMs, avgMs float64
	if samples > 0 {
		lastMs = nanosToMillis(lastNs)
		avgMs = nanosToMillis(int64(math.Round(float64(sumNs) / float64(samples))))
	}

	return Stats{
		Enabled:               true,
		BuilderAddress:        h.builderAddress,
		UpstreamURL:           h.upstreamRawURL,
		RequestsTotal:         h.requestsTotal.Load(),
		RequestsOK:            h.requestsOK.Load(),
		RequestsFailed:        h.requestsFailed.Load(),
		RequestsInflight:      h.requestsInflight.Load(),
		TTFTLastMs:            lastMs,
		TTFTAvgMs:             avgMs,
		TTFTSamples:           samples,
		SSEChunksTotal:        h.sseChunksTotal.Load(),
		PromptTokensTotal:     h.promptTokensTotal.Load(),
		CompletionTokensTotal: h.completionTokensTotal.Load(),
		TotalTokensTotal:      h.totalTokensTotal.Load(),
	}
}

func nanosToMillis(ns int64) float64 {
	if ns <= 0 {
		return 0
	}
	ms := math.Round((float64(ns)/1e6)*1000) / 1000
	if ms == 0 {
		return 0.001
	}
	return ms
}

func (h *Handler) recordTTFT(ns int64) {
	h.ttftMu.Lock()
	h.ttftLast = ns
	h.ttftSum += ns
	h.ttftCount++
	h.ttftMu.Unlock()
}

func (h *Handler) enqueueAudit(ev auditEvent) {
	select {
	case <-h.auditStop:
		return
	default:
	}
	select {
	case h.auditCh <- ev:
	case <-h.auditStop:
	default:
		// Never block or apply backpressure to the inference streaming hot path.
	}
}

func (h *Handler) runAuditWorker() {
	defer close(h.auditDone)
	for {
		select {
		case ev := <-h.auditCh:
			h.processAuditEvent(ev)
		case <-h.auditStop:
			for {
				select {
				case ev := <-h.auditCh:
					h.processAuditEvent(ev)
				default:
					return
				}
			}
		}
	}
}

func (h *Handler) processAuditEvent(ev auditEvent) {
	if ev.flushAck != nil {
		close(ev.flushAck)
		return
	}
	type usageEnvelope struct {
		Usage *struct {
			PromptTokens     uint64 `json:"prompt_tokens"`
			CompletionTokens uint64 `json:"completion_tokens"`
			TotalTokens      uint64 `json:"total_tokens"`
		} `json:"usage"`
	}
	var promptToks, completionToks, totalToks uint64
	if len(ev.usagePayload) > 0 {
		var parsed usageEnvelope
		if json.Unmarshal(ev.usagePayload, &parsed) == nil && parsed.Usage != nil {
			promptToks = parsed.Usage.PromptTokens
			completionToks = parsed.Usage.CompletionTokens
			totalToks = parsed.Usage.TotalTokens
			if totalToks == 0 {
				totalToks = promptToks + completionToks
			}
			if promptToks > 0 {
				h.promptTokensTotal.Add(promptToks)
			}
			if completionToks > 0 {
				h.completionTokensTotal.Add(completionToks)
			}
			if totalToks > 0 {
				h.totalTokensTotal.Add(totalToks)
			}
		}
	}
	h.log.Debug("fast_track request completed",
		"req_id", ev.reqID,
		"model", ev.model,
		"stream", ev.stream,
		"status", ev.statusCode,
		"sse_chunks", ev.sseChunks,
		"ttft_ms", nanosToMillis(ev.ttftNs),
		"duration_ms", nanosToMillis(ev.durationNs),
		"prompt_tokens", promptToks,
		"completion_tokens", completionToks,
		"total_tokens", totalToks,
	)
}

// chunkHasPayloadData reports whether chunk contains non-whitespace SSE payload bytes
// (ignoring blank lines and ':' keepalive comment lines) across arbitrary TCP read splits.
func chunkHasPayloadData(chunk []byte, atLineStart, inComment *bool) bool {
	for _, b := range chunk {
		if b == '\n' || b == '\r' {
			*atLineStart = true
			*inComment = false
			continue
		}
		if *inComment {
			continue
		}
		if *atLineStart {
			if b == ' ' || b == '\t' {
				continue
			}
			if b == ':' {
				*inComment = true
				*atLineStart = false
				continue
			}
			*atLineStart = false
			return true
		}
		return true
	}
	return false
}

// sseLineScanner counts SSE data events and captures any final usage-bearing JSON line
// without allocating per token chunk.
type sseLineScanner struct {
	carry        []byte
	overflowed   bool
	chunks       uint64
	usagePayload []byte
}

func (s *sseLineScanner) feed(chunk []byte) {
	for len(chunk) > 0 {
		nl := bytes.IndexByte(chunk, '\n')
		if nl < 0 {
			if !s.overflowed {
				if len(s.carry)+len(chunk) <= maxScannerLineBytes {
					s.carry = append(s.carry, chunk...)
				} else {
					s.carry = s.carry[:0]
					s.overflowed = true
				}
			}
			return
		}
		part := chunk[:nl]
		chunk = chunk[nl+1:]
		if s.overflowed {
			s.overflowed = false
			s.carry = s.carry[:0]
			continue
		}
		if len(s.carry) > 0 {
			if len(s.carry)+len(part) <= maxScannerLineBytes {
				s.carry = append(s.carry, part...)
				s.observeLine(s.carry)
			}
			s.carry = s.carry[:0]
		} else {
			s.observeLine(part)
		}
	}
}

func (s *sseLineScanner) finish() {
	if !s.overflowed && len(s.carry) > 0 {
		s.observeLine(s.carry)
	}
	s.carry = s.carry[:0]
}

func (s *sseLineScanner) observeLine(line []byte) {
	line = bytes.TrimSpace(line)
	if len(line) < 5 || !bytes.HasPrefix(line, []byte("data:")) {
		return
	}
	payload := bytes.TrimSpace(line[5:])
	if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
		return
	}
	s.chunks++
	if hasNonNullUsageField(payload) {
		s.usagePayload = bytes.Clone(payload)
	}
}

func hasNonNullUsageField(b []byte) bool {
	idx := bytes.Index(b, []byte(`"usage"`))
	if idx < 0 {
		return false
	}
	rest := b[idx+len(`"usage"`):]
	for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t' || rest[0] == '\r' || rest[0] == '\n') {
		rest = rest[1:]
	}
	if len(rest) == 0 || rest[0] != ':' {
		return false
	}
	rest = rest[1:]
	for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t' || rest[0] == '\r' || rest[0] == '\n') {
		rest = rest[1:]
	}
	return len(rest) > 0 && rest[0] == '{'
}

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
