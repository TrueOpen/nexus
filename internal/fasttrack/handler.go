// Package fasttrack implements the optimistic direct-streaming OpenAI-compatible HTTP
// fast path (/v1/chat/completions, /v1/responses, /v1/models, /v1/fast-track/stats)
// for Devnet Nexus Builders.
//
// It bypasses synchronous pre-inference VRF/NATS/chain-admission and LMCV top-k logprobs while
// preserving Builder identity response headers, HTTP/2 multiplexed upstream connection pooling,
// proactive startup pre-warming & keep-alive heartbeats, immediate chunk-by-chunk SSE flushing
// with zero response buffering, short-TTL /v1/models caching, and non-blocking async telemetry.
package fasttrack

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/nexus/internal/affinity"
	"github.com/TrueOpen/nexus/internal/canary"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/sublease"
	"github.com/TrueOpen/wire/dispatch"
)

// Ingress HTTP route patterns (Go 1.22+ net/http.ServeMux).
const (
	RouteChatCompletions        = "POST /v1/chat/completions"
	RouteChatCompletionsOptions = "OPTIONS /v1/chat/completions"
	RouteResponses              = "POST /v1/responses"
	RouteResponsesOptions       = "OPTIONS /v1/responses"
	RouteModels                 = "GET /v1/models"
	RouteModelsOptions          = "OPTIONS /v1/models"
	RouteStats                  = "GET /v1/fast-track/stats"
	RouteStatsOptions           = "OPTIONS /v1/fast-track/stats"
)

// Response headers identifying fast-track Builder execution vs verifiable on-chain LMCV.
const (
	HeaderExecutionMode = "X-TrueOpen-Execution-Mode"
	HeaderChainVerified = "X-TrueOpen-Chain-Verified"
	HeaderBuilder       = "X-TrueOpen-Builder"
	HeaderFastRequestID = "X-TrueOpen-Fast-Request-Id"

	ExecutionModeValue = "fast-track"
	ChainVerifiedValue = "false"
)

const (
	// MaxRequestBodyBytes bounds incoming POST /v1/chat/completions JSON payloads (16 MiB).
	MaxRequestBodyBytes = 16 << 20
	// MaxUpstreamResponseBytes bounds non-streaming upstream inference responses (32 MiB, N-L5).
	MaxUpstreamResponseBytes = 32 << 20
	// maxModelsResponseBytes bounds upstream GET /v1/models responses (4 MiB).
	maxModelsResponseBytes = 4 << 20
	// maxPooledReqBufCap bounds request body buffers retained in reqBufPool (256 KiB).
	maxPooledReqBufCap = 256 << 10
	// streamBufferBytes is the fixed read/write chunk buffer for zero-latency SSE pumping.
	streamBufferBytes = 32 << 10
	// maxScannerLineBytes bounds per-stream carryover when scanning SSE lines for async usage telemetry.
	maxScannerLineBytes = 256 << 10
	// auditQueueSize bounds the non-blocking async telemetry/audit channel.
	auditQueueSize = 1024
	// ttftRingSize is the rolling sample window for ttft_p50_ms and ttft_p95_ms percentiles.
	ttftRingSize = 256
	// DefaultWorkerFailureThreshold trips passive worker quarantine after 3 consecutive dial/5xx failures (N-P1).
	DefaultWorkerFailureThreshold = 3
	// DefaultWorkerRecoveryProbes restores worker health & clears quarantine after 2 consecutive 2xx probes (N-P1).
	DefaultWorkerRecoveryProbes = 2
	// DefaultWorkerCooldownDuration bounds passive unhealthy quarantine before half-open retry (N-P1).
	DefaultWorkerCooldownDuration = 10 * time.Second
)

const (
	protoUnknown uint32 = 0
	protoHTTP11  uint32 = 1
	protoHTTP2   uint32 = 2
)

var (
	rawBoolTrue                 = json.RawMessage("true")
	rawBoolFalse                = json.RawMessage("false")
	rawKwargsEnableThinking     = json.RawMessage(`{"enable_thinking":true}`)
	rawKwargsDisableThinking    = json.RawMessage(`{"enable_thinking":false}`)
	emptyObjEnableThinking      = []byte(`{"chat_template_kwargs":{"enable_thinking":true}}`)
	emptyObjDisableThinking     = []byte(`{"chat_template_kwargs":{"enable_thinking":false}}`)
	appendEnableThinkingSuffix  = []byte(`,"chat_template_kwargs":{"enable_thinking":true}}`)
	appendDisableThinkingSuffix = []byte(`,"chat_template_kwargs":{"enable_thinking":false}}`)
)

var streamBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, streamBufferBytes)
		return &b
	},
}

var reqBufPool = sync.Pool{
	New: func() any {
		return bytes.NewBuffer(make([]byte, 0, 4096))
	},
}

// Route pairs a ServeMux pattern with its handler for deterministic registration via ingress.WithRoute.
type Route struct {
	Pattern string
	Handler http.Handler
}

// Stats is the JSON payload served by GET /v1/fast-track/stats.
type Stats struct {
	Enabled                    bool    `json:"enabled"`
	BuilderAddress             string  `json:"builder_address"`
	UpstreamURL                string  `json:"upstream_url"`
	UpstreamProto              string  `json:"upstream_proto"`
	RequestsTotal              uint64  `json:"requests_total"`
	RequestsOK                 uint64  `json:"requests_ok"`
	RequestsFailed             uint64  `json:"requests_failed"`
	RequestsInflight           int64   `json:"requests_inflight"`
	TTFTLastMs                 float64 `json:"ttft_last_ms"`
	TTFTAvgMs                  float64 `json:"ttft_avg_ms"`
	TTFTP50Ms                  float64 `json:"ttft_p50_ms"`
	TTFTP95Ms                  float64 `json:"ttft_p95_ms"`
	TTFTSamples                uint64  `json:"ttft_samples"`
	ModelsCacheHits            uint64  `json:"models_cache_hits"`
	WarmupsTotal               uint64  `json:"warmups_total"`
	SSEChunksTotal             uint64  `json:"sse_chunks_total"`
	PromptTokensTotal          uint64  `json:"prompt_tokens_total"`
	CompletionTokensTotal      uint64  `json:"completion_tokens_total"`
	TotalTokensTotal           uint64  `json:"total_tokens_total"`
	FailoversTotal             uint64  `json:"failovers_total"`
	RetriesThrottledTotal      uint64  `json:"retries_throttled_total"`
	SlowClientDisconnectsTotal uint64  `json:"slow_client_disconnects_total"`
	PartialSettlementsTotal    uint64  `json:"partial_settlements_total"`
	SubLeaseTicketsIssued      uint64  `json:"sublease_tickets_issued"`
	CanarySampled              uint64  `json:"canary_sampled"`
	CanaryTriggered            uint64  `json:"canary_triggered"`
	CanaryViolations           uint64  `json:"canary_violations"`
}

type modelsCacheEntry struct {
	body        []byte
	contentType string
	expiresAtNs int64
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

type workerHealthState struct {
	consecutiveFailures      int
	consecutiveHealthyProbes int
	cooldownUntil            time.Time
}

// Handler serves the fast-track endpoints using a persistent HTTP/2-capable, zero-compression upstream transport.
type Handler struct {
	log            *slog.Logger
	builderAddress string
	upstreamRawURL string
	chatURL        string
	responsesURL   string
	modelsURL      string
	upstreamAPIKey string
	isHTTPS        bool

	apiKeyHashes            [][32]byte
	allowAnonymousDevOnly   bool
	maxUpstreamRespBytes    int64
	defaultDisableThinking  bool
	stripLogprobs           bool
	defaultModel            string
	allowedModels           map[string]struct{}
	modelAliases            map[string]string
	encodedModels           map[string]json.RawMessage
	requestTimeout          time.Duration
	warmConnections         int
	keepAliveInterval       time.Duration
	healthCheckInterval     time.Duration
	modelsCacheTTL          time.Duration
	streamAcceptedTimeout   time.Duration
	downstreamRingBytes     int
	slowClientTimeout       time.Duration
	requireSubLease         bool
	defaultWorkerOperator   string
	workerOperators         map[string]string
	defaultOrderMaxFeeMicro uint64
	ticketTTLBlocks         atomic.Uint64

	affinityRouter    atomic.Pointer[affinity.Router]
	subleaseMgr       atomic.Pointer[sublease.Manager]
	canaryScheduler   atomic.Pointer[canary.BlindShadowCanary]
	epochHeightFn     atomic.Pointer[func() (uint64, uint64)]
	retryBucket       *RetryBudgetBucket
	partialSettleHook atomic.Pointer[func(PartialSettlementReceipt)]

	mux       *http.ServeMux
	sem       chan struct{}
	transport *http.Transport
	client    *http.Client

	reqIDPrefix [8]byte
	reqSeq      atomic.Uint64

	upstreamProto          atomic.Uint32
	lastUpstreamActivityNs atomic.Int64
	modelsCache            atomic.Pointer[modelsCacheEntry]
	modelsCacheHits        atomic.Uint64
	warmupsTotal           atomic.Uint64

	requestsTotal    atomic.Uint64
	requestsOK       atomic.Uint64
	requestsFailed   atomic.Uint64
	requestsInflight atomic.Int64

	ttftMu      sync.Mutex
	ttftLast    int64
	ttftSum     int64
	ttftCount   uint64
	ttftRing    [ttftRingSize]int64
	ttftRingPos int

	sseChunksTotal             atomic.Uint64
	promptTokensTotal          atomic.Uint64
	completionTokensTotal      atomic.Uint64
	totalTokensTotal           atomic.Uint64
	failoversTotal             atomic.Uint64
	retriesThrottledTotal      atomic.Uint64
	slowClientDisconnectsTotal atomic.Uint64
	partialSettlementsTotal    atomic.Uint64
	subleaseTicketsIssued      atomic.Uint64

	shutdownCtx      context.Context
	shutdownCancel   context.CancelFunc
	warmerDone       chan struct{}
	healthProberDone chan struct{}
	workerHealthMu   sync.Mutex
	workerHealth     map[string]*workerHealthState
	auditCh          chan auditEvent
	auditStop      chan struct{}
	closeOnce      sync.Once
	auditDone      chan struct{}
}

// New validates cfg, builds the persistent HTTP/2 + TCP_NODELAY + DisableCompression upstream
// transport, performs an initial bounded non-fatal connection pre-warm, and starts the background
// keep-alive warmer and non-blocking audit worker.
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
	clientKeys, err := cfg.ResolveClientAPIKeys()
	if err != nil {
		return nil, err
	}
	tlsCfg, err := buildUpstreamTLSConfig(cfg)
	if err != nil {
		return nil, err
	}

	trimmedUpstream := strings.TrimSpace(cfg.UpstreamURL)
	if trimmedUpstream == "" && len(cfg.UpstreamURLs) > 0 {
		trimmedUpstream = strings.TrimSpace(cfg.UpstreamURLs[0])
	}
	isHTTPS := strings.HasPrefix(strings.ToLower(trimmedUpstream), "https://")
	for _, u := range cfg.UpstreamURLs {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "https://") {
			isHTTPS = true
		}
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
		WriteBufferSize:       streamBufferBytes,
		ReadBufferSize:        streamBufferBytes,
		DisableCompression:    true, // Never wrap SSE streams in a buffering gzip reader.
		ForceAttemptHTTP2:     isHTTPS,
		TLSClientConfig:       tlsCfg,
		HTTP2: &http.HTTP2Config{
			StrictMaxConcurrentRequests: false,
			SendPingTimeout:             30 * time.Second,
			PingTimeout:                 10 * time.Second,
		},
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

	chatURL, responsesURL, modelsURL := buildUpstreamEndpoints(trimmedUpstream)

	keyHashes := make([][32]byte, 0, len(clientKeys))
	for _, k := range clientKeys {
		trimmed := strings.TrimSpace(k)
		if trimmed != "" {
			keyHashes = append(keyHashes, sha256.Sum256([]byte(trimmed)))
		}
	}
	if len(keyHashes) == 0 && !cfg.AllowAnonymousDevOnly {
		return nil, fmt.Errorf("fast_track: client_api_key, client_api_key_file, or api_keys is required unless allow_anonymous_dev_only is true")
	}

	defaultModel := strings.TrimSpace(cfg.DefaultModel)
	allowedModels := make(map[string]struct{}, len(cfg.AllowedModels))
	aliases := make(map[string]string, len(cfg.ModelAliases))
	encodedModels := make(map[string]json.RawMessage, len(cfg.ModelAliases)+len(cfg.AllowedModels)+1)
	if defaultModel != "" {
		if enc, mErr := json.Marshal(defaultModel); mErr == nil {
			encodedModels[defaultModel] = enc
		}
	}
	for _, m := range cfg.AllowedModels {
		cleanModel := strings.TrimSpace(m)
		if cleanModel != "" {
			allowedModels[cleanModel] = struct{}{}
			if enc, mErr := json.Marshal(cleanModel); mErr == nil {
				encodedModels[cleanModel] = enc
			}
		}
	}
	for src, dst := range cfg.ModelAliases {
		cleanDst := strings.TrimSpace(dst)
		aliases[strings.TrimSpace(src)] = cleanDst
		if cleanDst != "" {
			if enc, mErr := json.Marshal(cleanDst); mErr == nil {
				encodedModels[cleanDst] = enc
			}
		}
	}

	var prefix [8]byte
	if _, err := rand.Read(prefix[:]); err != nil {
		binary.BigEndian.PutUint64(prefix[:], uint64(time.Now().UnixNano()))
	}

	warmConns := cfg.EffectiveWarmConnections()
	// Plaintext http:// has no TLS handshake overhead; when PrewarmConnections/WarmConnections were
	// left unset (0), warm 1 sequential keep-alive socket + /v1/models cache unless >1 was configured.
	if !isHTTPS && cfg.PrewarmConnections == 0 && cfg.WarmConnections == 0 && warmConns > 1 {
		warmConns = 1
	}

	shutdownCtx, shutdownCancel := context.WithCancel(context.Background())

	workerOperators := make(map[string]string, len(cfg.WorkerOperators))
	for k, v := range cfg.WorkerOperators {
		cleanK := strings.TrimSpace(k)
		cleanV := strings.TrimSpace(v)
		if cleanK != "" && cleanV != "" {
			workerOperators[cleanK] = cleanV
		}
	}

	h := &Handler{
		log:                     log,
		builderAddress:          strings.TrimSpace(builderAddress),
		upstreamRawURL:          trimmedUpstream,
		chatURL:                 chatURL,
		responsesURL:            responsesURL,
		modelsURL:               modelsURL,
		upstreamAPIKey:          upstreamKey,
		isHTTPS:                 isHTTPS,
		apiKeyHashes:            keyHashes,
		allowAnonymousDevOnly:   cfg.AllowAnonymousDevOnly && len(keyHashes) == 0,
		maxUpstreamRespBytes:    MaxUpstreamResponseBytes,
		defaultDisableThinking:  cfg.DefaultDisableThinking,
		stripLogprobs:           cfg.StripLogprobs,
		defaultModel:            defaultModel,
		allowedModels:           allowedModels,
		modelAliases:            aliases,
		encodedModels:           encodedModels,
		requestTimeout:          cfg.EffectiveRequestTimeout(),
		warmConnections:         warmConns,
		keepAliveInterval:       cfg.EffectiveKeepAliveInterval(),
		healthCheckInterval:     cfg.EffectiveHealthCheckInterval(),
		modelsCacheTTL:          cfg.EffectiveModelsCacheTTL(),
		streamAcceptedTimeout:   cfg.EffectiveStreamAcceptedTimeout(),
		downstreamRingBytes:     cfg.EffectiveDownstreamRingBytes(),
		slowClientTimeout:       cfg.EffectiveSlowClientTimeout(),
		requireSubLease:         cfg.RequireSubLease,
		defaultWorkerOperator:   strings.TrimSpace(cfg.DefaultWorkerOperator),
		workerOperators:         workerOperators,
		defaultOrderMaxFeeMicro: cfg.EffectiveDefaultOrderMaxFeeMicro(),
		retryBucket: NewRetryBudgetBucket(RetryBudgetConfig{
			RatioBps: cfg.EffectiveRetryBudgetRatioBps(),
		}),
		sem:            make(chan struct{}, cfg.EffectiveMaxConcurrent()),
		transport:      transport,
		client:         &http.Client{Transport: transport},
		reqIDPrefix:    prefix,
		shutdownCtx:      shutdownCtx,
		shutdownCancel:   shutdownCancel,
		warmerDone:       make(chan struct{}),
		healthProberDone: make(chan struct{}),
		workerHealth:     make(map[string]*workerHealthState),
		auditCh:          make(chan auditEvent, auditQueueSize),
		auditStop:      make(chan struct{}),
		auditDone:      make(chan struct{}),
	}
	h.ticketTTLBlocks.Store(config.DefaultSubLeaseTicketTTLBlocks)
	if len(cfg.UpstreamURLs) > 0 {
		router, rErr := affinity.NewRouter(affinity.RouterConfig{})
		if rErr != nil {
			return nil, rErr
		}
		specs := make([]affinity.WorkerSpec, 0, len(cfg.UpstreamURLs))
		for idx, rawU := range cfg.UpstreamURLs {
			cleanU := strings.TrimSpace(rawU)
			if cleanU == "" {
				continue
			}
			wid := fmt.Sprintf("worker-%03d", idx)
			opAddr := workerOperators[wid]
			if opAddr == "" {
				opAddr = workerOperators[cleanU]
			}
			if opAddr == "" {
				opAddr = h.defaultWorkerOperator
			}
			specs = append(specs, affinity.WorkerSpec{
				ID:             wid,
				OperatorAddr:   opAddr,
				Endpoint:       cleanU,
				CapacityTokens: affinity.DefaultWorkerCapacityTokens,
				Healthy:        true,
			})
		}
		router.UpsertWorkers(specs...)
		h.affinityRouter.Store(router)
	}

	h.mux = h.buildMux()
	go h.runAuditWorker()

	if h.warmConnections > 0 {
		initCtx, initCancel := context.WithTimeout(h.shutdownCtx, minDuration(3*time.Second, h.requestTimeout))
		h.warmUpstream(initCtx, h.warmConnections)
		initCancel()

		if h.keepAliveInterval > 0 {
			go h.runKeepAliveWarmer()
		} else {
			close(h.warmerDone)
		}
	} else {
		close(h.warmerDone)
	}
	if h.healthCheckInterval > 0 {
		go h.runHealthProber()
	} else {
		close(h.healthProberDone)
	}

	return h, nil
}

func buildUpstreamEndpoints(rawBase string) (chatURL, responsesURL, modelsURL string) {
	base := strings.TrimRight(strings.TrimSpace(rawBase), "/")
	if strings.HasSuffix(base, "/v1") {
		return base + "/chat/completions", base + "/responses", base + "/models"
	}
	return base + "/v1/chat/completions", base + "/v1/responses", base + "/v1/models"
}

func buildUpstreamTLSConfig(cfg config.FastTrackConfig) (*tls.Config, error) {
	pubKeyHash, err := cfg.NormalizedTLSPubKeyHash()
	if err != nil {
		return nil, err
	}
	nextProtos := []string{"h2", "http/1.1"}
	sessionCache := tls.NewLRUClientSessionCache(64)

	if pubKeyHash != "" {
		rawExpected, decErr := hex.DecodeString(pubKeyHash)
		if decErr != nil || len(rawExpected) != sha256.Size {
			return nil, fmt.Errorf("fast_track upstream tls: decode pubkey hash: %w", decErr)
		}
		var expectedPin [sha256.Size]byte
		copy(expectedPin[:], rawExpected)

		return &tls.Config{
			MinVersion:         tls.VersionTLS12,
			NextProtos:         nextProtos,
			ClientSessionCache: sessionCache,
			InsecureSkipVerify: true, // CA chain bypassed; peer leaf SPKI SHA-256 verified on every handshake below.
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("fast_track upstream tls: peer presented no certificate")
				}
				sum := sha256.Sum256(cs.PeerCertificates[0].RawSubjectPublicKeyInfo)
				if subtle.ConstantTimeCompare(sum[:], expectedPin[:]) != 1 {
					return fmt.Errorf("fast_track upstream tls: pubkey hash mismatch: got %s, want %s",
						hex.EncodeToString(sum[:]), pubKeyHash)
				}
				return nil
			},
		}, nil
	}
	if cfg.TLSInsecureSkipVerify {
		return &tls.Config{
			MinVersion:         tls.VersionTLS12,
			NextProtos:         nextProtos,
			ClientSessionCache: sessionCache,
			InsecureSkipVerify: true,
		}, nil
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		NextProtos:         nextProtos,
		ClientSessionCache: sessionCache,
	}, nil
}

// Routes returns the HTTP routes to mount on Nexus ingress via ingress.WithRoute.
func (h *Handler) Routes() []Route {
	return []Route{
		{Pattern: RouteChatCompletions, Handler: http.HandlerFunc(h.handleChatCompletions)},
		{Pattern: RouteChatCompletionsOptions, Handler: http.HandlerFunc(h.handleOptions)},
		{Pattern: RouteResponses, Handler: http.HandlerFunc(h.handleResponses)},
		{Pattern: RouteResponsesOptions, Handler: http.HandlerFunc(h.handleOptions)},
		{Pattern: RouteModels, Handler: http.HandlerFunc(h.handleModels)},
		{Pattern: RouteModelsOptions, Handler: http.HandlerFunc(h.handleOptions)},
		{Pattern: RouteStats, Handler: http.HandlerFunc(h.handleStats)},
		{Pattern: RouteStatsOptions, Handler: http.HandlerFunc(h.handleOptions)},
	}
}

func (h *Handler) buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	for _, r := range h.Routes() {
		mux.Handle(r.Pattern, r.Handler)
	}
	return mux
}

// Mux returns a *http.ServeMux mounting all fast-track routes (useful in tests).
func (h *Handler) Mux() *http.ServeMux {
	if h.mux != nil {
		return h.mux
	}
	return h.buildMux()
}

// ServeHTTP dispatches fast-track HTTP endpoints directly so *Handler implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.Mux().ServeHTTP(w, r)
}

// ClientAuthEnabled reports whether inbound client Bearer token authentication is active.
func (h *Handler) ClientAuthEnabled() bool {
	return len(h.apiKeyHashes) > 0
}

// SetAffinityRouter attaches or replaces the L2 salted HMAC + 30s CMS + P2C affinity router.
func (h *Handler) SetAffinityRouter(router *affinity.Router) {
	h.affinityRouter.Store(router)
}

// AffinityRouter returns the active L2 affinity router, or nil in single-upstream mode.
func (h *Handler) AffinityRouter() *affinity.Router {
	return h.affinityRouter.Load()
}

// SetSubLeaseManager is a hard-disabled no-op under ADR-0047 Option (a); fast-track never
// verifies self-certified SubLeaseCerts or issues PreDispatchTickets while ADR-0047 is disabled.
func (h *Handler) SetSubLeaseManager(_ *sublease.Manager) {
	h.subleaseMgr.Store(nil)
}

// SubLeaseManager returns the active SubLease Manager, or nil when unconfigured.
func (h *Handler) SubLeaseManager() *sublease.Manager {
	return h.subleaseMgr.Load()
}

// SetCanary attaches the 0.05% BlindShadowCanary scheduler for live request probe injection.
func (h *Handler) SetCanary(c *canary.BlindShadowCanary) {
	h.canaryScheduler.Store(c)
}

// Canary returns the attached BlindShadowCanary scheduler, or nil when unconfigured.
func (h *Handler) Canary() *canary.BlindShadowCanary {
	return h.canaryScheduler.Load()
}

// SetEpochHeightProvider registers a live (epoch, height) provider for SubLease window and PreDispatchTicket checks.
func (h *Handler) SetEpochHeightProvider(fn func() (epoch uint64, height uint64)) {
	if fn == nil {
		h.epochHeightFn.Store(nil)
		return
	}
	h.epochHeightFn.Store(&fn)
}

// SetTicketTTLBlocks configures the expiry window (in blocks) of issued PreDispatchTickets.
func (h *Handler) SetTicketTTLBlocks(blocks uint64) {
	if blocks > 0 {
		h.ticketTTLBlocks.Store(blocks)
	}
}

// ReqIDPrefix returns a copy of this handler's 8-byte request ID prefix for canary indistinguishability.
func (h *Handler) ReqIDPrefix() *[8]byte {
	cp := h.reqIDPrefix
	return &cp
}

// ReqSeqPtr exposes this handler's atomic request sequence counter for canary indistinguishability.
func (h *Handler) ReqSeqPtr() *atomic.Uint64 {
	return &h.reqSeq
}

// RetryBudget returns the handler's global <= 3% retry budget token bucket.
func (h *Handler) RetryBudget() *RetryBudgetBucket {
	return h.retryBucket
}

// SetPartialSettlementHook registers an asynchronous callback invoked whenever a stream is cut early
// (e.g. by the 15s slow-client zero-window circuit breaker or downstream disconnect).
func (h *Handler) SetPartialSettlementHook(fn func(PartialSettlementReceipt)) {
	if fn == nil {
		h.partialSettleHook.Store(nil)
		return
	}
	h.partialSettleHook.Store(&fn)
}

// WarmNow triggers an immediate upstream connection pre-warm pass and returns the number of warmed connections.
func (h *Handler) WarmNow(ctx context.Context) int {
	target := h.warmConnections
	if target <= 0 {
		target = 1
	}
	return h.warmUpstream(ctx, target)
}

// BeginStop cancels in-flight upstream requests so active SSE handlers exit promptly during server drain.
func (h *Handler) BeginStop() {
	h.shutdownCancel()
}

// Close cancels active upstream streams, stops the keep-alive warmer, drains the async audit worker,
// and closes idle upstream connections.
func (h *Handler) Close() {
	h.closeOnce.Do(func() {
		h.shutdownCancel()
		<-h.warmerDone
		<-h.healthProberDone
		close(h.auditStop)
		<-h.auditDone
		h.transport.CloseIdleConnections()
	})
}

func (h *Handler) runHealthProber() {
	defer close(h.healthProberDone)
	ticker := time.NewTicker(h.healthCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-h.shutdownCtx.Done():
			return
		case <-ticker.C:
			if h.shutdownCtx.Err() != nil {
				return
			}
			r := h.affinityRouter.Load()
			if r == nil {
				continue
			}
			workers := r.AllWorkers()
			needsProbe := len(workers) > 1
			if !needsProbe {
				for _, w := range workers {
					banned, _ := r.IsBlacklisted(w.ID)
					if !w.Healthy || banned {
						needsProbe = true
						break
					}
				}
			}
			if needsProbe {
				h.ProbeWorkersNow(h.shutdownCtx)
			}
		}
	}
}

// ProbeWorkersNow actively probes GET {endpoint}/models on every worker registered in the affinity
// router, marking unreachable/5xx workers unhealthy and automatically restoring Healthy + clearing
// quarantine after DefaultWorkerRecoveryProbes consecutive healthy probes (N-P1).
func (h *Handler) ProbeWorkersNow(ctx context.Context) int {
	router := h.affinityRouter.Load()
	if router == nil {
		return 0
	}
	workers := router.AllWorkers()
	if len(workers) == 0 {
		return 0
	}
	healthyCount := 0
	probeTimeout := minDuration(2*time.Second, h.requestTimeout)
	for _, w := range workers {
		_, _, modelsURL := buildUpstreamEndpoints(w.Endpoint)
		pCtx, cancel := context.WithTimeout(ctx, probeTimeout)
		req, err := http.NewRequestWithContext(pCtx, http.MethodGet, modelsURL, nil)
		var probeOK bool
		if err == nil {
			req.Header.Set("Accept", "application/json")
			if h.upstreamAPIKey != "" {
				req.Header.Set("Authorization", "Bearer "+h.upstreamAPIKey)
			}
			resp, doErr := h.client.Do(req)
			if doErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
				_ = resp.Body.Close()
				probeOK = resp.StatusCode >= 200 && resp.StatusCode < 500
			}
		}
		cancel()

		h.workerHealthMu.Lock()
		st := h.workerHealth[w.ID]
		if st == nil {
			st = &workerHealthState{}
			h.workerHealth[w.ID] = st
		}
		if probeOK {
			healthyCount++
			st.consecutiveFailures = 0
			st.cooldownUntil = time.Time{}
			st.consecutiveHealthyProbes++
			if st.consecutiveHealthyProbes >= DefaultWorkerRecoveryProbes || (w.Healthy && st.consecutiveHealthyProbes >= 1) {
				router.SetWorkerHealthy(w.ID, true)
				router.UnblacklistWorker(w.ID)
			}
		} else {
			st.consecutiveHealthyProbes = 0
			st.consecutiveFailures++
			st.cooldownUntil = time.Now().Add(DefaultWorkerCooldownDuration)
			router.SetWorkerHealthy(w.ID, false)
		}
		h.workerHealthMu.Unlock()
	}
	return healthyCount
}

func (h *Handler) recordWorkerOutcome(workerID string, ok bool) {
	if workerID == "" {
		return
	}
	router := h.affinityRouter.Load()
	if router == nil {
		return
	}
	h.workerHealthMu.Lock()
	defer h.workerHealthMu.Unlock()
	st := h.workerHealth[workerID]
	if st == nil {
		st = &workerHealthState{}
		h.workerHealth[workerID] = st
	}
	if ok {
		st.consecutiveFailures = 0
		st.cooldownUntil = time.Time{}
		router.SetWorkerHealthy(workerID, true)
		return
	}
	st.consecutiveHealthyProbes = 0
	st.consecutiveFailures++
	if st.consecutiveFailures >= DefaultWorkerFailureThreshold {
		st.cooldownUntil = time.Now().Add(DefaultWorkerCooldownDuration)
		router.SetWorkerHealthy(workerID, false)
	}
}

func (h *Handler) maybeAdmitCooledDownWorkers(router *affinity.Router) {
	now := time.Now()
	h.workerHealthMu.Lock()
	defer h.workerHealthMu.Unlock()
	for wid, st := range h.workerHealth {
		if !st.cooldownUntil.IsZero() && now.After(st.cooldownUntil) {
			st.cooldownUntil = time.Time{}
			st.consecutiveFailures = DefaultWorkerFailureThreshold - 1
			router.SetWorkerHealthy(wid, true)
		}
	}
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

func (h *Handler) runKeepAliveWarmer() {
	defer close(h.warmerDone)

	retryDelay := minDuration(5*time.Second, h.keepAliveInterval)
	timer := time.NewTimer(h.nextWarmerDelay(retryDelay))
	defer timer.Stop()

	for {
		select {
		case <-h.shutdownCtx.Done():
			return
		case <-timer.C:
			if h.shutdownCtx.Err() != nil {
				return
			}
			target := 1
			if h.upstreamProto.Load() != protoHTTP2 && h.requestsInflight.Load() == 0 && h.warmConnections > 1 {
				lastNs := h.lastUpstreamActivityNs.Load()
				if lastNs == 0 || time.Since(time.Unix(0, lastNs)) >= h.keepAliveInterval/2 {
					target = h.warmConnections
				}
			}
			h.warmUpstream(h.shutdownCtx, target)
			timer.Reset(h.nextWarmerDelay(retryDelay))
		}
	}
}

func (h *Handler) nextWarmerDelay(retryDelay time.Duration) time.Duration {
	if h.warmupsTotal.Load() == 0 && retryDelay > 0 {
		return retryDelay
	}
	return h.keepAliveInterval
}

func (h *Handler) warmUpstream(ctx context.Context, targetConns int) int {
	if targetConns <= 0 {
		return 0
	}
	probeCtx, cancel := context.WithTimeout(ctx, minDuration(3*time.Second, h.requestTimeout))
	defer cancel()

	resp1, err := h.doWarmProbe(probeCtx)
	if err != nil {
		return 0
	}
	h.observeUpstreamResp(resp1)

	// HTTP/2 multiplexes 100+ concurrent streams over 1 warm TLS connection:
	// do not open extra TCP+TLS connections once h2 is negotiated.
	if resp1.ProtoMajor >= 2 || targetConns == 1 {
		h.consumeWarmModelsResp(resp1, true)
		h.warmupsTotal.Add(1)
		return 1
	}

	// HTTP/1.1 fallback with targetConns > 1: hold resp1.Body open briefly while launching
	// targetConns-1 concurrent probes so http.Transport dials and pools targetConns distinct
	// warm keep-alive sockets in parallel (1 RTT total).
	extra := targetConns - 1
	extraResps := make([]*http.Response, extra)
	var wg sync.WaitGroup
	wg.Add(extra)
	for i := 0; i < extra; i++ {
		go func(idx int) {
			defer wg.Done()
			r, doErr := h.doWarmProbe(probeCtx)
			if doErr == nil {
				h.observeUpstreamResp(r)
				extraResps[idx] = r
			}
		}(i)
	}
	wg.Wait()

	h.consumeWarmModelsResp(resp1, true)
	warmed := 1
	for _, r := range extraResps {
		if r != nil {
			h.consumeWarmModelsResp(r, false)
			warmed++
		}
	}
	h.warmupsTotal.Add(uint64(warmed))
	return warmed
}

func (h *Handler) doWarmProbe(ctx context.Context) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.modelsURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if h.upstreamAPIKey != "" {
		req.Header.Set("Authorization", "Bearer "+h.upstreamAPIKey)
	}
	return h.client.Do(req)
}

func (h *Handler) consumeWarmModelsResp(resp *http.Response, mayPopulateCache bool) {
	if mayPopulateCache && h.modelsCacheTTL > 0 && resp.StatusCode == http.StatusOK {
		rawBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxModelsResponseBytes))
		_ = resp.Body.Close()
		if readErr == nil {
			_, _ = h.augmentAndCacheModels(rawBody, resp.Header.Get("Content-Type"), true)
		}
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxModelsResponseBytes))
	_ = resp.Body.Close()
}

func (h *Handler) observeUpstreamResp(resp *http.Response) {
	if resp == nil {
		return
	}
	if resp.ProtoMajor >= 2 {
		h.upstreamProto.Store(protoHTTP2)
	} else if resp.ProtoMajor == 1 {
		h.upstreamProto.Store(protoHTTP11)
	}
	h.lastUpstreamActivityNs.Store(time.Now().UnixNano())
}

func (h *Handler) upstreamProtoLabel() string {
	switch h.upstreamProto.Load() {
	case protoHTTP2:
		return "h2"
	case protoHTTP11:
		return "http/1.1"
	default:
		return ""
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
	hdr.Set(HeaderChainVerified, ChainVerifiedValue)
	hdr.Set(HeaderBuilder, h.builderAddress)
	if reqID != "" {
		hdr.Set(HeaderFastRequestID, reqID)
	}
	hdr.Set("Access-Control-Allow-Origin", "*")
	hdr.Set("Access-Control-Expose-Headers", HeaderExecutionMode+", "+HeaderChainVerified+", "+HeaderBuilder+", "+HeaderFastRequestID+", "+HeaderTaskID+", "+HeaderTicketDigest)
}

func (h *Handler) handleOptions(w http.ResponseWriter, _ *http.Request) {
	h.setCommonHeaders(w, "")
	hdr := w.Header()
	hdr.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	hdr.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, X-API-Key, X-Requested-With, "+HeaderSubLeaseCert+", "+HeaderSessionPubKey+", "+HeaderTaskID+", "+HeaderMaxFeeMicro+", "+HeaderWorkerOperator)
	hdr.Set("Access-Control-Max-Age", "86400")
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) authorizeClient(r *http.Request) bool {
	if len(h.apiKeyHashes) == 0 {
		return h.allowAnonymousDevOnly
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) <= 7 || !strings.EqualFold(auth[:7], "Bearer ") {
		return false
	}
	candidate := strings.TrimSpace(auth[7:])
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

type openAIErrorEnvelope struct {
	Error openAIErrorDetail `json:"error"`
}

type openAIErrorDetail struct {
	Message string  `json:"message"`
	Type    string  `json:"type"`
	Param   *string `json:"param"`
	Code    *string `json:"code"`
}

type requestValidationError struct {
	param string
	code  string
	msg   string
}

func (e *requestValidationError) Error() string {
	return e.msg
}

func (h *Handler) writeUnauthorizedError(w http.ResponseWriter, reqID string) {
	h.writeOpenAIErrorWithParam(
		w,
		reqID,
		http.StatusUnauthorized,
		"invalid_request_error",
		nil,
		"invalid_api_key",
		"Invalid or missing API key.",
	)
}

func (h *Handler) writeOpenAIError(w http.ResponseWriter, reqID string, status int, errType, code, msg string) {
	h.writeOpenAIErrorWithParam(w, reqID, status, errType, nil, code, msg)
}

func (h *Handler) writeOpenAIErrorWithParam(w http.ResponseWriter, reqID string, status int, errType string, param *string, code, msg string) {
	h.setCommonHeaders(w, reqID)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.WriteHeader(status)
	var codePtr *string
	if code != "" {
		codePtr = &code
	}
	body, _ := json.Marshal(openAIErrorEnvelope{
		Error: openAIErrorDetail{
			Message: msg,
			Type:    errType,
			Param:   param,
			Code:    codePtr,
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
	h.serveInferencePOST(w, r, h.chatURL, endpointChatCompletions, h.mutateChatCompletionRequest)
}

func (h *Handler) handleResponses(w http.ResponseWriter, r *http.Request) {
	h.serveInferencePOST(w, r, h.responsesURL, endpointResponses, h.mutateResponsesRequest)
}

func (h *Handler) serveInferencePOST(
	w http.ResponseWriter,
	r *http.Request,
	targetURL string,
	kind endpointKind,
	mutator func([]byte) ([]byte, string, bool, error),
) {
	start := time.Now()
	reqID := h.nextRequestID()
	h.requestsTotal.Add(1)

	if !h.authorizeClient(r) {
		h.requestsFailed.Add(1)
		h.writeUnauthorizedError(w, reqID)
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

	rawBuf := reqBufPool.Get().(*bytes.Buffer)
	rawBuf.Reset()
	returnRawBuf := func() {
		if rawBuf != nil {
			b := rawBuf
			rawBuf = nil
			if b.Cap() <= maxPooledReqBufCap {
				b.Reset()
				reqBufPool.Put(b)
			}
		}
	}
	defer returnRawBuf()

	limitedBody := http.MaxBytesReader(w, r.Body, MaxRequestBodyBytes)
	_, err := rawBuf.ReadFrom(limitedBody)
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

	mutatedBody, resolvedModel, isStream, err := mutator(rawBuf.Bytes())
	var affReq affinity.TextRouteRequest
	if router := h.affinityRouter.Load(); router != nil && err == nil {
		affReq = extractTextAffinityRequest(r, rawBuf.Bytes(), resolvedModel, kind)
	}
	// Release rawBuf immediately back to sync.Pool before blocking on upstream network I/O.
	returnRawBuf()
	if err != nil {
		h.requestsFailed.Add(1)
		var valErr *requestValidationError
		if errors.As(err, &valErr) {
			var paramPtr *string
			if valErr.param != "" {
				p := valErr.param
				paramPtr = &p
			}
			h.writeOpenAIErrorWithParam(w, reqID, http.StatusBadRequest, "invalid_request_error", paramPtr, valErr.code, valErr.msg)
			return
		}
		h.writeOpenAIError(w, reqID, http.StatusBadRequest, "invalid_request_error", "invalid_json", err.Error())
		return
	}

	ctx, cancel := h.newUpstreamContext(r)
	defer cancel()

	h.retryBucket.RecordRequest()

	// Trigger 0.05% (500 ppm) CSPRNG BlindShadowCanary sampling asynchronously when attached.
	h.maybeSampleBlindCanary(resolvedModel)

	var (
		primaryURL   = targetURL
		secondaryURL string
		primaryID    string
		secondaryID  string
		releaseLoad  = func() {}
	)
	if router := h.affinityRouter.Load(); router != nil {
		h.maybeAdmitCooledDownWorkers(router)
		dec, routeErr := router.RouteText(affReq)
		if routeErr != nil {
			h.requestsFailed.Add(1)
			h.writeOpenAIError(w, reqID, http.StatusServiceUnavailable, "upstream_error", "no_eligible_worker", routeErr.Error())
			return
		}
		primaryID = dec.Primary.ID
		primaryURL = endpointURLForBase(dec.Primary.Endpoint, kind)
		releaseLoad = router.AcquireLoad(primaryID, 256)
		if dec.Secondary != nil && dec.Secondary.ID != primaryID {
			secondaryID = dec.Secondary.ID
			secondaryURL = endpointURLForBase(dec.Secondary.Endpoint, kind)
		}
	}
	defer func() { releaseLoad() }()

	// ADR-0047 Option (a): self-certified SubLeaseCert verification and PreDispatchTicket issuance
	// are hard-disabled on fast-track (N-S2, N-S4, N-F2, N-F4).
	certHdr := strings.TrimSpace(r.Header.Get(HeaderSubLeaseCert))
	if h.requireSubLease || certHdr != "" {
		h.requestsFailed.Add(1)
		h.writeOpenAIError(w, reqID, http.StatusServiceUnavailable, "server_error", sublease.DisabledErrorCode, "ADR-0047 sublease is disabled")
		return
	}
	var upstreamHeaders map[string]string

	var (
		upResp       *http.Response
		activeWorker = primaryID
		usedFailover bool
		streamCancel = cancel
	)

	if secondaryURL != "" {
		pResp, cancelPrimary, shouldFailover, pErr := h.attemptPrimaryWithFailover(
			ctx, primaryURL, mutatedBody, isStream, reqID, h.streamAcceptedTimeout, upstreamHeaders,
		)
		if !shouldFailover {
			upResp = pResp
			err = pErr
			if primaryID != "" {
				primaryFailed := (pErr != nil && ctx.Err() == nil) || (pResp != nil && isRetryableUpstreamStatus(pResp.StatusCode))
				h.recordWorkerOutcome(primaryID, !primaryFailed)
			}
			if cancelPrimary != nil {
				streamCancel = func() {
					cancelPrimary()
					cancel()
				}
				defer cancelPrimary()
			}
		} else {
			if primaryID != "" {
				h.recordWorkerOutcome(primaryID, false)
			}
			releaseLoad()
			releaseLoad = func() {}
			if router := h.affinityRouter.Load(); router != nil && secondaryID != "" {
				releaseLoad = router.AcquireLoad(secondaryID, 256)
			}
			h.failoversTotal.Add(1)
			usedFailover = true
			activeWorker = secondaryID

			secReq, buildErr := h.buildInferenceUpstreamRequest(ctx, secondaryURL, mutatedBody, isStream, reqID, upstreamHeaders)
			if buildErr != nil {
				h.requestsFailed.Add(1)
				h.writeOpenAIError(w, reqID, http.StatusInternalServerError, "server_error", "upstream_request_build_failed", "Failed to construct secondary upstream request")
				return
			}
			upResp, err = h.client.Do(secReq)
			if secondaryID != "" {
				secFailed := (err != nil && ctx.Err() == nil) || (upResp != nil && isRetryableUpstreamStatus(upResp.StatusCode))
				h.recordWorkerOutcome(secondaryID, !secFailed)
			}
		}
	} else {
		var upReq *http.Request
		upReq, err = h.buildInferenceUpstreamRequest(ctx, primaryURL, mutatedBody, isStream, reqID, upstreamHeaders)
		if err != nil {
			h.requestsFailed.Add(1)
			h.writeOpenAIError(w, reqID, http.StatusInternalServerError, "server_error", "upstream_request_build_failed", "Failed to construct upstream request")
			return
		}
		upResp, err = h.client.Do(upReq)
		if primaryID != "" {
			priFailed := (err != nil && ctx.Err() == nil) || (upResp != nil && isRetryableUpstreamStatus(upResp.StatusCode))
			h.recordWorkerOutcome(primaryID, !priFailed)
		}
	}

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

	h.observeUpstreamResp(upResp)
	h.setCommonHeaders(w, reqID)
	if activeWorker != "" {
		w.Header().Set(HeaderRoutedWorker, activeWorker)
	}
	if usedFailover {
		w.Header().Set(HeaderFailoverUsed, "1")
	}

	upContentType := upResp.Header.Get("Content-Type")
	isSSEResponse := upResp.StatusCode >= 200 && upResp.StatusCode < 300 &&
		(isStream || strings.Contains(strings.ToLower(upContentType), "text/event-stream"))

	if isSSEResponse {
		h.pumpSSEStream(w, upResp, reqID, resolvedModel, activeWorker, start, streamCancel)
		return
	}

	// Non-streaming completion or upstream error response: cap body read with io.LimitReader (N-L5).
	maxRespBytes := h.maxUpstreamRespBytes
	if maxRespBytes <= 0 {
		maxRespBytes = MaxUpstreamResponseBytes
	}
	respBytes, readErr := io.ReadAll(io.LimitReader(upResp.Body, maxRespBytes+1))
	if readErr != nil {
		h.requestsFailed.Add(1)
		h.writeOpenAIError(w, reqID, http.StatusBadGateway, "upstream_error", "upstream_read_failed", "Failed to read upstream inference response")
		return
	}
	if int64(len(respBytes)) > maxRespBytes {
		h.requestsFailed.Add(1)
		h.writeOpenAIError(w, reqID, http.StatusBadGateway, "upstream_error", "upstream_response_too_large", "Upstream inference response exceeds maximum allowed size")
		return
	}

	if upContentType != "" {
		w.Header().Set("Content-Type", upContentType)
	} else {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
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

func (h *Handler) pumpSSEStream(
	w http.ResponseWriter,
	upResp *http.Response,
	reqID, model, workerID string,
	start time.Time,
	cancelStream context.CancelFunc,
) {
	hdr := w.Header()
	hdr.Set("Content-Type", "text/event-stream; charset=utf-8")
	hdr.Set("Cache-Control", "no-cache")
	hdr.Set("X-Accel-Buffering", "no")

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.WriteHeader(upResp.StatusCode)
	_ = rc.Flush()

	var hook func(PartialSettlementReceipt)
	if ptr := h.partialSettleHook.Load(); ptr != nil {
		hook = *ptr
	}
	ringWriter := NewBoundedSSERingWriter(w, BoundedSSERingConfig{
		RequestID:          reqID,
		Model:              model,
		WorkerID:           workerID,
		CapacityBytes:      h.downstreamRingBytes,
		SlowClientTimeout:  h.slowClientTimeout,
		PricePerTokenMicro: 1,
		CancelUpstream:     cancelStream,
		OnPartialSettle:    hook,
	})

	bufPtr := streamBufPool.Get().(*[]byte)
	buf := *bufPtr
	defer streamBufPool.Put(bufPtr)

	var (
		recordedTTFT bool
		ttftNs       int64
		atLineStart  = true
		inComment    = false
		streamFailed bool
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
			if _, writeErr := ringWriter.Write(chunk); writeErr != nil {
				streamFailed = true
				break
			}
		}
		if readErr != nil {
			if !errors.Is(readErr, io.EOF) {
				streamFailed = true
				ringWriter.AbortUpstream(readErr)
			}
			break
		}
	}

	rec, closeErr := ringWriter.Close()
	if closeErr != nil {
		streamFailed = true
		if errors.Is(closeErr, ErrSlowClientZeroWindowTimeout) {
			h.slowClientDisconnectsTotal.Add(1)
		}
	}
	if rec.Aborted || rec.Reason != PartialSettlementCompleted {
		h.partialSettlementsTotal.Add(1)
	}

	h.lastUpstreamActivityNs.Store(time.Now().UnixNano())
	consumedChunks, usagePayload := ringWriter.ConsumedScannerSnapshot()
	if consumedChunks > 0 {
		h.sseChunksTotal.Add(consumedChunks)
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
		sseChunks:    consumedChunks,
		ttftNs:       ttftNs,
		durationNs:   time.Since(start).Nanoseconds(),
		usagePayload: usagePayload,
	})
}

type chatFastProbe struct {
	Model              json.RawMessage `json:"model"`
	Stream             json.RawMessage `json:"stream"`
	ChatTemplateKwargs json.RawMessage `json:"chat_template_kwargs"`
	Logprobs           json.RawMessage `json:"logprobs"`
	TopLogprobs        json.RawMessage `json:"top_logprobs"`
}

type kwargsFastProbe struct {
	EnableThinking json.RawMessage `json:"enable_thinking"`
}

func parseFastProbeStreamAndModel(probe *chatFastProbe) (isStream bool, rawModelStr string, hasStringModel bool, err error) {
	if len(probe.Stream) > 0 && !isJSONNull(probe.Stream) {
		s := bytes.TrimSpace(probe.Stream)
		switch {
		case bytes.Equal(s, []byte("true")):
			isStream = true
		case bytes.Equal(s, []byte("false")):
			isStream = false
		default:
			var bad bool
			uErr := json.Unmarshal(probe.Stream, &bad)
			return false, "", false, fmt.Errorf("field \"stream\" must be a boolean: %w", uErr)
		}
	}
	if len(probe.Model) > 0 && !isJSONNull(probe.Model) {
		if uErr := json.Unmarshal(probe.Model, &rawModelStr); uErr != nil {
			return false, "", false, fmt.Errorf("field \"model\" must be a string: %w", uErr)
		}
		hasStringModel = true
	}
	return isStream, rawModelStr, hasStringModel, nil
}

// mutateChatCompletionRequest applies fast top-level JSON mutations without re-parsing messages/tools:
//   - model_aliases remapping, default_model fallback, and "-thinking" suffix handling;
//   - default_disable_thinking -> chat_template_kwargs.enable_thinking=false when not set by caller;
//   - strip_logprobs -> removes logprobs and top_logprobs so vLLM MTP speculative decoding stays active;
//   - fast zero-map path avoids map allocations and re-marshaling on common OpenAI requests;
//   - leaves caller's stream_options and all other fields byte-for-byte intact.
func (h *Handler) mutateChatCompletionRequest(rawBody []byte) (mutated []byte, resolvedModel string, isStream bool, err error) {
	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, "", false, errors.New("request body must be a JSON object")
	}

	var probe chatFastProbe
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return nil, "", false, fmt.Errorf("invalid JSON request body: %w", err)
	}

	isStream, rawModelStr, hasStringModel, err := parseFastProbeStreamAndModel(&probe)
	if err != nil {
		return nil, "", false, err
	}

	incomingModel := strings.TrimSpace(rawModelStr)
	if err := h.checkModelAllowed(incomingModel); err != nil {
		return nil, "", false, err
	}
	var forceEnableThinking bool
	resolvedModel, forceEnableThinking = h.resolveModelAndThinking(incomingModel)

	needModelRewrite := resolvedModel != "" && (!hasStringModel || resolvedModel != rawModelStr)
	hasLogprobsToStrip := h.stripLogprobs && (len(probe.Logprobs) > 0 || len(probe.TopLogprobs) > 0)

	// Hot fast path: model needs no rewrite and no logprobs fields need stripping.
	if !needModelRewrite && !hasLogprobsToStrip {
		if !forceEnableThinking && !h.defaultDisableThinking {
			return bytes.Clone(trimmed), resolvedModel, isStream, nil
		}
		if len(probe.ChatTemplateKwargs) == 0 {
			inner := bytes.TrimSpace(trimmed[1 : len(trimmed)-1])
			if len(inner) == 0 {
				if forceEnableThinking {
					return bytes.Clone(emptyObjEnableThinking), resolvedModel, isStream, nil
				}
				return bytes.Clone(emptyObjDisableThinking), resolvedModel, isStream, nil
			}
			suffix := appendDisableThinkingSuffix
			if forceEnableThinking {
				suffix = appendEnableThinkingSuffix
			}
			out := make([]byte, len(trimmed)-1+len(suffix))
			copy(out, trimmed[:len(trimmed)-1])
			copy(out[len(trimmed)-1:], suffix)
			return out, resolvedModel, isStream, nil
		}
		if !forceEnableThinking && h.defaultDisableThinking && !isJSONNull(probe.ChatTemplateKwargs) {
			kwTrim := bytes.TrimSpace(probe.ChatTemplateKwargs)
			if len(kwTrim) == 0 || kwTrim[0] != '{' {
				return nil, "", false, errors.New("field \"chat_template_kwargs\" must be an object")
			}
			var kwProbe kwargsFastProbe
			if kwErr := json.Unmarshal(kwTrim, &kwProbe); kwErr != nil {
				return nil, "", false, fmt.Errorf("field \"chat_template_kwargs\" must be an object: %w", kwErr)
			}
			if len(kwProbe.EnableThinking) > 0 && !isJSONNull(kwProbe.EnableThinking) {
				return bytes.Clone(trimmed), resolvedModel, isStream, nil
			}
		}
	}

	// Fallback path for model alias/default rewrites, logprobs stripping, or nested kwargs merge.
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &payload); err != nil || payload == nil {
		return nil, "", false, errors.New("request body must be a JSON object")
	}

	if needModelRewrite {
		encodedModel, marshalErr := h.encodeModelString(resolvedModel)
		if marshalErr != nil {
			return nil, "", false, marshalErr
		}
		payload["model"] = encodedModel
	}

	if forceEnableThinking || h.defaultDisableThinking {
		rawKwargs, hasKwargs := payload["chat_template_kwargs"]
		if !hasKwargs || isJSONNull(rawKwargs) {
			if forceEnableThinking {
				payload["chat_template_kwargs"] = rawKwargsEnableThinking
			} else {
				payload["chat_template_kwargs"] = rawKwargsDisableThinking
			}
		} else {
			var kwargs map[string]json.RawMessage
			if err := json.Unmarshal(rawKwargs, &kwargs); err != nil || kwargs == nil {
				return nil, "", false, fmt.Errorf("field \"chat_template_kwargs\" must be an object")
			}
			if forceEnableThinking {
				kwargs["enable_thinking"] = rawBoolTrue
				encodedKwargs, marshalErr := json.Marshal(kwargs)
				if marshalErr != nil {
					return nil, "", false, marshalErr
				}
				payload["chat_template_kwargs"] = encodedKwargs
			} else if h.defaultDisableThinking {
				rawEnable, hasEnable := kwargs["enable_thinking"]
				if !hasEnable || isJSONNull(rawEnable) {
					kwargs["enable_thinking"] = rawBoolFalse
					encodedKwargs, marshalErr := json.Marshal(kwargs)
					if marshalErr != nil {
						return nil, "", false, marshalErr
					}
					payload["chat_template_kwargs"] = encodedKwargs
				}
			}
		}
	}

	if hasLogprobsToStrip {
		delete(payload, "logprobs")
		delete(payload, "top_logprobs")
	}

	out, err := json.Marshal(payload)
	if err != nil {
		return nil, "", false, fmt.Errorf("encode mutated JSON body: %w", err)
	}
	return out, resolvedModel, isStream, nil
}

// mutateResponsesRequest supports OpenAI POST /v1/responses pass-through with model alias/default
// resolution and optional logprobs stripping without injecting chat_template_kwargs.
func (h *Handler) mutateResponsesRequest(rawBody []byte) (mutated []byte, resolvedModel string, isStream bool, err error) {
	trimmed := bytes.TrimSpace(rawBody)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, "", false, errors.New("request body must be a JSON object")
	}

	var probe chatFastProbe
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return nil, "", false, fmt.Errorf("invalid JSON request body: %w", err)
	}

	isStream, rawModelStr, hasStringModel, err := parseFastProbeStreamAndModel(&probe)
	if err != nil {
		return nil, "", false, err
	}

	incomingModel := strings.TrimSpace(rawModelStr)
	if err := h.checkModelAllowed(incomingModel); err != nil {
		return nil, "", false, err
	}
	resolvedModel, _ = h.resolveModelAndThinking(incomingModel)

	needModelRewrite := resolvedModel != "" && (!hasStringModel || resolvedModel != rawModelStr)
	hasLogprobsToStrip := h.stripLogprobs && (len(probe.Logprobs) > 0 || len(probe.TopLogprobs) > 0)

	if !needModelRewrite && !hasLogprobsToStrip {
		return bytes.Clone(trimmed), resolvedModel, isStream, nil
	}

	var payload map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &payload); err != nil || payload == nil {
		return nil, "", false, errors.New("request body must be a JSON object")
	}
	if needModelRewrite {
		encodedModel, marshalErr := h.encodeModelString(resolvedModel)
		if marshalErr != nil {
			return nil, "", false, marshalErr
		}
		payload["model"] = encodedModel
	}
	if hasLogprobsToStrip {
		delete(payload, "logprobs")
		delete(payload, "top_logprobs")
	}
	out, err := json.Marshal(payload)
	if err != nil {
		return nil, "", false, fmt.Errorf("encode mutated JSON body: %w", err)
	}
	return out, resolvedModel, isStream, nil
}

func (h *Handler) encodeModelString(model string) (json.RawMessage, error) {
	if enc, ok := h.encodedModels[model]; ok {
		return enc, nil
	}
	return json.Marshal(model)
}

func (h *Handler) checkModelAllowed(incoming string) error {
	if len(h.allowedModels) == 0 {
		return nil
	}
	if incoming == "" {
		if h.defaultModel != "" {
			if _, ok := h.allowedModels[h.defaultModel]; ok {
				return nil
			}
		}
		return &requestValidationError{
			param: "model",
			code:  "model_not_found",
			msg:   "A valid allowed model must be specified on fast-track.",
		}
	}
	if _, ok := h.allowedModels[incoming]; ok {
		return nil
	}
	const thinkingSuffix = "-thinking"
	if len(incoming) > len(thinkingSuffix) && strings.HasSuffix(incoming, thinkingSuffix) {
		base := strings.TrimSuffix(incoming, thinkingSuffix)
		if _, ok := h.allowedModels[base]; ok {
			return nil
		}
	}
	return &requestValidationError{
		param: "model",
		code:  "model_not_found",
		msg:   fmt.Sprintf("Model %q is not allowed on fast-track.", incoming),
	}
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
		h.writeUnauthorizedError(w, reqID)
		return
	}

	canUseCache := h.modelsCacheTTL > 0 && r.URL.RawQuery == ""
	if canUseCache {
		if entry := h.modelsCache.Load(); entry != nil && time.Now().UnixNano() < entry.expiresAtNs {
			h.modelsCacheHits.Add(1)
			h.setCommonHeaders(w, reqID)
			w.Header().Set("Content-Type", entry.contentType)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(entry.body)
			return
		}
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
		if canUseCache {
			h.modelsCache.Store(nil)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			h.writeOpenAIError(w, reqID, http.StatusGatewayTimeout, "upstream_error", "upstream_timeout", "Upstream models endpoint timed out")
			return
		}
		h.writeOpenAIError(w, reqID, http.StatusBadGateway, "upstream_error", "upstream_unavailable", "Upstream models endpoint unavailable")
		return
	}
	defer upResp.Body.Close()

	h.observeUpstreamResp(upResp)

	rawBody, err := io.ReadAll(io.LimitReader(upResp.Body, maxModelsResponseBytes))
	if err != nil {
		if canUseCache {
			h.modelsCache.Store(nil)
		}
		h.writeOpenAIError(w, reqID, http.StatusBadGateway, "upstream_error", "upstream_read_failed", "Failed to read upstream models response")
		return
	}

	h.setCommonHeaders(w, reqID)

	if upResp.StatusCode == http.StatusOK {
		bodyToWrite, contentType := h.augmentAndCacheModels(rawBody, upResp.Header.Get("Content-Type"), canUseCache)
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bodyToWrite)
		return
	}

	if canUseCache {
		h.modelsCache.Store(nil)
	}
	if ct := upResp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	} else {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
	}
	w.WriteHeader(upResp.StatusCode)
	_, _ = w.Write(rawBody)
}

func (h *Handler) augmentAndCacheModels(rawBody []byte, upstreamContentType string, storeInCache bool) ([]byte, string) {
	const jsonCT = "application/json; charset=utf-8"
	var obj map[string]json.RawMessage
	if json.Unmarshal(rawBody, &obj) == nil && obj != nil {
		obj["fast_track"] = rawBoolTrue
		if augmented, marshalErr := json.Marshal(obj); marshalErr == nil {
			if storeInCache && h.modelsCacheTTL > 0 {
				h.modelsCache.Store(&modelsCacheEntry{
					body:        augmented,
					contentType: jsonCT,
					expiresAtNs: time.Now().Add(h.modelsCacheTTL).UnixNano(),
				})
			}
			return augmented, jsonCT
		}
	}
	ct := upstreamContentType
	if ct == "" {
		ct = jsonCT
	}
	if storeInCache && h.modelsCacheTTL > 0 {
		h.modelsCache.Store(&modelsCacheEntry{
			body:        bytes.Clone(rawBody),
			contentType: ct,
			expiresAtNs: time.Now().Add(h.modelsCacheTTL).UnixNano(),
		})
	}
	return rawBody, ct
}

func (h *Handler) handleStats(w http.ResponseWriter, r *http.Request) {
	if !h.authorizeClient(r) {
		h.writeUnauthorizedError(w, "")
		return
	}
	h.setCommonHeaders(w, "")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	body, _ := json.Marshal(h.SnapshotStats())
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// SnapshotStats returns an atomic point-in-time view of fast-track telemetry.
func (h *Handler) SnapshotStats() Stats {
	var ringCopy [ttftRingSize]int64
	h.ttftMu.Lock()
	lastNs := h.ttftLast
	sumNs := h.ttftSum
	samples := h.ttftCount
	windowLen := int(samples)
	if windowLen > ttftRingSize {
		windowLen = ttftRingSize
	}
	if windowLen > 0 {
		copy(ringCopy[:windowLen], h.ttftRing[:windowLen])
	}
	h.ttftMu.Unlock()

	var lastMs, avgMs, p50Ms, p95Ms float64
	if samples > 0 {
		lastMs = nanosToMillis(lastNs)
		avgMs = nanosToMillis(int64(math.Round(float64(sumNs) / float64(samples))))
		window := ringCopy[:windowLen]
		slices.Sort(window)
		p50Ms = nanosToMillis(percentileNearestRank(window, 0.50))
		p95Ms = nanosToMillis(percentileNearestRank(window, 0.95))
	}

	var canarySampled, canaryTriggered, canaryViolations uint64
	if c := h.canaryScheduler.Load(); c != nil {
		canarySampled, canaryTriggered, _, canaryViolations = c.Stats()
	}

	return Stats{
		Enabled:                    true,
		BuilderAddress:             h.builderAddress,
		UpstreamURL:                h.upstreamRawURL,
		UpstreamProto:              h.upstreamProtoLabel(),
		RequestsTotal:              h.requestsTotal.Load(),
		RequestsOK:                 h.requestsOK.Load(),
		RequestsFailed:             h.requestsFailed.Load(),
		RequestsInflight:           h.requestsInflight.Load(),
		TTFTLastMs:                 lastMs,
		TTFTAvgMs:                  avgMs,
		TTFTP50Ms:                  p50Ms,
		TTFTP95Ms:                  p95Ms,
		TTFTSamples:                samples,
		ModelsCacheHits:            h.modelsCacheHits.Load(),
		WarmupsTotal:               h.warmupsTotal.Load(),
		SSEChunksTotal:             h.sseChunksTotal.Load(),
		PromptTokensTotal:          h.promptTokensTotal.Load(),
		CompletionTokensTotal:      h.completionTokensTotal.Load(),
		TotalTokensTotal:           h.totalTokensTotal.Load(),
		FailoversTotal:             h.failoversTotal.Load(),
		RetriesThrottledTotal:      h.retriesThrottledTotal.Load(),
		SlowClientDisconnectsTotal: h.slowClientDisconnectsTotal.Load(),
		PartialSettlementsTotal:    h.partialSettlementsTotal.Load(),
		SubLeaseTicketsIssued:      h.subleaseTicketsIssued.Load(),
		CanarySampled:              canarySampled,
		CanaryTriggered:            canaryTriggered,
		CanaryViolations:           canaryViolations,
	}
}

func (h *Handler) currentEpochAndHeight(cert dispatch.SubLeaseCert) (epoch uint64, height uint64) {
	if fnPtr := h.epochHeightFn.Load(); fnPtr != nil && *fnPtr != nil {
		epoch, height = (*fnPtr)()
	}
	if height == 0 {
		height = 1
	}
	if epoch == 0 {
		epoch = cert.EpochStart
	}
	return epoch, height
}

func (h *Handler) resolveWorkerOperator(workerID, endpointURL, routedOperator, _ string) string {
	for _, candidate := range []string{
		strings.TrimSpace(routedOperator),
		h.workerOperators[workerID],
		h.workerOperators[endpointURL],
		h.defaultWorkerOperator,
		h.builderAddress,
	} {
		if candidate == "" {
			continue
		}
		if _, err := dispatch.AddressBytes(candidate); err == nil {
			return candidate
		}
	}
	if mgr := h.subleaseMgr.Load(); mgr != nil {
		return mgr.NexusOperator()
	}
	return h.builderAddress
}

func (h *Handler) maybeSampleBlindCanary(resolvedModel string) {
	c := h.canaryScheduler.Load()
	if c == nil {
		return
	}
	model := resolvedModel
	if model == "" {
		model = h.defaultModel
	}
	var targets []canary.WorkerTarget
	if router := h.affinityRouter.Load(); router != nil {
		snaps := router.HealthyWorkersForModel(model)
		targets = make([]canary.WorkerTarget, 0, len(snaps))
		for _, snap := range snaps {
			targets = append(targets, canary.WorkerTarget{
				ID:             snap.ID,
				OperatorAddr:   h.resolveWorkerOperator(snap.ID, snap.Endpoint, snap.OperatorAddr, ""),
				Endpoint:       snap.Endpoint,
				SupportedModel: model,
			})
		}
	} else if h.upstreamRawURL != "" {
		targets = []canary.WorkerTarget{{
			ID:             "worker-000",
			OperatorAddr:   h.resolveWorkerOperator("worker-000", h.upstreamRawURL, "", ""),
			Endpoint:       h.upstreamRawURL,
			SupportedModel: model,
		}}
	}
	if len(targets) > 0 {
		c.MaybeInjectAsync(targets)
	}
}

func percentileNearestRank(sorted []int64, q float64) int64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	idx := int(math.Ceil(q*float64(n))) - 1
	if idx < 0 {
		idx = 0
	} else if idx >= n {
		idx = n - 1
	}
	return sorted[idx]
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
	h.ttftRing[h.ttftRingPos] = ns
	h.ttftRingPos = (h.ttftRingPos + 1) % ttftRingSize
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

func minDuration(a, b time.Duration) time.Duration {
	if a <= 0 {
		return b
	}
	if b <= 0 {
		return a
	}
	if a < b {
		return a
	}
	return b
}
