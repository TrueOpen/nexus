// Package canary implements the ADR-0047 v4.0 0.05% (500 ppm) Blind Shadow Canary
// Probe Scheduler (BlindShadowCanary):
//   - Randomly injects golden-distribution / deterministic-anchor probes at 0.05% rate
//     using CSPRNG so online Workers cannot predict probe slots;
//   - Produces commercial-indistinguishable HTTP headers, request IDs, and real
//     secp256k1-signed PreDispatchTickets (zero probe/canary marker headers);
//   - Immediately quarantines (blacklists) any Worker caught swapping quantization/models
//     (e.g. FP8 -> NVFP4 / 27B -> 4B) or truncating output, and emits a signed
//     High-Priority Challenge Report for L5 slashing escalation.
package canary

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

const (
	// DefaultProbeRatePPM is 0.05% = 500 parts per million (1 in 2,000 commercial requests).
	DefaultProbeRatePPM uint64 = 500
	ppmDenominator      uint64 = 1_000_000

	// Commercial headers mirrored byte-for-byte from real Edge Nexus traffic.
	HeaderFastRequestID     = "X-TrueOpen-Fast-Request-Id"
	HeaderPreDispatchTicket = "X-TrueOpen-PreDispatch-Ticket"

	// DomainCanaryChallengeV1 domain-separates signed High-Priority Challenge Reports.
	DomainCanaryChallengeV1 = "TRUEOPEN_CANARY_HIGH_PRIORITY_CHALLENGE_V1"
)

// ViolationKind classifies objective worker cheating caught by a blind shadow canary probe.
type ViolationKind string

const (
	ViolationNone                    ViolationKind = ""
	ViolationQuantizationOrModelSwap ViolationKind = "QUANTIZATION_OR_MODEL_SWAP"
	ViolationTruncatedOutput         ViolationKind = "TRUNCATED_OUTPUT"
	ViolationUpstreamFailure         ViolationKind = "MALFORMED_OR_EMPTY_OUTPUT"
)

// WorkerQuarantine integrates directly with affinity.Router.BlacklistWorker so caught
// workers are immediately evicted from commercial routing in <1ms.
type WorkerQuarantine interface {
	BlacklistWorker(workerID, reason string)
}

// HighPriorityChallengeReport is signed by the Regional Edge Nexus and escalated immediately
// when a BlindShadowCanary detects quantization fraud or output truncation.
type HighPriorityChallengeReport struct {
	ChainID            string        `json:"chain_id"`
	Priority           string        `json:"priority"` // "HIGH_PRIORITY_IMMEDIATE"
	NexusOperator      string        `json:"nexus_operator"`
	WorkerID           string        `json:"worker_id"`
	WorkerOperator     string        `json:"worker_operator"`
	Model              string        `json:"model"`
	Violation          ViolationKind `json:"violation"`
	ObservedTokens     int           `json:"observed_tokens"`
	MinExpectedTokens  int           `json:"min_expected_tokens"`
	DistributionL1Diff float64       `json:"distribution_l1_diff"`
	ExpectedAnchorHash [32]byte      `json:"expected_anchor_hash"`
	ObservedOutputHash [32]byte      `json:"observed_output_hash"`
	TicketDigest       [32]byte      `json:"ticket_digest"`
	DetectedUnixMs     uint64        `json:"detected_unix_ms"`
	NexusSig           []byte        `json:"nexus_sig"`
}

// Digest returns the canonical signing digest of the high-priority challenge report.
func (r HighPriorityChallengeReport) Digest() [32]byte {
	return dispatch.HashFields(
		DomainCanaryChallengeV1,
		[]byte(r.ChainID),
		[]byte(r.Priority),
		[]byte(r.NexusOperator),
		[]byte(r.WorkerID),
		[]byte(r.WorkerOperator),
		[]byte(r.Model),
		[]byte(r.Violation),
		dispatch.Uint32(uint32(r.ObservedTokens)),
		dispatch.Uint32(uint32(r.MinExpectedTokens)),
		r.ExpectedAnchorHash[:],
		r.ObservedOutputHash[:],
		r.TicketDigest[:],
		dispatch.Uint64(r.DetectedUnixMs),
	)
}

// Verify checks the Nexus secp256k1 signature on the high-priority challenge report.
func (r HighPriorityChallengeReport) Verify(nexusPubCompressed []byte) error {
	d := r.Digest()
	return dispatch.VerifyDigestSignature(nexusPubCompressed, d[:], r.NexusSig)
}

// ChallengeSink receives signed high-priority challenge reports immediately upon fraud detection.
type ChallengeSink interface {
	ReportHighPriorityChallenge(ctx context.Context, report HighPriorityChallengeReport) error
}

// GoldenProbeSpec defines a deterministic anchor / golden distribution benchmark for a specific model.
// ProbeID is strictly internal to Nexus and NEVER serialized onto the wire.
type GoldenProbeSpec struct {
	ProbeID           string
	Model             string
	Messages          []ProbeMessage
	MaxTokens         int
	Seed              int64
	MinExpectedTokens int
	// ExpectedExactPrefix, when non-empty, requires greedy output text to match this exact anchor prefix.
	ExpectedExactPrefix string
	// ExpectedAnchorTokens lists deterministic landmark substrings/tokens required in honest FP8 output
	// that disappear or drift when a miner swaps FP8 -> NVFP4 or downgrades 27B -> 9B/4B.
	ExpectedAnchorTokens []string
	// GoldenCharClassDist optionally checks L1 character/token distribution against honest FP8 reference.
	GoldenCharClassDist map[string]float64
	MaxAllowedL1Drift   float64
}

// ProbeMessage is one OpenAI chat message in a golden probe payload.
type ProbeMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// WorkerTarget identifies an online Worker candidate eligible for blind canary probing.
type WorkerTarget struct {
	ID             string
	OperatorAddr   string
	Endpoint       string // base URL, e.g. "https://10.0.0.5:8443/v1"
	SupportedModel string
}

// GoldenVerifierFunc evaluates a live canary probe response against a trusted golden verifier
// (e.g. reference FP8 execution or deterministic logits verifier). Required by Start() (N-S3).
type GoldenVerifierFunc func(ctx context.Context, target WorkerTarget, spec GoldenProbeSpec, observedTokens int, outputText string, sawDone bool) (ViolationKind, float64, error)

// Config configures the BlindShadowCanary scheduler.
type Config struct {
	ChainID              string
	NexusOperator        string
	NexusPrivKey         *secp256k1.PrivateKey
	NexusPubCompressed   []byte
	SignDigestFn         func(digest [32]byte) ([]byte, error)
	UpstreamAPIKey       string
	ProbeRatePPM         uint64 // defaults to DefaultProbeRatePPM (500 = 0.05%)
	RequestTimeout       time.Duration
	MaxConcurrentProbes  int
	HTTPClient           *http.Client
	Quarantine           WorkerQuarantine
	Challenges           ChallengeSink
	GoldenVerifier       GoldenVerifierFunc
	SharedReqIDPrefix    *[8]byte       // optional: shares exact 8-byte prefix with commercial fasttrack.Handler
	SharedReqSeq         *atomic.Uint64 // optional: shares exact atomic request sequence counter with commercial traffic
	SharedTicketSeq      *atomic.Uint64 // optional: shares exact PreDispatchTicket sequence space with commercial traffic
	ActiveSessionID      [32]byte       // indistinguishable active commercial session ID
	ActiveSubLeaseDigest [32]byte       // indistinguishable active commercial SubLeaseCert digest
	CurrentHeightFn      func() uint64
}

// ProbeOutcome summarizes the result of one executed blind shadow canary probe.
type ProbeOutcome struct {
	WorkerID       string
	Model          string
	Passed         bool
	Violation      ViolationKind
	ObservedTokens int
	OutputText     string
	Challenge      *HighPriorityChallengeReport
}

// BlindShadowCanary schedules and verifies 0.05% blind shadow probes indistinguishable from real customer requests.
type BlindShadowCanary struct {
	chainID        string
	nexusOperator  string
	nexusPub       []byte
	signFn         func([32]byte) ([]byte, error)
	upstreamAPIKey string
	ratePPM        uint64
	timeout        time.Duration
	client         *http.Client
	quarantine     WorkerQuarantine
	challenges     ChallengeSink
	goldenVerifier GoldenVerifierFunc
	heightFn       func() uint64

	reqIDPrefix    [8]byte
	reqSeq         *atomic.Uint64
	ticketSeq      *atomic.Uint64
	sessionID      [32]byte
	subLeaseDigest [32]byte
	sem            chan struct{}

	mu    sync.RWMutex
	specs map[string][]GoldenProbeSpec // model -> golden probe bank

	sampledRequests atomic.Uint64
	probesTriggered atomic.Uint64
	probesPassed    atomic.Uint64
	violationsFound atomic.Uint64
}

// NewBlindShadowCanary initializes a 0.05% blind shadow canary probe scheduler.
func NewBlindShadowCanary(cfg Config) (*BlindShadowCanary, error) {
	chainID := strings.TrimSpace(cfg.ChainID)
	nexusOp := strings.TrimSpace(cfg.NexusOperator)
	if chainID == "" || nexusOp == "" {
		return nil, errors.New("canary: chain_id and nexus_operator are required")
	}
	if _, err := dispatch.AddressBytes(nexusOp); err != nil {
		return nil, fmt.Errorf("canary: invalid nexus_operator address: %w", err)
	}
	var pub []byte
	signFn := cfg.SignDigestFn
	if cfg.NexusPrivKey != nil {
		priv := cfg.NexusPrivKey
		pub = priv.PubKey().SerializeCompressed()
		if signFn == nil {
			signFn = func(d [32]byte) ([]byte, error) {
				return dispatch.SignDigest(priv, d), nil
			}
		}
	} else if len(cfg.NexusPubCompressed) == 33 && signFn != nil {
		pub = append([]byte(nil), cfg.NexusPubCompressed...)
	} else {
		return nil, errors.New("canary: nexus_priv_key or (nexus_pub_compressed + sign_digest_fn) required")
	}

	rate := cfg.ProbeRatePPM
	if rate == 0 {
		rate = DefaultProbeRatePPM
	}
	if rate > ppmDenominator {
		rate = ppmDenominator
	}
	timeout := cfg.RequestTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	maxConc := cfg.MaxConcurrentProbes
	if maxConc <= 0 {
		maxConc = 8
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: timeout}
	}
	heightFn := cfg.CurrentHeightFn
	if heightFn == nil {
		heightFn = func() uint64 { return 100 }
	}

	var prefix [8]byte
	if cfg.SharedReqIDPrefix != nil {
		prefix = *cfg.SharedReqIDPrefix
	} else {
		_, _ = rand.Read(prefix[:])
	}
	reqSeq := cfg.SharedReqSeq
	if reqSeq == nil {
		reqSeq = &atomic.Uint64{}
	}
	ticketSeq := cfg.SharedTicketSeq
	if ticketSeq == nil {
		ticketSeq = &atomic.Uint64{}
	}
	sessID := cfg.ActiveSessionID
	var zero [32]byte
	if sessID == zero {
		_, _ = rand.Read(sessID[:])
	}
	subDigest := cfg.ActiveSubLeaseDigest
	if subDigest == zero {
		_, _ = rand.Read(subDigest[:])
	}

	return &BlindShadowCanary{
		chainID:        chainID,
		nexusOperator:  nexusOp,
		nexusPub:       pub,
		signFn:         signFn,
		upstreamAPIKey: strings.TrimSpace(cfg.UpstreamAPIKey),
		ratePPM:        rate,
		timeout:        timeout,
		client:         client,
		quarantine:     cfg.Quarantine,
		challenges:     cfg.Challenges,
		goldenVerifier: cfg.GoldenVerifier,
		heightFn:       heightFn,
		reqIDPrefix:    prefix,
		reqSeq:         reqSeq,
		ticketSeq:      ticketSeq,
		sessionID:      sessID,
		subLeaseDigest: subDigest,
		sem:            make(chan struct{}, maxConc),
		specs:          make(map[string][]GoldenProbeSpec),
	}, nil
}

// RegisterGoldenProbe adds a golden anchor / distribution probe for its target model.
func (c *BlindShadowCanary) RegisterGoldenProbe(spec GoldenProbeSpec) error {
	model := strings.TrimSpace(spec.Model)
	if model == "" || len(spec.Messages) == 0 || spec.MinExpectedTokens <= 0 {
		return errors.New("canary: golden probe requires model, messages, and positive min_expected_tokens")
	}
	spec.Model = model
	c.mu.Lock()
	c.specs[model] = append(c.specs[model], spec)
	c.mu.Unlock()
	return nil
}

// HasGoldenProbes reports whether at least one golden probe specification has been registered.
func (c *BlindShadowCanary) HasGoldenProbes() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, bank := range c.specs {
		if len(bank) > 0 {
			return true
		}
	}
	return false
}

// Start validates that the canary has a configured GoldenVerifier callback, enforcement sink
// (Quarantine or Challenges), and at least one registered golden probe before enabling live
// probing (N-S3). Starting an unconfigured canary without a golden verifier callback is rejected.
func (c *BlindShadowCanary) Start() error {
	if c.goldenVerifier == nil {
		return errors.New("canary: golden verifier callback is required to start live canary probing")
	}
	if !c.HasGoldenProbes() {
		return errors.New("canary: at least one golden probe must be registered before starting canary")
	}
	if c.quarantine == nil && c.challenges == nil {
		return errors.New("canary: worker quarantine or challenge sink is required to start live canary probing")
	}
	return nil
}

// ShouldInjectProbe flips an unpredictable CSPRNG coin at ProbeRatePPM (default 500 / 1,000,000 = 0.05%).
func (c *BlindShadowCanary) ShouldInjectProbe() bool {
	c.sampledRequests.Add(1)
	if c.ratePPM >= ppmDenominator {
		return true
	}
	n := csprngBounded(ppmDenominator)
	return n < c.ratePPM
}

func csprngBounded(bound uint64) uint64 {
	if bound <= 1 {
		return 0
	}
	threshold := -bound % bound
	var buf [8]byte
	for {
		if _, err := rand.Read(buf[:]); err != nil {
			return 0
		}
		v := binary.BigEndian.Uint64(buf[:])
		if v >= threshold {
			return v % bound
		}
	}
}

func (c *BlindShadowCanary) nextIndistinguishableReqID() string {
	seq := c.reqSeq.Add(1)
	var raw [16]byte
	copy(raw[:8], c.reqIDPrefix[:])
	binary.BigEndian.PutUint64(raw[8:], seq)
	return hex.EncodeToString(raw[:])
}

type wireChatRequest struct {
	Model       string         `json:"model"`
	Messages    []ProbeMessage `json:"messages"`
	Stream      bool           `json:"stream"`
	Temperature float64        `json:"temperature"`
	MaxTokens   int            `json:"max_tokens"`
	Seed        int64          `json:"seed,omitempty"`
}

// BuildCommercialProbeRequest constructs an HTTP POST /v1/chat/completions request and signed
// PreDispatchTicket indistinguishable in headers, body schema, and cryptographic signatures from
// real commercial customer traffic.
func (c *BlindShadowCanary) BuildCommercialProbeRequest(
	ctx context.Context,
	target WorkerTarget,
	spec GoldenProbeSpec,
) (*http.Request, dispatch.PreDispatchTicket, [32]byte, error) {
	maxToks := spec.MaxTokens
	if maxToks <= 0 {
		maxToks = spec.MinExpectedTokens + 32
	}
	payload := wireChatRequest{
		Model:       spec.Model,
		Messages:    spec.Messages,
		Stream:      true,
		Temperature: 0,
		MaxTokens:   maxToks,
		Seed:        spec.Seed,
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, dispatch.PreDispatchTicket{}, [32]byte{}, err
	}

	curHeight := c.heightFn()
	ticket := dispatch.PreDispatchTicket{
		ChainID:            c.chainID,
		SessionID:          c.sessionID,
		SubLeaseDigest:     c.subLeaseDigest,
		NexusOperator:      c.nexusOperator,
		WorkerOperator:     target.OperatorAddr,
		TicketSeq:          c.ticketSeq.Add(1),
		MaxFeeMicro:        uint64(maxToks) * 20,
		MaxAuditWorkTokens: uint64(maxToks) + 512,
		IssuedHeight:       curHeight,
		ExpiryHeight:       curHeight + 40,
		InputPromptHash:    sha256.Sum256(bodyBytes),
	}
	td, err := ticket.Digest()
	if err != nil {
		return nil, dispatch.PreDispatchTicket{}, [32]byte{}, err
	}
	tSig, err := c.signFn(td)
	if err != nil {
		return nil, dispatch.PreDispatchTicket{}, [32]byte{}, err
	}
	ticket.NexusSig = tSig
	ticketJSON, err := json.Marshal(ticket)
	if err != nil {
		return nil, dispatch.PreDispatchTicket{}, [32]byte{}, err
	}

	base := strings.TrimRight(strings.TrimSpace(target.Endpoint), "/")
	chatURL := base + "/v1/chat/completions"
	if strings.HasSuffix(base, "/v1") {
		chatURL = base + "/chat/completions"
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, chatURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, dispatch.PreDispatchTicket{}, [32]byte{}, err
	}
	// Identical header fingerprint to fasttrack.Handler commercial upstream requests:
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	if c.upstreamAPIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.upstreamAPIKey)
	}
	req.Header.Set(HeaderFastRequestID, c.nextIndistinguishableReqID())
	req.Header.Set(HeaderPreDispatchTicket, base64.RawURLEncoding.EncodeToString(ticketJSON))

	return req, ticket, td, nil
}

// ProbeWorkerNow executes a synchronous blind canary probe against target using a randomly selected
// golden anchor spec for target.SupportedModel. On violation, it immediately blacklists target.ID
// and reports a signed HighPriorityChallengeReport.
func (c *BlindShadowCanary) ProbeWorkerNow(ctx context.Context, target WorkerTarget) (ProbeOutcome, error) {
	c.mu.RLock()
	bank := append([]GoldenProbeSpec(nil), c.specs[strings.TrimSpace(target.SupportedModel)]...)
	c.mu.RUnlock()
	if len(bank) == 0 {
		return ProbeOutcome{}, fmt.Errorf("canary: no golden probe registered for model %q", target.SupportedModel)
	}
	spec := bank[csprngBounded(uint64(len(bank)))]
	c.probesTriggered.Add(1)

	probeCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	req, _, ticketDigest, err := c.BuildCommercialProbeRequest(probeCtx, target, spec)
	if err != nil {
		return ProbeOutcome{}, err
	}

	resp, err := c.client.Do(req)
	if err != nil {
		return ProbeOutcome{}, err
	}
	rawSSE, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	_ = resp.Body.Close()

	var (
		violation ViolationKind
		tokens    int
		text      string
		l1Drift   float64
	)
	if readErr != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 {
		violation = ViolationUpstreamFailure
	} else {
		tokens, text, sawDone := parseProbeSSEOutput(rawSSE)
		if c.goldenVerifier != nil {
			var vErr error
			violation, l1Drift, vErr = c.goldenVerifier(probeCtx, target, spec, tokens, text, sawDone)
			if vErr != nil {
				return ProbeOutcome{}, vErr
			}
		} else {
			violation, l1Drift = evaluateGoldenSpec(spec, tokens, text, sawDone)
		}
	}

	if violation == ViolationNone {
		c.probesPassed.Add(1)
		return ProbeOutcome{
			WorkerID:       target.ID,
			Model:          spec.Model,
			Passed:         true,
			ObservedTokens: tokens,
			OutputText:     text,
		}, nil
	}

	// Fraud / truncation detected! Immediately blacklist Worker and escalate signed High-Priority Challenge!
	c.violationsFound.Add(1)
	if c.quarantine != nil {
		c.quarantine.BlacklistWorker(target.ID, fmt.Sprintf("canary:%s", violation))
	}

	expectedHash := sha256.Sum256([]byte(spec.ExpectedExactPrefix + "|" + strings.Join(spec.ExpectedAnchorTokens, "|")))
	observedHash := sha256.Sum256([]byte(text))

	report := HighPriorityChallengeReport{
		ChainID:            c.chainID,
		Priority:           "HIGH_PRIORITY_IMMEDIATE",
		NexusOperator:      c.nexusOperator,
		WorkerID:           target.ID,
		WorkerOperator:     target.OperatorAddr,
		Model:              spec.Model,
		Violation:          violation,
		ObservedTokens:     tokens,
		MinExpectedTokens:  spec.MinExpectedTokens,
		DistributionL1Diff: l1Drift,
		ExpectedAnchorHash: expectedHash,
		ObservedOutputHash: observedHash,
		TicketDigest:       ticketDigest,
		DetectedUnixMs:     uint64(time.Now().UnixMilli()),
	}
	rSig, err := c.signFn(report.Digest())
	if err != nil {
		return ProbeOutcome{}, err
	}
	report.NexusSig = rSig

	if c.challenges != nil {
		_ = c.challenges.ReportHighPriorityChallenge(ctx, report)
	}

	return ProbeOutcome{
		WorkerID:       target.ID,
		Model:          spec.Model,
		Passed:         false,
		Violation:      violation,
		ObservedTokens: tokens,
		OutputText:     text,
		Challenge:      &report,
	}, nil
}

// MaybeInjectAsync checks the 0.05% CSPRNG gate on a live commercial request and, when triggered,
// dispatches a non-blocking background shadow probe to a random online candidate in targets.
// When unconfigured (no registered golden probes or no verifier/quarantine callback), it is a strict no-op (N-S3).
func (c *BlindShadowCanary) MaybeInjectAsync(targets []WorkerTarget) bool {
	if len(targets) == 0 || !c.HasGoldenProbes() || (c.goldenVerifier == nil && c.quarantine == nil && c.challenges == nil) {
		return false
	}
	if !c.ShouldInjectProbe() {
		return false
	}
	select {
	case c.sem <- struct{}{}:
		chosen := targets[csprngBounded(uint64(len(targets)))]
		go func(t WorkerTarget) {
			defer func() { <-c.sem }()
			_, _ = c.ProbeWorkerNow(context.Background(), t)
		}(chosen)
		return true
	default:
		return false
	}
}

// Stats returns atomic canary telemetry counters.
func (c *BlindShadowCanary) Stats() (sampled, triggered, passed, violations uint64) {
	return c.sampledRequests.Load(), c.probesTriggered.Load(), c.probesPassed.Load(), c.violationsFound.Load()
}

func parseProbeSSEOutput(raw []byte) (tokenCount int, fullText string, sawDone bool) {
	var sb strings.Builder
	lines := bytes.Split(raw, []byte("\n"))
	for _, line := range lines {
		trimmed := bytes.TrimSpace(line)
		if !bytes.HasPrefix(trimmed, []byte("data:")) {
			continue
		}
		payload := bytes.TrimSpace(trimmed[5:])
		if len(payload) == 0 {
			continue
		}
		if bytes.Equal(payload, []byte("[DONE]")) {
			sawDone = true
			continue
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal(payload, &chunk) == nil && len(chunk.Choices) > 0 {
			tok := chunk.Choices[0].Delta.Content
			if tok != "" {
				tokenCount++
				sb.WriteString(tok)
			}
		}
	}
	return tokenCount, sb.String(), sawDone
}

func evaluateGoldenSpec(spec GoldenProbeSpec, observedTokens int, text string, sawDone bool) (ViolationKind, float64) {
	if observedTokens == 0 || !sawDone {
		return ViolationTruncatedOutput, 0
	}
	if observedTokens < spec.MinExpectedTokens {
		return ViolationTruncatedOutput, 0
	}
	if spec.ExpectedExactPrefix != "" && !strings.HasPrefix(text, spec.ExpectedExactPrefix) {
		return ViolationQuantizationOrModelSwap, 0
	}
	for _, anchor := range spec.ExpectedAnchorTokens {
		if anchor != "" && !strings.Contains(text, anchor) {
			return ViolationQuantizationOrModelSwap, 0
		}
	}
	if len(spec.GoldenCharClassDist) > 0 && spec.MaxAllowedL1Drift > 0 {
		obsDist := computeCharClassDist(text)
		var l1 float64
		seen := make(map[string]struct{}, len(spec.GoldenCharClassDist)+len(obsDist))
		for k := range spec.GoldenCharClassDist {
			seen[k] = struct{}{}
		}
		for k := range obsDist {
			seen[k] = struct{}{}
		}
		for k := range seen {
			l1 += math.Abs(spec.GoldenCharClassDist[k] - obsDist[k])
		}
		if l1 > spec.MaxAllowedL1Drift {
			return ViolationQuantizationOrModelSwap, l1
		}
		return ViolationNone, l1
	}
	return ViolationNone, 0
}

func computeCharClassDist(text string) map[string]float64 {
	if len(text) == 0 {
		return nil
	}
	counts := map[string]int{}
	total := 0
	for _, r := range text {
		total++
		switch {
		case r >= '0' && r <= '9':
			counts["digit"]++
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			counts["alpha"]++
		case r == ' ' || r == '\n' || r == '\t':
			counts["space"]++
		default:
			counts["punct"]++
		}
	}
	out := make(map[string]float64, len(counts))
	for k, c := range counts {
		out[k] = float64(c) / float64(total)
	}
	return out
}
