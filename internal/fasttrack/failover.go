package fasttrack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/TrueOpen/nexus/internal/affinity"
	"github.com/TrueOpen/nexus/internal/sublease"
)

const (
	// HeaderStreamAccepted is returned by an upstream Worker within 150ms to confirm stream slot acceptance.
	HeaderStreamAccepted = "X-TrueOpen-Stream-Accepted"
	// HeaderRoutedWorker exposes the chosen L2 affinity worker ID on responses.
	HeaderRoutedWorker = "X-TrueOpen-Routed-Worker"
	// HeaderFailoverUsed indicates that 150ms Stream-Accepted failover switched to the P2C secondary worker.
	HeaderFailoverUsed = "X-TrueOpen-Failover"

	// ADR-0047 SubLeaseCert -> PreDispatchTicket wire headers.
	HeaderSubLeaseCert      = sublease.HeaderSubLeaseCert
	HeaderSessionPubKey     = sublease.HeaderSessionPubKey
	HeaderPreDispatchTicket = sublease.HeaderPreDispatchTicket
	HeaderTaskID            = "X-TrueOpen-Task-Id"
	HeaderTicketDigest      = "X-TrueOpen-Ticket-Digest"
	HeaderMaxFeeMicro       = "X-TrueOpen-Max-Fee-Micro"
	HeaderWorkerOperator    = "X-TrueOpen-Worker-Operator"

	// Inbound optional affinity headers supplied by :3110 Regional API Gateway or SDK clients.
	HeaderTenantID       = "X-TrueOpen-Tenant-Id"
	HeaderConversationID = "X-TrueOpen-Conversation-Id"
	HeaderRootResponseID = "X-TrueOpen-Root-Response-Id"
	HeaderEnvClassID     = "X-TrueOpen-Env-Class-Id"
)

type endpointKind uint8

const (
	endpointChatCompletions endpointKind = iota + 1
	endpointResponses
)

type affinityProbeJSON struct {
	Instructions       json.RawMessage   `json:"instructions"`
	PreviousResponseID string            `json:"previous_response_id"`
	RootResponseID     string            `json:"root_response_id"`
	ConversationID     string            `json:"conversation_id"`
	User               string            `json:"user"`
	Messages           []chatMessagePeek `json:"messages"`
}

type chatMessagePeek struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

func extractTextAffinityRequest(r *http.Request, rawBody []byte, resolvedModel string, kind endpointKind) affinity.TextRouteRequest {
	tenantID := strings.TrimSpace(r.Header.Get(HeaderTenantID))
	if tenantID == "" {
		if auth := strings.TrimSpace(r.Header.Get("Authorization")); len(auth) > 7 {
			h := sha256.Sum256([]byte(auth))
			tenantID = hex.EncodeToString(h[:8])
		} else {
			tenantID = "public"
		}
	}
	convID := strings.TrimSpace(r.Header.Get(HeaderConversationID))
	rootRespID := strings.TrimSpace(r.Header.Get(HeaderRootResponseID))
	envClassID := strings.TrimSpace(r.Header.Get(HeaderEnvClassID))

	var probe affinityProbeJSON
	var sysBytes []byte
	if json.Unmarshal(rawBody, &probe) == nil {
		if rootRespID == "" {
			if probe.RootResponseID != "" {
				rootRespID = strings.TrimSpace(probe.RootResponseID)
			} else if probe.PreviousResponseID != "" {
				rootRespID = strings.TrimSpace(probe.PreviousResponseID)
			}
		}
		if convID == "" {
			if probe.ConversationID != "" {
				convID = strings.TrimSpace(probe.ConversationID)
			}
		}
		if kind == endpointResponses && len(probe.Instructions) > 0 && !isJSONNull(probe.Instructions) {
			var instStr string
			if json.Unmarshal(probe.Instructions, &instStr) == nil {
				sysBytes = []byte(instStr)
			} else {
				sysBytes = probe.Instructions
			}
		} else {
			for _, m := range probe.Messages {
				if m.Role == "system" || m.Role == "developer" {
					var contentStr string
					if json.Unmarshal(m.Content, &contentStr) == nil {
						sysBytes = append(sysBytes, contentStr...)
					} else {
						sysBytes = append(sysBytes, m.Content...)
					}
				} else {
					break
				}
			}
		}
	}

	return affinity.TextRouteRequest{
		TenantID:           tenantID,
		Model:              resolvedModel,
		SystemPrompt:       sysBytes,
		ConversationID:     convID,
		RootResponseID:     rootRespID,
		RequiredEnvClassID: envClassID,
	}
}

func endpointURLForBase(rawBase string, kind endpointKind) string {
	chatURL, responsesURL, _ := buildUpstreamEndpoints(rawBase)
	if kind == endpointResponses {
		return responsesURL
	}
	return chatURL
}

type primaryAttemptOutcome struct {
	resp *http.Response
	err  error
}

func isRetryableUpstreamStatus(code int) bool {
	switch code {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

// buildInferenceUpstreamRequest constructs a POST upstream HTTP request with standard fast-track headers
// and optional signed PreDispatchTicket headers.
func (h *Handler) buildInferenceUpstreamRequest(ctx context.Context, url string, body []byte, isStream bool, reqID string, extraHeaders map[string]string) (*http.Request, error) {
	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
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
	for k, v := range extraHeaders {
		if k != "" && v != "" {
			upReq.Header.Set(k, v)
		}
	}
	return upReq, nil
}

// attemptPrimaryWithFailover dispatches an inference request to primaryURL and decides whether
// to fail over to the P2C secondary worker under the global <= 3% retry budget (N-F3):
//   - Non-streaming requests (!isStream) NEVER apply a 150ms first-byte or header timeout;
//     they only trigger fast failover on dial/connection error or upstream HTTP 502/503/504.
//   - Streaming requests (isStream) only trigger fast failover on dial/connection error,
//     response header timeout (acceptTimeout before HTTP response headers arrive), or upstream
//     HTTP 502/503/504 (e.g. 503 Drain). Once HTTP 2xx response headers arrive, healthy vLLM
//     GPU prefill is NEVER killed at 150ms.
//   - When response header timeout fires and the <= 3% retry budget is exhausted, the active
//     primary request is NOT canceled; we wait on primary under parentCtx rather than aborting
//     immediately with a self-inflicted 504.
func (h *Handler) attemptPrimaryWithFailover(
	parentCtx context.Context,
	primaryURL string,
	body []byte,
	isStream bool,
	reqID string,
	acceptTimeout time.Duration,
	extraHeaders map[string]string,
) (resp *http.Response, cancelPrimary context.CancelFunc, shouldFailover bool, err error) {
	primaryCtx, cancel := context.WithCancel(parentCtx)
	upReq, buildErr := h.buildInferenceUpstreamRequest(primaryCtx, primaryURL, body, isStream, reqID, extraHeaders)
	if buildErr != nil {
		cancel()
		return nil, nil, false, buildErr
	}

	classifyOutcome := func(out primaryAttemptOutcome) (*http.Response, context.CancelFunc, bool, error) {
		if out.err != nil {
			cancel()
			if parentCtx.Err() != nil {
				return nil, nil, false, out.err
			}
			if h.retryBucket.TryAcquireRetry() {
				return nil, nil, true, out.err
			}
			h.retriesThrottledTotal.Add(1)
			return nil, nil, false, out.err
		}
		if isRetryableUpstreamStatus(out.resp.StatusCode) {
			if h.retryBucket.TryAcquireRetry() {
				_, _ = io.Copy(io.Discard, io.LimitReader(out.resp.Body, 4096))
				_ = out.resp.Body.Close()
				cancel()
				return nil, nil, true, nil
			}
			h.retriesThrottledTotal.Add(1)
			return out.resp, cancel, false, nil
		}
		return out.resp, cancel, false, nil
	}

	// Non-streaming requests (or disabled header timeout) NEVER use the 150ms timer (N-F3).
	if !isStream || acceptTimeout <= 0 {
		r, doErr := h.client.Do(upReq)
		return classifyOutcome(primaryAttemptOutcome{resp: r, err: doErr})
	}

	resCh := make(chan primaryAttemptOutcome, 1)
	go func() {
		r, doErr := h.client.Do(upReq)
		resCh <- primaryAttemptOutcome{resp: r, err: doErr}
	}()

	timer := time.NewTimer(acceptTimeout)
	defer timer.Stop()

	select {
	case out := <-resCh:
		return classifyOutcome(out)
	case <-timer.C:
		if parentCtx.Err() != nil {
			cancel()
			go func() {
				if late := <-resCh; late.resp != nil {
					_ = late.resp.Body.Close()
				}
			}()
			return nil, nil, false, parentCtx.Err()
		}
		// Response header timeout elapsed: only cancel primary if retry budget allows failover!
		if h.retryBucket.TryAcquireRetry() {
			cancel()
			go func() {
				if late := <-resCh; late.resp != nil {
					_ = late.resp.Body.Close()
				}
			}()
			return nil, nil, true, context.DeadlineExceeded
		}
		// Retry budget exhausted (N-F3): keep waiting on the active primary context rather than aborting with 504!
		h.retriesThrottledTotal.Add(1)
		select {
		case out := <-resCh:
			if out.err != nil {
				cancel()
				return nil, nil, false, out.err
			}
			return out.resp, cancel, false, nil
		case <-parentCtx.Done():
			cancel()
			go func() {
				if late := <-resCh; late.resp != nil {
					_ = late.resp.Body.Close()
				}
			}()
			return nil, nil, false, parentCtx.Err()
		}
	case <-parentCtx.Done():
		cancel()
		go func() {
			if late := <-resCh; late.resp != nil {
				_ = late.resp.Body.Close()
			}
		}()
		return nil, nil, false, parentCtx.Err()
	}
}
