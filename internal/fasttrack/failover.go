package fasttrack

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

type prependedReadCloser struct {
	io.Reader
	closer io.Closer
}

func (p *prependedReadCloser) Close() error {
	return p.closer.Close()
}

type primaryAttemptOutcome struct {
	resp       *http.Response
	err        error
	accepted   bool
	nonRetry4x bool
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

// attemptPrimaryWithStreamAccepted dispatches to primaryURL and waits up to acceptTimeout (150ms)
// for either:
//  1. HTTP 2xx response headers carrying `X-TrueOpen-Stream-Accepted: 1`, OR
//  2. HTTP 2xx response headers + first body chunk/frame arriving within acceptTimeout.
//
// If primary fails (connection refused, 5xx, 429) or stalls past acceptTimeout without
// Stream-Accepted, it reports accepted=false so the caller can switch to the P2C secondary worker
// under the global <= 3% retry budget token bucket.
func (h *Handler) attemptPrimaryWithStreamAccepted(
	parentCtx context.Context,
	primaryURL string,
	body []byte,
	isStream bool,
	reqID string,
	acceptTimeout time.Duration,
	extraHeaders map[string]string,
) (resp *http.Response, cancelPrimary context.CancelFunc, accepted bool, nonRetry4xx bool, err error) {
	primaryCtx, cancel := context.WithCancel(parentCtx)
	upReq, buildErr := h.buildInferenceUpstreamRequest(primaryCtx, primaryURL, body, isStream, reqID, extraHeaders)
	if buildErr != nil {
		cancel()
		return nil, nil, false, false, buildErr
	}

	if acceptTimeout <= 0 {
		r, doErr := h.client.Do(upReq)
		if doErr != nil {
			cancel()
			return nil, nil, false, false, doErr
		}
		return r, cancel, true, false, nil
	}

	resCh := make(chan primaryAttemptOutcome, 1)
	go func() {
		r, doErr := h.client.Do(upReq)
		if doErr != nil {
			resCh <- primaryAttemptOutcome{err: doErr}
			return
		}
		// Client validation errors (400/401/403/404/422, excluding 408/429) must not retry on Secondary.
		if r.StatusCode >= 400 && r.StatusCode < 500 && r.StatusCode != http.StatusRequestTimeout && r.StatusCode != http.StatusTooManyRequests {
			resCh <- primaryAttemptOutcome{resp: r, accepted: false, nonRetry4x: true}
			return
		}
		// 5xx or 408/429 triggers failover check immediately without waiting 150ms!
		if r.StatusCode < 200 || r.StatusCode >= 300 {
			_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
			_ = r.Body.Close()
			resCh <- primaryAttemptOutcome{err: fmt.Errorf("upstream primary HTTP %d", r.StatusCode)}
			return
		}
		// Explicit X-TrueOpen-Stream-Accepted: 1 header immediately satisfies the 150ms SLA!
		if strings.TrimSpace(r.Header.Get(HeaderStreamAccepted)) == "1" {
			resCh <- primaryAttemptOutcome{resp: r, accepted: true}
			return
		}
		// Otherwise require first non-empty frame/byte within the 150ms Stream-Accepted window.
		peek := make([]byte, 4096)
		n, readErr := r.Body.Read(peek)
		if n > 0 {
			r.Body = &prependedReadCloser{
				Reader: io.MultiReader(bytes.NewReader(peek[:n]), r.Body),
				closer: r.Body,
			}
			resCh <- primaryAttemptOutcome{resp: r, accepted: true}
			return
		}
		if readErr == io.EOF {
			resCh <- primaryAttemptOutcome{resp: r, accepted: true}
			return
		}
		_ = r.Body.Close()
		resCh <- primaryAttemptOutcome{err: readErr}
	}()

	timer := time.NewTimer(acceptTimeout)
	defer timer.Stop()

	select {
	case out := <-resCh:
		if out.err != nil {
			cancel()
			return nil, nil, false, false, out.err
		}
		return out.resp, cancel, out.accepted, out.nonRetry4x, nil
	case <-timer.C:
		// 150ms Stream-Accepted deadline expired! Cancel primary and drain its late response asynchronously.
		cancel()
		go func() {
			if late := <-resCh; late.resp != nil {
				_ = late.resp.Body.Close()
			}
		}()
		return nil, nil, false, false, context.DeadlineExceeded
	case <-parentCtx.Done():
		cancel()
		go func() {
			if late := <-resCh; late.resp != nil {
				_ = late.resp.Body.Close()
			}
		}()
		return nil, nil, false, false, parentCtx.Err()
	}
}
