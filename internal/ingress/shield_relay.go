package ingress

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"time"

	"connectrpc.com/connect"

	"github.com/TrueOpen/nexus/gen/trueopen/nexus/v1/nexusv1connect"
)

const (
	shieldRelayReadMaxBytes      = 256 << 10 // 256 KiB cap for unauthenticated shielded relay RPCs
	shieldRelayBodyReadTimeout   = 5 * time.Second
	defaultShieldRelayPeerPerSec = 20.0
	defaultShieldRelayPeerBurst  = 40.0
)

type timedBodyReader struct {
	rc       io.ReadCloser
	deadline time.Time
}

func (b *timedBodyReader) Read(p []byte) (int, error) {
	if time.Now().After(b.deadline) {
		return 0, context.DeadlineExceeded
	}
	return b.rc.Read(p)
}

func (b *timedBodyReader) Close() error { return b.rc.Close() }

// shieldRelayBodyReadTimeoutMiddleware bounds how long an unauthenticated
// client can trickle a unary gRPC request body before Connect decodes it.
func shieldRelayBodyReadTimeoutMiddleware(timeout time.Duration, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deadline := time.Now().Add(timeout)
		_ = http.NewResponseController(w).SetReadDeadline(deadline)
		if r.Body != nil {
			r.Body = &timedBodyReader{rc: r.Body, deadline: deadline}
		}
		next.ServeHTTP(w, r)
	})
}

var errShieldRelayRateLimited = connect.NewError(connect.CodeResourceExhausted, errors.New("shield relay peer rate limit exceeded"))

// WithShieldRelay mounts nexus.v1.ShieldRelayService as native gRPC-only without
// wallet authentication or SDK API key interceptors.
func WithShieldRelay(handler nexusv1connect.ShieldRelayServiceHandler) Option {
	return func(s *Server) {
		s.shieldRelay = handler
	}
}

// shieldRelayLoggingInterceptor logs ShieldRelayService RPCs without recording
// client peer/IP addresses, HTTP headers, or transaction hashes so shielded
// spends cannot be linked by network metadata.
func shieldRelayLoggingInterceptor(log *slog.Logger) connect.Interceptor {
	return shieldRelayLogger{log: log}
}

type shieldRelayLogger struct {
	log *slog.Logger
}

func (l shieldRelayLogger) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		start := time.Now()
		resp, err := next(ctx, req)
		if l.log != nil {
			code := "ok"
			if err != nil {
				code = connect.CodeOf(err).String()
			}
			l.log.Debug("shield relay rpc",
				"procedure", req.Spec().Procedure,
				"code", code,
				"duration_ms", time.Since(start).Milliseconds(),
			)
		}
		return resp, err
	}
}

func (l shieldRelayLogger) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (l shieldRelayLogger) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}

// shieldRelayPeerLimitInterceptor applies a bounded per-RemoteAddr token bucket
// across all ShieldRelayService RPCs (including GetShieldRelayPolicy), ignoring
// spoofable forwarding headers and never logging peer addresses.
func shieldRelayPeerLimitInterceptor(limit *addressLimiter) connect.Interceptor {
	return shieldRelayPeerLimiter{limit: limit}
}

type shieldRelayPeerLimiter struct {
	limit *addressLimiter
}

func (l shieldRelayPeerLimiter) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if l.limit != nil && !l.limit.allow(peerHost(req.Peer().Addr)) {
			return nil, errShieldRelayRateLimited
		}
		return next(ctx, req)
	}
}

func (l shieldRelayPeerLimiter) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (l shieldRelayPeerLimiter) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}
