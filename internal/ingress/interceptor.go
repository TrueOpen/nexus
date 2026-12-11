package ingress

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"time"

	"connectrpc.com/connect"

	"github.com/TrueOpen/nexus/internal/middleware"
)

// loggingInterceptor records procedure, status code, source and latency for every RPC. Covers both unary and
// streaming handlers: when streaming methods such as UploadTaskResultObject / UploadTaskOutputStream /
// FetchTaskData are rejected, without this log line the only place to look for the cause is the Cortex side.
func loggingInterceptor(log *slog.Logger) connect.Interceptor {
	return rpcLogger{log: log}
}

type rpcLogger struct {
	log *slog.Logger
}

func (l rpcLogger) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		start := time.Now()
		resp, err := next(ctx, req)
		l.emit(req.Spec().Procedure, req.Peer().Addr, start, err)
		return resp, err
	}
}

func (l rpcLogger) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (l rpcLogger) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		start := time.Now()
		err := next(ctx, conn)
		l.emit(conn.Spec().Procedure, conn.Peer().Addr, start, err)
		return err
	}
}

func (l rpcLogger) emit(procedure, peer string, start time.Time, err error) {
	code := "ok"
	if err != nil {
		code = connect.CodeOf(err).String()
	}
	attrs := []any{
		"procedure", procedure,
		"peer", peer,
		"code", code,
		"dur_ms", time.Since(start).Milliseconds(),
	}
	if err != nil {
		attrs = append(attrs, "err", err)
	}
	l.log.Info("rpc", attrs...)
}

// apiKeyInterceptor validates the api-key header for both unary and streaming RPCs (including
// client-streaming OpenTask, R2-NW-01). Empty keys = disabled. Public procedures need no key.
func apiKeyInterceptor(keys map[string]struct{}) connect.Interceptor {
	return apiKeyGuard{keys: keys}
}

type apiKeyGuard struct {
	keys map[string]struct{}
}

func (g apiKeyGuard) check(procedure, keyHeader string) error {
	if len(g.keys) == 0 || isPublicProcedure(procedure) {
		return nil
	}
	if !middleware.ValidKey(g.keys, keyHeader) {
		return connect.NewError(connect.CodeUnauthenticated, errors.New("missing or invalid api key"))
	}
	return nil
}

func (g apiKeyGuard) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if err := g.check(req.Spec().Procedure, req.Header().Get(middleware.HeaderAPIKey)); err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

func (g apiKeyGuard) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (g apiKeyGuard) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		if err := g.check(conn.Spec().Procedure, conn.RequestHeader().Get(middleware.HeaderAPIKey)); err != nil {
			return err
		}
		return next(ctx, conn)
	}
}

// ipWhitelistInterceptor only admits unary and streaming RPCs whose peer IP matches the allowlist.
// Empty allowed = disabled. Public procedures (isPublicProcedure) are admitted from anywhere.
func ipWhitelistInterceptor(allowed []*net.IPNet) connect.Interceptor {
	return ipWhitelistGuard{allowed: allowed}
}

type ipWhitelistGuard struct {
	allowed []*net.IPNet
}

func (g ipWhitelistGuard) check(procedure, peerAddr string) error {
	if len(g.allowed) == 0 || isPublicProcedure(procedure) {
		return nil
	}
	host, _, err := net.SplitHostPort(peerAddr)
	if err != nil {
		host = peerAddr
	}
	if !middleware.IPAllowed(g.allowed, net.ParseIP(host)) {
		return connect.NewError(connect.CodePermissionDenied, errors.New("ip not allowed"))
	}
	return nil
}

func (g ipWhitelistGuard) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if err := g.check(req.Spec().Procedure, req.Peer().Addr); err != nil {
			return nil, err
		}
		return next(ctx, req)
	}
}

func (g ipWhitelistGuard) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (g ipWhitelistGuard) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return func(ctx context.Context, conn connect.StreamingHandlerConn) error {
		if err := g.check(conn.Spec().Procedure, conn.Peer().Addr); err != nil {
			return err
		}
		return next(ctx, conn)
	}
}
