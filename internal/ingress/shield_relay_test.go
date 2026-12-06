package ingress

import (
	"bytes"
	"context"
	"encoding/binary"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/nexus/v1/nexusv1connect"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/config"
)

type stubShieldRelay struct {
	nexusv1connect.UnimplementedShieldRelayServiceHandler
	policyCalls int
}

func (s *stubShieldRelay) GetShieldRelayPolicy(
	_ context.Context,
	_ *connect.Request[nexusv1.GetShieldRelayPolicyRequest],
) (*connect.Response[nexusv1.GetShieldRelayPolicyResponse], error) {
	s.policyCalls++
	return connect.NewResponse(&nexusv1.GetShieldRelayPolicyResponse{
		RelayEnabled:   true,
		RelayerAddress: "trueopen1relayer",
		MinRelayFee:    &sharedv1.Amount{AtomicUnits: "100"},
		MaxRelayFee:    &sharedv1.Amount{AtomicUnits: "500"},
	}), nil
}

func grpcFrame(t *testing.T, msg proto.Message) []byte {
	t.Helper()
	raw, err := proto.Marshal(msg)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	frame := make([]byte, 5+len(raw))
	frame[0] = 0
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(raw)))
	copy(frame[5:], raw)
	return frame
}

func TestShieldRelayMountIsGRPCOnlyPrivacyPreservingAndRateLimited(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	stub := &stubShieldRelay{}
	srv, err := New(
		logger,
		config.IngressConfig{
			APIKeys:     []string{"secret-key"},
			IPWhitelist: []string{"127.0.0.1/32"},
		},
		AuthParams{RequireEnvelope: true},
		nil,
		WithShieldRelay(stub),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h := srv.handler()

	// HTTP/1.1 gRPC must be rejected with HTTP 426.
	h1Req := httptest.NewRequest(http.MethodPost, nexusv1connect.ShieldRelayServiceGetShieldRelayPolicyProcedure, bytes.NewReader(grpcFrame(t, &nexusv1.GetShieldRelayPolicyRequest{})))
	h1Req.ProtoMajor = 1
	h1Req.Header.Set("Content-Type", "application/grpc")
	h1Req.RemoteAddr = "198.51.100.7:12345"
	h1Rec := httptest.NewRecorder()
	h.ServeHTTP(h1Rec, h1Req)
	if h1Rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("expected 426 for HTTP/1.1 gRPC, got %d", h1Rec.Code)
	}

	// Connect JSON, grpc+json, and grpc-web over HTTP/2 must be rejected with HTTP 415.
	for _, ct := range []string{"application/json", "application/grpc+json", "application/grpc-web+proto"} {
		badReq := httptest.NewRequest(http.MethodPost, nexusv1connect.ShieldRelayServiceGetShieldRelayPolicyProcedure, bytes.NewReader([]byte(`{}`)))
		badReq.ProtoMajor = 2
		badReq.Header.Set("Content-Type", ct)
		badReq.RemoteAddr = "198.51.100.7:12345"
		badRec := httptest.NewRecorder()
		h.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("content-type %q: expected 415, got %d", ct, badRec.Code)
		}
	}
	if stub.policyCalls != 0 {
		t.Fatalf("handler should not be called on rejected encodings")
	}

	// Native HTTP/2 gRPC from a non-allowlisted IP with NO API key and NO wallet auth must succeed,
	// and MUST NOT log the client's IP address.
	newGRPCReq := func() *http.Request {
		r := httptest.NewRequest(
			http.MethodPost,
			nexusv1connect.ShieldRelayServiceGetShieldRelayPolicyProcedure,
			bytes.NewReader(grpcFrame(t, &nexusv1.GetShieldRelayPolicyRequest{})),
		)
		r.ProtoMajor = 2
		r.Header.Set("Content-Type", "application/grpc")
		r.RemoteAddr = "198.51.100.7:12345"
		return r
	}
	grpcRec := httptest.NewRecorder()
	h.ServeHTTP(grpcRec, newGRPCReq())
	if grpcRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for native HTTP/2 gRPC without API key, got %d (body=%q)", grpcRec.Code, grpcRec.Body.String())
	}
	if stub.policyCalls != 1 {
		t.Fatalf("expected 1 policy call, got %d", stub.policyCalls)
	}
	if strings.Contains(logBuf.String(), "198.51.100.7") || strings.Contains(logBuf.String(), "peer=") {
		t.Fatalf("shield relay log leaked client peer/IP: %s", logBuf.String())
	}

	// Bursting past per-RemoteAddr limit must throttle GetShieldRelayPolicy (gRPC ResourceExhausted = 8).
	throttled := false
	for i := 0; i < int(defaultShieldRelayPeerBurst)+10; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, newGRPCReq())
		res := rec.Result()
		if rec.Header().Get("Grpc-Status") == "8" || res.Trailer.Get("Grpc-Status") == "8" {
			throttled = true
			break
		}
	}
	if !throttled || stub.policyCalls > int(defaultShieldRelayPeerBurst) {
		t.Fatalf("expected per-RemoteAddr rate limiter to throttle GetShieldRelayPolicy burst (throttled=%v calls=%d)", throttled, stub.policyCalls)
	}
}
