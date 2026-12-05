package ingress

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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

func TestShieldRelayMountIsGRPCOnlyAndBypassesAPIKeyAndWhitelist(t *testing.T) {
	stub := &stubShieldRelay{}
	srv, err := New(
		slog.New(slog.NewTextHandler(io.Discard, nil)),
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

	// Connect JSON must be rejected with HTTP 415.
	jsonReq := httptest.NewRequest(http.MethodPost, nexusv1connect.ShieldRelayServiceGetShieldRelayPolicyProcedure, bytes.NewReader([]byte(`{}`)))
	jsonReq.Header.Set("Content-Type", "application/json")
	jsonReq.RemoteAddr = "198.51.100.7:12345"
	jsonRec := httptest.NewRecorder()
	h.ServeHTTP(jsonRec, jsonReq)
	if jsonRec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for application/json, got %d", jsonRec.Code)
	}
	if stub.policyCalls != 0 {
		t.Fatalf("handler should not be called on 415")
	}

	// Native gRPC from a non-allowlisted IP with NO API key and NO wallet auth must succeed.
	grpcReq := httptest.NewRequest(
		http.MethodPost,
		nexusv1connect.ShieldRelayServiceGetShieldRelayPolicyProcedure,
		bytes.NewReader(grpcFrame(t, &nexusv1.GetShieldRelayPolicyRequest{})),
	)
	grpcReq.Header.Set("Content-Type", "application/grpc")
	grpcReq.RemoteAddr = "198.51.100.7:12345"
	grpcRec := httptest.NewRecorder()
	h.ServeHTTP(grpcRec, grpcReq)
	if grpcRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for native gRPC without API key, got %d (body=%q)", grpcRec.Code, grpcRec.Body.String())
	}
	if stub.policyCalls != 1 {
		t.Fatalf("expected 1 policy call, got %d", stub.policyCalls)
	}
}
