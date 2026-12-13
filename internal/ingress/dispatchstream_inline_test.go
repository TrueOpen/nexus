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

	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/nexus/v1/nexusv1connect"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/dispatchstream"
)

// declaredDispatchStream records the inline offer input bound the stream it serves declared.
type declaredDispatchStream struct {
	declarer bool
	max      uint64
}

func (d *declaredDispatchStream) Serve(_ context.Context, stream dispatchstream.FrameStream) error {
	if declared, ok := stream.(dispatchstream.InlineInputDeclarer); ok {
		d.declarer, d.max = true, declared.InlineInputMaxBytes()
	}
	for {
		if _, err := stream.Receive(); err != nil {
			return err
		}
	}
}

// The DispatchStream handler reads the Cortex's inline capability from the call's request header
// and hands it to the hub with the stream. A call without the header (every Cortex built before
// the field), or with a value that is not a byte count within the protocol ceiling, declares
// nothing.
func TestDispatchStreamReadsTheInlineCapabilityHeader(t *testing.T) {
	frame, err := proto.Marshal(&nexusv1.DispatchStreamRequest{Frame: &nexusv1.DispatchStreamFrameV1{
		StreamNonce: bytes.Repeat([]byte{7}, 32),
		Message:     &nexusv1.DispatchStreamFrameV1_Keepalive{Keepalive: &nexusv1.StreamKeepaliveV1{SentAtMs: 1}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		header string
		want   uint64
	}{
		"no header":          {"", 0},
		"recommended":        {"262144", dispatch.RecommendedInlineInputMaxBytes},
		"protocol ceiling":   {"524288", dispatch.MaxInlineInputBytes},
		"above the ceiling":  {"8388608", 0},
		"not a number":       {"yes", 0},
		"zero":               {"0", 0},
		"negative":           {"-262144", 0},
		"number with a unit": {"256KiB", 0},
	} {
		t.Run(name, func(t *testing.T) {
			hub := &declaredDispatchStream{}
			s, err := New(
				slog.New(slog.NewTextHandler(io.Discard, nil)),
				config.IngressConfig{}, AuthParams{Chain: testUserChain}, &fakeHandler{},
				WithDispatchStream(hub),
			)
			if err != nil {
				t.Fatal(err)
			}
			var body bytes.Buffer
			var prefix [5]byte
			binary.BigEndian.PutUint32(prefix[1:], uint32(len(frame)))
			body.Write(prefix[:])
			body.Write(frame)
			request := httptest.NewRequest(http.MethodPost, nexusv1connect.IngressAPIDispatchStreamProcedure, &body)
			request.ProtoMajor, request.ProtoMinor = 2, 0
			request.Header.Set("Content-Type", "application/connect+proto")
			if tc.header != "" {
				request.Header.Set(dispatch.InlineInputCapabilityHeader, tc.header)
			}
			s.handler().ServeHTTP(httptest.NewRecorder(), request)
			if !hub.declarer {
				t.Fatal("the stream handed to the hub does not report an inline capability")
			}
			if hub.max != tc.want {
				t.Fatalf("declared inline bound = %d, want %d", hub.max, tc.want)
			}
		})
	}
}
