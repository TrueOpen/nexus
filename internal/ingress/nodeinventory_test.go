package ingress

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/TrueOpen/wire/dispatch"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/nexus/v1/nexusv1connect"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/middleware"
	"github.com/TrueOpen/nexus/internal/nodeinventory"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/wirefixture"
)

// inventoryVectorChain registers the wire report vector's operator with fixture key 1 at nonce 1,
// at the vector's issued height.
type inventoryVectorChain struct {
	operator string
	key      signer.Signer
}

func newInventoryVectorChain(t *testing.T) inventoryVectorChain {
	t.Helper()
	key, err := signer.NewFromBytes(bytes.Repeat([]byte{1}, 32), "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	return inventoryVectorChain{operator: "trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz", key: key}
}

func (c inventoryVectorChain) LatestHeight(context.Context) (uint64, error) { return 1000, nil }

func (c inventoryVectorChain) QueryCortexNode(_ context.Context, operator string) (chaincli.CortexNodeState, error) {
	if operator != c.operator {
		return chaincli.CortexNodeState{}, chaincli.ErrNotFound
	}
	return chaincli.CortexNodeState{OperatorAddress: operator, ServiceAuthorizationNonce: 1, ServiceKeyStatus: servicekey.StatusActive}, nil
}

func (c inventoryVectorChain) QueryCurrentServiceKey(_ context.Context, participantType, operator string) (chaincli.ServiceKeyState, error) {
	if operator != c.operator || participantType != servicekey.ParticipantCortex {
		return chaincli.ServiceKeyState{}, chaincli.ErrNotFound
	}
	return chaincli.ServiceKeyState{
		ParticipantType: participantType, OperatorAddress: operator, ServiceAddress: c.key.Address(),
		ServicePubKey: hex.EncodeToString(c.key.PubKeyCompressed()), AuthorizationNonce: 1, Status: servicekey.StatusActive,
	}, nil
}

func newVectorInventory(t *testing.T) *nodeinventory.Service {
	t.Helper()
	chain := newInventoryVectorChain(t)
	svc, err := nodeinventory.New(nodeinventory.Config{
		ChainID: "trueopen-phase1-vector-1", AddressPrefix: "trueopen", MaxValidityBlocks: nodeinventory.MaxValidityBlocksLimit,
		MinReportInterval: time.Minute, NodeCacheTTL: 3 * time.Second, KeyStatusTTL: 30 * time.Second,
		MaxChainQueriesPerRead: 50, Retention: 7 * 24 * time.Hour,
	}, nodeinventory.Deps{Chain: chain, Keys: chain, Height: chain, Store: kv.NewMemStore()})
	if err != nil {
		t.Fatal(err)
	}
	return svc
}

func vectorReport(t *testing.T) (*nexusv1.NodeInventoryReportV1, string) {
	t.Helper()
	v := wirefixture.Load(t, "task/dispatch_v1.json").Vector(t, "nexus_v1_nodeinventoryreportv1", 0)
	var sv struct {
		ProtobufHex string `json:"protobuf_hex"`
	}
	if err := json.Unmarshal(v.Raw, &sv); err != nil {
		t.Fatal(err)
	}
	raw, _ := hex.DecodeString(sv.ProtobufHex)
	report := &nexusv1.NodeInventoryReportV1{}
	if err := proto.Unmarshal(raw, report); err != nil {
		t.Fatal(err)
	}
	return report, "0x" + v.DigestHex
}

var generousInventoryLimits = NodeInventoryLimits{
	Report:     config.RateLimitConfig{PerSecond: 1000, Burst: 1000},
	Read:       config.RateLimitConfig{PerSecond: 1000, Burst: 1000},
	ReadGlobal: config.RateLimitConfig{PerSecond: 1000, Burst: 1000},
}

// inventoryClient is an IngressAPI client served in process by a Server with ingress cfg.
func inventoryClient(t *testing.T, cfg config.IngressConfig, inv NodeInventory, limits NodeInventoryLimits) nexusv1connect.IngressAPIClient {
	t.Helper()
	var opts []Option
	if inv != nil {
		opts = append(opts, WithNodeInventory(inv, limits))
	}
	s, err := New(slog.New(slog.NewTextHandler(io.Discard, nil)), cfg, AuthParams{Chain: testUserChain}, &fakeHandler{}, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return nexusv1connect.NewIngressAPIClient(&http.Client{Transport: handlerRoundTripper{h: s.handler()}}, "http://ingress.test")
}

// The wire report vector goes through the RPC and the admission path and is answered with its
// digest; then it is served by both public reads.
func TestReportNodeInventoryMatchesTheWireVector(t *testing.T) {
	ctx := context.Background()
	client := inventoryClient(t, config.IngressConfig{}, newVectorInventory(t), generousInventoryLimits)
	report, digest := vectorReport(t)
	resp, err := client.ReportNodeInventory(ctx, connect.NewRequest(&nexusv1.ReportNodeInventoryRequest{Report: report}))
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Msg.GetAccepted() || resp.Msg.GetIdempotent() || resp.Msg.GetReportDigest() != digest || resp.Msg.GetStoredSequence() != report.GetReportSequence() {
		t.Fatalf("response = %v", resp.Msg)
	}
	again, err := client.ReportNodeInventory(ctx, connect.NewRequest(&nexusv1.ReportNodeInventoryRequest{Report: report}))
	if err != nil || !again.Msg.GetAccepted() || !again.Msg.GetIdempotent() {
		t.Fatalf("retry = %v, %v", again, err)
	}
	list, err := client.ListNodeInventories(ctx, connect.NewRequest(&nexusv1.ListNodeInventoriesRequest{}))
	if err != nil || len(list.Msg.GetEntries()) != 1 || !proto.Equal(list.Msg.GetEntries()[0].GetReport(), report) ||
		list.Msg.GetEntries()[0].GetReportDigest() != digest || list.Msg.GetBuilderHeight() != 1000 {
		t.Fatalf("list = %v, %v", list, err)
	}
	got, err := client.GetNodeInventory(ctx, connect.NewRequest(&nexusv1.GetNodeInventoryRequest{OperatorAddress: report.GetOperatorAddress()}))
	if err != nil || got.Msg.GetEntry().GetKeyStatus() != nexusv1.NodeInventoryKeyStatus_NODE_INVENTORY_KEY_STATUS_CURRENT {
		t.Fatalf("get = %v, %v", got, err)
	}
}

// A report carrying a field the contract does not define is refused even though the RPC decoder
// accepts it: the binary request below is the vector's request with an unknown report field.
func TestReportNodeInventoryRefusesUnknownFields(t *testing.T) {
	client := inventoryClient(t, config.IngressConfig{}, newVectorInventory(t), generousInventoryLimits)
	report, _ := vectorReport(t)
	unknown := protowire.AppendTag(nil, 99, protowire.BytesType)
	unknown = protowire.AppendBytes(unknown, []byte("extra"))
	report.ProtoReflect().SetUnknown(unknown)
	_, err := client.ReportNodeInventory(context.Background(), connect.NewRequest(&nexusv1.ReportNodeInventoryRequest{Report: report}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "NEXUS_INVENTORY_MALFORMED") {
		t.Fatalf("report with an unknown field = %v", err)
	}
}

type fakeNodeInventory struct {
	ack   nodeinventory.Ack
	err   error
	calls int
}

func (f *fakeNodeInventory) Report(context.Context, *nexusv1.NodeInventoryReportV1) (nodeinventory.Ack, error) {
	f.calls++
	return f.ack, f.err
}

func (f *fakeNodeInventory) List(context.Context, uint32, string, bool) (*nexusv1.ListNodeInventoriesResponse, error) {
	f.calls++
	return &nexusv1.ListNodeInventoriesResponse{BuilderHeight: 7}, f.err
}

func (f *fakeNodeInventory) Get(context.Context, string) (*nexusv1.GetNodeInventoryResponse, error) {
	f.calls++
	return &nexusv1.GetNodeInventoryResponse{BuilderHeight: 7}, f.err
}

// Every refusal is answered with its fixed code and its reason code first in the message; a stale
// report carries the stored sequence in a ReportNodeInventoryResponse detail.
func TestNodeInventoryErrorCodes(t *testing.T) {
	for _, tc := range []struct {
		err    error
		code   connect.Code
		reason string
	}{
		{nodeinventory.ErrMalformed, connect.CodeInvalidArgument, "NEXUS_INVENTORY_MALFORMED"},
		{nodeinventory.ErrWrongChain, connect.CodeInvalidArgument, "NEXUS_INVENTORY_WRONG_CHAIN"},
		{nodeinventory.ErrUnknownOperator, connect.CodeFailedPrecondition, "NEXUS_INVENTORY_UNKNOWN_OPERATOR"},
		{nodeinventory.ErrNonceMismatch, connect.CodeFailedPrecondition, "NEXUS_INVENTORY_NONCE_MISMATCH"},
		{nodeinventory.ErrBadSignature, connect.CodePermissionDenied, "NEXUS_INVENTORY_BAD_SIGNATURE"},
		{nodeinventory.ErrHeightAhead, connect.CodeFailedPrecondition, "NEXUS_INVENTORY_HEIGHT_AHEAD"},
		{nodeinventory.ErrExpired, connect.CodeFailedPrecondition, "NEXUS_INVENTORY_EXPIRED"},
		{nodeinventory.ErrConflict, connect.CodeInvalidArgument, "NEXUS_INVENTORY_CONFLICT"},
		{nodeinventory.ErrRateLimited, connect.CodeResourceExhausted, "NEXUS_INVENTORY_RATE_LIMITED"},
		{nodeinventory.ErrNotFound, connect.CodeNotFound, "NEXUS_INVENTORY_NOT_FOUND"},
		{nodeinventory.ErrUnavailable, connect.CodeUnavailable, "NEXUS_INVENTORY_UNAVAILABLE"},
		{errors.New("boom"), connect.CodeInternal, "boom"},
	} {
		client := inventoryClient(t, config.IngressConfig{}, &fakeNodeInventory{err: tc.err}, generousInventoryLimits)
		_, err := client.ReportNodeInventory(context.Background(), connect.NewRequest(&nexusv1.ReportNodeInventoryRequest{}))
		var ce *connect.Error
		if !errors.As(err, &ce) || ce.Code() != tc.code || !strings.HasPrefix(ce.Message(), tc.reason) {
			t.Errorf("%v: answered %v", tc.err, err)
		}
	}

	stale := &fakeNodeInventory{err: staleError(t)}
	client := inventoryClient(t, config.IngressConfig{}, stale, generousInventoryLimits)
	_, err := client.ReportNodeInventory(context.Background(), connect.NewRequest(&nexusv1.ReportNodeInventoryRequest{}))
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != connect.CodeFailedPrecondition || !strings.HasPrefix(ce.Message(), "NEXUS_INVENTORY_STALE") {
		t.Fatalf("stale = %v", err)
	}
	var stored uint64
	for _, d := range ce.Details() {
		if v, err := d.Value(); err == nil {
			if r, ok := v.(*nexusv1.ReportNodeInventoryResponse); ok {
				stored = r.GetStoredSequence()
			}
		}
	}
	if stored != 101 {
		t.Fatalf("stale detail stored_sequence = %d, want 101", stored)
	}
}

// staleError is the StaleError the real admission path returns for an older report.
func staleError(t *testing.T) error {
	t.Helper()
	svc := newVectorInventory(t)
	chain := newInventoryVectorChain(t)
	report, _ := vectorReport(t)
	newer := proto.Clone(report).(*nexusv1.NodeInventoryReportV1)
	newer.ReportSequence = 101
	older := proto.Clone(report).(*nexusv1.NodeInventoryReportV1)
	older.ReportSequence = 100
	for i, r := range []*nexusv1.NodeInventoryReportV1{newer, older} {
		signInventoryReport(t, chain.key, r)
		_, err := svc.Report(context.Background(), r)
		if i == 0 && err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			return err
		}
	}
	return nil
}

func signInventoryReport(t *testing.T, key signer.Signer, r *nexusv1.NodeInventoryReportV1) {
	t.Helper()
	r.ServiceSignature = make([]byte, 64)
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := dispatch.SigningDigest("nexus.v1.NodeInventoryReportV1", raw)
	if err != nil {
		t.Fatal(err)
	}
	if r.ServiceSignature, err = key.SignDigest(digest); err != nil {
		t.Fatal(err)
	}
}

func TestNodeInventoryUnimplementedWhenOff(t *testing.T) {
	ctx := context.Background()
	client := inventoryClient(t, config.IngressConfig{}, nil, NodeInventoryLimits{})
	_, err := client.ReportNodeInventory(ctx, connect.NewRequest(&nexusv1.ReportNodeInventoryRequest{}))
	if connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("report = %v", err)
	}
	if _, err := client.ListNodeInventories(ctx, connect.NewRequest(&nexusv1.ListNodeInventoriesRequest{})); connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("list = %v", err)
	}
	if _, err := client.GetNodeInventory(ctx, connect.NewRequest(&nexusv1.GetNodeInventoryRequest{})); connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("get = %v", err)
	}
}

// With an API key and an IP allowlist configured, the two reads pass without a key from outside
// the allowlist; Report is a Cortex Worker service-key RPC (exempt from APIKeys per R3-NW-05,
// still gated by IPWhitelist), while client/SDK RPCs remain gated by both.
func TestNodeInventoryReadsArePublic(t *testing.T) {
	ctx := context.Background()
	for name, cfg := range map[string]config.IngressConfig{
		"api key":      {APIKeys: []string{"secret"}},
		"ip allowlist": {IPWhitelist: []string{"10.0.0.0/8"}},
		"both":         {APIKeys: []string{"secret"}, IPWhitelist: []string{"10.0.0.0/8"}},
	} {
		inv := &fakeNodeInventory{}
		client := inventoryClient(t, cfg, inv, generousInventoryLimits)
		if _, err := client.ListNodeInventories(ctx, connect.NewRequest(&nexusv1.ListNodeInventoriesRequest{})); err != nil {
			t.Fatalf("%s: list without a key = %v", name, err)
		}
		if _, err := client.GetNodeInventory(ctx, connect.NewRequest(&nexusv1.GetNodeInventoryRequest{})); err != nil {
			t.Fatalf("%s: get without a key = %v", name, err)
		}
		_, err := client.ReportNodeInventory(ctx, connect.NewRequest(&nexusv1.ReportNodeInventoryRequest{}))
		if len(cfg.IPWhitelist) > 0 {
			if code := connect.CodeOf(err); code != connect.CodePermissionDenied {
				t.Fatalf("%s: report outside ip allowlist = %v, want PermissionDenied", name, err)
			}
			if inv.calls != 2 {
				t.Fatalf("%s: inventory called %d times, want only the two reads", name, inv.calls)
			}
		} else {
			if err != nil || inv.calls != 3 {
				t.Fatalf("%s: worker ReportNodeInventory should bypass api_keys (R3-NW-05), got err=%v calls=%d", name, err, inv.calls)
			}
		}
		// Client/SDK RPCs keep their API key and IP allowlist protection.
		if _, err := client.GetTaskStatus(ctx, connect.NewRequest(&nexusv1.GetTaskStatusRequest{TaskId: "t"})); err == nil {
			t.Fatalf("%s: GetTaskStatus passed without a key", name)
		}
	}
	inv := &fakeNodeInventory{}
	client := inventoryClient(t, config.IngressConfig{APIKeys: []string{"secret"}}, inv, generousInventoryLimits)
	req := connect.NewRequest(&nexusv1.ReportNodeInventoryRequest{})
	req.Header().Set(middleware.HeaderAPIKey, "secret")
	if _, err := client.ReportNodeInventory(ctx, req); err != nil || inv.calls != 1 {
		t.Fatalf("report with the key = %v, calls %d", err, inv.calls)
	}
}

func TestNodeInventoryRateLimits(t *testing.T) {
	ctx := context.Background()
	limits := NodeInventoryLimits{
		Report:     config.RateLimitConfig{PerSecond: 1, Burst: 2},
		Read:       config.RateLimitConfig{PerSecond: 1, Burst: 3},
		ReadGlobal: config.RateLimitConfig{PerSecond: 1, Burst: 1000},
	}
	inv := &fakeNodeInventory{}
	client := inventoryClient(t, config.IngressConfig{}, inv, limits)
	for i := range 3 {
		_, err := client.ReportNodeInventory(ctx, connect.NewRequest(&nexusv1.ReportNodeInventoryRequest{}))
		if i < 2 && err != nil {
			t.Fatalf("report %d = %v", i, err)
		}
		if i == 2 && (connect.CodeOf(err) != connect.CodeResourceExhausted || !strings.Contains(err.Error(), "NEXUS_INVENTORY_RATE_LIMITED")) {
			t.Fatalf("report over the rate = %v", err)
		}
	}
	if inv.calls != 2 {
		t.Fatalf("inventory reached %d times, want 2", inv.calls)
	}
	for i := range 4 {
		_, err := client.GetNodeInventory(ctx, connect.NewRequest(&nexusv1.GetNodeInventoryRequest{}))
		if i < 3 && err != nil {
			t.Fatalf("read %d = %v", i, err)
		}
		if i == 3 && (connect.CodeOf(err) != connect.CodeResourceExhausted || !strings.Contains(err.Error(), "NEXUS_INVENTORY_READ_RATE_LIMITED")) {
			t.Fatalf("read over the rate = %v", err)
		}
	}

	// The global read limit holds however the reads are spread over source addresses.
	api := &nodeInventoryAPI{
		inv:        &fakeNodeInventory{},
		report:     newAddressLimiter(1000, 1000, time.Now),
		read:       newAddressLimiter(1000, 1000, time.Now),
		readGlobal: newAddressLimiter(1, 2, time.Now),
	}
	s := newService(&fakeHandler{}, AuthParams{}, withNodeInventory(api))
	allowed := 0
	for i := range 5 {
		if s.allowNodeInventoryRead("192.0.2."+string(rune('1'+i))+":443") == nil {
			allowed++
		}
	}
	if allowed != 2 {
		t.Fatalf("reads allowed from five addresses = %d, want the global burst 2", allowed)
	}
}
