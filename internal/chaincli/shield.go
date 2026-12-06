package chaincli

import (
	"context"
	"net/http"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	shieldv1 "github.com/TrueOpen/nexus/gen/trueopen/shield/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/shield/v1/shieldv1connect"
)

const (
	TypeURLMsgCreateShieldedSession  = "/shield.v1.MsgCreateShieldedSession"
	TypeURLMsgDepositShieldedSession = "/shield.v1.MsgDepositShieldedSession"
	TypeURLMsgMergeSplitShield       = "/shield.v1.MsgMergeSplitShield"
	TypeURLMsgWithdrawShield         = "/shield.v1.MsgWithdrawShield"
)

// BuildShieldMsgTx packs and signs a single shielded pool relay message using the Builder's account key.
func BuildShieldMsgTx(s TxSigner, p TxParams, typeURL string, msg proto.Message) ([]byte, error) {
	anyMsg, err := PackAny(typeURL, msg)
	if err != nil {
		return nil, err
	}
	return BuildSignedTx(s, p, anyMsg)
}

// ShieldQueryClient queries x/shield read-only state over the Node's gRPC endpoint.
type ShieldQueryClient struct {
	q         shieldv1connect.QueryClient
	closeIdle func()
}

// NewShieldQueryClient creates a lazy gRPC query client for shield.v1.Query.
func NewShieldQueryClient(grpcAddr string) *ShieldQueryClient {
	base := grpcBaseURL(grpcAddr)
	tr := newGRPCTransport(base)
	httpClient := &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
	}
	return &ShieldQueryClient{
		q:         shieldv1connect.NewQueryClient(httpClient, base, connect.WithGRPC()),
		closeIdle: tr.CloseIdleConnections,
	}
}

// Close releases idle HTTP/2 connections held by the shield query client.
func (c *ShieldQueryClient) Close() {
	if c != nil && c.closeIdle != nil {
		c.closeIdle()
	}
}

func (c *ShieldQueryClient) QueryShieldParams(ctx context.Context) (*shieldv1.QueryShieldParamsResponse, error) {
	resp, err := c.q.Params(ctx, connect.NewRequest(&shieldv1.QueryShieldParamsRequest{}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func (c *ShieldQueryClient) QueryShieldCircuit(ctx context.Context, version uint32) (*shieldv1.QueryShieldCircuitResponse, error) {
	resp, err := c.q.Circuit(ctx, connect.NewRequest(&shieldv1.QueryShieldCircuitRequest{CircuitVersion: version}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func (c *ShieldQueryClient) QueryShieldRootHistory(ctx context.Context, root []byte) (*shieldv1.QueryShieldRootHistoryResponse, error) {
	resp, err := c.q.RootHistory(ctx, connect.NewRequest(&shieldv1.QueryShieldRootHistoryRequest{Root: root}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func (c *ShieldQueryClient) QueryShieldNullifier(ctx context.Context, nullifier []byte) (*shieldv1.QueryShieldNullifierResponse, error) {
	resp, err := c.q.Nullifier(ctx, connect.NewRequest(&shieldv1.QueryShieldNullifierRequest{Nullifier: nullifier}))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}
