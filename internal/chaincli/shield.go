package chaincli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	shieldv1 "github.com/TrueOpen/nexus/gen/trueopen/shield/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/shield/v1/shieldv1connect"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/task/v1/taskv1connect"
	"github.com/TrueOpen/nexus/internal/config"
)

const (
	TypeURLMsgCreateShieldedSession  = "/shield.v1.MsgCreateShieldedSession"
	TypeURLMsgDepositShieldedSession = "/shield.v1.MsgDepositShieldedSession"
	TypeURLMsgMergeSplitShield       = "/shield.v1.MsgMergeSplitShield"
	TypeURLMsgWithdrawShield         = "/shield.v1.MsgWithdrawShield"
)

// ShieldBatchMsg pairs one shielded pool relay message with its canonical Cosmos Any type URL.
type ShieldBatchMsg struct {
	Kind    string
	TypeURL string
	Msg     proto.Message
}

// BuildShieldMsgTx packs and signs a single shielded pool relay message using the Builder's account key.
func BuildShieldMsgTx(s TxSigner, p TxParams, typeURL string, msg proto.Message) ([]byte, error) {
	anyMsg, err := PackAny(typeURL, msg)
	if err != nil {
		return nil, err
	}
	return BuildSignedTx(s, p, anyMsg)
}

// BuildShieldBatchTx packs and signs one or more shielded pool relay messages into a single
// Cosmos SIGN_MODE_DIRECT transaction consuming a single account sequence.
func BuildShieldBatchTx(s TxSigner, p TxParams, msgs []ShieldBatchMsg) ([]byte, error) {
	if len(msgs) == 0 {
		return nil, errors.New("txbuild: empty shield batch")
	}
	packed := make([]*anypb.Any, len(msgs))
	for i, m := range msgs {
		anyMsg, err := PackAny(m.TypeURL, m.Msg)
		if err != nil {
			return nil, fmt.Errorf("txbuild: shield batch msg[%d] (%s): %w", i, m.Kind, err)
		}
		packed[i] = anyMsg
	}
	return BuildSignedTx(s, p, packed...)
}

// ShieldQueryClient queries x/shield and x/task isolated-session read-only state over the Node's gRPC endpoint.
type ShieldQueryClient struct {
	q         shieldv1connect.QueryClient
	taskQ     taskv1connect.QueryClient
	closeIdle func()
}

// NewShieldQueryClient creates a lazy gRPC query client for shield.v1.Query and task.v1.Query.
func NewShieldQueryClient(grpcAddr string) *ShieldQueryClient {
	return NewConfiguredShieldQueryClient(config.ChainConfig{GRPCAddr: grpcAddr})
}

// NewConfiguredShieldQueryClient queries the node of cfg, with chain.backups the one in use.
func NewConfiguredShieldQueryClient(cfg config.ChainConfig) *ShieldQueryClient {
	base := grpcBaseURL(cfg.GRPCAddr)
	tr := nodeTransport(cfg, base)
	httpClient := &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
	}
	var closeIdle func()
	if c, ok := tr.(interface{ CloseIdleConnections() }); ok {
		closeIdle = c.CloseIdleConnections
	}
	return &ShieldQueryClient{
		q:         shieldv1connect.NewQueryClient(httpClient, base, connect.WithGRPC()),
		taskQ:     taskv1connect.NewQueryClient(httpClient, base, connect.WithGRPC()),
		closeIdle: closeIdle,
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

func (c *ShieldQueryClient) QueryIsolatedSessionParams(ctx context.Context) (*taskv1.IsolatedSessionParamsV1, error) {
	if c.taskQ == nil {
		return nil, errors.New("task query client is not configured")
	}
	resp, err := c.taskQ.Params(ctx, connect.NewRequest(&taskv1.QueryTaskParamsRequest{}))
	if err != nil {
		return nil, err
	}
	iso := resp.Msg.GetParams().GetIsolatedSession()
	if iso == nil {
		return nil, errors.New("task isolated_session params unavailable")
	}
	return iso, nil
}

func (c *ShieldQueryClient) QueryShieldedSessionRefundBinding(ctx context.Context, sessionID []byte) ([]byte, error) {
	if c.taskQ == nil {
		return nil, errors.New("task query client is not configured")
	}
	resp, err := c.taskQ.Session(ctx, connect.NewRequest(&taskv1.QuerySessionRequest{SessionId: sessionID}))
	if err != nil {
		return nil, err
	}
	sess := resp.Msg.GetSession()
	if sess == nil {
		return nil, errors.New("session not found")
	}
	if sess.GetStatus() == taskv1.SessionStatus_SESSION_STATUS_CLOSED {
		return nil, errors.New("session is closed")
	}
	if sess.GetFunder().GetKind() != taskv1.SessionFunderKindV1_SESSION_FUNDER_KIND_V1_SHIELD_POOL {
		return nil, errors.New("session is not funded by shielded pool")
	}
	target := sess.GetRefundTarget()
	if target == nil || target.GetKind() != taskv1.SessionRefundKindV1_SESSION_REFUND_KIND_V1_SHIELD_NOTE {
		return nil, errors.New("session does not carry a shielded refund target")
	}
	return target.GetNoteCommitment(), nil
}
