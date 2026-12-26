package chaincli

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"connectrpc.com/connect"
	cmtv1beta1 "cosmossdk.io/api/cosmos/base/tendermint/v1beta1"

	"github.com/TrueOpen/nexus/gen/trueopen/task/v1/taskv1connect"
	"github.com/TrueOpen/nexus/internal/config"
)

// NewTaskQueryClient is a task.v1.Query client on the configured node gRPC
// endpoint, for callers that need queries the Client interface does not carry
// (the V1 audit material views of C4).
func NewTaskQueryClient(cfg config.ChainConfig) taskv1connect.QueryClient {
	base := grpcBaseURL(cfg.GRPCAddr)
	httpClient := &http.Client{Transport: nodeTransport(cfg, base), Timeout: 15 * time.Second}
	return taskv1connect.NewQueryClient(httpClient, base, connect.WithGRPC())
}

// NodeSync reads a node's latest height and whether it is still catching up
// (C4 heartbeat chain-lag gate: the local node is compared with the network).
type NodeSync struct {
	latest latestBlockClient
	info   cometInfoClient
}

// NewNodeSync reads the node at grpcAddr (same address rules as
// chain.grpc_addr) with a short per-call timeout.
func NewNodeSync(grpcAddr string, timeout time.Duration) *NodeSync {
	return NewConfiguredNodeSync(config.ChainConfig{GRPCAddr: grpcAddr}, timeout)
}

// NewConfiguredNodeSync reads the node of cfg, with chain.backups the one in use.
func NewConfiguredNodeSync(cfg config.ChainConfig, timeout time.Duration) *NodeSync {
	base := grpcBaseURL(cfg.GRPCAddr)
	httpClient := &http.Client{Transport: nodeTransport(cfg, base), Timeout: timeout}
	return &NodeSync{latest: newCosmosLatestBlockClient(httpClient, base, connect.WithGRPC()),
		info: newCosmosCometInfoClient(httpClient, base, connect.WithGRPC())}
}

// Height is the node's latest block height.
func (n *NodeSync) Height(ctx context.Context) (uint64, error) {
	resp, err := n.latest.GetLatestBlock(ctx, connect.NewRequest(&cmtv1beta1.GetLatestBlockRequest{}))
	if err != nil {
		return 0, fmt.Errorf("latest block: %s", redactSensitiveText(err.Error()))
	}
	h := resp.Msg.GetBlock().GetHeader().GetHeight()
	if h <= 0 {
		return 0, fmt.Errorf("latest block: invalid header")
	}
	return uint64(h), nil
}

// Syncing reports whether the node is still catching up.
func (n *NodeSync) Syncing(ctx context.Context) (bool, error) {
	resp, err := n.info.GetSyncing(ctx, connect.NewRequest(&cmtv1beta1.GetSyncingRequest{}))
	if err != nil {
		return false, fmt.Errorf("syncing: %s", redactSensitiveText(err.Error()))
	}
	return resp.Msg.GetSyncing(), nil
}
