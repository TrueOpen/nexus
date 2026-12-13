package chaincli

import (
	"net/http"
	"time"

	"connectrpc.com/connect"

	"github.com/TrueOpen/nexus/gen/trueopen/task/v1/taskv1connect"
	"github.com/TrueOpen/nexus/internal/config"
)

// NewTaskQueryClient is a task.v1.Query client on the configured node gRPC
// endpoint, for callers that need queries the Client interface does not carry
// (the V1 audit material views of C4).
func NewTaskQueryClient(cfg config.ChainConfig) taskv1connect.QueryClient {
	base := grpcBaseURL(cfg.GRPCAddr)
	httpClient := &http.Client{Transport: newGRPCTransport(base), Timeout: 15 * time.Second}
	return taskv1connect.NewQueryClient(httpClient, base, connect.WithGRPC())
}
