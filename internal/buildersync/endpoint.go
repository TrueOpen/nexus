package buildersync

import (
	"context"
	"net/http"
)

// DialBuilder resolves a Builder's NEXUS_GRPC endpoint from its current
// on-chain service descriptor and returns an HTTP client pinned to the
// descriptor's TLS key hash, with the endpoint's base URL.
func DialBuilder(ctx context.Context, chain DescriptorChain, operator string) (*http.Client, string, error) {
	endpoint, err := (&ChainPeers{chain: chain}).endpoint(ctx, operator)
	if err != nil {
		return nil, "", err
	}
	return peerHTTPClient(endpoint)
}
