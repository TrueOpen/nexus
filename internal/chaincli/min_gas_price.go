package chaincli

import (
	"context"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"

	nodev1beta1 "cosmossdk.io/api/cosmos/base/node/v1beta1"
)

// ChainGasPricer is a chain client that knows the chain's minimum gas price: the node's
// minimum-gas-prices (cosmos.base.node.v1beta1.Service/Config). Every transaction of this
// Builder pays its gas × max(chain.gas_price, that price) (I3 item 2: V1 transactions paid a
// fixed fee on a chain whose price is 0). known is false while the price has never been read.
type ChainGasPricer interface {
	ChainGasPrice(ctx context.Context, denom string) (price *big.Rat, known bool)
}

var _ ChainGasPricer = (*client)(nil)

// How often the node's minimum-gas-prices is read again, how soon after a failed read, and how
// long one read may take (it runs under the submitter's sequence lock). The price is the node's
// own setting (app.toml): it changes on a node restart, not from block to block.
const (
	minGasPriceTTL     = time.Minute
	minGasPriceRetry   = 10 * time.Second
	minGasPriceTimeout = time.Second
)

type nodeConfigClient interface {
	Config(context.Context, *connect.Request[nodev1beta1.ConfigRequest]) (*connect.Response[nodev1beta1.ConfigResponse], error)
}

type cosmosNodeConfigClient struct {
	config *connect.Client[nodev1beta1.ConfigRequest, nodev1beta1.ConfigResponse]
}

func (c *cosmosNodeConfigClient) Config(ctx context.Context, req *connect.Request[nodev1beta1.ConfigRequest]) (*connect.Response[nodev1beta1.ConfigResponse], error) {
	return c.config.CallUnary(ctx, req)
}

func newCosmosNodeConfigClient(httpClient *http.Client, baseURL string, options ...connect.ClientOption) nodeConfigClient {
	return &cosmosNodeConfigClient{config: connect.NewClient[nodev1beta1.ConfigRequest, nodev1beta1.ConfigResponse](
		httpClient, strings.TrimRight(baseURL, "/")+"/cosmos.base.node.v1beta1.Service/Config", options...,
	)}
}

// minGasPriceCache keeps the last minimum-gas-prices read from the node.
type minGasPriceCache struct {
	mu      sync.Mutex
	prices  map[string]*big.Rat
	readAt  time.Time
	triedAt time.Time
	known   bool
}

// MinGasPrices returns the node's minimum-gas-prices, e.g. "0.005uusdc"; empty when it sets none.
func (c *client) MinGasPrices(ctx context.Context) (string, error) {
	if c.nodeConfig == nil {
		return "", fmt.Errorf("query node config: gRPC client is not configured")
	}
	resp, err := c.nodeConfig.Config(ctx, connect.NewRequest(&nodev1beta1.ConfigRequest{}))
	if err != nil {
		return "", fmt.Errorf("query node config: %s", redactSensitiveText(err.Error()))
	}
	return resp.Msg.GetMinimumGasPrice(), nil
}

// ChainGasPrice implements ChainGasPricer: the node's minimum gas price in denom, read at most
// once a minute (every 10 s while reads fail); the last price read while the node cannot answer.
func (c *client) ChainGasPrice(ctx context.Context, denom string) (*big.Rat, bool) {
	cache := &c.gasPrice
	cache.mu.Lock()
	defer cache.mu.Unlock()
	now := time.Now()
	stale := !cache.known || now.Sub(cache.readAt) >= minGasPriceTTL
	if stale && now.Sub(cache.triedAt) >= minGasPriceRetry {
		cache.triedAt = now
		readCtx, cancel := context.WithTimeout(ctx, minGasPriceTimeout)
		raw, err := c.MinGasPrices(readCtx)
		cancel()
		if err == nil {
			if prices, perr := ParseMinGasPrices(raw); perr == nil {
				cache.prices, cache.readAt, cache.known = prices, now, true
			} else if c.log != nil {
				c.log.Warn("node minimum-gas-prices does not parse; keeping the last price", "value", raw, "err", perr)
			}
		} else if c.log != nil {
			c.log.Warn("node minimum-gas-prices unavailable; keeping the last price", "known", cache.known, "err", err)
		}
	}
	if !cache.known {
		return nil, false
	}
	if price, ok := cache.prices[denom]; ok {
		return new(big.Rat).Set(price), true
	}
	return new(big.Rat), true
}

// ParseMinGasPrices parses a minimum-gas-prices string ("0.005uusdc,0.1stake", "" for none) into
// a price per denom. A zero price is kept as zero.
func ParseMinGasPrices(raw string) (map[string]*big.Rat, error) {
	prices := map[string]*big.Rat{}
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		split := strings.IndexFunc(part, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
		if split <= 0 || !plainDecimal(part[:split]) {
			return nil, fmt.Errorf("minimum gas price %q is not a plain decimal amount and a denom", part)
		}
		price, ok := new(big.Rat).SetString(part[:split])
		if !ok {
			return nil, fmt.Errorf("minimum gas price %q is not a plain decimal amount and a denom", part)
		}
		prices[part[split:]] = price
	}
	return prices, nil
}

func plainDecimal(s string) bool {
	dot := false
	for i, r := range s {
		switch {
		case r >= '0' && r <= '9':
		case r == '.' && !dot && i > 0 && i < len(s)-1:
			dot = true
		default:
			return false
		}
	}
	return s != ""
}
