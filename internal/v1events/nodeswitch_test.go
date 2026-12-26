package v1events

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/nodeswitch"
)

// Two nodes of one chain, the first of which stands still while the chain goes on. The bus reads
// through the switch: every event of every block is delivered once and in order across the change
// to the second node and the change back.
func TestBusDeliversEveryBlockOnceAcrossChainNodeChanges(t *testing.T) {
	const last = 160
	nodes := [2]*fakeChain{newFakeChain(), newFakeChain()}
	var urls [2]string
	for i, c := range nodes {
		for h := uint64(1); h <= last; h++ {
			c.blocks[h] = fakeBlock{
				txs:      []fakeTx{{events: []cometEvent{sdkTypedEvent(t, concluded(byte(h), h*10))}}},
				finalize: []cometEvent{sdkTypedEvent(t, concluded(byte(h), h*10+1))},
			}
		}
		c.tip = 10
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/abci_info":
				c.mu.Lock()
				defer c.mu.Unlock()
				fmt.Fprintf(w, `{"result":{"response":{"last_block_height":"%d"}}}`, c.tip+1)
			case "/status":
				c.mu.Lock()
				defer c.mu.Unlock()
				fmt.Fprintf(w, `{"result":{"node_info":{"network":%q,"other":{"tx_index":"on"}},"sync_info":{"latest_block_height":"%d"}}}`, c.chainID, c.tip+1)
			default:
				c.ServeHTTP(w, r)
			}
		}))
		defer srv.Close()
		urls[i] = srv.URL
	}
	var changes atomic.Int32
	tr := http.DefaultTransport
	s, err := nodeswitch.New(nodeswitch.Config{ChainID: testChainID, MaxLag: 8, Interval: 10 * time.Millisecond, ReturnAfter: 50 * time.Millisecond,
		Logger: quietLog(), OnChange: func(int, int) { changes.Add(1) },
		Nodes: []nodeswitch.Node{{RPC: urls[0], GRPC: urls[0] + "/grpc", RPCTransport: tr, GRPCTransport: tr}, {RPC: urls[1], GRPC: urls[1] + "/grpc", RPCTransport: tr, GRPCTransport: tr}}})
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = s.Run(ctx) }()

	b, err := New(quietLog(), kv.NewMemStore(), Config{RPCURL: urls[0], ChainID: testChainID, PollInterval: 2 * time.Millisecond, MaxBlocksPerPage: 3, FetchConcurrency: 2, InitialLookbackBlocks: 1000,
		HTTPClient: &http.Client{Transport: s, Timeout: 5 * time.Second}})
	must(t, err)
	var got seen
	must(t, b.Register("task.v1.EventTaskAuditConcluded", func(_ context.Context, ev Event) ([]kv.WriteOp, error) {
		got.add(fmt.Sprintf("%d@%d", ev.Msg.(*taskv1.EventTaskAuditConcluded).GetSettledUnits(), ev.Position.Height))
		return nil, nil
	}))
	must(t, b.Start(ctx))
	set := func(i int, tip uint64) { nodes[i].mu.Lock(); nodes[i].tip = tip; nodes[i].mu.Unlock() }
	for h := uint64(11); h <= last; h++ {
		set(1, h)
		if h <= 40 || h > 110 { // the first node stands still from 40 to 110
			set(0, h)
		}
		time.Sleep(4 * time.Millisecond)
	}
	waitFor(t, "every block", func() bool { return b.Stats().CursorHeight == last })
	waitFor(t, "both changes", func() bool { return changes.Load() == 2 })
	must(t, b.Stop(context.Background()))

	first := uint64(1)
	var want []string
	for h := first; h <= last; h++ {
		want = append(want, fmt.Sprintf("%d@%d", h*10, h), fmt.Sprintf("%d@%d", h*10+1, h))
	}
	if g := got.list(); !reflect.DeepEqual(g, want) {
		t.Fatalf("delivered %d events, want %d\n got %v", len(g), len(want), g)
	}
}
