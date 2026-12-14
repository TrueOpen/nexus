package v1events

import (
	"context"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestLiveChainTypedEventsDecode reads a real chain (V1EVENTS_LIVE_RPC, e.g.
// http://127.0.0.1:26657) and decodes every typed event of the last
// V1EVENTS_LIVE_BLOCKS blocks (default 2000) whose type is an event message
// of the nexus mirror. It checks the attribute format the decoder assumes
// against what the chain's SDK really emits. Skipped without the variable.
func TestLiveChainTypedEventsDecode(t *testing.T) {
	rpc := os.Getenv("V1EVENTS_LIVE_RPC")
	if rpc == "" {
		t.Skip("V1EVENTS_LIVE_RPC not set")
	}
	n, _ := strconv.ParseUint(os.Getenv("V1EVENTS_LIVE_BLOCKS"), 10, 64)
	if n == 0 {
		n = 2000
	}
	r := &cometReader{rpcURL: strings.TrimRight(rpc, "/"), http: &http.Client{Timeout: 10 * time.Second}, concurrency: 8}
	ctx := context.Background()
	tip, chainID, err := r.status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	start := uint64(1)
	tip-- // the latest height's results may not be stored yet
	if tip > n {
		start = tip - n + 1
	}
	blocks, err := r.readBlocks(ctx, start, tip)
	if err != nil {
		t.Fatalf("read %d..%d: %v", start, tip, err)
	}
	decoded, failed := map[string]int{}, map[string]string{}
	for _, events := range blocks {
		for _, re := range events {
			mt, name, err := lookupEventType(re.typ)
			if err != nil {
				continue
			}
			if _, _, err := decodeTyped(mt, re.attributes); err != nil {
				failed[name] = err.Error()
				continue
			}
			decoded[name]++
		}
	}
	names := make([]string, 0, len(decoded))
	for k := range decoded {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		t.Logf("decoded %-55s %d", k, decoded[k])
	}
	t.Logf("chain %s blocks %d..%d: %d typed event types decoded, %d failed", chainID, start, tip, len(decoded), len(failed))
	for k, v := range failed {
		t.Errorf("decode %s: %s", k, v)
	}
	if len(decoded) == 0 {
		t.Log("no typed event of the mirror in this range")
	}
}
