package app

import (
	"context"
	"log/slog"
	"testing"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

type nodeInventoryTestChain struct{}

func (nodeInventoryTestChain) LatestHeight(context.Context) (uint64, error) { return 1, nil }

func (nodeInventoryTestChain) QueryCortexNode(context.Context, string) (chaincli.CortexNodeState, error) {
	return chaincli.CortexNodeState{}, chaincli.ErrNotFound
}

func (nodeInventoryTestChain) QueryCurrentServiceKey(context.Context, string, string) (chaincli.ServiceKeyState, error) {
	return chaincli.ServiceKeyState{}, chaincli.ErrNotFound
}

// The node inventory is served only when enabled, its configuration is validated, and it works
// without direct dispatch (no handraise registry).
func TestNewNodeInventory(t *testing.T) {
	chain := nodeInventoryTestChain{}
	deps := nodeInventoryDeps{
		ChainID: "trueopen-localnet-1", AddressPrefix: "trueopen", Height: chain, Chain: chain,
		Keys: servicekey.NewCache(chain, 0), Store: kv.NewMemStore(), Log: slog.New(slog.DiscardHandler),
	}
	enabled := config.Load().NodeInventory
	inv, err := newNodeInventory(enabled, deps)
	if err != nil || inv == nil {
		t.Fatalf("enabled node inventory = %v, %v", inv, err)
	}
	got, err := inv.List(context.Background(), 0, "", false)
	if err != nil || len(got.GetEntries()) != 0 {
		t.Fatalf("empty list = %v, %v", got, err)
	}
	disabled := enabled
	disabled.Enabled = false
	if inv, err := newNodeInventory(disabled, deps); inv != nil || err != nil {
		t.Fatalf("disabled node inventory = %v, %v", inv, err)
	}
	invalid := enabled
	invalid.MaxValidityBlocks = config.MaxNodeInventoryValidityBlocks + 1
	if _, err := newNodeInventory(invalid, deps); err == nil {
		t.Fatal("a validity window above the cap was accepted")
	}
	limits := nodeInventoryLimits(enabled)
	if limits.Report != enabled.ReportRate || limits.Read != enabled.ReadRate || limits.ReadGlobal != enabled.ReadGlobalRate {
		t.Fatalf("limits = %+v", limits)
	}
}
