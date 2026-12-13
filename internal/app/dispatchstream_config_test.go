package app

import (
	"testing"

	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/dispatchstream"
)

// The dispatch section's inline backlog bounds reach the stream hub, and their defaults are the
// hub's own.
func TestDispatchStreamConfigCarriesTheInlineBacklogBounds(t *testing.T) {
	if config.DefaultInlineBacklogMaxBytesPerCortex != dispatchstream.DefaultMaxPendingInlineBytes ||
		config.DefaultInlineBacklogMaxBytesTotal != dispatchstream.DefaultMaxPendingInlineBytesTotal {
		t.Fatalf("config defaults %d/%d differ from the hub's %d/%d", config.DefaultInlineBacklogMaxBytesPerCortex,
			config.DefaultInlineBacklogMaxBytesTotal, dispatchstream.DefaultMaxPendingInlineBytes, dispatchstream.DefaultMaxPendingInlineBytesTotal)
	}
	cfg := config.Load()
	got := dispatchStreamConfig(cfg, "builder")
	if got.BuilderOperator != "builder" || got.ChainID != cfg.Chain.ChainID ||
		got.MaxPendingInlineBytes != dispatchstream.DefaultMaxPendingInlineBytes || got.MaxPendingInlineBytesTotal != dispatchstream.DefaultMaxPendingInlineBytesTotal {
		t.Fatalf("default stream config = %+v", got)
	}
	cfg.Dispatch.InlineBacklogMaxBytesPerCortex, cfg.Dispatch.InlineBacklogMaxBytesTotal = 1<<20, 32<<20
	got = dispatchStreamConfig(cfg, "builder")
	if got.MaxPendingInlineBytes != 1<<20 || got.MaxPendingInlineBytesTotal != 32<<20 {
		t.Fatalf("configured stream config = %+v", got)
	}
}
