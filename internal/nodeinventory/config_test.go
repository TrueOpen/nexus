package nodeinventory

import (
	"testing"

	"github.com/TrueOpen/nexus/internal/config"
)

// The configuration cap and the service's own cap are one bound.
func TestConfigValidityCapMatches(t *testing.T) {
	if config.MaxNodeInventoryValidityBlocks != MaxValidityBlocksLimit {
		t.Fatalf("config cap %d, service cap %d", config.MaxNodeInventoryValidityBlocks, MaxValidityBlocksLimit)
	}
	cfg := testConfig()
	cfg.MaxValidityBlocks = MaxValidityBlocksLimit + 1
	if err := cfg.validate(); err == nil {
		t.Fatal("validity above the cap accepted")
	}
}
