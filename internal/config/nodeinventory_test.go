package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNodeInventoryDefaultsAreValid(t *testing.T) {
	got := defaults().NodeInventory
	want := NodeInventoryConfig{
		Enabled: true, MaxValidityBlocks: 1800, MinReportInterval: time.Minute,
		ReportRate: RateLimitConfig{PerSecond: 1, Burst: 10}, ReadRate: RateLimitConfig{PerSecond: 5, Burst: 20},
		ReadGlobalRate: RateLimitConfig{PerSecond: 50, Burst: 100}, KeyStatusTTL: 30 * time.Second,
		MaxChainQueriesPerRead: 50, Retention: 7 * 24 * time.Hour,
	}
	if got != want {
		t.Fatalf("node inventory defaults = %+v", got)
	}
	if err := got.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestNodeInventoryValidate(t *testing.T) {
	for name, edit := range map[string]func(*NodeInventoryConfig){
		"zero validity":          func(c *NodeInventoryConfig) { c.MaxValidityBlocks = 0 },
		"validity above the cap": func(c *NodeInventoryConfig) { c.MaxValidityBlocks = MaxNodeInventoryValidityBlocks + 1 },
		"report interval zero":   func(c *NodeInventoryConfig) { c.MinReportInterval = 0 },
		"report interval a week": func(c *NodeInventoryConfig) { c.MinReportInterval = 7 * 24 * time.Hour },
		"zero report rate":       func(c *NodeInventoryConfig) { c.ReportRate.PerSecond = 0 },
		"zero read burst":        func(c *NodeInventoryConfig) { c.ReadRate.Burst = 0 },
		"zero global read rate":  func(c *NodeInventoryConfig) { c.ReadGlobalRate.PerSecond = 0 },
		"key status ttl zero":    func(c *NodeInventoryConfig) { c.KeyStatusTTL = 0 },
		"key status ttl an hour": func(c *NodeInventoryConfig) { c.KeyStatusTTL = time.Hour },
		"no chain queries":       func(c *NodeInventoryConfig) { c.MaxChainQueriesPerRead = 0 },
		"too many chain queries": func(c *NodeInventoryConfig) { c.MaxChainQueriesPerRead = 501 },
		"retention a minute":     func(c *NodeInventoryConfig) { c.Retention = time.Minute },
		"retention a year":       func(c *NodeInventoryConfig) { c.Retention = 365 * 24 * time.Hour },
	} {
		c := defaultNodeInventory()
		edit(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		c.Enabled = false
		if err := c.Validate(); err != nil {
			t.Errorf("%s: disabled node inventory refused: %v", name, err)
		}
	}
	c := defaultNodeInventory()
	c.MaxValidityBlocks = MaxNodeInventoryValidityBlocks
	if err := c.Validate(); err != nil {
		t.Fatalf("validity at the cap refused: %v", err)
	}
}

func TestLoadFileNodeInventory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nexus.yaml")
	body := strings.Join([]string{
		"node_inventory:",
		"  max_validity_blocks: 3600",
		"  read_rate:",
		"    per_second: 2",
		"    burst: 4",
		"  retention: 48h",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEXUS_NODE_INVENTORY_MIN_REPORT_INTERVAL", "2m")
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.NodeInventory
	if !got.Enabled || got.MaxValidityBlocks != 3600 || got.ReadRate != (RateLimitConfig{PerSecond: 2, Burst: 4}) ||
		got.Retention != 48*time.Hour || got.MinReportInterval != 2*time.Minute || got.KeyStatusTTL != 30*time.Second {
		t.Fatalf("node inventory = %+v", got)
	}

	if err := os.WriteFile(path, []byte("node_inventory:\n  max_validity_block: 10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(path); err == nil {
		t.Fatal("unknown node_inventory field accepted")
	}
}

func TestExampleNodeInventorySettings(t *testing.T) {
	cfg, err := LoadFile(filepath.Join("..", "..", "nexus.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NodeInventory != defaults().NodeInventory {
		t.Fatalf("example node_inventory = %+v, want the defaults %+v", cfg.NodeInventory, defaults().NodeInventory)
	}
}
