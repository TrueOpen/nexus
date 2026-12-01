package config

import (
	"fmt"
	"time"
)

// NodeInventoryConfig configures the node inventory reports: Cortex nodes report their GPUs
// signed by their service key (IngressAPI.ReportNodeInventory), and anyone reads the stored
// reports (ListNodeInventories, GetNodeInventory). The reports are display data only.
type NodeInventoryConfig struct {
	// Enabled serves the three RPCs (default true); disabled, they answer Unimplemented.
	Enabled bool `yaml:"enabled"`
	// MaxValidityBlocks bounds expiry_height - issued_height of an accepted report; at most
	// MaxNodeInventoryValidityBlocks.
	MaxValidityBlocks uint64 `yaml:"max_validity_blocks"`
	// MinReportInterval is the least time between two new reports accepted from one operator.
	MinReportInterval time.Duration `yaml:"min_report_interval"`
	// ReportRate limits ReportNodeInventory per source address, before any chain read.
	ReportRate RateLimitConfig `yaml:"report_rate"`
	// ReadRate limits the two public reads per source address; ReadGlobalRate limits them over
	// all sources together.
	ReadRate       RateLimitConfig `yaml:"read_rate"`
	ReadGlobalRate RateLimitConfig `yaml:"read_global_rate"`
	// KeyStatusTTL is how long a service key binding read for key_status is reused.
	KeyStatusTTL time.Duration `yaml:"key_status_ttl"`
	// MaxChainQueriesPerRead bounds the binding reads one List or Get makes; entries beyond it
	// answer key_status UNSPECIFIED.
	MaxChainQueriesPerRead int `yaml:"max_chain_queries_per_read"`
	// Retention is how long after it was received an expired report is kept. Reports of
	// operators no longer registered are deleted by the same hourly pass.
	Retention time.Duration `yaml:"retention"`
}

// RateLimitConfig is a token bucket: PerSecond tokens a second, up to Burst.
type RateLimitConfig struct {
	PerSecond uint32 `yaml:"per_second"`
	Burst     uint32 `yaml:"burst"`
}

// MaxNodeInventoryValidityBlocks is the widest report validity window that can be configured.
const MaxNodeInventoryValidityBlocks = 14400

// Upper bounds that catch unit mistakes.
const (
	maxNodeInventoryReportInterval = 24 * time.Hour
	maxNodeInventoryRate           = 100_000
	maxNodeInventoryKeyStatusTTL   = 10 * time.Minute
	maxNodeInventoryChainQueries   = 500
	minNodeInventoryRetention      = time.Hour
	maxNodeInventoryRetention      = 90 * 24 * time.Hour
)

func defaultNodeInventory() NodeInventoryConfig {
	return NodeInventoryConfig{
		Enabled:                true,
		MaxValidityBlocks:      1800,
		MinReportInterval:      time.Minute,
		ReportRate:             RateLimitConfig{PerSecond: 1, Burst: 10},
		ReadRate:               RateLimitConfig{PerSecond: 5, Burst: 20},
		ReadGlobalRate:         RateLimitConfig{PerSecond: 50, Burst: 100},
		KeyStatusTTL:           30 * time.Second,
		MaxChainQueriesPerRead: 50,
		Retention:              7 * 24 * time.Hour,
	}
}

// Validate checks a configuration that serves the RPCs.
func (c NodeInventoryConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	switch {
	case c.MaxValidityBlocks == 0 || c.MaxValidityBlocks > MaxNodeInventoryValidityBlocks:
		return fmt.Errorf("node_inventory.max_validity_blocks must be between 1 and %d", MaxNodeInventoryValidityBlocks)
	case c.MinReportInterval < time.Second || c.MinReportInterval > maxNodeInventoryReportInterval:
		return fmt.Errorf("node_inventory.min_report_interval must be between 1s and %s", maxNodeInventoryReportInterval)
	case c.KeyStatusTTL < time.Second || c.KeyStatusTTL > maxNodeInventoryKeyStatusTTL:
		return fmt.Errorf("node_inventory.key_status_ttl must be between 1s and %s", maxNodeInventoryKeyStatusTTL)
	case c.MaxChainQueriesPerRead <= 0 || c.MaxChainQueriesPerRead > maxNodeInventoryChainQueries:
		return fmt.Errorf("node_inventory.max_chain_queries_per_read must be between 1 and %d", maxNodeInventoryChainQueries)
	case c.Retention < minNodeInventoryRetention || c.Retention > maxNodeInventoryRetention:
		return fmt.Errorf("node_inventory.retention must be between %s and %s", minNodeInventoryRetention, maxNodeInventoryRetention)
	}
	for name, rate := range map[string]RateLimitConfig{
		"report_rate": c.ReportRate, "read_rate": c.ReadRate, "read_global_rate": c.ReadGlobalRate,
	} {
		if rate.PerSecond == 0 || rate.PerSecond > maxNodeInventoryRate || rate.Burst == 0 || rate.Burst > maxNodeInventoryRate {
			return fmt.Errorf("node_inventory.%s per_second and burst must be between 1 and %d", name, maxNodeInventoryRate)
		}
	}
	return nil
}

func applyNodeInventoryEnv(c *NodeInventoryConfig) {
	c.Enabled = envBool("NEXUS_NODE_INVENTORY_ENABLED", c.Enabled)
	c.MaxValidityBlocks = envUint64("NEXUS_NODE_INVENTORY_MAX_VALIDITY_BLOCKS", c.MaxValidityBlocks)
	c.MinReportInterval = envDuration("NEXUS_NODE_INVENTORY_MIN_REPORT_INTERVAL", c.MinReportInterval)
}
