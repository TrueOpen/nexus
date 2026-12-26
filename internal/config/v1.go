package config

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// V1Config is the V1 off-chain wiring (dev/V1_OFFCHAIN_WIRING_PLAN.md). The event bus is shared;
// each work package owns its own section type in its own file (config/v1_<name>.go) so packages
// do not edit this one:
//
//	v1.events    V1EventsConfig    (this file; package internal/v1events)
//	v1.receipts  V1ReceiptsConfig  (config/v1_receipts.go; package A)
//	v1.ops_force V1OpsForceConfig  (config/v1_receipts.go; package A)
//	v1.material  V1MaterialConfig  (config/v1_material.go; package B)
//
// Package D uses the existing probe section.
type V1Config struct {
	Events   V1EventsConfig   `yaml:"events"`
	Receipts V1ReceiptsConfig `yaml:"receipts"`
	OpsForce V1OpsForceConfig `yaml:"ops_force"`
	Material V1MaterialConfig `yaml:"material"`
}

// V1EventsConfig configures the V1 event bus (internal/v1events). Off by default: with it off no
// goroutine starts and no CometBFT endpoint is read.
type V1EventsConfig struct {
	// Enabled starts the bus when at least one handler is registered. Needs chain.comet_rpc.
	Enabled bool `yaml:"enabled"`
	// PollInterval is how often the tip is read once the bus caught up (0: 500ms).
	PollInterval time.Duration `yaml:"poll_interval"`
	// MaxBlocksPerPage bounds the blocks read and committed per step (0: 200; at most 1000).
	MaxBlocksPerPage uint64 `yaml:"max_blocks_per_page"`
	// FetchConcurrency is how many blocks of a page are read at once (0: 8; at most 64).
	FetchConcurrency int `yaml:"fetch_concurrency"`
	// InitialLookbackBlocks is how far below the tip the first start on a chain begins (0: 300).
	InitialLookbackBlocks uint64 `yaml:"initial_lookback_blocks"`
	// LagWarnBlocks logs a warning while the bus is more than this many blocks behind (0: 20).
	LagWarnBlocks uint64 `yaml:"lag_warn_blocks"`
}

// Validate checks the V1 section against the chain section.
func (c V1Config) Validate(chain ChainConfig) error {
	if err := c.Events.Validate(chain); err != nil {
		return err
	}
	if err := c.Receipts.Validate(); err != nil {
		return err
	}
	if err := c.Material.Validate(chain.ChainID); err != nil {
		return err
	}
	return c.OpsForce.Validate()
}

// Validate checks v1.events and chain.comet_rpc.
func (c V1EventsConfig) Validate(chain ChainConfig) error {
	if rpc := strings.TrimSpace(chain.CometRPC); rpc != "" {
		u, err := url.Parse(rpc)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("chain.comet_rpc %q must be an http(s) URL", chain.CometRPC)
		}
	}
	if err := chain.ValidateBackups(); err != nil {
		return err
	}
	switch {
	case c.Enabled && strings.TrimSpace(chain.CometRPC) == "":
		return fmt.Errorf("v1.events.enabled needs chain.comet_rpc")
	case c.PollInterval < 0:
		return fmt.Errorf("v1.events.poll_interval must not be negative")
	case c.PollInterval != 0 && (c.PollInterval < 50*time.Millisecond || c.PollInterval > 30*time.Second):
		return fmt.Errorf("v1.events.poll_interval %s must be between 50ms and 30s (0 takes 500ms)", c.PollInterval)
	case c.MaxBlocksPerPage > 1000:
		return fmt.Errorf("v1.events.max_blocks_per_page must not exceed 1000")
	case c.FetchConcurrency < 0 || c.FetchConcurrency > 64:
		return fmt.Errorf("v1.events.fetch_concurrency must be between 0 and 64")
	}
	return nil
}
