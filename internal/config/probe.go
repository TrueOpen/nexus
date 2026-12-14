package config

import "fmt"

// ProbeConfig switches the V1 probe orders (C5) of this Task Builder: the
// constant-cadence probe commitment roots, probe generation and issuing, the
// reveal of abnormal probes, batch declarations and refusal reports. It is
// off by default; while off nothing of internal/probe runs and the Builder
// behaves exactly as without it.
type ProbeConfig struct {
	Enabled bool `yaml:"enabled"`
	// RootCadenceBlocks is the cadence of the probe roots; the chain's
	// probe_root_cadence_blocks (at most 5) bounds it. 0 follows the chain.
	RootCadenceBlocks uint64 `yaml:"root_cadence_blocks"`
}

// Validate checks the probe settings.
func (c ProbeConfig) Validate() error {
	if c.RootCadenceBlocks > 5 {
		return fmt.Errorf("probe.root_cadence_blocks %d must not exceed 5", c.RootCadenceBlocks)
	}
	return nil
}
