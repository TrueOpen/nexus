package config

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestChannelPriorityIsOffByDefault(t *testing.T) {
	c := defaultDispatch()
	if c.ChannelPriority.Enabled {
		t.Fatal("channel priority must be off by default")
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte("channel_priority: {enabled: true, p0_max_share_bps: 0, p3_min_share_bps: 0}"), &c); err != nil {
		t.Fatal(err)
	}
	if !c.ChannelPriority.Enabled || c.ChannelPriority.P0MaxShare() != DefaultP0MaxShareBps || c.ChannelPriority.P3MinShare() != DefaultP3MinShareBps {
		t.Fatalf("channel priority = %+v", c.ChannelPriority)
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestChannelPriorityValidate(t *testing.T) {
	for want, edit := range map[string]func(*DispatchConfig){
		"p0_max_share_bps": func(c *DispatchConfig) { c.ChannelPriority.P0MaxShareBps = 10_001 },
		"minimum shares":   func(c *DispatchConfig) { c.ChannelPriority.P1MinShareBps = 8_000 },
		"needs max_offers": func(c *DispatchConfig) { c.ChannelPriority.Enabled, c.MaxOffersOutPerWorker = true, -1 },
	} {
		c := defaultDispatch()
		edit(&c)
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v", want, err)
		}
	}
}

func TestChannelPriorityEnv(t *testing.T) {
	t.Setenv("NEXUS_DISPATCH_CHANNEL_PRIORITY_ENABLED", "true")
	t.Setenv("NEXUS_DISPATCH_CHANNEL_PRIORITY_P0_MAX_SHARE_BPS", "7000")
	t.Setenv("NEXUS_DISPATCH_CHANNEL_PRIORITY_P1_MIN_SHARE_BPS", "100")
	t.Setenv("NEXUS_DISPATCH_CHANNEL_PRIORITY_P2_MIN_SHARE_BPS", "200")
	t.Setenv("NEXUS_DISPATCH_CHANNEL_PRIORITY_P3_MIN_SHARE_BPS", "300")
	c := defaultDispatch()
	applyDispatchEnv(&c)
	if want := (ChannelPriorityConfig{Enabled: true, P0MaxShareBps: 7000, P1MinShareBps: 100, P2MinShareBps: 200, P3MinShareBps: 300}); c.ChannelPriority != want {
		t.Fatalf("channel priority = %+v, want %+v", c.ChannelPriority, want)
	}
}
