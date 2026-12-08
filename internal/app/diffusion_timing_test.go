package app

import (
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/lorastore"
)

// ingress.diffusion_timeout reaches the checker with its defaults: work_factor 0 is 1 (the
// registered time), a set factor is passed as it is.
func TestDiffusionTimingWorkFactor(t *testing.T) {
	var cfg config.Config
	cfg.Ingress.DiffusionTimeout.BlockInterval = 800 * time.Millisecond
	if got := diffusionTiming(cfg); got.WorkFactor != 1 || got.Allowance != config.DefaultDiffusionTimeoutAllowance {
		t.Fatalf("defaults: %+v", got)
	}
	cfg.Ingress.DiffusionTimeout.WorkFactor = 3
	cfg.Ingress.DiffusionTimeout.QueueWait = 30 * time.Minute
	got := diffusionTiming(cfg)
	if got.WorkFactor != 3 || got.QueueWait != 30*time.Minute || got.BlockInterval != 800*time.Millisecond {
		t.Fatalf("set: %+v", got)
	}
	if need := got.Need(74000); need != 37*time.Minute+30*time.Minute+10*time.Second {
		t.Fatalf("Wan 720p needs %v", need)
	}
}

// With a LoRA store the timeout check counts the download of an order's LoRA files at the store's
// slowest download rate; without one it counts none.
func TestDiffusionTimingLoraDownload(t *testing.T) {
	var cfg config.Config
	if got := diffusionTiming(cfg); got.LoraRate != 0 {
		t.Fatalf("no store: %+v", got)
	}
	cfg.Diffusion.LoraStore.Dir = "/var/lib/nexus/loras"
	if got := diffusionTiming(cfg); got.LoraRate != lorastore.DefaultMinDownloadRate || got.LoraFileSlack != ingress.DefaultLoraFileSlack {
		t.Fatalf("store defaults: %+v", got)
	}
	cfg.Diffusion.LoraStore.MinDownloadBytesPerSecond = 8 << 20
	if got := diffusionTiming(cfg); got.LoraRate != 8<<20 {
		t.Fatalf("set rate: %+v", got)
	}
}
