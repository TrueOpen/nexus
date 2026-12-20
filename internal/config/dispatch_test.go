package config

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDispatchDefaultsAreValid(t *testing.T) {
	got := defaults().Dispatch
	if got.HandraiseHeartbeatMs != 10000 || got.HandraiseTTLMs != 30000 || got.HandraiseMinChangeIntervalMs != 500 ||
		got.HandraiseRootIntervalMs != 500 || got.AcceptTimeoutMarginMs != 500 || got.BuilderRTTAdmitMs != 300 || got.GPURejectRateThreshold != 0.5 ||
		got.GPURejectRateSuspensionBlocks != 720 || got.BuilderTimeoutRateThreshold != 0.2 ||
		len(got.AcceptTimeoutMsByRTTTier) != 3 || got.GPURejectRateMinSamples != 10 || got.HandraiseIssuedHeightToleranceBlocks != 3 ||
		got.GPUHardBlockRejectRatePPM != 500_000 || got.GPUHardBlockMinSamples != 20 || got.GPUHardBlockMinCandidates != 10 ||
		got.InlineInputMaxBytes != 0 || DefaultInlineInputMaxBytes != 0 ||
		got.InlineBacklogMaxBytesPerCortex != 4<<20 || got.InlineBacklogMaxBytesTotal != 256<<20 ||
		got.RecordGasBase != 200_000 || got.RecordGasPerEntry != 150_000 || got.RecordGasPerByte != 270 || got.AnswerGasBase != 300_000 || got.AnswerGasPerByte != 30 ||
		got.EnableNonblockingSticky || got.EnablePrefixAffinity || got.QuotaEstimate.Enabled {
		t.Fatalf("dispatch defaults = %+v", got)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("default dispatch config invalid: %v", err)
	}
}

// A config built without the inline backlog bounds (0) is valid and takes the defaults.
func TestDispatchInlineBacklogZeroTakesTheDefaults(t *testing.T) {
	c := defaultDispatch()
	c.InlineInputMaxBytes = RecommendedInlineInputMaxBytes
	c.InlineBacklogMaxBytesPerCortex, c.InlineBacklogMaxBytesTotal = 0, 0
	if err := c.Validate(); err != nil {
		t.Fatalf("zero inline backlog bounds rejected: %v", err)
	}
	if c.InlineBacklogPerCortex() != 4<<20 || c.InlineBacklogTotal() != 256<<20 {
		t.Fatalf("bounds in force = %d/%d, want the defaults", c.InlineBacklogPerCortex(), c.InlineBacklogTotal())
	}
	c.InlineBacklogMaxBytesTotal = 1 << 20 // below the default per-Cortex bound in force
	if err := c.Validate(); err == nil {
		t.Fatal("a total below the per-Cortex bound in force was accepted")
	}
}

func TestDispatchValidateRejectsInvalidCombinations(t *testing.T) {
	cases := map[string]func(*DispatchConfig){
		"zero heartbeat":             func(c *DispatchConfig) { c.HandraiseHeartbeatMs = 0 },
		"ttl not above heartbeat":    func(c *DispatchConfig) { c.HandraiseTTLMs = c.HandraiseHeartbeatMs },
		"min change above heartbeat": func(c *DispatchConfig) { c.HandraiseMinChangeIntervalMs = c.HandraiseHeartbeatMs + 1 },
		"zero root interval":         func(c *DispatchConfig) { c.HandraiseRootIntervalMs = 0 },
		"reject rate above one":      func(c *DispatchConfig) { c.GPURejectRateThreshold = 1.5 },
		"negative reject rate":       func(c *DispatchConfig) { c.GPURejectRateThreshold = -0.1 },
		"timeout rate above one":     func(c *DispatchConfig) { c.BuilderTimeoutRateThreshold = 2 },
		"no timeout config":          func(c *DispatchConfig) { c.AcceptTimeoutMarginMs = 0; c.AcceptTimeoutMsByRTTTier = nil },
		"margin too large":           func(c *DispatchConfig) { c.AcceptTimeoutMarginMs = maxAcceptTimeoutMsByRTTTier + 1 },
		"hard block ppm too large":   func(c *DispatchConfig) { c.GPUHardBlockRejectRatePPM = 1_000_001 },
		"suspension window too long": func(c *DispatchConfig) { c.GPURejectRateSuspensionBlocks = maxDispatchWindowBlocks + 1 },
		"zero min samples":           func(c *DispatchConfig) { c.GPURejectRateMinSamples = 0 },
		"too many min samples":       func(c *DispatchConfig) { c.GPURejectRateMinSamples = maxRejectRateMinSamples + 1 },
		"tolerance too large":        func(c *DispatchConfig) { c.HandraiseIssuedHeightToleranceBlocks = maxIssuedHeightTolerance + 1 },
		"ttl in microseconds":        func(c *DispatchConfig) { c.HandraiseTTLMs = maxDispatchIntervalMs + 1 },
		"root interval too long":     func(c *DispatchConfig) { c.HandraiseRootIntervalMs = maxDispatchIntervalMs + 1 },
		"rtt threshold too large":    func(c *DispatchConfig) { c.BuilderRTTAdmitMs = maxBuilderRTTAdmitMs + 1 },
		"accept timeout too long": func(c *DispatchConfig) {
			c.AcceptTimeoutMsByRTTTier[2].AcceptTimeoutMs = maxAcceptTimeoutMsByRTTTier + 1
		},
		"zero accept timeout":        func(c *DispatchConfig) { c.AcceptTimeoutMsByRTTTier[0].AcceptTimeoutMs = 0 },
		"zero record gas base":       func(c *DispatchConfig) { c.RecordGasBase = 0 },
		"zero record gas per entry":  func(c *DispatchConfig) { c.RecordGasPerEntry = 0 },
		"record gas too large":       func(c *DispatchConfig) { c.RecordGasPerEntry = maxRecordGas + 1 },
		"record gas per byte large":  func(c *DispatchConfig) { c.RecordGasPerByte = maxRecordGasPerByte + 1 },
		"zero answer gas base":       func(c *DispatchConfig) { c.AnswerGasBase = 0 },
		"zero answer gas per byte":   func(c *DispatchConfig) { c.AnswerGasPerByte = 0 },
		"answer gas too large":       func(c *DispatchConfig) { c.AnswerGasBase = maxRecordGas + 1 },
		"inline input max too large": func(c *DispatchConfig) { c.InlineInputMaxBytes = maxInlineInputBytes + 1 },
		"inline backlog per cortex below the inline bound": func(c *DispatchConfig) {
			c.InlineInputMaxBytes, c.InlineBacklogMaxBytesPerCortex = 262144, 262143
		},
		"inline backlog total below per cortex": func(c *DispatchConfig) {
			c.InlineBacklogMaxBytesTotal = c.InlineBacklogMaxBytesPerCortex - 1
		},
		"inline backlog total too large": func(c *DispatchConfig) { c.InlineBacklogMaxBytesTotal = maxInlineBacklogBytes + 1 },
		"zero failed order retention":    func(c *DispatchConfig) { c.FailedOrderRetention = 0 },
		"failed order retention too long": func(c *DispatchConfig) {
			c.FailedOrderRetention = maxFailedOrderRetention + time.Second
		},
		"tier rtt not increasing": func(c *DispatchConfig) {
			c.AcceptTimeoutMsByRTTTier[1].MaxRTTMs = c.AcceptTimeoutMsByRTTTier[0].MaxRTTMs
		},
		"tier timeout not increasing": func(c *DispatchConfig) {
			c.AcceptTimeoutMsByRTTTier[1].AcceptTimeoutMs = c.AcceptTimeoutMsByRTTTier[0].AcceptTimeoutMs
		},
		"record batch interval too short": func(c *DispatchConfig) {
			c.RecordBatchIntervalMs = MinRecordBatchIntervalMs - 1
		},
		"record batch interval too long": func(c *DispatchConfig) {
			c.RecordBatchIntervalMs = maxDispatchIntervalMs + 1
		},
		"record batch bytes too large": func(c *DispatchConfig) {
			c.RecordBatchMaxBytes = maxRecordBatchBytes + 1
		},
		"quota safety factor below 1x": func(c *DispatchConfig) {
			c.QuotaEstimate.SafetyFactorBps = 9999
		},
		"quota min above default": func(c *DispatchConfig) {
			c.QuotaEstimate.DefaultOutputTokens = 256
			c.QuotaEstimate.MinOutputTokens = 512
		},
		"quota window samples too large": func(c *DispatchConfig) {
			c.QuotaEstimate.WindowSamples = maxEstimateWindowSamples + 1
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := defaults().Dispatch
			cfg.AcceptTimeoutMsByRTTTier = append([]RTTTierConfig(nil), cfg.AcceptTimeoutMsByRTTTier...)
			mutate(&cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("%s was accepted: %+v", name, cfg)
			}
		})
	}
}

// builder_rtt_admit_ms above the last tier's max_rtt_ms admits Workers the tiers were not written
// for. Their accept timeout keeps the last tier's evaluation budget: it grows by the round trip
// above the tier, and no further than the admission threshold allows.
func TestDispatchAcceptTimeoutFollowsTheRTTAdmissionThreshold(t *testing.T) {
	tiers := []RTTTierConfig{{MaxRTTMs: 150, AcceptTimeoutMs: 2000}, {MaxRTTMs: 300, AcceptTimeoutMs: 2500}}
	for _, c := range []struct {
		admit, rtt, want uint64
	}{
		{300, 350, 2500},         // threshold at the last tier: nothing above it is admitted
		{1500, 300, 2500},        // inside the last tier
		{1500, 350, 2550},        // 50 ms of round trip the tier did not count
		{1500, 1500, 3700},       // the slowest admitted Worker
		{1500, 9000, 3700},       // never more than the threshold admits
		{1500, ^uint64(0), 3700}, // unmeasured: the slowest admitted
		{0, 9000, 2500},          // admission off: the last tier as configured
		{200, 9000, 2500},        // threshold below the last tier
		{60_000, 60_000, 60_000}, // capped at the largest timeout a tier may have
		{60_000, ^uint64(0), 60_000},
	} {
		cfg := DispatchConfig{AcceptTimeoutMsByRTTTier: tiers, BuilderRTTAdmitMs: c.admit}
		if tier, got := cfg.AcceptTimeoutTier(c.rtt); got != c.want || tier != 2 {
			t.Fatalf("admit %d rtt %d: tier %d timeout %d, want tier 2 timeout %d", c.admit, c.rtt, tier, got, c.want)
		}
	}
}

func TestDispatchAcceptTimeoutByTier(t *testing.T) {
	cfg := DispatchConfig{AcceptTimeoutMsByRTTTier: []RTTTierConfig{
		{MaxRTTMs: 50, AcceptTimeoutMs: 300}, {MaxRTTMs: 150, AcceptTimeoutMs: 500},
	}}
	for rtt, want := range map[uint64]uint64{0: 300, 50: 300, 51: 500, 150: 500, 151: 500, 9000: 500} {
		if got := cfg.AcceptTimeoutMs(rtt); got != want {
			t.Fatalf("AcceptTimeoutMs(%d) = %d, want %d", rtt, got, want)
		}
	}
	// Tiers are numbered from 1 in configuration order: 0 is the record's "no timeout".
	for rtt, want := range map[uint64]uint32{0: 1, 50: 1, 51: 2, 9000: 2} {
		if tier, ms := cfg.AcceptTimeoutTier(rtt); tier != want || ms != cfg.AcceptTimeoutMs(rtt) {
			t.Fatalf("AcceptTimeoutTier(%d) = %d, %d; want tier %d", rtt, tier, ms, want)
		}
	}
	if tier, ms := (DispatchConfig{}).AcceptTimeoutTier(10); tier != 0 || ms != 0 {
		t.Fatalf("no tiers: AcceptTimeoutTier = %d, %d", tier, ms)
	}
}

func TestDispatchEnvironment(t *testing.T) {
	t.Setenv("NEXUS_DISPATCH_HANDRAISE_HEARTBEAT_MS", "1000")
	t.Setenv("NEXUS_DISPATCH_HANDRAISE_TTL_MS", "4000")
	t.Setenv("NEXUS_DISPATCH_HANDRAISE_MIN_CHANGE_INTERVAL_MS", "100")
	t.Setenv("NEXUS_DISPATCH_HANDRAISE_ROOT_INTERVAL_MS", "250")
	t.Setenv("NEXUS_DISPATCH_BUILDER_RTT_ADMIT_MS", "120")
	t.Setenv("NEXUS_DISPATCH_GPU_REJECT_RATE_THRESHOLD", "0.25")
	t.Setenv("NEXUS_DISPATCH_GPU_REJECT_RATE_SUSPENSION_BLOCKS", "60")
	t.Setenv("NEXUS_DISPATCH_BUILDER_TIMEOUT_RATE_THRESHOLD", "0.1")
	t.Setenv("NEXUS_DISPATCH_GPU_REJECT_RATE_MIN_SAMPLES", "20")
	t.Setenv("NEXUS_DISPATCH_HANDRAISE_ISSUED_HEIGHT_TOLERANCE_BLOCKS", "5")
	t.Setenv("NEXUS_DISPATCH_INLINE_INPUT_MAX_BYTES", "131072")
	t.Setenv("NEXUS_DISPATCH_INLINE_BACKLOG_MAX_BYTES_PER_CORTEX", "1048576")
	t.Setenv("NEXUS_DISPATCH_INLINE_BACKLOG_MAX_BYTES_TOTAL", "33554432")
	got := Load().Dispatch
	if got.HandraiseHeartbeatMs != 1000 || got.HandraiseTTLMs != 4000 || got.HandraiseMinChangeIntervalMs != 100 ||
		got.HandraiseRootIntervalMs != 250 || got.BuilderRTTAdmitMs != 120 || got.GPURejectRateThreshold != 0.25 ||
		got.GPURejectRateSuspensionBlocks != 60 || got.BuilderTimeoutRateThreshold != 0.1 ||
		got.GPURejectRateMinSamples != 20 || got.HandraiseIssuedHeightToleranceBlocks != 5 ||
		got.InlineInputMaxBytes != 131072 || got.InlineBacklogMaxBytesPerCortex != 1048576 || got.InlineBacklogMaxBytesTotal != 33554432 {
		t.Fatalf("dispatch environment = %+v", got)
	}
	// Overflowing uint32 env var must clamp and fail Validate rather than truncating to 0.
	t.Setenv("NEXUS_DISPATCH_GPU_HARD_BLOCK_REJECT_RATE_PPM", "4294967296")
	if err := Load().Dispatch.Validate(); err == nil {
		t.Fatal("uint32 overflow in NEXUS_DISPATCH_GPU_HARD_BLOCK_REJECT_RATE_PPM was silently accepted")
	}
}

func TestLoadFileDispatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nexus.yaml")
	body := strings.Join([]string{
		"dispatch:",
		"  handraise_ttl_ms: 39000",
		"  builder_rtt_admit_ms: 0",
		"  accept_timeout_ms_by_rtt_tier:",
		"    - max_rtt_ms: 80",
		"      accept_timeout_ms: 400",
		"    - max_rtt_ms: 200",
		"      accept_timeout_ms: 800",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := cfg.Dispatch
	if got.HandraiseTTLMs != 39000 || got.BuilderRTTAdmitMs != 0 || got.HandraiseHeartbeatMs != 10000 ||
		len(got.AcceptTimeoutMsByRTTTier) != 2 || got.AcceptTimeoutMsByRTTTier[1] != (RTTTierConfig{MaxRTTMs: 200, AcceptTimeoutMs: 800}) {
		t.Fatalf("dispatch yaml = %+v", got)
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("dispatch yaml invalid: %v", err)
	}
}

func TestExampleDispatchSettings(t *testing.T) {
	cfg, err := LoadFile(filepath.Join("..", "..", "nexus.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	want := defaults().Dispatch
	got := cfg.Dispatch
	if got.HandraiseHeartbeatMs != want.HandraiseHeartbeatMs || got.HandraiseTTLMs != want.HandraiseTTLMs ||
		got.HandraiseMinChangeIntervalMs != want.HandraiseMinChangeIntervalMs || got.HandraiseRootIntervalMs != want.HandraiseRootIntervalMs ||
		got.AcceptTimeoutMarginMs != want.AcceptTimeoutMarginMs ||
		got.BuilderRTTAdmitMs != want.BuilderRTTAdmitMs || got.GPURejectRateThreshold != want.GPURejectRateThreshold ||
		got.GPURejectRateSuspensionBlocks != want.GPURejectRateSuspensionBlocks || got.BuilderTimeoutRateThreshold != want.BuilderTimeoutRateThreshold ||
		got.GPURejectRateMinSamples != want.GPURejectRateMinSamples ||
		got.GPUHardBlockRejectRatePPM != want.GPUHardBlockRejectRatePPM || got.GPUHardBlockMinSamples != want.GPUHardBlockMinSamples ||
		got.GPUHardBlockMinCandidates != want.GPUHardBlockMinCandidates ||
		got.HandraiseIssuedHeightToleranceBlocks != want.HandraiseIssuedHeightToleranceBlocks ||
		got.RecordBatchIntervalMs != want.RecordBatchIntervalMs ||
		got.RecordIdleFlush != want.RecordIdleFlush ||
		got.EnableNonblockingSticky != want.EnableNonblockingSticky ||
		got.EnablePrefixAffinity != want.EnablePrefixAffinity ||
		got.QuotaEstimate != want.QuotaEstimate ||
		got.InlineInputMaxBytes != RecommendedInlineInputMaxBytes || RecommendedInlineInputMaxBytes != 262144 ||
		got.InlineBacklogMaxBytesPerCortex != want.InlineBacklogMaxBytesPerCortex || got.InlineBacklogMaxBytesTotal != want.InlineBacklogMaxBytesTotal ||
		got.FailedOrderRetention != want.FailedOrderRetention ||
		len(got.AcceptTimeoutMsByRTTTier) != len(want.AcceptTimeoutMsByRTTTier) {
		t.Fatalf("example dispatch = %+v, want the defaults %+v", got, want)
	}
	for i := range want.AcceptTimeoutMsByRTTTier {
		if got.AcceptTimeoutMsByRTTTier[i] != want.AcceptTimeoutMsByRTTTier[i] {
			t.Fatalf("example tier %d = %+v, want %+v", i, got.AcceptTimeoutMsByRTTTier[i], want.AcceptTimeoutMsByRTTTier[i])
		}
	}
	if err := got.Validate(); err != nil {
		t.Fatalf("example dispatch invalid: %v", err)
	}
}

// reject_rate_exempt_by_profile keys name one Profile version; anything else is refused at start.
func TestRejectRateExemptByProfileKeys(t *testing.T) {
	model := strings.Repeat("ab", 32)
	for key, ok := range map[string]bool{
		model + "@2": true, model + "@0": false, model + "@02": false, strings.ToUpper(model) + "@2": false,
		model: false, "abcd@1": false, model + "@x": false,
	} {
		c := defaultDispatch()
		c.RejectRateExemptByProfile = map[string]RejectRateExemptBounds{key: {OutputTokens: 2048}}
		if err := c.Validate(); (err == nil) != ok {
			t.Fatalf("key %q: err = %v, want accepted = %v", key, err, ok)
		}
	}
	c := defaultDispatch()
	c.RejectRateExemptOutputTokens = 8192
	raw, _ := hex.DecodeString(model)
	c.RejectRateExemptByProfile = map[string]RejectRateExemptBounds{model + "@2": {OutputTokens: 2048, InputBytes: 100}}
	if got := c.RejectRateExempt(raw, 2); got.OutputTokens != 2048 || got.InputBytes != 100 {
		t.Fatalf("version with an entry: %+v", got)
	}
	if got := c.RejectRateExempt(raw, 1); got.OutputTokens != 8192 || got.InputBytes != 0 {
		t.Fatalf("version without an entry: %+v", got)
	}
}
