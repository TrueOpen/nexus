package quotaest

import (
	"math"
	"sync"
	"testing"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/config"
)

func TestEstimatorColdStartAndTaskTypeFiltering(t *testing.T) {
	est := New(config.QuotaEstimateConfig{
		Enabled:             true,
		DefaultOutputTokens: 512,
		MinOutputTokens:     64,
		SafetyFactorBps:     12500,
		WindowSamples:       8,
	})
	if est == nil {
		t.Fatal("expected active estimator")
	}

	// Variable-length text tasks clamp DefaultOutputTokens to maxOutputTokens.
	if got := est.EstimateOutputTokens("0xAABB", 1, sharedv1.TaskType_TASK_TYPE_CHAT, 16384); got != 512 {
		t.Fatalf("cold chat estimate = %d, want 512", got)
	}
	if got := est.EstimateOutputTokens("0xAABB", 1, sharedv1.TaskType_TASK_TYPE_TEXT_GENERATION, 128); got != 128 {
		t.Fatalf("small max_tokens clamp = %d, want 128", got)
	}
	if got := est.EstimateOutputTokens("0xAABB", 1, sharedv1.TaskType_TASK_TYPE_CHAT, 0); got != 0 {
		t.Fatalf("zero max_tokens = %d, want 0", got)
	}

	// Fixed-work task types (diffusion, video, speech, embedding) keep deterministic W unchanged.
	for _, tt := range []sharedv1.TaskType{
		sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
		sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION,
		sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION,
		sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION,
		sharedv1.TaskType_TASK_TYPE_EMBEDDING,
		sharedv1.TaskType_TASK_TYPE_CLASSIFICATION,
	} {
		if got := est.EstimateOutputTokens("0xAABB", 1, tt, 74_000); got != 74_000 {
			t.Fatalf("taskType %v: estimate = %d, want full deterministic W 74000", tt, got)
		}
	}

	// Default (Enabled: false) returns nil and falls back to full maxOutputTokens.
	disabled := New(config.QuotaEstimateConfig{})
	if disabled != nil {
		t.Fatal("default disabled config must return nil estimator")
	}
	if got := disabled.EstimateOutputTokens("0xAABB", 1, sharedv1.TaskType_TASK_TYPE_CHAT, 16384); got != 16384 {
		t.Fatalf("nil estimator = %d, want 16384", got)
	}
}

func TestEstimatorRollingWindowAdaptationFloorAndEviction(t *testing.T) {
	est := New(config.QuotaEstimateConfig{
		Enabled:             true,
		DefaultOutputTokens: 512,
		MinOutputTokens:     64,
		SafetyFactorBps:     12500, // 1.25x
		WindowSamples:       4,
	})

	// 4 completions of 200 tokens -> mean 200 * 1.25 = 250.
	for range 4 {
		est.ObserveCompletion("0xAbCd", 2, sharedv1.TaskType_TASK_TYPE_CHAT, 200)
	}
	if got := est.EstimateOutputTokens("abcd", 2, sharedv1.TaskType_TASK_TYPE_CHAT, 16384); got != 250 {
		t.Fatalf("after 200-token samples: got %d, want 250", got)
	}
	// Another profile version stays isolated on cold default 512.
	if got := est.EstimateOutputTokens("abcd", 3, sharedv1.TaskType_TASK_TYPE_CHAT, 16384); got != 512 {
		t.Fatalf("isolated profile version: got %d, want 512", got)
	}

	// Tiny completions (4 x 2 tokens -> mean 2 * 1.25 = 3) are floored by MinOutputTokens (64).
	for range 4 {
		est.ObserveCompletion("abcd", 2, sharedv1.TaskType_TASK_TYPE_CHAT, 2)
	}
	if got := est.EstimateOutputTokens("abcd", 2, sharedv1.TaskType_TASK_TYPE_CHAT, 16384); got != 64 {
		t.Fatalf("min floor after tiny samples: got %d, want 64", got)
	}

	// Evict all 4 tiny samples with 1200-token completions -> mean 1200 * 1.25 = 1500.
	for range 4 {
		est.ObserveCompletion("abcd", 2, sharedv1.TaskType_TASK_TYPE_CHAT, 1200)
	}
	if got := est.EstimateOutputTokens("abcd", 2, sharedv1.TaskType_TASK_TYPE_CHAT, 16384); got != 1500 {
		t.Fatalf("after window eviction to 1200-token samples: got %d, want 1500", got)
	}
}

func TestEstimator128BitOverflowAndConcurrentSafety(t *testing.T) {
	est := New(config.QuotaEstimateConfig{
		Enabled:             true,
		DefaultOutputTokens: 512,
		MinOutputTokens:     64,
		SafetyFactorBps:     10000,
		WindowSamples:       16,
	})
	// Large values exceeding uint64 sum when added across 8 samples must not wrap around in 128-bit sum.
	huge := uint64(math.MaxUint64 / 2)
	for range 8 {
		est.ObserveCompletion("model-huge", 1, sharedv1.TaskType_TASK_TYPE_TEXT_GENERATION, huge)
	}
	if got := est.EstimateOutputTokens("model-huge", 1, sharedv1.TaskType_TASK_TYPE_TEXT_GENERATION, huge+10); got != huge {
		t.Fatalf("128-bit mean estimate = %d, want %d", got, huge)
	}

	// Concurrent readers and writers under -race.
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 200 {
				est.ObserveCompletion("model-race", 1, sharedv1.TaskType_TASK_TYPE_CHAT, uint64(100+id*10+(i%50)))
				got := est.EstimateOutputTokens("model-race", 1, sharedv1.TaskType_TASK_TYPE_CHAT, 8192)
				if got < 64 || got > 8192 {
					t.Errorf("out-of-bounds concurrent estimate: %d", got)
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestEstimateFeeBoundsAndProportionality(t *testing.T) {
	if got := EstimateFee(0, 10, 16384, 512); got != 0 {
		t.Fatalf("zero maxFee = %d, want 0", got)
	}
	if got := EstimateFee(1648, 10, 0, 512); got != 1648 {
		t.Fatalf("zero maxOutputTokens = %d, want full 1648", got)
	}
	if got := EstimateFee(1648, 10, 16384, 16384); got != 1648 {
		t.Fatalf("full tokens = %d, want 1648", got)
	}
	if got := EstimateFee(1648, 10, 16384, 32768); got != 1648 {
		t.Fatalf("above maxOutputTokens = %d, want 1648", got)
	}
	// varBudget = 1638; ceil(1638 * 512 / 16384) = ceil(51.1875) = 52; + reserve 10 = 62.
	if got := EstimateFee(1648, 10, 16384, 512); got != 62 {
		t.Fatalf("512/16384 proportional fee = %d, want 62", got)
	}
	// Zero tokens preserves txFeeReserve (or 1 when reserve is 0).
	if got := EstimateFee(1648, 10, 16384, 0); got != 10 {
		t.Fatalf("zero tokens with reserve = %d, want 10", got)
	}
	if got := EstimateFee(1648, 0, 16384, 0); got != 1 {
		t.Fatalf("zero tokens without reserve = %d, want 1", got)
	}
	// Reserve >= maxFee clamps cleanly to maxFee.
	if got := EstimateFee(100, 250, 16384, 64); got != 100 {
		t.Fatalf("reserve above maxFee = %d, want 100", got)
	}
}
