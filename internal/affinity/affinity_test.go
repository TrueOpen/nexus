package affinity

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestComputeReplicaFanoutFormula(t *testing.T) {
	// R(f) = clamp(ceil(N_pool * f / 0.65), 1, 256)
	if got := ComputeReplicaFanout(1450, 0.0001); got != 1 {
		t.Fatalf("cold prefix in 1450-node pool: got %d, want 1", got)
	}
	// N=100, f=0.325 => ceil(100 * 0.325 / 0.65) = 50
	if got := ComputeReplicaFanout(100, 0.325); got != 50 {
		t.Fatalf("32.5%% prefix in 100-node pool: got %d, want 50", got)
	}
	// N=1450, f=0.30 => ceil(1450 * 0.30 / 0.65) = 670 => clamped to 256
	if got := ComputeReplicaFanout(1450, 0.30); got != MaxReplicaFanout {
		t.Fatalf("viral prefix in 1450-node pool: got %d, want %d", got, MaxReplicaFanout)
	}
}

func TestSlidingCMSDynamicFanoutAndTwoLevelP2C(t *testing.T) {
	var nowUnixNs atomic.Int64
	baseTime := time.Unix(1_700_000_000, 0)
	nowUnixNs.Store(baseTime.UnixNano())

	salt := sha256.Sum256([]byte("nexus-private-salt-1"))
	router, err := NewRouter(RouterConfig{
		Salt: salt,
		CMS: CMSConfig{
			Window:         30 * time.Second,
			Depth:          4,
			Width:          2048,
			MinDenominator: 16,
			Now: func() time.Time {
				return time.Unix(0, nowUnixNs.Load())
			},
		},
		QueueDepthThreshold: 8,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Register 100 Pool-A Qwen3.8-27B-FP8 workers with varying loads.
	const poolSize = 100
	specs := make([]WorkerSpec, poolSize)
	for i := 0; i < poolSize; i++ {
		specs[i] = WorkerSpec{
			ID:             fmt.Sprintf("worker-%03d", i),
			Endpoint:       fmt.Sprintf("https://10.0.0.%d:8443", i+1),
			EnvClassID:     EnvClassHopperSM90,
			Models:         []string{"Qwen/Qwen3.8-27B-FP8"},
			InflightTokens: uint64((i % 10) * 1000),
			CapacityTokens: 32_768,
			QueueDepth:     2,
			Healthy:        true,
		}
	}
	router.UpsertWorkers(specs...)

	// 1. Send background traffic across 50 distinct cold system prompts (2 reqs each = 100 reqs).
	for i := 0; i < 50; i++ {
		sys := []byte(fmt.Sprintf("unique-user-system-prompt-%d", i))
		for rep := 0; rep < 2; rep++ {
			dec, routeErr := router.RouteText(TextRouteRequest{
				TenantID:     fmt.Sprintf("tenant-%d", i),
				Model:        "Qwen/Qwen3.8-27B-FP8",
				SystemPrompt: sys,
			})
			if routeErr != nil {
				t.Fatal(routeErr)
			}
			if dec.ReplicaFanout > 3 {
				t.Fatalf("cold prefix unexpectedly fanned out to %d", dec.ReplicaFanout)
			}
		}
	}

	// Verify a rare prefix gets R(f) == 1 and deterministic node affinity.
	rareDec1, err := router.RouteText(TextRouteRequest{
		TenantID:     "tenant-rare",
		Model:        "Qwen/Qwen3.8-27B-FP8",
		SystemPrompt: []byte("rare enterprise legal contract prompt"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if rareDec1.ReplicaFanout != 1 {
		t.Fatalf("expected R(f)=1 for rare prefix, got %d (f=%.4f)", rareDec1.ReplicaFanout, rareDec1.PrefixFreq)
	}

	// 2. Viral character card floods 200 requests (~66% of window traffic): R(f) must expand dynamically!
	viralPrompt := []byte("viral-anime-character-card-v1")
	var lastViral RouteDecision
	hitWorkers := make(map[string]int)
	for i := 0; i < 200; i++ {
		dec, routeErr := router.RouteText(TextRouteRequest{
			TenantID:     "tenant-public",
			Model:        "Qwen/Qwen3.8-27B-FP8",
			SystemPrompt: viralPrompt,
		})
		if routeErr != nil {
			t.Fatal(routeErr)
		}
		lastViral = dec
		hitWorkers[dec.Primary.ID]++
	}
	if lastViral.ReplicaFanout < 60 {
		t.Fatalf("expected viral character card R(f) >= 60, got %d (f=%.4f)", lastViral.ReplicaFanout, lastViral.PrefixFreq)
	}
	if !lastViral.UsedP2C {
		t.Fatalf("expected P2C to be active when R(f)=%d > 1", lastViral.ReplicaFanout)
	}
	if len(hitWorkers) < 15 {
		t.Fatalf("expected viral load to spread across many replicas, only hit %d workers", len(hitWorkers))
	}

	// 3. Level-2 multi-turn /v1/responses root_response_id anchoring + queue-depth spillover via P2C.
	turn1, err := router.RouteText(TextRouteRequest{
		TenantID:       "tenant-public",
		Model:          "Qwen/Qwen3.8-27B-FP8",
		SystemPrompt:   viralPrompt,
		ConversationID: "conv-alpha",
		RootResponseID: "resp_root_999",
	})
	if err != nil {
		t.Fatal(err)
	}
	anchoredWorker := turn1.Primary.ID

	// Turn 2 with healthy queue depth (2 <= 8) MUST anchor directly to the historical worker!
	turn2, err := router.RouteText(TextRouteRequest{
		TenantID:       "tenant-public",
		Model:          "Qwen/Qwen3.8-27B-FP8",
		SystemPrompt:   viralPrompt,
		ConversationID: "conv-alpha",
		RootResponseID: "resp_root_999",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !turn2.AnchoredHit || turn2.Primary.ID != anchoredWorker {
		t.Fatalf("expected multi-turn anchor hit on %s, got anchored=%v primary=%s", anchoredWorker, turn2.AnchoredHit, turn2.Primary.ID)
	}

	// Overload the anchored worker's queue depth (25 > threshold 8) -> Turn 3 MUST spill over via P2C!
	router.UpdateWorkerLoad(anchoredWorker, 30_000, 32_768, 25)
	turn3, err := router.RouteText(TextRouteRequest{
		TenantID:       "tenant-public",
		Model:          "Qwen/Qwen3.8-27B-FP8",
		SystemPrompt:   viralPrompt,
		ConversationID: "conv-alpha",
		RootResponseID: "resp_root_999",
	})
	if err != nil {
		t.Fatal(err)
	}
	if turn3.AnchoredHit || !turn3.UsedP2C || turn3.Primary.ID == anchoredWorker {
		t.Fatalf("expected P2C spillover away from overloaded anchor %s, got %+v", anchoredWorker, turn3)
	}

	// 4. Advance clock by > 60s (2 full 30s windows) + send normal traffic: viral prefix cools back to R(f)=1!
	nowUnixNs.Add(int64(65 * time.Second))
	for i := 0; i < 40; i++ {
		_, _ = router.RouteText(TextRouteRequest{
			TenantID:     fmt.Sprintf("other-%d", i),
			Model:        "Qwen/Qwen3.8-27B-FP8",
			SystemPrompt: []byte(fmt.Sprintf("normal-prompt-%d", i)),
		})
	}
	cooled, err := router.RouteText(TextRouteRequest{
		TenantID:     "tenant-public",
		Model:        "Qwen/Qwen3.8-27B-FP8",
		SystemPrompt: viralPrompt,
	})
	if err != nil {
		t.Fatal(err)
	}
	if cooled.ReplicaFanout > 4 {
		t.Fatalf("expected viral prefix fan-out to cool down after 65s, got R(f)=%d (f=%.4f)", cooled.ReplicaFanout, cooled.PrefixFreq)
	}

	// 5. Different private salt K_nexus produces distinct HMAC keys (anti-topology-probing).
	saltB := sha256.Sum256([]byte("nexus-private-salt-2"))
	sysHash := HashSystemPrompt(viralPrompt)
	if TextPrimaryKey(salt, "t", "m", sysHash, "r") == TextPrimaryKey(saltB, "t", "m", sysHash, "r") {
		t.Fatal("distinct Nexus private salts produced colliding HMAC affinity keys")
	}
}

func TestDiffusionLoRAHomogeneousEnvClassAndWarmCoalescing(t *testing.T) {
	router, err := NewRouter(RouterConfig{})
	if err != nil {
		t.Fatal(err)
	}
	loraSHA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	router.UpsertWorkers(
		WorkerSpec{
			ID:         "w-blackwell-1",
			Endpoint:   "https://bw1:8443",
			EnvClassID: EnvClassBlackwellSM120,
			Models:     []string{"FLUX.2-klein-4B"},
			Healthy:    true,
		},
		WorkerSpec{
			ID:         "w-ada-cold",
			Endpoint:   "https://ada1:8443",
			EnvClassID: EnvClassAdaSM89,
			Models:     []string{"FLUX.2-klein-4B"},
			Healthy:    true,
		},
		WorkerSpec{
			ID:         "w-ada-warm",
			Endpoint:   "https://ada2:8443",
			EnvClassID: EnvClassAdaSM89,
			Models:     []string{"FLUX.2-klein-4B"},
			WarmLoRAs:  []string{loraSHA},
			Healthy:    true,
		},
	)

	// Request requiring ada_sm89 + loraSHA must strictly match ada_sm89 and coalesce to w-ada-warm.
	dec, err := router.RouteDiffusionLoRA(DiffusionRouteRequest{
		ModelID:            "FLUX.2-klein-4B",
		RequiredEnvClassID: EnvClassAdaSM89,
		LoRAs:              []LoRAItem{{SHA256: loraSHA, ScaleMilli: 800}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if dec.Primary.EnvClassID != EnvClassAdaSM89 {
		t.Fatalf("violated homogeneous env_class_id: got %s, want %s", dec.Primary.EnvClassID, EnvClassAdaSM89)
	}
	if dec.Primary.ID != "w-ada-warm" || !dec.Primary.WarmLoRAHit {
		t.Fatalf("expected warm-LoRA coalescing onto w-ada-warm, got %+v", dec.Primary)
	}
	if dec.Secondary == nil || dec.Secondary.EnvClassID != EnvClassAdaSM89 {
		t.Fatalf("secondary failover node must also preserve homogeneous env_class_id, got %+v", dec.Secondary)
	}

	// Request requiring ampere_sm86 (none registered) must fail closed with ErrNoHomogeneousWorker,
	// NEVER falling back to blackwell_sm120 or ada_sm89!
	_, err = router.RouteDiffusionLoRA(DiffusionRouteRequest{
		ModelID:            "FLUX.2-klein-4B",
		RequiredEnvClassID: EnvClassAmpereSM86,
		LoRAs:              []LoRAItem{{SHA256: loraSHA, ScaleMilli: 800}},
	})
	if !errors.Is(err, ErrNoHomogeneousWorker) {
		t.Fatalf("expected ErrNoHomogeneousWorker for missing ampere_sm86, got %v", err)
	}
}

func TestRouterConcurrentRaceStress(t *testing.T) {
	var nowNs atomic.Int64
	nowNs.Store(time.Now().UnixNano())

	router, err := NewRouter(RouterConfig{
		CMS: CMSConfig{
			Window: 30 * time.Second,
			Now:    func() time.Time { return time.Unix(0, nowNs.Load()) },
		},
		MaxAnchorsPerShard: 64,
	})
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 32; i++ {
		env := EnvClassBlackwellSM120
		if i%2 == 1 {
			env = EnvClassHopperSM90
		}
		router.UpsertWorkers(WorkerSpec{
			ID:             fmt.Sprintf("w-%d", i),
			Endpoint:       fmt.Sprintf("http://127.0.0.1:%d", 9000+i),
			EnvClassID:     env,
			Models:         []string{"Qwen/Qwen3.5-9B-FP8", "FLUX.2-klein-4B"},
			CapacityTokens: 16_384,
			Healthy:        true,
		})
	}

	var wg sync.WaitGroup
	for g := 0; g < 24; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for iter := 0; iter < 200; iter++ {
				if iter%25 == 0 {
					// Concurrent 10s clock jumps forcing 30s CMS window rotations under load!
					nowNs.Add(int64(10 * time.Second))
				}
				dec, rErr := router.RouteText(TextRouteRequest{
					TenantID:       fmt.Sprintf("t-%d", gid%4),
					Model:          "Qwen/Qwen3.5-9B-FP8",
					SystemPrompt:   []byte(fmt.Sprintf("sys-%d", iter%5)),
					ConversationID: fmt.Sprintf("conv-%d", iter%20),
					RootResponseID: fmt.Sprintf("root-%d", iter%20),
				})
				if rErr != nil {
					t.Errorf("RouteText error: %v", rErr)
					return
				}
				rel := router.AcquireLoad(dec.Primary.ID, 256)
				_, dErr := router.RouteDiffusionLoRA(DiffusionRouteRequest{
					ModelID:            "FLUX.2-klein-4B",
					RequiredEnvClassID: EnvClassBlackwellSM120,
					LoRAs:              []LoRAItem{{SHA256: fmt.Sprintf("%064x", iter%8), ScaleMilli: 1000}},
				})
				rel()
				if dErr != nil {
					t.Errorf("RouteDiffusionLoRA error: %v", dErr)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}
