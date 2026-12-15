package canary

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/TrueOpen/nexus/internal/affinity"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/cosmos/btcutil/bech32"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func testCanaryIdentity(t *testing.T, seed byte) (string, *secp256k1.PrivateKey) {
	t.Helper()
	h := sha256.Sum256([]byte{'c', 'a', 'n', 'a', 'r', 'y', seed})
	priv := secp256k1.PrivKeyFromBytes(h[:])
	ah := sha256.Sum256(priv.PubKey().SerializeCompressed())
	conv, err := bech32.ConvertBits(ah[:20], 8, 5, true)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := bech32.Encode("trueopen", conv)
	if err != nil {
		t.Fatal(err)
	}
	return addr, priv
}

type recordedChallenges struct {
	mu      sync.Mutex
	reports []HighPriorityChallengeReport
}

func (r *recordedChallenges) ReportHighPriorityChallenge(_ context.Context, report HighPriorityChallengeReport) error {
	r.mu.Lock()
	r.reports = append(r.reports, report)
	r.mu.Unlock()
	return nil
}

func writeSSEStream(w http.ResponseWriter, tokens []string, includeDone bool) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	for _, tok := range tokens {
		_, _ = io.WriteString(w, fmt.Sprintf(`data: {"id":"cmpl-1","choices":[{"index":0,"delta":{"content":%q}}],"usage":null}`+"\n\n", tok))
	}
	if includeDone {
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}
	if fl != nil {
		fl.Flush()
	}
}

func TestBlindShadowCanaryIndistinguishabilityBlacklistAndChallenge(t *testing.T) {
	const chainID = "trueopen-devnet-1"
	nexusAddr, nexusPriv := testCanaryIdentity(t, 1)
	honestWorkerAddr, _ := testCanaryIdentity(t, 2)
	quantCheaterAddr, _ := testCanaryIdentity(t, 3)
	truncCheaterAddr, _ := testCanaryIdentity(t, 4)

	router, err := affinity.NewRouter(affinity.RouterConfig{})
	if err != nil {
		t.Fatal(err)
	}

	var observedHeadersMu sync.Mutex
	var observedHeaders http.Header

	// 1. Honest Qwen3.8-27B-FP8 Worker outputs full deterministic golden sequence.
	honestSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observedHeadersMu.Lock()
		observedHeaders = r.Header.Clone()
		observedHeadersMu.Unlock()
		writeSSEStream(w, []string{"EIGEN_", "FP8_", "ANCHOR_", "7391_", "VERIFIED_", "COMPLETE"}, true)
	}))
	defer honestSrv.Close()

	// 2. Stealth NVFP4 / 4B quantization swapper drifts on deterministic anchor tokens!
	quantCheaterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeSSEStream(w, []string{"EIGEN_", "NVFP4_", "DRIFT_", "7388_", "APPROX_", "COMPLETE"}, true)
	}))
	defer quantCheaterSrv.Close()

	// 3. Truncation cheater cuts output after 2 tokens and sends premature [DONE]!
	truncCheaterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeSSEStream(w, []string{"EIGEN_", "FP8_"}, true)
	}))
	defer truncCheaterSrv.Close()

	router.UpsertWorkers(
		affinity.WorkerSpec{ID: "w-honest", Endpoint: honestSrv.URL, Models: []string{"Qwen/Qwen3.8-27B-FP8"}, Healthy: true},
		affinity.WorkerSpec{ID: "w-quant-cheat", Endpoint: quantCheaterSrv.URL, Models: []string{"Qwen/Qwen3.8-27B-FP8"}, Healthy: true},
		affinity.WorkerSpec{ID: "w-trunc-cheat", Endpoint: truncCheaterSrv.URL, Models: []string{"Qwen/Qwen3.8-27B-FP8"}, Healthy: true},
	)

	challenges := &recordedChallenges{}
	canary, err := NewBlindShadowCanary(Config{
		ChainID:        chainID,
		NexusOperator:  nexusAddr,
		NexusPrivKey:   nexusPriv,
		UpstreamAPIKey: "mesh-commercial-bearer",
		ProbeRatePPM:   DefaultProbeRatePPM, // 500 ppm = 0.05%
		Quarantine:     router,
		Challenges:     challenges,
	})
	if err != nil {
		t.Fatal(err)
	}

	err = canary.RegisterGoldenProbe(GoldenProbeSpec{
		ProbeID:              "internal-secret-probe-01",
		Model:                "Qwen/Qwen3.8-27B-FP8",
		Messages:             []ProbeMessage{{Role: "user", Content: "Compute deterministic matrix trace anchor 7391."}},
		MaxTokens:            16,
		Seed:                 42,
		MinExpectedTokens:    6,
		ExpectedExactPrefix:  "EIGEN_FP8_ANCHOR_7391_",
		ExpectedAnchorTokens: []string{"VERIFIED_COMPLETE"},
	})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	// A. Honest Worker passes probe and stays healthy/unblacklisted; verify wire indistinguishability!
	outHonest, err := canary.ProbeWorkerNow(ctx, WorkerTarget{
		ID:             "w-honest",
		OperatorAddr:   honestWorkerAddr,
		Endpoint:       honestSrv.URL,
		SupportedModel: "Qwen/Qwen3.8-27B-FP8",
	})
	if err != nil || !outHonest.Passed || outHonest.Violation != ViolationNone {
		t.Fatalf("honest worker failed canary probe: %+v err=%v", outHonest, err)
	}
	if banned, _ := router.IsBlacklisted("w-honest"); banned {
		t.Fatal("honest worker was wrongly blacklisted")
	}

	// Verify wire headers carry ZERO canary markers and carry a valid secp256k1 PreDispatchTicket!
	observedHeadersMu.Lock()
	hdrs := observedHeaders
	observedHeadersMu.Unlock()
	for k := range hdrs {
		lower := strings.ToLower(k)
		if strings.Contains(lower, "canary") || strings.Contains(lower, "probe") || strings.Contains(lower, "shadow") {
			t.Fatalf("canary leaked distinguishing header %q on the wire", k)
		}
	}
	if len(hdrs.Get(HeaderFastRequestID)) != 32 {
		t.Fatalf("expected 32-hex commercial X-TrueOpen-Fast-Request-Id, got %q", hdrs.Get(HeaderFastRequestID))
	}
	rawTicketJSON, err := base64.RawURLEncoding.DecodeString(hdrs.Get(HeaderPreDispatchTicket))
	if err != nil {
		t.Fatalf("decode wire PreDispatchTicket: %v", err)
	}
	var wireTicket dispatch.PreDispatchTicket
	if err := json.Unmarshal(rawTicketJSON, &wireTicket); err != nil {
		t.Fatal(err)
	}
	if err := wireTicket.Verify(nexusPriv.PubKey().SerializeCompressed()); err != nil {
		t.Fatalf("canary wire PreDispatchTicket failed real Nexus signature check: %v", err)
	}

	// B. Quantization cheater (NVFP4 swap) is caught, immediately blacklisted in affinity.Router, and escalated!
	outQuant, err := canary.ProbeWorkerNow(ctx, WorkerTarget{
		ID:             "w-quant-cheat",
		OperatorAddr:   quantCheaterAddr,
		Endpoint:       quantCheaterSrv.URL,
		SupportedModel: "Qwen/Qwen3.8-27B-FP8",
	})
	if err != nil || outQuant.Passed || outQuant.Violation != ViolationQuantizationOrModelSwap {
		t.Fatalf("expected ViolationQuantizationOrModelSwap, got %+v err=%v", outQuant, err)
	}
	if banned, reason := router.IsBlacklisted("w-quant-cheat"); !banned || !strings.Contains(reason, string(ViolationQuantizationOrModelSwap)) {
		t.Fatalf("expected w-quant-cheat blacklisted immediately, got banned=%v reason=%q", banned, reason)
	}

	// C. Truncation cheater is caught, immediately blacklisted in affinity.Router, and escalated!
	outTrunc, err := canary.ProbeWorkerNow(ctx, WorkerTarget{
		ID:             "w-trunc-cheat",
		OperatorAddr:   truncCheaterAddr,
		Endpoint:       truncCheaterSrv.URL,
		SupportedModel: "Qwen/Qwen3.8-27B-FP8",
	})
	if err != nil || outTrunc.Passed || outTrunc.Violation != ViolationTruncatedOutput {
		t.Fatalf("expected ViolationTruncatedOutput, got %+v err=%v", outTrunc, err)
	}
	if banned, _ := router.IsBlacklisted("w-trunc-cheat"); !banned {
		t.Fatal("expected w-trunc-cheat blacklisted immediately")
	}

	// Subsequent commercial routing on affinity.Router MUST strictly route 100% to w-honest!
	for i := 0; i < 20; i++ {
		dec, rErr := router.RouteText(affinity.TextRouteRequest{
			TenantID: fmt.Sprintf("customer-%d", i),
			Model:    "Qwen/Qwen3.8-27B-FP8",
		})
		if rErr != nil || dec.Primary.ID != "w-honest" {
			t.Fatalf("blacklisted cheater leaked into commercial routing: dec=%+v err=%v", dec, rErr)
		}
	}

	// Verify both High-Priority Challenge Reports are validly signed by Nexus.
	challenges.mu.Lock()
	reps := append([]HighPriorityChallengeReport(nil), challenges.reports...)
	challenges.mu.Unlock()
	if len(reps) != 2 {
		t.Fatalf("expected 2 high-priority challenge reports, got %d", len(reps))
	}
	for i, rep := range reps {
		if rep.Priority != "HIGH_PRIORITY_IMMEDIATE" {
			t.Fatalf("report %d unexpected priority %q", i, rep.Priority)
		}
		if err := rep.Verify(nexusPriv.PubKey().SerializeCompressed()); err != nil {
			t.Fatalf("report %d signature invalid: %v", i, err)
		}
	}
}

func TestBlindShadowCanary005PercentSamplingRateStatisticalAndRace(t *testing.T) {
	nexusAddr, nexusPriv := testCanaryIdentity(t, 9)
	canary, err := NewBlindShadowCanary(Config{
		ChainID:       "trueopen-devnet-1",
		NexusOperator: nexusAddr,
		NexusPrivKey:  nexusPriv,
		ProbeRatePPM:  DefaultProbeRatePPM, // 500 ppm = 0.05%
	})
	if err != nil {
		t.Fatal(err)
	}

	// Run 200,000 concurrent CSPRNG coin flips across 10 goroutines: expected ~100 hits (0.05%).
	const trials = 200_000
	var wg sync.WaitGroup
	var hits sync.Map
	var hitCount uint64
	var mu sync.Mutex

	for g := 0; g < 10; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			localHits := uint64(0)
			for i := 0; i < trials/10; i++ {
				if canary.ShouldInjectProbe() {
					localHits++
					hits.Store(fmt.Sprintf("%d-%d", gid, i), true)
				}
			}
			mu.Lock()
			hitCount += localHits
			mu.Unlock()
		}(g)
	}
	wg.Wait()

	// Expected mean = 200,000 * 0.0005 = 100, std dev = ~10. [45, 175] is > 5.5 sigma band.
	if hitCount < 45 || hitCount > 175 {
		t.Fatalf("0.05%% canary sampling rate outside statistical bounds: %d / %d (expected ~100)", hitCount, trials)
	}
}

func TestBlindShadowCanaryDisabledWhenUnconfiguredAndRequiresGoldenVerifier(t *testing.T) {
	nexusAddr, nexusPriv := testCanaryIdentity(t, 12)
	workerAddr, _ := testCanaryIdentity(t, 13)

	var probeHits int
	var probeMu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		probeMu.Lock()
		probeHits++
		probeMu.Unlock()
		writeSSEStream(w, []string{"GOLDEN_", "OK"}, true)
	}))
	defer srv.Close()

	// 1. Unconfigured canary without GoldenVerifier or GoldenProbes MUST fail Start() and never inject async probes (N-S3).
	unconfigured, err := NewBlindShadowCanary(Config{
		ChainID:       "trueopen-devnet-1",
		NexusOperator: nexusAddr,
		NexusPrivKey:  nexusPriv,
		ProbeRatePPM:  1_000_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := unconfigured.Start(); err == nil {
		t.Fatal("expected Start() to reject canary without configured GoldenVerifier callback (N-S3)")
	}
	target := WorkerTarget{ID: "w-1", OperatorAddr: workerAddr, Endpoint: srv.URL, SupportedModel: "Qwen/Qwen3.8-27B-FP8"}
	if unconfigured.MaybeInjectAsync([]WorkerTarget{target}) {
		t.Fatal("expected unconfigured MaybeInjectAsync to be a strict no-op (N-S3)")
	}
	probeMu.Lock()
	if probeHits != 0 {
		t.Fatalf("expected 0 probe hits on unconfigured canary, got %d", probeHits)
	}
	probeMu.Unlock()

	// 2. Configured canary with GoldenVerifier callback + Quarantine + registered GoldenProbe passes Start() and invokes callback.
	router, _ := affinity.NewRouter(affinity.RouterConfig{})
	var verifierCalled bool
	configured, err := NewBlindShadowCanary(Config{
		ChainID:       "trueopen-devnet-1",
		NexusOperator: nexusAddr,
		NexusPrivKey:  nexusPriv,
		ProbeRatePPM:  1_000_000,
		Quarantine:    router,
		GoldenVerifier: func(_ context.Context, _ WorkerTarget, _ GoldenProbeSpec, observedTokens int, outputText string, sawDone bool) (ViolationKind, float64, error) {
			verifierCalled = true
			if !sawDone || observedTokens < 2 || !strings.HasPrefix(outputText, "GOLDEN_OK") {
				return ViolationQuantizationOrModelSwap, 0, nil
			}
			return ViolationNone, 0, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := configured.Start(); err == nil {
		t.Fatal("expected Start() to reject canary before golden probes are registered")
	}
	if err := configured.RegisterGoldenProbe(GoldenProbeSpec{
		ProbeID:           "p1",
		Model:             "Qwen/Qwen3.8-27B-FP8",
		Messages:          []ProbeMessage{{Role: "user", Content: "check"}},
		MinExpectedTokens: 2,
	}); err != nil {
		t.Fatal(err)
	}
	if err := configured.Start(); err != nil {
		t.Fatalf("expected configured canary Start() to succeed: %v", err)
	}
	out, err := configured.ProbeWorkerNow(context.Background(), target)
	if err != nil || !out.Passed || !verifierCalled {
		t.Fatalf("expected GoldenVerifier callback to pass probe: out=%+v err=%v called=%v", out, err, verifierCalled)
	}
}
