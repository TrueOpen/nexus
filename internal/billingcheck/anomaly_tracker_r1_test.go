package billingcheck

import (
	"fmt"
	"math/big"
	"sync"
	"testing"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// exactBigIntBinomialUpperTailLessThanNeg10Pow is an independent exact rational reference
// implementation used strictly in tests to verify BinomialUpperTailLessThanNeg10Pow's
// O(N) zero-allocation recurrence across boundary regimes.
func exactBigIntBinomialUpperTailLessThanNeg10Pow(n, k uint32, pPPM uint64, negExp10 uint32) bool {
	if k == 0 || negExp10 == 0 {
		return false
	}
	if k > n {
		return true
	}
	if pPPM == 0 {
		return true
	}
	if pPPM >= ppmDenominator {
		return false
	}
	D := big.NewInt(int64(ppmDenominator))
	p := new(big.Int).SetUint64(pPPM)
	q := new(big.Int).SetUint64(ppmDenominator - pPPM)

	comb := new(big.Int).Binomial(int64(n), int64(k))
	pPow := new(big.Int).Exp(p, big.NewInt(int64(k)), nil)
	qPow := new(big.Int).Exp(q, big.NewInt(int64(n-k)), nil)

	sum := new(big.Int)
	term := new(big.Int)
	for j := k; j <= n; j++ {
		if j > k {
			comb.Mul(comb, big.NewInt(int64(n-j+1)))
			comb.Div(comb, big.NewInt(int64(j)))
			pPow.Mul(pPow, p)
			qPow.Div(qPow, q)
		}
		term.Mul(comb, pPow)
		term.Mul(term, qPow)
		sum.Add(sum, term)
	}
	scale := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(negExp10)), nil)
	lhs := new(big.Int).Mul(sum, scale)
	rhs := new(big.Int).Exp(D, big.NewInt(int64(n)), nil)
	return lhs.Cmp(rhs) < 0
}

// TestTC6Issue6TwoTierPauseExpiryReleaseWindowRefreshAndPassLift verifies all 4 Issue 6 requirements:
//
//	(a) 1st offense blocks for 30m (3,600 blocks) then releases cleanly (Paused == false) even though
//	    the pre-pause anomalous window orders are still present in the sliding ring;
//	(b) post-release honest orders never re-trigger pause and smoothly refresh the window back to 1.0x;
//	(c) post-release repeat offense triggers the 24h (172,800 blocks) second-tier pause and releases after 24h;
//	(d) OnAuditConcluded(PASS) immediately decrements K_{i,m} and lifts active pause and demotion.
func TestTC6Issue6TwoTierPauseExpiryReleaseWindowRefreshAndPassLift(t *testing.T) {
	newSeededTracker := func() *AnomalyTracker {
		tr := NewAnomalyTracker(AnomalyTrackerConfig{
			Enabled:                true,
			MinSamples:             100,
			WindowOrders:           200,
			ModelBreakerMinWorkers: 3,
			ModelBreakerShareBps:   2500,
		})
		for _, ref := range []string{"ref-1", "ref-2", "ref-3", "ref-4"} {
			for i := 0; i < 100; i++ {
				tr.RecordOrder(OrderBillingSample{
					TaskID:  fmt.Sprintf("%s-%d", ref, i),
					Worker:  ref,
					ModelID: "model-issue6",
					Height:  1000,
				})
			}
		}
		return tr
	}

	// ---- (a) & (b): 30m 1st pause -> clean release with old window intact -> honest window refresh to 1.0x ----
	trAB := newSeededTracker()
	for i := 0; i < 85; i++ {
		trAB.RecordOrder(OrderBillingSample{
			TaskID:  fmt.Sprintf("ab-clean-%d", i),
			Worker:  "w-recover",
			ModelID: "model-issue6",
			Height:  1000,
		})
	}
	var st WorkerBillingStatus
	for i := 0; i < 15; i++ {
		st = trAB.RecordOrder(OrderBillingSample{
			TaskID:       fmt.Sprintf("ab-sus-%d", i),
			Worker:       "w-recover",
			ModelID:      "model-issue6",
			Height:       1000,
			AnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
		})
	}
	firstEnd := uint64(1000) + DefaultPauseFirstBlocks
	if !st.Paused || st.MultiplierBps != PriorityMultiplierPausedBps || st.PausedUntilBlock != firstEnd {
		t.Fatalf("(a) expected 30m 1st pause until %d, got %+v", firstEnd, st)
	}
	for _, h := range []uint64{1000, 2500, firstEnd - 1} {
		cur := trAB.Status("model-issue6", "w-recover", h)
		if !cur.Paused || cur.MultiplierBps != PriorityMultiplierPausedBps || cur.PausedUntilBlock != firstEnd {
			t.Fatalf("(a) expected worker to remain paused at height %d (< %d), got %+v", h, firstEnd, cur)
		}
	}

	// At exact pause expiry height (firstEnd = 4600), zero new orders have arrived so all 15/100
	// pre-pause anomalies are still in the ring, yet Status() MUST release the miner (Paused == false)!
	released := trAB.Status("model-issue6", "w-recover", firstEnd)
	if released.Paused || released.PausedUntilBlock != 0 || released.MultiplierBps == PriorityMultiplierPausedBps {
		t.Fatalf("(a) expected clean release at pause expiry height %d with old window intact, got %+v", firstEnd, released)
	}
	if released.AnomalyCount != 15 || released.EvaluatedOrders != 100 || released.MultiplierBps != PriorityMultiplierHeavyBps {
		t.Fatalf("(a) expected released worker to start at 0.1x heavy weight (1000 bps) with 15/100 window, got %+v", released)
	}

	// (b) Feed 300 honest post-release orders across the 200-order sliding window:
	// NEVER re-pauses on any honest order, and refreshes smoothly 0.1x -> 0.5x -> 1.0x!
	sawMild := false
	for i := 0; i < 300; i++ {
		h := firstEnd + 1 + uint64(i)
		cur := trAB.RecordOrder(OrderBillingSample{
			TaskID:  fmt.Sprintf("ab-post-honest-%d", i),
			Worker:  "w-recover",
			ModelID: "model-issue6",
			Height:  h,
		})
		if cur.Paused || cur.MultiplierBps == PriorityMultiplierPausedBps {
			t.Fatalf("(b) honest post-release order %d at height %d must NEVER re-pause worker: %+v", i, h, cur)
		}
		if cur.MultiplierBps == PriorityMultiplierMildBps {
			sawMild = true
		}
	}
	finalHonest := trAB.Status("model-issue6", "w-recover", firstEnd+400)
	if !sawMild || finalHonest.Paused || finalHonest.AnomalyCount != 0 || finalHonest.MultiplierBps != PriorityMultiplierNormalBps {
		t.Fatalf("(b) expected honest orders to transition through 0.5x (sawMild=%v) back to 1.0x with 0 anomalies, got %+v", sawMild, finalHonest)
	}

	// ---- (c): Post-release repeat offense triggers 24h (172,800 blocks) pause and releases after 24h ----
	trC := newSeededTracker()
	for i := 0; i < 85; i++ {
		trC.RecordOrder(OrderBillingSample{
			TaskID:  fmt.Sprintf("c-clean-%d", i),
			Worker:  "w-repeat",
			ModelID: "model-issue6",
			Height:  1000,
		})
	}
	for i := 0; i < 15; i++ {
		trC.RecordOrder(OrderBillingSample{
			TaskID:       fmt.Sprintf("c-sus-%d", i),
			Worker:       "w-repeat",
			ModelID:      "model-issue6",
			Height:       1000,
			AnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
		})
	}
	if st1 := trC.Status("model-issue6", "w-repeat", firstEnd); st1.Paused {
		t.Fatalf("(c) expected release after 1st 30m pause at %d, got %+v", firstEnd, st1)
	}

	repeatHeight := firstEnd + 10
	st2 := trC.RecordOrder(OrderBillingSample{
		TaskID:       "c-post-release-offense",
		Worker:       "w-repeat",
		ModelID:      "model-issue6",
		Height:       repeatHeight,
		AnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
	})
	secondEnd := repeatHeight + DefaultPauseRepeatBlocks
	if !st2.Paused || st2.MultiplierBps != PriorityMultiplierPausedBps || !st2.AlertP1 || st2.PausedUntilBlock != secondEnd {
		t.Fatalf("(c) expected 24h repeat pause until %d, got %+v", secondEnd, st2)
	}
	if mid := trC.Status("model-issue6", "w-repeat", secondEnd-1); !mid.Paused {
		t.Fatalf("(c) expected worker still paused 1 block before 24h expiry, got %+v", mid)
	}
	after24h := trC.Status("model-issue6", "w-repeat", secondEnd)
	if after24h.Paused || after24h.PausedUntilBlock != 0 || after24h.MultiplierBps == PriorityMultiplierPausedBps {
		t.Fatalf("(c) expected worker to release cleanly after 24h repeat pause at height %d, got %+v", secondEnd, after24h)
	}

	// ---- (d): OnAuditConcluded(PASS) immediately decrements K_{i,m} and lifts active pause & demotion ----
	trD := newSeededTracker()
	for i := 0; i < 88; i++ {
		trD.RecordOrder(OrderBillingSample{
			TaskID:  fmt.Sprintf("d-clean-%d", i),
			Worker:  "w-passlift",
			ModelID: "model-issue6",
			Height:  2000,
		})
	}
	for i := 0; i < 12; i++ {
		st = trD.RecordOrder(OrderBillingSample{
			TaskID:       fmt.Sprintf("d-sus-%d", i),
			Worker:       "w-passlift",
			ModelID:      "model-issue6",
			Height:       2000,
			AnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH,
		})
	}
	if !st.Paused || st.PausedUntilBlock != 2000+DefaultPauseFirstBlocks {
		t.Fatalf("(d) expected active statistical pause at 12/100 anomalies, got %+v", st)
	}
	// Conclude PASS on 2 orders at height 2050 (well inside 30m pause window): 12/100 -> 10/100 (10.0% <= 10.5%) -> immediately unpauses to 0.1x!
	for i := 0; i < 2; i++ {
		st = trD.OnAuditConcluded(
			"model-issue6", "w-passlift", fmt.Sprintf("d-sus-%d", i),
			taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS, false, 2050,
		)
	}
	if st.Paused || st.PausedUntilBlock != 0 || st.AnomalyCount != 10 || st.MultiplierBps != PriorityMultiplierHeavyBps {
		t.Fatalf("(d) expected PASS write-back to immediately lift active pause to 1000 bps at 10/100, got %+v", st)
	}
	// Conclude PASS on 6 more orders (10/100 -> 4/100, P_tail > 1e-3): immediately lifts all demotion back to 1.0x (10000 bps)!
	for i := 2; i < 8; i++ {
		st = trD.OnAuditConcluded(
			"model-issue6", "w-passlift", fmt.Sprintf("d-sus-%d", i),
			taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS, false, 2060,
		)
	}
	if st.Paused || st.AnomalyCount != 4 || st.MultiplierBps != PriorityMultiplierNormalBps {
		t.Fatalf("(d) expected PASS write-back to immediately lift demotion to 10000 bps at 4/100, got %+v", st)
	}
	if hot := trD.Status("model-issue6", "w-passlift", 2060); hot != st {
		t.Fatalf("(d) lock-free Status() snapshot disagreed with OnAuditConcluded return: got %+v, want %+v", hot, st)
	}
}

// TestTC6Issue9RecurrenceBinomialExactnessAndLockFreeConcurrency verifies that the zero-allocation
// O(N) recurrence BinomialUpperTailLessThanNeg10Pow matches exact big.Int arithmetic across
// thousands of (n, k, pPPM, negExp10) points and passes concurrent read/write stress under -race.
func TestTC6Issue9RecurrenceBinomialExactnessAndLockFreeConcurrency(t *testing.T) {
	ns := []uint32{1, 10, 50, 100, 250, 500}
	ps := []uint64{0, 5_000, 10_000, 25_000, 50_000, 150_000, 500_000, 1_000_000}
	exps := []uint32{3, 5, 7}

	for _, n := range ns {
		maxK := min(n+1, uint32(120))
		for _, p := range ps {
			for _, e := range exps {
				for k := uint32(0); k <= maxK; k++ {
					got := BinomialUpperTailLessThanNeg10Pow(n, k, p, e)
					want := exactBigIntBinomialUpperTailLessThanNeg10Pow(n, k, p, e)
					if got != want {
						t.Fatalf("BinomialUpperTailLessThanNeg10Pow(n=%d, k=%d, pPPM=%d, negExp10=%d) = %v, exact big.Int = %v",
							n, k, p, e, got, want)
					}
				}
			}
		}
	}

	// Concurrent lock-free hot-path Status / WorkerBillingPriority / IsModelBreakerOpen under -race.
	tr := NewAnomalyTracker(AnomalyTrackerConfig{
		Enabled:                true,
		MinSamples:             100,
		WindowOrders:           500,
		ModelBreakerMinWorkers: 10,
	})
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			wName := fmt.Sprintf("worker-%d", id)
			for i := 0; i < 300; i++ {
				cls := taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED
				if i%17 == 0 {
					cls = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH
				}
				tid := fmt.Sprintf("t-%d-%d", id, i)
				tr.RecordOrder(OrderBillingSample{
					TaskID:       tid,
					Worker:       wName,
					ModelID:      "model-race",
					Height:       uint64(1000 + i),
					AnomalyClass: cls,
				})
				if cls != taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED && i%34 == 0 {
					tr.OnAuditConcluded("model-race", wName, tid, taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS, false, uint64(1001+i))
				}
			}
		}(g)
	}
	for r := 0; r < 8; r++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			wName := fmt.Sprintf("worker-%d", id%4)
			for i := 0; i < 2000; i++ {
				mult, paused := tr.WorkerBillingPriority("model-race", wName, uint64(1000+i))
				if paused && mult != 0 {
					t.Errorf("paused worker returned non-zero multiplier %d", mult)
				}
				_ = tr.IsModelBreakerOpen("model-race")
			}
		}(r)
	}
	wg.Wait()
}

func seedBenchmarkAnomalyTracker(numMiners, windowOrders int) (*AnomalyTracker, []string) {
	tr := NewAnomalyTracker(AnomalyTrackerConfig{
		Enabled:                true,
		MinSamples:             100,
		WindowOrders:           uint32(windowOrders),
		ModelBreakerMinWorkers: 50, // keep breaker closed so per-worker evaluation & breaker scan run fully
		ModelBreakerShareBps:   5000,
	})
	workers := make([]string, numMiners)
	for m := 0; m < numMiners; m++ {
		w := fmt.Sprintf("trueopen1benchminer%04d", m)
		workers[m] = w
		// Realistic fleet distribution:
		//  - 185 healthy miners (~0.4% anomaly rate, filtered by pre-filter!)
		//  - 10 mild-demotion miners (~3.0% anomaly rate)
		//  - 4 heavy-demotion miners (~6.0% anomaly rate)
		//  - 1 paused miner (~14.0% anomaly rate)
		anomalyEvery := 250
		switch {
		case m == numMiners-1:
			anomalyEvery = 7
		case m >= numMiners-5:
			anomalyEvery = 16
		case m >= numMiners-15:
			anomalyEvery = 33
		}
		for i := 0; i < windowOrders; i++ {
			cls := taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED
			if (i+1)%anomalyEvery == 0 {
				cls = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH
			}
			tr.RecordOrder(OrderBillingSample{
				TaskID:       fmt.Sprintf("%s-%d", w, i),
				Worker:       w,
				ModelID:      "model-bench-500",
				Height:       uint64(10_000 + i),
				AnomalyClass: cls,
			})
		}
	}
	return tr, workers
}

// BenchmarkAnomalyTrackerStatusHotPath measures the dispatch hot-path lookup
// (Status / WorkerBillingPriority) across 200 miners x N=500 window.
func BenchmarkAnomalyTrackerStatusHotPath(b *testing.B) {
	tr, workers := seedBenchmarkAnomalyTracker(200, 500)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		idx := 0
		for pb.Next() {
			w := workers[idx%len(workers)]
			idx++
			_, _ = tr.WorkerBillingPriority("model-bench-500", w, 10_600)
		}
	})
}

// BenchmarkAnomalyTrackerRecordAndModelBreaker measures RecordOrder (ring update +
// 200-miner median baseline + 200-miner model-breaker check + snapshot publish)
// across 200 miners x N=500 window.
func BenchmarkAnomalyTrackerRecordAndModelBreaker(b *testing.B) {
	tr, workers := seedBenchmarkAnomalyTracker(200, 500)
	var taskIDs [1024]string
	for i := range taskIDs {
		taskIDs[i] = fmt.Sprintf("bench-live-%d", i)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := workers[i%len(workers)]
		cls := taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED
		if i%50 == 0 {
			cls = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH
		}
		_ = tr.RecordOrder(OrderBillingSample{
			TaskID:       taskIDs[i&1023],
			Worker:       w,
			ModelID:      "model-bench-500",
			Height:       uint64(11_000 + (i / 10)),
			AnomalyClass: cls,
		})
	}
}
