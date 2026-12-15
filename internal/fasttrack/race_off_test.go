//go:build !race

package fasttrack

// raceDetectorOn reports that this test binary runs under the race detector,
// whose instrumentation makes wall-clock latency budgets meaningless.
const raceDetectorOn = false
