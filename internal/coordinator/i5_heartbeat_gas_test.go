package coordinator

import (
	"testing"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
)

// I5: a heartbeat is signed with room for the outage-clock path its simulation may not take
// (Run A: simulated at about 43,100 gas, 76,167 used, out of gas).
func TestI5HeartbeatReservesTheClockPath(t *testing.T) {
	if got := unsimulatedGasReserve("MsgBuilderHeartbeat"); got != 45_000 {
		t.Fatalf("heartbeat reserve = %d, want 45000", got)
	}
	if heartbeatClockGasReserve < (76_167-43_094)*13/10 {
		t.Fatalf("reserve %d below the measured gap + 30%%", heartbeatClockGasReserve)
	}
	s := &defaultSubmitter{chainCfg: config.ChainConfig{GasLimit: 1_000_000}}
	gas := s.gasFromSimulation("MsgBuilderHeartbeat", chaincli.SimResult{OK: true, GasEstimate: 43_094})
	if gas < 78_560 || gas != 114_522+estimatedGasHeadroom {
		t.Fatalf("heartbeat gas %d does not cover the 78,560 measured", gas)
	}
	// Other kinds without a reserve are unchanged.
	if got := unsimulatedGasReserve("MsgSubmitInferReceipt"); got != 0 {
		t.Fatalf("receipt reserve %d", got)
	}
}
