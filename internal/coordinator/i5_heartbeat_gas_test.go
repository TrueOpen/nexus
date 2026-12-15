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
	// An attestation: the Run A ones out of gas are covered.
	if got := unsimulatedGasReserve("MsgBatchAttestMaterialReceipts"); got != 180_000 {
		t.Fatalf("attest reserve = %d, want 180000", got)
	}
	if attestMaterialGasReserve < 137_452*13/10 {
		t.Fatalf("attest reserve %d below the measured gap + 30%%", attestMaterialGasReserve)
	}
	for _, c := range []struct{ sim, used uint64 }{{43_162, 76_228}, {122_841, 182_080}, {44_488, 181_940}, {43_172, 180_357}} {
		if gas := s.gasFromSimulation("MsgBatchAttestMaterialReceipts", chaincli.SimResult{OK: true, GasEstimate: c.sim}); gas < c.used*13/10 {
			t.Fatalf("attest gas %d for sim %d does not cover %d x 1.3", gas, c.sim, c.used)
		}
	}
	// Other kinds without a reserve are unchanged.
	if got := unsimulatedGasReserve("MsgSubmitInferReceipt"); got != 0 {
		t.Fatalf("receipt reserve %d", got)
	}
}
