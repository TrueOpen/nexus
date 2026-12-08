package chaincli

import (
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
)

// A node at a wire release with field 29 sends it; code generated before it keeps it as an
// unknown field, and the reader finds it there.
func TestWorkerBondOrderValueMultipleFromUnknownField(t *testing.T) {
	base, err := proto.Marshal(&hubv1.ServiceParamsV1{ObjectiveForgerySlashBps: 300, TaskLiabilityOrderCoverageBps: 10000})
	if err != nil {
		t.Fatal(err)
	}
	if got := WorkerBondOrderValueMultiple(&hubv1.ServiceParamsV1{}); got != 0 {
		t.Fatalf("absent = %d", got)
	}
	raw := protowire.AppendTag(append([]byte(nil), base...), WorkerBondOrderValueMultipleField, protowire.VarintType)
	raw = protowire.AppendVarint(raw, 400)
	var s hubv1.ServiceParamsV1
	if err := proto.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	if got := WorkerBondOrderValueMultiple(&s); got != 400 {
		t.Fatalf("multiple = %d, want 400", got)
	}
	if s.GetObjectiveForgerySlashBps() != 300 {
		t.Fatal("known fields lost")
	}
	if got := WorkerBondOrderValueMultiple(nil); got != 0 {
		t.Fatalf("nil = %d", got)
	}
}
