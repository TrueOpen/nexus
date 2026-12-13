package auditmat

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

func TestChainPanelAuthorizesSeatsAndTheReferenceStage(t *testing.T) {
	task := bytes.Repeat([]byte{7}, 32)
	view := &taskv1.V1AuditMaterialViewV1{TaskId: task, AuditKnown: true, Sampled: true,
		Panel: &taskv1.V1PanelAssignmentState{TaskId: task, PrimaryVerifiers: []string{"v1", "v2", "v3"},
			SeatOccupants: []string{"v1", "sub", ""}, BackupIndependentVerifiers: []string{"sub", "idle"}},
		ReferenceVerifiers: []string{"ref1", "ref2"}}
	chain := &fakeChain{views: map[string]*taskv1.V1AuditMaterialViewV1{hex.EncodeToString(task): view}}
	p := ChainPanel{Chain: chain}
	ctx := context.Background()
	may := func(who string) bool {
		ok, err := p.MayDownload(ctx, task, who, 1)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	for who, want := range map[string]bool{
		"v1": true, "sub": true, // seat occupants, the activated substitute included
		"v2":   false, // drawn but missed: no longer holds a seat
		"idle": false, // a substitute that was not activated
		"ref1": false, // a reference Verifier outside the reference stage
		"":     false, "stranger": false,
	} {
		if got := may(who); got != want {
			t.Fatalf("%q: may download %v, want %v", who, got, want)
		}
	}
	if stage, _ := p.InReferenceStage(ctx, task); stage {
		t.Fatal("reference stage reported while the panel is open")
	}
	view.Panel.AwaitingReferenceArb = true
	if !may("ref1") || !may("ref2") || may("ref3") || !may("v1") {
		t.Fatal("reference stage: only seat occupants and the registered reference Verifiers may download")
	}
	if stage, _ := p.InReferenceStage(ctx, task); !stage {
		t.Fatal("reference stage not reported")
	}
}

// No panel, another task's panel, or a failed query: no download, and the
// reference stage is reported open so that nothing is ruled against the Worker.
func TestChainPanelFailsClosed(t *testing.T) {
	task := bytes.Repeat([]byte{8}, 32)
	cases := map[string]*fakeChain{
		"no view":  {views: map[string]*taskv1.V1AuditMaterialViewV1{}},
		"no panel": {views: map[string]*taskv1.V1AuditMaterialViewV1{hex.EncodeToString(task): {TaskId: task}}},
		"other task's panel": {views: map[string]*taskv1.V1AuditMaterialViewV1{hex.EncodeToString(task): {TaskId: task,
			Panel: &taskv1.V1PanelAssignmentState{TaskId: bytes.Repeat([]byte{9}, 32), SeatOccupants: []string{"v1"}}}}},
		"query error": {viewErr: errors.New("unavailable")},
	}
	for name, chain := range cases {
		p := ChainPanel{Chain: chain}
		if ok, err := p.MayDownload(context.Background(), task, "v1", 1); ok || err != nil {
			t.Fatalf("%s: may download %v %v", name, ok, err)
		}
		if stage, err := p.InReferenceStage(context.Background(), task); !stage || err != nil {
			t.Fatalf("%s: reference stage %v %v", name, stage, err)
		}
	}
}
