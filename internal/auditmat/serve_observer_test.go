package auditmat

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

type observed struct {
	verifier string
	served   bool
	why      string
}

type recordingObserver struct{ got []observed }

func (o *recordingObserver) ObserveServe(_ []byte, verifier string, _ uint64, served bool, why string) {
	o.got = append(o.got, observed{verifier, served, why})
}

type panelFunc func() (bool, error)

func (f panelFunc) MayDownload(context.Context, []byte, string, uint32) (bool, error) { return f() }
func (panelFunc) InReferenceStage(context.Context, []byte) (bool, error)              { return false, nil }

// Package B: the serve ledger hears of every download this Task Builder
// failed after the caller was authenticated (its panel view unreadable, its
// own record or object missing), and nothing of the refusals the chain
// decides (no seat, another holder) or of an unauthenticated caller.
func TestDownloadOutcomesReachTheServeObserver(t *testing.T) {
	worker := mustSigner(t, 7)
	now := time.Unix(1_765_700_000, 0)
	task := bytes.Repeat([]byte{4}, 32)
	view := lockedView(task, taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, bytes.Repeat([]byte{0xa}, 32))
	view.Material.HolderBuilder = builderOp
	chain := &fakeChain{height: 100, views: map[string]*taskv1.V1AuditMaterialViewV1{hex.EncodeToString(task): view}}
	st, _ := OpenStore(t.TempDir())
	defer st.Close()
	panelOK, panelErr := true, error(nil)
	svc := New(Config{ChainID: "c4-chain", BuilderOperator: builderOp, Now: func() time.Time { return now }}, chain,
		&fakeKeys{keys: map[string]servicekey.Key{workerOp: {Signer: worker, Nonce: 3}}}, nil, nil,
		panelFunc(func() (bool, error) { return panelOK, panelErr }), st, nil, nil, nil)
	obs := &recordingObserver{}
	svc.SetServeObserver(obs)
	dl := &nexusv1.AuditDownloadRequestV1{SchemaVersion: 1, ChainId: "c4-chain", TaskId: task, VerifierOperatorAddress: workerOp,
		VerifyRound: 1, IssuedUnixMs: uint64(now.UnixMilli()), ServiceAuthorizationNonce: 3}
	dl.ServiceSignature = sign(t, worker, "nexus.v1.AuditDownloadRequestV1", dl)
	get := func() error {
		_, err := svc.GetAuditDownloadURL(context.Background(), connect.NewRequest(dl))
		return err
	}

	// The holder has no record of the locked material: its own fault.
	if err := get(); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("download: %v", err)
	}
	if len(obs.got) != 1 || obs.got[0].served || obs.got[0].verifier != workerOp {
		t.Fatalf("observed %+v", obs.got)
	}
	// The panel view could not be read: refused (Unavailable), and its fault.
	panelErr = ErrPanelUnknown
	if err := get(); connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("download with an unreadable panel: %v", err)
	}
	if len(obs.got) != 2 || obs.got[1].served {
		t.Fatalf("observed %+v", obs.got)
	}
	// No seat: the chain's refusal, not observed.
	panelErr, panelOK = nil, false
	if err := get(); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("download without a seat: %v", err)
	}
	// Another holder: NOT_HOLDER naming it, not observed.
	panelOK = true
	view.Material.HolderBuilder = otherBuilderOp
	if err := get(); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("download at a non-holder: %v", err)
	}
	// A bad signature: not observed.
	view.Material.HolderBuilder = builderOp
	bad := proto.Clone(dl).(*nexusv1.AuditDownloadRequestV1)
	bad.ServiceSignature = bytes.Repeat([]byte{1}, 64)
	if _, err := svc.GetAuditDownloadURL(context.Background(), connect.NewRequest(bad)); err == nil {
		t.Fatal("bad signature served")
	}
	if len(obs.got) != 2 {
		t.Fatalf("chain refusals or unauthenticated callers observed: %+v", obs.got)
	}
}
