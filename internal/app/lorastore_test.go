package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/lorastore"
	"github.com/TrueOpen/nexus/internal/taskdata"
)

type fakeLoraVerifier struct {
	requester    string
	verifyErr    error
	registration string
	gotMethod    string
}

func (f *fakeLoraVerifier) VerifyCortexServiceRequest(_ context.Context, r taskdata.RequestAuthV1, rpcMethod string) (string, uint64, error) {
	f.gotMethod = rpcMethod
	if r.RequesterKind != taskdata.RequesterKindCortexService {
		return "", 0, errors.New("kind")
	}
	return f.requester, 100, f.verifyErr
}

func (f *fakeLoraVerifier) Profile(context.Context, string, uint32) (chaincli.ProfileState, error) {
	return chaincli.ProfileState{AnchorRegistrationHash: "0x" + f.registration}, nil
}

type fakeRefs map[string][]lorastore.Ref

func (f fakeRefs) Refs(sha string) ([]lorastore.Ref, error) {
	return f[sha], nil
}

type fakePreDispatch map[string]string // taskID -> winner worker

func (f fakePreDispatch) HasActivePreDispatchTicket(taskIDHex string, workerOperator string) bool {
	return f[taskIDHex] == workerOperator
}

type fakePanelQuerier map[string]chaincli.AnchorPanel

func (f fakePanelQuerier) QueryAnchorPanel(_ context.Context, taskID string) (chaincli.AnchorPanel, error) {
	p, ok := f[taskID]
	if !ok {
		return chaincli.AnchorPanel{}, chaincli.ErrNotFound
	}
	return p, nil
}

func TestLoraDownloadAuth(t *testing.T) {
	reg := strings.Repeat("11", 32)
	model := strings.Repeat("ab", 32)
	sha := strings.Repeat("cd", 32)
	taskID := strings.Repeat("ef", 32)
	req := lorastore.DownloadRequest{SHA256: sha, ModelID: model, ProfileVersion: 1, RPCMethod: lorastore.RPCMethodGetLoraFile,
		Auth: lorastore.RequestAuthJSON{RequestNonce: strings.Repeat("00", 32), Signature: strings.Repeat("00", 64)}}
	httpReq, _ := http.NewRequest(http.MethodGet, "/", nil)

	refs := fakeRefs{sha: {{SessionID: "sess-1", TaskID: taskID}}}
	panels := fakePanelQuerier{
		taskID: {
			AuditMode: chaincli.AnchorAuditModePanel,
			Round:     2,
			Rounds: []chaincli.AnchorPanelRound{{
				Round:            2,
				AssignmentHeight: 102, // drawn at H+2!
				Members:          []string{"trueopen1panelv1", "trueopen1panelv2", "trueopen1panelv3"},
			}},
		},
	}
	parts := loraParticipantSource{
		preDispatch: fakePreDispatch{taskID: "trueopen1winnerworker"},
		panels:      panels,
	}

	// 1. WinnerWorker holding live PreDispatchTicket is admitted!
	verifier := &fakeLoraVerifier{requester: "trueopen1winnerworker", registration: reg}
	auth := loraDownloadAuth{verifier: verifier, refs: refs, participants: parts}
	if who, err := auth.AuthorizeDownload(httpReq, req, lorastore.Meta{Checked: []string{reg}}); err != nil || who != "trueopen1winnerworker" {
		t.Fatalf("PreDispatchTicket WinnerWorker rejected: %q %v", who, err)
	}
	if verifier.gotMethod != lorastore.RPCMethodGetLoraFile {
		t.Fatalf("verified against %q", verifier.gotMethod)
	}

	// 2. Drawn H+2 3-Verifier Panel member is admitted!
	verifier.requester = "trueopen1panelv2"
	if who, err := auth.AuthorizeDownload(httpReq, req, lorastore.Meta{Checked: []string{reg}}); err != nil || who != "trueopen1panelv2" {
		t.Fatalf("drawn H+2 3-Verifier Panel member rejected: %q %v", who, err)
	}

	// 3. Registered miner who declared ModelSupport for the model MUST be rejected with ErrNotTaskParticipant (403 Forbidden)!
	verifier.requester = "trueopen1modelsupportminer"
	if _, err := auth.AuthorizeDownload(httpReq, req, lorastore.Meta{Checked: []string{reg}}); !errors.Is(err, lorastore.ErrNotTaskParticipant) {
		t.Fatalf("ModelSupport-only non-participant miner must be rejected with ErrNotTaskParticipant, got %v", err)
	}

	// 4. Unchecked profile registration is rejected.
	verifier.requester = "trueopen1winnerworker"
	if _, err := auth.AuthorizeDownload(httpReq, req, lorastore.Meta{Checked: []string{strings.Repeat("22", 32)}}); err == nil {
		t.Fatal("a profile the file was not checked against was admitted")
	}

	// 5. Chain unavailability surfaces as Temporary() -> 503 Retry-After.
	verifier.verifyErr = taskdata.ErrAuthorityUnavailable
	_, err := auth.AuthorizeDownload(httpReq, req, lorastore.Meta{Checked: []string{reg}})
	var temporary interface{ Temporary() bool }
	if !errors.As(err, &temporary) || !temporary.Temporary() {
		t.Fatalf("an unavailable chain is temporary: %v", err)
	}
}

type fakeLoraTasks struct {
	height uint64
	tasks  map[string]chaincli.OnChainTask
}

func (f fakeLoraTasks) Task(_ context.Context, key chaincli.TaskKey) (chaincli.OnChainTask, error) {
	task, ok := f.tasks[key.TaskID]
	if !ok {
		return chaincli.OnChainTask{}, chaincli.ErrNotFound
	}
	return task, nil
}

func (f fakeLoraTasks) LatestHeight(context.Context) (uint64, error) { return f.height, nil }

// A file is deleted once every task naming it is final for the retention, a file no task named only
// after the orphan TTL, and never while a task naming it is open or the chain cannot answer.
func TestLoraCollectorSweep(t *testing.T) {
	st, err := lorastore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	put := func(body string) string {
		sum := sha256.Sum256([]byte(body))
		sha := hex.EncodeToString(sum[:])
		if _, err := st.Put(sha, bytes.NewReader([]byte(body)), []string{strings.Repeat("11", 32)}); err != nil {
			t.Fatal(err)
		}
		return sha
	}
	finalOld, open, orphan := put("final"), put("open"), put("orphan")
	for _, ref := range []struct{ sha, task string }{{finalOld, "t-final"}, {open, "t-final"}, {open, "t-open"}} {
		if err := st.AddRef(ref.sha, "s", ref.task); err != nil {
			t.Fatal(err)
		}
	}
	final := chaincli.OnChainTask{}
	final.Settlement.FinalityStatus, final.Settlement.TaskFinalityHeight = "FINAL", 100
	tasks := fakeLoraTasks{height: 100 + 2000, tasks: map[string]chaincli.OnChainTask{"t-final": final, "t-open": {}}}
	c := newLoraCollector(st, tasks, config.LoraStoreConfig{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if n := c.sweep(context.Background()); n != 1 {
		t.Fatalf("deleted %d, want the file whose only task is final", n)
	}
	if _, err := st.Meta(finalOld); !errors.Is(err, lorastore.ErrNotFound) {
		t.Fatalf("final file kept: %v", err)
	}
	if refs, err := st.Refs(open); err != nil || len(refs) != 1 || refs[0].TaskID != "t-open" {
		t.Fatalf("refs of the file of an open task: %+v %v", refs, err)
	}
	if _, err := st.Meta(orphan); err != nil {
		t.Fatalf("a young orphan was deleted: %v", err)
	}
	c.now = func() time.Time { return time.Now().Add(config.DefaultLoraOrphanTTL + time.Hour) }
	if n := c.sweep(context.Background()); n != 1 {
		t.Fatalf("deleted %d after the orphan TTL, want the orphan", n)
	}
	if _, err := st.Meta(open); err != nil {
		t.Fatalf("the file of an open task was deleted: %v", err)
	}
	// Within the retention after finality the file stays.
	tasks.height = 100 + 10
	keep := put("recent")
	if err := st.AddRef(keep, "s", "t-final"); err != nil {
		t.Fatal(err)
	}
	c.tasks = tasks
	c.sweep(context.Background())
	if _, err := st.Meta(keep); err != nil {
		t.Fatalf("a file deleted within the retention: %v", err)
	}
}
