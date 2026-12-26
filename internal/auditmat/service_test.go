package auditmat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/wire/auditmaterial"
	"github.com/TrueOpen/wire/dispatch"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/c4heartbeat"
	"github.com/TrueOpen/nexus/internal/s3lock"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
)

// ---- fakes -------------------------------------------------------------------

const builderOp = "trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz"

type fakeChain struct {
	mu        sync.Mutex
	height    uint64
	views     map[string]*taskv1.V1AuditMaterialViewV1
	facts     map[string]TaskFacts
	builders  map[string][]string
	viewErr   error
	factsErr  error
	heightErr error
}

func (c *fakeChain) LatestHeight(context.Context) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.heightErr != nil {
		return 0, c.heightErr
	}
	return c.height, nil
}

func (c *fakeChain) setHeight(h uint64) {
	c.mu.Lock()
	c.height = h
	c.mu.Unlock()
}

func (c *fakeChain) AuditMaterial(_ context.Context, id []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.viewErr != nil {
		return nil, c.viewErr
	}
	v, ok := c.views[hex.EncodeToString(id)]
	if !ok {
		return nil, fmt.Errorf("%w: task", ErrNotFound)
	}
	return proto.Clone(v).(*taskv1.V1AuditMaterialViewV1), nil
}

func (c *fakeChain) view(id []byte) *taskv1.V1AuditMaterialViewV1 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.views[hex.EncodeToString(id)]
}

func (c *fakeChain) Facts(_ context.Context, id []byte) (TaskFacts, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.factsErr != nil {
		return TaskFacts{}, c.factsErr
	}
	return c.facts[hex.EncodeToString(id)], nil
}

func (c *fakeChain) TaskBuilders(_ context.Context, id []byte) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b, ok := c.builders[hex.EncodeToString(id)]; ok {
		return b, nil
	}
	return []string{builderOp}, nil
}

type fakeKeys struct {
	mu    sync.Mutex
	keys  map[string]servicekey.Key
	err   error
	calls int
}

func (k *fakeKeys) VerifyRequest(_ context.Context, _ string, operator string, nonce uint64, digest [32]byte, sig []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.calls++
	if k.err != nil {
		return k.err
	}
	key, ok := k.keys[operator]
	if !ok || key.Nonce != nonce {
		return errors.New("no such key")
	}
	return dispatch.VerifyDigestSignature(key.Signer.PubKeyCompressed(), digest[:], sig)
}

type fakeFetcher struct {
	mu      sync.Mutex
	key     *auditmaterial.Key
	calls   int
	offline bool
	targets []KeyTarget
}

func (f *fakeFetcher) FetchAuditKey(_ context.Context, target KeyTarget, _ []byte) (auditmaterial.Key, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.targets = append(f.targets, target)
	if f.offline || f.key == nil {
		return auditmaterial.Key{}, errors.New("worker offline")
	}
	return *f.key, nil
}

type allowPanel struct{}

func (allowPanel) MayDownload(context.Context, []byte, string, uint32) (bool, error) {
	return true, nil
}
func (allowPanel) InReferenceStage(context.Context, []byte) (bool, error) { return false, nil }

type fakeAttester struct {
	attests  []*taskv1.MsgBatchAttestMaterialReceipts
	disputes []*taskv1.MsgResolveMaterialDispute
}

func (a *fakeAttester) Address() string { return "trueopen1builderservice" }
func (a *fakeAttester) SendAttest(_ context.Context, m *taskv1.MsgBatchAttestMaterialReceipts) error {
	a.attests = append(a.attests, m)
	return nil
}
func (a *fakeAttester) SendDispute(_ context.Context, m *taskv1.MsgResolveMaterialDispute) error {
	a.disputes = append(a.disputes, m)
	return nil
}

func mustSigner(t *testing.T, fill byte) signer.Signer {
	t.Helper()
	s, err := signer.NewFromHex(hex.EncodeToString(bytes.Repeat([]byte{fill}, 32)), "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sign(t *testing.T, s signer.Signer, name string, m proto.Message) []byte {
	t.Helper()
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	d, err := dispatch.SigningDigest(name, raw)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.SignDigest(d)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// ---- hermetic unit tests --------------------------------------------------------

func TestPhaseAwaitsMatchesTheChainPhases(t *testing.T) {
	view := func(phase taskv1.V1MaterialPhaseV1, awaitingReupload bool) *taskv1.V1AuditMaterialViewV1 {
		return &taskv1.V1AuditMaterialViewV1{AuditKnown: true, Sampled: true, MaterialKnown: true,
			Material: &taskv1.MaterialLockState{Phase: phase, AwaitingReuploadReceipt: awaitingReupload}}
	}
	cases := []struct {
		v      *taskv1.V1AuditMaterialViewV1
		reup   bool
		awaits bool
	}{
		{view(taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_UPLOAD, false), false, true},
		{view(taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_UPLOAD, false), true, false},
		{view(taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_REUPLOAD, true), true, true},
		{view(taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_REUPLOAD, true), false, false},
		{view(taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_LATE, false), false, true},
		{view(taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_LATE, true), true, true},
		{view(taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_LATE, true), false, false},
		{view(taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, false), false, false},
		{&taskv1.V1AuditMaterialViewV1{AuditKnown: true, Sampled: true, MaterialKnown: true, Conclusion: taskv1.AuditConclusionV1(1),
			Material: &taskv1.MaterialLockState{Phase: taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_UPLOAD}}, false, false},
	}
	for i, c := range cases {
		if got := phaseAwaits(c.v, c.reup); got != c.awaits {
			t.Fatalf("case %d: %v", i, got)
		}
	}
}

type authRig struct {
	svc    *Service
	keys   *fakeKeys
	chain  *fakeChain
	worker signer.Signer
	now    time.Time
}

func newAuthRig(t *testing.T) *authRig {
	r := &authRig{worker: mustSigner(t, 7), now: time.Unix(1_765_700_000, 0)}
	r.chain = &fakeChain{height: 100, views: map[string]*taskv1.V1AuditMaterialViewV1{}}
	r.keys = &fakeKeys{keys: map[string]servicekey.Key{workerOp: {Signer: r.worker, Nonce: 3}}}
	r.svc = New(Config{ChainID: "c4-chain", BuilderOperator: builderOp, Now: func() time.Time { return r.now }}, r.chain,
		r.keys, nil, nil, nil, nil, nil, nil, nil)
	return r
}

func (r *authRig) ticket(t *testing.T) *nexusv1.AuditUploadTicketRequestV1 {
	m := &nexusv1.AuditUploadTicketRequestV1{SchemaVersion: 1, ChainId: "c4-chain", TaskId: bytes.Repeat([]byte{1}, 32),
		WorkerOperatorAddress: workerOp, BundleCipherSha256: bytes.Repeat([]byte{2}, 32),
		BundleSizeBytes: 100, IssuedUnixMs: uint64(r.now.UnixMilli()), ServiceAuthorizationNonce: 3}
	m.ServiceSignature = sign(t, r.worker, "nexus.v1.AuditUploadTicketRequestV1", m)
	return m
}

func TestRequestAuthenticationRefusesForgeriesAsBusinessErrors(t *testing.T) {
	r := newAuthRig(t)
	other := mustSigner(t, 8)
	cases := map[string]func(m *nexusv1.AuditUploadTicketRequestV1){
		"wrong signer": func(m *nexusv1.AuditUploadTicketRequestV1) {
			m.ServiceSignature = sign(t, other, "nexus.v1.AuditUploadTicketRequestV1", m)
		},
		"wrong chain": func(m *nexusv1.AuditUploadTicketRequestV1) {
			m.ChainId = "x"
			m.ServiceSignature = sign(t, r.worker, "nexus.v1.AuditUploadTicketRequestV1", m)
		},
		"stale request": func(m *nexusv1.AuditUploadTicketRequestV1) {
			m.IssuedUnixMs -= 600_000
			m.ServiceSignature = sign(t, r.worker, "nexus.v1.AuditUploadTicketRequestV1", m)
		},
		"wrong nonce": func(m *nexusv1.AuditUploadTicketRequestV1) {
			m.ServiceAuthorizationNonce = 4
			m.ServiceSignature = sign(t, r.worker, "nexus.v1.AuditUploadTicketRequestV1", m)
		},
		"tampered after signing": func(m *nexusv1.AuditUploadTicketRequestV1) {
			m.BundleSizeBytes++
		},
	}
	for name, mutate := range cases {
		m := r.ticket(t)
		mutate(m)
		if _, err := r.svc.IssueAuditUploadTicket(context.Background(), connect.NewRequest(m)); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	st := r.svc.Monitor().Stats(100, r.now)
	if st.Internal != 0 || st.Business != len(cases) {
		t.Fatalf("forgeries must count as business rejects, got %+v", st)
	}
}

// H1: what a caller can provoke is a business reject, never an internal
// error of the Builder.
func TestCallerProvokedFailuresAreBusinessRejects(t *testing.T) {
	cases := map[string]func(t *testing.T, r *authRig) *nexusv1.AuditUploadTicketRequestV1{
		"garbage worker address": func(t *testing.T, r *authRig) *nexusv1.AuditUploadTicketRequestV1 {
			m := r.ticket(t)
			// The signed projection itself refuses such an address, so the
			// signature is whatever the caller sent.
			m.WorkerOperatorAddress = "not-an-address"
			r.keys.err = fmt.Errorf("lookup: %w", servicekey.ErrAuthority) // what the hub's InvalidArgument became
			return m
		},
		"address of another chain": func(t *testing.T, r *authRig) *nexusv1.AuditUploadTicketRequestV1 {
			m := r.ticket(t)
			m.WorkerOperatorAddress = "cosmos1rfjz7r3u8t65teavh5utquj3kwvsj983vv6j8m"
			return m
		},
		"unknown task": func(t *testing.T, r *authRig) *nexusv1.AuditUploadTicketRequestV1 {
			return r.ticket(t) // the fake chain has no view: NotFound
		},
		"chain says invalid argument": func(t *testing.T, r *authRig) *nexusv1.AuditUploadTicketRequestV1 {
			r.chain.viewErr = connect.NewError(connect.CodeInvalidArgument, errors.New("bad task id"))
			return r.ticket(t)
		},
		"caller went away during a key lookup": func(t *testing.T, r *authRig) *nexusv1.AuditUploadTicketRequestV1 {
			r.keys.err = fmt.Errorf("lookup: %w", servicekey.ErrAuthority)
			return r.ticket(t)
		},
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			r := newAuthRig(t)
			m := build(t, r)
			ctx := context.Background()
			if name == "caller went away during a key lookup" {
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			}
			if _, err := r.svc.IssueAuditUploadTicket(ctx, connect.NewRequest(m)); err == nil {
				t.Fatal("accepted")
			}
			if st := r.svc.Monitor().Stats(100, r.now); st.Internal != 0 || st.Signer != 0 || st.Business != 1 {
				t.Fatalf("counted as a Builder fault: %+v", st)
			}
			if name == "garbage worker address" && r.keys.calls != 0 {
				t.Fatal("a malformed address reached the chain key lookup")
			}
		})
	}
	// A genuine chain outage on a key lookup is a Builder fault.
	r := newAuthRig(t)
	r.keys.err = fmt.Errorf("lookup: %w", servicekey.ErrAuthority)
	_, _ = r.svc.IssueAuditUploadTicket(context.Background(), connect.NewRequest(r.ticket(t)))
	if st := r.svc.Monitor().Stats(100, r.now); st.Internal != 1 {
		t.Fatalf("chain outage not counted: %+v", st)
	}
}

func TestFaultClassification(t *testing.T) {
	svc := New(Config{}, &fakeChain{}, &fakeKeys{}, nil, nil, nil, nil, nil, nil, nil)
	live := context.Background()
	gone, cancel := context.WithCancel(live)
	cancel()
	cases := []struct {
		name     string
		ctx      context.Context
		err      error
		business bool
	}{
		{"not found", live, fmt.Errorf("%w: x", ErrNotFound), true},
		{"connect not found", live, connect.NewError(connect.CodeNotFound, errors.New("x")), true},
		{"invalid argument", live, connect.NewError(connect.CodeInvalidArgument, errors.New("x")), true},
		{"failed precondition", live, connect.NewError(connect.CodeFailedPrecondition, errors.New("x")), true},
		{"s3 412 conflict", live, &s3lock.Error{Status: 412}, true},
		{"s3 404", live, &s3lock.Error{Status: 404}, true},
		{"s3 403", live, &s3lock.Error{Status: 403}, true},
		{"caller cancelled", gone, &s3lock.Error{Status: 503}, true},
		{"s3 503", live, &s3lock.Error{Status: 503}, false},
		{"s3 transport", live, errors.New("dial tcp: connection refused"), false},
		{"chain unavailable", live, connect.NewError(connect.CodeUnavailable, errors.New("x")), false},
		{"chain deadline", live, connect.NewError(connect.CodeDeadlineExceeded, errors.New("x")), false},
	}
	for _, c := range cases {
		got := outcomeOf(svc.fault(c.ctx, c.name, c.err))
		if (got == c4heartbeat.OutcomeBusiness) != c.business || got == c4heartbeat.OutcomeSigner {
			t.Fatalf("%s: outcome %v", c.name, got)
		}
	}
}

func TestStoreCommitIsOnePhaseCompareAndWrite(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	// Concurrent commits of eight different bundles in one phase: one wins.
	var wg sync.WaitGroup
	var mu sync.Mutex
	wins, taken := 0, 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			b := fmt.Sprintf("%064x", i+1)
			_, existing, err := st.Commit(Record{TaskID: "t1", BundleHash: b}, OutboxEntry{TaskID: "t1", BundleHash: b})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil && !existing:
				wins++
			case errors.Is(err, ErrPhaseTaken):
				taken++
			default:
				t.Errorf("commit %d: %v %v", i, existing, err)
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 || taken != 7 {
		t.Fatalf("wins %d taken %d", wins, taken)
	}
	records, _ := st.TaskRecords("t1")
	entries, _ := st.Outbox(0)
	if len(records) != 1 || len(entries) != 1 {
		t.Fatalf("%d records, %d outbox entries", len(records), len(entries))
	}
	// The same bundle again returns the stored record and writes nothing.
	got, existing, err := st.Commit(Record{TaskID: "t1", BundleHash: records[0].BundleHash, ReceivedHeightHint: 99},
		OutboxEntry{TaskID: "t1", BundleHash: records[0].BundleHash})
	if err != nil || !existing || got.ReceivedHeightHint != 0 {
		t.Fatalf("replay: %v %v %+v", existing, err, got)
	}
	// A re-upload phase takes a second record; a second re-upload request
	// (new requested height) a third.
	for _, p := range []Phase{{IsReupload: true, RequestedHeight: 50}, {IsReupload: true, RequestedHeight: 80}} {
		b := fmt.Sprintf("%064x", p.RequestedHeight)
		if _, existing, err := st.Commit(Record{TaskID: "t1", BundleHash: b, IsReupload: true, ReuploadRequestedHeight: p.RequestedHeight},
			OutboxEntry{TaskID: "t1", BundleHash: b}); err != nil || existing {
			t.Fatalf("phase %+v: %v %v", p, existing, err)
		}
	}
	if records, _ := st.TaskRecords("t1"); len(records) != 3 {
		t.Fatalf("%d records", len(records))
	}
	if err := st.DeleteRecord("t1", records[0].BundleHash); err != nil {
		t.Fatal(err)
	}
	if _, found, _ := st.Record("t1", records[0].BundleHash); found {
		t.Fatal("record not deleted")
	}
	if entries, _ := st.Outbox(0); len(entries) != 2 {
		t.Fatalf("record delete must drop only its own outbox entries: %d left", len(entries))
	}
}

func lockedView(task []byte, phase taskv1.V1MaterialPhaseV1, bundle []byte) *taskv1.V1AuditMaterialViewV1 {
	return &taskv1.V1AuditMaterialViewV1{TaskId: task, AuditKnown: true, Sampled: true, MaterialKnown: true, DrawHeight: 10,
		Material: &taskv1.MaterialLockState{Phase: phase, BundleHash: bundle}}
}

// H2: an entry the chain must refuse, or no longer needs, leaves the outbox.
func TestOutboxDropsWhatTheChainRefuses(t *testing.T) {
	a, b := bytes.Repeat([]byte{0xa}, 32), bytes.Repeat([]byte{0xb}, 32)
	entry := func(bundle []byte, reupload bool, at uint64) OutboxEntry {
		return OutboxEntry{BundleHash: hex.EncodeToString(bundle), IsReupload: reupload, LockedAtHeight: at}
	}
	reupload := lockedView(nil, taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_REUPLOAD, a)
	reupload.Material.AwaitingReuploadReceipt, reupload.Material.ReuploadUsed, reupload.Material.ReuploadRequestedHeight = true, true, 500
	concluded := lockedView(nil, taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_UPLOAD, nil)
	concluded.Conclusion = taskv1.AuditConclusionV1(1)
	cases := []struct {
		name string
		view *taskv1.V1AuditMaterialViewV1
		e    OutboxEntry
		drop bool
	}{
		{"awaited first upload", lockedView(nil, taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_UPLOAD, nil), entry(a, false, 9), false},
		{"locked with this bundle", lockedView(nil, taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, a), entry(a, false, 9), true},
		{"locked with another bundle", lockedView(nil, taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, b), entry(a, false, 9), true},
		{"concluded", concluded, entry(a, false, 9), true},
		{"first upload while a re-upload is awaited", reupload, entry(b, false, 600), true},
		{"re-upload at the request height", reupload, entry(b, true, 500), true},
		{"re-upload after the request", reupload, entry(b, true, 501), false},
	}
	for _, c := range cases {
		if got, _ := outboxDrop(c.view, c.e); got != c.drop {
			t.Fatalf("%s: drop %v", c.name, got)
		}
	}

	// FlushOutbox removes them; a task the chain no longer knows too.
	st, _ := OpenStore(t.TempDir())
	defer st.Close()
	chain := &fakeChain{height: 700, views: map[string]*taskv1.V1AuditMaterialViewV1{}}
	svc := New(Config{}, chain, &fakeKeys{}, nil, nil, nil, st, nil, nil, nil)
	task := func(i byte) []byte { return bytes.Repeat([]byte{i}, 32) }
	chain.views[hex.EncodeToString(task(1))] = lockedView(task(1), taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, b)
	chain.views[hex.EncodeToString(task(2))] = lockedView(task(2), taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_UPLOAD, nil)
	for i := byte(1); i <= 3; i++ {
		_, _, _ = st.Commit(Record{TaskID: hex.EncodeToString(task(i)), BundleHash: hex.EncodeToString(a)},
			OutboxEntry{TaskID: hex.EncodeToString(task(i)), BundleHash: hex.EncodeToString(a), LockedAtHeight: 9, EnqueuedUnixMs: 1})
	}
	att := &fakeAttester{}
	if n, err := svc.FlushOutbox(context.Background(), att); err != nil || n != 1 {
		t.Fatalf("flush: %d %v", n, err)
	}
	entries, _ := st.Outbox(0)
	if len(entries) != 1 || entries[0].TaskID != hex.EncodeToString(task(2)) {
		t.Fatalf("outbox after flush: %+v", entries)
	}
}

// S1/M4: the cleanup keeps the bundle the chain locked and its key, and
// drops every other one.
func TestRecordStaleKeepsTheLockedBundle(t *testing.T) {
	a, b := bytes.Repeat([]byte{0xa}, 32), bytes.Repeat([]byte{0xb}, 32)
	first := Record{BundleHash: hex.EncodeToString(a)}
	second := Record{BundleHash: hex.EncodeToString(b), IsReupload: true, ReuploadRequestedHeight: 500}
	reupload := lockedView(nil, taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_REUPLOAD, a)
	reupload.Material.AwaitingReuploadReceipt, reupload.Material.ReuploadRequestedHeight = true, 500
	secondRequest := proto.Clone(reupload).(*taskv1.V1AuditMaterialViewV1)
	secondRequest.Material.ReuploadRequestedHeight = 900
	cases := []struct {
		name  string
		view  *taskv1.V1AuditMaterialViewV1
		rec   Record
		stale bool
	}{
		{"awaiting upload", lockedView(nil, taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_UPLOAD, nil), first, false},
		{"locked: this bundle", lockedView(nil, taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, a), first, false},
		{"locked: another bundle", lockedView(nil, taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, b), first, true},
		{"re-upload awaited: old locked bundle", reupload, first, false},
		{"re-upload awaited: pending candidate", reupload, second, false},
		{"re-upload awaited again: old candidate", secondRequest, second, true},
		{"re-upload locked: old bundle", lockedView(nil, taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, b), first, true},
	}
	for _, c := range cases {
		if got := recordStale(c.view, c.rec, 100, DefaultLifecycleCap); got != c.stale {
			t.Fatalf("%s: stale %v", c.name, got)
		}
	}
	if !recordStale(lockedView(nil, taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, a), first, 10+DefaultLifecycleCap+1, DefaultLifecycleCap) {
		t.Fatal("past the lifecycle cap the material must go")
	}
}

// L2: a task the chain no longer knows is cleaned once its draw height plus
// the lifecycle cap passed, never before.
func TestCleanupOfATaskTheChainForgot(t *testing.T) {
	st, _ := OpenStore(t.TempDir())
	defer st.Close()
	mirror, err := OpenKeyStore(t.TempDir(), false, "")
	if err != nil {
		t.Fatal(err)
	}
	chain := &fakeChain{height: 1000, views: map[string]*taskv1.V1AuditMaterialViewV1{}}
	svc := New(Config{KeyMirror: mirror}, chain, &fakeKeys{}, nil, nil, nil, st, nil, nil, nil)
	rec := Record{TaskID: "aa", BundleHash: "bb", DrawHeight: 900, ReceivedHeightHint: 950}
	if _, _, err := st.Commit(rec, OutboxEntry{TaskID: "aa", BundleHash: "bb"}); err != nil {
		t.Fatal(err)
	}
	k, _ := auditmaterial.NewKey()
	svc.holdKey(keyID("aa", "bb"), k)
	if n, _ := svc.Cleanup(context.Background(), 1000); n != 0 {
		t.Fatal("cleaned before the cap")
	}
	chain.setHeight(1901)
	if n, err := svc.Cleanup(context.Background(), 1000); err != nil || n != 1 {
		t.Fatalf("cleanup: %d %v", n, err)
	}
	if svc.HasKey("aa", "bb") || mirror.Has(keyID("aa", "bb")) {
		t.Fatal("key kept")
	}
	if records, _ := st.Records(); len(records) != 0 {
		t.Fatal("record kept")
	}
}

// M6: a data center is down only after three consecutive failed probes.
func TestDCProbeNeedsThreeConsecutiveFailures(t *testing.T) {
	now := time.Unix(1_765_700_000, 0)
	svc := New(Config{Now: func() time.Time { return now }}, &fakeChain{}, &fakeKeys{}, nil, nil, nil, nil,
		[]*DC{{ID: "dc1"}}, nil, nil)
	if !svc.DCProbeHealthy(now) {
		t.Fatal("unhealthy before the first probe")
	}
	svc.recordProbe("dc1", true)
	for i := 1; i <= 2; i++ {
		now = now.Add(c4heartbeat.ProbeFreshness)
		svc.recordProbe("dc1", false)
		if !svc.DCProbeHealthy(now) {
			t.Fatalf("down after %d failures", i)
		}
	}
	svc.recordProbe("dc1", true)
	svc.recordProbe("dc1", false)
	svc.recordProbe("dc1", false)
	if !svc.DCProbeHealthy(now) {
		t.Fatal("a success must reset the count")
	}
	svc.recordProbe("dc1", false)
	if svc.DCProbeHealthy(now) {
		t.Fatal("three consecutive failures must mark the data center down")
	}
	// A stalled prober (no answer at all) also counts as down.
	svc.recordProbe("dc1", true)
	if svc.DCProbeHealthy(now.Add((ProbeFailuresMax + 2) * c4heartbeat.ProbeFreshness)) {
		t.Fatal("no probe result for five periods must count as down")
	}
}

// H2: a re-upload receipt is signed only above the re-upload request height.
func TestHeightAboveWaitsForTheNextBlock(t *testing.T) {
	chain := &fakeChain{height: 500}
	svc := New(Config{HeightWait: 2 * time.Second, HeightPoll: 5 * time.Millisecond}, chain, &fakeKeys{}, nil, nil, nil, nil, nil, nil, nil)
	go func() {
		time.Sleep(50 * time.Millisecond)
		chain.setHeight(501)
	}()
	h, err := svc.heightAbove(context.Background(), 500)
	if err != nil || h != 501 {
		t.Fatalf("height %d %v", h, err)
	}
	chain.setHeight(500)
	svc = New(Config{HeightWait: 30 * time.Millisecond, HeightPoll: 5 * time.Millisecond}, chain, &fakeKeys{}, nil, nil, nil, nil, nil, nil, nil)
	_, err = svc.heightAbove(context.Background(), 500)
	if outcomeOf(err) != c4heartbeat.OutcomeBusiness || connect.CodeOf(connectErr(err)) != connect.CodeAborted {
		t.Fatalf("a stalled chain must ask for a retry, got %v", err)
	}
}

// ---- SeaweedFS integration (C4_SEAWEED_ENDPOINT) ------------------------------------

type rig struct {
	t        *testing.T
	svc      *Service
	chain    *fakeChain
	fetcher  *fakeFetcher
	att      *fakeAttester
	mirror   *KeyStore
	store    *Store
	worker   signer.Signer
	workerOp string
	builder  signer.Signer
	task     []byte
	input    []byte
	key      auditmaterial.Key
	envelope []byte
	s3       *s3lock.Client
}

const workerOp = "trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz"

var testCertPin = bytes.Repeat([]byte{0xce}, 32)

func seaweedClient(t *testing.T) *s3lock.Client {
	t.Helper()
	endpoint := os.Getenv("C4_SEAWEED_ENDPOINT")
	if endpoint == "" {
		t.Skip("C4_SEAWEED_ENDPOINT not set")
	}
	s3 := &s3lock.Client{Endpoint: endpoint, Region: "eu-central-1", Bucket: "audit-bucket",
		Admin:      s3lock.Credentials{AccessKey: "AKIA_TRUEOPEN_ADMIN", SecretKey: "SECRET_TRUEOPEN_ADMIN_KEY_0123456789"},
		Uploader:   s3lock.Credentials{AccessKey: "AKIA_MINER_STAGING", SecretKey: "SECRET_MINER_STAGING_KEY_0123456789"},
		Downloader: s3lock.Credentials{AccessKey: "AKIA_VERIFIER_READ", SecretKey: "SECRET_VERIFIER_READ_KEY_0123456789"}}
	if err := s3.CreateLockedBucket(context.Background()); err != nil && !s3lock.IsStatus(err, 409) {
		t.Fatal(err)
	}
	return s3
}

var taskCounter struct {
	sync.Mutex
	n int
}

func newRig(t *testing.T, output []byte, knownOutput []byte) *rig {
	t.Helper()
	s3 := seaweedClient(t)
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	mirror, err := OpenKeyStore(t.TempDir(), false, "")
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, worker: mustSigner(t, 7), workerOp: workerOp, builder: mustSigner(t, 9), att: &fakeAttester{}, mirror: mirror, store: store, s3: s3}
	taskCounter.Lock()
	taskCounter.n++
	n := taskCounter.n
	taskCounter.Unlock()
	r.task = make([]byte, 32)
	copy(r.task, []byte(strconv.FormatInt(time.Now().UnixNano(), 10)+"-"+strconv.Itoa(n)))
	r.input = []byte("the order input")
	r.key, r.envelope = r.seal(output)
	th := hex.EncodeToString(r.task)
	facts := TaskFacts{Worker: workerOp, InputHashKnown: true, InputHash: sha256.Sum256(r.input), MaxPlainBytes: 1 << 20}
	if knownOutput != nil {
		facts.OutputKnown, facts.OutputHash, facts.OutputSize = true, sha256.Sum256(knownOutput), uint64(len(knownOutput))
	}
	r.chain = &fakeChain{height: 1000, views: map[string]*taskv1.V1AuditMaterialViewV1{th: {
		TaskId: r.task, AuditKnown: true, Sampled: true, DrawHeight: 990, MaterialKnown: true, Worker: workerOp,
		Material: &taskv1.MaterialLockState{Worker: workerOp, Phase: taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_UPLOAD},
	}}, facts: map[string]TaskFacts{th: facts}, builders: map[string][]string{}}
	k := r.key
	r.fetcher = &fakeFetcher{key: &k}
	r.svc = r.newService()
	return r
}

// newService builds the service over the rig's store and key mirror (a
// restart is a second call).
func (r *rig) newService() *Service {
	return New(Config{ChainID: "c4-chain", BuilderOperator: builderOp, HeightWait: 2 * time.Second, HeightPoll: 5 * time.Millisecond,
		KeyMirror: r.mirror}, r.chain,
		&fakeKeys{keys: map[string]servicekey.Key{workerOp: {Signer: r.worker, Nonce: 5}}},
		servicekey.Static(r.builder, 11), r.fetcher, allowPanel{}, r.store, []*DC{{ID: "eu-ams-dc1", S3: r.s3}}, c4heartbeat.NewMonitor(), nil)
}

func (r *rig) seal(output []byte) (auditmaterial.Key, []byte) {
	key, _ := auditmaterial.NewKey()
	packed, _ := auditmaterial.Pack(auditmaterial.Bundle{Files: []auditmaterial.File{{Name: auditmaterial.InputName, Data: r.input}, {Name: auditmaterial.OutputName, Data: output}}})
	var tid [32]byte
	copy(tid[:], r.task)
	env, _ := auditmaterial.Seal("c4-chain", tid, key, packed)
	return key, env
}

func (r *rig) ticketFor(envelope []byte, isReupload bool) (*nexusv1.AuditUploadTicketResponseV1, error) {
	sum := sha256.Sum256(envelope)
	req := &nexusv1.AuditUploadTicketRequestV1{SchemaVersion: 1, ChainId: "c4-chain", TaskId: r.task, WorkerOperatorAddress: r.workerOp,
		BundleCipherSha256: sum[:], BundleSizeBytes: uint64(len(envelope)), IsReupload: isReupload,
		IssuedUnixMs: uint64(time.Now().UnixMilli()), ServiceAuthorizationNonce: 5}
	req.ServiceSignature = sign(r.t, r.worker, "nexus.v1.AuditUploadTicketRequestV1", req)
	resp, err := r.svc.IssueAuditUploadTicket(context.Background(), connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

func (r *rig) put(ticket *nexusv1.AuditUploadTicketResponseV1, envelope []byte) {
	t := r.t
	put, _ := http.NewRequest(http.MethodPut, ticket.GetPutUrl(), bytes.NewReader(envelope))
	for _, h := range ticket.GetRequiredHeaders() {
		if h.GetName() == "Content-Length" {
			put.ContentLength = int64(len(envelope))
			continue
		}
		put.Header.Set(h.GetName(), h.GetValue())
	}
	resp, err := http.DefaultClient.Do(put)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("upload: %v %v", err, resp)
	}
	resp.Body.Close()
}

func (r *rig) confirmReq(nonce []byte, key auditmaterial.Key) *nexusv1.AuditUploadConfirmRequestV1 {
	conf := &nexusv1.AuditUploadConfirmRequestV1{SchemaVersion: 1, ChainId: "c4-chain", TaskId: r.task, WorkerOperatorAddress: r.workerOp,
		UploadNonce: nonce, AuditKey: key.Bytes(), IssuedUnixMs: uint64(time.Now().UnixMilli()), ServiceAuthorizationNonce: 5,
		KeyServiceEndpoint: "https://worker.example:7443", KeyServiceTlsCertSha256: testCertPin}
	conf.ServiceSignature = sign(r.t, r.worker, "nexus.v1.AuditUploadConfirmRequestV1", conf)
	return conf
}

func (r *rig) confirm(nonce []byte, key auditmaterial.Key) (*nexusv1.AuditUploadConfirmResponseV1, error) {
	out, err := r.svc.ConfirmAuditMaterialUpload(context.Background(), connect.NewRequest(r.confirmReq(nonce, key)))
	if err != nil {
		return nil, err
	}
	return out.Msg, nil
}

// upload runs ticket, PUT and confirm of the rig's own bundle.
func (r *rig) upload(isReupload bool) *nexusv1.AuditUploadConfirmResponseV1 {
	r.t.Helper()
	ticket, err := r.ticketFor(r.envelope, isReupload)
	if err != nil {
		r.t.Fatalf("ticket: %v", err)
	}
	r.put(ticket, r.envelope)
	out, err := r.confirm(ticket.GetUploadNonce(), r.key)
	if err != nil {
		r.t.Fatalf("confirm: %v", err)
	}
	return out
}

// lockOnChain plays the chain locking the outbox entry.
func (r *rig) lockOnChain(receipt *taskv1.SignedMaterialReceiptV1) {
	r.chain.mu.Lock()
	defer r.chain.mu.Unlock()
	v := r.chain.views[hex.EncodeToString(r.task)]
	v.Material.Phase = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED
	v.Material.BundleHash = receipt.GetMaterialBundleHash()
	v.Material.SizeBytes = receipt.GetMaterialSizeBytes()
	v.Material.KeyFingerprint = receipt.GetAuditKeyFingerprint()
	v.Material.LockedHeight = receipt.GetReceivedHeightHint()
	v.Material.AwaitingReuploadReceipt = false
}

func (r *rig) download() (*nexusv1.AuditDownloadResponseV1, error) {
	dl := &nexusv1.AuditDownloadRequestV1{SchemaVersion: 1, ChainId: "c4-chain", TaskId: r.task, VerifierOperatorAddress: workerOp,
		VerifyRound: 1, IssuedUnixMs: uint64(time.Now().UnixMilli()), ServiceAuthorizationNonce: 5}
	dl.ServiceSignature = sign(r.t, r.worker, "nexus.v1.AuditDownloadRequestV1", dl)
	got, err := r.svc.GetAuditDownloadURL(context.Background(), connect.NewRequest(dl))
	if err != nil {
		return nil, err
	}
	return got.Msg, nil
}

func TestSeaweedConfirmSignsAReceiptAfterTheWAL(t *testing.T) {
	r := newRig(t, []byte("the output"), []byte("the output"))
	out := r.upload(false)
	receipt := out.GetReceipt()
	if receipt == nil || out.GetFailedCheckItem() != 0 {
		t.Fatalf("no receipt: item %d", out.GetFailedCheckItem())
	}
	// The receipt verifies under the Builder key with the wire projection.
	raw, _ := proto.Marshal(receipt)
	digest, err := dispatch.SigningDigest("task.v1.SignedMaterialReceiptV1", raw)
	if err != nil {
		t.Fatal(err)
	}
	if err := dispatch.VerifyDigestSignature(r.builder.PubKeyCompressed(), digest[:], receipt.GetBuilderServiceSignature()); err != nil {
		t.Fatalf("receipt signature: %v", err)
	}
	var tid [32]byte
	copy(tid[:], r.task)
	fp := auditmaterial.Fingerprint("c4-chain", tid, r.key)
	if !bytes.Equal(receipt.GetAuditKeyFingerprint(), fp[:]) || receipt.GetLockedVersionId() == "" || receipt.GetServiceAuthorizationNonce() != 11 {
		t.Fatal("receipt fields")
	}
	th, bh := hex.EncodeToString(r.task), hex.EncodeToString(receipt.GetMaterialBundleHash())
	// The record is durable before the receipt, carries no key, and keeps
	// the Worker's signed key endpoint; the key is in the ramfs mirror.
	rec, found, err := r.store.Record(th, bh)
	if err != nil || !found || rec.LockedVersionID != receipt.GetLockedVersionId() {
		t.Fatal("record missing")
	}
	if rec.KeyServiceEndpoint != "https://worker.example:7443" || rec.KeyServiceCertSHA256 != hex.EncodeToString(testCertPin) {
		t.Fatalf("key endpoint not recorded: %+v", rec)
	}
	if !r.mirror.Has(keyID(th, bh)) {
		t.Fatal("key not mirrored to ramfs")
	}
	// Outbox: one attestation, then nothing once the chain shows the lock.
	if n, err := r.svc.FlushOutbox(context.Background(), r.att); err != nil || n != 1 {
		t.Fatalf("flush: %d %v", n, err)
	}
	item := r.att.attests[0].GetItems()[0]
	if item.GetLockedAtHeight() != receipt.GetReceivedHeightHint() || !bytes.Equal(item.GetAuditKeyFingerprint(), fp[:]) {
		t.Fatal("attestation does not match the receipt")
	}
	r.lockOnChain(receipt)
	if _, err := r.svc.FlushOutbox(context.Background(), r.att); err != nil {
		t.Fatal(err)
	}
	if entries, _ := r.store.Outbox(0); len(entries) != 0 {
		t.Fatal("outbox entry kept after the lock")
	}

	// A restart keeps the key (ramfs mirror): no fetch from the Worker.
	r.svc = r.newService()
	got, err := r.download()
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	if r.fetcher.calls != 0 {
		t.Fatal("the key was fetched although the ramfs mirror kept it")
	}
	if !bytes.Contains([]byte(got.GetGetUrl()), []byte("versionId="+receipt.GetLockedVersionId())) {
		t.Fatal("download address not pinned to the locked version")
	}
	resp, err := http.Get(got.GetGetUrl())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Equal(body, r.envelope) {
		t.Fatal("download returned other bytes")
	}

	// Mirror lost too (machine reboot): fetched back from the Worker at the
	// endpoint it signed, verified, held and mirrored again.
	r.svc.DropKeys()
	if _, err := r.download(); err != nil {
		t.Fatalf("download after losing the key: %v", err)
	}
	if r.fetcher.calls != 1 || r.fetcher.targets[0].Endpoint != "https://worker.example:7443" || !bytes.Equal(r.fetcher.targets[0].CertSHA256, testCertPin) {
		t.Fatalf("fetch target %+v", r.fetcher.targets)
	}
	if !r.svc.HasKey(th, bh) || !r.mirror.Has(keyID(th, bh)) {
		t.Fatal("fetched key not held and mirrored")
	}

	// Worker key wrong after a restart: the download fails (no blame).
	r.svc.DropKeys()
	wrong := r.key
	wrong.K[0] ^= 1
	r.fetcher.key = &wrong
	if _, err := r.download(); err == nil {
		t.Fatal("a key with another fingerprint was accepted")
	}

	// Recheck: object intact, Worker offline, own key gone -> infra; Worker
	// back -> false report.
	r.fetcher.offline = true
	ruling, err := r.svc.Recheck(context.Background(), r.task)
	if err != nil || ruling.Outcome != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_INFRA_OUTAGE_EXTEND {
		t.Fatalf("recheck with no key: %v %v", ruling.Outcome, err)
	}
	r.fetcher.offline = false
	k := r.key
	r.fetcher.key = &k
	ruling, err = r.svc.ResolveDispute(context.Background(), r.att, r.task, "trueopen1reporter")
	if err != nil || ruling.Outcome != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT {
		t.Fatalf("recheck with the Worker key: %v %v", ruling.Outcome, err)
	}
	if len(r.att.disputes) != 1 || r.att.disputes[0].GetSubmitterAddress() != r.att.Address() {
		t.Fatal("ruling not submitted")
	}

	// Conclusion: the key is zeroed (memory and ramfs), the version deleted
	// with bypass.
	r.chain.mu.Lock()
	r.chain.views[th].Conclusion = taskv1.AuditConclusionV1(1)
	r.chain.mu.Unlock()
	if n, err := r.svc.Cleanup(context.Background(), 0); err != nil || n != 1 {
		t.Fatalf("cleanup: %d %v", n, err)
	}
	if r.svc.HasKey(th, bh) || r.mirror.Has(keyID(th, bh)) {
		t.Fatal("key kept after the conclusion")
	}
	if _, err := r.s3.GetVersion(context.Background(), rec.LockedKey, rec.LockedVersionID, rec.SizeBytes); !s3lock.IsStatus(err, 404) {
		t.Fatalf("locked version still readable: %v", err)
	}
}

// S1: two tickets with two different bundles for the same task and phase,
// confirmed concurrently: one receipt, one record, one outbox entry.
func TestSeaweedTwoTicketsTwoBundlesGiveOneReceipt(t *testing.T) {
	r := newRig(t, []byte("output A"), nil)
	keyB, envB := r.seal([]byte("output B"))
	tA, err := r.ticketFor(r.envelope, false)
	if err != nil {
		t.Fatal(err)
	}
	tB, err := r.ticketFor(envB, false)
	if err != nil {
		t.Fatal(err)
	}
	r.put(tA, r.envelope)
	r.put(tB, envB)
	var wg sync.WaitGroup
	results := make([]*nexusv1.AuditUploadConfirmResponseV1, 2)
	errs := make([]error, 2)
	for i, c := range []struct {
		nonce []byte
		key   auditmaterial.Key
	}{{tA.GetUploadNonce(), r.key}, {tB.GetUploadNonce(), keyB}} {
		wg.Add(1)
		go func(i int, nonce []byte, key auditmaterial.Key) {
			defer wg.Done()
			results[i], errs[i] = r.confirm(nonce, key)
		}(i, c.nonce, c.key)
	}
	wg.Wait()
	receipts := 0
	for i := range results {
		if errs[i] == nil && results[i].GetReceipt() != nil {
			receipts++
			continue
		}
		if connect.CodeOf(errs[i]) != connect.CodeFailedPrecondition {
			t.Fatalf("losing confirmation %d: %v", i, errs[i])
		}
	}
	if receipts != 1 {
		t.Fatalf("%d receipts for one task phase", receipts)
	}
	th := hex.EncodeToString(r.task)
	records, _ := r.store.TaskRecords(th)
	entries, _ := r.store.Outbox(0)
	if len(records) != 1 || len(entries) != 1 {
		t.Fatalf("%d records, %d outbox entries", len(records), len(entries))
	}
	if st := r.svc.Monitor().Stats(r.chain.height, time.Now()); st.Internal != 0 || st.Signer != 0 {
		t.Fatalf("a refused second bundle counted as a Builder fault: %+v", st)
	}
	// A further ticket for a third bundle in the same phase is refused.
	_, envC := r.seal([]byte("output C"))
	if _, err := r.ticketFor(envC, false); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("ticket for another bundle: %v", err)
	}
	// The losing bundle's locked object was deleted.
	var loser []byte
	if records[0].BundleHash == hex.EncodeToString(sha256Bytes(r.envelope)) {
		loser = sha256Bytes(envB)
	} else {
		loser = sha256Bytes(r.envelope)
	}
	if _, _, err := r.s3.Head(context.Background(), lockedKeyOf(builderOp, th, hex.EncodeToString(loser)), ""); !s3lock.IsStatus(err, 404) {
		t.Fatalf("losing bundle still locked: %v", err)
	}
}

// S1: the confirmation reply is lost; a retry with the same bundle (same
// nonce, or a fresh ticket) returns the very same receipt.
func TestSeaweedLostReplyRetryReturnsTheSameReceipt(t *testing.T) {
	r := newRig(t, []byte("the output"), nil)
	ticket, err := r.ticketFor(r.envelope, false)
	if err != nil {
		t.Fatal(err)
	}
	r.put(ticket, r.envelope)
	first, err := r.confirm(ticket.GetUploadNonce(), r.key)
	if err != nil || first.GetReceipt() == nil {
		t.Fatalf("confirm: %v", err)
	}
	want, _ := proto.Marshal(first.GetReceipt())
	// Same nonce again.
	again, err := r.confirm(ticket.GetUploadNonce(), r.key)
	if err != nil {
		t.Fatalf("retry with the same nonce: %v", err)
	}
	if got, _ := proto.Marshal(again.GetReceipt()); !bytes.Equal(got, want) {
		t.Fatal("retry returned another receipt")
	}
	// A fresh ticket and upload of the same bundle.
	t2, err := r.ticketFor(r.envelope, false)
	if err != nil {
		t.Fatalf("second ticket for the same bundle: %v", err)
	}
	r.put(t2, r.envelope)
	third, err := r.confirm(t2.GetUploadNonce(), r.key)
	if err != nil {
		t.Fatalf("retry with a fresh ticket: %v", err)
	}
	if got, _ := proto.Marshal(third.GetReceipt()); !bytes.Equal(got, want) {
		t.Fatal("fresh-ticket retry returned another receipt")
	}
	// Another key on the same nonce gets nothing.
	other, _ := auditmaterial.NewKey()
	if _, err := r.confirm(ticket.GetUploadNonce(), other); err == nil {
		t.Fatal("a retry under another key got a receipt")
	}
	if entries, _ := r.store.Outbox(0); len(entries) != 1 {
		t.Fatalf("%d outbox entries", len(entries))
	}
	if st := r.svc.Monitor().Stats(r.chain.height, time.Now()); st.Internal != 0 {
		t.Fatalf("retries counted as internal errors: %+v", st)
	}
}

// H2 + S1 + M4: a re-upload is signed above the request height; once the
// chain locks it, the earlier bundle, its object and its key are removed and
// the locked one stays.
func TestSeaweedReuploadAfterTheRequestReplacesTheOldBundle(t *testing.T) {
	r := newRig(t, []byte("first"), nil)
	firstReceipt := r.upload(false).GetReceipt()
	r.lockOnChain(firstReceipt)
	th := hex.EncodeToString(r.task)
	bundleA := hex.EncodeToString(firstReceipt.GetMaterialBundleHash())
	recA, _, _ := r.store.Record(th, bundleA)
	// The chain asks for a re-upload at the current height.
	r.chain.mu.Lock()
	v := r.chain.views[th]
	v.Material.Phase = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_REUPLOAD
	v.Material.AwaitingReuploadReceipt, v.Material.ReuploadUsed, v.Material.ReuploadRequestedHeight = true, true, r.chain.height
	request := r.chain.height
	r.chain.mu.Unlock()
	r.key, r.envelope = r.seal([]byte("second"))
	go func() {
		time.Sleep(100 * time.Millisecond)
		r.chain.setHeight(request + 1)
	}()
	second := r.upload(true).GetReceipt()
	if second == nil || !second.GetIsReupload() || second.GetReceivedHeightHint() <= request {
		t.Fatalf("re-upload receipt %v", second)
	}
	// Before the chain locks it both bundles are kept.
	if n, _ := r.svc.Cleanup(context.Background(), 0); n != 0 {
		t.Fatal("cleanup removed a bundle before the re-upload was locked")
	}
	r.lockOnChain(second)
	if n, err := r.svc.Cleanup(context.Background(), 0); err != nil || n != 1 {
		t.Fatalf("cleanup: %d %v", n, err)
	}
	bundleB := hex.EncodeToString(second.GetMaterialBundleHash())
	if _, found, _ := r.store.Record(th, bundleA); found || r.svc.HasKey(th, bundleA) || r.mirror.Has(keyID(th, bundleA)) {
		t.Fatal("old bundle record or key kept")
	}
	if _, found, _ := r.store.Record(th, bundleB); !found || !r.svc.HasKey(th, bundleB) || !r.mirror.Has(keyID(th, bundleB)) {
		t.Fatal("the locked bundle or its key was removed")
	}
	if _, err := r.s3.GetVersion(context.Background(), recA.LockedKey, recA.LockedVersionID, recA.SizeBytes); !s3lock.IsStatus(err, 404) {
		t.Fatalf("old locked version still readable: %v", err)
	}
	if _, err := r.download(); err != nil {
		t.Fatalf("download of the locked re-upload: %v", err)
	}
}

// M4: an uploaded but never confirmed staging object is swept 240 blocks
// after its ticket.
func TestSeaweedUnconfirmedStagingIsSwept(t *testing.T) {
	r := newRig(t, []byte("o"), nil)
	ticket, err := r.ticketFor(r.envelope, false)
	if err != nil {
		t.Fatal(err)
	}
	r.put(ticket, r.envelope)
	key := stagingKeyOf(builderOp, hex.EncodeToString(ticket.GetUploadNonce()), hex.EncodeToString(r.task))
	if _, _, err := r.s3.Head(context.Background(), key, ""); err != nil {
		t.Fatalf("staging object missing: %v", err)
	}
	r.chain.setHeight(1000 + StagingSweepBlocks)
	_, _ = r.svc.Cleanup(context.Background(), 0)
	if _, _, err := r.s3.Head(context.Background(), key, ""); err != nil {
		t.Fatalf("swept too early: %v", err)
	}
	r.chain.setHeight(1000 + StagingSweepBlocks + 1)
	_, _ = r.svc.Cleanup(context.Background(), 0)
	if _, _, err := r.s3.Head(context.Background(), key, ""); !s3lock.IsStatus(err, 404) {
		t.Fatalf("staging object not swept: %v", err)
	}
	if tickets, _ := r.store.Tickets(); len(tickets) != 0 {
		t.Fatal("ticket record kept")
	}
}

// H2: only a selected Task Builder of the task issues tickets.
func TestSeaweedOnlyASelectedTaskBuilderServesTheTask(t *testing.T) {
	r := newRig(t, []byte("o"), nil)
	r.chain.mu.Lock()
	r.chain.builders[hex.EncodeToString(r.task)] = []string{"trueopen1someoneelse"}
	r.chain.mu.Unlock()
	if _, err := r.ticketFor(r.envelope, false); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("ticket at a Builder not selected for the task: %v", err)
	}
	if st := r.svc.Monitor().Stats(r.chain.height, time.Now()); st.Internal != 0 || st.Business != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestSeaweedBadBundleIsRefusedWithItsCheckAndDeleted(t *testing.T) {
	r := newRig(t, []byte("the output"), []byte("another output"))
	out := r.upload(false)
	if out.GetReceipt() != nil || out.GetFailedCheckItem() != auditmaterial.ItemOutput {
		t.Fatalf("bad bundle: receipt=%v item=%d", out.GetReceipt() != nil, out.GetFailedCheckItem())
	}
	if records, _ := r.store.TaskRecords(hex.EncodeToString(r.task)); len(records) != 0 {
		t.Fatal("refused bundle recorded")
	}
	if st := r.svc.Monitor().Stats(1000, time.Now()); st.Internal != 0 || st.Business != 1 {
		t.Fatalf("a refused bundle is a business reject: %+v", st)
	}
	// Input mismatch is check 2.
	r2 := newRig(t, []byte("o"), nil)
	r2.chain.mu.Lock()
	f := r2.chain.facts[hex.EncodeToString(r2.task)]
	f.InputHash[0] ^= 1
	r2.chain.facts[hex.EncodeToString(r2.task)] = f
	r2.chain.mu.Unlock()
	if out := r2.upload(false); out.GetFailedCheckItem() != auditmaterial.ItemInput {
		t.Fatalf("input mismatch: item %d", out.GetFailedCheckItem())
	}
}

// Bytes that changed in the storage are not the Worker's invalid bundle: naming a failed check would
// stop it from going to the next Task Builder.
func TestSeaweedChangedStoredBytesNameNoFailedCheck(t *testing.T) {
	r := newRig(t, []byte("the output"), nil)
	ticket, err := r.ticketFor(r.envelope, false)
	if err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(r.envelope)
	changed[len(changed)-1] ^= 1
	r.put(ticket, changed)
	out, err := r.confirm(ticket.GetUploadNonce(), r.key)
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || out != nil {
		t.Fatalf("changed bytes: %v, %v", out, err)
	}
	if records, _ := r.store.TaskRecords(hex.EncodeToString(r.task)); len(records) != 0 {
		t.Fatal("changed bundle recorded")
	}
	if st := r.svc.Monitor().Stats(1000, time.Now()); st.Internal != 0 {
		t.Fatalf("%+v", st)
	}
	// The honest bundle still goes through afterwards.
	if out := r.upload(false); out.GetReceipt() == nil {
		t.Fatalf("no receipt after the retry: item %d", out.GetFailedCheckItem())
	}
}

func TestSeaweedReuploadPhaseMustMatch(t *testing.T) {
	r := newRig(t, []byte("o"), nil)
	if _, err := r.ticketFor(r.envelope, true); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("re-upload ticket in the first-upload phase: %v", err)
	}
}

// H1: a signer failure is the one confirmation error the gate counts as a
// signer fault.
func TestSeaweedSignerFailureIsCounted(t *testing.T) {
	r := newRig(t, []byte("o"), nil)
	r.svc.signer = nil
	ticket, err := r.ticketFor(r.envelope, false)
	if err != nil {
		t.Fatal(err)
	}
	r.put(ticket, r.envelope)
	if _, err := r.confirm(ticket.GetUploadNonce(), r.key); err == nil {
		t.Fatal("receipt without a signer")
	}
	if st := r.svc.Monitor().Stats(r.chain.height, time.Now()); st.Signer != 1 {
		t.Fatalf("%+v", st)
	}
}

// ---- C4 code audit round 2 N1: only the holding Task Builder serves ---------

const otherBuilderOp = "trueopen1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3rsxm9a"

// A Task Builder that does not hold the locked object answers NOT_HOLDER
// naming the holder (never NotFound, which a Verifier would read as
// unavailable) and does not rule on it.
func TestNonHolderNamesTheHolderAndDoesNotRule(t *testing.T) {
	worker := mustSigner(t, 7)
	now := time.Unix(1_765_700_000, 0)
	task := bytes.Repeat([]byte{3}, 32)
	view := lockedView(task, taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, bytes.Repeat([]byte{0xa}, 32))
	view.Material.HolderBuilder = otherBuilderOp
	chain := &fakeChain{height: 100, views: map[string]*taskv1.V1AuditMaterialViewV1{hex.EncodeToString(task): view}}
	st, _ := OpenStore(t.TempDir())
	defer st.Close()
	svc := New(Config{ChainID: "c4-chain", BuilderOperator: builderOp, Now: func() time.Time { return now }}, chain,
		&fakeKeys{keys: map[string]servicekey.Key{workerOp: {Signer: worker, Nonce: 3}}}, nil, nil, allowPanel{}, st, nil, nil, nil)
	dl := &nexusv1.AuditDownloadRequestV1{SchemaVersion: 1, ChainId: "c4-chain", TaskId: task, VerifierOperatorAddress: workerOp,
		VerifyRound: 1, IssuedUnixMs: uint64(now.UnixMilli()), ServiceAuthorizationNonce: 3}
	dl.ServiceSignature = sign(t, worker, "nexus.v1.AuditDownloadRequestV1", dl)
	_, err := svc.GetAuditDownloadURL(context.Background(), connect.NewRequest(dl))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !bytes.Contains([]byte(err.Error()), []byte("NOT_HOLDER")) ||
		!bytes.Contains([]byte(err.Error()), []byte(otherBuilderOp)) {
		t.Fatalf("download at a non-holder: %v", err)
	}
	if _, err := svc.Recheck(context.Background(), task); err == nil {
		t.Fatal("a non-holder ruled on the material")
	}
	// The holder itself (and a lock without a recorded holder) is served.
	view.Material.HolderBuilder = builderOp
	if _, err := svc.GetAuditDownloadURL(context.Background(), connect.NewRequest(dl)); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("holder without a record must answer NotFound, got %v", err)
	}
}

// Split upload: the Worker hands bundle a to Task Builder A and bundle b to
// Task Builder B (each sees only one bundle and signs a receipt), and the chain
// locks a with A as the holder. A serves a; B refuses with NOT_HOLDER naming A
// and does not rule, so a Verifier routed by the chain's holder field gets a.
func TestSeaweedSplitUploadToTwoTaskBuildersIsServedByTheHolder(t *testing.T) {
	r := newRig(t, []byte("the output a"), nil)
	th := hex.EncodeToString(r.task)
	r.chain.mu.Lock()
	r.chain.builders[th] = []string{builderOp, otherBuilderOp}
	r.chain.mu.Unlock()
	svcA := r.svc
	outA := r.upload(false)
	if outA.GetReceipt() == nil {
		t.Fatal("A signed no receipt")
	}

	storeB, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer storeB.Close()
	svcB := New(Config{ChainID: "c4-chain", BuilderOperator: otherBuilderOp, HeightWait: 2 * time.Second, HeightPoll: 5 * time.Millisecond},
		r.chain, &fakeKeys{keys: map[string]servicekey.Key{workerOp: {Signer: r.worker, Nonce: 5}}},
		servicekey.Static(mustSigner(t, 10), 12), r.fetcher, allowPanel{}, storeB, []*DC{{ID: "eu-ams-dc1", S3: r.s3}}, c4heartbeat.NewMonitor(), nil)
	r.svc = svcB
	keyB, envB := r.seal([]byte("the output b"))
	ticket, err := r.ticketFor(envB, false)
	if err != nil {
		t.Fatalf("ticket at B: %v", err)
	}
	r.put(ticket, envB)
	outB, err := r.confirm(ticket.GetUploadNonce(), keyB)
	if err != nil || outB.GetReceipt() == nil {
		t.Fatalf("B signed no receipt: %v", err)
	}
	if bytes.Equal(outA.GetReceipt().GetMaterialBundleHash(), outB.GetReceipt().GetMaterialBundleHash()) {
		t.Fatal("the two bundles must differ")
	}

	// The Worker self-rescues a's receipt first: the chain locks a, held by A.
	r.lockOnChain(outA.GetReceipt())
	r.chain.mu.Lock()
	r.chain.views[th].Material.HolderBuilder = builderOp
	r.chain.mu.Unlock()

	_, err = r.download()
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !bytes.Contains([]byte(err.Error()), []byte(builderOp)) {
		t.Fatalf("download at B: %v", err)
	}
	if _, err := svcB.Recheck(context.Background(), r.task); err == nil {
		t.Fatal("B ruled on material it does not hold")
	}

	r.svc = svcA
	got, err := r.download()
	if err != nil {
		t.Fatalf("download at A: %v", err)
	}
	if !bytes.Equal(got.GetBundleHash(), outA.GetReceipt().GetMaterialBundleHash()) {
		t.Fatal("A served another bundle")
	}
	ruling, err := svcA.Recheck(context.Background(), r.task)
	if err != nil || ruling.Outcome == 0 {
		t.Fatalf("A must rule on what it holds: %+v %v", ruling, err)
	}
}

// N6: a crash between the lock copy and the WAL write leaves a locked copy no
// record names. Its ticket record is kept until the bundle is recorded, so the
// sweep finds and drops that copy once the chain no longer needs the task's
// material; a recorded bundle's copy, a confirmation still in progress and a
// live audit leave it alone.
func TestSeaweedLockedCopyWithoutARecordIsSwept(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, []byte("the output"), []byte("the output"))
	out := r.upload(false)
	th := hex.EncodeToString(r.task)
	bundle := hex.EncodeToString(out.GetReceipt().GetMaterialBundleHash())
	locked := lockedKeyOf(builderOp, th, bundle)
	if tickets, _ := r.store.Tickets(); len(tickets) != 0 {
		t.Fatalf("%d ticket records kept after the WAL write", len(tickets))
	}
	stale := TicketRecord{Nonce: "aa", TaskID: th, DCID: "eu-ams-dc1", StagingKey: stagingKeyOf(builderOp, "aa", th),
		IssuedHeight: 1, BundleHash: bundle, LockedKey: locked}
	if err := r.store.PutTicket(stale); err != nil {
		t.Fatal(err)
	}
	r.svc.sweepTickets(ctx, 1000, 0)
	if _, _, err := r.s3.Head(ctx, locked, ""); err != nil {
		t.Fatalf("a recorded bundle's locked copy was swept: %v", err)
	}

	// The crash: the locked copy and its ticket record exist, no record.
	if err := r.store.DeleteRecord(th, bundle); err != nil {
		t.Fatal(err)
	}
	if err := r.store.PutTicket(stale); err != nil {
		t.Fatal(err)
	}
	// While the audit is live the copy stays, and so does its ticket.
	r.svc.sweepTickets(ctx, 1000, 0)
	if _, _, err := r.s3.Head(ctx, locked, ""); err != nil {
		t.Fatalf("swept while the chain may still need the material: %v", err)
	}
	if tickets, _ := r.store.Tickets(); len(tickets) != 1 {
		t.Fatal("ticket record of a kept copy dropped")
	}
	r.chain.mu.Lock()
	r.chain.views[th].Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNVERIFIED_TIMEOUT
	r.chain.mu.Unlock()
	r.svc.mu.Lock()
	r.svc.confirming["aa"] = true
	r.svc.mu.Unlock()
	r.svc.sweepTickets(ctx, 1000, 0)
	if _, _, err := r.s3.Head(ctx, locked, ""); err != nil {
		t.Fatalf("swept under a confirmation in progress: %v", err)
	}
	r.svc.mu.Lock()
	delete(r.svc.confirming, "aa")
	r.svc.confirmingLocked[locked] = 1 // another ticket's confirmation copies to the same key
	r.svc.mu.Unlock()
	r.svc.sweepTickets(ctx, 1000, 0)
	if _, _, err := r.s3.Head(ctx, locked, ""); err != nil {
		t.Fatalf("swept under a confirmation of the same bundle in progress: %v", err)
	}
	r.svc.mu.Lock()
	delete(r.svc.confirmingLocked, locked)
	r.svc.mu.Unlock()
	r.svc.sweepTickets(ctx, 1000, 0)
	if _, _, err := r.s3.Head(ctx, locked, ""); !s3lock.IsStatus(err, 404) {
		t.Fatalf("locked copy without a record not swept: %v", err)
	}
	if tickets, _ := r.store.Tickets(); len(tickets) != 0 {
		t.Fatal("ticket record kept after the sweep")
	}
}

func TestAuditLive(t *testing.T) {
	live := lockedView(nil, taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, bytes.Repeat([]byte{0xa}, 32))
	live.DrawHeight = 900
	if !auditLive(live, 1000, 1000) {
		t.Fatal("a sampled, unconcluded, locked audit is live")
	}
	for name, mutate := range map[string]func(v *taskv1.V1AuditMaterialViewV1){
		"unknown":     func(v *taskv1.V1AuditMaterialViewV1) { v.AuditKnown = false },
		"not sampled": func(v *taskv1.V1AuditMaterialViewV1) { v.Sampled = false },
		"concluded": func(v *taskv1.V1AuditMaterialViewV1) {
			v.Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNVERIFIED_TIMEOUT
		},
		"closed": func(v *taskv1.V1AuditMaterialViewV1) {
			v.Material.Phase = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_CLOSED
		},
		"past the cap": func(v *taskv1.V1AuditMaterialViewV1) { v.DrawHeight = 1 },
	} {
		v := proto.Clone(live).(*taskv1.V1AuditMaterialViewV1)
		mutate(v)
		if auditLive(v, 1000, 900) {
			t.Fatalf("%s: live", name)
		}
	}
	awaiting := lockedView(nil, taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_LATE, nil)
	if !auditLive(awaiting, 1000, 1000) {
		t.Fatal("an audit awaiting a late upload is live")
	}
}

// Devnet 2026-12-15: three Task Builders share one bucket. The Worker's first
// uploads fail (the presigned address is unreachable from its host), leaving
// tickets of the same bundle at B; the late upload then succeeds at A and the
// chain locks it with A as the holder. When B's ticket expires, B's sweep must
// not delete the bundle A locked: the Verifiers download it from A.
func TestSeaweedSharedBucketSweepKeepsAnotherBuildersLockedBundle(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, []byte("the output"), []byte("the output"))
	th := hex.EncodeToString(r.task)
	r.chain.mu.Lock()
	r.chain.builders[th] = []string{builderOp, otherBuilderOp}
	r.chain.mu.Unlock()
	svcA := r.svc
	storeB, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer storeB.Close()
	svcB := New(Config{ChainID: "c4-chain", BuilderOperator: otherBuilderOp, HeightWait: 2 * time.Second, HeightPoll: 5 * time.Millisecond},
		r.chain, &fakeKeys{keys: map[string]servicekey.Key{workerOp: {Signer: r.worker, Nonce: 5}}},
		servicekey.Static(mustSigner(t, 10), 12), r.fetcher, allowPanel{}, storeB, []*DC{{ID: "eu-ams-dc1", S3: r.s3}}, c4heartbeat.NewMonitor(), nil)

	// The failed attempt at B: a ticket of the bundle, no upload.
	r.svc = svcB
	if _, err := r.ticketFor(r.envelope, false); err != nil {
		t.Fatalf("ticket at B: %v", err)
	}
	// The late upload at A, locked on chain with A as the holder.
	r.svc = svcA
	r.chain.mu.Lock()
	r.chain.views[th].Material.Phase = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_LATE
	r.chain.mu.Unlock()
	out := r.upload(false)
	r.lockOnChain(out.GetReceipt())
	r.chain.mu.Lock()
	r.chain.views[th].Material.HolderBuilder = builderOp
	r.chain.mu.Unlock()
	rec, found, err := r.store.Record(th, hex.EncodeToString(out.GetReceipt().GetMaterialBundleHash()))
	if err != nil || !found {
		t.Fatalf("A's record: %v %v", found, err)
	}

	// B's ticket expires; both sweeps run.
	r.chain.setHeight(1000 + StagingSweepBlocks + 1)
	if _, err := svcB.Cleanup(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := svcA.Cleanup(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.s3.Head(ctx, rec.LockedKey, rec.LockedVersionID); err != nil {
		t.Fatalf("B's sweep deleted the bundle A locked: %v", err)
	}
	if _, err := r.download(); err != nil {
		t.Fatalf("download at the holder after B's sweep: %v", err)
	}
	if tickets, _ := storeB.Tickets(); len(tickets) != 0 {
		t.Fatalf("B kept %d tickets with nothing locked under its own keys", len(tickets))
	}
}

// A ticket written before the keys were scoped by Builder names the shared
// key. Its sweep leaves the object there while the audit is live, whoever
// locked it, and drops it only after the audit concluded.
func TestSeaweedLegacySharedKeyTicketKeepsALiveAudit(t *testing.T) {
	ctx := context.Background()
	r := newRig(t, []byte("the output"), []byte("the output"))
	th := hex.EncodeToString(r.task)
	bundle := hex.EncodeToString(sha256Bytes(r.envelope))
	shared := lockedKeyOf("", th, bundle)
	version, err := r.s3.Put(ctx, shared, r.envelope, nil)
	if err != nil || version == "" {
		t.Fatalf("put %q: %v", version, err)
	}
	legacy := TicketRecord{Nonce: "bb", TaskID: th, DCID: "eu-ams-dc1", StagingKey: stagingKeyOf("", "bb", th),
		IssuedHeight: 1, BundleHash: bundle, LockedKey: shared}
	if err := r.store.PutTicket(legacy); err != nil {
		t.Fatal(err)
	}
	r.lockOnChain(&taskv1.SignedMaterialReceiptV1{MaterialBundleHash: sha256Bytes(r.envelope)})
	r.chain.mu.Lock()
	r.chain.views[th].Material.HolderBuilder = otherBuilderOp
	r.chain.mu.Unlock()
	r.svc.sweepTickets(ctx, 1000, 0)
	if _, _, err := r.s3.Head(ctx, shared, version); err != nil {
		t.Fatalf("a locked bundle of a live audit was swept: %v", err)
	}
	r.chain.viewErr = errors.New("chain down")
	r.svc.sweepTickets(ctx, 1000, 0)
	if _, _, err := r.s3.Head(ctx, shared, version); err != nil {
		t.Fatalf("swept while the chain could not be read: %v", err)
	}
	r.chain.viewErr = nil
	r.chain.mu.Lock()
	r.chain.views[th].Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_UNVERIFIED_TIMEOUT
	r.chain.mu.Unlock()
	r.svc.sweepTickets(ctx, 1000, 0)
	if _, _, err := r.s3.Head(ctx, shared, ""); !s3lock.IsStatus(err, 404) {
		t.Fatalf("not swept after the audit concluded: %v", err)
	}
	if tickets, _ := r.store.Tickets(); len(tickets) != 0 {
		t.Fatal("legacy ticket kept after the sweep")
	}
}
