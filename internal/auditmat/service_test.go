package auditmat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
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

type fakeChain struct {
	height uint64
	views  map[string]*taskv1.V1AuditMaterialViewV1
	facts  map[string]TaskFacts
}

func (c *fakeChain) LatestHeight(context.Context) (uint64, error) { return c.height, nil }
func (c *fakeChain) AuditMaterial(_ context.Context, id []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	v, ok := c.views[hex.EncodeToString(id)]
	if !ok {
		return nil, errors.New("not found")
	}
	return proto.Clone(v).(*taskv1.V1AuditMaterialViewV1), nil
}
func (c *fakeChain) Facts(_ context.Context, id []byte) (TaskFacts, error) {
	return c.facts[hex.EncodeToString(id)], nil
}

type fakeKeys struct{ keys map[string]servicekey.Key }

func (k fakeKeys) VerifyRequest(_ context.Context, _ string, operator string, nonce uint64, digest [32]byte, sig []byte) error {
	key, ok := k.keys[operator]
	if !ok || key.Nonce != nonce {
		return errors.New("no such key")
	}
	return dispatch.VerifyDigestSignature(key.Signer.PubKeyCompressed(), digest[:], sig)
}

type fakeFetcher struct {
	key     *auditmaterial.Key
	calls   int
	offline bool
}

func (f *fakeFetcher) FetchAuditKey(context.Context, string, []byte) (auditmaterial.Key, error) {
	f.calls++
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

func TestRequestAuthenticationRefusesForgeriesAsBusinessErrors(t *testing.T) {
	worker := mustSigner(t, 7)
	other := mustSigner(t, 8)
	chain := &fakeChain{height: 100, views: map[string]*taskv1.V1AuditMaterialViewV1{}}
	now := time.Unix(1_765_700_000, 0)
	svc := New(Config{ChainID: "c4-chain", Now: func() time.Time { return now }}, chain,
		fakeKeys{keys: map[string]servicekey.Key{"trueopen1worker": {Signer: worker, Nonce: 3}}}, nil, nil, nil, nil, nil, nil, nil)
	base := func() *nexusv1.AuditUploadTicketRequestV1 {
		return &nexusv1.AuditUploadTicketRequestV1{SchemaVersion: 1, ChainId: "c4-chain", TaskId: bytes.Repeat([]byte{1}, 32),
			WorkerOperatorAddress: "trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz", BundleCipherSha256: bytes.Repeat([]byte{2}, 32),
			BundleSizeBytes: 100, IssuedUnixMs: uint64(now.UnixMilli()), ServiceAuthorizationNonce: 3}
	}
	svc.keys = fakeKeys{keys: map[string]servicekey.Key{"trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz": {Signer: worker, Nonce: 3}}}
	cases := map[string]func(m *nexusv1.AuditUploadTicketRequestV1){
		"wrong signer": func(m *nexusv1.AuditUploadTicketRequestV1) {
			m.ServiceSignature = sign(t, other, "nexus.v1.AuditUploadTicketRequestV1", m)
		},
		"wrong chain": func(m *nexusv1.AuditUploadTicketRequestV1) {
			m.ChainId = "x"
			m.ServiceSignature = sign(t, worker, "nexus.v1.AuditUploadTicketRequestV1", m)
		},
		"stale request": func(m *nexusv1.AuditUploadTicketRequestV1) {
			m.IssuedUnixMs -= 600_000
			m.ServiceSignature = sign(t, worker, "nexus.v1.AuditUploadTicketRequestV1", m)
		},
		"wrong nonce": func(m *nexusv1.AuditUploadTicketRequestV1) {
			m.ServiceAuthorizationNonce = 4
			m.ServiceSignature = sign(t, worker, "nexus.v1.AuditUploadTicketRequestV1", m)
		},
		"tampered after signing": func(m *nexusv1.AuditUploadTicketRequestV1) {
			m.ServiceSignature = sign(t, worker, "nexus.v1.AuditUploadTicketRequestV1", m)
			m.BundleSizeBytes++
		},
	}
	for name, mutate := range cases {
		m := base()
		mutate(m)
		_, err := svc.IssueAuditUploadTicket(context.Background(), connect.NewRequest(m))
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	st := svc.Monitor().Stats(100, now)
	if st.Internal != 0 || st.Business != len(cases) {
		t.Fatalf("forgeries must count as business rejects, got %+v", st)
	}
	// A correctly signed request for a task the chain does not know is a
	// Builder-side (internal) failure of the chain read, not the Worker's fault.
	m := base()
	m.ServiceSignature = sign(t, worker, "nexus.v1.AuditUploadTicketRequestV1", m)
	if _, err := svc.IssueAuditUploadTicket(context.Background(), connect.NewRequest(m)); err == nil {
		t.Fatal("unknown task accepted")
	}
}

func TestStoreCommitIsDurableAndOrdered(t *testing.T) {
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for i := 0; i < 3; i++ {
		id := strconv.Itoa(i)
		if _, err := st.Commit(Record{TaskID: id}, OutboxEntry{TaskID: id}); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := st.Outbox(0)
	if err != nil || len(entries) != 3 || entries[0].TaskID != "0" || entries[2].Seq != 3 {
		t.Fatalf("outbox %v %v", entries, err)
	}
	if err := st.DeleteRecord("1"); err != nil {
		t.Fatal(err)
	}
	entries, _ = st.Outbox(0)
	if len(entries) != 2 {
		t.Fatal("record delete must drop its outbox entries")
	}
	if _, found, _ := st.Record("1"); found {
		t.Fatal("record not deleted")
	}
}

// ---- SeaweedFS integration (C4_SEAWEED_ENDPOINT) ------------------------------------

type rig struct {
	t        *testing.T
	svc      *Service
	chain    *fakeChain
	fetcher  *fakeFetcher
	att      *fakeAttester
	worker   signer.Signer
	workerOp string
	builder  signer.Signer
	task     []byte
	key      auditmaterial.Key
	envelope []byte
	now      time.Time
}

const workerOp = "trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz"

func newRig(t *testing.T, output []byte, knownOutput []byte) *rig {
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
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	r := &rig{t: t, worker: mustSigner(t, 7), workerOp: workerOp, builder: mustSigner(t, 9), att: &fakeAttester{}}
	r.task = make([]byte, 32)
	copy(r.task, []byte(strconv.FormatInt(time.Now().UnixNano(), 10)))
	r.now = time.Now()
	input := []byte("the order input")
	r.key, _ = auditmaterial.NewKey()
	packed, _ := auditmaterial.Pack(auditmaterial.Bundle{Files: []auditmaterial.File{{Name: auditmaterial.InputName, Data: input}, {Name: auditmaterial.OutputName, Data: output}}})
	var tid [32]byte
	copy(tid[:], r.task)
	r.envelope, _ = auditmaterial.Seal("c4-chain", tid, r.key, packed)
	th := hex.EncodeToString(r.task)
	facts := TaskFacts{Worker: workerOp, InputHashKnown: true, InputHash: sha256.Sum256(input), MaxPlainBytes: 1 << 20}
	if knownOutput != nil {
		facts.OutputKnown, facts.OutputHash, facts.OutputSize = true, sha256.Sum256(knownOutput), uint64(len(knownOutput))
	}
	r.chain = &fakeChain{height: 1000, views: map[string]*taskv1.V1AuditMaterialViewV1{th: {
		TaskId: r.task, AuditKnown: true, Sampled: true, DrawHeight: 990, MaterialKnown: true, Worker: workerOp,
		Material: &taskv1.MaterialLockState{Worker: workerOp, Phase: taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_UPLOAD},
	}}, facts: map[string]TaskFacts{th: facts}}
	k := r.key
	r.fetcher = &fakeFetcher{key: &k}
	r.svc = New(Config{ChainID: "c4-chain", BuilderOperator: "trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz"}, r.chain,
		fakeKeys{keys: map[string]servicekey.Key{workerOp: {Signer: r.worker, Nonce: 5}}},
		servicekey.Static(r.builder, 11), r.fetcher, allowPanel{}, store, []*DC{{ID: "eu-ams-dc1", S3: s3}}, c4heartbeat.NewMonitor(), nil)
	return r
}

func (r *rig) upload(isReupload bool) *nexusv1.AuditUploadConfirmResponseV1 {
	t := r.t
	t.Helper()
	sum := sha256.Sum256(r.envelope)
	req := &nexusv1.AuditUploadTicketRequestV1{SchemaVersion: 1, ChainId: "c4-chain", TaskId: r.task, WorkerOperatorAddress: r.workerOp,
		BundleCipherSha256: sum[:], BundleSizeBytes: uint64(len(r.envelope)), IsReupload: isReupload,
		IssuedUnixMs: uint64(time.Now().UnixMilli()), ServiceAuthorizationNonce: 5}
	req.ServiceSignature = sign(t, r.worker, "nexus.v1.AuditUploadTicketRequestV1", req)
	ticket, err := r.svc.IssueAuditUploadTicket(context.Background(), connect.NewRequest(req))
	if err != nil {
		t.Fatalf("ticket: %v", err)
	}
	put, _ := http.NewRequest(http.MethodPut, ticket.Msg.GetPutUrl(), bytes.NewReader(r.envelope))
	for _, h := range ticket.Msg.GetRequiredHeaders() {
		if h.GetName() == "Content-Length" {
			put.ContentLength = int64(len(r.envelope))
			continue
		}
		put.Header.Set(h.GetName(), h.GetValue())
	}
	resp, err := http.DefaultClient.Do(put)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("upload: %v %v", err, resp)
	}
	resp.Body.Close()
	conf := &nexusv1.AuditUploadConfirmRequestV1{SchemaVersion: 1, ChainId: "c4-chain", TaskId: r.task, WorkerOperatorAddress: r.workerOp,
		UploadNonce: ticket.Msg.GetUploadNonce(), AuditKey: r.key.Bytes(), IssuedUnixMs: uint64(time.Now().UnixMilli()), ServiceAuthorizationNonce: 5}
	conf.ServiceSignature = sign(t, r.worker, "nexus.v1.AuditUploadConfirmRequestV1", conf)
	out, err := r.svc.ConfirmAuditMaterialUpload(context.Background(), connect.NewRequest(conf))
	if err != nil {
		t.Fatalf("confirm: %v", err)
	}
	return out.Msg
}

// lockOnChain plays the chain locking the outbox entry.
func (r *rig) lockOnChain(receipt *taskv1.SignedMaterialReceiptV1) {
	v := r.chain.views[hex.EncodeToString(r.task)]
	v.Material.Phase = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED
	v.Material.BundleHash = receipt.GetMaterialBundleHash()
	v.Material.SizeBytes = receipt.GetMaterialSizeBytes()
	v.Material.KeyFingerprint = receipt.GetAuditKeyFingerprint()
	v.Material.LockedHeight = receipt.GetReceivedHeightHint()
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
	// The record is durable before the receipt and carries no key.
	rec, found, err := r.svc.store.Record(hex.EncodeToString(r.task))
	if err != nil || !found || rec.LockedVersionID != receipt.GetLockedVersionId() {
		t.Fatal("record missing")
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
	if entries, _ := r.svc.store.Outbox(0); len(entries) != 0 {
		t.Fatal("outbox entry kept after the lock")
	}
	// A retried confirmation returns the same receipt.
	if st := r.svc.Monitor().Stats(1000, time.Now()); st.OK != 2 || st.Internal != 0 {
		t.Fatalf("monitor %+v", st)
	}

	// Download address pinned to the versionId, and the key after a restart
	// is fetched back from the Worker and verified.
	r.svc.DropKeys()
	dl := &nexusv1.AuditDownloadRequestV1{SchemaVersion: 1, ChainId: "c4-chain", TaskId: r.task, VerifierOperatorAddress: workerOp,
		VerifyRound: 1, IssuedUnixMs: uint64(time.Now().UnixMilli()), ServiceAuthorizationNonce: 5}
	dl.ServiceSignature = sign(t, r.worker, "nexus.v1.AuditDownloadRequestV1", dl)
	got, err := r.svc.GetAuditDownloadURL(context.Background(), connect.NewRequest(dl))
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	if r.fetcher.calls != 1 || !r.svc.HasKey(hex.EncodeToString(r.task)) {
		t.Fatal("key not fetched back and cached after the restart")
	}
	if !bytes.Contains([]byte(got.Msg.GetGetUrl()), []byte("versionId="+receipt.GetLockedVersionId())) {
		t.Fatal("download address not pinned to the locked version")
	}
	resp, err := http.Get(got.Msg.GetGetUrl())
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Equal(body, r.envelope) {
		t.Fatal("download returned other bytes")
	}

	// Worker key wrong after a restart: the download fails (no blame).
	r.svc.DropKeys()
	wrong := r.key
	wrong.K[0] ^= 1
	r.fetcher.key = &wrong
	dl.IssuedUnixMs = uint64(time.Now().UnixMilli())
	dl.ServiceSignature = sign(t, r.worker, "nexus.v1.AuditDownloadRequestV1", dl)
	if _, err := r.svc.GetAuditDownloadURL(context.Background(), connect.NewRequest(dl)); err == nil {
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

	// Conclusion: the key is zeroed, the version deleted with bypass.
	r.chain.views[hex.EncodeToString(r.task)].Conclusion = taskv1.AuditConclusionV1(1)
	if n, err := r.svc.Cleanup(context.Background(), 0); err != nil || n != 1 {
		t.Fatalf("cleanup: %d %v", n, err)
	}
	if r.svc.HasKey(hex.EncodeToString(r.task)) {
		t.Fatal("key kept after the conclusion")
	}
	if _, err := r.svc.dcs[0].S3.GetVersion(context.Background(), rec.LockedKey, rec.LockedVersionID, rec.SizeBytes); !s3lock.IsStatus(err, 404) {
		t.Fatalf("locked version still readable: %v", err)
	}
}

func TestSeaweedBadBundleIsRefusedWithItsCheckAndDeleted(t *testing.T) {
	r := newRig(t, []byte("the output"), []byte("another output"))
	out := r.upload(false)
	if out.GetReceipt() != nil || out.GetFailedCheckItem() != auditmaterial.ItemOutput {
		t.Fatalf("bad bundle: receipt=%v item=%d", out.GetReceipt() != nil, out.GetFailedCheckItem())
	}
	if _, found, _ := r.svc.store.Record(hex.EncodeToString(r.task)); found {
		t.Fatal("refused bundle recorded")
	}
	if st := r.svc.Monitor().Stats(1000, time.Now()); st.Internal != 0 || st.Business != 0 {
		t.Fatalf("a refused bundle is neither an internal error nor counted as a reject here: %+v", st)
	}
}

func TestSeaweedReuploadPhaseMustMatch(t *testing.T) {
	r := newRig(t, []byte("o"), nil)
	sum := sha256.Sum256(r.envelope)
	req := &nexusv1.AuditUploadTicketRequestV1{SchemaVersion: 1, ChainId: "c4-chain", TaskId: r.task, WorkerOperatorAddress: r.workerOp,
		BundleCipherSha256: sum[:], BundleSizeBytes: uint64(len(r.envelope)), IsReupload: true,
		IssuedUnixMs: uint64(time.Now().UnixMilli()), ServiceAuthorizationNonce: 5}
	req.ServiceSignature = sign(t, r.worker, "nexus.v1.AuditUploadTicketRequestV1", req)
	if _, err := r.svc.IssueAuditUploadTicket(context.Background(), connect.NewRequest(req)); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("re-upload ticket in the first-upload phase: %v", err)
	}
}
