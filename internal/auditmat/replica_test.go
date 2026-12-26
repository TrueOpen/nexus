package auditmat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/TrueOpen/wire/auditmaterial"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/s3lock"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
)

// memS3 is one Task Builder's storage: versioned objects in memory, one
// version per key, signatures not checked.
type memS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	down    bool
	srv     *httptest.Server
}

func newMemS3(t *testing.T) *memS3 {
	m := &memS3{objects: map[string][]byte{}}
	m.srv = httptest.NewServer(m)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *memS3) client() *s3lock.Client {
	cred := s3lock.Credentials{AccessKey: "a", SecretKey: "s"}
	return &s3lock.Client{Endpoint: m.srv.URL, Region: "r", Bucket: "b", Admin: cred, Uploader: cred, Downloader: cred}
}

func (m *memS3) keys(prefix string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for k := range m.objects {
		if strings.HasPrefix(k, "/b/"+prefix) {
			out = append(out, k)
		}
	}
	return out
}

func (m *memS3) setDown(down bool) {
	m.mu.Lock()
	m.down = down
	m.mu.Unlock()
}

func (m *memS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("x-amz-version-id", "v1")
	have, ok := m.objects[r.URL.Path]
	switch r.Method {
	case http.MethodPut:
		if ok && r.Header.Get("If-None-Match") == "*" {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		if src := r.Header.Get("x-amz-copy-source"); src != "" {
			body = m.objects[strings.SplitN(src, "?", 2)[0]]
		}
		m.objects[r.URL.Path] = body
	case http.MethodDelete:
		delete(m.objects, r.URL.Path)
		w.WriteHeader(http.StatusNoContent)
	default:
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		status := http.StatusOK
		if spec, found := strings.CutPrefix(r.Header.Get("Range"), "bytes="); found {
			from, to, _ := strings.Cut(spec, "-")
			a, _ := strconv.Atoi(from)
			b, _ := strconv.Atoi(to)
			total := len(have)
			have, status = have[min(a, total):min(b+1, total)], http.StatusPartialContent
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", a, a+len(have)-1, total))
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(have)))
		w.WriteHeader(status)
		if r.Method == http.MethodGet {
			_, _ = w.Write(have)
		}
	}
}

// node is one Task Builder of the replica tests.
type node struct {
	op     string
	signer signer.Signer
	svc    *Service
	store  *Store
	s3     *memS3
	client *s3lock.Client
	log    *bytes.Buffer
	att    *fakeAttester
	down   bool
	// tamper changes this node's answers to other Task Builders.
	tamper func(*nexusv1.AuditReplicaResponseV1)
}

type mesh struct {
	t     *testing.T
	rig   *rig
	nodes []*node
	keys  *fakeKeys
	// refuse is the authorizer's extra refusal (the attestation check).
	refuse map[string]error
}

func (n *mesh) FetchAuditReplica(ctx context.Context, source string, req *nexusv1.AuditReplicaRequestV1) (*nexusv1.AuditReplicaResponseV1, error) {
	for _, d := range n.nodes {
		if d.op == source && !d.down {
			resp, err := d.svc.FetchAuditReplica(ctx, connect.NewRequest(req))
			if err != nil {
				return nil, err
			}
			if d.tamper != nil {
				d.tamper(resp.Msg)
			}
			return resp.Msg, nil
		}
	}
	return nil, fmt.Errorf("%s is unreachable", source)
}

func (n *mesh) Download(ctx context.Context, url string, size uint64) ([]byte, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

func (n *mesh) RecipientKey(_ context.Context, operator string, nonce uint64) ([]byte, error) {
	if err := n.refuse[operator]; err != nil {
		return nil, err
	}
	k, ok := n.keys.keys[operator]
	if !ok || k.Nonce != nonce {
		return nil, errors.New("not registered")
	}
	return k.Signer.PubKeyCompressed(), nil
}

type syncWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

// newNet builds count Task Builders over one chain, each with its own storage,
// and a rig whose r.svc is the first one's.
func newNet(t *testing.T, count int) *mesh {
	t.Helper()
	r := &rig{t: t, worker: mustSigner(t, 7), workerOp: workerOp, task: bytes.Repeat([]byte{0x42}, 32), input: []byte("the order input")}
	output := []byte("the output")
	r.key, r.envelope = r.seal(output)
	th := hex.EncodeToString(r.task)
	r.chain = &fakeChain{height: 1000, views: map[string]*taskv1.V1AuditMaterialViewV1{th: {
		TaskId: r.task, AuditKnown: true, Sampled: true, DrawHeight: 990, MaterialKnown: true, Worker: workerOp,
		Material: &taskv1.MaterialLockState{Worker: workerOp, Phase: taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_UPLOAD}}},
		facts: map[string]TaskFacts{th: {Worker: workerOp, InputHashKnown: true, InputHash: sha256.Sum256(r.input), OutputKnown: true,
			OutputHash: sha256.Sum256(output), OutputSize: uint64(len(output)), MaxPlainBytes: 1 << 20}}, builders: map[string][]string{}}
	n := &mesh{t: t, rig: r, keys: &fakeKeys{keys: map[string]servicekey.Key{workerOp: {Signer: r.worker, Nonce: 5}}}, refuse: map[string]error{}}
	for i := range count {
		sg := mustSigner(t, byte(0x30+i))
		d := &node{op: sg.Address(), signer: sg, s3: newMemS3(t), log: &bytes.Buffer{}, att: &fakeAttester{}}
		d.client = d.s3.client()
		n.keys.keys[d.op] = servicekey.Key{Signer: sg, Nonce: 11}
		r.chain.builders[th] = append(r.chain.builders[th], d.op)
		n.nodes = append(n.nodes, d)
		n.restart(d)
	}
	r.svc = n.nodes[0].svc
	return n
}

// restart builds the node's service with an empty store and no keys.
func (n *mesh) restart(d *node) {
	store, err := OpenStore(n.t.TempDir())
	if err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(func() { _ = store.Close() })
	d.store = store
	log := slog.New(slog.NewTextHandler(syncWriter{&sync.Mutex{}, d.log}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	d.svc = New(Config{ChainID: "c4-chain", BuilderOperator: d.op}, n.rig.chain, n.keys, servicekey.Static(d.signer, 11), nil, allowPanel{}, store,
		[]*DC{{ID: "dc", S3: d.client}}, nil, log)
	if err := d.svc.EnableReplicas(ReplicaConfig{Peers: n, Authorizer: n, RetryMin: time.Millisecond}); err != nil {
		n.t.Fatal(err)
	}
}

// lock uploads the material to the first node and locks it with that node as
// its holder.
func (n *mesh) lock() {
	n.t.Helper()
	receipt := n.rig.upload(false).GetReceipt()
	n.rig.lockOnChain(receipt)
	n.rig.chain.view(n.rig.task).Material.HolderBuilder = n.nodes[0].op
}

// copyTo runs one attempt of the queued task at d.
func (n *mesh) copyTo(d *node) error {
	n.t.Helper()
	if err := d.svc.WantReplica(n.rig.task); err != nil {
		n.t.Fatal(err)
	}
	t := d.svc.replicas.Load().pending[hex.EncodeToString(n.rig.task)].task
	_, err := d.svc.replicaStep(context.Background(), d.svc.replicas.Load(), &t, 0)
	return err
}

func (n *mesh) record(d *node) (Record, bool) {
	n.t.Helper()
	sum := sha256.Sum256(n.rig.envelope)
	rec, ok, err := d.store.Record(hex.EncodeToString(n.rig.task), hex.EncodeToString(sum[:]))
	if err != nil {
		n.t.Fatal(err)
	}
	return rec, ok
}

// download fetches the material from d as a Verifier and checks it opens.
func (n *mesh) download(d *node) error {
	n.t.Helper()
	n.rig.svc = d.svc
	got, err := n.rig.download()
	if err != nil {
		return err
	}
	body, err := n.Download(context.Background(), got.GetGetUrl(), got.GetBundleSizeBytes())
	if err != nil {
		return err
	}
	if !bytes.Equal(body, n.rig.envelope) || !bytes.Equal(got.GetAuditKey(), n.rig.key.Bytes()) {
		n.t.Fatal("served another envelope or key")
	}
	return nil
}

// The holder is gone for the whole window: the copies made before that serve
// the Verifiers, and rule on nothing.
func TestReplicaServesWhileTheHolderIsDown(t *testing.T) {
	n := newNet(t, 3)
	holder, second, third := n.nodes[0], n.nodes[1], n.nodes[2]
	n.lock()
	if err := n.download(second); connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "NOT_HOLDER") {
		t.Fatalf("a Task Builder without a copy: %v", err)
	}
	if err := n.copyTo(second); err != nil {
		t.Fatal(err)
	}
	holder.down = true
	holder.s3.setDown(true)
	// The holder and its storage are gone: the third copies from the second.
	if err := n.copyTo(third); err != nil {
		t.Fatal(err)
	}
	for _, d := range []*node{second, third} {
		if err := n.download(d); err != nil {
			t.Fatalf("download from a copy: %v", err)
		}
		rec, ok := n.record(d)
		if !ok || !rec.Replica || len(rec.Receipt) != 0 || rec.KeyServiceEndpoint != "https://worker.example:7443" {
			t.Fatalf("record %+v", rec)
		}
		if sent, err := d.svc.FlushOutbox(context.Background(), d.att); err != nil || sent != 0 {
			t.Fatalf("a copy was attested on chain: %d %v", sent, err)
		}
		if _, err := d.svc.Recheck(context.Background(), n.rig.task); err == nil {
			t.Fatal("a copy's keeper ruled on the material")
		}
	}
}

// The audit key goes only to a selected Task Builder whose registered, ACTIVE
// service key signed the request and which the authorizer admits; it is sealed
// to that key, and no log holds it.
func TestAuditKeyIsHandedOnlyToRegisteredTaskBuilders(t *testing.T) {
	n := newNet(t, 2)
	n.lock()
	holder, second := n.nodes[0], n.nodes[1]
	request := func(op string, sg signer.Signer, nonce uint64, source string) (*nexusv1.AuditReplicaResponseV1, error) {
		req := &nexusv1.AuditReplicaRequestV1{SchemaVersion: 1, ChainId: "c4-chain", TaskId: n.rig.task, BuilderOperatorAddress: op,
			SourceOperatorAddress: source, IssuedUnixMs: uint64(time.Now().UnixMilli()), ServiceAuthorizationNonce: nonce}
		req.ServiceSignature = sign(t, sg, replicaRequestName, req)
		resp, err := holder.svc.FetchAuditReplica(context.Background(), connect.NewRequest(req))
		if err != nil {
			return nil, err
		}
		return resp.Msg, nil
	}
	stranger := mustSigner(t, 0x55)
	for name, err := range map[string]error{
		"unregistered":     func() error { _, e := request(stranger.Address(), stranger, 11, holder.op); return e }(),
		"forged signature": func() error { _, e := request(second.op, stranger, 11, holder.op); return e }(),
		"stale nonce":      func() error { _, e := request(second.op, second.signer, 10, holder.op); return e }(),
		"another source":   func() error { _, e := request(second.op, second.signer, 11, second.op); return e }(),
		"a Worker":         func() error { _, e := request(workerOp, n.rig.worker, 5, holder.op); return e }(),
	} {
		if code := connect.CodeOf(err); err == nil || (code != connect.CodePermissionDenied && code != connect.CodeUnauthenticated) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Registered, but not a Task Builder of this task.
	n.keys.keys[stranger.Address()] = servicekey.Key{Signer: stranger, Nonce: 11}
	if _, err := request(stranger.Address(), stranger, 11, holder.op); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("not selected: %v", err)
	}
	// The attestation check refuses.
	n.refuse[second.op] = errors.New("no attestation")
	if _, err := request(second.op, second.signer, 11, holder.op); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Errorf("not attested: %v", err)
	}
	delete(n.refuse, second.op)

	resp, err := request(second.op, second.signer, 11, holder.op)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(resp.GetSealedAuditKey(), n.rig.key.K[:]) {
		t.Fatal("the key travels in clear")
	}
	binding := holder.svc.sealedKeyBinding(n.rig.task, resp.GetBundleHash(), holder.op, second.op)
	if _, err := signer.OpenAuditKey(stranger, binding, resp.GetSealedAuditKey()); err == nil {
		t.Fatal("another key opened it")
	}
	if key, err := signer.OpenAuditKey(second.signer, binding, resp.GetSealedAuditKey()); err != nil || key != n.rig.key {
		t.Fatalf("the recipient cannot open it: %v", err)
	}
	if err := n.copyTo(second); err != nil {
		t.Fatal(err)
	}
	for _, d := range n.nodes {
		text := d.log.String()
		for _, secret := range [][]byte{n.rig.key.K[:], n.rig.key.IV[:]} {
			if strings.Contains(text, hex.EncodeToString(secret)) || strings.Contains(text, fmt.Sprint(secret)) || strings.Contains(text, string(secret)) {
				t.Fatal("the audit key is in a log")
			}
		}
	}
}

// A source that lies about the envelope, the key or the storage leaves
// nothing behind, and the next source is used.
func TestReplicaRefusesForgedSources(t *testing.T) {
	for name, tamper := range map[string]func(*nexusv1.AuditReplicaResponseV1){
		"another bundle": func(m *nexusv1.AuditReplicaResponseV1) { m.BundleHash = bytes.Repeat([]byte{1}, 32) },
		"another size":   func(m *nexusv1.AuditReplicaResponseV1) { m.BundleSizeBytes++ },
		"broken key":     func(m *nexusv1.AuditReplicaResponseV1) { m.SealedAuditKey[60] ^= 1 },
		"another body": func(m *nexusv1.AuditReplicaResponseV1) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("junk")) }))
			t.Cleanup(srv.Close)
			m.GetUrl = srv.URL
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNet(t, 3)
			n.lock()
			n.nodes[0].tamper = tamper
			if err := n.copyTo(n.nodes[2]); err == nil {
				t.Fatal("a forged source was accepted")
			}
			if _, ok := n.record(n.nodes[2]); ok || len(n.nodes[2].s3.keys("locked/")) != 0 {
				t.Fatal("a forged copy was kept")
			}
			n.nodes[0].tamper = nil
			if err := n.copyTo(n.nodes[1]); err != nil {
				t.Fatal(err)
			}
			n.nodes[0].tamper = tamper
			if err := n.copyTo(n.nodes[2]); err != nil {
				t.Fatalf("the honest source was not used: %v", err)
			}
		})
	}
}

// A holder that lost its store and keys (a restart of a Task Builder that
// keeps them in memory) rebuilds its record from its bucket and another copy's
// key, and can rule again.
func TestHolderRebuildsItsRecord(t *testing.T) {
	n := newNet(t, 2)
	n.lock()
	if err := n.copyTo(n.nodes[1]); err != nil {
		t.Fatal(err)
	}
	holder := n.nodes[0]
	n.restart(holder)
	if err := n.download(holder); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("before the rebuild: %v", err)
	}
	if holder.svc.PendingReplicas() != 1 {
		t.Fatal("the request did not queue the rebuild")
	}
	n.nodes[1].s3.setDown(false)
	if err := n.copyTo(holder); err != nil {
		t.Fatal(err)
	}
	if err := n.download(holder); err != nil {
		t.Fatal(err)
	}
	if len(holder.s3.keys("locked/")) != 1 {
		t.Fatal("the envelope in its own bucket was not reused")
	}
	if r, err := holder.svc.Recheck(context.Background(), n.rig.task); err != nil || r.Outcome != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT {
		t.Fatalf("the holder's recheck after the rebuild: %+v %v", r, err)
	}
}

// The Worker offers the locked envelope: it is kept as a copy without a
// receipt, only when it is exactly the locked one, and only once.
func TestWorkerUploadOfTheLockedBundleIsACopy(t *testing.T) {
	n := newNet(t, 2)
	n.lock()
	n.nodes[0].down = true
	second := n.nodes[1]
	n.rig.svc = second.svc
	_, other := n.rig.seal([]byte("another output"))
	if _, err := n.rig.ticketFor(other, false); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("another bundle on a locked task: %v", err)
	}
	ticket, err := n.rig.ticketFor(n.rig.envelope, false)
	if err != nil {
		t.Fatal(err)
	}
	n.rig.put(ticket, n.rig.envelope)
	wrong, _ := auditmaterial.NewKey()
	if _, err := n.rig.confirm(ticket.GetUploadNonce(), wrong); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("another key: %v", err)
	}
	if ticket, err = n.rig.ticketFor(n.rig.envelope, false); err != nil {
		t.Fatal(err)
	}
	n.rig.put(ticket, n.rig.envelope)
	for range 2 { // the second is a retry whose reply was lost
		out, err := n.rig.confirm(ticket.GetUploadNonce(), n.rig.key)
		if err != nil || out.GetReceipt() != nil || out.GetFailedCheckItem() != 0 {
			t.Fatalf("copy confirmation: %+v %v", out, err)
		}
	}
	if err := n.download(second); err != nil {
		t.Fatal(err)
	}
	if _, err := n.rig.ticketFor(n.rig.envelope, false); connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("a second copy: %v", err)
	}
	if len(second.s3.keys("staging/")) != 0 {
		t.Fatal("staging object left behind")
	}
	if sent, _ := second.svc.FlushOutbox(context.Background(), second.att); sent != 0 {
		t.Fatal("a copy was attested on chain")
	}
}

// Off (the default): nothing is copied, served or handed out.
func TestReplicasOffKeepTheHolderOnlyRules(t *testing.T) {
	n := newNet(t, 2)
	n.lock()
	if err := n.copyTo(n.nodes[1]); err != nil {
		t.Fatal(err)
	}
	second := n.nodes[1].svc
	second.replicas.Store(nil)
	if err := n.download(n.nodes[1]); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("served a copy with replicas off: %v", err)
	}
	n.nodes[0].svc.replicas.Store(nil)
	n.rig.svc = n.nodes[0].svc
	if _, err := n.rig.ticketFor(n.rig.envelope, false); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("took an upload of a locked bundle with replicas off: %v", err)
	}
	_, _, _, err := n.nodes[1].svc.askReplica(context.Background(), &replicaPlane{cfg: ReplicaConfig{Peers: n}}, n.nodes[0].op, n.rig.task, n.rig.chain.view(n.rig.task).Material, true)
	if connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("handed the key out with replicas off: %v", err)
	}
}

// The end of the audit removes the copy with its key, and a copy that was
// stored but never recorded.
func TestReplicaIsRemovedWithTheAudit(t *testing.T) {
	ctx := context.Background()
	n := newNet(t, 2)
	n.lock()
	second := n.nodes[1]
	if err := n.copyTo(second); err != nil {
		t.Fatal(err)
	}
	if done, err := second.svc.Cleanup(ctx, 0); err != nil || done != 0 {
		t.Fatalf("a live copy was removed: %d %v", done, err)
	}
	rec, _ := n.record(second)
	n.rig.chain.view(n.rig.task).Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS
	if done, err := second.svc.Cleanup(ctx, 0); err != nil || done != 1 {
		t.Fatalf("cleanup: %d %v", done, err)
	}
	if len(second.s3.keys("locked/")) != 0 || second.svc.HasKey(rec.TaskID, rec.BundleHash) {
		t.Fatal("the copy or its key outlived the audit")
	}
	if _, err := second.s3.client().Put(ctx, rec.LockedKey, n.rig.envelope, nil); err != nil {
		t.Fatal(err)
	}
	orphan := replicaTask{TaskID: rec.TaskID, BundleHash: rec.BundleHash}
	if done, err := second.svc.replicaStep(ctx, second.svc.replicas.Load(), &orphan, 0); err != nil || !done {
		t.Fatalf("step on a concluded audit: %v %v", done, err)
	}
	if len(second.s3.keys("locked/")) != 0 {
		t.Fatal("an unrecorded copy outlived the audit")
	}
}

// The loop survives a restart with its queue, retries while no source answers
// and ends the task once the copy is made.
func TestReplicaLoopRetriesAndResumes(t *testing.T) {
	n := newNet(t, 2)
	n.lock()
	second := n.nodes[1]
	n.nodes[0].s3.setDown(true)
	if err := second.svc.WantReplica(n.rig.task); err != nil {
		t.Fatal(err)
	}
	// A restart over the same store finds the queued task.
	again := New(second.svc.cfg, n.rig.chain, n.keys, servicekey.Static(second.signer, 11), nil, allowPanel{}, second.store, second.svc.dcs, nil, nil)
	if err := again.EnableReplicas(ReplicaConfig{Peers: n, Authorizer: n, RetryMin: time.Millisecond, RetryMax: 5 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if again.PendingReplicas() != 1 {
		t.Fatal("the queue was lost with the restart")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		again.RunReplicas(ctx, func(context.Context) uint64 { return 0 })
	}()
	time.Sleep(50 * time.Millisecond)
	if _, ok := n.record(second); ok {
		t.Fatal("copied from a storage that is down")
	}
	n.nodes[0].s3.setDown(false)
	deadline := time.Now().Add(10 * time.Second)
	for again.PendingReplicas() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if _, ok := n.record(second); !ok {
		t.Fatal("not copied after the storage came back")
	}
	if left, _ := second.store.ReplicaTasks(); len(left) != 0 {
		t.Fatalf("queue not emptied: %v", left)
	}
}

// Against a real S3 service with object lock, each Task Builder with a bucket
// of its own: the copy is stored under a lock, served, survives the loss of
// the first bucket's object, and goes away with the audit.
func TestSeaweedReplicaBetweenTwoBuckets(t *testing.T) {
	ctx := context.Background()
	first := seaweedClient(t)
	second := *first
	second.Bucket, second.Downloader = "audit-bucket-2", first.Admin
	if err := second.CreateLockedBucket(ctx); err != nil && !s3lock.IsStatus(err, 409) {
		t.Fatal(err)
	}
	n := newNet(t, 2)
	n.nodes[0].client, n.nodes[1].client = first, &second
	n.restart(n.nodes[0])
	n.restart(n.nodes[1])
	n.rig.svc = n.nodes[0].svc
	n.lock()
	if err := n.copyTo(n.nodes[1]); err != nil {
		t.Fatal(err)
	}
	held, _ := n.record(n.nodes[0])
	rec, ok := n.record(n.nodes[1])
	if !ok || rec.LockedVersionID == "" {
		t.Fatalf("copy %+v", rec)
	}
	if err := second.DeleteVersion(ctx, rec.LockedKey, rec.LockedVersionID, false); err == nil {
		t.Fatal("the copy is not under an object lock")
	}
	if err := first.DeleteVersion(ctx, held.LockedKey, held.LockedVersionID, true); err != nil {
		t.Fatal(err)
	}
	n.nodes[0].down = true
	if err := n.download(n.nodes[1]); err != nil {
		t.Fatalf("download from the copy: %v", err)
	}
	// The holder lost its object, too: it takes it back from the copy.
	n.nodes[0].down = false
	n.restart(n.nodes[0])
	if err := n.copyTo(n.nodes[0]); err != nil {
		t.Fatal(err)
	}
	if err := n.download(n.nodes[0]); err != nil {
		t.Fatal(err)
	}
	n.rig.chain.view(n.rig.task).Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS
	for _, d := range n.nodes {
		if done, err := d.svc.Cleanup(ctx, 0); err != nil || done != 1 {
			t.Fatalf("cleanup: %d %v", done, err)
		}
	}
	if _, _, err := second.Head(ctx, rec.LockedKey, ""); !s3lock.IsStatus(err, 404) {
		t.Fatalf("the copy outlived the audit: %v", err)
	}
}
