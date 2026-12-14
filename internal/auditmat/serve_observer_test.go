package auditmat

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/s3lock"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

type observed struct {
	verifier string
	outcome  ServeOutcome
	why      string
}

type recordingObserver struct {
	mu        sync.Mutex
	got       []observed
	delivered []string
}

func (o *recordingObserver) ObserveServe(_ []byte, verifier string, _ uint64, outcome ServeOutcome, why string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.got = append(o.got, observed{verifier, outcome, why})
}

func (o *recordingObserver) ObserveDelivered(_ []byte, verifier string, _ uint64, bundle []byte, size uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.delivered = append(o.delivered, fmt.Sprintf("%s:%x:%d", verifier, bundle[:2], size))
}

func (o *recordingObserver) snapshot() ([]observed, []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]observed(nil), o.got...), append([]string(nil), o.delivered...)
}

type panelFunc func() (bool, error)

func (f panelFunc) MayDownload(context.Context, []byte, string, uint32) (bool, error) { return f() }
func (panelFunc) InReferenceStage(context.Context, []byte) (bool, error)              { return false, nil }

// Package B: the serve ledger hears of every authenticated download request
// and its outcome (this Task Builder's fault, the chain's refusal, an address
// issued), and nothing of an unauthenticated caller.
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
	last := func() observed {
		got, _ := obs.snapshot()
		if len(got) == 0 {
			t.Fatal("nothing observed")
		}
		return got[len(got)-1]
	}

	// The holder has no record of the locked material: its own fault.
	if err := get(); connect.CodeOf(err) != connect.CodeNotFound || last().outcome != ServeFault || last().verifier != workerOp {
		t.Fatalf("download: %v, observed %+v", err, last())
	}
	// The panel view could not be read: refused (Unavailable), and its fault.
	panelErr = ErrPanelUnknown
	if err := get(); connect.CodeOf(err) != connect.CodeUnavailable || last().outcome != ServeFault {
		t.Fatalf("download with an unreadable panel: %v, observed %+v", err, last())
	}
	// No seat: the chain's refusal.
	panelErr, panelOK = nil, false
	if err := get(); connect.CodeOf(err) != connect.CodePermissionDenied || last().outcome != ServeRefused {
		t.Fatalf("download without a seat: %v, observed %+v", err, last())
	}
	// Another holder: NOT_HOLDER naming it; the chain's refusal.
	panelOK = true
	view.Material.HolderBuilder = otherBuilderOp
	if err := get(); connect.CodeOf(err) != connect.CodeFailedPrecondition || last().outcome != ServeRefused {
		t.Fatalf("download at a non-holder: %v, observed %+v", err, last())
	}
	// A bad signature: not observed.
	view.Material.HolderBuilder = builderOp
	n, _ := obs.snapshot()
	bad := proto.Clone(dl).(*nexusv1.AuditDownloadRequestV1)
	bad.ServiceSignature = bytes.Repeat([]byte{1}, 64)
	if _, err := svc.GetAuditDownloadURL(context.Background(), connect.NewRequest(bad)); err == nil {
		t.Fatal("bad signature served")
	}
	if got, _ := obs.snapshot(); len(got) != len(n) {
		t.Fatalf("an unauthenticated caller was observed: %+v", got)
	}
}

// fakeObjectStore serves ranged GETs of one object version (no signature
// check), and can fail after a number of reads.
type fakeObjectStore struct {
	mu        sync.Mutex
	key       string
	version   string
	body      []byte
	failAfter int // fail every read past this many (0: never)
	reads     int
}

func (f *fakeObjectStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.HasSuffix(r.URL.Path, "/"+f.key) || r.URL.Query().Get("versionId") != f.version {
		http.Error(w, "<Error><Code>NoSuchVersion</Code></Error>", http.StatusNotFound)
		return
	}
	f.reads++
	if f.failAfter > 0 && f.reads > f.failAfter {
		http.Error(w, "<Error><Code>InternalError</Code></Error>", http.StatusInternalServerError)
		return
	}
	var from, to int
	if _, err := fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &from, &to); err != nil || to >= len(f.body) || from > to {
		http.Error(w, "bad range", http.StatusRequestedRangeNotSatisfiable)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(to-from+1))
	w.WriteHeader(http.StatusPartialContent)
	_, _ = w.Write(f.body[from : to+1])
}

func proxyRig(t *testing.T, size, slice int) (*Service, *fakeObjectStore, *recordingObserver, http.Handler, func() time.Time) {
	t.Helper()
	body := make([]byte, size)
	for i := range body {
		body[i] = byte(i * 7)
	}
	obj := &fakeObjectStore{key: "locked/t/b.tar.zst.enc", version: "v1", body: body}
	srv := httptest.NewServer(obj)
	t.Cleanup(srv.Close)
	now := time.Unix(1_765_700_000, 0)
	clock := func() time.Time { return now }
	st, _ := OpenStore(t.TempDir())
	t.Cleanup(func() { _ = st.Close() })
	svc := New(Config{ChainID: "c4-chain", BuilderOperator: builderOp, Now: clock}, &fakeChain{height: 100}, nil, nil, nil, nil, st, nil, nil, nil)
	obs := &recordingObserver{}
	svc.SetServeObserver(obs)
	h, err := svc.EnableDownloadProxy(ProxyConfig{PublicBaseURL: "https://proxy.example", MaxConcurrent: 1, SliceBytes: slice,
		AckTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	obj.mu.Lock()
	obj.body = body
	obj.mu.Unlock()
	svc.dcs = []*DC{{ID: "dc", S3: &s3lock.Client{Endpoint: srv.URL, Region: "r", Bucket: "audit-bucket"}}}
	return svc, obj, obs, h, clock
}

func grantFor(svc *Service, size int, expires time.Time) string {
	url, err := svc.proxy.issue(proxyGrant{taskID: bytes.Repeat([]byte{1}, 32), verifier: "trueopen1verifier", dc: svc.dcs[0],
		key: "locked/t/b.tar.zst.enc", version: "v1", size: uint64(size), bundle: []byte{0xbe, 0xef}, expires: expires})
	if err != nil {
		panic(err)
	}
	return strings.TrimPrefix(url, "https://proxy.example")
}

// LEAD_DECISIONS 第 1 条: the download proxy streams the locked object in
// slices and reports a delivery only when every byte was written; a receiver
// that stops reading is no delivery and no fault; a storage failure is this
// Task Builder's fault; an address works once and not after it expired; a
// busy proxy refuses (this Task Builder's fault) rather than queueing.
func TestDownloadProxyReportsOnlyWholeDeliveries(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("deliveries are confirmed with SIOCOUTQ (Linux)")
	}
	const size = 10_000
	svc, obj, obs, h, clock := proxyRig(t, size, 3000)
	srv := proxyServer(h)
	defer srv.Close()

	path := grantFor(svc, size, clock().Add(time.Minute))
	resp, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !bytes.Equal(got, obj.body) {
		t.Fatalf("status %d, %d bytes", resp.StatusCode, len(got))
	}
	if delivered := waitDelivered(obs, 1); len(delivered) != 1 || delivered[0] != "trueopen1verifier:beef:10000" {
		t.Fatalf("delivered %v", delivered)
	}
	// One use.
	if resp, _ := http.Get(srv.URL + path); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("second use: %d", resp.StatusCode)
	}
	// Expired.
	if resp, _ := http.Get(srv.URL + grantFor(svc, size, clock().Add(-time.Second))); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expired: %d", resp.StatusCode)
	}
	// A storage failure mid-stream: a short body, a fault, no delivery.
	obj.mu.Lock()
	obj.failAfter, obj.reads = 1, 0
	obj.mu.Unlock()
	resp, err = http.Get(srv.URL + grantFor(svc, size, clock().Add(time.Minute)))
	if err == nil {
		got, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	observedNow, delivered := obs.snapshot()
	if len(got) >= size || len(delivered) != 1 || len(observedNow) == 0 || observedNow[len(observedNow)-1].outcome != ServeFault {
		t.Fatalf("after a storage failure: %d bytes, delivered %v, observed %+v", len(got), delivered, observedNow)
	}
	obj.mu.Lock()
	obj.failAfter = 0
	obj.mu.Unlock()

	// A receiver that reads a little and hangs up: no delivery, no fault
	// (the object is far larger than the loopback socket buffers).
	big := 48 << 20
	svc2, _, obs2, h2, clock2 := proxyRig(t, big, 1<<20)
	srv2 := proxyServer(h2)
	defer srv2.Close()
	resp, err = http.Get(srv2.URL + grantFor(svc2, big, clock2().Add(time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 100)
	_, _ = io.ReadFull(resp.Body, buf)
	resp.Body.Close()
	time.Sleep(200 * time.Millisecond)
	if got, delivered := obs2.snapshot(); len(delivered) != 0 || len(got) != 0 {
		t.Fatalf("a receiver that hung up: delivered %v, observed %+v", delivered, got)
	}
}

func proxyServer(h http.Handler) *httptest.Server {
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ConnContext = ProxyConnContext
	srv.Start()
	return srv
}

// A receiver whose TCP stack never acknowledges the object (it stops reading
// with a tiny receive window) gets no delivery, even though the proxy wrote
// every byte into its own buffers; one that reads it all does.
func TestDownloadProxyNeedsTheReceiversAcknowledgement(t *testing.T) {
	const size = 256 << 10
	svc, _, obs, h, clock := proxyRig(t, size, 64<<10)
	srv := proxyServer(h)
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) { _ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 2048) })
	}}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: x\r\n\r\n", grantFor(svc, size, clock().Add(time.Minute)))
	buf := make([]byte, 1024)
	_, _ = io.ReadFull(conn, buf) // then stop reading
	time.Sleep(3 * time.Second)   // past the acknowledgement wait
	if _, delivered := obs.snapshot(); len(delivered) != 0 {
		t.Fatalf("delivered without the receiver's acknowledgement: %v", delivered)
	}
	conn.Close()
}

// The proxy on nexus' own TLS: the acknowledgement is read on the TLS
// connection's TCP connection, and a whole download over TLS is a delivery.
func TestDownloadProxyOverItsOwnTLS(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("deliveries are confirmed with SIOCOUTQ (Linux)")
	}
	const size = 100_000
	svc, obj, obs, h, clock := proxyRig(t, size, 30_000)
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ConnContext = ProxyConnContext
	srv.StartTLS()
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL + grantFor(svc, size, clock().Add(time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !bytes.Equal(got, obj.body) {
		t.Fatalf("%d bytes", len(got))
	}
	if delivered := waitDelivered(obs, 1); len(delivered) != 1 {
		t.Fatalf("delivered %v", delivered)
	}
}

// waitDelivered waits (up to 5 s) for n deliveries: the proxy records one
// after the receiver's acknowledgement, which may follow the receiver's read.
func waitDelivered(obs *recordingObserver, n int) []string {
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, delivered := obs.snapshot()
		if len(delivered) >= n || time.Now().After(deadline) {
			return delivered
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// The proxy is bounded: with every slot in use another request is refused
// at once (503) and counted as this Task Builder's fault.
func TestDownloadProxyRefusesWhenBusy(t *testing.T) {
	svc, _, obs, h, clock := proxyRig(t, 1000, 100)
	svc.proxy.slots <- struct{}{} // the only slot is taken
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, grantFor(svc, 1000, clock().Add(time.Minute)), nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("busy proxy answered %d", rec.Code)
	}
	if got, _ := obs.snapshot(); len(got) != 1 || got[0].outcome != ServeFault {
		t.Fatalf("observed %+v", got)
	}
	<-svc.proxy.slots
	for _, path := range []string{"/v1/audit-material/object/xyz", "/other", ProxyPath + strings.Repeat("g", 64)} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s answered %d", path, rec.Code)
		}
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, grantFor(svc, 1000, clock().Add(time.Minute)), nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST answered %d", rec.Code)
	}
}
