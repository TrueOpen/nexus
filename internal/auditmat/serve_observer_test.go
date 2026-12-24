package auditmat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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
	heights   []uint64
}

func (o *recordingObserver) ObserveServe(_ []byte, verifier string, _ uint64, outcome ServeOutcome, why string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.got = append(o.got, observed{verifier, outcome, why})
}

func (o *recordingObserver) ObserveDelivered(_ []byte, verifier string, height uint64, bundle []byte, size uint64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.heights = append(o.heights, height)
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
	// ignoreRange answers 200 with the whole object; corrupt flips a byte.
	ignoreRange bool
	corrupt     bool
}

func (f *fakeObjectStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.HasSuffix(r.URL.Path, "/"+f.key) || r.URL.Query().Get("versionId") != f.version {
		http.Error(w, "<Error><Code>NoSuchVersion</Code></Error>", http.StatusNotFound)
		return
	}
	f.reads++
	if f.corrupt {
		body := append([]byte(nil), f.body...)
		body[0] ^= 1
		var from, to int
		_, _ = fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &from, &to)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to, len(body)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(body[from : to+1])
		return
	}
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
	if f.ignoreRange {
		// A gateway that ignores Range: 200 with the whole object.
		w.Header().Set("Content-Length", strconv.Itoa(len(f.body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(f.body)
		return
	}
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to, len(f.body)))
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
	sum := sha256.Sum256(body)
	rigMu.Lock()
	rigBundles[svc] = sum[:]
	rigMu.Unlock()
	svc.dcs = []*DC{{ID: "dc", S3: &s3lock.Client{Endpoint: srv.URL, Region: "r", Bucket: "audit-bucket"}}}
	return svc, obj, obs, h, clock
}

// rigBundles holds each proxy rig's object hash (the locked bundle hash).
var (
	rigMu      sync.Mutex
	rigBundles = map[*Service][]byte{}
)

func grantFor(svc *Service, size int, expires time.Time) string {
	return grantAs(svc, "trueopen1verifier", size, expires, 50)
}

func grantAs(svc *Service, verifier string, size int, expires time.Time, issued uint64) string {
	rigMu.Lock()
	bundle := rigBundles[svc]
	rigMu.Unlock()
	url, err := svc.proxy.issue(proxyGrant{taskID: bytes.Repeat([]byte{1}, 32), verifier: verifier, dc: svc.dcs[0],
		key: "locked/t/b.tar.zst.enc", version: "v1", size: uint64(size), bundle: bundle, expires: expires, issuedHeight: issued})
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
	sum := sha256.Sum256(obj.body)
	if delivered := waitDelivered(obs, 1); len(delivered) != 1 || delivered[0] != fmt.Sprintf("trueopen1verifier:%x:10000", sum[:2]) {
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

// round-02 N1: one Verifier holds at most MaxUnusedGrantsPerVerifier unused
// addresses and MaxStreamsPerVerifier streams of a task; above that it is
// refused, and the refusal is its own (not this Task Builder's fault).
func TestDownloadProxyBoundsEachVerifier(t *testing.T) {
	svc, _, obs, h, clock := proxyRig(t, 1000, 100)
	exp := clock().Add(time.Minute)
	var paths []string
	for i := 0; i < MaxUnusedGrantsPerVerifier; i++ {
		paths = append(paths, grantAs(svc, "trueopen1greedy", 1000, exp, 50))
	}
	rigMu.Lock()
	bundle := rigBundles[svc]
	rigMu.Unlock()
	if _, err := svc.proxy.issue(proxyGrant{taskID: bytes.Repeat([]byte{1}, 32), verifier: "trueopen1greedy", dc: svc.dcs[0],
		key: "locked/t/b.tar.zst.enc", version: "v1", size: 1000, bundle: bundle, expires: exp}); !errors.Is(err, ErrVerifierQuota) {
		t.Fatalf("address above the quota: %v", err)
	}
	_ = grantAs(svc, "trueopen1other", 1000, exp, 50) // another Verifier is not affected
	// Streams: the greedy Verifier already holds its streams of the task.
	svc.proxy.mu.Lock()
	svc.proxy.active[hex.EncodeToString(bytes.Repeat([]byte{1}, 32))+"|trueopen1greedy"] = MaxStreamsPerVerifier
	svc.proxy.mu.Unlock()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, paths[0], nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("stream above the quota answered %d", rec.Code)
	}
	if got, _ := obs.snapshot(); len(got) != 1 || got[0].outcome != ServeOverQuota || got[0].verifier != "trueopen1greedy" {
		t.Fatalf("observed %+v", got)
	}
}

// round-02 N1: a receiver slower than the minimum rate is cut: no delivery,
// no fault, and its stream ends.
func TestDownloadProxyCutsASlowReceiver(t *testing.T) {
	const size = 48 << 20
	svc, _, obs, h, clock := proxyRig(t, size, 1<<20)
	svc.proxy.writeBase, svc.proxy.minRate = 300*time.Millisecond, 1<<40
	srv := proxyServer(h)
	defer srv.Close()
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: x\r\n\r\n", grantFor(svc, size, clock().Add(time.Minute)))
	_, _ = io.ReadFull(conn, make([]byte, 1024)) // then never read again
	deadline := time.Now().Add(10 * time.Second)
	for {
		svc.proxy.mu.Lock()
		n := len(svc.proxy.active)
		svc.proxy.mu.Unlock()
		if n == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the slow receiver's stream was not cut")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got, delivered := obs.snapshot(); len(delivered) != 0 || len(got) != 0 {
		t.Fatalf("slow receiver: delivered %v observed %+v", delivered, got)
	}
}

// round-02 N4: a gateway that ignores Range, or bytes that do not hash to the
// locked bundle, are this Task Builder's fault and no delivery.
func TestDownloadProxyChecksTheBytes(t *testing.T) {
	for _, mode := range []string{"ignore range", "corrupt"} {
		const size = 10_000
		svc, obj, obs, h, clock := proxyRig(t, size, 3000)
		obj.mu.Lock()
		obj.ignoreRange, obj.corrupt = mode == "ignore range", mode == "corrupt"
		obj.mu.Unlock()
		srv := proxyServer(h)
		resp, err := http.Get(srv.URL + grantFor(svc, size, clock().Add(time.Minute)))
		if err == nil {
			_, _ = io.ReadAll(resp.Body)
			resp.Body.Close()
		}
		time.Sleep(200 * time.Millisecond)
		got, delivered := obs.snapshot()
		if len(delivered) != 0 || len(got) == 0 || got[len(got)-1].outcome != ServeFault {
			t.Fatalf("%s: delivered %v observed %+v", mode, delivered, got)
		}
		srv.Close()
	}
}

// round-02 N3: a delivery is recorded at a fresh height, never below the
// issue height; unknown (0) when the chain cannot be read then.
func TestDownloadProxyDeliveryHeight(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("deliveries are confirmed with SIOCOUTQ (Linux)")
	}
	const size = 5000
	svc, _, obs, h, clock := proxyRig(t, size, 3000)
	srv := proxyServer(h)
	defer srv.Close()
	chain := svc.chain.(*fakeChain)
	fetch := func(issued uint64) {
		resp, err := http.Get(srv.URL + grantAs(svc, "trueopen1verifier", size, clock().Add(time.Minute), issued))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
	}
	// The proxy reads the delivery height only after the receiver has
	// acknowledged every byte (SIOCOUTQ drained), which may follow the
	// client's read: wait for each delivery before the next step, so the
	// chain error below is never seen by an earlier delivery.
	delivered := func(n int) {
		if got := waitDelivered(obs, n); len(got) != n {
			t.Fatalf("waiting for delivery %d: delivered %v", n, got)
		}
	}
	fetch(50) // chain at 100
	delivered(1)
	fetch(150)
	delivered(2)
	chain.mu.Lock()
	chain.heightErr = errors.New("node down")
	chain.mu.Unlock()
	fetch(50)
	delivered(3)
	obs.mu.Lock()
	heights := append([]uint64(nil), obs.heights...)
	obs.mu.Unlock()
	if len(heights) != 3 || heights[0] != 100 || heights[1] != 150 || heights[2] != 0 {
		t.Fatalf("delivery heights %v", heights)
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

// The slice deadline follows the configured rate and base; zero values keep
// the defaults (256 KiB/s and 10 s: an 8 MiB slice has 42 s).
func TestDownloadProxySliceDeadlineIsConfigurable(t *testing.T) {
	st, _ := OpenStore(t.TempDir())
	t.Cleanup(func() { _ = st.Close() })
	svc := New(Config{ChainID: "c4-chain", BuilderOperator: builderOp}, &fakeChain{height: 100}, nil, nil, nil, nil, st, nil, nil, nil)
	if _, err := svc.EnableDownloadProxy(ProxyConfig{PublicBaseURL: "https://proxy.example"}); err != nil {
		t.Fatal(err)
	}
	if got := svc.proxy.sliceDeadline(DefaultProxySliceBytes); got != 42*time.Second {
		t.Fatalf("default deadline of an 8 MiB slice: %v", got)
	}
	if svc.proxy.minRate != DefaultProxyMinBytesPerSecond || svc.proxy.writeBase != DefaultProxyWriteBase || svc.proxy.slice != DefaultProxySliceBytes {
		t.Fatalf("defaults: rate %d base %v slice %d", svc.proxy.minRate, svc.proxy.writeBase, svc.proxy.slice)
	}
	if _, err := svc.EnableDownloadProxy(ProxyConfig{PublicBaseURL: "https://proxy.example", SliceBytes: 1 << 20,
		MinBytesPerSecond: 16 << 10, WriteBase: 30 * time.Second}); err != nil {
		t.Fatal(err)
	}
	if got := svc.proxy.sliceDeadline(1 << 20); got != 94*time.Second {
		t.Fatalf("1 MiB at 16 KiB/s plus 30 s: %v", got)
	}
}

// A receiver that reads steadily but slower than the default rate is cut
// under the defaults and served whole under a lower configured rate (the
// devnet case: a Verifier across the Pacific read at about 100 KB/s).
func TestDownloadProxyServesASlowSteadyReceiverAtTheConfiguredRate(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("deliveries are confirmed with SIOCOUTQ (Linux)")
	}
	const size = 16 << 20 // well above what the kernel buffers absorb
	run := func(rate int, base time.Duration) (int, []string) {
		svc, _, obs, h, clock := proxyRig(t, size, 1<<20)
		svc.proxy.minRate, svc.proxy.writeBase = rate, base
		// The last bytes sit in this side's send buffer (up to 4 MiB) and drain at the receiver's
		// pace, about 2.5 s here: wait for them as long as production does.
		svc.proxy.ackTimeout = DefaultProxyAckTimeout
		srv := proxyServer(h)
		defer srv.Close()
		conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetReadBuffer(64 << 10)
		}
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: x\r\n\r\n", grantFor(svc, size, clock().Add(time.Minute)))
		// Read about 2 MiB/s: a slice of 1 MiB takes ~0.5 s.
		got, buf := 0, make([]byte, 64<<10)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			n, err := conn.Read(buf)
			got += n
			if err != nil {
				break
			}
			time.Sleep(30 * time.Millisecond)
		}
		_, delivered := obs.snapshot()
		return got, delivered
	}
	// A floor far above what the receiver reads (64 MiB/s, 50 ms base) cuts it.
	if got, delivered := run(64<<20, 50*time.Millisecond); len(delivered) != 0 || got >= size {
		t.Fatalf("a receiver below the floor was served: %d bytes, delivered %v", got, delivered)
	}
	// A floor below what it reads serves it whole and records the delivery.
	if got, delivered := run(256<<10, 2*time.Second); len(delivered) != 1 || got < size {
		t.Fatalf("a receiver above the floor was cut: %d of %d bytes, delivered %v", got, size, delivered)
	}
}
