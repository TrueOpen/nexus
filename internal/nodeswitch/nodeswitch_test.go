package nodeswitch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeNode serves RPC under / and gRPC paths under /rest.
type fakeNode struct {
	*httptest.Server
	name    string
	height  atomic.Uint64
	chain   atomic.Value
	down    atomic.Bool
	hold    chan struct{} // /slow waits for it
	mu      sync.Mutex
	served  []string
	started chan string
	noIndex atomic.Bool
}

func newFake(t *testing.T, name string, height uint64) *fakeNode {
	f := &fakeNode{name: name, hold: make(chan struct{}), started: make(chan string, 16)}
	f.height.Store(height)
	f.chain.Store("chain-1")
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.down.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		switch r.URL.Path {
		case "/abci_info":
			fmt.Fprintf(w, `{"result":{"response":{"last_block_height":"%d"}}}`, f.height.Load())
			return
		case "/status":
			index := "on"
			if f.noIndex.Load() {
				index = "off"
			}
			fmt.Fprintf(w, `{"result":{"node_info":{"network":%q,"other":{"tx_index":%q}}}}`, f.chain.Load(), index)
			return
		}
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.served = append(f.served, r.Method+" "+r.URL.RequestURI()+" "+string(body))
		f.mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/slow") || strings.HasSuffix(r.URL.Path, broadcastPath) {
			f.started <- r.URL.Path
			if strings.Contains(r.URL.Path, "EventService/") {
				fmt.Fprint(w, "event ")
				w.(http.Flusher).Flush()
			}
			select {
			case <-f.hold:
			case <-r.Context().Done():
			}
		}
		fmt.Fprint(w, name)
	})
	f.Server = httptest.NewServer(h)
	t.Cleanup(f.Close)
	return f
}

type harness struct {
	*Switch
	now     time.Time
	log     bytes.Buffer
	a, b    *fakeNode
	httpc   *http.Client
	changes []string
}

func setup(t *testing.T, ha, hb uint64) *harness {
	h := &harness{now: time.Unix(1000, 0), a: newFake(t, "a", ha), b: newFake(t, "b", hb)}
	tr := http.DefaultTransport
	s, err := New(Config{OnChange: func(from, to int) { h.changes = append(h.changes, fmt.Sprint(from, "->", to)) },
		ChainID: "chain-1", MaxLag: 15, Now: func() time.Time { return h.now },
		Logger: slog.New(slog.NewTextHandler(&h.log, nil)),
		Nodes:  []Node{{h.a.URL, h.a.URL + "/rest", tr, tr}, {h.b.URL + "/", h.b.URL + "/api/rest", tr, tr}}})
	if err != nil {
		t.Fatal(err)
	}
	h.Switch, h.httpc = s, &http.Client{Transport: s, Timeout: 20 * time.Second}
	return h
}

func (h *harness) polls(n int) {
	for i := 0; i < n; i++ {
		h.now = h.now.Add(2 * time.Second)
		h.poll(context.Background())
	}
}

func (h *harness) ask(t *testing.T, path string) string {
	t.Helper()
	r, err := h.httpc.Get(h.a.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return string(b)
}

func (h *harness) want(t *testing.T, name, when string) {
	t.Helper()
	if got := h.ask(t, "/x"); got != name {
		t.Fatalf("%s: node %s served, want %s\n%s", when, got, name, h.log.String())
	}
}

func TestLeavesALaggingNodeAndReturnsOnceItKeptUp(t *testing.T) {
	h := setup(t, 100, 115)
	h.polls(5)
	h.want(t, "a", "15 behind is allowed")
	h.b.height.Store(116)
	h.polls(2)
	h.want(t, "a", "two bad polls")
	h.polls(1)
	h.want(t, "b", "three bad polls")
	if !strings.Contains(h.log.String(), "chain_node_changed") {
		t.Fatalf("the change is not logged: %s", h.log.String())
	}

	h.a.height.Store(116)
	h.polls(30) // 58 s since it was first seen level
	h.a.height.Store(110)
	h.b.height.Store(120)
	h.polls(1)
	h.a.height.Store(120)
	h.polls(60) // 118 s: the wait began anew
	h.want(t, "b", "not yet two minutes level")
	h.polls(2)
	h.want(t, "a", "two minutes level")
	if st, n := h.State(); n != 2 || !st[0].InUse || st[1].InUse || st[1].Height != 120 {
		t.Fatalf("state %+v changes %d", st, n)
	}
	if fmt.Sprint(h.changes) != "[0->1 1->0]" {
		t.Fatalf("changes reported %q", h.changes)
	}

	// Leaving again soon after doubles the wait.
	h.a.height.Store(100)
	h.polls(3)
	h.want(t, "b", "behind again")
	h.a.height.Store(120)
	h.polls(100)
	h.want(t, "b", "200 s of the doubled 240 s")
	h.polls(25)
	h.want(t, "a", "after the doubled wait")
}

func TestNeverMovesToALowerHeight(t *testing.T) {
	h := setup(t, 100, 100)
	h.polls(1)
	h.a.down.Store(true)
	h.b.height.Store(104) // a may have served up to 105
	h.polls(3)
	if st, _ := h.State(); !st[0].InUse {
		t.Fatal("moved to a node that may lack a block already read")
	}
	h.b.height.Store(105)
	h.polls(4) // every try holds requests: the next one waits
	if n := h.Failed(); n != 1 {
		t.Fatalf("%d failed changes counted within the pause, want 1\n%s", n, h.log.String())
	}
	h.polls(1)
	if st, _ := h.State(); !st[1].InUse {
		t.Fatalf("did not move at the needed height\n%s", h.log.String())
	}
	// Return: a is two behind b, near enough to be tried but short of it.
	h.a.down.Store(false)
	h.a.height.Store(103)
	h.polls(62)
	h.want(t, "b", "the first node lacks two blocks")
	h.a.height.Store(105)
	h.polls(5)
	h.want(t, "a", "the first node has every block")
}

func TestStaysWhenNoNodeIsBetter(t *testing.T) {
	h := setup(t, 100, 80)
	h.polls(10)
	h.want(t, "a", "the backup is behind")
	h.a.down.Store(true)
	h.b.down.Store(true)
	h.polls(10)
	if _, n := h.State(); n != 0 {
		t.Fatalf("%d changes with no node answering", n)
	}
	if got := strings.Count(h.log.String(), "no other configured node is better"); got != 1 {
		t.Fatalf("staying logged %d times, want 1", got)
	}
}

func TestANodeWithoutATransactionIndexIsNotUsed(t *testing.T) {
	h := setup(t, 100, 100)
	h.b.noIndex.Store(true)
	h.Start(context.Background())
	if got := strings.Count(h.log.String(), "it does not index transactions"); got != 1 {
		t.Fatalf("the backup without an index was reported %d times at start, want 1\n%s", got, h.log.String())
	}
	h.a.height.Store(105)
	h.b.height.Store(200)
	h.polls(5)
	h.want(t, "a", "the backup does not index transactions")
	h.b.noIndex.Store(false)
	h.polls(5)
	h.want(t, "b", "the backup indexes transactions now")
}

func TestANodeOfAnotherChainIsNotUsed(t *testing.T) {
	h := setup(t, 100, 900)
	h.b.chain.Store("chain-2")
	h.polls(5)
	h.want(t, "a", "the backup serves another chain")
	h.a.down.Store(true)
	h.polls(5)
	if st, _ := h.State(); !st[0].InUse || st[1].Answered {
		t.Fatalf("state %+v", st)
	}
}

func TestRequestsAreReaddressed(t *testing.T) {
	h := setup(t, 100, 200)
	h.polls(3)
	h.ask(t, "/block?height=5")
	h.ask(t, "/rest/cosmos/x%2Fy?a=1&b=2")
	r, err := h.httpc.Post(h.a.URL+"/rest/txs", "application/json", strings.NewReader("tx"))
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	want := []string{"GET /block?height=5 ", "GET /api/rest/cosmos/x%2Fy?a=1&b=2 ", "POST /api/rest/txs tx"}
	if fmt.Sprint(h.b.served) != fmt.Sprint(want) {
		t.Fatalf("served %q, want %q", h.b.served, want)
	}
	if _, err := h.httpc.Get("http://127.0.0.1:1/x"); err == nil || !strings.Contains(err.Error(), "not an address") {
		t.Fatalf("a foreign address: %v", err)
	}
}

// When a node is left, reads and event streams still open end with
// ErrNodeChanged; a submission gets its answer; a stream alone does not hold
// the change up.
func TestRequestsOutDuringAChange(t *testing.T) {
	h := setup(t, 100, 200)
	stream, err := h.httpc.Post(h.a.URL+"/rest/task.v1.TaskEventService/slow", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	<-h.a.started
	if h.nodes[0].inflight.Load() != 0 {
		t.Fatal("an open event stream counts as a request to wait for")
	}
	get, post := make(chan error, 1), make(chan string, 1)
	go func() {
		_, err := h.httpc.Post(h.a.URL+"/rest/task.v1.Query/slow", "", nil)
		get <- err
	}()
	<-h.a.started
	go func() {
		r, err := h.httpc.Post(h.a.URL+"/rest"+broadcastPath, "", strings.NewReader("tx"))
		if err != nil {
			post <- err.Error()
			return
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		post <- string(b)
	}()
	<-h.a.started
	h.polls(3)
	h.want(t, "b", "after the change")
	if err := <-get; !errors.Is(err, ErrNodeChanged) || errors.Is(err, context.Canceled) {
		t.Fatalf("the read out: %v, want ErrNodeChanged", err)
	}
	if b, err := io.ReadAll(stream.Body); string(b) != "event " || !errors.Is(err, ErrNodeChanged) {
		t.Fatalf("the stream ended %q, %v, want its event and ErrNodeChanged", b, err)
	}
	close(h.a.hold)
	if got := <-post; got != "a" {
		t.Fatalf("the submission out: %q, want the answer of a", got)
	}
	if n := h.nodes[0].inflight.Load(); n != 0 {
		t.Fatalf("%d requests still counted", n)
	}
}

func TestStartPicksANodeThatIsWell(t *testing.T) {
	h := setup(t, 100, 200)
	h.Start(context.Background())
	h.want(t, "b", "at start")
	h = setup(t, 199, 200)
	h.Start(context.Background())
	h.want(t, "a", "at start with both level")
}

// Many readers through repeated changes never see the height go back.
func TestReadersNeverSeeTheChainGoBack(t *testing.T) {
	h := setup(t, 1000, 1000)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var last uint64
			for {
				select {
				case <-stop:
					return
				default:
				}
				r, err := h.httpc.Get(h.a.URL + "/abci_info")
				if err != nil {
					continue
				}
				b, _ := io.ReadAll(r.Body)
				var got uint64
				if _, err := fmt.Sscanf(string(b), `{"result":{"response":{"last_block_height":"%d"`, &got); err != nil {
					continue
				}
				if got < last {
					t.Errorf("height went from %d to %d", last, got)
				}
				last = got
			}
		}()
	}
	for i := 0; i < 6; i++ {
		lead, lag := h.a, h.b
		if st, _ := h.State(); st[0].InUse {
			lead, lag = h.b, h.a
		}
		lead.height.Add(100)
		h.polls(3)
		lag.height.Store(lead.height.Load())
	}
	close(stop)
	wg.Wait()
	if _, n := h.State(); n != 6 {
		t.Fatalf("%d changes, want 6", n)
	}
}
