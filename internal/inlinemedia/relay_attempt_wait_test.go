package inlinemedia

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
)

// The Builder's attempt book is what the relay waits on.
var _ AttemptWatcher = (*attempt.Book)(nil)

// watchAttempts is an attempt book that announces changes, like attempt.Book.
type watchAttempts struct {
	mu       sync.Mutex
	m        map[string]attempt.Attempt
	watchers map[string]map[int]chan struct{}
	next     int
}

func newWatchAttempts() *watchAttempts {
	return &watchAttempts{m: map[string]attempt.Attempt{}, watchers: map[string]map[int]chan struct{}{}}
}

func (s *watchAttempts) Current(taskID string) (attempt.Attempt, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.m[taskID]
	return a, ok
}

func (s *watchAttempts) Watch(taskID string) (<-chan struct{}, func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	id := s.next
	ch := make(chan struct{}, 1)
	if s.watchers[taskID] == nil {
		s.watchers[taskID] = map[int]chan struct{}{}
	}
	s.watchers[taskID][id] = ch
	return ch, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.watchers[taskID], id)
		if len(s.watchers[taskID]) == 0 {
			delete(s.watchers, taskID)
		}
	}
}

func (s *watchAttempts) set(a attempt.Attempt) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[a.TaskID] = a
	for _, ch := range s.watchers[a.TaskID] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (s *watchAttempts) watching() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, w := range s.watchers {
		n += len(w)
	}
	return n
}

// waitFixture is a relay over a watchable book, and a task id with nothing booked for it yet.
func waitFixture(t *testing.T, wait time.Duration, waiters int) (*relayFixture, *watchAttempts) {
	t.Helper()
	book := newWatchAttempts()
	f := newRelayFixture(t, config.InlineMediaConfig{AttemptWait: wait, MaxAttemptWaiters: waiters}, func(d *Deps) { d.Attempts = book })
	return f, book
}

func (f *relayFixture) unbookedTask(seed byte) string {
	return strings.Repeat(hex.EncodeToString([]byte{seed}), 32)
}

func (f *relayFixture) liveAttempt(task string) attempt.Attempt {
	return attempt.Attempt{SessionID: f.session, TaskID: task, TaskHash: f.taskHash, Worker: f.workerOp,
		TicketHash: f.ticket, Status: attempt.Pending}
}

// postTimed posts payload for task with f's signed proof and reports the status and how long the
// relay took to answer.
func (f *relayFixture) postTimed(ctx context.Context, task string, payload []byte, proofHdr string) (int, time.Duration, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, f.url(task), bytes.NewReader(payload))
	req.Header.Set(dispatch.InlineMediaProofHeader, proofHdr)
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, time.Since(start), err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, time.Since(start), nil
}

func TestUploadBeforeAcceptIsBookedWaitsAndIsServed(t *testing.T) {
	f, book := waitFixture(t, 2*time.Second, 0)
	task := f.unbookedTask(0x31)
	payload := []byte("inline output that beat its accept")
	hdr := f.proofHeader(task, payload)
	go func() {
		time.Sleep(200 * time.Millisecond)
		book.set(f.liveAttempt(task))
	}()
	code, took, err := f.postTimed(context.Background(), task, payload, hdr)
	if err != nil {
		t.Fatal(err)
	}
	if code != http.StatusOK {
		t.Fatalf("upload: got %d, want 200", code)
	}
	if took < 150*time.Millisecond {
		t.Fatalf("upload answered after %v, before the attempt was booked", took)
	}
	if f.counter("attempt_wait_served") != 1 || f.counter("streamed_verified") != 1 {
		t.Fatalf("counters: served %d streamed %d", f.counter("attempt_wait_served"), f.counter("streamed_verified"))
	}
	if n := book.watching(); n != 0 {
		t.Fatalf("%d watches left open", n)
	}
}

func TestUploadWithNoAttemptEverIsRefusedAtTheWaitLimit(t *testing.T) {
	f, book := waitFixture(t, 300*time.Millisecond, 0)
	task := f.unbookedTask(0x32)
	payload := []byte("never booked")
	code, took, err := f.postTimed(context.Background(), task, payload, f.proofHeader(task, payload))
	if err != nil {
		t.Fatal(err)
	}
	if code != http.StatusUnauthorized {
		t.Fatalf("upload: got %d, want 401", code)
	}
	if took < 250*time.Millisecond || took > 2*time.Second {
		t.Fatalf("refused after %v, want about the 300ms wait", took)
	}
	if f.counter("attempt_wait_timeout") != 1 {
		t.Fatalf("attempt_wait_timeout = %d", f.counter("attempt_wait_timeout"))
	}
	if n := book.watching(); n != 0 {
		t.Fatalf("%d watches left open", n)
	}
}

func TestUploadForAnotherWorkersOrEndedAttemptIsRefusedAtOnce(t *testing.T) {
	f, book := waitFixture(t, 2*time.Second, 0)
	other := f.unbookedTask(0x33)
	a := f.liveAttempt(other)
	a.Worker = makeSigner(t, 0x61).Address()
	book.set(a)
	ended := f.unbookedTask(0x34)
	b := f.liveAttempt(ended)
	b.Status = attempt.Rejected
	book.set(b)
	for _, task := range []string{other, ended} {
		payload := []byte("not this Worker's to deliver")
		code, took, err := f.postTimed(context.Background(), task, payload, f.proofHeader(task, payload))
		if err != nil {
			t.Fatal(err)
		}
		if code != http.StatusUnauthorized || took > time.Second {
			t.Fatalf("task %s: got %d after %v, want 401 at once", task[:4], code, took)
		}
	}
	if f.counter("attempt_wait_timeout")+f.counter("attempt_wait_served")+f.counter("attempt_wait_busy") != 0 {
		t.Fatal("a booked attempt must not be waited for")
	}
}

func TestUploadWithABadSignatureIsNotHeld(t *testing.T) {
	f, book := waitFixture(t, 2*time.Second, 0)
	task := f.unbookedTask(0x35)
	payload := []byte("forged")
	real := f.workerService
	f.workerService = makeSigner(t, 0x62)
	hdr := f.proofHeader(task, payload)
	f.workerService = real
	code, took, err := f.postTimed(context.Background(), task, payload, hdr)
	if err != nil {
		t.Fatal(err)
	}
	if code != http.StatusUnauthorized || took > time.Second {
		t.Fatalf("got %d after %v, want 401 at once", code, took)
	}
	if n := book.watching(); n != 0 || f.counter("attempt_wait_timeout") != 0 {
		t.Fatal("an unsigned upload was held")
	}
}

func TestWakingUpRunsTheFullAttemptCheck(t *testing.T) {
	f, book := waitFixture(t, 2*time.Second, 0)
	task := f.unbookedTask(0x36)
	payload := []byte("the task went to someone else")
	hdr := f.proofHeader(task, payload)
	go func() {
		time.Sleep(100 * time.Millisecond)
		a := f.liveAttempt(task)
		a.Worker = makeSigner(t, 0x63).Address()
		book.set(a)
	}()
	code, took, err := f.postTimed(context.Background(), task, payload, hdr)
	if err != nil {
		t.Fatal(err)
	}
	if code != http.StatusUnauthorized || took > time.Second {
		t.Fatalf("got %d after %v, want 401 once the other Worker's attempt is booked", code, took)
	}
	if f.counter("attempt_wait_served") != 0 {
		t.Fatal("a wake-up must not relax the attempt check")
	}
}

func TestAttemptWaitersAreCapped(t *testing.T) {
	f, book := waitFixture(t, 2*time.Second, 1)
	first := f.unbookedTask(0x37)
	p1 := []byte("first, waits")
	h1 := f.proofHeader(first, p1)
	done := make(chan int, 1)
	go func() {
		code, _, _ := f.postTimed(context.Background(), first, p1, h1)
		done <- code
	}()
	deadline := time.Now().Add(time.Second)
	for book.watching() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	second := f.unbookedTask(0x38)
	p2 := []byte("second, over the cap")
	code, took, err := f.postTimed(context.Background(), second, p2, f.proofHeader(second, p2))
	if err != nil {
		t.Fatal(err)
	}
	if code != http.StatusUnauthorized || took > time.Second {
		t.Fatalf("second upload: got %d after %v, want 401 at once", code, took)
	}
	if f.counter("attempt_wait_busy") != 1 {
		t.Fatalf("attempt_wait_busy = %d", f.counter("attempt_wait_busy"))
	}
	book.set(f.liveAttempt(first))
	if c := <-done; c != http.StatusOK {
		t.Fatalf("first upload: got %d, want 200", c)
	}
}

// TestCancelledUploadStopsWaitingAndFreesItsSlot runs over HTTP/2, as a Worker's upload to a TLS
// Builder does: the client's stream reset cancels the request context. Over HTTP/1.1 the server
// sees a client go away only once it reads the body, which a waiting upload does not do, so there
// the slot is held until the wait limit.
func TestCancelledUploadStopsWaitingAndFreesItsSlot(t *testing.T) {
	f, book := waitFixture(t, 5*time.Second, 1)
	h2 := httptest.NewUnstartedServer(f.srv.Config.Handler)
	h2.EnableHTTP2 = true
	h2.StartTLS()
	t.Cleanup(h2.Close)
	task := f.unbookedTask(0x39)
	payload := []byte("client gives up")
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, h2.URL+strings.TrimPrefix(f.url(task), f.srv.URL), bytes.NewReader(payload))
	req.Header.Set(dispatch.InlineMediaProofHeader, f.proofHeader(task, payload))
	start := time.Now()
	resp, err := h2.Client().Do(req)
	took := time.Since(start)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("cancelled upload was answered %d (proto %s)", resp.StatusCode, resp.Proto)
	}
	if took > 2*time.Second {
		t.Fatalf("cancelled upload: err %v after %v", err, took)
	}
	deadline := time.Now().Add(2 * time.Second)
	for book.watching() != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n := book.watching(); n != 0 {
		t.Fatalf("%d watches left open after the client went away", n)
	}
	// The slot is free again: the next upload may wait and is served.
	next := f.unbookedTask(0x3a)
	p := []byte("next one")
	h := f.proofHeader(next, p)
	go func() {
		time.Sleep(100 * time.Millisecond)
		book.set(f.liveAttempt(next))
	}()
	code, _, err := f.postTimed(context.Background(), next, p, h)
	if err != nil || code != http.StatusOK {
		t.Fatalf("next upload: %d %v", code, err)
	}
}

func TestAttemptWaitCanBeTurnedOff(t *testing.T) {
	f, _ := waitFixture(t, -1, 0)
	task := f.unbookedTask(0x3b)
	payload := []byte("no wait")
	code, took, err := f.postTimed(context.Background(), task, payload, f.proofHeader(task, payload))
	if err != nil {
		t.Fatal(err)
	}
	if code != http.StatusUnauthorized || took > time.Second {
		t.Fatalf("got %d after %v, want 401 at once", code, took)
	}
}

// countingKeys counts service key lookups. When hold is set, a lookup announces itself on entered
// and blocks until hold is closed.
type countingKeys struct {
	ServiceKeyLookup
	n       atomic.Int64
	entered chan struct{}
	hold    chan struct{}
}

func (k *countingKeys) QueryCurrentServiceKey(ctx context.Context, participantType, operator string) (chaincli.ServiceKeyState, error) {
	k.n.Add(1)
	if k.hold != nil {
		k.entered <- struct{}{}
		<-k.hold
	}
	return k.ServiceKeyLookup.QueryCurrentServiceKey(ctx, participantType, operator)
}

func TestUploadThatMayNotWaitReadsNoServiceKey(t *testing.T) {
	stranger := makeSigner(t, 0x71).Address()
	for name, tc := range map[string]struct {
		cfg  config.InlineMediaConfig
		tune func(*Deps)
	}{
		"wait turned off":        {cfg: config.InlineMediaConfig{AttemptWait: -1}},
		"Worker not allowed":     {cfg: config.InlineMediaConfig{AttemptWait: time.Second, AllowedWorkers: []string{stranger}}},
		"book cannot be watched": {cfg: config.InlineMediaConfig{AttemptWait: time.Second}, tune: func(d *Deps) { d.Attempts = mapAttempts{} }},
	} {
		t.Run(name, func(t *testing.T) {
			keys := &countingKeys{}
			f := newRelayFixture(t, tc.cfg, func(d *Deps) {
				keys.ServiceKeyLookup, d.ServiceKeys = d.ServiceKeys, keys
				d.Attempts = newWatchAttempts()
				if tc.tune != nil {
					tc.tune(d)
				}
			})
			task := f.unbookedTask(0x3b)
			payload := []byte("no attempt here")
			code, took, err := f.postTimed(context.Background(), task, payload, f.proofHeader(task, payload))
			if err != nil {
				t.Fatal(err)
			}
			if code != http.StatusUnauthorized || took > 500*time.Millisecond {
				t.Fatalf("got %d after %v, want 401 at once", code, took)
			}
			if n := keys.n.Load(); n != 0 {
				t.Fatalf("%d service key lookups, want 0", n)
			}
		})
	}
}

// TestAttemptWaitSlotCoversTheServiceKeyLookup fills the only slot with an upload still resolving
// its service key: a second one is refused without a lookup of its own.
func TestAttemptWaitSlotCoversTheServiceKeyLookup(t *testing.T) {
	keys := &countingKeys{entered: make(chan struct{}, 2), hold: make(chan struct{})}
	book := newWatchAttempts()
	f := newRelayFixture(t, config.InlineMediaConfig{AttemptWait: 2 * time.Second, MaxAttemptWaiters: 1}, func(d *Deps) {
		keys.ServiceKeyLookup, d.ServiceKeys = d.ServiceKeys, keys
		d.Attempts = book
	})
	first := f.unbookedTask(0x3c)
	p1 := []byte("holds the slot")
	h1 := f.proofHeader(first, p1)
	done := make(chan int, 1)
	go func() {
		code, _, _ := f.postTimed(context.Background(), first, p1, h1)
		done <- code
	}()
	<-keys.entered
	second := f.unbookedTask(0x3d)
	p2 := []byte("over the cap")
	code, took, err := f.postTimed(context.Background(), second, p2, f.proofHeader(second, p2))
	n := keys.n.Load()
	book.set(f.liveAttempt(first))
	close(keys.hold)
	if err != nil {
		t.Fatal(err)
	}
	if code != http.StatusUnauthorized || took > 500*time.Millisecond {
		t.Fatalf("second upload: got %d after %v, want 401 at once", code, took)
	}
	if n != 1 || f.counter("attempt_wait_busy") != 1 {
		t.Fatalf("lookups %d (want only the first upload's), busy %d", n, f.counter("attempt_wait_busy"))
	}
	if c := <-done; c != http.StatusOK {
		t.Fatalf("first upload: got %d, want 200", c)
	}
}
