package auditmat

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/c4heartbeat"
	"github.com/TrueOpen/nexus/internal/s3lock"
)

// keyStorage answers the requests of the access keys in refuse with the given status.
type keyStorage struct {
	mu      sync.Mutex
	refuse  map[string]int // access key -> status
	objects map[string]bool
	signed  int
}

func (k *keyStorage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	name := "admin"
	if cred := r.URL.Query().Get("X-Amz-Credential"); cred != "" {
		k.signed++
		name, _, _ = strings.Cut(cred, "/")
	}
	if status := k.refuse[name]; status != 0 {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("x-amz-version-id", "v1")
	switch r.Method {
	case http.MethodPut:
		k.objects[r.URL.Path] = true
	case http.MethodDelete:
		delete(k.objects, r.URL.Path)
	case http.MethodGet:
		if !k.objects[r.URL.Path] {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}
}

func (k *keyStorage) set(refuse map[string]int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.refuse = refuse
}

// The probe object proves the admin key pair only. A refused uploader or downloader must stop upload
// tickets: material locked behind a refused downloader could never be checked by a Verifier.
func keyService(t *testing.T, refuse map[string]int, now *time.Time) (*Service, *keyStorage, *DC) {
	t.Helper()
	store := &keyStorage{refuse: refuse, objects: map[string]bool{}}
	srv := httptest.NewServer(store)
	t.Cleanup(srv.Close)
	dc := &DC{ID: "dc1", S3: &s3lock.Client{Endpoint: srv.URL, Region: "r", Bucket: "b",
		Admin: s3lock.Credentials{AccessKey: "admin", SecretKey: "s"}, Uploader: s3lock.Credentials{AccessKey: "up", SecretKey: "s"},
		Downloader: s3lock.Credentials{AccessKey: "down", SecretKey: "s"}}}
	return New(Config{Now: func() time.Time { return *now }, BuilderOperator: "b1"}, &fakeChain{}, &fakeKeys{}, nil, nil, nil, nil, []*DC{dc}, nil, nil), store, dc
}

func TestRefusedPresigningKeysStopTickets(t *testing.T) {
	for name, tc := range map[string]struct {
		refuse  map[string]int
		proxied bool
		picked  bool
	}{
		"all accepted":                       {nil, false, true},
		"uploader refused":                   {map[string]int{"up": 403}, false, false},
		"downloader refused":                 {map[string]int{"down": 403}, false, false},
		"downloader refused, not in use":     {map[string]int{"down": 403}, true, true},
		"storage error proves nothing":       {map[string]int{"up": 503}, false, true},
		"admin refused":                      {map[string]int{"admin": 401}, false, false},
		"uploader refused, proxied download": {map[string]int{"up": 403}, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			now := time.Now()
			svc, store, dc := keyService(t, tc.refuse, &now)
			if tc.proxied {
				svc.proxy = &downloadProxy{}
			}
			// The start is refused exactly when a key pair is.
			if err := svc.CheckStorageKeys(context.Background()); (err == nil) != tc.picked {
				t.Errorf("start check: %v, want accepted=%v", err, tc.picked)
			}
			if got := svc.pickDC(now) != nil; got != tc.picked {
				t.Errorf("data center picked: %v, want %v", got, tc.picked)
			}
			if got := svc.DCProbeHealthy(now); got != tc.picked {
				t.Errorf("reported healthy: %v, want %v", got, tc.picked)
			}
			if got := svc.StorageKeysRefused(); got == tc.picked {
				t.Errorf("reported as refused: %v, want %v", got, !tc.picked)
			}
			// The operator repairs the storage: no restart is needed, and accepted keys are not tried again.
			store.set(nil)
			svc.ProbeDCs(context.Background())
			if svc.pickDC(now) != dc || !svc.DCProbeHealthy(now) {
				t.Error("still refused after the storage accepted the keys")
			}
			tried := store.signed
			svc.ProbeDCs(context.Background())
			if store.signed != tried {
				t.Error("accepted keys were tried again")
			}
			if len(store.objects) != 0 {
				t.Errorf("objects left behind: %v", store.objects)
			}
		})
	}
}

// After a refusal, a timeout or a server error says nothing about the keys: the gateway must not
// report itself healthy while it takes no material.
func TestARefusedKeyStaysRefusedUntilItWorks(t *testing.T) {
	now := time.Now()
	svc, store, dc := keyService(t, map[string]int{"down": 403}, &now)
	ctx := context.Background()
	svc.ProbeDCs(ctx)
	for _, refuse := range []map[string]int{{"down": 503}, {"admin": 503}, {"up": 500}, {"admin": 504, "down": 403}} {
		store.set(refuse)
		for range ProbeFailuresMax + 1 {
			now = now.Add(c4heartbeat.ProbeFreshness)
			svc.ProbeDCs(ctx)
			if !svc.StorageKeysRefused() || svc.DCProbeHealthy(now) || svc.pickDC(now) != nil {
				t.Fatalf("%v ended the refusal", refuse)
			}
		}
	}
	store.set(nil)
	svc.ProbeDCs(ctx)
	if svc.StorageKeysRefused() || !svc.DCProbeHealthy(now) || svc.pickDC(now) != dc {
		t.Fatal("still refused after the storage accepted the keys")
	}
}

func fatalOf(svc *Service) error {
	select {
	case err := <-svc.Fatal():
		return err
	default:
		return nil
	}
}

// The storage is down at the start and refuses a key once it answers: the process is told to exit,
// not before the refusal.
func TestARefusalAfterAnOutageAtTheStartIsFatal(t *testing.T) {
	now := time.Now()
	svc, store, _ := keyService(t, map[string]int{"admin": 503}, &now)
	ctx := context.Background()
	if err := svc.CheckStorageKeys(ctx); err != nil {
		t.Fatal(err)
	}
	for range ProbeFailuresMax {
		now = now.Add(c4heartbeat.ProbeFreshness)
		svc.ProbeDCs(ctx)
	}
	if err := fatalOf(svc); err != nil || svc.DCProbeHealthy(now) {
		t.Fatalf("fatal %v, healthy %v while the storage is down", err, svc.DCProbeHealthy(now))
	}
	store.set(map[string]int{"up": 403})
	svc.ProbeDCs(ctx)
	if err := fatalOf(svc); err != ErrStorageKeysRefused {
		t.Fatalf("fatal: %v", err)
	}
}

// Once the keys have worked, a refusal is a failure of the storage like any other: material may
// already be locked there, and its Verifiers need the pause an outage declaration gives.
func TestARefusalAfterTheKeysWorkedIsAnOutage(t *testing.T) {
	now := time.Now()
	svc, store, _ := keyService(t, nil, &now)
	ctx := context.Background()
	svc.ProbeDCs(ctx)
	store.set(map[string]int{"admin": 403})
	for range ProbeFailuresMax {
		now = now.Add(c4heartbeat.ProbeFreshness)
		svc.ProbeDCs(ctx)
	}
	if svc.StorageKeysRefused() || svc.DCProbeHealthy(now) {
		t.Fatalf("refused %v, healthy %v; want an ordinary outage", svc.StorageKeysRefused(), svc.DCProbeHealthy(now))
	}
	if err := fatalOf(svc); err != nil {
		t.Fatalf("fatal: %v", err)
	}
}

// A storage that cannot be reached is an outage, not a wrong key: the gateway starts.
func TestAnUnreachableStorageDoesNotStopTheStart(t *testing.T) {
	now := time.Now()
	svc, _, dc := keyService(t, nil, &now)
	dc.S3.Endpoint = "http://127.0.0.1:1"
	if err := svc.CheckStorageKeys(context.Background()); err != nil {
		t.Fatal(err)
	}
	if svc.StorageKeysRefused() {
		t.Fatal("an unreachable storage was taken for a refusal")
	}
}
