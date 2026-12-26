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

	"github.com/TrueOpen/nexus/internal/s3lock"
)

// keyStorage accepts the admin and refuses the presigned requests of the access keys in refuse.
type keyStorage struct {
	mu      sync.Mutex
	refuse  map[string]int // access key -> status
	objects map[string]bool
	signed  int
}

func (k *keyStorage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if cred := r.URL.Query().Get("X-Amz-Credential"); cred != "" {
		k.signed++
		name, _, _ := strings.Cut(cred, "/")
		if status := k.refuse[name]; status != 0 {
			w.WriteHeader(status)
			return
		}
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
		"uploader refused, proxied download": {map[string]int{"up": 403}, true, false},
	} {
		t.Run(name, func(t *testing.T) {
			store := &keyStorage{refuse: tc.refuse, objects: map[string]bool{}}
			srv := httptest.NewServer(store)
			defer srv.Close()
			now := time.Now()
			dc := &DC{ID: "dc1", S3: &s3lock.Client{Endpoint: srv.URL, Region: "r", Bucket: "b",
				Admin: s3lock.Credentials{AccessKey: "admin", SecretKey: "s"}, Uploader: s3lock.Credentials{AccessKey: "up", SecretKey: "s"},
				Downloader: s3lock.Credentials{AccessKey: "down", SecretKey: "s"}}}
			svc := New(Config{Now: func() time.Time { return now }, BuilderOperator: "b1"}, &fakeChain{}, &fakeKeys{}, nil, nil, nil, nil, []*DC{dc}, nil, nil)
			if tc.proxied {
				svc.proxy = &downloadProxy{}
			}
			for range ProbeFailuresMax {
				svc.ProbeDCs(context.Background())
			}
			if got := svc.pickDC(now) != nil; got != tc.picked {
				t.Errorf("data center picked: %v, want %v", got, tc.picked)
			}
			if got := svc.DCProbeHealthy(now); got != tc.picked {
				t.Errorf("reported healthy: %v, want %v", got, tc.picked)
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
