package s3lock

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The storage may belong to somebody the gateway does not trust. Its version id is signed into the
// material receipt that the Worker submits itself when the gateway does not. The chain has no limit
// of its own for the field (validator x/task/keeper/v1c4_self_rescue.go), but it charges 10 gas for
// every transaction byte. A Worker sizes its gas by simulation, 1.3 times the gas used, so beyond
// about 75 kB it exceeds the 1000000 gas that is free of fees and the Worker must pay. Its
// configured gas limit, often 250000, applies only when the simulation fails: then about 25 kB is
// the end. CometBFT's default mempool refuses more than 1 MiB in any case. A response header can be
// larger than all of these.
func TestHostileVersionIDsAreRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		id string
		ok bool
	}{
		"ordinary":  {"3/L4kqtJlcpXroDTDmJ+rmSpXd3dIbrHY+MTRCxf3vjVBH40Nr8X8gdRQBpUMLUo", true},
		"longest":   {strings.Repeat("v", 1024), true},
		"too long":  {strings.Repeat("v", 1025), false},
		"100 kB":    {strings.Repeat("v", 100_000), false},
		"space":     {"a b", false},
		"tab":       {"a\tb", false},
		"not ASCII": {"v\u00e9", false},
		"missing":   {"", false},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.id != "" {
					w.Header().Set("x-amz-version-id", tc.id)
				}
			}))
			defer srv.Close()
			c := &Client{Endpoint: srv.URL, Region: "r", Bucket: "b"}
			ctx := context.Background()
			if v, err := c.LockCopy(ctx, "staging/k", "v1", "locked/k", time.Now().Add(time.Hour)); (err == nil) != tc.ok || tc.ok && v != tc.id {
				t.Errorf("LockCopy: %d bytes, %v", len(v), err)
			}
			// Head and Put leave a missing id to their callers, which refuse it.
			want := tc.ok || tc.id == ""
			if v, _, err := c.Head(ctx, "locked/k", ""); (err == nil) != want || want && v != tc.id {
				t.Errorf("Head: %d bytes, %v", len(v), err)
			}
			if v, err := c.Put(ctx, "probe/k", nil, nil); (err == nil) != want || want && v != tc.id {
				t.Errorf("Put: %d bytes, %v", len(v), err)
			}
		})
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	reached := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		w.Header().Set("x-amz-version-id", "v1")
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	for _, h := range []*http.Client{nil, {Timeout: time.Second}} {
		c := &Client{Endpoint: srv.URL, Region: "r", Bucket: "b", HTTP: h}
		ctx := context.Background()
		if _, _, err := c.Head(ctx, "k", ""); !IsStatus(err, http.StatusTemporaryRedirect) {
			t.Errorf("Head: %v", err)
		}
		if _, err := c.GetVersion(ctx, "k", "v1", 16); !IsStatus(err, http.StatusTemporaryRedirect) {
			t.Errorf("GetVersion: %v", err)
		}
		if _, err := c.LockCopy(ctx, "a", "v1", "b", time.Now().Add(time.Hour)); !IsStatus(err, http.StatusTemporaryRedirect) {
			t.Errorf("LockCopy: %v", err)
		}
	}
	if reached {
		t.Error("a redirect was followed")
	}
}
