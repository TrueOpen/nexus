package s3lock

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A presigned address names PresignEndpoint and is signed for its host, as if
// the client reached the gateway there; nexus' own requests keep Endpoint.
func TestPresignUsesThePresignEndpoint(t *testing.T) {
	at := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	creds := Credentials{"AKIA_X", "SECRET_X"}
	internal := &Client{Endpoint: "http://127.0.0.1:8333", PresignEndpoint: "https://s3.example.org", Region: "r", Bucket: "b",
		Uploader: creds, Downloader: creds, Now: func() time.Time { return at }}
	public := &Client{Endpoint: "https://s3.example.org", Region: "r", Bucket: "b", Uploader: creds, Downloader: creds,
		Now: func() time.Time { return at }}
	up, _, err := internal.PresignUpload("staging/k", 10, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	want, _, _ := public.PresignUpload("staging/k", 10, time.Minute)
	if up != want || !strings.HasPrefix(up, "https://s3.example.org/b/staging/k?") {
		t.Fatalf("upload address %q, want %q", up, want)
	}
	down, err := internal.PresignDownload("locked/k", "v1", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if want, _ := public.PresignDownload("locked/k", "v1", time.Minute); down != want {
		t.Fatalf("download address %q, want %q", down, want)
	}
	if h, _ := internal.host(); h != "127.0.0.1:8333" {
		t.Fatalf("nexus' own requests must keep Endpoint, host %q", h)
	}
	internal.PresignEndpoint = ""
	if u, _, _ := internal.PresignUpload("staging/k", 10, time.Minute); !strings.HasPrefix(u, "http://127.0.0.1:8333/b/") {
		t.Fatalf("without a presign endpoint the address names Endpoint: %q", u)
	}
}

// Through a reverse proxy that forwards the path and the Host header
// unchanged (the devnet's nginx in front of SeaweedFS), the presigned upload
// and download work; an address signed for the internal endpoint does not.
func TestSeaweedPresignThroughAHostPreservingProxy(t *testing.T) {
	c := seaweed(t)
	target, err := url.Parse(c.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(httputil.NewSingleHostReverseProxy(target)) // keeps the inbound Host
	defer proxy.Close()
	pub := *c
	pub.PresignEndpoint = proxy.URL
	ctx := context.Background()
	run := make([]byte, 8)
	_, _ = rand.Read(run)
	staging := "staging/presign-" + hex.EncodeToString(run) + "/x.enc"
	body := []byte("presigned through the public endpoint")

	// The internal address sent to the proxy fails the signature.
	internalURL, headers, err := c.PresignUpload(staging, uint64(len(body)), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	viaProxy := proxy.URL + strings.TrimPrefix(internalURL, c.Endpoint)
	if code, _, _ := rawDo(t, http.MethodPut, viaProxy, body, headers); code/100 == 2 {
		t.Fatalf("an address signed for %s was accepted through the proxy (%d)", c.Endpoint, code)
	}

	up, headers, err := pub.PresignUpload(staging, uint64(len(body)), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(up, proxy.URL+"/") {
		t.Fatalf("upload address %q does not name the proxy", up)
	}
	if code, _, out := rawDo(t, http.MethodPut, up, body, headers); code != 200 {
		t.Fatalf("presigned upload through the proxy: %d %s", code, out)
	}
	locked := "locked/presign-" + hex.EncodeToString(run) + "/x.enc"
	version, err := c.LockCopy(ctx, staging, "", locked, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("lock copy: %v", err)
	}
	down, err := pub.PresignDownload(locked, version, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	code, _, out := rawDo(t, http.MethodGet, down, nil, nil)
	if code != 200 || string(out) != string(body) {
		t.Fatalf("presigned download through the proxy: %d %q", code, out)
	}
	_ = c.DeleteVersion(ctx, locked, version, true)
	_, _ = deleteAll(ctx, c, staging)
}

func deleteAll(ctx context.Context, c *Client, key string) (int, error) {
	n := 0
	for i := 0; i < 4; i++ {
		v, _, err := c.Head(ctx, key, "")
		if err != nil {
			return n, nil
		}
		if err := c.DeleteVersion(ctx, key, v, false); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
