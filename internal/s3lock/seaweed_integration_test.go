package s3lock

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The SeaweedFS integration test runs only when C4_SEAWEED_ENDPOINT is set
// (e.g. http://127.0.0.1:28433) against a gateway started with the identities
// of dev/C4-C7-design-round-02/seaweed_n6_artifacts/run_seaweed_n6_verify.py
// (see dev/C4/scripts/c4_seaweed.sh). The default go test stays hermetic.
func seaweed(t *testing.T) *Client {
	t.Helper()
	endpoint := os.Getenv("C4_SEAWEED_ENDPOINT")
	if endpoint == "" {
		t.Skip("C4_SEAWEED_ENDPOINT not set")
	}
	c := &Client{
		Endpoint: endpoint, Region: "eu-central-1", Bucket: "audit-bucket",
		Admin:      Credentials{"AKIA_TRUEOPEN_ADMIN", "SECRET_TRUEOPEN_ADMIN_KEY_0123456789"},
		Uploader:   Credentials{"AKIA_MINER_STAGING", "SECRET_MINER_STAGING_KEY_0123456789"},
		Downloader: Credentials{"AKIA_VERIFIER_READ", "SECRET_VERIFIER_READ_KEY_0123456789"},
	}
	if err := c.CreateLockedBucket(context.Background()); err != nil && !IsStatus(err, 409) {
		t.Fatalf("create bucket: %v", err)
	}
	return c
}

func rawDo(t *testing.T, method, u string, body []byte, headers map[string]string) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, u, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body == nil {
		req.Body = http.NoBody
	}
	for k, v := range headers {
		if strings.EqualFold(k, "Content-Length") {
			n, _ := strconv.ParseInt(v, 10, 64)
			req.ContentLength = n
			continue
		}
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, out
}

func TestSeaweedLockedVersionPipeline(t *testing.T) {
	c := seaweed(t)
	ctx := context.Background()
	bundle := make([]byte, 65559)
	_, _ = rand.Read(bundle)
	sum := sha256.Sum256(bundle)
	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	staging := "staging/" + run + "/task.tar.zst.enc"
	locked := "locked/" + run + "/" + hex.EncodeToString(sum[:]) + ".tar.zst.enc"

	// One-time upload: first PUT 200, second 412, stripped If-None-Match 403.
	putURL, headers, err := c.PresignUpload(staging, uint64(len(bundle)), 90*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	st, h, body := rawDo(t, http.MethodPut, putURL, bundle, headers)
	stagingVersion := h.Get("x-amz-version-id")
	if st != 200 || stagingVersion == "" {
		t.Fatalf("first upload: %d %s", st, body)
	}
	if st, _, _ = rawDo(t, http.MethodPut, putURL, bundle, headers); st != 412 {
		t.Fatalf("second upload: %d, want 412", st)
	}
	if st, _, _ = rawDo(t, http.MethodPut, putURL, bundle, map[string]string{"Content-Length": headers["Content-Length"]}); st != 403 {
		t.Fatalf("upload without the signed If-None-Match: %d, want 403", st)
	}
	short := bundle[:len(bundle)-1]
	if st, _, _ = rawDo(t, http.MethodPut, putURL, short, map[string]string{"If-None-Match": "*", "Content-Length": strconv.Itoa(len(short))}); st != 403 {
		t.Fatalf("upload of another length: %d, want 403", st)
	}

	// Promote under a GOVERNANCE lock; drop the staging version.
	lockedVersion, err := c.LockCopy(ctx, staging, stagingVersion, locked, time.Now().Add(48*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.GetVersion(ctx, locked, lockedVersion, uint64(len(bundle)))
	if err != nil || sha256.Sum256(got) != sum {
		t.Fatalf("locked read: %v", err)
	}
	if _, err := c.GetVersion(ctx, locked, lockedVersion, 10); err == nil {
		t.Fatal("size cap not enforced")
	}
	if first, err := c.GetVersionRange(ctx, locked, lockedVersion, 100); err != nil || !bytes.Equal(first, bundle[:100]) {
		t.Fatalf("ranged read: %v", err)
	}
	if err := c.DeleteVersion(ctx, staging, stagingVersion, false); err != nil {
		t.Fatalf("delete staging: %v", err)
	}

	// Locked version cannot be deleted without bypass.
	if err := c.DeleteVersion(ctx, locked, lockedVersion, false); !IsStatus(err, 403) {
		t.Fatalf("delete without bypass: %v, want 403", err)
	}

	// An unconditional overwrite by a writer creates a new version; the
	// version-pinned download still returns the locked bytes.
	writer := *c
	writer.Admin = Credentials{"AKIA_WRITER_NOBYPASS", "SECRET_WRITER_NOBYPASS_0123456789"}
	forged := []byte("FORGED_UNCONDITIONAL_OVERWRITE")
	overwriteVersion, err := writer.Put(ctx, locked, forged, nil)
	if err != nil {
		t.Fatalf("writer overwrite: %v", err)
	}
	getURL, err := c.PresignDownload(locked, lockedVersion, 60*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	st, _, body = rawDo(t, http.MethodGet, getURL, nil, nil)
	if st != 200 || sha256.Sum256(body) != sum {
		t.Fatalf("pinned download after overwrite: %d, matches=%v", st, sha256.Sum256(body) == sum)
	}
	if _, err := c.PresignDownload(locked, "", time.Minute); err == nil {
		t.Fatal("unpinned download address issued")
	}
	tampered := strings.Replace(getURL, "versionId="+lockedVersion, "versionId="+overwriteVersion, 1)
	if st, _, _ = rawDo(t, http.MethodGet, tampered, nil, nil); st != 403 {
		t.Fatalf("tampered versionId: %d, want 403", st)
	}

	// Expired addresses are refused.
	shortGet, err := c.PresignDownload(locked, lockedVersion, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	shortPut, _, err := c.PresignUpload("staging/"+run+"/x.enc", 4, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(2200 * time.Millisecond)
	if st, _, _ = rawDo(t, http.MethodGet, shortGet, nil, nil); st != 403 {
		t.Fatalf("expired download: %d, want 403", st)
	}
	if st, _, _ = rawDo(t, http.MethodPut, shortPut, []byte("late"), map[string]string{"If-None-Match": "*", "Content-Length": "4"}); st != 403 {
		t.Fatalf("expired upload: %d, want 403", st)
	}

	// Bypass delete, then the version is gone.
	if err := c.DeleteVersion(ctx, locked, lockedVersion, true); err != nil {
		t.Fatalf("bypass delete: %v", err)
	}
	_ = c.DeleteVersion(ctx, locked, overwriteVersion, true)
	if _, err := c.GetVersion(ctx, locked, lockedVersion, uint64(len(bundle))); !IsStatus(err, 404) {
		t.Fatalf("read after delete: %v, want 404", err)
	}
	if err := c.Probe(ctx, 3*time.Second); err != nil {
		t.Fatalf("probe: %v", err)
	}
	fmt.Println("seaweed pipeline ok, locked version", lockedVersion)
}

func TestSeaweedCheckPresignKeys(t *testing.T) {
	c := seaweed(t)
	prefix := func(n string) string { return "b1/probe-" + n + strconv.FormatInt(time.Now().UnixNano(), 10) }
	ctx := context.Background()
	if err := c.CheckPresignKeys(ctx, prefix("ok"), true, 10*time.Second); err != nil {
		t.Fatalf("good keys: %v", err)
	}
	for name, change := range map[string]func(*Client){
		"uploader secret":    func(c *Client) { c.Uploader.SecretKey = "wrong" },
		"uploader unknown":   func(c *Client) { c.Uploader.AccessKey = "AKIA_NOBODY" },
		"uploader swapped":   func(c *Client) { c.Uploader = c.Downloader },
		"downloader secret":  func(c *Client) { c.Downloader.SecretKey = "wrong" },
		"downloader swapped": func(c *Client) { c.Downloader = c.Uploader },
	} {
		bad := *c
		change(&bad)
		if err := bad.CheckPresignKeys(ctx, prefix("bad"), true, 10*time.Second); RefusedKey(err) != strings.Fields(name)[0] {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
}
