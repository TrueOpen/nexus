package lorastore

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const (
	regA = "11c374cad501e0ca1faa161da984b8f2514608ee823a5fff8547ad2eaa97558d"
	regB = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

func hashOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func newServer(t *testing.T, dir, token string) *httptest.Server {
	t.Helper()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	for p, h := range (&Handlers{Store: st, Token: token}).Routes() {
		mux.Handle(p, h)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func put(t *testing.T, url, token, checked string, body []byte) (int, Meta) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPut, url, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if checked != "" {
		req.Header.Set(CheckedRegistrationsHeader, checked)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m Meta
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatal(err)
		}
	}
	return resp.StatusCode, m
}

func get(t *testing.T, url string, token ...string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if len(token) > 0 && token[0] != "" {
		req.Header.Set("Authorization", "Bearer "+token[0])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestStoreHTTP(t *testing.T) {
	dir := t.TempDir()
	srv := newServer(t, dir, "secret")
	body := []byte("canonical lora bytes")
	sha := hashOf(body)
	url := srv.URL + "/v1/loras/" + sha

	if code, _ := get(t, url, "secret"); code != http.StatusNotFound {
		t.Fatalf("get missing: %d", code)
	}
	if code, _ := get(t, url+"/meta", "secret"); code != http.StatusNotFound {
		t.Fatalf("meta missing: %d", code)
	}
	if code, _ := put(t, url, "", regA, body); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := put(t, url, "wrong", regA, body); code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", code)
	}
	if code, _ := put(t, url, "secret", regA, []byte("other bytes")); code != http.StatusBadRequest {
		t.Fatalf("hash mismatch: %d", code)
	}
	if code, _ := put(t, srv.URL+"/v1/loras/"+strings.ToUpper(sha), "secret", regA, body); code != http.StatusBadRequest {
		t.Fatalf("uppercase path: %d", code)
	}
	if code, _ := put(t, url, "secret", "", body); code != http.StatusBadRequest {
		t.Fatalf("no checked header: %d", code)
	}
	if code, _ := put(t, url, "secret", "abc", body); code != http.StatusBadRequest {
		t.Fatalf("bad checked header: %d", code)
	}
	if code, _ := get(t, url+"/meta", "secret"); code != http.StatusNotFound {
		t.Fatalf("refused uploads must store nothing: %d", code)
	}

	code, m := put(t, url, "secret", "0x"+strings.ToUpper(regA), body)
	if code != http.StatusOK || m.SHA256 != sha || m.Size != int64(len(body)) || len(m.Checked) != 1 || m.Checked[0] != regA {
		t.Fatalf("put: %d %+v", code, m)
	}
	// The same bytes again with another registration (and a repeat) merge into the list.
	code, m = put(t, url, "secret", regB+", "+regA, body)
	if code != http.StatusOK || len(m.Checked) != 2 || m.Checked[0] != regA || m.Checked[1] != regB {
		t.Fatalf("re-upload: %d %+v", code, m)
	}
	// Nobody reads a file or its meta without the token or a signed request.
	if code, _ := get(t, url); code != http.StatusUnauthorized {
		t.Fatalf("anonymous get: %d", code)
	}
	if code, _ := get(t, url+"/meta"); code != http.StatusUnauthorized {
		t.Fatalf("anonymous meta: %d", code)
	}
	code, got := get(t, url, "secret")
	if code != http.StatusOK || !bytes.Equal(got, body) {
		t.Fatalf("get: %d %q", code, got)
	}
	code, raw := get(t, url+"/meta", "secret")
	var gm Meta
	if code != http.StatusOK || json.Unmarshal(raw, &gm) != nil || gm.SHA256 != sha || len(gm.Checked) != 2 {
		t.Fatalf("meta: %d %s", code, raw)
	}
	// On disk: <sha>.safetensors and <sha>.json, no temporary files left behind.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") {
			t.Fatalf("leftover temp file %s", e.Name())
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, sha+".safetensors")); err != nil || !bytes.Equal(b, body) {
		t.Fatalf("file on disk: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, sha+".json")); err != nil {
		t.Fatal(err)
	}
	// Another process on the same directory sees the file; with no token it accepts no upload.
	other := newServer(t, dir, "")
	if m, err := Open(dir); err != nil {
		t.Fatal(err)
	} else if _, err := m.Meta(sha); err != nil {
		t.Fatalf("shared dir meta: %v", err)
	}
	if code, _ := put(t, other.URL+"/v1/loras/"+sha, "secret", regA, body); code != http.StatusUnauthorized {
		t.Fatalf("no token configured: %d", code)
	}
}

func TestStoreTooLarge(t *testing.T) {
	srv := newServer(t, t.TempDir(), "secret")
	sha := strings.Repeat("0", 64)
	// A declared length above the limit is refused before the body is read.
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/loras/"+sha, io.LimitReader(zeroReader{}, MaxFileBytes+1))
	req.ContentLength = MaxFileBytes + 1
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set(CheckedRegistrationsHeader, regA)
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("declared too large: %d", resp.StatusCode)
		}
	}
	// A streamed body without a length is cut at the limit.
	st, _ := Open(t.TempDir())
	if _, err := st.Put(sha, io.LimitReader(zeroReader{}, MaxFileBytes+1), []string{regA}); err != ErrTooLarge {
		t.Fatalf("streamed too large: %v", err)
	}
	entries, _ := os.ReadDir(st.Dir())
	if len(entries) != 0 {
		t.Fatalf("leftovers after a refused upload: %d", len(entries))
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// Concurrent uploads of the same bytes from two stores on one directory keep every registration.
func TestStoreConcurrentUploads(t *testing.T) {
	dir := t.TempDir()
	s1, _ := Open(dir)
	s2, _ := Open(dir)
	body := bytes.Repeat([]byte("x"), 1<<20)
	sha := hashOf(body)
	var regs []string
	for i := 0; i < 16; i++ {
		regs = append(regs, strings.Repeat(string("0123456789abcdef"[i]), 64))
	}
	var wg sync.WaitGroup
	for i, r := range regs {
		st := s1
		if i%2 == 1 {
			st = s2
		}
		wg.Add(1)
		go func(st *Store, r string) {
			defer wg.Done()
			if _, err := st.Put(sha, bytes.NewReader(body), []string{r}); err != nil {
				t.Error(err)
			}
		}(st, r)
	}
	wg.Wait()
	m, err := s1.Meta(sha)
	if err != nil || len(m.Checked) != len(regs) || m.Size != int64(len(body)) {
		t.Fatalf("meta after concurrent uploads: %v %+v", err, m)
	}
	f, _, err := s2.OpenFile(sha)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, _ := io.ReadAll(f)
	if !bytes.Equal(got, body) {
		t.Fatal("file bytes")
	}
}
