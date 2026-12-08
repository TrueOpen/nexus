package lorastore

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeDownloadAuth struct {
	requester string
	err       error
	got       []DownloadRequest
}

func (f *fakeDownloadAuth) AuthorizeDownload(_ *http.Request, req DownloadRequest, _ Meta) (string, error) {
	f.got = append(f.got, req)
	return f.requester, f.err
}

func serve(t *testing.T, h *Handlers) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	for p, handler := range h.Routes() {
		mux.Handle(p, handler)
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func signedGet(t *testing.T, url, sha, modelID string, version uint32, rpc string) *http.Request {
	t.Helper()
	digest, err := DownloadBodyDigest(rpc, sha, modelID, version)
	if err != nil {
		t.Fatal(err)
	}
	value, err := EncodeRequestAuth(RequestAuthJSON{SchemaVersion: 1, RPCMethod: rpc, BodyDigest: hex.EncodeToString(digest[:])})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set(RequestAuthHeader, value)
	req.Header.Set(ModelIDHeader, modelID)
	req.Header.Set(ProfileVersionHeader, "1")
	return req
}

func status(t *testing.T, req *http.Request) int {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode
}

// A Cortex reads a file with a request the authorizer accepts, bound to the file and the profile;
// a request for another file, an unsigned one or one the authorizer refuses is turned away.
func TestDownloadNeedsASignedRequest(t *testing.T) {
	st, _ := Open(t.TempDir())
	body := []byte("lora bytes")
	sha := hashOf(body)
	if _, err := st.Put(sha, bytes.NewReader(body), []string{regA}); err != nil {
		t.Fatal(err)
	}
	auth := &fakeDownloadAuth{requester: "trueopen1verifier"}
	srv := serve(t, &Handlers{Store: st, Token: "secret", DownloadAuth: auth})
	url := srv.URL + "/v1/loras/" + sha
	model := strings.Repeat("ab", 32)
	if code := status(t, signedGet(t, url, sha, model, 1, RPCMethodGetLoraFile)); code != http.StatusOK {
		t.Fatalf("signed get: %d", code)
	}
	if len(auth.got) != 1 || auth.got[0].ModelID != model || auth.got[0].ProfileVersion != 1 || auth.got[0].SHA256 != sha {
		t.Fatalf("authorizer saw %+v", auth.got)
	}
	other := hashOf([]byte("other"))
	if code := status(t, signedGet(t, url, other, model, 1, RPCMethodGetLoraFile)); code != http.StatusUnauthorized {
		t.Fatalf("a request signed for another file: %d", code)
	}
	if code := status(t, signedGet(t, url, sha, model, 1, RPCMethodGetLoraMeta)); code != http.StatusUnauthorized {
		t.Fatalf("a meta request used for the file: %d", code)
	}
	auth.err = errors.New("not an Auditor of the profile")
	if code := status(t, signedGet(t, url, sha, model, 1, RPCMethodGetLoraFile)); code != http.StatusForbidden {
		t.Fatalf("refused by the authorizer: %d", code)
	}
	noAuth := serve(t, &Handlers{Store: st, Token: "secret"})
	if code := status(t, signedGet(t, noAuth.URL+"/v1/loras/"+sha, sha, model, 1, RPCMethodGetLoraFile)); code != http.StatusUnauthorized {
		t.Fatalf("no authorizer configured: %d", code)
	}
}

// Uploads are bounded per uploader: files and bytes held, and uploads per hour.
func TestUploadQuotaAndRate(t *testing.T) {
	st, _ := Open(t.TempDir())
	srv := serve(t, &Handlers{Store: st, Token: "secret", Limits: Limits{UploaderMaxFiles: 1, UploadsPerUploaderPerHour: 3}})
	upload := func(uploader string, body []byte) int {
		req, _ := http.NewRequest(http.MethodPut, srv.URL+"/v1/loras/"+hashOf(body), bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer secret")
		req.Header.Set(CheckedRegistrationsHeader, regA)
		req.Header.Set(UploaderHeader, uploader)
		return status(t, req)
	}
	if code := upload("acct-1", []byte("first")); code != http.StatusOK {
		t.Fatalf("first upload: %d", code)
	}
	if code := upload("acct-1", []byte("second")); code != http.StatusInsufficientStorage {
		t.Fatalf("over the file quota: %d", code)
	}
	if code := upload("acct-1", []byte("first")); code != http.StatusOK {
		t.Fatalf("the same file again is no new file: %d", code)
	}
	if code := upload("acct-1", []byte("first")); code != http.StatusTooManyRequests {
		t.Fatalf("over the hourly rate: %d", code)
	}
	if code := upload("acct-2", []byte("second")); code != http.StatusOK {
		t.Fatalf("another uploader has its own quota: %d", code)
	}
	if m, err := st.Meta(hashOf([]byte("second"))); err != nil || m.Uploader != "acct-2" {
		t.Fatalf("meta %+v %v", m, err)
	}
}

// Refs record the tasks naming a file; a file is deleted only when keep says so, and a meta that
// cannot be read is never replaced by an upload.
func TestRefsDeleteAndUnreadableMeta(t *testing.T) {
	dir := t.TempDir()
	st, _ := Open(dir)
	body := []byte("lora")
	sha := hashOf(body)
	if err := st.AddRef(sha, "s", "t"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("ref to a missing file: %v", err)
	}
	if _, err := st.Put(sha, bytes.NewReader(body), []string{regA}); err != nil {
		t.Fatal(err)
	}
	for _, task := range []string{"t1", "t2", "t1"} {
		if err := st.AddRef(sha, "s", task); err != nil {
			t.Fatal(err)
		}
	}
	refs, _ := st.Refs(sha)
	if len(refs) != 2 {
		t.Fatalf("refs %+v", refs)
	}
	left, err := st.DropRefs(sha, func(r Ref) bool { return r.TaskID == "t1" })
	if refs, _ := st.Refs(sha); err != nil || left != 1 || len(refs) != 1 || refs[0].TaskID != "t2" {
		t.Fatalf("drop refs: %d %+v %v", left, refs, err)
	}
	keepNamed := func(_ Meta, refs int) bool { return refs > 0 }
	if deleted, err := st.Delete(sha, keepNamed); err != nil || deleted {
		t.Fatalf("a referenced file was deleted: %v %v", deleted, err)
	}
	if _, err := st.DropRefs(sha, func(Ref) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if deleted, err := st.Delete(sha, keepNamed); err != nil || !deleted {
		t.Fatalf("delete: %v %v", deleted, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "refs", sha)); !os.IsNotExist(err) {
		t.Fatalf("ref index left: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, sha+".safetensors")); !os.IsNotExist(err) {
		t.Fatalf("file left: %v", err)
	}

	// An unreadable meta: the upload fails instead of resetting the checked list.
	if _, err := st.Put(sha, bytes.NewReader(body), []string{regA}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, sha+".json"), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Put(sha, bytes.NewReader(body), []string{regB}); err == nil {
		t.Fatal("an upload replaced an unreadable meta")
	}
}

// Open removes the temporary files of uploads that crashed, but not young ones another process
// may still be writing.
func TestOpenRemovesStaleTemps(t *testing.T) {
	dir := t.TempDir()
	old, young := filepath.Join(dir, ".upload-0123456789abcdef-1"), filepath.Join(dir, ".meta-0123456789abcdef-2")
	for _, p := range []string{old, young} {
		if err := os.WriteFile(p, []byte("partial"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatalf("stale upload temp kept: %v", err)
	}
	if _, err := os.Stat(young); err != nil {
		t.Fatalf("young temp removed: %v", err)
	}
}

// Slow readers cannot squat every download slot (audit3 #6): ReservedDownloads of the slots serve
// only a participant, the Worker or a drawn panel member of a task the file is named by. With the
// shared slots held, another Cortex is turned away and the participant is still served.
func TestReservedDownloadSlotsServeParticipants(t *testing.T) {
	st, _ := Open(t.TempDir())
	body := []byte("lora bytes")
	sha := hashOf(body)
	if _, err := st.Put(sha, bytes.NewReader(body), []string{regA}); err != nil {
		t.Fatal(err)
	}
	if err := st.AddRef(sha, "sess", "task"); err != nil {
		t.Fatal(err)
	}
	auth := &fakeDownloadAuth{}
	h := &Handlers{Store: st, DownloadAuth: auth, Limits: Limits{MaxConcurrentDownloads: 3, ReservedDownloads: 1}}
	h.Participant = func(requester string, refs []Ref) bool {
		return requester == "worker" && len(refs) == 1 && refs[0].TaskID == "task"
	}
	srv := serve(t, h)
	url := srv.URL + "/v1/loras/" + sha
	model := strings.Repeat("ab", 32)
	get := func(requester string) int {
		auth.requester = requester
		return status(t, signedGet(t, url, sha, model, 1, RPCMethodGetLoraFile))
	}
	// Hold both shared slots, as two slow readers would.
	h.downloads <- struct{}{}
	h.downloads <- struct{}{}
	if code := get("squatter"); code != http.StatusServiceUnavailable {
		t.Fatalf("another Cortex with the shared slots held: %d", code)
	}
	if code := get("worker"); code != http.StatusOK {
		t.Fatalf("the task's Worker with the shared slots held: %d", code)
	}
	<-h.downloads
	if code := get("squatter"); code != http.StatusOK {
		t.Fatalf("another Cortex with a shared slot free: %d", code)
	}

	// The slot order: a participant takes a reserved slot first, then a shared one.
	g := &Handlers{Store: st, Limits: Limits{MaxConcurrentDownloads: 2, ReservedDownloads: 1}}
	g.init()
	first := g.takeDownloadSlot(true)
	second := g.takeDownloadSlot(true)
	if first == nil || second == nil || g.takeDownloadSlot(true) != nil || g.takeDownloadSlot(false) != nil {
		t.Fatal("two slots, both taken by participants, must leave none")
	}
	first() // the reserved one
	if g.takeDownloadSlot(false) != nil {
		t.Fatal("a non-participant took the reserved slot")
	}
	second()
	if g.takeDownloadSlot(false) == nil {
		t.Fatal("the shared slot is free")
	}
}

// Downloads are cut below MinDownloadRate (default 2 MiB/s); the reservation defaults to half the
// slots, at most 8, and a negative value reserves none.
func TestDownloadLimitDefaults(t *testing.T) {
	l := Limits{}.withDefaults()
	if l.MinDownloadRate != 2<<20 || l.MinTransferRate != 256<<10 || l.ReservedDownloads != 8 || l.MaxConcurrentDownloads != 16 {
		t.Fatalf("defaults %+v", l)
	}
	if l := (Limits{MaxConcurrentDownloads: 4}).withDefaults(); l.ReservedDownloads != 2 {
		t.Fatalf("reserved of 4 slots: %d", l.ReservedDownloads)
	}
	if l := (Limits{ReservedDownloads: -1}).withDefaults(); l.ReservedDownloads != 0 {
		t.Fatalf("negative reserved: %d", l.ReservedDownloads)
	}
	if l := (Limits{MaxConcurrentDownloads: 2, ReservedDownloads: 5}).withDefaults(); l.ReservedDownloads != 2 {
		t.Fatalf("reserved above the slots: %d", l.ReservedDownloads)
	}
}

// The refs of a file are never truncated (audit3 #15): a file named by many tasks keeps every ref
// until its own task is done. The refs list of an earlier meta is moved into the index by Open,
// keeping when each ref was made.
func TestRefsAreNeverTruncatedAndLegacyRefsMove(t *testing.T) {
	dir := t.TempDir()
	st, _ := Open(dir)
	body := []byte("popular lora")
	sha := hashOf(body)
	if _, err := st.Put(sha, bytes.NewReader(body), []string{regA}); err != nil {
		t.Fatal(err)
	}
	const n = 4100 // above the 4096 refs an earlier version kept
	for i := 0; i < n; i++ {
		if err := st.AddRef(sha, "sess", fmt.Sprintf("task-%05d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := st.RefCount(sha); err != nil || got != n {
		t.Fatalf("ref count %d %v, want %d", got, err, n)
	}
	// Every task but the oldest is final: the oldest still keeps the file.
	left, err := st.DropRefs(sha, func(r Ref) bool { return r.TaskID != "task-00000" })
	if err != nil || left != 1 {
		t.Fatalf("left %d %v", left, err)
	}
	if deleted, _ := st.Delete(sha, func(_ Meta, refs int) bool { return refs > 0 }); deleted {
		t.Fatal("the file of a task still open was deleted")
	}
	if err := st.AddRef(sha, "sess", strings.Repeat("x", 91)); !errors.Is(err, ErrBadRef) {
		t.Fatalf("an oversized task id: %v", err)
	}

	// A meta written by an earlier version, with its refs inline.
	legacy := []byte("legacy lora")
	old := hashOf(legacy)
	if _, err := st.Put(old, bytes.NewReader(legacy), []string{regA}); err != nil {
		t.Fatal(err)
	}
	m, _ := st.Meta(old)
	m.Refs = []Ref{{SessionID: "s", TaskID: "t-old", AddedUnix: 1_700_000_000}, {SessionID: "s", TaskID: "t-new", AddedUnix: 1_700_000_100}}
	if err := st.writeMeta(m); err != nil {
		t.Fatal(err)
	}
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := st.Refs(old)
	if err != nil || len(refs) != 2 || refs[0].TaskID != "t-old" || refs[0].AddedUnix != 1_700_000_000 || refs[1].TaskID != "t-new" {
		t.Fatalf("moved refs %+v %v", refs, err)
	}
	if m, _ := st.Meta(old); len(m.Refs) != 0 {
		t.Fatalf("the meta keeps its refs list: %+v", m.Refs)
	}
}
