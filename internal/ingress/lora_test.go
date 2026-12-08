package ingress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/diffusion"
	"github.com/TrueOpen/nexus/internal/lorastore"
)

func loraTestEntry() map[string]any {
	return map[string]any{
		"kind": "image", "calls_per_step": 1,
		"order_input": map[string]any{
			"form": "imgvid-ref-v1", "guidance_milli_min": 1001, "guidance_milli_max": 20000, "negative_prompt": "any",
			"reference": map[string]any{"format": "png-rgb8", "width": 64, "height": 64, "max_bytes": 2000},
			"lora": map[string]any{
				"form": "imgvid-lora-v1", "max_loras": 2, "scale_milli_min": 1, "scale_milli_max": 2000, "apply": "fuse-fp32-gpu-v1",
				"file": map[string]any{"format": "safetensors-lora-v1", "max_bytes": 4096, "max_rank": 4, "dtypes": []any{"BF16"},
					"component": "unet", "targets": map[string]any{"blocks.0.attn.to_q": []any{4, 3}}},
			},
		},
		"specs": []any{
			map[string]any{"width": 64, "height": 64, "frames": nil, "steps": 4, "references": 0, "loras": 1, "batch_cap": 1, "work_units": 10},
			map[string]any{"width": 64, "height": 64, "frames": nil, "steps": 4, "references": 0, "loras": 2, "batch_cap": 1, "work_units": 20},
		},
	}
}

func loraInput(loras ...string) []byte {
	var b bytes.Buffer
	b.WriteString(`{"prompt":"a knight","negative_prompt":"","seed":"42","guidance_milli":5000,"reference_images":[],"loras":[`)
	for i, l := range loras {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"sha256":%q,"scale_milli":800}`, l)
	}
	b.WriteString("]}")
	return b.Bytes()
}

func TestDiffusionCheckerLoraFiles(t *testing.T) {
	checker, modelID, regHash := newTestDiffusionCheckerEntry(t, loraTestEntry(),
		[]sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION}, chaincli.AnchorPanelParams{},
		[]chaincli.TimeoutBucketEntry{{MaxWorkUnits: 1000, TimeoutBlocks: 100}})
	ctx := context.Background()
	check := func(w uint64, input []byte) error {
		return checker.CheckOrderInput(ctx, makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, w), input)
	}
	fileA, fileB := []byte("lora file a"), []byte("lora file b")
	shaA, shaB := hashHex(fileA), hashHex(fileB)
	otherReg := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

	// No store configured: every order naming a LoRA is refused lora_unavailable.
	wantRequestCode(t, "no store", check(10, loraInput(shaA)), diffusion.RequestLoraUnavailable)

	store, err := lorastore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	checker.SetLoraStore(store)
	wantRequestCode(t, "file missing", check(10, loraInput(shaA)), diffusion.RequestLoraUnavailable)

	if _, err := store.Put(shaA, bytes.NewReader(fileA), []string{otherReg}); err != nil {
		t.Fatal(err)
	}
	wantRequestCode(t, "checked for another registration", check(10, loraInput(shaA)), diffusion.RequestLoraFile)

	if _, err := store.Put(shaA, bytes.NewReader(fileA), []string{"0x" + regHash}); err != nil {
		t.Fatal(err)
	}
	if err := check(10, loraInput(shaA)); err != nil {
		t.Fatalf("checked file: %v", err)
	}
	// Two LoRAs: the second file is missing, then present but unchecked, then accepted.
	wantRequestCode(t, "second file missing", check(20, loraInput(shaA, shaB)), diffusion.RequestLoraUnavailable)
	if _, err := store.Put(shaB, bytes.NewReader(fileB), []string{otherReg}); err != nil {
		t.Fatal(err)
	}
	wantRequestCode(t, "second file unchecked", check(20, loraInput(shaB, shaA)), diffusion.RequestLoraFile)
	if _, err := store.Put(shaB, bytes.NewReader(fileB), []string{regHash}); err != nil {
		t.Fatal(err)
	}
	if err := check(20, loraInput(shaB, shaA)); err != nil {
		t.Fatalf("two checked files: %v", err)
	}
	// An admitted order records its task against each file, so the store keeps them until it is final.
	order := makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 20)
	if err := checker.CheckOrderInputFor(ctx, order, loraInput(shaB, shaA), "sess", "task-1"); err != nil {
		t.Fatal(err)
	}
	for _, sha := range []string{shaA, shaB} {
		if m, err := store.Meta(sha); err != nil || len(m.Refs) != 1 || m.Refs[0].TaskID != "task-1" || m.Refs[0].SessionID != "sess" {
			t.Fatalf("refs of %s: %+v %v", sha, m.Refs, err)
		}
	}
	if err := checker.CheckOrderInputFor(ctx, makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 20),
		loraInput(shaA), "sess", "task-2"); err == nil {
		t.Fatal("a refused order was admitted")
	}
	if m, _ := store.Meta(shaA); len(m.Refs) != 1 {
		t.Fatalf("a refused order recorded a ref: %+v", m.Refs)
	}

	// The input and request rules come first, whatever the store holds.
	wantRequestCode(t, "lora_count", check(20, loraInput(shaA)), diffusion.RequestLoraCount)
	wantRequestCode(t, "no lora on a LoRA spec", check(10, loraInput()), diffusion.RequestLoraCount)
	var ie *diffusion.InputError
	if err := check(10, loraInput(strings.ToUpper(shaA))); !errors.As(err, &ie) || ie.Code != diffusion.InputLoraHashFormat {
		t.Fatalf("hash format: %v", err)
	}
	wantRequestCode(t, "unknown file", check(10, loraInput(strings.Repeat("c", 64))), diffusion.RequestLoraUnavailable)
}

// An entry with the reference block but no lora block keeps the five-member input: an order with a
// loras member is unknown_key, and the store is never asked.
func TestDiffusionCheckerRefEntryWithoutLora(t *testing.T) {
	entry := loraTestEntry()
	delete(entry["order_input"].(map[string]any), "lora")
	entry["specs"] = []any{map[string]any{"width": 64, "height": 64, "frames": nil, "steps": 4, "references": 0, "batch_cap": 1, "work_units": 10}}
	checker, modelID, _ := newTestDiffusionCheckerEntry(t, entry,
		[]sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION}, chaincli.AnchorPanelParams{}, nil)
	order := makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 10)
	five := []byte(`{"prompt":"a knight","negative_prompt":"","seed":"42","guidance_milli":5000,"reference_images":[]}`)
	if err := checker.CheckOrderInput(context.Background(), order, five); err != nil {
		t.Fatalf("five-member input: %v", err)
	}
	var ie *diffusion.InputError
	if err := checker.CheckOrderInput(context.Background(), order, loraInput()); !errors.As(err, &ie) || ie.Code != "unknown_key" {
		t.Fatalf("loras member without the block: %v", err)
	}
}

func hashHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func wantRequestCode(t *testing.T, name string, err error, code string) {
	t.Helper()
	var re *diffusion.RequestError
	if !errors.As(err, &re) || re.Code != code {
		t.Fatalf("%s: got %v, want %s", name, err, code)
	}
	var ce *connect.Error
	if !errors.As(mapDiffusionErr(err), &ce) || ce.Code() != connect.CodeInvalidArgument {
		t.Fatalf("%s: mapped to %v, want InvalidArgument", name, mapDiffusionErr(err))
	}
}

// The LoRA store routes mount on the ingress mux next to the Connect API (the API key does not
// apply; uploads have their own token), and are absent when the store is disabled.
func TestLoraStoreRoutesOnIngress(t *testing.T) {
	st, err := lorastore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	opts := []Option{}
	for p, h := range (&lorastore.Handlers{Store: st, Token: "up"}).Routes() {
		opts = append(opts, WithRoute(p, h))
	}
	s, err := New(slog.New(slog.NewTextHandler(io.Discard, nil)), config.IngressConfig{APIKeys: []string{"secret"}},
		AuthParams{Chain: testUserChain}, &fakeHandler{}, opts...)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("lora bytes")
	sha := hashHex(body)
	reg := strings.Repeat("a", 64)
	req := httptest.NewRequest(http.MethodPut, "/v1/loras/"+sha, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer up")
	req.Header.Set(lorastore.CheckedRegistrationsHeader, reg)
	rr := httptest.NewRecorder()
	s.handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("PUT: %d %s", rr.Code, rr.Body.String())
	}
	for _, path := range []string{"/v1/loras/" + sha, "/v1/loras/" + sha + "/meta"} {
		// Reads need the token or a signed request; neither the API key nor nothing will do.
		rr = httptest.NewRecorder()
		anonymous := httptest.NewRequest(http.MethodGet, path, nil)
		anonymous.Header.Set("X-Api-Key", "secret")
		s.handler().ServeHTTP(rr, anonymous)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("anonymous GET %s: %d", path, rr.Code)
		}
		rr = httptest.NewRecorder()
		read := httptest.NewRequest(http.MethodGet, path, nil)
		read.Header.Set("Authorization", "Bearer up")
		s.handler().ServeHTTP(rr, read)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", path, rr.Code)
		}
	}
	if rr.Body.String() != `{"sha256":"`+sha+`","size":10,"checked":["`+reg+`"]}`+"\n" {
		t.Fatalf("meta body %q", rr.Body.String())
	}

	off, err := New(slog.New(slog.NewTextHandler(io.Discard, nil)), config.IngressConfig{}, AuthParams{Chain: testUserChain}, &fakeHandler{})
	if err != nil {
		t.Fatal(err)
	}
	rr = httptest.NewRecorder()
	off.handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/loras/"+sha+"/meta", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("disabled store: %d", rr.Code)
	}
}

// The timeout the chain gives an order naming LoRA files must also cover their download (audit3
// #6): the files' total size at the store's slowest download rate, plus a slack per file. An order
// whose timeout covers generation but not the download is refused before dispatch, and records no
// ref.
func TestDiffusionCheckerTimeoutCoversLoraDownload(t *testing.T) {
	// 40 blocks of 1 s. W=10 needs 100 ms generation + 10 s allowance; at 1 byte/s an 11-byte file
	// takes 11 s and its slack 15 s: 36.1 s in all, two such files 62.1 s.
	checker, modelID, regHash := newTestDiffusionCheckerEntry(t, loraTestEntry(),
		[]sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION}, chaincli.AnchorPanelParams{},
		[]chaincli.TimeoutBucketEntry{{MaxWorkUnits: 1000, TimeoutBlocks: 40}})
	checker.WithTiming(DiffusionTiming{BlockInterval: time.Second, Allowance: 10 * time.Second, WorkFactor: 1,
		LoraRate: 1, LoraFileSlack: DefaultLoraFileSlack})
	store, err := lorastore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	checker.SetLoraStore(store)
	fileA, fileB := []byte("lora file a"), []byte("lora file b")
	shaA, shaB := hashHex(fileA), hashHex(fileB)
	for sha, body := range map[string][]byte{shaA: fileA, shaB: fileB} {
		if _, err := store.Put(sha, bytes.NewReader(body), []string{regHash}); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	if err := checker.CheckOrderInputFor(ctx, makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 10),
		loraInput(shaA), "sess", "one"); err != nil {
		t.Fatalf("one file in 40 s: %v", err)
	}
	err = checker.CheckOrderInputFor(ctx, makeDiffusionOrder(modelID, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, 20),
		loraInput(shaA, shaB), "sess", "two")
	if err == nil || !strings.Contains(err.Error(), "to download 2 LoRA files of 22 bytes") {
		t.Fatalf("two files in 40 s: %v, want the download named", err)
	}
	if m, _ := store.Meta(shaB); len(m.Refs) != 0 {
		t.Fatalf("a refused order recorded a ref: %+v", m.Refs)
	}
	if got := (DiffusionTiming{LoraRate: 2 << 20, LoraFileSlack: DefaultLoraFileSlack}).LoraDownload(384<<20, 1); got != 192*time.Second+DefaultLoraFileSlack {
		t.Fatalf("384 MiB at 2 MiB/s: %s", got)
	}
	if got := (DiffusionTiming{}).LoraDownload(384<<20, 1); got != 0 {
		t.Fatalf("without a rate: %s", got)
	}
}
