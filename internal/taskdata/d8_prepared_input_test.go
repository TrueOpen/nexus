package taskdata

import (
	"context"
	"errors"
	"io"
	"testing"
)

// An INPUT that PrepareInput has synced and checked can be opened by its full key before
// MarkInputReady writes its index (the walk of a fresh order can get there first); OpenInput's
// index lookup cannot find it yet.
func TestPreparedInputOpensBeforeItIsMarkedReady(t *testing.T) {
	store, _, _ := newTestStore(t, testStoreConfig())
	service := &Service{store: store}
	ctx := context.Background()
	body := []byte("abcdefgh")
	header := testHeader(body)
	upload, err := service.BeginInput(ctx, header)
	if err != nil {
		t.Fatal(err)
	}
	for _, chunk := range [][]byte{body[:4], body[4:]} {
		if err := upload.WriteChunk(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := service.PrepareInput(ctx, upload); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ResolveObject(ctx, testSessionID, testTaskID, ObjectKindInput); !errors.Is(err, ErrNotFound) {
		t.Fatalf("index before MarkInputReady: %v, want ErrNotFound (the race this covers)", err)
	}
	rc, size, err := store.OpenPreparedInput(ctx, header.Key)
	if err != nil {
		t.Fatalf("OpenPreparedInput: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != string(body) || size != uint64(len(body)) {
		t.Fatalf("prepared input = %q (%d), want %q", got, size, body)
	}
	other := header.Key
	other.Kind = ObjectKindOutput
	if _, _, err := store.OpenPreparedInput(ctx, other); err == nil {
		t.Fatal("OpenPreparedInput served a non-INPUT key")
	}
	missing := header.Key
	missing.TaskHash = testOtherTaskID
	if _, _, err := store.OpenPreparedInput(ctx, missing); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown key = %v, want ErrNotFound", err)
	}
}
