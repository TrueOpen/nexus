package outputdelivery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/ephemeralaead"
	"github.com/TrueOpen/nexus/internal/kv"
)

func scanDirForSubslice(t *testing.T, root string, needle []byte) []string {
	t.Helper()
	var hits []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(raw, needle) {
			hits = append(hits, filepath.Base(path))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	return hits
}

func TestOutputDeliveryPebbleStoresNoPlaintextBytesOnDisk(t *testing.T) {
	dir := t.TempDir()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)

	store, err := kv.NewPebble(dir, log)
	if err != nil {
		t.Fatalf("open Pebble: %v", err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = store.Close()
		}
	}()

	key, err := ephemeralaead.NewKey()
	if err != nil {
		t.Fatalf("NewKey: %v", err)
	}
	defer key.Zero()

	created, err := New(log, store, testConfig(), WithClock(func() time.Time { return now }), WithEphemeralKey(key))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	m := created.(*manager)

	const marker = "TRANSIENT_OUTPUT_PAYLOAD_MARKER_9F8E7D6C5B4A3210"
	id := prepareAndCommit(t, m, marker)
	assertDelivered(t, <-subscribeAsync(context.Background(), m, "trueopen1user"), id, marker)

	if hits := scanDirForSubslice(t, dir, []byte(marker)); len(hits) > 0 {
		t.Fatalf("raw Pebble files before Ack contained plaintext marker: %v", hits)
	}

	if _, err := m.Ack(AckRequest{
		SessionID: "session-1", TaskID: "task-1", OutputID: id, Requester: "trueopen1user",
	}); err != nil {
		t.Fatalf("Ack: %v", err)
	}
	if err := m.Stop(context.Background()); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	key.Zero()
	if err := store.Close(); err != nil {
		t.Fatalf("Close Pebble: %v", err)
	}
	closed = true

	if hits := scanDirForSubslice(t, dir, []byte(marker)); len(hits) > 0 {
		t.Fatalf("raw Pebble files after Ack/Close contained plaintext marker: %v", hits)
	}
}

func TestOutputDeliveryLegacyPlaintextCompatAndProcessKeyRotation(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	store := kv.NewMemStore()

	// 1. Legacy pre-upgrade plaintext JSON record in NSOutputDelivery remains readable on Start.
	legacyText := "legacy pre-upgrade record"
	sub := submission(&legacyText)
	legacyID := outputID(sub.SessionID, sub.TaskID, sub.OutputHash)
	legacyKey := deliveryKey(sub.SessionID, sub.TaskID)
	legacyRaw, err := json.Marshal(outputRecord{
		OutputID:  legacyID,
		SessionID: sub.SessionID,
		TaskID:    sub.TaskID,
		Recipient: sub.Recipient,
		Text:      legacyText,
		Hash:      sub.OutputHash,
		State:     stateReady,
		CreatedAt: now.UnixMilli(),
		ExpiresAt: now.Add(time.Hour).UnixMilli(),
	})
	if err != nil {
		t.Fatalf("marshal legacy: %v", err)
	}
	if err := store.Set(kv.NSOutputTombstone, "other|task", []byte(`{"output_id":"x","session_id":"other","task_id":"task","recipient":"trueopen1user","status":"ACKED","final_at":1}`)); err != nil {
		t.Fatalf("seed tomb: %v", err)
	}
	if err := store.Set(kv.NSOutputDelivery, legacyKey, legacyRaw); err != nil {
		t.Fatalf("seed legacy: %v", err)
	}

	k1, err := ephemeralaead.NewKey()
	if err != nil {
		t.Fatalf("NewKey k1: %v", err)
	}
	m1, err := New(log, store, testConfig(), WithClock(func() time.Time { return now }), WithEphemeralKey(k1))
	if err != nil {
		t.Fatalf("New m1: %v", err)
	}
	if err := m1.Start(context.Background()); err != nil {
		t.Fatalf("Start m1: %v", err)
	}
	assertDelivered(t, <-subscribeAsync(context.Background(), m1.(*manager), "trueopen1user"), legacyID, legacyText)
	_ = m1.Stop(context.Background())

	// 2. Write an encrypted record under k1, zero k1 (simulating OS process exit), and verify a
	// new process key k2 starts cleanly and purges undecryptable prior-process ciphertext.
	_ = store.Delete(kv.NSOutputDelivery, legacyKey)
	m1b, err := New(log, store, testConfig(), WithClock(func() time.Time { return now }), WithEphemeralKey(k1))
	if err != nil {
		t.Fatalf("New m1b: %v", err)
	}
	prepareAndCommit(t, m1b.(*manager), "ephemeral across process exit")
	k1.Zero()

	k2, err := ephemeralaead.NewKey()
	if err != nil {
		t.Fatalf("NewKey k2: %v", err)
	}
	defer k2.Zero()
	m2, err := New(log, store, testConfig(), WithClock(func() time.Time { return now }), WithEphemeralKey(k2))
	if err != nil {
		t.Fatalf("New m2: %v", err)
	}
	if err := m2.Start(context.Background()); err != nil {
		t.Fatalf("Start m2 after key rotation: %v", err)
	}
	defer func() { _ = m2.Stop(context.Background()) }()

	if _, exists := store.Get(kv.NSOutputDelivery, legacyKey); exists {
		t.Fatal("undecryptable prior-process ciphertext should be removed during Start")
	}
	if m2.Known("session-1", "task-1") {
		t.Fatal("prior-process record should not remain Known after key rotation")
	}
	subCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, subErr := m2.Subscribe(subCtx, SubscribeRequest{
		SessionID: "session-1",
		TaskID:    "task-1",
		Requester: "trueopen1user",
	})
	if !errors.Is(subErr, ErrUnavailable) {
		t.Fatalf("Subscribe after process key rotation = %v, want ErrUnavailable", subErr)
	}
}
