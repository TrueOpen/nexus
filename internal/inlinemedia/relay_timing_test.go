package inlinemedia

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/config"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) line(t *testing.T, task string) map[string]any {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		s.mu.Lock()
		lines := bytes.Split(append([]byte(nil), s.b.Bytes()...), []byte("\n"))
		s.mu.Unlock()
		for _, l := range lines {
			var m map[string]any
			if json.Unmarshal(l, &m) == nil && m["msg"] == "inline_media_received" && m["task_id"] == task {
				return m
			}
		}
	}
	t.Fatalf("no timing line for task %s", task)
	return nil
}

// The timing line tells a slow transfer from slow work on this Builder, and
// says what else was being received when the file started.
func TestUploadTimingLine(t *testing.T) {
	var out syncBuffer
	f := newRelayFixture(t, config.InlineMediaConfig{}, func(d *Deps) { d.Log = slog.New(slog.NewJSONHandler(&out, nil)) })
	slow, quick := f.task(0xe1), f.task(0xe2)
	payload := bytes.Repeat([]byte("T"), 200<<10)

	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		resp, err := f.post(slow, pr, f.proofHeader(slow, payload), "")
		if err == nil {
			_ = resp.Body.Close()
		}
		done <- err
	}()
	if _, err := pw.Write(payload[:100<<10]); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		n, _, leave := f.relay.uploads.enter(0)
		leave()
		if n == 1 {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the slow upload never started")
		}
	}
	f.mustPost(quick, payload, "", http.StatusOK)
	time.Sleep(100 * time.Millisecond)
	_, _ = pw.Write(payload[100<<10:])
	_ = pw.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	q, s := out.line(t, quick), out.line(t, slow)
	if q["other_uploads"] != 1.0 || q["other_upload_bytes"] != float64(len(payload)) {
		t.Errorf("quick upload beside a slow one: %v", q)
	}
	if s["other_uploads"] != 0.0 || s["verified_ms"].(float64) < 100 || s["first_byte_ms"].(float64) > s["verified_ms"].(float64)-90 {
		t.Errorf("slow upload: %v", s)
	}
	if n, b, leave := f.relay.uploads.enter(0); n != 0 || b != 0 {
		t.Errorf("%d uploads of %d bytes still counted", n, b)
	} else {
		leave()
	}
}
