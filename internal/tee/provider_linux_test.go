//go:build linux

package tee

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConfigFSTSMProviderPacingAndContextCancellation(t *testing.T) {
	// Pre-cancelled context must fail immediately before touching filesystem.
	prov := NewConfigFSTSMProvider(filepath.Join(t.TempDir(), "nonexistent-tsm"))
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	var rd [64]byte
	if _, err := prov.GetSNPQuote(cancelledCtx, rd); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on pre-cancelled ctx, got %v", err)
	}

	// Simulate two back-to-back calls against a synthetic directory (which fails after mkdir/write
	// inside the gate, after recording lastCall): the second call with a 5ms deadline must abort
	// inside the 25ms PSP pacing window with context.DeadlineExceeded.
	tsmRoot := t.TempDir()
	prov2 := NewConfigFSTSMProvider(tsmRoot)
	_, err1 := prov2.GetSNPQuote(context.Background(), rd)
	if err1 == nil || !strings.Contains(err1.Error(), "outblob") {
		t.Fatalf("expected missing outblob error on synthetic dir, got %v", err1)
	}

	shortCtx, shortCancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer shortCancel()
	start := time.Now()
	_, err2 := prov2.GetSNPQuote(shortCtx, rd)
	if !errors.Is(err2, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded during ConfigFSTSMProvider 25ms pacing window, got %v", err2)
	}
	if elapsed := time.Since(start); elapsed >= MinPSPQuoteInterval {
		t.Fatalf("cancelled GetSNPQuote waited full pacing interval (%v >= %v)", elapsed, MinPSPQuoteInterval)
	}
	_ = os.RemoveAll(tsmRoot)
	_ = bytes.Equal(nil, nil)
}
