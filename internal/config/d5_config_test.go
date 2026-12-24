package config

import (
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"
)

func TestD5ConfigDefaultsOffAndEnvOverrides(t *testing.T) {
	cfg := defaults()
	if cfg.BillingCheck.Enabled {
		t.Fatalf("BillingCheck.Enabled must default to false (off)")
	}
	if cfg.InlineMedia.MaxOutputBytes != 0 {
		t.Fatalf("InlineMedia.MaxOutputBytes must default to 0 (off), got %d", cfg.InlineMedia.MaxOutputBytes)
	}
	if err := cfg.BillingCheck.Validate(); err != nil {
		t.Fatalf("default BillingCheck.Validate: %v", err)
	}
	if err := cfg.InlineMedia.Validate(); err != nil {
		t.Fatalf("default InlineMedia.Validate: %v", err)
	}

	t.Setenv("NEXUS_BILLING_CHECK_ENABLED", "true")
	t.Setenv("NEXUS_BILLING_AUDIO_DURATION_TOLERANCE_BPS", "200")
	t.Setenv("NEXUS_BILLING_SPEC_DIR", "/var/lib/nexus/billing-specs")
	t.Setenv("NEXUS_BILLING_AUDIO_STORE_BASE_URL", "http://127.0.0.1:9333")
	t.Setenv("NEXUS_INLINE_OUTPUT_MAX_BYTES", "2097152")
	loaded := Load()
	if !loaded.BillingCheck.Enabled || loaded.BillingCheck.AudioDurationToleranceBps != 200 ||
		loaded.BillingCheck.SpecDir != "/var/lib/nexus/billing-specs" ||
		loaded.BillingCheck.AudioStoreBaseURL != "http://127.0.0.1:9333" {
		t.Fatalf("unexpected BillingCheck from env: %+v", loaded.BillingCheck)
	}
	if loaded.InlineMedia.MaxOutputBytes != dispatch.RecommendedInlineOutputMaxBytes {
		t.Fatalf("unexpected InlineMedia.MaxOutputBytes from env: %d", loaded.InlineMedia.MaxOutputBytes)
	}

	badInline := InlineMediaConfig{MaxOutputBytes: dispatch.MaxInlineOutputBytes + 1}
	if err := badInline.Validate(); err == nil {
		t.Fatalf("expected MaxOutputBytes > %d to fail Validate()", dispatch.MaxInlineOutputBytes)
	}
	if err := (InlineMediaConfig{MaxAttemptWaiters: -1}).Validate(); err == nil {
		t.Fatal("expected a negative MaxAttemptWaiters to fail Validate()")
	}
	if err := (InlineMediaConfig{AttemptWait: -time.Second, MaxAttemptWaiters: 8}).Validate(); err != nil {
		t.Fatalf("a negative AttemptWait turns the wait off and must pass Validate(), got %v", err)
	}
	for _, outOfRange := range []uint64{5, 9, 2001, 5000, 9000} {
		badBilling := BillingCheckConfig{AudioDurationToleranceBps: outOfRange}
		if err := badBilling.Validate(); err == nil {
			t.Fatalf("expected AudioDurationToleranceBps=%d outside [10, 2000] to fail Validate()", outOfRange)
		}
	}
	for _, validBps := range []uint64{0, 10, 200, 2000} {
		okBilling := BillingCheckConfig{AudioDurationToleranceBps: validBps}
		if err := okBilling.Validate(); err != nil {
			t.Fatalf("expected AudioDurationToleranceBps=%d to pass Validate(), got %v", validBps, err)
		}
	}
}
