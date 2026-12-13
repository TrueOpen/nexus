package config

import (
	"testing"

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
	t.Setenv("NEXUS_INLINE_OUTPUT_MAX_BYTES", "2097152")
	loaded := Load()
	if !loaded.BillingCheck.Enabled || loaded.BillingCheck.AudioDurationToleranceBps != 200 {
		t.Fatalf("unexpected BillingCheck from env: %+v", loaded.BillingCheck)
	}
	if loaded.InlineMedia.MaxOutputBytes != dispatch.RecommendedInlineOutputMaxBytes {
		t.Fatalf("unexpected InlineMedia.MaxOutputBytes from env: %d", loaded.InlineMedia.MaxOutputBytes)
	}

	badInline := InlineMediaConfig{MaxOutputBytes: dispatch.MaxInlineOutputBytes + 1}
	if err := badInline.Validate(); err == nil {
		t.Fatalf("expected MaxOutputBytes > %d to fail Validate()", dispatch.MaxInlineOutputBytes)
	}
	badBilling := BillingCheckConfig{AudioDurationToleranceBps: 9000}
	if err := badBilling.Validate(); err == nil {
		t.Fatalf("expected AudioDurationToleranceBps > 5000 to fail Validate()")
	}
}
