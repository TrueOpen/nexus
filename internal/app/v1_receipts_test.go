package app

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/v1events"
)

func withV1Chain(t *testing.T, on bool) {
	t.Helper()
	prev := v1ChainCheck
	v1ChainCheck = func(config.ChainConfig) (bool, error) { return on, nil }
	t.Cleanup(func() { v1ChainCheck = prev })
}

// Startup checks of package A (plan section 3, defences 1 and 11).
func TestV1ReceiptsStartupChecks(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	bus, err := v1events.New(log, kv.NewMemStore(), v1events.Config{RPCURL: "http://127.0.0.1:1", ChainID: "c"})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		chainV1  bool
		enabled  bool
		events   bool
		material bool
		want     string
	}{
		{"V1 chain, receipts off", true, false, true, true, "v1.receipts.enabled must be on"},
		{"pre-V1 chain, receipts off", false, false, false, false, ""},
		{"receipts on without the event bus", false, true, false, true, "needs v1.events.enabled"},
		{"V1 chain without the material plane or heartbeat", true, true, true, false, "audit_material.enabled and audit_material.heartbeat_enabled"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withV1Chain(t, tc.chainV1)
			cfg := &config.Config{}
			cfg.V1.Receipts.Enabled = tc.enabled
			cfg.AuditMaterial.Enabled, cfg.AuditMaterial.HeartbeatEnabled = tc.material, tc.material
			w := &v1Wiring{log: log, cfg: cfg, store: kv.NewMemStore()}
			if tc.events {
				w.events = bus
			}
			err := registerV1Receipts(w)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if tc.want == "" && len(w.modules) != 0 {
				t.Fatal("receipts off must start nothing")
			}
		})
	}
}
