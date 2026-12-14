package app

import (
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/TrueOpen/nexus/internal/auditmat"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/v1events"
	"github.com/TrueOpen/nexus/internal/v1material"
)

// Package B startup: no material plane, nothing to wire; the plane without
// the event bus is refused on a V1 chain (reports would never be ruled on)
// and only warned about before V1; with the bus the recheck trigger, the
// panel events and the serve ledger are wired and one module starts.
func TestV1MaterialRegistration(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	newBus := func() *v1events.Bus {
		bus, err := v1events.New(log, kv.NewMemStore(), v1events.Config{RPCURL: "http://127.0.0.1:1", ChainID: "c"})
		if err != nil {
			t.Fatal(err)
		}
		return bus
	}
	st, err := auditmat.OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	chain := &c4Chain{}
	plane := &c4Material{svc: auditmat.New(auditmat.Config{ChainID: "c", BuilderOperator: "trueopen1me"}, chain, nil, nil, nil, nil, st, nil, nil, log),
		chain: chain, tx: &c4Tx{}, panel: auditmat.NewEventPanel(chain, 0, nil)}
	for _, tc := range []struct {
		name     string
		chainV1  bool
		material *c4Material
		events   bool
		proxy    bool
		want     string
		modules  int
	}{
		{"no material plane", true, nil, true, false, "", 0},
		{"V1 chain without the event bus", true, plane, false, false, "needs v1.events.enabled", 0},
		{"pre-V1 chain without the event bus", false, plane, false, false, "", 0},
		{"wired", true, plane, true, false, "", 1},
		{"wired with the download proxy", true, plane, true, true, "", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withV1Chain(t, tc.chainV1)
			cfg := &config.Config{}
			if tc.proxy {
				cfg.V1.Material.DownloadProxy = config.V1DownloadProxyConfig{Listen: "127.0.0.1:0", PublicBaseURL: "https://material.example"}
			}
			w := &v1Wiring{log: log, cfg: cfg, store: kv.NewMemStore(), selfAddr: "trueopen1me", material: tc.material}
			if tc.events {
				w.events = newBus()
			}
			err := registerV1Material(w)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if len(w.modules) != tc.modules {
				t.Fatalf("%d modules, want %d", len(w.modules), tc.modules)
			}
			if tc.modules > 0 && !w.events.HasHandlers() {
				t.Fatal("no handler registered")
			}
		})
	}
	_ = v1material.EventDataUnavailableReported
}
