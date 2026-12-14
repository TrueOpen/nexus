package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/v1events"
)

func withV1Chain(t *testing.T, on bool, readErr error, txIndex bool) {
	t.Helper()
	prevCheck, prevIdx, prevAttempts := v1ChainCheck, v1TxIndexCheck, v1ChainCheckAttempts
	v1ChainCheck = func(config.ChainConfig) (bool, error) { return on, readErr }
	v1TxIndexCheck = func(string) (bool, error) { return txIndex, nil }
	v1ChainCheckAttempts = 1
	t.Cleanup(func() { v1ChainCheck, v1TxIndexCheck, v1ChainCheckAttempts = prevCheck, prevIdx, prevAttempts })
}

// frozenChain is a chain client that serves task frozen parameters (everything else unused).
type frozenChain struct{ chaincli.Client }

func (frozenChain) QueryTaskFrozenParams(context.Context, string) (*taskv1.TaskParamsV1, error) {
	return &taskv1.TaskParamsV1{}, nil
}

// Startup checks of package A (plan section 3, defences 1 and 11; audit round 1 #2, #4).
func TestV1ReceiptsStartupChecks(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	bus, err := v1events.New(log, kv.NewMemStore(), v1events.Config{RPCURL: "http://127.0.0.1:1", ChainID: "c"})
	if err != nil {
		t.Fatal(err)
	}
	unreadable := errors.New("connection refused")
	for _, tc := range []struct {
		name     string
		chainV1  bool
		readErr  error
		txIndex  bool
		enabled  bool
		events   bool
		material bool
		want     string
		modules  int
	}{
		{"V1 chain, receipts off", true, nil, true, false, true, true, "v1.receipts.enabled must be on", 0},
		{"pre-V1 chain, receipts off: the switch is watched", false, nil, true, false, false, false, "", 1},
		{"switch unreadable, receipts off: guarded start, watched", false, unreadable, true, false, false, false, "", 1},
		{"switch unreadable, receipts on, material off: taken as V1", false, unreadable, true, true, true, false, "audit_material.enabled", 0},
		{"receipts on without the event bus", false, nil, true, true, false, true, "needs v1.events.enabled", 0},
		{"V1 chain without the material plane or heartbeat", true, nil, true, true, true, false, "audit_material.enabled and audit_material.heartbeat_enabled", 0},
		{"transaction index off", true, nil, false, true, true, true, "transaction indexing", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withV1Chain(t, tc.chainV1, tc.readErr, tc.txIndex)
			cfg := &config.Config{}
			cfg.V1.Receipts.Enabled = tc.enabled
			cfg.AuditMaterial.Enabled, cfg.AuditMaterial.HeartbeatEnabled = tc.material, tc.material
			w := &v1Wiring{log: log, cfg: cfg, store: kv.NewMemStore(), taskChain: frozenChain{}}
			if tc.events {
				w.events = bus
			}
			err := registerV1Receipts(w)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if tc.want == "" && len(w.modules) != tc.modules {
				t.Fatalf("modules %d, want %d", len(w.modules), tc.modules)
			}
		})
	}
}
