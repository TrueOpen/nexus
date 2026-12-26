package app

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/billingcheck"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/v1events"
)

// v1Wiring is what the V1 off-chain work packages share (dev/V1_OFFCHAIN_WIRING_PLAN.md, base
// P0). Each package owns one registration function in its own file and touches nothing else of
// the app:
//
//	registerV1Receipts  app/v1_receipts.go  package A (batched receipts, billing, pauses, ForceAudit)
//	registerV1Material  app/v1_material.go  package B (material routing, recheck trigger)
//	registerV1Probe     app/v1_probe.go     package D (probe orders)
//
// A registration function reads what it needs from the wiring, registers its event handlers on
// w.events (nil while v1.events.enabled is off: a package that needs events must then refuse to
// start rather than run blind), and appends its own modules and ingress options. It runs after
// the coordinator, the order path and the C4 material plane are built and before ingress is.
type v1Wiring struct {
	log       *slog.Logger
	cfg       *config.Config
	store     kv.Store
	selfAddr  string
	taskChain chaincli.Client
	submitter coordinator.Submitter
	coord     *coordinator.Coordinator
	orderPath *orderDispatch // nil when direct dispatch is not configured
	attempts  *attempt.Book  // nil when direct dispatch is not configured
	ring      *servicekey.Ring
	keys      servicekey.Resolver
	metrics   *opsmetrics.Registry
	// billing is the D5 billing check; nil unless billing_check.enabled.
	billing *billingcheck.Service
	// events is the V1 event bus; nil unless v1.events.enabled.
	events *v1events.Bus
	// material is the C4 material plane; nil unless audit_material.enabled.
	material *c4Material

	// Filled by the registration functions.
	modules     []module
	ingressOpts []ingress.Option
}

// newV1Wiring builds the shared V1 pieces and runs the three registrations. With v1.events off
// and no package enabled it starts nothing.
func newV1Wiring(w *v1Wiring) error {
	// V1 mode by the task's frozen parameters (coordinator.V1Mode).
	if r, ok := w.taskChain.(chaincli.TaskFrozenParamsReader); ok {
		w.coord.SetV1ModeSource(r)
	}
	if w.cfg.V1.Events.Enabled {
		ec := w.cfg.V1.Events
		var busHTTP *http.Client
		if t := w.cfg.Chain.Transport; t != nil {
			busHTTP = &http.Client{Timeout: 10 * time.Second, Transport: t}
		}
		bus, err := v1events.New(w.log, w.store, v1events.Config{
			HTTPClient:            busHTTP,
			RPCURL:                w.cfg.Chain.CometRPC,
			ChainID:               w.cfg.Chain.ChainID,
			PollInterval:          ec.PollInterval,
			MaxBlocksPerPage:      ec.MaxBlocksPerPage,
			FetchConcurrency:      ec.FetchConcurrency,
			InitialLookbackBlocks: ec.InitialLookbackBlocks,
			LagWarnBlocks:         lagWarn(ec.LagWarnBlocks),
		})
		if err != nil {
			return err
		}
		bus.SetMetrics(w.metrics)
		w.events = bus
	}
	for _, reg := range []struct {
		name string
		fn   func(*v1Wiring) error
	}{
		{"receipts", registerV1Receipts},
		{"material", registerV1Material},
		{"probe", registerV1Probe},
	} {
		if err := reg.fn(w); err != nil {
			return fmt.Errorf("v1 %s: %w", reg.name, err)
		}
	}
	if w.events != nil {
		if !w.events.HasHandlers() {
			w.log.Info("v1 event bus enabled but no handler is registered; not started")
			return nil
		}
		bus := w.events
		// The bus runs on its own goroutine and holds no lock of the order path.
		w.modules = append(w.modules, module{"v1-events", bus.Start, func(ctx context.Context) error { return bus.Stop(ctx) }})
		w.log.Info("v1 event bus enabled", "comet_rpc", w.cfg.Chain.CometRPC)
	}
	return nil
}

func lagWarn(v uint64) uint64 {
	if v == 0 {
		return v1events.DefaultLagWarnBlocks
	}
	return v
}
