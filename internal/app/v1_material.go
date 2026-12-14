package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/TrueOpen/nexus/internal/auditmat"
	"github.com/TrueOpen/nexus/internal/v1material"
)

// registerV1Material is the slot of package B (dev/V1_OFFCHAIN_WIRING_PLAN.md 包 B nexus):
//
//   - EventV1DataUnavailableReported (BUILDER_UNAVAILABLE, this Task Builder the holder) queues a
//     recheck; the ruling goes on chain as MsgResolveMaterialDispute through the shared signed
//     submitter (internal/v1material);
//   - the panel events keep the material plane's panel cache current (the query stays the
//     fallback, auditmat.NewEventPanel);
//   - the material plane tells the serve ledger how it answered each Verifier, so that a report
//     is never ruled false when this Task Builder failed the reporter.
//
// Without the material plane there is nothing to hold, serve or rule on. With it, the events are
// required on a V1 chain: a report this Task Builder never rules on is counted against it and
// leaves the reporter's audit to run out its windows.
func registerV1Material(w *v1Wiring) error {
	m := w.material
	if m == nil || m.svc == nil {
		return nil
	}
	if pc := w.cfg.V1.Material.DownloadProxy; pc.Enabled() {
		handler, err := m.svc.EnableDownloadProxy(auditmat.ProxyConfig{PublicBaseURL: pc.PublicBaseURL, MaxConcurrent: pc.MaxConcurrent})
		if err != nil {
			return err
		}
		w.modules = append(w.modules, downloadProxyModule(strings.TrimSpace(pc.Listen), handler, w))
		w.log.Info("audit material download proxy enabled: a report is ruled false only after an observed whole download",
			"listen", pc.Listen, "public_base_url", pc.PublicBaseURL)
	} else {
		w.log.Warn("audit material download proxy off: Verifiers download from presigned storage addresses, so an intact material is never ruled a false report")
	}
	if w.events == nil {
		// round-01 L1: refuse unless the chain is confirmed not to run V1;
		// then keep checking, since governance may switch V1 on later.
		v1On, err := v1ChainCheck(w.cfg.Chain)
		if err != nil {
			return fmt.Errorf("audit_material.enabled without v1.events: could not confirm the chain does not run the V1 protocol (%v); enable v1.events (chain.comet_rpc)", err)
		}
		if v1On {
			return errors.New("audit_material.enabled on a V1 chain needs v1.events.enabled (chain.comet_rpc): the holder must rule on material reports")
		}
		w.log.Warn("audit material plane without the V1 event bus (the chain does not run V1): material reports are not ruled on")
		w.modules = append(w.modules, v1SwitchWatchModule(w))
		return nil
	}
	svc := v1material.New(v1material.Config{Self: w.selfAddr}, v1material.Deps{
		Log:     w.log,
		Store:   w.store,
		Chain:   v1MaterialChain{m.chain},
		Recheck: m.svc,
		Tx:      m.tx,
		Panel:   m.panel,
		Metrics: w.metrics,
	})
	if err := svc.Register(w.events); err != nil {
		return err
	}
	m.svc.SetServeObserver(svc)
	w.modules = append(w.modules, module{"v1-material", svc.Start, svc.Stop})
	w.log.Info("V1 material reports enabled: this Task Builder rechecks and rules on the material it holds", "holder", w.selfAddr)
	return nil
}

// v1SwitchWatchInterval is how often a node without the V1 event bus checks
// whether the chain switched V1 on.
var v1SwitchWatchInterval = 5 * time.Minute

// v1SwitchWatchModule alerts every interval once the chain runs V1 while this
// node has no event bus to rule on material reports with.
func v1SwitchWatchModule(w *v1Wiring) module {
	return c4LoopModule("v1-material-switch-watch", func(ctx context.Context) {
		t := time.NewTicker(v1SwitchWatchInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if on, err := v1ChainCheck(w.cfg.Chain); err == nil && on {
				w.log.Error("the chain now runs the V1 protocol but this node has no V1 event bus: it rules on no material report; restart with v1.events.enabled",
					"alert", "v1_material_without_event_bus")
			}
		}
	})
}

// downloadProxyModule serves the download proxy on its own listener. No
// write timeout: a large object streams for as long as the receiver reads.
func downloadProxyModule(listen string, h http.Handler, w *v1Wiring) module {
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
		ConnContext: auditmat.ProxyConnContext}
	return module{name: "v1-material-download-proxy",
		start: func(context.Context) error {
			ln, err := net.Listen("tcp", listen)
			if err != nil {
				return err
			}
			go func() {
				if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
					w.log.Error("audit material download proxy stopped", "error", err)
				}
			}()
			return nil
		},
		stop: func(ctx context.Context) error { return srv.Shutdown(ctx) }}
}

// v1MaterialChain adds the silent-outage threshold to the material plane's chain reads.
type v1MaterialChain struct{ *c4Chain }

func (c v1MaterialChain) SilentThresholdBlocks(ctx context.Context) uint64 {
	v, err := c.params(ctx)
	if err != nil {
		return 0
	}
	return v.GetBuilderSilentOutageThresholdBlocks()
}
