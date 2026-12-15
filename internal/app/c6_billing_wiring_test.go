package app

import (
	"context"
	"log/slog"
	"testing"

	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/handraise"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

// dispatch.billing_demotion.enabled builds the C6 anomaly tracker on the production order path
// and hands it to the dispatcher as its BillingDemoter; off (the default) builds neither.
func TestC6BillingDemotionWiredOnOrderPath(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		f := newWiringFixture(t)
		chain := &orderChain{wiringChain: f.chain}
		log := slog.New(slog.DiscardHandler)
		attempts, err := attempt.New(f.store, servicekey.Static(f.builder, 1), log)
		if err != nil {
			t.Fatal(err)
		}
		cfg := config.Load().Dispatch
		if cfg.BillingDemotion.Enabled {
			t.Fatal("billing_demotion must default to off")
		}
		cfg.BillingDemotion.Enabled = enabled
		od, err := newOrderDispatch(context.Background(), orderDispatchDeps{
			ChainID: wiringChainID, BuilderAddress: f.builder.Address(), Config: cfg, InputChunkBytes: 1024,
			Signer: f.ring, Store: f.store, TaskChain: chain, HubChain: chain, Direct: f.d,
			Records: coordinator.NewRecordSubmitter(log, chain, f.builder, config.ChainConfig{ChainID: wiringChainID}, nil),
			Keys:    handraise.ChainServiceKeys{Resolver: chain, AddressPrefix: wiringPrefix, Ring: f.ring}, Observer: nopOrderObserver{}, Tasks: nopOrderObserver{}, Held: nopHeld{}, Attempts: attempts, Log: log,
		})
		if err != nil {
			t.Fatal(err)
		}
		if (od.BillingTracker != nil) != enabled {
			t.Fatalf("enabled=%v: tracker %v", enabled, od.BillingTracker)
		}
		if enabled {
			if mult, paused := od.BillingTracker.WorkerBillingPriority("m", "w", 1); mult != 10_000 || paused {
				t.Fatalf("fresh tracker priority %d paused=%v", mult, paused)
			}
		}
	}
}
