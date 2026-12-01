package app

import (
	"log/slog"

	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/handraise"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/nodeinventory"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

// nodeInventoryDeps are what newNodeInventory wires together.
type nodeInventoryDeps struct {
	// ChainID is the chain the reports name and Height its height, the one standing handraises
	// are judged at.
	ChainID       string
	AddressPrefix string
	Height        nodeinventory.Height
	// Chain answers the Cortex node rows and Keys the current service keys of the registration
	// chain (the shared service key cache).
	Chain   nodeinventory.Chain
	Keys    servicekey.Resolver
	Streams nodeinventory.StreamView
	// Handraises is the direct dispatch handraise registry; nil without direct dispatch.
	Handraises *handraise.Registry
	Store      kv.Store
	Log        *slog.Logger
}

// newNodeInventory builds the node inventory service, or returns nil when it is disabled.
func newNodeInventory(cfg config.NodeInventoryConfig, deps nodeInventoryDeps) (*nodeinventory.Service, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	d := nodeinventory.Deps{
		Chain: deps.Chain, Keys: deps.Keys, Height: deps.Height, Streams: deps.Streams, Store: deps.Store, Log: deps.Log,
	}
	if deps.Handraises != nil {
		d.Handraises = deps.Handraises
	}
	return nodeinventory.New(nodeinventory.Config{
		ChainID: deps.ChainID, AddressPrefix: deps.AddressPrefix,
		MaxValidityBlocks: cfg.MaxValidityBlocks, MinReportInterval: cfg.MinReportInterval,
		NodeCacheTTL: servicekey.DefaultCacheTTL, KeyStatusTTL: cfg.KeyStatusTTL,
		MaxChainQueriesPerRead: cfg.MaxChainQueriesPerRead, Retention: cfg.Retention,
	}, d)
}

// nodeInventoryLimits are the ingress request rates of cfg.
func nodeInventoryLimits(cfg config.NodeInventoryConfig) ingress.NodeInventoryLimits {
	return ingress.NodeInventoryLimits{Report: cfg.ReportRate, Read: cfg.ReadRate, ReadGlobal: cfg.ReadGlobalRate}
}
