package app

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/shieldrelay"
)

type shieldRelayBackend struct {
	*chaincli.ShieldQueryClient
	coordinator.ShieldSubmitter
	chaincli.TxQuerier
}

func newShieldRelay(
	log *slog.Logger,
	cfg config.ShieldRelayConfig,
	chainCfg config.ChainConfig,
	chain chaincli.Client,
	accountSigner chaincli.TxSigner,
	shared coordinator.Submitter,
) (*shieldrelay.Service, error) {
	if !cfg.Enabled || accountSigner == nil {
		return nil, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	txs, ok := chain.(chaincli.TxQuerier)
	if !ok {
		return nil, fmt.Errorf("shield relay needs a chain client that reads transaction results")
	}
	interval, blocks := chainCfg.TxConfirm.Effective()
	backend := shieldRelayBackend{
		ShieldQueryClient: chaincli.NewShieldQueryClient(chainCfg.GRPCAddr),
		ShieldSubmitter:   coordinator.NewShieldSubmitter(log, chain, accountSigner, chainCfg, shared),
		TxQuerier:         txs,
	}
	return shieldrelay.New(log, shieldrelay.Config{
		Enabled:                  cfg.Enabled,
		RelayerAddress:           accountSigner.Address(),
		MinRelayFee:              cfg.MinRelayFee,
		MaxRelayFee:              cfg.MaxRelayFee,
		SupportedCircuitVersions: cfg.SupportedCircuitVersions,
		GasLimit:                 cfg.GasLimit,
		MaxConcurrent:            cfg.MaxConcurrent,
		RequestsPerSecond:        cfg.RequestsPerSecond,
		Burst:                    cfg.Burst,
		WaitConfirm:              cfg.WaitConfirm,
		TxWait: chaincli.TxWait{
			Kind:     "ShieldRelay",
			Interval: interval,
			Timeout:  interval * time.Duration(blocks),
		},
	}, backend), nil
}
