package app

import (
	"fmt"
	"log/slog"
	"strconv"
	"time"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/shieldrelay"
)

type shieldRelayBackend struct {
	*chaincli.ShieldQueryClient
	coordinator.BatchShieldSubmitter
	chaincli.TxQuerier
}

func newShieldRelay(
	log *slog.Logger,
	cfg config.ShieldRelayConfig,
	chainCfg config.ChainConfig,
	chain chaincli.Client,
	accountSigner chaincli.TxSigner,
	shared coordinator.Submitter,
) (*shieldrelay.Service, func(), error) {
	if !cfg.Enabled || accountSigner == nil {
		return nil, nil, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, nil, err
	}
	if minTxFeeStr := chainCfg.TxFee(cfg.GasLimit); minTxFeeStr != "" {
		minTxFee, err := strconv.ParseUint(minTxFeeStr, 10, 64)
		if err != nil {
			return nil, nil, fmt.Errorf("parse estimated shield relay tx fee %q: %w", minTxFeeStr, err)
		}
		if minTxFee > 0 && cfg.MinRelayFee < minTxFee {
			return nil, nil, fmt.Errorf("shield_relay.min_relay_fee (%d) must be >= estimated tx fee (%d)", cfg.MinRelayFee, minTxFee)
		}
	}
	txs, ok := chain.(chaincli.TxQuerier)
	if !ok {
		return nil, nil, fmt.Errorf("shield relay needs a chain client that reads transaction results")
	}
	interval, blocks := chainCfg.TxConfirm.Effective()
	queryClient := chaincli.NewConfiguredShieldQueryClient(chainCfg)
	backend := shieldRelayBackend{
		ShieldQueryClient:    queryClient,
		BatchShieldSubmitter: coordinator.NewShieldSubmitter(log, chain, accountSigner, chainCfg, shared),
		TxQuerier:            txs,
	}
	svc := shieldrelay.New(log, shieldrelay.Config{
		Enabled:                  cfg.Enabled,
		ChainID:                  chainCfg.ChainID,
		RelayerAddress:           accountSigner.Address(),
		MinRelayFee:              cfg.MinRelayFee,
		MaxRelayFee:              cfg.EffectiveMaxRelayFee(),
		SupportedCircuitVersions: cfg.SupportedCircuitVersions,
		GasLimit:                 cfg.GasLimit,
		MaxConcurrent:            cfg.MaxConcurrent,
		RequestsPerSecond:        cfg.RequestsPerSecond,
		Burst:                    cfg.Burst,
		WaitConfirm:              cfg.WaitConfirm,
		BatchWindow:              time.Duration(cfg.BatchWindowMs) * time.Millisecond,
		MaxBatchSize:             cfg.MaxBatchSize,
		TxWait: chaincli.TxWait{
			Kind:     "ShieldRelay",
			Interval: interval,
			Timeout:  interval * time.Duration(blocks),
		},
	}, backend)
	closeFn := func() {
		svc.Close()
		queryClient.Close()
	}
	return svc, closeFn, nil
}
