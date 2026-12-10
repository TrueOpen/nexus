package app

import (
	"log/slog"

	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/fasttrack"
	"github.com/TrueOpen/nexus/internal/ingress"
)

func newFastTrack(log *slog.Logger, cfg config.FastTrackConfig, builderAddress string) ([]ingress.Option, *fasttrack.Handler, error) {
	if err := cfg.Validate(); err != nil {
		return nil, nil, err
	}
	if !cfg.Enabled {
		return nil, nil, nil
	}
	h, err := fasttrack.New(log, cfg, builderAddress)
	if err != nil {
		return nil, nil, err
	}
	routes := h.Routes()
	opts := make([]ingress.Option, 0, len(routes))
	for _, r := range routes {
		opts = append(opts, ingress.WithRoute(r.Pattern, r.Handler))
	}
	st := h.SnapshotStats()
	log.Info("fast track direct streaming enabled",
		"upstream_url", cfg.UpstreamURL,
		"upstream_proto", st.UpstreamProto,
		"builder_address", builderAddress,
		"max_concurrent", cfg.EffectiveMaxConcurrent(),
		"prewarm_connections", cfg.EffectiveWarmConnections(),
		"models_cache_ttl", cfg.EffectiveModelsCacheTTL(),
		"default_model", cfg.DefaultModel,
		"default_disable_thinking", cfg.DefaultDisableThinking,
		"strip_logprobs", cfg.StripLogprobs,
		"client_auth", h.ClientAuthEnabled(),
	)
	return opts, h, nil
}
