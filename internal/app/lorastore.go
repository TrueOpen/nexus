package app

import (
	"log/slog"

	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/lorastore"
)

// newLoraStore opens the LoRA store (wire docs/ANCHOR_DIFFUSION_LORA_V1.md section 5.1) and its
// ingress routes; nothing when diffusion.lora_store.dir is empty.
func newLoraStore(log *slog.Logger, cfg config.LoraStoreConfig) ([]ingress.Option, *lorastore.Store, error) {
	if err := cfg.Validate(); err != nil {
		return nil, nil, err
	}
	if cfg.Dir == "" {
		return nil, nil, nil
	}
	token, err := cfg.UploadToken()
	if err != nil {
		return nil, nil, err
	}
	st, err := lorastore.Open(cfg.Dir)
	if err != nil {
		return nil, nil, err
	}
	h := &lorastore.Handlers{Store: st, Token: token, Log: log}
	var opts []ingress.Option
	for pattern, handler := range h.Routes() {
		opts = append(opts, ingress.WithRoute(pattern, handler))
	}
	log.Info("lora store enabled", "dir", cfg.Dir, "uploads", token != "")
	return opts, st, nil
}
