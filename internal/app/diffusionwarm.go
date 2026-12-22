package app

import (
	"context"

	"github.com/TrueOpen/nexus/internal/ingress"
)

// diffusionWarmModule runs the diffusion checker's read-ahead of the chain facts every image,
// video and speech order is checked against (ingress.DiffusionChecker.RunWarm), so OpenTask does
// not wait for them. It starts after the task chain client.
func diffusionWarmModule(checker *ingress.DiffusionChecker) module {
	var cancel context.CancelFunc
	done := make(chan struct{})
	return module{name: "diffusion-chain-warm", start: func(context.Context) error {
		ctx, stop := context.WithCancel(context.Background())
		cancel = stop
		go func() {
			defer close(done)
			_ = checker.RunWarm(ctx)
		}()
		return nil
	}, stop: func(ctx context.Context) error {
		if cancel == nil {
			return nil
		}
		cancel()
		select {
		case <-done:
		case <-ctx.Done():
		}
		return nil
	}}
}
