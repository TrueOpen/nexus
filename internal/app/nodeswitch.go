package app

import (
	"context"

	"github.com/TrueOpen/nexus/internal/nodeswitch"
)

// nodeSwitchModule polls the configured chain nodes and moves between them.
func nodeSwitchModule(s *nodeswitch.Switch) module {
	var cancel context.CancelFunc
	done := make(chan struct{})
	return module{"chain-node-switch", func(context.Context) error {
		var ctx context.Context
		ctx, cancel = context.WithCancel(context.Background())
		go func() {
			defer close(done)
			_ = s.Run(ctx)
		}()
		return nil
	}, func(context.Context) error {
		if cancel != nil {
			cancel()
			<-done
		}
		return nil
	}}
}
