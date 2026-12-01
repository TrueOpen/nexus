package nodeinventory

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/kv"
)

const (
	// pruneInterval is how often stored reports are pruned.
	pruneInterval = time.Hour
	// pruneTimeout bounds one pruning pass.
	pruneTimeout = 5 * time.Minute
)

// Start prunes the stored reports every pruneInterval until Stop.
func (s *Service) Start(context.Context) error {
	ctx, cancel := context.WithCancel(context.Background())
	s.stop, s.done = cancel, make(chan struct{})
	go s.run(ctx, s.done)
	return nil
}

// Stop ends the pruning loop, cancelling a pass in progress.
func (s *Service) Stop(ctx context.Context) error {
	if s.stop == nil {
		return nil
	}
	s.stop()
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) run(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	ticker := time.NewTicker(s.pruneEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pass, cancel := context.WithTimeout(ctx, pruneTimeout)
			dropped, err := s.Prune(pass)
			cancel()
			switch {
			case ctx.Err() != nil:
				return
			case err != nil:
				s.log.Warn("node inventory: pruning incomplete; the next pass retries", "dropped", dropped, "err", err)
			case dropped > 0:
				s.log.Info("node inventory: pruned stored reports", "dropped", dropped)
			}
		}
	}
}

// Prune deletes the reports that expired and were received more than Retention ago, and the
// reports of operators the chain no longer holds as Cortex nodes. A failed chain read keeps the
// report and is returned once the pass is done.
func (s *Service) Prune(ctx context.Context) (int, error) {
	tip, err := s.deps.Height.LatestHeight(ctx)
	if err != nil {
		return 0, fmt.Errorf("%w: chain height: %v", ErrUnavailable, err)
	}
	now := s.now()
	s.mu.Lock()
	held := make(map[string]*record, len(s.records))
	for operator, r := range s.records {
		held[operator] = r
	}
	s.mu.Unlock()

	dropped := 0
	var firstErr error
	for operator, r := range held {
		if ctx.Err() != nil {
			return dropped, ctx.Err()
		}
		expired := r.msg.GetExpiryHeight() <= tip && now.Sub(time.UnixMilli(r.ReceivedUnixMs)) >= s.cfg.Retention
		if !expired {
			_, err := s.deps.Chain.QueryCortexNode(ctx, operator)
			switch {
			case errors.Is(err, chaincli.ErrNotFound):
			case err != nil:
				if firstErr == nil {
					firstErr = fmt.Errorf("%w: cortex node %s: %v", ErrUnavailable, operator, err)
				}
				continue
			default:
				continue
			}
		}
		ok, err := s.drop(operator, r)
		if err != nil {
			return dropped, err
		}
		if ok {
			dropped++
		}
	}
	return dropped, firstErr
}

// drop deletes operator's report r unless a newer one replaced it meanwhile.
func (s *Service) drop(operator string, r *record) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.records[operator] != r {
		return false, nil
	}
	if err := s.deps.Store.Delete(kv.NSNodeInventory, s.key(operator)); err != nil {
		return false, fmt.Errorf("%w: delete %s: %v", ErrUnavailable, operator, err)
	}
	delete(s.records, operator)
	delete(s.lastAccepted, operator)
	return true, nil
}
