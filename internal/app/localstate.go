package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/TrueOpen/nexus/internal/chainreset"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/localschema"
	"github.com/TrueOpen/nexus/internal/tee"
)

// localStateCheckTimeout bounds the chain identity queries at startup.
const localStateCheckTimeout = 30 * time.Second

// openLocalState opens the local kv and checks it belongs to the chain src is connected to. When it
// belongs to a chain that was since reset, the kv and task data directories are moved aside and an
// empty kv is opened in their place; the TLS directory is left alone, its fingerprint is on chain.
// The returned monitor watches for a reset while running; it is nil when no identity is recorded.
//
// The state that is kept is then brought to the layout this binary uses (package localschema); a
// newly created one is stamped with it. Migrations may rewrite the task data directory too, so they
// run here, before anything else opens the kv or task data files; keep it that way.
func openLocalState(log *slog.Logger, dataDir, chainID string, src chainreset.Source) (kv.Store, *chainreset.Monitor, error) {
	return openLocalStateWithPolicy(log, dataDir, chainID, src, false)
}

func openLocalStateWithPolicy(log *slog.Logger, dataDir, chainID string, src chainreset.Source, wipeOnReset bool) (kv.Store, *chainreset.Monitor, error) {
	store, monitor, fresh, err := openChainState(log, dataDir, chainID, src, wipeOnReset)
	if err != nil {
		return nil, nil, err
	}
	if fresh {
		err = localschema.Stamp(store, localschema.Current)
	} else {
		err = localschema.Upgrade(localschema.Env{Log: log, Store: store, TaskDataRoot: taskDataRoot(dataDir)},
			localschema.Current, localschema.Migrations)
	}
	if err != nil {
		_ = store.Close()
		return nil, nil, fmt.Errorf("local state layout: %w", err)
	}
	return store, monitor, nil
}

// openChainState opens the kv and handles a chain reset; fresh reports that the kv was created by
// this call and holds no state from before.
func openChainState(log *slog.Logger, dataDir, chainID string, src chainreset.Source, wipeOnReset bool) (kv.Store, *chainreset.Monitor, bool, error) {
	kvDir := filepath.Join(dataDir, "kv")
	_, statErr := os.Stat(kvDir)
	if statErr != nil && !errors.Is(statErr, fs.ErrNotExist) {
		return nil, nil, false, fmt.Errorf("kv: %w", statErr)
	}
	fresh := errors.Is(statErr, fs.ErrNotExist)
	store, err := kv.NewPebble(kvDir, log)
	if err != nil {
		return nil, nil, false, fmt.Errorf("kv: %w", err)
	}
	log.Info("local kv opened (pebble)", "dir", kvDir)
	if src == nil {
		log.Warn("chain identity check not enabled: the chain client cannot read block hashes")
		return store, nil, fresh, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), localStateCheckTimeout)
	defer cancel()
	decision, err := chainreset.Check(ctx, store, src, chainID)
	if err != nil {
		_ = store.Close()
		return nil, nil, false, fmt.Errorf("chain identity: %w", err)
	}
	switch decision.Verdict {
	case chainreset.Unchecked:
		if decision.Previous == (chainreset.Identity{}) {
			log.Warn("chain identity check not enabled for this run; a chain reset will not be noticed until the next start",
				"reason", decision.Reason)
			return store, nil, fresh, nil
		}
		// The recorded identity still lets a reset be noticed while running.
		log.Warn("chain identity could not be checked at startup; comparing against the recorded one while running",
			"reason", decision.Reason, "recorded", decision.Previous.String())
		return store, chainreset.NewMonitor(log, src, decision.Previous), fresh, nil
	case chainreset.Same:
		log.Info("chain identity matches local state", "chain", decision.Current.String())
	case chainreset.Recorded:
		if err := chainreset.Record(store, decision.Current); err != nil {
			_ = store.Close()
			return nil, nil, false, fmt.Errorf("record chain identity: %w", err)
		}
		log.Info("chain identity recorded", "chain", decision.Current.String())
	case chainreset.Reset:
		if err := store.Close(); err != nil {
			return nil, nil, false, fmt.Errorf("close kv of the previous chain: %w", err)
		}
		if wipeOnReset {
			for _, dir := range []string{kvDir, taskDataRoot(dataDir)} {
				if err := tee.WipeDirectorySecurely(dir); err != nil {
					return nil, nil, false, fmt.Errorf("tee wipe local state of reset chain (%s): %w", dir, err)
				}
			}
			log.Error("chain was reset in TEE mode: previous local state securely wiped, starting with empty state",
				"reason", decision.Reason, "previous", decision.Previous.String(), "current", decision.Current.String())
		} else {
			moved, err := chainreset.Archive([]string{kvDir, taskDataRoot(dataDir)}, time.Now().UTC().Format("20060102T150405Z"))
			if err != nil {
				return nil, nil, false, fmt.Errorf("move aside local state of the previous chain (moved %v): %w", moved, err)
			}
			log.Error("chain was reset: local state of the previous chain moved aside, starting with empty state; "+
				"delete the moved directories by hand when they are no longer needed",
				"reason", decision.Reason, "previous", decision.Previous.String(), "current", decision.Current.String(),
				"moved", moved)
		}
		store, err = kv.NewPebble(kvDir, log)
		fresh = true
		if err != nil {
			return nil, nil, false, fmt.Errorf("kv: %w", err)
		}
		if err := chainreset.Record(store, decision.Current); err != nil {
			_ = store.Close()
			return nil, nil, false, fmt.Errorf("record chain identity: %w", err)
		}
	}
	return store, chainreset.NewMonitor(log, src, decision.Current), fresh, nil
}
