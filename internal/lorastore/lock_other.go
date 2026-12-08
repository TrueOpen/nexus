//go:build !unix

package lorastore

import "sync"

var processLock sync.Mutex

// lockFile serializes meta updates within this process only (no cross-process lock on this OS).
func lockFile(string) (func(), error) {
	processLock.Lock()
	return processLock.Unlock, nil
}
