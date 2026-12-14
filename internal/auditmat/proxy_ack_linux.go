//go:build linux

package auditmat

import (
	"context"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// waitAcked waits until the receiving TCP stack acknowledged every byte
// written on conn (SIOCOUTQ: written but unacknowledged bytes reach 0).
func waitAcked(ctx context.Context, conn net.Conn, timeout time.Duration) bool {
	// nexus' own TLS connection: the acknowledged bytes are its TCP's.
	if tc, ok := conn.(interface{ NetConn() net.Conn }); ok {
		conn = tc.NetConn()
	}
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return false
	}
	deadline := time.Now().Add(timeout)
	for {
		unacked, ioErr := 0, error(nil)
		if err := raw.Control(func(fd uintptr) { unacked, ioErr = unix.IoctlGetInt(int(fd), unix.SIOCOUTQ) }); err != nil || ioErr != nil {
			return false
		}
		if unacked == 0 {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(20 * time.Millisecond):
		}
	}
}
