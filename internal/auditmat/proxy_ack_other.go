//go:build !linux

package auditmat

import (
	"context"
	"net"
	"time"
)

// waitAcked cannot read the acknowledged bytes here: no delivery is recorded
// (no report is then ruled false).
func waitAcked(context.Context, net.Conn, time.Duration) bool { return false }
