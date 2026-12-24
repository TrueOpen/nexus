package auditmat

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// An ack_timeout too short to empty the send buffer at the minimum rate is a warning, never a
// refusal to start. The threshold is ProxySendBufferBytes / rate, taken after the defaults apply.
func TestDownloadProxyWarnsWhenAckTimeoutCannotDrainTheSendBuffer(t *testing.T) {
	const slow = 16 << 10
	need := time.Duration(ProxySendBufferBytes/slow) * time.Second
	for _, c := range []struct {
		name string
		rate int
		ack  time.Duration
		warn bool
	}{
		{"all defaults", 0, 0, false},
		{"the rate lowered, ack_timeout left at its default", slow, 0, true},
		{"the rate lowered, ack_timeout raised with it", slow, 5 * time.Minute, false},
		{"exactly enough", slow, need, false},
		{"just too short", slow, need - time.Nanosecond, true},
		{"ack_timeout lowered at the default rate", 0, 2 * time.Second, true},
		{"the lowest rate and the longest ack_timeout the configuration takes", 1 << 10, 30 * time.Minute, true},
		{"the highest rate", 1 << 30, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var logs bytes.Buffer
			svc := New(Config{ChainID: "c4-chain", BuilderOperator: builderOp}, &fakeChain{height: 100}, nil, nil, nil, nil, nil, nil, nil,
				slog.New(slog.NewTextHandler(&logs, nil)))
			h, err := svc.EnableDownloadProxy(ProxyConfig{PublicBaseURL: "https://proxy.example", MinBytesPerSecond: c.rate, AckTimeout: c.ack})
			if err != nil || h == nil {
				t.Fatalf("the proxy must start: %v", err)
			}
			if got := strings.Contains(logs.String(), "ack_timeout is too short"); got != c.warn {
				t.Fatalf("warned %v, want %v; logs: %s", got, c.warn, logs.String())
			}
			if c.warn && c.rate == slow && !strings.Contains(logs.String(), "smallest_ack_timeout="+need.String()) {
				t.Fatalf("the warning must name the smallest ack_timeout %v: %s", need, logs.String())
			}
		})
	}
}
