package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// The serial console is readable by the operator and stored by the cloud. logFilter lets through
// only what cannot carry user content: the constant message of a log record, numbers and booleans,
// and strings under known keys. Error texts and unknown keys are replaced by their length.
var allowedStringKeys = map[string]bool{
	"time": true, "level": true, "component": true, "module": true, "service": true,
	"task_id": true, "session_id": true, "order_id": true, "ticket_id": true, "attempt": true,
	"builder": true, "builder_address": true, "service_address": true, "worker": true, "worker_address": true, "operator": true,
	"service_pubkey": true, "vrf_pubkey": true, "tls_pubkey_hash": true, "bound_to": true,
	"height": true, "tx_hash": true, "tx": true, "code": true, "codespace": true, "status": true, "state": true, "stage": true, "phase": true, "reason_code": true,
	"method": true, "route": true, "addr": true, "listen": true, "grpc": true, "chain_id": true, "model_id": true, "version": true, "commit": true, "commit_id": true, "runtime": true,
	"kind": true, "type_url": true, "procedure": true, "outcome": true,
}

// keyMessages are the log records that must reach the console whatever the load. nexus writes them
// at start, on key changes, on its own timer or at most once a minute, never once per request.
var keyMessages = map[string]bool{
	"configuration loaded": true, "nexus build info": true, "nexus started": true, "ingress tls enabled": true,
	"tee protected storage verified": true, "tee keys sealed": true, "tee keys unsealed into protected memory": true,
	"tee in-enclave identity ready (public material only)": true, "tee static SEV-SNP attestation cached": true,
	"tee live attestations signed": true, "tee vTPM lockout cleared": true,
}

func classOf(rec map[string]any) class {
	msg, _ := rec["msg"].(string)
	switch {
	case keyMessages[msg]:
		return key
	case rec["level"] == "ERROR" || rec["level"] == "WARN":
		return urgent
	}
	return ordinary
}

var (
	// No spaces: identifiers, addresses, hashes and enum names pass, a sentence does not.
	safeValue   = regexp.MustCompile(`^[A-Za-z0-9_.:/=+,@\[\]-]{0,200}$`)
	mountsValue = regexp.MustCompile(`^[a-z0-9_.=(), -]{0,200}$`)
	goTraceLine = regexp.MustCompile(`^\s+/?[A-Za-z0-9_./@+!-]+\.go:\d+`)
)

// served is set once nexus has opened its port. Until then this boot has received no user data (the
// data directory is in memory and starts empty), so error texts are printed in full: they are what
// an operator needs when nexus does not start. Afterwards they stay withheld until the next boot.
var served atomic.Bool

const maxErrorText = 600

type logFilter struct {
	mu   sync.Mutex
	emit func(line string, as class)
	buf  []byte
}

func newLogFilter(emit func(line string, as class)) *logFilter { return &logFilter{emit: emit} }

const maxLogLine = 64 << 10

func (f *logFilter) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.buf = append(f.buf, p...)
	for {
		i := bytes.IndexByte(f.buf, '\n')
		if i < 0 {
			break
		}
		f.line(f.buf[:i])
		f.buf = f.buf[i+1:]
	}
	if len(f.buf) > maxLogLine {
		f.buf = nil
		f.emit("nexus: [overlong line dropped]", ordinary)
	}
	return len(p), nil
}

func (f *logFilter) line(raw []byte) {
	line := bytes.TrimSpace(raw)
	if len(line) == 0 {
		return
	}
	var rec map[string]any
	if json.Unmarshal(line, &rec) != nil {
		if !served.Load() && bytes.HasPrefix(line, []byte("error: ")) {
			f.emit("nexus: "+printable(string(line), maxErrorText), key)
			return
		}
		// A Go crash trace: keep the source positions, which hold no data.
		if m := goTraceLine.Find(raw); m != nil {
			f.emit("nexus: "+string(m), urgent)
		} else if bytes.HasPrefix(line, []byte("panic:")) || bytes.HasPrefix(line, []byte("fatal error:")) {
			f.emit("nexus: panic [text withheld]", urgent)
		} else {
			f.emit(fmt.Sprintf("nexus: [%d bytes withheld]", len(line)), ordinary)
		}
		return
	}
	if msg, _ := rec["msg"].(string); strings.HasPrefix(msg, "ingress listening") {
		served.Store(true)
	}
	clean := make(map[string]any, len(rec))
	for k, v := range rec {
		if k == "msg" {
			clean[k] = printable(fmt.Sprint(v), 200)
			continue
		}
		if text, ok := v.(string); ok && k == "err" && !served.Load() {
			clean[k] = printable(text, maxErrorText)
			continue
		}
		clean[k] = filterValue(k, v)
	}
	b, err := json.Marshal(clean)
	if err != nil {
		return
	}
	f.emit("nexus: "+string(b), classOf(rec))
}

func filterValue(key string, v any) any {
	switch t := v.(type) {
	case nil, bool, float64:
		return t
	case string:
		if allowedStringKeys[key] && safeValue.MatchString(t) || key == "mounts" && mountsValue.MatchString(t) {
			return t
		}
		return fmt.Sprintf("[%d bytes withheld]", len(t))
	}
	return "[withheld]"
}

func printable(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return ' '
		}
		return r
	}, s)
	return s[:min(len(s), limit)]
}

func compactJSON(raw []byte) ([]byte, error) {
	var b bytes.Buffer
	err := json.Compact(&b, raw)
	return b.Bytes(), err
}

var nexusRestarts atomic.Int64

// heartbeat prints the machine's health once a minute; it is all the monitoring data that leaves
// the VM besides nexus's own public endpoints.
func heartbeat() {
	for {
		logf("heartbeat uptime_s=%s nexus_restarts=%d mem_available_kb=%s load1=%s log_lines_dropped=%d",
			firstField("/proc/uptime"), nexusRestarts.Load(), memAvailable(), firstField("/proc/loadavg"), out.droppedLines())
		for range 12 {
			reportSockets()
			time.Sleep(5 * time.Second)
		}
	}
}

func firstField(path string) string {
	raw, _ := os.ReadFile(path)
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return "?"
	}
	return fields[0]
}

func memAvailable() string {
	raw, _ := os.ReadFile("/proc/meminfo")
	lines := strings.Split(string(raw), "\n")
	i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "MemAvailable:") })
	if i < 0 {
		return "?"
	}
	return strings.Fields(lines[i])[1]
}
