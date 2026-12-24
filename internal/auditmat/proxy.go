package auditmat

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Download proxy (package B, LEAD_DECISIONS 第 1 条): instead of a presigned
// storage address, GetAuditDownloadURL returns a one-time address of this
// Task Builder, which streams the locked object from its data center and
// records whether every byte was written to the Verifier. A report that the
// material is unavailable is ruled false only when the reporter received the
// whole object before it reported (internal/v1material).
//
// A delivery is recorded only when every byte was written and the receiving
// TCP stack acknowledged all of them (Linux SIOCOUTQ reaches 0 within
// AckTimeout) on nexus' own connection: bytes buffered on this side but never
// received are no delivery. nexus therefore terminates the proxy's TLS itself
// (a publicly trusted certificate, v1.material.download_proxy.tls_cert_file);
// nothing may terminate TCP or TLS in front of it, since such a terminator
// would acknowledge the bytes for a Verifier that never received them (a load
// balancer may only pass TCP through). On other systems no delivery is ever
// recorded (no report is then ruled false).
//
// The object is the sealed envelope: without the key, which only the signed
// RPC returns, it is opaque, and the Verifier checks its SHA-256 against the
// chain.

// ProxyPath is the URL path prefix of a proxied object.
const ProxyPath = "/v1/audit-material/object/"

// Proxy defaults.
const (
	DefaultProxyMaxConcurrent = 16
	// DefaultProxySliceBytes is the size of one ranged storage read; each
	// stream holds one slice in memory, counted against the confirmation
	// memory budget (C4 code audit round 3 R3).
	DefaultProxySliceBytes = 8 << 20
	maxProxyGrants         = 4096
	// MaxStreamsPerVerifier / MaxUnusedGrantsPerVerifier bound what one
	// Verifier may hold on one task (round-02 N1): it cannot take the whole
	// proxy, and what it holds above these is its own refusal, not this Task
	// Builder's fault.
	MaxStreamsPerVerifier      = 2
	MaxUnusedGrantsPerVerifier = 4
)

// Each slice must be written within the write base plus its size at the
// minimum rate; a slower receiver is cut (its own failure, no delivery)
// (round-02 N1). The defaults suit Verifiers near the Task Builder; a Task
// Builder that serves Verifiers over a slow long-distance path configures a
// lower rate (ProxyConfig.MinBytesPerSecond, WriteBase) and smaller slices.
const (
	DefaultProxyMinBytesPerSecond = 256 << 10
	DefaultProxyWriteBase         = 10 * time.Second
)

// ErrVerifierQuota is a download request refused because the Verifier holds
// its whole quota on the task (round-02 N1): the refusal is the Verifier's,
// not this Task Builder's fault.
var ErrVerifierQuota = errors.New("auditmat: the Verifier holds its whole download quota on this task")

// ProxyConfig configures the download proxy.
type ProxyConfig struct {
	// PublicBaseURL is the scheme://host[:port] the Verifiers reach the proxy at.
	PublicBaseURL string
	MaxConcurrent int
	SliceBytes    int
	// MinBytesPerSecond and WriteBase: each slice must be written within
	// WriteBase plus its size at MinBytesPerSecond, or the receiver is cut
	// (0: DefaultProxyMinBytesPerSecond, DefaultProxyWriteBase).
	MinBytesPerSecond int
	WriteBase         time.Duration
	// AckTimeout bounds the wait for the receiver to acknowledge the last
	// bytes (0: DefaultProxyAckTimeout).
	AckTimeout time.Duration
}

// DefaultProxyAckTimeout is how long the proxy waits for the receiver to
// acknowledge the whole object once it is written.
const DefaultProxyAckTimeout = 30 * time.Second

// ProxySendBufferBytes is how much of an object the kernel may still hold for the receiver once the
// last byte is written: Linux's default maximum send buffer (net.ipv4.tcp_wmem).
const ProxySendBufferBytes = 4 << 20

// drainsSendBuffer reports whether a receiver reading at the minimum rate empties a full send
// buffer within AckTimeout, and the smallest AckTimeout that lets it. A shorter one leaves whole
// deliveries unrecorded, so a false report of such a Verifier is not ruled false.
func (c ProxyConfig) drainsSendBuffer() (bool, time.Duration) {
	rate := time.Duration(c.MinBytesPerSecond)
	need := (ProxySendBufferBytes*time.Second + rate - 1) / rate
	return c.AckTimeout >= need, need
}

type proxyConnKey struct{}

// ProxyConnContext must be the http.Server's ConnContext of the proxy
// listener: the handler reads the connection's acknowledged bytes.
func ProxyConnContext(ctx context.Context, c net.Conn) context.Context {
	return context.WithValue(ctx, proxyConnKey{}, c)
}

type proxyGrant struct {
	taskID   []byte
	verifier string
	dc       *DC
	key      string
	version  string
	size     uint64
	bundle   []byte
	expires  time.Time
	// issuedHeight is the chain height the address was issued at.
	issuedHeight uint64
}

func (g proxyGrant) owner() string { return hex.EncodeToString(g.taskID) + "|" + g.verifier }

type downloadProxy struct {
	svc        *Service
	base       string
	slice      uint64
	slots      chan struct{}
	ackTimeout time.Duration
	minRate    int
	writeBase  time.Duration

	mu     sync.Mutex
	grants map[string]proxyGrant
	// active counts the streams in flight per (task, Verifier).
	active map[string]int
}

// EnableDownloadProxy makes GetAuditDownloadURL return addresses of this Task
// Builder's proxy and returns the proxy's HTTP handler (serve it on the
// listener PublicBaseURL leads to). Call before serving requests.
func (s *Service) EnableDownloadProxy(cfg ProxyConfig) (http.Handler, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
	if !strings.HasPrefix(base, "https://") && !strings.HasPrefix(base, "http://") {
		return nil, fmt.Errorf("download proxy: public base URL %q must be http(s)", cfg.PublicBaseURL)
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = DefaultProxyMaxConcurrent
	}
	if cfg.SliceBytes <= 0 {
		cfg.SliceBytes = DefaultProxySliceBytes
	}
	if cfg.AckTimeout <= 0 {
		cfg.AckTimeout = DefaultProxyAckTimeout
	}
	if cfg.MinBytesPerSecond <= 0 {
		cfg.MinBytesPerSecond = DefaultProxyMinBytesPerSecond
	}
	if cfg.WriteBase <= 0 {
		cfg.WriteBase = DefaultProxyWriteBase
	}
	if ok, need := cfg.drainsSendBuffer(); !ok {
		s.log.Warn("download proxy: ack_timeout is too short for a receiver at min_bytes_per_second to empty a full send buffer; its whole deliveries may go unrecorded",
			"ack_timeout", cfg.AckTimeout, "min_bytes_per_second", cfg.MinBytesPerSecond, "send_buffer_bytes", ProxySendBufferBytes,
			"smallest_ack_timeout", need)
	}
	p := &downloadProxy{svc: s, base: base, slice: uint64(cfg.SliceBytes), slots: make(chan struct{}, cfg.MaxConcurrent),
		grants: map[string]proxyGrant{}, active: map[string]int{}, ackTimeout: cfg.AckTimeout,
		minRate: cfg.MinBytesPerSecond, writeBase: cfg.WriteBase}
	s.mu.Lock()
	s.proxy = p
	s.mu.Unlock()
	return p, nil
}

// sliceDeadline is the time one slice of n bytes may take to write.
func (p *downloadProxy) sliceDeadline(n int) time.Duration {
	return p.writeBase + time.Duration(n)*time.Second/time.Duration(p.minRate)
}

// issue stores a one-time grant and returns its address.
func (p *downloadProxy) issue(g proxyGrant) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw)
	now := p.svc.cfg.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	unused := 0
	for k, old := range p.grants {
		switch {
		case now.After(old.expires):
			delete(p.grants, k)
		case old.owner() == g.owner():
			unused++
		}
	}
	if unused >= MaxUnusedGrantsPerVerifier {
		return "", ErrVerifierQuota
	}
	if len(p.grants) >= maxProxyGrants {
		for k, old := range p.grants {
			if now.After(old.expires) {
				delete(p.grants, k)
			}
		}
		if len(p.grants) >= maxProxyGrants {
			return "", errors.New("too many download grants outstanding")
		}
	}
	p.grants[token] = g
	return p.base + ProxyPath + token, nil
}

// take removes and returns a grant (one use).
func (p *downloadProxy) take(token string) (proxyGrant, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	g, ok := p.grants[token]
	delete(p.grants, token)
	if ok && p.svc.cfg.Now().After(g.expires) {
		return proxyGrant{}, false
	}
	return g, ok
}

func (p *downloadProxy) fault(g proxyGrant, why string) { p.observe(g, ServeFault, why) }

func (p *downloadProxy) observe(g proxyGrant, outcome ServeOutcome, why string) {
	if o := p.svc.serveObserver(); o != nil {
		o.ObserveServe(g.taskID, g.verifier, p.svc.height(context.Background()), outcome, why)
	}
}

// deliveryHeight is the height a delivery is recorded at: a fresh reading,
// never below the issue height; 0 (unknown: no proof of anything) when the
// chain cannot be read now (round-02 N3).
func (p *downloadProxy) deliveryHeight(g proxyGrant) uint64 {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	h, err := p.svc.chain.LatestHeight(ctx)
	if err != nil || h == 0 {
		return 0
	}
	return max(h, g.issuedHeight)
}

// ServeHTTP streams one granted object. A storage failure is this Task
// Builder's fault (observed as such); a write that fails is the receiver's
// connection and is not, but neither counts as a delivery.
func (p *downloadProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := strings.TrimPrefix(r.URL.Path, ProxyPath)
	if len(token) != 64 || !strings.HasPrefix(r.URL.Path, ProxyPath) {
		http.NotFound(w, r)
		return
	}
	if _, err := hex.DecodeString(token); err != nil {
		http.NotFound(w, r)
		return
	}
	g, ok := p.take(token)
	if !ok {
		http.Error(w, "unknown, used or expired download address; ask GetAuditDownloadURL again", http.StatusNotFound)
		return
	}
	// round-02 N1: one Verifier holds at most MaxStreamsPerVerifier streams
	// of a task; more is its own refusal.
	owner := g.owner()
	p.mu.Lock()
	if p.active[owner] >= MaxStreamsPerVerifier {
		p.mu.Unlock()
		p.observe(g, ServeOverQuota, "the Verifier already holds its streams of this task")
		w.Header().Set("Retry-After", "2")
		http.Error(w, "this Verifier already holds its streams of this task", http.StatusTooManyRequests)
		return
	}
	p.active[owner]++
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		if p.active[owner]--; p.active[owner] <= 0 {
			delete(p.active, owner)
		}
		p.mu.Unlock()
	}()
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		p.fault(g, "download proxy busy")
		w.Header().Set("Retry-After", "2")
		http.Error(w, "download proxy busy; ask GetAuditDownloadURL again", http.StatusServiceUnavailable)
		return
	}
	weight, err := p.svc.budget.acquire(r.Context(), int64(min(p.slice, max(g.size, 1))))
	if err != nil {
		return // the receiver went away while waiting
	}
	defer p.svc.budget.release(weight)
	ctx := r.Context()
	first, err := g.dc.S3.GetVersionSlice(ctx, g.key, g.version, 0, min(p.slice, g.size))
	if err != nil {
		if ctx.Err() == nil {
			p.fault(g, "download proxy storage read: "+err.Error())
		}
		http.Error(w, "storage read failed", http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.FormatUint(g.size, 10))
	w.WriteHeader(http.StatusOK)
	rc := http.NewResponseController(w)
	sum := sha256.New()
	sent := uint64(0)
	chunk := first
	for {
		sum.Write(chunk)
		// round-02 N1: a minimum rate per slice; a slower receiver is cut.
		_ = rc.SetWriteDeadline(time.Now().Add(p.sliceDeadline(len(chunk))))
		if _, err := w.Write(chunk); err != nil {
			p.svc.log.Info("download proxy: the receiver stopped reading", "task", hex.EncodeToString(g.taskID),
				"verifier", g.verifier, "sent", sent, "size", g.size, "slice_bytes", len(chunk),
				"slice_deadline", p.sliceDeadline(len(chunk)), "error", err)
			return
		}
		sent += uint64(len(chunk))
		if sent >= g.size {
			break
		}
		chunk, err = g.dc.S3.GetVersionSlice(ctx, g.key, g.version, sent, min(p.slice, g.size-sent))
		if err != nil {
			if ctx.Err() == nil {
				p.fault(g, "download proxy storage read: "+err.Error())
			}
			p.svc.log.Warn("download proxy: storage read failed mid-stream", "task", hex.EncodeToString(g.taskID),
				"verifier", g.verifier, "sent", sent, "size", g.size, "error", err)
			return // the short body tells the receiver
		}
	}
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	_ = rc.SetWriteDeadline(time.Time{})
	// round-02 N4: only the locked bundle's bytes are a delivery.
	if !bytes.Equal(sum.Sum(nil), g.bundle) {
		p.fault(g, "download proxy: the bytes read from storage do not hash to the locked bundle")
		p.svc.log.Error("download proxy: the bytes read from storage do not hash to the locked bundle; no delivery recorded",
			"task", hex.EncodeToString(g.taskID), "verifier", g.verifier)
		return
	}
	conn, _ := ctx.Value(proxyConnKey{}).(net.Conn)
	if !waitAcked(ctx, conn, p.ackTimeout) {
		p.svc.log.Info("download proxy: the receiver did not acknowledge the whole object; no delivery recorded",
			"task", hex.EncodeToString(g.taskID), "verifier", g.verifier, "size", g.size)
		return
	}
	if o := p.svc.serveObserver(); o != nil {
		o.ObserveDelivered(g.taskID, g.verifier, p.deliveryHeight(g), g.bundle, g.size)
	}
}
