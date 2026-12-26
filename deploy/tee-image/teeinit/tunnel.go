package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// A Builder believes its chain node: whoever chooses the node can show it a chain with invented
// Workers and have user prompts sent to them. The chain nodes are therefore part of the measured
// image, by address and TLS key. nexus talks to a loopback port, and teeinit carries the bytes over
// TLS to a node whose key matches.
type networkConfig struct {
	Tunnels []tunnel `json:"tunnels"`
}

type tunnel struct {
	Listen  string   `json:"listen"`
	ALPN    []string `json:"alpn"`
	Remotes []remote `json:"remotes"`

	current  atomic.Uint32 // index of the last remote that worked
	failures atomic.Uint64
	reported atomic.Int64 // when a failure was last logged, in Unix seconds
}

type remote struct {
	Addr       string `json:"addr"`
	SPKISHA256 string `json:"spki_sha256"`
}

func loadNetwork(raw []byte) (*networkConfig, error) {
	var cfg networkConfig
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("network.json: %w", err)
	}
	if len(cfg.Tunnels) == 0 {
		return nil, fmt.Errorf("network.json: no tunnels")
	}
	for i := range cfg.Tunnels {
		t := &cfg.Tunnels[i]
		host, _, err := net.SplitHostPort(t.Listen)
		if err != nil || host != "127.0.0.1" {
			return nil, fmt.Errorf("network.json: listen %q must be on 127.0.0.1", t.Listen)
		}
		if len(t.Remotes) == 0 {
			return nil, fmt.Errorf("network.json: tunnel %s has no remotes", t.Listen)
		}
		for _, r := range t.Remotes {
			if _, _, err := net.SplitHostPort(r.Addr); err != nil {
				return nil, fmt.Errorf("network.json: remote %q: %w", r.Addr, err)
			}
			if pin, err := hex.DecodeString(r.SPKISHA256); err != nil || len(pin) != sha256.Size {
				return nil, fmt.Errorf("network.json: remote %s needs a 32-byte hex spki_sha256", r.Addr)
			}
		}
	}
	return &cfg, nil
}

func startTunnels(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cfg, err := loadNetwork(raw)
	if err != nil {
		return err
	}
	for i := range cfg.Tunnels {
		t := &cfg.Tunnels[i]
		l, err := net.Listen("tcp", t.Listen)
		if err != nil {
			return err
		}
		go t.serve(l)
	}
	return nil
}

func (t *tunnel) serve(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go t.handle(c)
	}
}

func (t *tunnel) handle(local net.Conn) {
	defer local.Close()
	up, err := t.dial()
	if err != nil {
		// nexus retries at once and forever; say it once a minute.
		n, now, last := t.failures.Add(1), time.Now().Unix(), t.reported.Load()
		if now-last >= 60 && t.reported.CompareAndSwap(last, now) {
			logf("chain connection %s: %v (failures so far: %d)", t.Listen, err, n)
		}
		return
	}
	defer up.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, local); _ = up.CloseWrite(); done <- struct{}{} }()
	go func() { _, _ = io.Copy(local, up); done <- struct{}{} }()
	<-done
	// Give the other direction a moment to finish; HTTP/2 and WebSocket peers close both.
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

func (t *tunnel) dial() (*tls.Conn, error) {
	start := t.current.Load()
	var errs []string
	for i := range t.Remotes {
		idx := (int(start) + i) % len(t.Remotes)
		c, err := dialPinned(t.Remotes[idx], t.ALPN)
		if err == nil {
			t.current.Store(uint32(idx))
			return c, nil
		}
		errs = append(errs, fmt.Sprintf("%s: %v", t.Remotes[idx].Addr, err))
	}
	return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
}

// dialPinned accepts exactly the pinned key, whatever certificate carries it.
func dialPinned(r remote, alpn []string) (*tls.Conn, error) {
	host, _, _ := net.SplitHostPort(r.Addr)
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 15 * time.Second},
		Config: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			ServerName:         host,
			NextProtos:         slices.Clone(alpn),
			InsecureSkipVerify: true, // replaced by the key comparison below
			VerifyConnection: func(cs tls.ConnectionState) error {
				return checkPin(cs.PeerCertificates, r.SPKISHA256)
			},
		},
	}
	c, err := d.Dial("tcp", r.Addr)
	if err != nil {
		return nil, err
	}
	return c.(*tls.Conn), nil
}

func checkPin(certs []*x509.Certificate, want string) error {
	if len(certs) == 0 {
		return fmt.Errorf("no certificate")
	}
	got := sha256.Sum256(certs[0].RawSubjectPublicKeyInfo)
	if !strings.EqualFold(hex.EncodeToString(got[:]), want) {
		return fmt.Errorf("TLS key is not the one in the image")
	}
	return nil
}
