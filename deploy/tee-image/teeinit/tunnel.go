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
	Listen string   `json:"listen"`
	ALPN   []string `json:"alpn"`
	// Remote is one node. Several nodes are several tunnels, listed in the nexus configuration as
	// chain.backups: nexus compares block heights before it switches, a tunnel cannot.
	Remote remote `json:"remote"`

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
		if _, _, err := net.SplitHostPort(t.Remote.Addr); err != nil {
			return nil, fmt.Errorf("network.json: remote %q: %w", t.Remote.Addr, err)
		}
		if pin, err := hex.DecodeString(t.Remote.SPKISHA256); err != nil || len(pin) != sha256.Size {
			return nil, fmt.Errorf("network.json: remote %s needs a 32-byte hex spki_sha256", t.Remote.Addr)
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
	up, err := dialPinned(t.Remote, t.ALPN)
	if err != nil {
		// nexus retries at once and forever; say it once a minute.
		n, now, last := t.failures.Add(1), time.Now().Unix(), t.reported.Load()
		if now-last >= 60 && t.reported.CompareAndSwap(last, now) {
			logf("chain connection %s to %s: %v (failures so far: %d)", t.Listen, t.Remote.Addr, err, n)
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
