package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/auditmat"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/v1events"
	"github.com/TrueOpen/nexus/internal/v1material"
)

// Package B startup: no material plane, nothing to wire; the plane without
// the event bus is refused on a V1 chain (reports would never be ruled on)
// and only warned about before V1; with the bus the recheck trigger, the
// panel events and the serve ledger are wired and one module starts.
func TestV1MaterialRegistration(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	newBus := func() *v1events.Bus {
		bus, err := v1events.New(log, kv.NewMemStore(), v1events.Config{RPCURL: "http://127.0.0.1:1", ChainID: "c"})
		if err != nil {
			t.Fatal(err)
		}
		return bus
	}
	st, err := auditmat.OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	chain := &c4Chain{}
	plane := &c4Material{svc: auditmat.New(auditmat.Config{ChainID: "c", BuilderOperator: "trueopen1me"}, chain, nil, nil, nil, nil, st, nil, nil, log),
		chain: chain, tx: &c4Tx{}, panel: auditmat.NewEventPanel(chain, 0, nil)}
	for _, tc := range []struct {
		name     string
		chainV1  bool
		material *c4Material
		events   bool
		proxy    string // "", "http", "tls", "tls-missing"
		want     string
		modules  int
	}{
		{"no material plane", true, nil, true, "", "", 0},
		{"V1 chain without the event bus", true, plane, false, "", "needs v1.events.enabled", 0},
		{"pre-V1 chain without the event bus", false, plane, false, "", "", 1},
		{"wired", true, plane, true, "", "", 1},
		{"wired with a plain-http download proxy (development)", true, plane, true, "http", "", 3},
		{"wired with the download proxy on nexus' own TLS", true, plane, true, "tls", "", 2},
		{"the proxy refuses to start without its certificate", true, plane, true, "tls-missing", "TLS certificate", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withV1Chain(t, tc.chainV1, nil, true)
			cfg := &config.Config{}
			switch tc.proxy {
			case "http":
				cfg.V1.Material.DownloadProxy = config.V1DownloadProxyConfig{Listen: "127.0.0.1:0", PublicBaseURL: "http://127.0.0.1:1", AllowInsecureHTTP: true}
			case "tls":
				certFile, keyFile := writeTestCert(t)
				cfg.V1.Material.DownloadProxy = config.V1DownloadProxyConfig{Listen: "127.0.0.1:0", PublicBaseURL: "https://material.example",
					TLSCertFile: certFile, TLSKeyFile: keyFile}
			case "tls-missing":
				cfg.V1.Material.DownloadProxy = config.V1DownloadProxyConfig{Listen: "127.0.0.1:0", PublicBaseURL: "https://material.example",
					TLSCertFile: filepath.Join(t.TempDir(), "none.pem"), TLSKeyFile: filepath.Join(t.TempDir(), "none.key")}
			}
			w := &v1Wiring{log: log, cfg: cfg, store: kv.NewMemStore(), selfAddr: "trueopen1me", material: tc.material}
			if tc.events {
				w.events = newBus()
			}
			err := registerV1Material(w)
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
			if len(w.modules) != tc.modules {
				t.Fatalf("%d modules, want %d", len(w.modules), tc.modules)
			}
			if tc.events && tc.modules > 0 && !w.events.HasHandlers() {
				t.Fatal("no handler registered")
			}
		})
	}
	_ = v1material.EventDataUnavailableReported
}

// round-01 L1: without the event bus, a chain that cannot be confirmed to be
// pre-V1 refuses the start.
func TestV1MaterialWithoutEventsRefusesAnUnconfirmedChain(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	prev := v1ChainCheck
	v1ChainCheck = func(config.ChainConfig) (bool, error) { return false, errors.New("unreachable") }
	t.Cleanup(func() { v1ChainCheck = prev })
	st, err := auditmat.OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	chain := &c4Chain{}
	w := &v1Wiring{log: log, cfg: &config.Config{}, store: kv.NewMemStore(), selfAddr: "trueopen1me",
		material: &c4Material{svc: auditmat.New(auditmat.Config{ChainID: "c"}, chain, nil, nil, nil, nil, st, nil, nil, log), chain: chain}}
	if err := registerV1Material(w); err == nil || !strings.Contains(err.Error(), "could not confirm") {
		t.Fatalf("err = %v", err)
	}
}

// writeTestCert writes a self-signed certificate and its key (PEM).
func writeTestCert(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "material.example"},
		DNSNames: []string{"material.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kd, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cf, kf := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	return cf, kf
}
