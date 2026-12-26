package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	"github.com/TrueOpen/nexus/internal/auditmat"
	"github.com/TrueOpen/nexus/internal/builderreg"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/ingresstls"
	"github.com/TrueOpen/nexus/internal/signer"
)

// TestMeasuredImageConfigurationsStartOnAV1Chain starts a Builder with the configuration of every
// measured image (deploy/tee-image/networks) with "the chain runs V1" and "the chain has a
// transaction index" fixed to yes; how nexus reads them is not tested here. A measured configuration
// cannot be repaired on the machine, so a V1 requirement that one of them misses must fail here.
// What only the VM has is replaced: chain addresses, directories, keys and the attestation.
func TestMeasuredImageConfigurationsStartOnAV1Chain(t *testing.T) {
	withV1Chain(t, true, nil, true)
	for _, p := range []string{"AUDIT_S3_ADMIN", "AUDIT_S3_UPLOADER", "AUDIT_S3_DOWNLOADER"} {
		t.Setenv(p+"_ACCESS_KEY", "a") // the names deploy/tee-image/teeinit sets
		t.Setenv(p+"_SECRET_KEY", "s")
	}
	templates, err := filepath.Glob("../../deploy/tee-image/networks/*/nexus.yaml.tmpl")
	if err != nil || len(templates) == 0 {
		t.Fatalf("%v, %v", templates, err)
	}
	for _, path := range templates {
		name := filepath.Base(filepath.Dir(path))
		t.Run(name, func(t *testing.T) {
			if err := startMeasuredConfiguration(t, path, func(*config.Config) {}); err != nil {
				t.Fatal(err)
			}
		})
		// Each of these is needed: without it the start is refused. This also proves that the
		// V1 requirements are in force in this test.
		for what, drop := range map[string]func(*config.Config){
			"audit material": func(c *config.Config) { c.AuditMaterial.Enabled = false },
			"heartbeat":      func(c *config.Config) { c.AuditMaterial.HeartbeatEnabled = false },
			"events":         func(c *config.Config) { c.V1.Events.Enabled = false },
			"receipts":       func(c *config.Config) { c.V1.Receipts.Enabled = false },
			"comet_rpc":      func(c *config.Config) { c.Chain.CometRPC = "" },
			"storage":        func(c *config.Config) { c.AuditMaterial.DataCenters = nil },
		} {
			t.Run(name+" without "+what, func(t *testing.T) {
				if err := startMeasuredConfiguration(t, path, drop); err == nil {
					t.Fatal("started")
				}
			})
		}
	}
}

func startMeasuredConfiguration(t *testing.T, path string, change func(*config.Config)) error {
	t.Helper()
	application, err := newMeasuredApplication(t, path, change)
	if err != nil {
		return err
	}
	if err := application.Start(context.Background()); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return application.Stop(ctx)
}

func newMeasuredApplication(t *testing.T, path string, change func(*config.Config)) (*App, error) {
	t.Helper()
	root := t.TempDir()
	operator, _, _ := writeKeystoreForSigner(t, root, "operator", 0x41, "op-pass-123456")
	service, serviceKeystore, servicePassword := writeKeystoreForSigner(t, root, "service", 0x42, "svc-pass-123456")

	tmpl, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rendered := strings.NewReplacer("@BUILDER_ADDRESS@", operator.Address(), "@PUBLIC_ENDPOINT@", "https://builder.example:8080",
		"@AUDIT_ENDPOINT@", "https://s3.example.org", "@AUDIT_REGION@", "eu-central-1", "@AUDIT_BUCKET@", "audit-1").Replace(string(tmpl))
	file := filepath.Join(root, "nexus.yaml")
	if err := os.WriteFile(file, []byte(rendered), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFile(file)
	if err != nil {
		t.Fatal(err)
	}

	// As the image runs it, before anything is replaced.
	if err := cfg.ValidateTEE(); err != nil {
		t.Fatal(err)
	}
	if !cfg.TEE.Enabled || !strings.HasPrefix(cfg.AuditMaterial.KeyDir, "/mnt/trueopen-ramfs/") {
		t.Fatalf("tee.enabled %v, audit_material.key_dir %q", cfg.TEE.Enabled, cfg.AuditMaterial.KeyDir)
	}
	if cfg.V1.OpsForce.Enabled || cfg.V1.Material.DownloadProxy.Enabled() {
		t.Fatal("ops_force and the download proxy cannot work in the image")
	}

	vrf := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x43}, ed25519.SeedSize))
	vrfArmor, err := signer.EncryptEd25519KeystoreArmor(vrf, []byte("vrf-pass-123456"))
	if err != nil {
		t.Fatal(err)
	}
	vrfKeystore, vrfPassword := filepath.Join(root, "vrf.keystore"), filepath.Join(root, "vrf.pass")
	for name, body := range map[string][]byte{vrfKeystore: vrfArmor, vrfPassword: []byte("vrf-pass-123456\n")} {
		if err := os.WriteFile(name, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg.DataDir = filepath.Join(root, "data")
	cfg.TEE.Enabled = false
	cfg.Identity.ServiceKeystoreFile, cfg.Identity.ServiceKeystorePasswordFile = serviceKeystore, servicePassword
	cfg.Identity.VRFKeyFiles, cfg.Identity.VRFKeyPasswordFile = []string{vrfKeystore}, vrfPassword
	cfg.AuditMaterial.KeyDir, cfg.AuditMaterial.KeyDirAllowNonRAMFS = filepath.Join(root, "audit-keys"), true
	cfg.Ingress.ListenAddr = "127.0.0.1:0"

	tlsMaterial, err := ingresstls.LoadOrCreate(cfg.Ingress.TLS, cfg.DataDir, []string{"builder.example"})
	if err != nil {
		t.Fatal(err)
	}
	endpoints, err := builderreg.ServiceEndpoints(cfg.Identity, tlsMaterial.PubKeyHash)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := &hubv1.ServiceDescriptorV1{}
	for _, ep := range endpoints {
		hash, err := hex.DecodeString(ep.TLSPubKeyHash)
		if err != nil {
			t.Fatal(err)
		}
		descriptor.Endpoints = append(descriptor.Endpoints, &hubv1.ServiceEndpointV1{EndpointKind: ep.Kind, Uri: ep.URI,
			ProtocolVersion: ep.ProtocolVersion, TlsPubkeyHash: hash})
	}
	node := &fakeAppV1Node{chainID: cfg.Chain.ChainID, builderAddr: operator.Address(), servicePubKey: service.PubKeyCompressed(),
		vrfPubKey: vrf.Public().(ed25519.PublicKey), descriptor: descriptor}
	cfg.Chain.GRPCAddr, cfg.Chain.CometRPC = startFakeAppV1Chain(t, node)
	for i := range cfg.Chain.Backups {
		cfg.Chain.Backups[i].GRPCAddr, cfg.Chain.Backups[i].CometRPC = startFakeAppV1Chain(t, node)
	}
	change(&cfg)

	return New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// A storage that refuses a key stops the start before the gateway listens, so no order can come in
// whose material nobody could store or read.
func TestAMeasuredImageDoesNotStartWithRefusedStorageKeys(t *testing.T) {
	withV1Chain(t, true, nil, true)
	for _, p := range []string{"AUDIT_S3_ADMIN", "AUDIT_S3_UPLOADER", "AUDIT_S3_DOWNLOADER"} {
		t.Setenv(p+"_ACCESS_KEY", "a")
		t.Setenv(p+"_SECRET_KEY", "s")
	}
	reserved, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ingressAddr := reserved.Addr().String()
	_ = reserved.Close()
	var asked, open atomic.Bool
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Store(true)
		if conn, err := net.DialTimeout("tcp", ingressAddr, time.Second); err == nil {
			_ = conn.Close()
			open.Store(true)
		}
		w.WriteHeader(http.StatusForbidden)
	}))
	defer storage.Close()
	err = startMeasuredConfiguration(t, "../../deploy/tee-image/networks/example/nexus.yaml.tmpl", func(c *config.Config) {
		c.Ingress.ListenAddr = ingressAddr
		for i := range c.AuditMaterial.DataCenters {
			c.AuditMaterial.DataCenters[i].Endpoint = storage.URL
		}
	})
	if err == nil || !strings.Contains(err.Error(), "refuses its admin key") {
		t.Fatalf("start: %v", err)
	}
	if !asked.Load() || open.Load() {
		t.Fatalf("storage asked %v, ingress open at that time %v", asked.Load(), open.Load())
	}
}

// The same refusal found after the start, because the storage was down then, ends the process too: a
// gateway that went on taking orders would keep the chain from pausing the Workers' upload windows.
func TestAMeasuredImageExitsWhenAReturningStorageRefusesItsKeys(t *testing.T) {
	withV1Chain(t, true, nil, true)
	for _, p := range []string{"AUDIT_S3_ADMIN", "AUDIT_S3_UPLOADER", "AUDIT_S3_DOWNLOADER"} {
		t.Setenv(p+"_ACCESS_KEY", "a")
		t.Setenv(p+"_SECRET_KEY", "s")
	}
	var status atomic.Int64
	status.Store(http.StatusServiceUnavailable)
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(int(status.Load())) }))
	defer storage.Close()
	application, err := newMeasuredApplication(t, "../../deploy/tee-image/networks/example/nexus.yaml.tmpl", func(c *config.Config) {
		for i := range c.AuditMaterial.DataCenters {
			c.AuditMaterial.DataCenters[i].Endpoint = storage.URL
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := application.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = application.Stop(ctx)
	}()
	fatal := application.Fatal()
	select {
	case err := <-fatal:
		t.Fatalf("exits while the storage is only down: %v", err)
	case <-time.After(4 * time.Second):
	}
	status.Store(http.StatusForbidden)
	select {
	case err := <-fatal:
		if !errors.Is(err, auditmat.ErrStorageKeysRefused) {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("goes on running with refused keys")
	}
}
