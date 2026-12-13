package app

import (
	"testing"

	"github.com/TrueOpen/nexus/internal/config"
)

// With both C4 switches at their defaults nothing of C4 is built: no module,
// so no goroutine, listener, chain read or transaction.
func TestC4ModulesAreOffByDefault(t *testing.T) {
	var cfg config.Config
	if cfg.AuditMaterial.Enabled || cfg.AuditMaterial.HeartbeatEnabled {
		t.Fatal("C4 switches must default to off")
	}
	mods, err := newC4Modules(c4Deps{cfg: &cfg})
	if err != nil || mods != nil {
		t.Fatalf("C4 modules built with the switches off: %v %v", mods, err)
	}
}

// Turning a switch on without the signed submitter and service key fails the
// start instead of running half a plane.
func TestC4ModulesRefuseMissingIdentity(t *testing.T) {
	cfg := config.Config{AuditMaterial: config.AuditMaterialConfig{HeartbeatEnabled: true}}
	if _, err := newC4Modules(c4Deps{cfg: &cfg}); err == nil {
		t.Fatal("heartbeat started without a Builder identity")
	}
}
