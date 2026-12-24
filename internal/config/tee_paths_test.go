package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestValidateTEELogFileProtectedMountAndYAMLPathResolution(t *testing.T) {
	root := t.TempDir()
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	ramDir := filepath.Join(realRoot, "ramfs")
	hostDir := filepath.Join(realRoot, "host")
	_ = os.MkdirAll(ramDir, 0o700)
	_ = os.MkdirAll(hostDir, 0o700)

	mountsFile := filepath.Join(realRoot, "mounts")
	mountsBody := fmt.Sprintf(
		"/dev/sda1 / ext4 rw 0 0\n"+
			"ramfs %s ramfs rw 0 0\n"+
			"/dev/sda2 %s ext4 rw 0 0\n",
		ramDir, hostDir,
	)
	if err := os.WriteFile(mountsFile, []byte(mountsBody), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := hardenedTEEConfig()
	cfg.TEE.mountOpts = ProtectedMountOptions{MountsFile: mountsFile}

	cfg.Log.File = filepath.Join(hostDir, "nexus.log")
	if err := cfg.ValidateTEE(); err == nil || !strings.Contains(err.Error(), "log.file") {
		t.Fatalf("expected unprotected log.file rejection in ValidateTEE, got %v", err)
	}

	cfg.Log.File = filepath.Join(ramDir, "nexus.log")
	if err := cfg.ValidateTEE(); err != nil {
		t.Fatalf("protected ramfs log.file rejected: %v", err)
	}

	// Verify relative YAML path resolution for audit_material, v1.material.download_proxy, and tee.
	cfgDir := filepath.Join(realRoot, "etc")
	_ = os.MkdirAll(cfgDir, 0o700)
	yamlPath := filepath.Join(cfgDir, "nexus.yaml")
	yamlBody := `
audit_material:
  key_dir: ./ramfs-audit
  store_dir: ./c4-store
  runlog_path: ./c4-runlog.jsonl
v1:
  material:
    download_proxy:
      tls_cert_file: ./proxy/cert.pem
      tls_key_file: ./proxy/key.pem
tee:
  device_path: ./dev/sev-guest
  tsm_path: ./tsm/report
`
	if err := os.WriteFile(yamlPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadFile(yamlPath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if loaded.AuditMaterial.KeyDir != filepath.Join(cfgDir, "ramfs-audit") {
		t.Fatalf("AuditMaterial.KeyDir = %q, want %q", loaded.AuditMaterial.KeyDir, filepath.Join(cfgDir, "ramfs-audit"))
	}
	if loaded.AuditMaterial.StoreDir != filepath.Join(cfgDir, "c4-store") {
		t.Fatalf("AuditMaterial.StoreDir = %q", loaded.AuditMaterial.StoreDir)
	}
	if loaded.AuditMaterial.RunlogPath != filepath.Join(cfgDir, "c4-runlog.jsonl") {
		t.Fatalf("AuditMaterial.RunlogPath = %q", loaded.AuditMaterial.RunlogPath)
	}
	if loaded.V1.Material.DownloadProxy.TLSCertFile != filepath.Join(cfgDir, "proxy", "cert.pem") ||
		loaded.V1.Material.DownloadProxy.TLSKeyFile != filepath.Join(cfgDir, "proxy", "key.pem") {
		t.Fatalf("V1.Material.DownloadProxy TLS paths not resolved: %+v", loaded.V1.Material.DownloadProxy)
	}
}

func TestGitHubWorkflowActionsArePinnedToCommitSHA(t *testing.T) {
	wfDir := filepath.Join("..", "..", ".github", "workflows")
	entries, err := os.ReadDir(wfDir)
	if err != nil {
		t.Fatalf("read %s: %v", wfDir, err)
	}
	usesRe := regexp.MustCompile(`^\s*(?:-\s*)?uses:\s*([^\s#]+)`)
	shaRe := regexp.MustCompile(`^[^@]+@[0-9a-f]{40}$`)
	checked := 0
	for _, ent := range entries {
		if ent.IsDir() || (!strings.HasSuffix(ent.Name(), ".yml") && !strings.HasSuffix(ent.Name(), ".yaml")) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(wfDir, ent.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for lineNo, line := range strings.Split(string(raw), "\n") {
			m := usesRe.FindStringSubmatch(line)
			if len(m) != 2 {
				continue
			}
			ref := m[1]
			if strings.HasPrefix(ref, "./") {
				continue
			}
			checked++
			if !shaRe.MatchString(ref) {
				t.Fatalf("%s:%d uses unpinned action %q (must pin 40-char commit SHA)", ent.Name(), lineNo+1, ref)
			}
		}
	}
	if checked == 0 {
		t.Fatal("expected at least one pinned GitHub Action reference in .github/workflows")
	}
}
