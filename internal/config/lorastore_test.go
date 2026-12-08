package config

import (
	"os"
	"path/filepath"
	"testing"
)

// diffusion.lora_store: disabled in the example, relative paths resolved against the config file,
// the token read from its file.
func TestLoraStoreConfig(t *testing.T) {
	cfg, err := LoadFile(filepath.Join("..", "..", "nexus.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Diffusion.LoraStore.Dir != "" || cfg.Diffusion.LoraStore.Validate() != nil {
		t.Fatalf("example lora store = %+v", cfg.Diffusion.LoraStore)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "nexus.yaml")
	body := "diffusion:\n  lora_store:\n    dir: ./loras\n    upload_token_file: ./lora.token\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ls := cfg.Diffusion.LoraStore
	if ls.Dir != filepath.Join(dir, "loras") || ls.UploadTokenFile != filepath.Join(dir, "lora.token") {
		t.Fatalf("lora store paths = %+v", ls)
	}
	if _, err := ls.UploadToken(); err == nil {
		t.Fatal("missing token file must fail")
	}
	if err := os.WriteFile(ls.UploadTokenFile, []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ls.UploadToken(); err == nil {
		t.Fatal("empty token file must fail")
	}
	if err := os.WriteFile(ls.UploadTokenFile, []byte("tok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tok, err := ls.UploadToken(); err != nil || tok != "tok" {
		t.Fatalf("token = %q, %v", tok, err)
	}
	if (LoraStoreConfig{UploadTokenFile: "x"}).Validate() == nil {
		t.Fatal("a token file without a dir must fail")
	}
	if (LoraStoreConfig{MaxConcurrentDownloads: 4, ReservedDownloads: 5}).Validate() == nil {
		t.Fatal("more reserved download slots than slots must fail")
	}
	if (LoraStoreConfig{MinDownloadBytesPerSecond: -1}).Validate() == nil {
		t.Fatal("a negative download rate must fail")
	}
	if err := (LoraStoreConfig{ReservedDownloads: -1}).Validate(); err != nil {
		t.Fatalf("reserved_downloads -1 (none): %v", err)
	}
}
