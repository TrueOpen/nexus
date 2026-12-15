package auditmat

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/TrueOpen/wire/auditmaterial"
)

func writeMounts(t *testing.T, lines string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "mounts")
	if err := os.WriteFile(path, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// H5: the key mirror refuses a directory that is not on ramfs.
func TestKeyStoreRequiresRAMFS(t *testing.T) {
	base := t.TempDir()
	real, _ := filepath.EvalSymlinks(base)
	dir := filepath.Join(real, "keys")
	disk := writeMounts(t, "/dev/sda1 / ext4 rw 0 0\ntmpfs "+real+" tmpfs rw 0 0\n")
	if _, err := OpenKeyStore(dir, true, disk); err == nil {
		t.Fatal("a tmpfs directory was accepted (tmpfs can be swapped out)")
	}
	ram := writeMounts(t, "/dev/sda1 / ext4 rw 0 0\nramfs "+real+" ramfs rw 0 0\n")
	ks, err := OpenKeyStore(dir, true, ram)
	if err != nil {
		t.Fatalf("ramfs refused: %v", err)
	}
	info, err := os.Stat(ks.Dir())
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("key directory mode %v %v", info.Mode().Perm(), err)
	}
	// A deeper non-ramfs mount inside the ramfs one wins.
	nested := writeMounts(t, "ramfs "+real+" ramfs rw 0 0\n/dev/sdb "+dir+" xfs rw 0 0\n")
	if _, err := OpenKeyStore(dir, true, nested); err == nil {
		t.Fatal("the longest mount point must decide")
	}
	// An escaped mount point (\040 = space) is decoded.
	spaced := filepath.Join(real, "a b")
	esc := writeMounts(t, "ramfs "+filepath.Join(real, `a\040b`)+" ramfs rw 0 0\n")
	if _, err := OpenKeyStore(spaced, true, esc); err != nil {
		t.Fatalf("escaped mount point: %v", err)
	}
}

func TestKeyStoreKeepsDestroysAndReloads(t *testing.T) {
	ks, err := OpenKeyStore(t.TempDir(), false, "")
	if err != nil {
		t.Fatal(err)
	}
	k, _ := auditmaterial.NewKey()
	if err := ks.Put("aa-bb", k); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(ks.Dir(), "aa-bb.key")
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 || info.Size() != 44 {
		t.Fatalf("key file %v %v", info, err)
	}
	// A leftover temporary file is destroyed at load.
	if err := os.WriteFile(filepath.Join(ks.Dir(), "cc-dd"+tmpMarker+"1"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	reopened, _ := OpenKeyStore(ks.Dir(), false, "")
	loaded, err := reopened.Load()
	if err != nil || len(loaded) != 1 || loaded["aa-bb"] != k {
		t.Fatalf("reload: %v %d", err, len(loaded))
	}
	entries, _ := os.ReadDir(ks.Dir())
	if len(entries) != 1 {
		t.Fatalf("%d files after load", len(entries))
	}
	// Destroy zeroes the file through an open handle, then unlinks it.
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := ks.Destroy("aa-bb"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("key file not unlinked")
	}
	buf := make([]byte, 44)
	if n, _ := f.ReadAt(buf, 0); n == 44 {
		for _, b := range buf {
			if b != 0 {
				t.Fatal("key bytes not zeroed before unlink")
			}
		}
	}
	if err := ks.Destroy("aa-bb"); err != nil {
		t.Fatal("destroying a missing key must be a no-op")
	}
	if err := ks.Put("../x", k); err == nil {
		t.Fatal("a path in a key id was accepted")
	}
}

// H5: a Nexus restart keeps the keys held before it.
func TestServiceReloadsKeysFromTheMirror(t *testing.T) {
	ks, err := OpenKeyStore(t.TempDir(), false, "")
	if err != nil {
		t.Fatal(err)
	}
	svc := New(Config{KeyMirror: ks}, &fakeChain{}, &fakeKeys{}, nil, nil, nil, nil, nil, nil, nil)
	k, _ := auditmaterial.NewKey()
	svc.holdKey(keyID("aa", "bb"), k)
	restarted := New(Config{KeyMirror: ks}, &fakeChain{}, &fakeKeys{}, nil, nil, nil, nil, nil, nil, nil)
	if got, ok := restarted.heldKey(keyID("aa", "bb")); !ok || got != k {
		t.Fatal("key lost across a restart")
	}
}
