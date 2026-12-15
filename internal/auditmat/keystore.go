package auditmat

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/TrueOpen/wire/auditmaterial"
)

// DefaultKeyDir is the ramfs directory of the per-object keys (C4 §1.2 第 2 条).
const DefaultKeyDir = "/mnt/trueopen-ramfs/nexus-keystore"

// KeyStore mirrors the per-object audit keys into a ramfs directory so that a
// Nexus restart does not lose them (C4 code audit H5): ramfs pages are never
// swapped out and vanish with the machine, so the keys never reach a
// persistent disk. The directory is 0700, every key file 0600; destroying a
// key overwrites it with zeros before unlinking it. Key bytes are never
// logged.
type KeyStore struct {
	mu  sync.Mutex
	dir string
}

// keyFileSuffix names a key file; temporary files carry tmpMarker.
const (
	keyFileSuffix = ".key"
	tmpMarker     = ".tmp-"
)

// OpenKeyStore opens (creating) dir. With requireRAMFS it refuses a directory
// that is not on a ramfs mount according to mountsFile (normally
// /proc/mounts); tests turn the check off.
func OpenKeyStore(dir string, requireRAMFS bool, mountsFile string) (*KeyStore, error) {
	if dir == "" {
		return nil, errors.New("auditmat: key store directory is empty")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return nil, fmt.Errorf("auditmat: key store: %w", err)
	}
	if err := os.Chmod(abs, 0o700); err != nil {
		return nil, fmt.Errorf("auditmat: key store: %w", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		return nil, fmt.Errorf("auditmat: key store %s must be a 0700 directory", abs)
	}
	if requireRAMFS {
		real, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, err
		}
		fstype, err := mountType(mountsFile, real)
		if err != nil {
			return nil, err
		}
		if fstype != "ramfs" {
			return nil, fmt.Errorf("auditmat: key store %s is on %q, not ramfs", real, fstype)
		}
		abs = real
	}
	return &KeyStore{dir: abs}, nil
}

// Dir is the store's directory.
func (k *KeyStore) Dir() string { return k.dir }

// mountType returns the file system type of the longest mount point in the
// mount table that contains path.
func mountType(mountsFile, path string) (string, error) {
	if mountsFile == "" {
		mountsFile = "/proc/mounts"
	}
	f, err := os.Open(mountsFile)
	if err != nil {
		return "", fmt.Errorf("auditmat: read mount table: %w", err)
	}
	defer f.Close()
	best, bestType := "", ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		point := unescapeMount(fields[1])
		if !within(path, point) || len(point) < len(best) {
			continue
		}
		best, bestType = point, fields[2]
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	if best == "" {
		return "", fmt.Errorf("auditmat: no mount contains %s", path)
	}
	return bestType, nil
}

func within(path, point string) bool {
	if point == "/" {
		return strings.HasPrefix(path, "/")
	}
	return path == point || strings.HasPrefix(path, point+"/")
}

// unescapeMount decodes the octal escapes (\040 etc.) of /proc/mounts.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+4 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func keyName(id string) (string, error) {
	if id == "" || strings.ContainsAny(id, `/\.`) {
		return "", fmt.Errorf("auditmat: bad key id %q", id)
	}
	return id + keyFileSuffix, nil
}

// Put stores the key of id (atomically replacing an older file).
func (k *KeyStore) Put(id string, key auditmaterial.Key) error {
	name, err := keyName(id)
	if err != nil {
		return err
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	tmp := filepath.Join(k.dir, id+tmpMarker+hex.EncodeToString(suffix))
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("auditmat: key file: %w", err)
	}
	raw := key.Bytes()
	_, werr := f.Write(raw)
	auditmaterial.ZeroBytes(raw)
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = destroyFile(tmp)
		return fmt.Errorf("auditmat: key file: %w", werr)
	}
	if err := os.Rename(tmp, filepath.Join(k.dir, name)); err != nil {
		_ = destroyFile(tmp)
		return fmt.Errorf("auditmat: key file: %w", err)
	}
	return nil
}

// Load returns every stored key by id; leftover temporary files are destroyed.
func (k *KeyStore) Load() (map[string]auditmaterial.Key, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	entries, err := os.ReadDir(k.dir)
	if err != nil {
		return nil, err
	}
	out := map[string]auditmaterial.Key{}
	for _, e := range entries {
		path := filepath.Join(k.dir, e.Name())
		if strings.Contains(e.Name(), tmpMarker) {
			_ = destroyFile(path)
			continue
		}
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), keyFileSuffix) {
			continue
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		key, err := auditmaterial.KeyFromBytes(raw)
		auditmaterial.ZeroBytes(raw)
		if err != nil {
			// A torn or foreign file holds no usable key.
			_ = destroyFile(path)
			continue
		}
		out[strings.TrimSuffix(e.Name(), keyFileSuffix)] = key
	}
	return out, nil
}

// Destroy overwrites the key file of id with zeros and unlinks it; a missing
// file is not an error.
func (k *KeyStore) Destroy(id string) error {
	name, err := keyName(id)
	if err != nil {
		return err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return destroyFile(filepath.Join(k.dir, name))
}

// Has reports whether a key file exists for id (tests).
func (k *KeyStore) Has(id string) bool {
	name, err := keyName(id)
	if err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(k.dir, name))
	return err == nil
}

func destroyFile(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info, err := f.Stat(); err == nil && info.Size() > 0 {
		_, _ = f.WriteAt(make([]byte, info.Size()), 0)
		_ = f.Sync()
	}
	_ = f.Close()
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
