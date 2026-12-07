// Package lorastore is the content-addressed LoRA file store of wire
// docs/ANCHOR_DIFFUSION_LORA_V1.md section 5.1: canonical LoRA files keyed by their SHA-256, each
// with a meta record naming the registrations the uploader checked the file against.
//
// Several Builder processes on one host may share one directory. Every file is written to a
// temporary file in the directory and renamed into place, so a reader sees a whole file or none;
// the meta of one file is read, merged and replaced under an exclusive lock on <sha>.lock, so
// concurrent uploads of the same bytes with different registrations keep every registration.
// The file is renamed into place before its meta, so a meta implies its file.
package lorastore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// MaxFileBytes is the largest LoRA file the store accepts (section 5.1).
const MaxFileBytes = 402653184

var (
	// ErrNotFound: the store holds no file of that hash.
	ErrNotFound = errors.New("lora not found")
	// ErrBadHash: the name is not 64 lowercase hex digits, or the body does not hash to it.
	ErrBadHash = errors.New("lora sha256 mismatch")
	// ErrTooLarge: the body is above MaxFileBytes.
	ErrTooLarge = errors.New("lora file too large")
	// ErrBadRegistration: a checked registration is not 64 hex digits.
	ErrBadRegistration = errors.New("checked registration hash must be 64 hex digits")
)

// Meta is the record kept next to each file.
type Meta struct {
	SHA256  string   `json:"sha256"`
	Size    int64    `json:"size"`
	Checked []string `json:"checked"`
}

// Store is a LoRA store rooted at one directory.
type Store struct {
	dir string
}

// Open opens (creating it if needed) the store at dir.
func Open(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("lora store dir is empty")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create lora store dir: %w", err)
	}
	return &Store{dir: dir}, nil
}

// Dir is the store's directory.
func (s *Store) Dir() string { return s.dir }

// ValidName reports whether name is a store key: 64 lowercase hex digits.
func ValidName(name string) bool {
	if len(name) != 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// NormalizeRegistration returns a registration hash as 64 lowercase hex digits (an optional 0x is
// dropped), or ErrBadRegistration.
func NormalizeRegistration(h string) (string, error) {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimPrefix(h, "0x")
	if !ValidName(h) {
		return "", ErrBadRegistration
	}
	return h, nil
}

func (s *Store) filePath(sha string) string { return filepath.Join(s.dir, sha+".safetensors") }
func (s *Store) metaPath(sha string) string { return filepath.Join(s.dir, sha+".json") }
func (s *Store) lockPath(sha string) string { return filepath.Join(s.dir, sha+".lock") }

// Meta reads the meta record of sha, or ErrNotFound.
func (s *Store) Meta(sha string) (Meta, error) {
	if !ValidName(sha) {
		return Meta{}, ErrNotFound
	}
	return s.readMeta(sha)
}

func (s *Store) readMeta(sha string) (Meta, error) {
	b, err := os.ReadFile(s.metaPath(sha))
	if errors.Is(err, os.ErrNotExist) {
		return Meta{}, ErrNotFound
	}
	if err != nil {
		return Meta{}, err
	}
	var m Meta
	if err := json.Unmarshal(b, &m); err != nil {
		return Meta{}, fmt.Errorf("lora meta %s: %w", sha, err)
	}
	if m.SHA256 != sha {
		return Meta{}, fmt.Errorf("lora meta %s names %q", sha, m.SHA256)
	}
	if m.Checked == nil {
		m.Checked = []string{}
	}
	return m, nil
}

// OpenFile opens the stored file of sha (with its meta, which says it is complete), or ErrNotFound.
func (s *Store) OpenFile(sha string) (*os.File, Meta, error) {
	m, err := s.Meta(sha)
	if err != nil {
		return nil, Meta{}, err
	}
	f, err := os.Open(s.filePath(sha))
	if errors.Is(err, os.ErrNotExist) {
		return nil, Meta{}, ErrNotFound
	}
	if err != nil {
		return nil, Meta{}, err
	}
	return f, m, nil
}

// Put stores body under sha when its SHA-256 is sha and it is at most MaxFileBytes long, and adds
// checked (registration hashes, normalized) to the file's meta. Uploading bytes already held only
// merges the registrations.
func (s *Store) Put(sha string, body io.Reader, checked []string) (Meta, error) {
	if !ValidName(sha) {
		return Meta{}, ErrBadHash
	}
	regs := make([]string, 0, len(checked))
	for _, c := range checked {
		h, err := NormalizeRegistration(c)
		if err != nil {
			return Meta{}, err
		}
		regs = append(regs, h)
	}

	tmp, err := os.CreateTemp(s.dir, ".upload-"+sha[:16]+"-*")
	if err != nil {
		return Meta{}, err
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(body, MaxFileBytes+1))
	if err != nil {
		return Meta{}, fmt.Errorf("read lora body: %w", err)
	}
	if n > MaxFileBytes {
		return Meta{}, ErrTooLarge
	}
	if hex.EncodeToString(h.Sum(nil)) != sha {
		return Meta{}, ErrBadHash
	}
	if err := tmp.Sync(); err != nil {
		return Meta{}, err
	}
	if err := tmp.Close(); err != nil {
		return Meta{}, err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return Meta{}, err
	}

	unlock, err := lockFile(s.lockPath(sha))
	if err != nil {
		return Meta{}, err
	}
	defer unlock()
	// Same bytes as any file already there, so replacing it is harmless and repairs a missing one.
	if err := os.Rename(tmpName, s.filePath(sha)); err != nil {
		return Meta{}, err
	}
	renamed = true
	meta, err := s.readMeta(sha)
	if err != nil {
		// No meta yet, or an unreadable one: start a new one (the bytes were just verified).
		meta = Meta{SHA256: sha, Checked: []string{}}
	}
	meta.Size = n
	for _, r := range regs {
		if !slices.Contains(meta.Checked, r) {
			meta.Checked = append(meta.Checked, r)
		}
	}
	slices.Sort(meta.Checked)
	if err := s.writeMeta(meta); err != nil {
		return Meta{}, err
	}
	syncDir(s.dir)
	return meta, nil
}

func (s *Store) writeMeta(m Meta) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, ".meta-"+m.SHA256[:16]+"-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, s.metaPath(m.SHA256)); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
