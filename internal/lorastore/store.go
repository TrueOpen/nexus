// Package lorastore is the content-addressed LoRA file store of wire
// docs/ANCHOR_DIFFUSION_LORA_V1.md section 5.1: canonical LoRA files keyed by their SHA-256, each
// with a meta record naming the registrations the uploader checked the file against.
//
// Several Builder processes on one host may share one directory. Every file is written to a
// temporary file in the directory and renamed into place, so a reader sees a whole file or none;
// the meta of one file is read, merged and replaced under an exclusive lock on <sha>.lock, so
// concurrent uploads of the same bytes with different registrations keep every registration.
// The file is renamed into place before its meta, so a meta implies its file.
//
// The tasks naming a file are kept in a per-file index, refs/<sha>/, one empty entry per task
// (Ref): adding one is a create, dropping one a remove, and none is ever dropped before the
// collector found its task done. The meta's refs list of earlier versions is moved into the
// index by Open.
package lorastore

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// MaxFileBytes is the largest LoRA file the store accepts (section 5.1: 384 MiB).
const MaxFileBytes = 402653184

// MaxVoiceFileBytes and MaxAudioInFileBytes bound private voice and ASR audio-in blobs (32 MiB).
const (
	MaxVoiceFileBytes   = 32 << 20
	MaxAudioInFileBytes = 32 << 20
)

// MaxBytesForKind returns the maximum allowed plaintext byte size for kind.
func MaxBytesForKind(kind string) int64 {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case AssetKindVoice:
		return MaxVoiceFileBytes
	case AssetKindAudioIn:
		return MaxAudioInFileBytes
	default:
		return MaxFileBytes
	}
}

var (
	// ErrNotFound: the store holds no file of that hash.
	ErrNotFound = errors.New("lora not found")
	// ErrBadHash: the name is not 64 lowercase hex digits, or the body does not hash to it.
	ErrBadHash = errors.New("lora sha256 mismatch")
	// ErrTooLarge: the body is above MaxFileBytes.
	ErrTooLarge = errors.New("lora file too large")
	// ErrBadRegistration: a checked registration is not 64 hex digits.
	ErrBadRegistration = errors.New("checked registration hash must be 64 hex digits")
	// ErrKindConflict: a stored asset under sha already belongs to a different CAS kind.
	ErrKindConflict = errors.New("cas asset kind conflict for sha256")
)

// Asset kinds stored in the private content-addressed MediaCAS store.
const (
	AssetKindLoRA    = "lora"
	AssetKindVoice   = "voice"
	AssetKindAudioIn = "audio-in"
)

// IsSupportedCASKind reports whether kind is one of the canonical MediaCAS kinds ("voice", "lora", "audio-in").
func IsSupportedCASKind(kind string) bool {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case AssetKindLoRA, AssetKindVoice, AssetKindAudioIn:
		return true
	default:
		return false
	}
}

// EffectiveKind returns m.Kind, defaulting legacy "" records to AssetKindLoRA ("lora").
func EffectiveKind(m Meta) string {
	if m.Kind == "" {
		return AssetKindLoRA
	}
	return m.Kind
}

// Meta is the record kept next to each file.
type Meta struct {
	SHA256  string   `json:"sha256"`
	Size    int64    `json:"size"`
	Checked []string `json:"checked"`
	// Kind distinguishes MediaCAS kinds ("voice", "audio-in") from default LoRA files ("" / "lora").
	Kind string `json:"kind,omitempty"`
	// TVP1 is retained only for backwards JSON deserialization of historical meta files; new PUTs reject TVP1.
	TVP1           bool   `json:"tvp1,omitempty"`
	EnvelopeSHA256 string `json:"envelope_sha256,omitempty"`
	// Owner and Owners bind private MediaCAS assets to their authorized submitter(s) (NX-S3).
	Owner  string   `json:"owner,omitempty"`
	Owners []string `json:"owners,omitempty"`
	// VoiceChecked records that the voice prompt structure was verified at PUT time (NX-S2).
	VoiceChecked bool `json:"voice_checked,omitempty"`
	// AudioChunks and AudioDurationMs record validated ASR audio chunk count and duration at PUT time (NX-S2).
	AudioChunks     uint64 `json:"audio_chunks,omitempty"`
	AudioDurationMs uint64 `json:"audio_duration_ms,omitempty"`
	// EncryptedAtRest indicates that the on-disk blob is encrypted with a per-object random AES-256-GCM DEK.
	EncryptedAtRest bool `json:"encrypted_at_rest,omitempty"`
	// Uploader is who first uploaded the file (the uploader the API names), "" when unnamed; the
	// file counts against that uploader's quota until it is deleted.
	Uploader string `json:"uploader,omitempty"`
	// UploadedUnix is when the file was first stored.
	UploadedUnix int64 `json:"uploaded_unix,omitempty"`
	// Refs is the tasks list of earlier versions, moved into the per-file index (Store.Refs) by
	// Open; empty in a meta this version writes.
	Refs []Ref `json:"refs,omitempty"`
}

// ParseOwnerList splits comma-separated owner identifiers, validates that each non-empty token
// consists of printable non-whitespace ASCII (<= 128 bytes), and returns a case-insensitively
// deduplicated slice preserving first-seen casing.
func ParseOwnerList(values ...string) ([]string, error) {
	var out []string
	for _, rawVal := range values {
		for _, part := range strings.Split(rawVal, ",") {
			clean := strings.TrimSpace(part)
			if clean == "" {
				continue
			}
			if len(clean) > 128 || strings.ContainsFunc(clean, func(c rune) bool { return c < 0x21 || c > 0x7e }) {
				return nil, fmt.Errorf("owner identifier %q must be 1..128 printable non-whitespace ASCII characters", clean)
			}
			dup := false
			for _, existing := range out {
				if strings.EqualFold(existing, clean) {
					dup = true
					break
				}
			}
			if !dup {
				out = append(out, clean)
			}
		}
	}
	return out, nil
}

// NormalizedOwners returns the deduplicated list of explicit owners bound to m (merging legacy
// Owner and Owners fields).
func (m Meta) NormalizedOwners() []string {
	var out []string
	add := func(raw string) {
		for _, part := range strings.Split(raw, ",") {
			clean := strings.TrimSpace(part)
			if clean == "" {
				continue
			}
			for _, existing := range out {
				if strings.EqualFold(existing, clean) {
					return
				}
			}
			out = append(out, clean)
		}
	}
	add(m.Owner)
	for _, o := range m.Owners {
		add(o)
	}
	return out
}

// HasAnyOwner reports whether m is bound to one or more explicit owners.
func (m Meta) HasAnyOwner() bool {
	return len(m.NormalizedOwners()) > 0
}

// HasOwner reports whether candidate (case-insensitive, trimmed) is an authorized owner in m.
func (m Meta) HasOwner(candidate string) bool {
	c := strings.TrimSpace(candidate)
	if c == "" {
		return false
	}
	for _, o := range m.NormalizedOwners() {
		if strings.EqualFold(o, c) {
			return true
		}
	}
	return false
}

// PutOptions carries optional validated attributes and ownership bindings on a MediaCAS PUT.
type PutOptions struct {
	Checked         []string
	Uploader        string
	Owner           string
	Owners          []string
	Private         bool
	VoiceChecked    bool
	AudioChunks     uint64
	AudioDurationMs uint64
}

// Ref is one dispatched task that names the file.
type Ref struct {
	SessionID string `json:"session_id"`
	TaskID    string `json:"task_id"`
	Kind      string `json:"kind,omitempty"`
	AddedUnix int64  `json:"added_unix"`
}

// maxRefIDBytes bounds a ref's session and task id (a session id is 0x and 64 hex digits, a task
// id 64 hex digits), so an index entry name stays below 255 bytes.
const maxRefIDBytes = 90

// ErrBadRef: a ref's session or task id is empty or longer than maxRefIDBytes.
var ErrBadRef = errors.New("lora ref session and task ids must be 1 to 90 bytes")

// staleTempAge is how old an upload or meta temporary file must be before Open removes it: a
// Builder that crashed mid-upload leaves it behind, while another Builder sharing the directory
// may still be writing a younger one.
const staleTempAge = time.Hour

// Store is a LoRA / MediaCAS store rooted at one directory.
type Store struct {
	dir         string
	masterKeyMu sync.Mutex
	masterKey   [32]byte
	now         func() time.Time

	// usage caches what each uploader holds: one directory scan, kept up to date by this process's
	// uploads and deletions, and scanned again after usageRescan for those of other processes
	// sharing the directory.
	usageMu sync.Mutex
	usage   map[string]uploaderUsage
	usageAt time.Time
}

// PersistedMasterKeyFilename is the 0600 master-key file created inside the store root in
// non-production mode when no explicit master_key_hex / master_key_file / NEXUS_CAS_MASTER_KEY is
// configured, ensuring encrypted-at-rest CAS objects remain readable across Builder restarts (R3-NW-01).
const PersistedMasterKeyFilename = ".master.key"

func parseMasterKeyMaterial(raw []byte) ([32]byte, error) {
	var out [32]byte
	if len(raw) == 32 {
		copy(out[:], raw)
		if isZeroKey32(out) {
			return out, errors.New("cas master key must not be all zeros")
		}
		return out, nil
	}
	clean := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(string(raw)), "0x"), "0X")
	decoded, err := hex.DecodeString(clean)
	if err != nil || len(decoded) != 32 {
		return out, errors.New("cas master key must be 32 bytes or 64 hex characters")
	}
	copy(out[:], decoded)
	if isZeroKey32(out) {
		return out, errors.New("cas master key must not be all zeros")
	}
	return out, nil
}

func resolveInitialStoreMasterKey(dir string, configured []byte) ([32]byte, error) {
	var out [32]byte
	if len(configured) > 0 {
		if len(configured) != 32 {
			return out, fmt.Errorf("cas master key must be 32 bytes, got %d", len(configured))
		}
		copy(out[:], configured)
		if isZeroKey32(out) {
			return out, errors.New("cas master key must not be all zeros")
		}
		return out, nil
	}
	rawEnv := strings.TrimSpace(os.Getenv("NEXUS_CAS_MASTER_KEY"))
	if rawEnv == "" {
		rawEnv = strings.TrimSpace(os.Getenv("NEXUS_CAS_MASTER_KEY_HEX"))
	}
	if rawEnv != "" {
		mk, err := parseMasterKeyMaterial([]byte(rawEnv))
		if err != nil {
			return out, fmt.Errorf("NEXUS_CAS_MASTER_KEY: %w", err)
		}
		return mk, nil
	}
	keyPath := filepath.Join(dir, PersistedMasterKeyFilename)
	if existing, rErr := os.ReadFile(keyPath); rErr == nil {
		_ = os.Chmod(keyPath, 0o600)
		mk, pErr := parseMasterKeyMaterial(existing)
		if pErr != nil {
			return out, fmt.Errorf("read %s: %w", keyPath, pErr)
		}
		return mk, nil
	} else if !errors.Is(rErr, os.ErrNotExist) {
		return out, fmt.Errorf("read %s: %w", keyPath, rErr)
	}
	return out, nil
}

// ensureMasterKey returns s.masterKey when already loaded, or atomically loads/creates
// <dir>/.master.key (mode 0600) on first encrypted-at-rest object read or write so public-only
// LoRA directories stay free of dot-files while private CAS objects persist their master key
// across Builder restarts (R3-NW-01).
func (s *Store) ensureMasterKey() ([32]byte, error) {
	s.masterKeyMu.Lock()
	defer s.masterKeyMu.Unlock()
	if !isZeroKey32(s.masterKey) {
		return s.masterKey, nil
	}
	var out [32]byte
	lockPath := filepath.Join(s.dir, PersistedMasterKeyFilename+".lock")
	unlock, err := lockFile(lockPath)
	if err != nil {
		return out, fmt.Errorf("lock cas master key file: %w", err)
	}
	defer func() {
		unlock()
		_ = os.Remove(lockPath)
	}()

	keyPath := filepath.Join(s.dir, PersistedMasterKeyFilename)
	if existing, rErr := os.ReadFile(keyPath); rErr == nil {
		_ = os.Chmod(keyPath, 0o600)
		mk, pErr := parseMasterKeyMaterial(existing)
		if pErr != nil {
			return out, fmt.Errorf("read %s: %w", keyPath, pErr)
		}
		s.masterKey = mk
		return mk, nil
	} else if !errors.Is(rErr, os.ErrNotExist) {
		return out, fmt.Errorf("read %s: %w", keyPath, rErr)
	}

	if _, err := io.ReadFull(rand.Reader, out[:]); err != nil {
		return out, fmt.Errorf("generate cas master key: %w", err)
	}
	encoded := []byte(hex.EncodeToString(out[:]) + "\n")
	tmp, err := os.CreateTemp(s.dir, ".master-key-*")
	if err != nil {
		return out, fmt.Errorf("create temp cas master key: %w", err)
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		_ = tmp.Close()
		if !renamed {
			_ = os.Remove(tmpName)
		}
	}()
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return out, err
	}
	if _, err := tmp.Write(encoded); err != nil {
		return out, err
	}
	if err := tmp.Sync(); err != nil {
		return out, err
	}
	if err := tmp.Close(); err != nil {
		return out, err
	}
	if err := os.Rename(tmpName, keyPath); err != nil {
		return out, err
	}
	renamed = true
	syncDir(s.dir)
	s.masterKey = out
	return out, nil
}

type uploaderUsage struct {
	bytes int64
	files int
}

// usageRescan is how long the cached uploader usage is used before the directory is scanned again.
const usageRescan = 30 * time.Second

// Open opens (creating it if needed) the store at dir using NEXUS_CAS_MASTER_KEY when set, or an
// ephemeral in-memory 32-byte master key in dev/test.
func Open(dir string) (*Store, error) {
	return OpenWithMasterKey(dir, nil)
}

// OpenWithMasterKey opens the store at dir with an explicit 32-byte DEK-wrapping master key (or
// nil to fall back to NEXUS_CAS_MASTER_KEY / dev ephemeral in-memory master key), removes stale
// upload temp files, and purges unreadable pre-upgrade TVP1 records.
func OpenWithMasterKey(dir string, masterKey []byte) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("lora store dir is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create lora store dir: %w", err)
	}
	_ = os.Chmod(dir, 0o700)
	mk, err := resolveInitialStoreMasterKey(dir, masterKey)
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir, masterKey: mk, now: time.Now}
	s.removeStaleTemps()
	if err := s.purgeUnreadableObjects(); err != nil {
		return nil, fmt.Errorf("purge unreadable CAS objects: %w", err)
	}
	if err := s.migrateRefs(); err != nil {
		return nil, fmt.Errorf("move lora refs into the index: %w", err)
	}
	return s, nil
}

// validateStoredObjectUsable verifies that m is not a legacy TVP1 ciphertext record, that its data
// file exists on disk, and that when m.EncryptedAtRest is true its wrapped .dek unwraps cleanly
// under the store master key (rejecting wrong-master-key AEAD failures and legacy unwrapped
// dek_hex records, R3-NW-01 & R2-NW-07).
func (s *Store) validateStoredObjectUsable(m Meta) error {
	if m.TVP1 {
		return errors.New("legacy TVP1 ciphertext object is unsupported")
	}
	if _, err := os.Stat(s.filePath(m.SHA256)); err != nil {
		return fmt.Errorf("missing CAS data file: %w", err)
	}
	if m.EncryptedAtRest {
		mk, err := s.ensureMasterKey()
		if err != nil {
			return err
		}
		dekJSON, err := os.ReadFile(s.dekPath(m.SHA256))
		if err != nil {
			return fmt.Errorf("read at-rest DEK: %w", err)
		}
		if _, _, _, err := unwrapAtRestDEK(mk, EffectiveKind(m), m.SHA256, dekJSON); err != nil {
			return err
		}
	}
	return nil
}

// purgeUnreadableObjects scans all stored records on startup:
//   - Pre-upgrade legacy TVP1 ciphertext records and legacy unwrapped dek_hex records
//     (ErrUnwrappedDEK) can never be decrypted by any master key and are purged from disk.
//   - Encrypted objects whose wrapped .dek fails AEAD unwrap under the current master key (e.g.
//     after an operator master-key mismatch) log a structured warning and remain quarantined from
//     Meta / HasKind / List / pre-dispatch admission until the key is restored or an authenticated
//     PUT atomically replaces the object (R3-NW-01, R2-NW-07).
func (s *Store) purgeUnreadableObjects() error {
	metas, err := s.listRawMetas()
	if err != nil {
		return err
	}
	for _, m := range metas {
		uErr := s.validateStoredObjectUsable(m)
		if uErr == nil {
			continue
		}
		if err := s.withLock(m.SHA256, func() error {
			cur, rErr := s.readMeta(m.SHA256)
			if errors.Is(rErr, ErrNotFound) {
				return nil
			}
			if rErr != nil {
				return rErr
			}
			curErr := s.validateStoredObjectUsable(cur)
			if curErr == nil {
				return nil
			}
			if cur.TVP1 || errors.Is(curErr, ErrUnwrappedDEK) || errors.Is(curErr, os.ErrNotExist) {
				slog.Warn("lorastore: purging legacy or missing-file CAS object on startup",
					"sha256", cur.SHA256,
					"kind", EffectiveKind(cur),
					"tvp1", cur.TVP1,
					"encrypted_at_rest", cur.EncryptedAtRest,
					"err", curErr,
				)
				_ = os.Remove(s.metaPath(m.SHA256))
				_ = os.Remove(s.filePath(m.SHA256))
				_ = os.Remove(s.dekPath(m.SHA256))
				syncDir(s.dir)
				return nil
			}
			slog.Warn("lorastore: quarantining unreadable encrypted CAS object from admission",
				"sha256", cur.SHA256,
				"kind", EffectiveKind(cur),
				"encrypted_at_rest", cur.EncryptedAtRest,
				"err", curErr,
			)
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

// migrateRefs moves the refs list of every meta written by an earlier version into the index,
// each entry dated by its AddedUnix, and rewrites the meta without it.
func (s *Store) migrateRefs() error {
	metas, err := s.List()
	if err != nil {
		return err
	}
	for _, m := range metas {
		if len(m.Refs) == 0 {
			continue
		}
		if err := s.withLock(m.SHA256, func() error {
			cur, err := s.readMeta(m.SHA256)
			if err != nil || len(cur.Refs) == 0 {
				return err
			}
			for _, r := range cur.Refs {
				if err := s.addRefLocked(m.SHA256, r.SessionID, r.TaskID, time.Unix(r.AddedUnix, 0)); err != nil && !errors.Is(err, ErrBadRef) {
					return err
				}
			}
			cur.Refs = nil
			return s.writeMeta(cur)
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) withLock(sha string, f func() error) error {
	unlock, err := lockFile(s.lockPath(sha))
	if err != nil {
		return err
	}
	defer unlock()
	return f()
}

// removeStaleTemps deletes .upload-*, .meta-*, and .dek-* files older than staleTempAge.
func (s *Store) removeStaleTemps() {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !(strings.HasPrefix(name, ".upload-") || strings.HasPrefix(name, ".meta-") || strings.HasPrefix(name, ".dek-")) {
			continue
		}
		info, err := e.Info()
		if err != nil || s.now().Sub(info.ModTime()) < staleTempAge {
			continue
		}
		_ = os.Remove(filepath.Join(s.dir, name))
	}
}

func (s *Store) listRawMetas() ([]Meta, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []Meta
	for _, e := range entries {
		sha, ok := strings.CutSuffix(e.Name(), ".json")
		if e.IsDir() || !ok || !ValidName(sha) {
			continue
		}
		m, err := s.readMeta(sha)
		if err != nil {
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

// List returns the meta of every usable file the store holds, by hash. A meta that cannot be read
// or whose encrypted DEK cannot be unwrapped is skipped.
func (s *Store) List() ([]Meta, error) {
	raw, err := s.listRawMetas()
	if err != nil {
		return nil, err
	}
	out := make([]Meta, 0, len(raw))
	for _, m := range raw {
		if s.validateStoredObjectUsable(m) != nil {
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

func usageKey(kind, uploader string) string {
	normKind := strings.ToLower(strings.TrimSpace(kind))
	if normKind == "" {
		normKind = AssetKindLoRA
	}
	return normKind + "\x00" + uploader
}

func (s *Store) ensureUsageCacheLocked() error {
	if s.usage != nil && s.now().Sub(s.usageAt) < usageRescan {
		return nil
	}
	metas, err := s.List()
	if err != nil {
		return err
	}
	usage := map[string]uploaderUsage{}
	for _, m := range metas {
		k := usageKey(EffectiveKind(m), m.Uploader)
		u := usage[k]
		u.bytes += m.Size
		u.files++
		usage[k] = u
	}
	s.usage, s.usageAt = usage, s.now()
	return nil
}

// UploaderKindUsage returns the bytes and files the store holds for (kind, uploader).
func (s *Store) UploaderKindUsage(kind, uploader string) (bytes int64, files int, err error) {
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	if err := s.ensureUsageCacheLocked(); err != nil {
		return 0, 0, err
	}
	u := s.usage[usageKey(kind, uploader)]
	return u.bytes, u.files, nil
}

// UploaderUsage is the total bytes and files the store holds for an uploader across all kinds.
func (s *Store) UploaderUsage(uploader string) (bytes int64, files int, err error) {
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	if err := s.ensureUsageCacheLocked(); err != nil {
		return 0, 0, err
	}
	for _, k := range []string{AssetKindLoRA, AssetKindVoice, AssetKindAudioIn} {
		u := s.usage[usageKey(k, uploader)]
		bytes += u.bytes
		files += u.files
	}
	return bytes, files, nil
}

// noteKindUsage adds a file of size bytes (removes one, with a negative sign) to the cached usage of (kind, uploader).
func (s *Store) noteKindUsage(kind, uploader string, size int64, sign int) {
	s.usageMu.Lock()
	defer s.usageMu.Unlock()
	if s.usage == nil {
		return
	}
	key := usageKey(kind, uploader)
	u := s.usage[key]
	u.bytes += int64(sign) * size
	u.files += sign
	if u.files <= 0 {
		delete(s.usage, key)
		return
	}
	s.usage[key] = u
}

// BindTaskRef records that a dispatched task names an existing asset sha in the per-asset ref index.
func (s *Store) BindTaskRef(sha, sessionID, taskID string) error {
	return s.BindTaskRefKind(sha, "", sessionID, taskID)
}

// BindTaskRefKind records a kind-pinned task reference (such as "voice" for voice_prompt_sha256 or
// "audio-in" for audio_sha256) in refs/<sha>/. The asset MUST already exist in the store (else
// ErrNotFound, NX-S1) and match kind (else ErrKindConflict).
func (s *Store) BindTaskRefKind(sha, kind, sessionID, taskID string) error {
	if !ValidName(sha) {
		return ErrNotFound
	}
	normKind := strings.ToLower(strings.TrimSpace(kind))
	if normKind != "" && !IsSupportedCASKind(normKind) {
		return fmt.Errorf("unsupported cas kind %q", kind)
	}
	return s.withLock(sha, func() error {
		meta, err := s.readMeta(sha)
		if err != nil {
			return err
		}
		if s.validateStoredObjectUsable(meta) != nil {
			return ErrNotFound
		}
		if normKind != "" && EffectiveKind(meta) != normKind {
			return ErrKindConflict
		}
		return s.addRefKindLocked(sha, normKind, sessionID, taskID, s.now())
	})
}

// AddRef records that a dispatched task names the file: an entry in the file's ref index, made
// once per task. A file the store does not hold is ErrNotFound.
func (s *Store) AddRef(sha, sessionID, taskID string) error {
	if !ValidName(sha) {
		return ErrNotFound
	}
	return s.withLock(sha, func() error {
		meta, err := s.readMeta(sha)
		if err != nil {
			return err
		}
		if s.validateStoredObjectUsable(meta) != nil {
			return ErrNotFound
		}
		return s.addRefLocked(sha, sessionID, taskID, s.now())
	})
}

// addRefLocked creates the index entry of (sessionID, taskID) dated at, unless there is one.
// Caller holds the file's lock.
func (s *Store) addRefLocked(sha, sessionID, taskID string, at time.Time) error {
	return s.addRefKindLocked(sha, "", sessionID, taskID, at)
}

func (s *Store) addRefKindLocked(sha, kind, sessionID, taskID string, at time.Time) error {
	name, err := refNameWithKind(sessionID, taskID, kind)
	if err != nil {
		return err
	}
	dir := s.refsPath(sha)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_ = os.Chtimes(path, at, at)
	syncDir(dir)
	return nil
}

// refName is the index entry name of a ref: base64url of the session id, a dot, base64url of the
// task id.
func refName(sessionID, taskID string) (string, error) {
	return refNameWithKind(sessionID, taskID, "")
}

func refNameWithKind(sessionID, taskID, kind string) (string, error) {
	if sessionID == "" || taskID == "" || len(sessionID) > maxRefIDBytes || len(taskID) > maxRefIDBytes {
		return "", ErrBadRef
	}
	base := base64.RawURLEncoding.EncodeToString([]byte(sessionID)) + "." + base64.RawURLEncoding.EncodeToString([]byte(taskID))
	if kind == "" {
		return base, nil
	}
	normKind := strings.ToLower(strings.TrimSpace(kind))
	if !IsSupportedCASKind(normKind) {
		return "", ErrBadRef
	}
	return base + "." + base64.RawURLEncoding.EncodeToString([]byte(normKind)), nil
}

func parseRefName(name string) (Ref, bool) {
	parts := strings.Split(name, ".")
	if len(parts) != 2 && len(parts) != 3 {
		return Ref{}, false
	}
	session, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	task, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	if err1 != nil || err2 != nil || len(session) == 0 || len(task) == 0 {
		return Ref{}, false
	}
	var kind string
	if len(parts) == 3 {
		kindBytes, err3 := base64.RawURLEncoding.DecodeString(parts[2])
		normKind := strings.ToLower(strings.TrimSpace(string(kindBytes)))
		if err3 != nil || !IsSupportedCASKind(normKind) {
			return Ref{}, false
		}
		kind = normKind
	}
	return Ref{SessionID: string(session), TaskID: string(task), Kind: kind}, true
}

// Refs returns the tasks naming the file, oldest first (AddedUnix is when the ref was made). A file
// no task named has none. When the file's meta exists on disk, any kind-pinned ref bound for a
// different MediaCAS kind is excluded so cross-kind order references can never authorize access.
func (s *Store) Refs(sha string) ([]Ref, error) {
	if !ValidName(sha) {
		return nil, ErrNotFound
	}
	var effKind string
	if meta, mErr := s.readMeta(sha); mErr == nil {
		effKind = EffectiveKind(meta)
	}
	entries, err := os.ReadDir(s.refsPath(sha))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	byKey := make(map[string]Ref, len(entries))
	conflicted := make(map[string]bool)
	for _, e := range entries {
		r, ok := parseRefName(e.Name())
		if !ok || e.IsDir() {
			continue
		}
		key := r.SessionID + "\x00" + r.TaskID
		if effKind != "" && r.Kind != "" && r.Kind != effKind {
			conflicted[key] = true
			delete(byKey, key)
			continue
		}
		if conflicted[key] {
			continue
		}
		if info, err := e.Info(); err == nil {
			r.AddedUnix = info.ModTime().Unix()
		}
		if prev, exists := byKey[key]; exists {
			if prev.AddedUnix <= r.AddedUnix {
				if prev.Kind == "" && r.Kind != "" {
					prev.Kind = r.Kind
					byKey[key] = prev
				}
				continue
			}
			if r.Kind == "" && prev.Kind != "" {
				r.Kind = prev.Kind
			}
		}
		byKey[key] = r
	}
	refs := make([]Ref, 0, len(byKey))
	for _, r := range byKey {
		refs = append(refs, r)
	}
	slices.SortStableFunc(refs, func(a, b Ref) int {
		switch {
		case a.AddedUnix < b.AddedUnix:
			return -1
		case a.AddedUnix > b.AddedUnix:
			return 1
		}
		return strings.Compare(a.SessionID+"/"+a.TaskID, b.SessionID+"/"+b.TaskID)
	})
	return refs, nil
}

// RefCount is the number of tasks naming the file.
func (s *Store) RefCount(sha string) (int, error) {
	if !ValidName(sha) {
		return 0, ErrNotFound
	}
	var effKind string
	if meta, mErr := s.readMeta(sha); mErr == nil {
		effKind = EffectiveKind(meta)
	}
	f, err := os.Open(s.refsPath(sha))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	seen := make(map[string]struct{}, len(names))
	conflicted := make(map[string]struct{})
	for _, name := range names {
		r, ok := parseRefName(name)
		if !ok {
			continue
		}
		key := r.SessionID + "\x00" + r.TaskID
		if effKind != "" && r.Kind != "" && r.Kind != effKind {
			conflicted[key] = struct{}{}
			delete(seen, key)
			continue
		}
		if _, bad := conflicted[key]; bad {
			continue
		}
		seen[key] = struct{}{}
	}
	return len(seen), err
}

// PendingRefSHAs returns the SHA-256 keys that currently hold a refs/<sha>/ directory without a
// corresponding stored <sha>.json asset meta, allowing the garbage collector to prune expired
// pending refs of tasks that finalized or never uploaded their asset to this Builder.
func (s *Store) PendingRefSHAs() ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(s.dir, "refs"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if !e.IsDir() || !ValidName(e.Name()) {
			continue
		}
		if _, mErr := os.Stat(s.metaPath(e.Name())); errors.Is(mErr, os.ErrNotExist) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// DropRefs removes the refs of tasks for which done reports true and returns how many remain.
// done is asked without the file's lock (it may read the chain); a ref is only ever removed for
// its own task, and AddRef of a task done reported on is the same entry.
func (s *Store) DropRefs(sha string, done func(Ref) bool) (int, error) {
	if !ValidName(sha) {
		return 0, ErrNotFound
	}
	entries, err := os.ReadDir(s.refsPath(sha))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var effKind string
	if meta, mErr := s.readMeta(sha); mErr == nil {
		effKind = EffectiveKind(meta)
	}
	type rawEntry struct {
		file string
		ref  Ref
	}
	raw := make([]rawEntry, 0, len(entries))
	for _, e := range entries {
		r, ok := parseRefName(e.Name())
		if !ok || e.IsDir() {
			continue
		}
		if info, iErr := e.Info(); iErr == nil {
			r.AddedUnix = info.ModTime().Unix()
		}
		raw = append(raw, rawEntry{file: e.Name(), ref: r})
	}
	checked := make(map[string]bool, len(raw))
	var dropFiles []string
	for _, item := range raw {
		if effKind != "" && item.ref.Kind != "" && item.ref.Kind != effKind {
			dropFiles = append(dropFiles, item.file)
			continue
		}
		key := item.ref.SessionID + "\x00" + item.ref.TaskID
		remove, seen := checked[key]
		if !seen {
			remove = done(item.ref)
			checked[key] = remove
		}
		if remove {
			dropFiles = append(dropFiles, item.file)
		}
	}
	if len(dropFiles) == 0 {
		return s.RefCount(sha)
	}
	err = s.withLock(sha, func() error {
		dir := s.refsPath(sha)
		for _, name := range dropFiles {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if rem, rErr := os.ReadDir(dir); rErr == nil && len(rem) == 0 {
			if _, mErr := s.readMeta(sha); errors.Is(mErr, ErrNotFound) {
				_ = os.Remove(dir)
			}
		}
		syncDir(dir)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return s.RefCount(sha)
}

// Delete removes the file and its meta when keep, given the meta and the number of tasks naming the
// file as read under the file's lock, reports false.
func (s *Store) Delete(sha string, keep func(m Meta, refs int) bool) (bool, error) {
	if !ValidName(sha) {
		return false, ErrNotFound
	}
	unlock, err := lockFile(s.lockPath(sha))
	if err != nil {
		return false, err
	}
	defer unlock()
	meta, err := s.readMeta(sha)
	if err != nil {
		return false, err
	}
	refs, err := s.RefCount(sha)
	if err != nil {
		return false, err
	}
	if keep != nil && keep(meta, refs+len(meta.Refs)) {
		return false, nil
	}
	// The meta goes first: a meta implies its file, never the other way round.
	if err := os.Remove(s.metaPath(sha)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := os.Remove(s.filePath(sha)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	_ = os.Remove(s.dekPath(sha))
	_ = os.RemoveAll(s.refsPath(sha))
	syncDir(s.dir)
	s.noteKindUsage(EffectiveKind(meta), meta.Uploader, meta.Size, -1)
	return true, nil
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
func (s *Store) dekPath(sha string) string  { return filepath.Join(s.dir, sha+".dek") }
func (s *Store) metaPath(sha string) string { return filepath.Join(s.dir, sha+".json") }
func (s *Store) lockPath(sha string) string { return filepath.Join(s.dir, sha+".lock") }
func (s *Store) refsPath(sha string) string { return filepath.Join(s.dir, "refs", sha) }

// Meta reads the meta record of sha, or ErrNotFound (including when an encrypted-at-rest object's
// wrapped DEK is unreadable or legacy-unwrapped, R3-NW-01 & R2-NW-07).
func (s *Store) Meta(sha string) (Meta, error) {
	if !ValidName(sha) {
		return Meta{}, ErrNotFound
	}
	m, err := s.readMeta(sha)
	if err != nil {
		return Meta{}, err
	}
	if s.validateStoredObjectUsable(m) != nil {
		return Meta{}, ErrNotFound
	}
	return m, nil
}

// HasKind reports whether sha exists in the store as a usable object of expectedKind.
func (s *Store) HasKind(sha, expectedKind string) bool {
	m, err := s.Meta(sha)
	if err != nil {
		return false
	}
	normKind := strings.ToLower(strings.TrimSpace(expectedKind))
	if normKind == "" {
		normKind = AssetKindLoRA
	}
	return EffectiveKind(m) == normKind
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

type plainVerifyReadCloser struct {
	f           *os.File
	expectedSHA [32]byte
	hasher      hash.Hash
	verifiedEOF bool
}

func (p *plainVerifyReadCloser) Read(buf []byte) (int, error) {
	n, err := p.f.Read(buf)
	if n > 0 {
		_, _ = p.hasher.Write(buf[:n])
	}
	if errors.Is(err, io.EOF) && !p.verifiedEOF {
		p.verifiedEOF = true
		var got [32]byte
		copy(got[:], p.hasher.Sum(nil))
		if got != p.expectedSHA {
			return 0, ErrBadHash
		}
	}
	return n, err
}

func (p *plainVerifyReadCloser) Close() error {
	return p.f.Close()
}

// OpenPlaintextReader opens a memory-bounded (<= 4 MiB buffer) plaintext stream for sha,
// transparently unwrapping the object's DEK under the store master key and decrypting chunked
// AES-256-GCM frames when meta.EncryptedAtRest is true (R2-NW-03, R2-NW-04).
func (s *Store) OpenPlaintextReader(sha string) (io.ReadCloser, Meta, error) {
	if !ValidName(sha) {
		return nil, Meta{}, ErrNotFound
	}
	m, err := s.readMeta(sha)
	if err != nil {
		return nil, Meta{}, err
	}
	if m.TVP1 {
		return nil, Meta{}, ErrNotFound
	}
	f, err := os.Open(s.filePath(sha))
	if errors.Is(err, os.ErrNotExist) {
		return nil, Meta{}, ErrNotFound
	}
	if err != nil {
		return nil, Meta{}, err
	}
	if m.EncryptedAtRest {
		mk, mkErr := s.ensureMasterKey()
		if mkErr != nil {
			_ = f.Close()
			return nil, Meta{}, mkErr
		}
		dekJSON, dErr := os.ReadFile(s.dekPath(sha))
		if errors.Is(dErr, os.ErrNotExist) {
			_ = f.Close()
			return nil, Meta{}, ErrNotFound
		}
		if dErr != nil {
			_ = f.Close()
			return nil, Meta{}, dErr
		}
		decReader, oErr := newAtRestDecryptStream(f, mk, EffectiveKind(m), sha, dekJSON)
		if oErr != nil {
			return nil, Meta{}, oErr
		}
		return decReader, m, nil
	}
	rawSHA, _ := hex.DecodeString(sha)
	var expectedSHA [32]byte
	copy(expectedSHA[:], rawSHA)
	return &plainVerifyReadCloser{
		f:           f,
		expectedSHA: expectedSHA,
		hasher:      sha256.New(),
	}, m, nil
}

// ReadPlaintext reads and verifies the plaintext bytes of sha (intended for small payloads such as
// pre-dispatch JSON voice prompt structure checks; large downloads stream via OpenPlaintextReader).
func (s *Store) ReadPlaintext(sha string) ([]byte, error) {
	plain, _, err := s.ReadPlaintextWithMeta(sha)
	return plain, err
}

// ReadPlaintextWithMeta returns the verified plaintext bytes and Meta of sha.
func (s *Store) ReadPlaintextWithMeta(sha string) ([]byte, Meta, error) {
	rc, m, err := s.OpenPlaintextReader(sha)
	if err != nil {
		return nil, Meta{}, err
	}
	defer rc.Close()
	plain, err := io.ReadAll(rc)
	if err != nil {
		return nil, Meta{}, err
	}
	return plain, m, nil
}

// OpenPlaintextStream opens a seekable plaintext stream for unencrypted public LoRAs. Callers
// serving encrypted-at-rest objects should prefer OpenPlaintextReader so whole-file buffers are
// never allocated in memory (R2-NW-03).
func (s *Store) OpenPlaintextStream(sha string) (io.ReadSeeker, io.Closer, time.Time, Meta, error) {
	m, err := s.Meta(sha)
	if err != nil {
		return nil, nil, time.Time{}, Meta{}, err
	}
	if m.TVP1 {
		return nil, nil, time.Time{}, Meta{}, ErrNotFound
	}
	if !m.EncryptedAtRest {
		f, err := os.Open(s.filePath(sha))
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, time.Time{}, Meta{}, ErrNotFound
		}
		if err != nil {
			return nil, nil, time.Time{}, Meta{}, err
		}
		st, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, nil, time.Time{}, Meta{}, err
		}
		return f, f, st.ModTime(), m, nil
	}
	st, err := os.Stat(s.filePath(sha))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, time.Time{}, Meta{}, ErrNotFound
	}
	if err != nil {
		return nil, nil, time.Time{}, Meta{}, err
	}
	plain, _, err := s.ReadPlaintextWithMeta(sha)
	if err != nil {
		return nil, nil, time.Time{}, Meta{}, err
	}
	return bytes.NewReader(plain), io.NopCloser(nil), st.ModTime(), m, nil
}

// Put stores body under sha when its SHA-256 is sha and it is at most MaxFileBytes long, and adds
// checked (registration hashes, normalized) to the file's meta. Uploading bytes already held only
// merges the registrations.
func (s *Store) Put(sha string, body io.Reader, checked []string) (Meta, error) {
	return s.PutAs(sha, body, checked, "")
}

// PutAs is Put naming the uploader, which a new file is counted against.
func (s *Store) PutAs(sha string, body io.Reader, checked []string, uploader string) (Meta, error) {
	return s.PutKindWithOptions(sha, AssetKindLoRA, body, PutOptions{
		Checked:  checked,
		Uploader: uploader,
	})
}

// PutVoiceAs stores plaintext biometric voice_prompt bytes (encrypted at rest) under cas/voice/<sha256>.
func (s *Store) PutVoiceAs(sha string, body io.Reader, checked []string, uploader string) (Meta, error) {
	return s.PutKindWithOptions(sha, AssetKindVoice, body, PutOptions{
		Checked:  checked,
		Uploader: uploader,
		Private:  true,
	})
}

// PutKindAs stores plaintext body under sha with explicit asset kind ("lora", "voice", or "audio-in").
// SHA-256(body) MUST strictly equal sha (TVP1 magic-sniffing bypass is completely removed, NX-S4).
func (s *Store) PutKindAs(sha, kind string, body io.Reader, checked []string, uploader string) (Meta, error) {
	return s.PutKindWithOptions(sha, kind, body, PutOptions{
		Checked:  checked,
		Uploader: uploader,
		Private:  strings.ToLower(strings.TrimSpace(kind)) != "" && strings.ToLower(strings.TrimSpace(kind)) != AssetKindLoRA,
	})
}

// PutKindWithOptions verifies SHA-256(plaintext) == sha, enforces per-kind size limits and blob
// immutability (never overwriting an existing verified blob), encrypts private objects at rest with
// a per-object random AES-256-GCM DEK, and merges authorized metadata under the per-SHA file lock.
func (s *Store) PutKindWithOptions(sha, kind string, body io.Reader, opts PutOptions) (Meta, error) {
	if !ValidName(sha) {
		return Meta{}, ErrBadHash
	}
	normKind := strings.ToLower(strings.TrimSpace(kind))
	if normKind == "" {
		normKind = AssetKindLoRA
	}
	if !IsSupportedCASKind(normKind) {
		return Meta{}, fmt.Errorf("unsupported cas kind %q", kind)
	}
	maxBytes := MaxBytesForKind(normKind)

	regs := make([]string, 0, len(opts.Checked))
	for _, c := range opts.Checked {
		h, err := NormalizeRegistration(c)
		if err != nil {
			return Meta{}, err
		}
		regs = append(regs, h)
	}

	ownerInputs := make([]string, 0, 1+len(opts.Owners))
	if strings.TrimSpace(opts.Owner) != "" {
		ownerInputs = append(ownerInputs, opts.Owner)
	}
	ownerInputs = append(ownerInputs, opts.Owners...)
	parsedOwners, ownerErr := ParseOwnerList(ownerInputs...)
	if ownerErr != nil {
		return Meta{}, ownerErr
	}

	encryptAtRest := opts.Private || len(parsedOwners) > 0 ||
		normKind == AssetKindVoice || normKind == AssetKindAudioIn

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

	var (
		encStream *atRestChunkEncryptWriter
		dekJSON   []byte
	)
	var fileSink io.Writer = tmp
	if encryptAtRest {
		mk, mkErr := s.ensureMasterKey()
		if mkErr != nil {
			return Meta{}, mkErr
		}
		encStream, dekJSON, err = newAtRestEncryptStream(tmp, mk, normKind, sha, AtRestDefaultChunkBytes)
		if err != nil {
			return Meta{}, err
		}
		fileSink = encStream
	}

	h := sha256.New()
	var memBuf bytes.Buffer
	needInspect := normKind == AssetKindVoice || normKind == AssetKindAudioIn
	var dst io.Writer = io.MultiWriter(fileSink, h)
	if needInspect {
		dst = io.MultiWriter(fileSink, h, &memBuf)
	}
	copyBuf := make([]byte, 256<<10)
	n, err := io.CopyBuffer(dst, io.LimitReader(body, maxBytes+1), copyBuf)
	if err != nil {
		return Meta{}, fmt.Errorf("read cas body: %w", err)
	}
	if n > maxBytes {
		return Meta{}, ErrTooLarge
	}
	wireDigestHex := hex.EncodeToString(h.Sum(nil))
	if wireDigestHex != sha {
		return Meta{}, ErrBadHash
	}
	if encStream != nil {
		if err := encStream.Close(); err != nil {
			return Meta{}, err
		}
	}

	voiceChecked := opts.VoiceChecked
	audioChunks := opts.AudioChunks
	audioDurMs := opts.AudioDurationMs

	if normKind == AssetKindVoice {
		isJSON, validShape, vErr := inspectVoiceJSONPlaintext(memBuf.Bytes())
		if isJSON && vErr != nil {
			return Meta{}, vErr
		}
		if isJSON && validShape {
			voiceChecked = true
		}
	} else if normKind == AssetKindAudioIn {
		isWAV, durMs, wavChunks, aErr := inspectWAVPlaintext(memBuf.Bytes())
		if isWAV && aErr != nil {
			return Meta{}, aErr
		}
		if isWAV {
			audioDurMs = durMs
			if audioChunks == 0 || wavChunks > audioChunks {
				audioChunks = wavChunks
			}
		}
	}

	if err := tmp.Sync(); err != nil {
		return Meta{}, err
	}
	if err := tmp.Close(); err != nil {
		return Meta{}, err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return Meta{}, err
	}

	unlock, err := lockFile(s.lockPath(sha))
	if err != nil {
		return Meta{}, err
	}
	defer unlock()

	var primaryOwner string
	if len(parsedOwners) > 0 {
		primaryOwner = parsedOwners[0]
	}
	meta, err := s.readMeta(sha)
	if err == nil && s.validateStoredObjectUsable(meta) != nil {
		if !meta.TVP1 && EffectiveKind(meta) != normKind {
			return Meta{}, ErrKindConflict
		}
		if !meta.TVP1 {
			for _, prevReg := range meta.Checked {
				if !slices.Contains(regs, prevReg) {
					regs = append(regs, prevReg)
				}
			}
			for _, prevOwner := range meta.NormalizedOwners() {
				has := false
				for _, curOwner := range parsedOwners {
					if strings.EqualFold(curOwner, prevOwner) {
						has = true
						break
					}
				}
				if !has {
					parsedOwners = append(parsedOwners, prevOwner)
				}
			}
			if primaryOwner == "" && len(parsedOwners) > 0 {
				primaryOwner = parsedOwners[0]
			}
		}
		_ = os.Remove(s.metaPath(sha))
		_ = os.Remove(s.filePath(sha))
		_ = os.Remove(s.dekPath(sha))
		err = ErrNotFound
	}
	created := false
	switch {
	case errors.Is(err, ErrNotFound):
		storedKind := ""
		if normKind != AssetKindLoRA {
			storedKind = normKind
		}
		meta = Meta{
			SHA256:          sha,
			Size:            n,
			Kind:            storedKind,
			Checked:         []string{},
			Owner:           primaryOwner,
			Owners:          parsedOwners,
			VoiceChecked:    voiceChecked,
			AudioChunks:     audioChunks,
			AudioDurationMs: audioDurMs,
			EncryptedAtRest: encryptAtRest,
			Uploader:        opts.Uploader,
			UploadedUnix:    s.now().Unix(),
		}
		created = true
	case err != nil:
		// An unreadable meta (a transient read error, or a damaged file) is not replaced: that
		// would drop every registration and ref recorded before this upload.
		return Meta{}, fmt.Errorf("read lora meta %s: %w", sha, err)
	default:
		if EffectiveKind(meta) != normKind {
			return Meta{}, ErrKindConflict
		}
	}

	if created {
		if encryptAtRest {
			if err := s.writeAtomicFile(s.dekPath(sha), ".dek-"+sha[:16]+"-*", dekJSON, 0o600); err != nil {
				return Meta{}, err
			}
		}
		if err := os.Rename(tmpName, s.filePath(sha)); err != nil {
			if encryptAtRest {
				_ = os.Remove(s.dekPath(sha))
			}
			return Meta{}, err
		}
		renamed = true
	} else {
		// Content-addressed immutability (NX-S4): never overwrite an existing verified blob on disk!
		if _, statErr := os.Stat(s.filePath(sha)); statErr != nil {
			return Meta{}, fmt.Errorf("existing meta %s missing data file: %w", sha, statErr)
		}
		if len(parsedOwners) > 0 {
			merged := meta.NormalizedOwners()
			for _, candidate := range parsedOwners {
				has := false
				for _, existing := range merged {
					if strings.EqualFold(existing, candidate) {
						has = true
						break
					}
				}
				if !has {
					merged = append(merged, candidate)
				}
			}
			meta.Owners = merged
			if strings.TrimSpace(meta.Owner) == "" && len(merged) > 0 {
				meta.Owner = merged[0]
			}
		}
		if voiceChecked {
			meta.VoiceChecked = true
		}
		if audioChunks > meta.AudioChunks {
			meta.AudioChunks = audioChunks
		}
		if audioDurMs > meta.AudioDurationMs {
			meta.AudioDurationMs = audioDurMs
		}
	}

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
	if created {
		s.noteKindUsage(normKind, meta.Uploader, meta.Size, 1)
	}
	return meta, nil
}

func (s *Store) writeAtomicFile(destPath, pattern string, data []byte, perm os.FileMode) error {
	tmp, err := os.CreateTemp(s.dir, pattern)
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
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
	if err := os.Chmod(tmpName, perm); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, destPath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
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
