package config

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

const (
	defaultProcMountsPath = "/proc/mounts"
	defaultSysfsRootPath  = "/sys"
)

// ProtectedMountOptions parameterizes mount table and sysfs inspection for protected storage checks.
type ProtectedMountOptions struct {
	MountsFile      string
	SysfsRoot       string
	ResolveBlockDev func(devicePath string) (major, minor uint32, err error)
}

func (o ProtectedMountOptions) mountsPath() string {
	if p := strings.TrimSpace(o.MountsFile); p != "" {
		return p
	}
	return defaultProcMountsPath
}

func (o ProtectedMountOptions) sysfsPath() string {
	if p := strings.TrimSpace(o.SysfsRoot); p != "" {
		return p
	}
	return defaultSysfsRootPath
}

func (o ProtectedMountOptions) resolveMajorMinor(devicePath string) (uint32, uint32, error) {
	if o.ResolveBlockDev != nil {
		return o.ResolveBlockDev(devicePath)
	}
	return defaultResolveBlockMajorMinor(devicePath)
}

// IsProtectedMountDevice reports whether (device, fstype) is backed by non-swappable memory (ramfs,
// tmpfs) or a verified transient dm-crypt mapping whose sysfs dm/uuid carries CRYPT-PLAIN-* (or
// CRYPT-TRUEOPEN-TEE-*). Unencrypted LVM logical volumes (LVM-*) and static external LUKS volumes
// are rejected.
func IsProtectedMountDevice(device, fstype string, opts ProtectedMountOptions) (bool, string) {
	switch fstype {
	case "ramfs", "tmpfs":
		return true, ""
	}
	if strings.HasPrefix(device, "/dev/mapper/") || strings.HasPrefix(device, "/dev/dm-") {
		major, minor, err := opts.resolveMajorMinor(device)
		if err != nil {
			return false, fmt.Sprintf("resolve device-mapper block numbers for %s: %v", device, err)
		}
		uuidPath := filepath.Join(opts.sysfsPath(), "dev", "block", fmt.Sprintf("%d:%d", major, minor), "dm", "uuid")
		rawUUID, err := os.ReadFile(uuidPath)
		if err != nil {
			return false, fmt.Sprintf("read %s for %s: %v", uuidPath, device, err)
		}
		dmUUID := strings.TrimSpace(string(rawUUID))
		if strings.HasPrefix(dmUUID, "CRYPT-PLAIN-") || strings.HasPrefix(dmUUID, "CRYPT-TRUEOPEN-TEE-") {
			return true, ""
		}
		return false, fmt.Sprintf("device-mapper volume %s (%d:%d) has dm/uuid=%q (require transient CRYPT-PLAIN-* dm-crypt)", device, major, minor, dmUUID)
	}
	return false, "unprotected host block filesystem"
}

// VerifyProtectedDirectory validates that targetDir is not a symbolic link, resides on a protected
// mount (or strict ramfs when strictRAMFS is true), optionally creates it after mount verification,
// and ensures no symbolic links exist inside it.
func VerifyProtectedDirectory(label, targetDir string, strictRAMFS, createDir bool, opts ProtectedMountOptions) (string, string, error) {
	trimmed := strings.TrimSpace(targetDir)
	if trimmed == "" {
		return "", "", fmt.Errorf("tee storage check (%s): empty directory path", label)
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", "", fmt.Errorf("tee storage check (%s): resolve %q: %w", label, targetDir, err)
	}
	if info, lErr := os.Lstat(abs); lErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", "", fmt.Errorf("tee storage gate: %s (%s) must not be a symbolic link", label, abs)
		}
		if !info.IsDir() {
			return "", "", fmt.Errorf("tee storage gate: %s (%s) is not a directory", label, abs)
		}
	} else if !errors.Is(lErr, fs.ErrNotExist) {
		return "", "", fmt.Errorf("tee storage check (%s): lstat %q: %w", label, abs, lErr)
	}

	anc, err := deepestExistingAncestor(abs)
	if err != nil {
		return "", "", fmt.Errorf("tee storage check (%s): find existing ancestor of %q: %w", label, abs, err)
	}
	realAnc, err := filepath.EvalSymlinks(anc)
	if err != nil {
		return "", "", fmt.Errorf("tee storage check (%s): eval symlinks %q: %w", label, anc, err)
	}
	targetCheckPath := realAnc
	if rel, rErr := filepath.Rel(anc, abs); rErr == nil && rel != "." {
		targetCheckPath = filepath.Join(realAnc, rel)
	}
	dev, fstype, err := LookupMountEntry(opts.mountsPath(), targetCheckPath)
	if err != nil {
		return "", "", fmt.Errorf("tee storage check (%s=%s): %w", label, targetCheckPath, err)
	}
	if err := checkMountPolicy(label, targetCheckPath, dev, fstype, strictRAMFS, opts); err != nil {
		return "", "", err
	}

	realDir := targetCheckPath
	if createDir {
		if err := os.MkdirAll(abs, 0o700); err != nil {
			return "", "", fmt.Errorf("tee storage check (%s): mkdir %q: %w", label, abs, err)
		}
		info, lErr := os.Lstat(abs)
		if lErr != nil {
			return "", "", fmt.Errorf("tee storage check (%s): lstat %q: %w", label, abs, lErr)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return "", "", fmt.Errorf("tee storage gate: %s (%s) must be a real directory, not a symlink", label, abs)
		}
		realDir, err = filepath.EvalSymlinks(abs)
		if err != nil {
			return "", "", fmt.Errorf("tee storage check (%s): eval symlinks %q: %w", label, abs, err)
		}
		dev, fstype, err = LookupMountEntry(opts.mountsPath(), realDir)
		if err != nil {
			return "", "", fmt.Errorf("tee storage check (%s=%s): %w", label, realDir, err)
		}
		if err := checkMountPolicy(label, realDir, dev, fstype, strictRAMFS, opts); err != nil {
			return "", "", err
		}
	}
	if err := VerifyNoSymlinksInTree(label, abs); err != nil {
		return "", "", err
	}
	return fmt.Sprintf("%s=%s(%s)", label, fstype, dev), realDir, nil
}

// VerifyProtectedFilePath checks that targetFile (when present) is a regular file and NOT a
// symbolic link, and that its resolved parent directory sits on a protected mount.
func VerifyProtectedFilePath(label, targetFile string, strictRAMFS bool, opts ProtectedMountOptions) (string, error) {
	trimmed := strings.TrimSpace(targetFile)
	if trimmed == "" {
		return "", nil
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("tee storage check (%s): resolve %q: %w", label, targetFile, err)
	}
	if info, lErr := os.Lstat(abs); lErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("tee storage gate: %s (%s) must not be a symbolic link", label, abs)
		}
		if info.IsDir() {
			return "", fmt.Errorf("tee storage gate: %s (%s) is a directory, expected regular file", label, abs)
		}
	} else if !errors.Is(lErr, fs.ErrNotExist) {
		return "", fmt.Errorf("tee storage check (%s): lstat %q: %w", label, abs, lErr)
	}

	parent := filepath.Dir(abs)
	if pInfo, pErr := os.Lstat(parent); pErr == nil && pInfo.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("tee storage gate: parent directory of %s (%s) must not be a symbolic link", label, parent)
	}
	anc, err := deepestExistingAncestor(parent)
	if err != nil {
		return "", fmt.Errorf("tee storage check (%s): find existing ancestor of %q: %w", label, parent, err)
	}
	realAnc, err := filepath.EvalSymlinks(anc)
	if err != nil {
		return "", fmt.Errorf("tee storage check (%s): eval symlinks %q: %w", label, anc, err)
	}
	checkDir := realAnc
	if rel, rErr := filepath.Rel(anc, parent); rErr == nil && rel != "." {
		checkDir = filepath.Join(realAnc, rel)
	}
	dev, fstype, err := LookupMountEntry(opts.mountsPath(), checkDir)
	if err != nil {
		return "", fmt.Errorf("tee storage check (%s=%s): %w", label, abs, err)
	}
	if err := checkMountPolicy(label, abs, dev, fstype, strictRAMFS, opts); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s=%s(%s)", label, fstype, dev), nil
}

// VerifyNoSymlinksInTree walks rootDir (if it exists) and rejects any symbolic link inside it.
func VerifyNoSymlinksInTree(label, rootDir string) error {
	info, err := os.Lstat(rootDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("tee storage check (%s): lstat %q: %w", label, rootDir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("tee storage gate: %s (%s) must not be a symbolic link", label, rootDir)
	}
	if !info.IsDir() {
		return nil
	}
	return filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("tee storage gate: symbolic link %q inside %s is forbidden", path, label)
		}
		return nil
	})
}

func checkMountPolicy(label, displayPath, dev, fstype string, strictRAMFS bool, opts ProtectedMountOptions) error {
	if strictRAMFS {
		if fstype != "ramfs" {
			return fmt.Errorf("tee storage gate: %s (%s) is on fstype=%q (dev=%s), must be ramfs",
				label, displayPath, fstype, dev)
		}
		return nil
	}
	if ok, reason := IsProtectedMountDevice(dev, fstype, opts); !ok {
		return fmt.Errorf("tee storage gate: %s (%s) is on unprotected host disk (fstype=%q dev=%s: %s); mount tmpfs, ramfs, or transient CRYPT-PLAIN dm-crypt",
			label, displayPath, fstype, dev, reason)
	}
	return nil
}

func deepestExistingAncestor(absPath string) (string, error) {
	cur := filepath.Clean(absPath)
	for {
		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				// Allow OS root-level standard directory symlinks only if above target, resolved via EvalSymlinks by caller;
				// direct target and immediate parent symlinks are checked before calling deepestExistingAncestor.
			}
			return cur, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		next := filepath.Dir(cur)
		if next == cur {
			return cur, nil
		}
		cur = next
	}
}

// LookupMountEntry finds the longest-prefix mount point covering targetPath in mountsFile.
func LookupMountEntry(mountsFile, targetPath string) (device, fstype string, err error) {
	f, err := os.Open(mountsFile)
	if err != nil {
		return "", "", fmt.Errorf("open mount table %s: %w", mountsFile, err)
	}
	defer func() { _ = f.Close() }()

	bestMount := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 {
			continue
		}
		mp := unescapeProcMountPath(fields[1])
		if pathWithinMountPoint(targetPath, mp) && len(mp) >= len(bestMount) {
			bestMount = mp
			device = fields[0]
			fstype = fields[2]
		}
	}
	if err := sc.Err(); err != nil {
		return "", "", fmt.Errorf("read mount table %s: %w", mountsFile, err)
	}
	if bestMount == "" {
		return "", "", fmt.Errorf("no matching mount entry in %s for %s", mountsFile, targetPath)
	}
	return device, fstype, nil
}

func pathWithinMountPoint(path, mount string) bool {
	if mount == "/" {
		return strings.HasPrefix(path, "/")
	}
	mount = strings.TrimRight(mount, "/")
	return path == mount || strings.HasPrefix(path, mount+"/")
}

func unescapeProcMountPath(s string) string {
	r := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	return r.Replace(s)
}
