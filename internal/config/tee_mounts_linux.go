//go:build linux

package config

import (
	"fmt"
	"path/filepath"

	"golang.org/x/sys/unix"
)

func defaultResolveBlockMajorMinor(devicePath string) (uint32, uint32, error) {
	realDev, err := filepath.EvalSymlinks(devicePath)
	if err != nil {
		return 0, 0, err
	}
	var st unix.Stat_t
	if err := unix.Stat(realDev, &st); err != nil {
		return 0, 0, err
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFBLK {
		return 0, 0, fmt.Errorf("%s (resolved %s) is not a block special device", devicePath, realDev)
	}
	return unix.Major(uint64(st.Rdev)), unix.Minor(uint64(st.Rdev)), nil
}
