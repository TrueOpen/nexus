//go:build !linux

package config

import "fmt"

func defaultResolveBlockMajorMinor(devicePath string) (uint32, uint32, error) {
	return 0, 0, fmt.Errorf("linux sysfs block device verification is not available on this platform for %s", devicePath)
}
