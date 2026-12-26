package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// The sealed key file survives a restart in a raw partition: no file system from the disk is ever
// mounted, so its driver is not exposed to a manipulated disk. The blob is encrypted under a key
// only this image can derive; the operator can delete or restore it, not read or change it.
const (
	statePartName = "trueopen-state"
	stateMagic    = "TRUEOPEN-SEAL-01"
	stateHeader   = len(stateMagic) + 4 + sha256.Size
	maxStateBlob  = 512 << 10
)

func findStatePartition() (string, error) {
	for range 50 {
		events, _ := filepath.Glob("/sys/class/block/*/uevent")
		for _, path := range events {
			raw, err := os.ReadFile(path)
			if err != nil {
				continue
			}
			var name, part string
			for _, line := range strings.Split(string(raw), "\n") {
				if v, ok := strings.CutPrefix(line, "DEVNAME="); ok {
					name = v
				}
				if v, ok := strings.CutPrefix(line, "PARTNAME="); ok {
					part = v
				}
			}
			if part == statePartName && name != "" {
				return "/dev/" + filepath.Base(name), nil
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return "", fmt.Errorf("no partition named %s", statePartName)
}

func encodeState(blob []byte) ([]byte, error) {
	if len(blob) == 0 || len(blob) > maxStateBlob {
		return nil, fmt.Errorf("sealed blob has %d bytes", len(blob))
	}
	sum := sha256.Sum256(blob)
	out := append([]byte(stateMagic), binary.LittleEndian.AppendUint32(nil, uint32(len(blob)))...)
	out = append(out, sum[:]...)
	return append(out, blob...), nil
}

var errNoState = errors.New("no saved keys")

func decodeState(r io.Reader) ([]byte, error) {
	head := make([]byte, stateHeader)
	if _, err := io.ReadFull(r, head); err != nil {
		return nil, err
	}
	if bytes.Equal(head, make([]byte, stateHeader)) {
		return nil, errNoState
	}
	if string(head[:len(stateMagic)]) != stateMagic {
		return nil, fmt.Errorf("state partition holds something else")
	}
	n := binary.LittleEndian.Uint32(head[len(stateMagic):])
	if n == 0 || n > maxStateBlob {
		return nil, fmt.Errorf("state partition: invalid length %d", n)
	}
	blob := make([]byte, n)
	if _, err := io.ReadFull(r, blob); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(blob)
	if !bytes.Equal(sum[:], head[len(stateMagic)+4:]) {
		return nil, fmt.Errorf("state partition is damaged")
	}
	return blob, nil
}

// restoreSeal copies saved keys from the partition to dst. A partition with anything unreadable is
// an error, not a fresh start: silently creating new keys would change the Builder's identity.
func restoreSeal(device, dst string) error {
	f, err := os.Open(device)
	if err != nil {
		return err
	}
	defer f.Close()
	blob, err := decodeState(f)
	if errors.Is(err, errNoState) {
		logf("first start: keys will be created")
		return nil
	}
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, blob, 0o600); err != nil {
		return err
	}
	logf("saved keys found")
	return os.Chown(dst, nexusUID, nexusUID)
}

func saveSeal(src, device string) error {
	blob, err := os.ReadFile(src)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("nexus wrote no sealed keys")
	}
	if err != nil {
		return err
	}
	raw, err := encodeState(blob)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(device, os.O_RDWR|unix.O_EXCL, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if old, err := decodeState(f); err == nil && bytes.Equal(old, blob) {
		return nil
	}
	if _, err := f.WriteAt(raw, 0); err != nil {
		return err
	}
	return f.Sync()
}
