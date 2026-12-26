package main

import (
	"encoding/binary"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// watchPowerButton turns the ACPI power button, which the cloud presses to stop a VM, into a clean
// shutdown. It is the only event read from a device.
func watchPowerButton(stop chan<- os.Signal) {
	paths, _ := filepath.Glob("/dev/input/event*")
	for _, p := range paths {
		go func() {
			f, err := os.Open(p)
			if err != nil {
				return
			}
			defer f.Close()
			var ev [24]byte // struct input_event on 64-bit
			for {
				if _, err := io.ReadFull(f, ev[:]); err != nil {
					return
				}
				const evKey, keyPower = 1, 116
				if binary.LittleEndian.Uint16(ev[16:]) == evKey && binary.LittleEndian.Uint16(ev[18:]) == keyPower && binary.LittleEndian.Uint32(ev[20:]) == 1 {
					stop <- unix.SIGTERM
					return
				}
			}
		}()
	}
}
