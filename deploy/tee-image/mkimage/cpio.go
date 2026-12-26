package main

import (
	"bytes"
	"fmt"
)

// cpio writes the "newc" archive the kernel unpacks as its root file system. All metadata that
// could differ between builds is fixed.
type cpio struct {
	buf bytes.Buffer
	ino int
}

func (c *cpio) entry(name string, mode uint32, major, minor int, data []byte) {
	c.ino++
	nlink := 1
	if mode&0o170000 == 0o040000 {
		nlink = 2
	}
	fmt.Fprintf(&c.buf, "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
		c.ino, mode, 0, 0, nlink, 0, len(data), 0, 0, major, minor, len(name)+1, 0)
	c.buf.WriteString(name)
	c.buf.WriteByte(0)
	c.pad()
	c.buf.Write(data)
	c.pad()
}

func (c *cpio) pad() {
	for c.buf.Len()%4 != 0 {
		c.buf.WriteByte(0)
	}
}

func (c *cpio) dir(name string)                            { c.entry(name, 0o040755, 0, 0, nil) }
func (c *cpio) file(name string, perm uint32, data []byte) { c.entry(name, 0o100000|perm, 0, 0, data) }
func (c *cpio) charDev(name string, perm uint32, major, minor int) {
	c.entry(name, 0o020000|perm, major, minor, nil)
}

func (c *cpio) finish() []byte {
	c.ino = -1
	c.entry("TRAILER!!!", 0, 0, 0, nil)
	for c.buf.Len()%512 != 0 {
		c.buf.WriteByte(0)
	}
	return c.buf.Bytes()
}
