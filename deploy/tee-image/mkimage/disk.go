package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"os"
	"unicode/utf16"
)

// Disk layout: GPT, a FAT32 EFI system partition with the unified image as the only file, and an
// 8 MiB raw partition for the sealed keys. Compute Engine wants whole gigabytes.
const (
	sectorSize   = 512
	diskSectors  = 1 << 30 / sectorSize
	espStart     = 2048
	espSectors   = 400 << 20 / sectorSize
	stateStart   = espStart + espSectors
	stateSectors = 8 << 20 / sectorSize

	fatReserved     = 32
	fatSecPerClus   = 8
	fatCount        = 2
	fatRootCluster  = 2
	clusterBytes    = fatSecPerClus * sectorSize
	fatVolumeID     = 0x54525545
	fatEndOfChain   = 0x0fffffff
	gptEntries      = 128
	gptEntrySize    = 128
	gptTableSectors = gptEntries * gptEntrySize / sectorSize
)

func writeDisk(path string, uki []byte) error {
	esp, err := fat32(uki)
	if err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(diskSectors * sectorSize); err != nil {
		return err
	}
	if _, err := f.WriteAt(esp, espStart*sectorSize); err != nil {
		return err
	}
	if err := writeGPT(f); err != nil {
		return err
	}
	return f.Close()
}

// guid derives a fixed identifier from a label, in the mixed-endian form GPT stores.
func guid(label string) []byte {
	sum := sha256.Sum256([]byte("trueopen-tee-image " + label))
	g := sum[:16]
	g[7] = g[7]&0x0f | 0x40
	g[8] = g[8]&0x3f | 0x80
	return g
}

func writeGPT(f *os.File) error {
	le := binary.LittleEndian
	// EFI system partition type C12A7328-F81F-11D2-BA4B-00A0C93EC93B.
	espType := []byte{0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b}
	table := make([]byte, gptEntries*gptEntrySize)
	for i, p := range []struct {
		typ         []byte
		name        string
		start, size uint64
	}{{espType, "esp", espStart, espSectors}, {guid("state partition type"), "trueopen-state", stateStart, stateSectors}} {
		e := table[i*gptEntrySize:]
		copy(e, p.typ)
		copy(e[16:], guid("partition "+p.name))
		le.PutUint64(e[32:], p.start)
		le.PutUint64(e[40:], p.start+p.size-1)
		for j, c := range utf16.Encode([]rune(p.name)) {
			le.PutUint16(e[56+2*j:], c)
		}
	}
	header := func(self, other, tableLBA uint64) []byte {
		h := make([]byte, sectorSize)
		copy(h, "EFI PART")
		le.PutUint32(h[8:], 0x00010000)
		le.PutUint32(h[12:], 92)
		le.PutUint64(h[24:], self)
		le.PutUint64(h[32:], other)
		le.PutUint64(h[40:], 2+gptTableSectors)
		le.PutUint64(h[48:], diskSectors-gptTableSectors-2)
		copy(h[56:], guid("disk"))
		le.PutUint64(h[72:], tableLBA)
		le.PutUint32(h[80:], gptEntries)
		le.PutUint32(h[84:], gptEntrySize)
		le.PutUint32(h[88:], crc32.ChecksumIEEE(table))
		le.PutUint32(h[16:], crc32.ChecksumIEEE(h[:92]))
		return h
	}
	mbr := make([]byte, sectorSize)
	copy(mbr[446:], []byte{0, 0, 2, 0, 0xee, 0xff, 0xff, 0xff, 1, 0, 0, 0})
	le.PutUint32(mbr[458:], diskSectors-1)
	mbr[510], mbr[511] = 0x55, 0xaa

	last := uint64(diskSectors - 1)
	for _, w := range []struct {
		lba  uint64
		data []byte
	}{{0, mbr}, {1, header(1, last, 2)}, {2, table}, {last - gptTableSectors, table}, {last, header(last, 1, last-gptTableSectors)}} {
		if _, err := f.WriteAt(w.data, int64(w.lba*sectorSize)); err != nil {
			return err
		}
	}
	return nil
}

// fat32 returns the leading part of an EFI system partition holding \EFI\BOOT\BOOTX64.EFI; the rest
// of the partition is zero.
func fat32(file []byte) ([]byte, error) {
	le := binary.LittleEndian
	fatSectors := uint32((espSectors-fatReserved)/(fatSecPerClus*sectorSize/4) + 1)
	dataStart := uint32(fatReserved + fatCount*fatSectors)
	clusters := (espSectors - dataStart) / fatSecPerClus
	fileClusters := uint32((len(file) + clusterBytes - 1) / clusterBytes)
	// Clusters 2, 3, 4 are the directories /, /EFI and /EFI/BOOT; the file follows.
	const fileStart = 5
	if fileClusters+fileStart > clusters || clusters < 65525 {
		return nil, fmt.Errorf("unified image of %d bytes does not fit the EFI partition", len(file))
	}

	boot := make([]byte, sectorSize)
	copy(boot, []byte{0xeb, 0x58, 0x90})
	copy(boot[3:], "TRUEOPEN")
	le.PutUint16(boot[11:], sectorSize)
	boot[13] = fatSecPerClus
	le.PutUint16(boot[14:], fatReserved)
	boot[16] = fatCount
	boot[21] = 0xf8
	le.PutUint16(boot[24:], 63)
	le.PutUint16(boot[26:], 255)
	le.PutUint32(boot[28:], espStart)
	le.PutUint32(boot[32:], espSectors)
	le.PutUint32(boot[36:], fatSectors)
	le.PutUint32(boot[44:], fatRootCluster)
	le.PutUint16(boot[48:], 1)
	le.PutUint16(boot[50:], 6)
	boot[64] = 0x80
	boot[66] = 0x29
	le.PutUint32(boot[67:], fatVolumeID)
	copy(boot[71:], "TRUEOPEN   FAT32   ")
	boot[510], boot[511] = 0x55, 0xaa

	info := make([]byte, sectorSize)
	copy(info, "RRaA")
	copy(info[484:], "rrAa")
	le.PutUint32(info[488:], clusters-3-fileClusters)
	le.PutUint32(info[492:], fileStart+fileClusters)
	info[510], info[511] = 0x55, 0xaa

	fat := make([]byte, fatSectors*sectorSize)
	set := func(i, v uint32) { le.PutUint32(fat[4*i:], v) }
	set(0, 0x0ffffff8)
	set(1, fatEndOfChain)
	for i := uint32(2); i < fileStart; i++ {
		set(i, fatEndOfChain)
	}
	for i := range fileClusters {
		next := fileStart + i + 1
		if i == fileClusters-1 {
			next = fatEndOfChain
		}
		set(fileStart+i, next)
	}

	entry := func(name string, attr byte, cluster uint32, size int) []byte {
		e := make([]byte, 32)
		copy(e, name)
		e[11] = attr
		le.PutUint16(e[16:], 0x0021) // 1980-01-01
		le.PutUint16(e[18:], 0x0021)
		le.PutUint16(e[24:], 0x0021)
		le.PutUint16(e[20:], uint16(cluster>>16))
		le.PutUint16(e[26:], uint16(cluster))
		le.PutUint32(e[28:], uint32(size))
		return e
	}
	const dirAttr, archive = 0x10, 0x20
	cluster := func(entries ...[]byte) []byte {
		c := make([]byte, clusterBytes)
		copy(c, bytes.Join(entries, nil))
		return c
	}

	out := make([]byte, int(dataStart)*sectorSize, int(dataStart)*sectorSize+(3+int(fileClusters))*clusterBytes)
	copy(out, boot)
	copy(out[sectorSize:], info)
	copy(out[6*sectorSize:], boot)
	copy(out[7*sectorSize:], info)
	for i := range uint32(fatCount) {
		copy(out[(fatReserved+i*fatSectors)*sectorSize:], fat)
	}
	out = append(out, cluster(entry("EFI        ", dirAttr, 3, 0))...)
	out = append(out, cluster(entry(".          ", dirAttr, 3, 0), entry("..         ", dirAttr, 0, 0), entry("BOOT       ", dirAttr, 4, 0))...)
	out = append(out, cluster(entry(".          ", dirAttr, 4, 0), entry("..         ", dirAttr, 3, 0), entry("BOOTX64 EFI", archive, fileStart, len(file)))...)
	return append(out, file...), nil
}
