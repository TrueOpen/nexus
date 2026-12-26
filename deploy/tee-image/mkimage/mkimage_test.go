package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"testing"
)

// minimalPE returns a PE32+ file with one section and room for more headers.
func minimalPE() []byte {
	le := binary.LittleEndian
	img := make([]byte, 0x600)
	copy(img, "MZ")
	le.PutUint32(img[0x3c:], 0x80)
	copy(img[0x80:], "PE\x00\x00")
	coff := img[0x84:]
	le.PutUint16(coff, 0x8664)
	le.PutUint16(coff[2:], 1)
	le.PutUint16(coff[16:], 240)
	opt := img[0x98:]
	le.PutUint16(opt, 0x20b)
	le.PutUint32(opt[optSectionAlign:], 0x1000)
	le.PutUint32(opt[optFileAlign:], 0x200)
	le.PutUint32(opt[optSizeOfImage:], 0x2000)
	le.PutUint32(opt[optSizeOfHeaders:], 0x400)
	le.PutUint32(opt[optNumDirs:], 16)
	sec := img[0x98+240:]
	copy(sec, ".text")
	le.PutUint32(sec[8:], 5)
	le.PutUint32(sec[12:], 0x1000)
	le.PutUint32(sec[16:], 0x200)
	le.PutUint32(sec[20:], 0x400)
	copy(img[0x400:], "hello")
	return img
}

func TestUKISectionsAndPCRsFollowTheContent(t *testing.T) {
	kernel := minimalPE()
	make1 := func(cmdline, initrd string) (map[string]string, []byte) {
		uki, sections, err := buildUKI(minimalPE(), []section{{".cmdline", []byte(cmdline)}, {".initrd", []byte(initrd)}, {".linux", kernel}})
		if err != nil {
			t.Fatal(err)
		}
		pcrs, err := predictPCRs(uki, kernel, sections)
		if err != nil {
			t.Fatal(err)
		}
		return pcrs, uki
	}
	base, uki := make1("quiet", "root")
	f, err := pe.NewFile(bytes.NewReader(uki))
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{".text": "hello", ".cmdline": "quiet", ".initrd": "root"} {
		s := f.Section(name)
		if s == nil {
			t.Fatalf("no section %s", name)
		}
		data, err := s.Data()
		if err != nil || string(data[:s.VirtualSize]) != want {
			t.Fatalf("%s = %q, %v", name, data[:s.VirtualSize], err)
		}
	}
	for _, other := range [][2]string{{"quiet init=/bin/sh", "root"}, {"quiet", "rooT"}} {
		got, _ := make1(other[0], other[1])
		if got["4"] == base["4"] || got["11"] == base["11"] {
			t.Errorf("PCR 4 or 11 did not change for %v", other)
		}
	}
	again, uki2 := make1("quiet", "root")
	if !bytes.Equal(uki, uki2) || again["4"] != base["4"] {
		t.Fatal("equal inputs gave different images")
	}
}

// The value a real SEV-SNP VM reported in December 2026. An ordinary VM reports d0c70a93... and one
// with plain SEV a0b5ff33...
func TestFirmwarePCR0IsTheOneOfARealVM(t *testing.T) {
	if got, want := sevSNPFirmwarePCR0(), "50597a27846e91d025eef597abbc89f72bff9af849094db97b0684d8bc4c515e"; got != want {
		t.Fatalf("PCR 0 = %s, want %s", got, want)
	}
}
