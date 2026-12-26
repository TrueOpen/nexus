package main

import (
	"bytes"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
)

type section struct {
	name string
	data []byte
}

// PE header offsets relative to the start of the optional header (PE32+).
const (
	optSizeOfInitData = 8
	optSectionAlign   = 32
	optFileAlign      = 36
	optSizeOfImage    = 56
	optSizeOfHeaders  = 60
	optCheckSum       = 64
	optNumDirs        = 108
	optDirs           = 112
	sectionHeaderSize = 40
	certDirIndex      = 4
)

type peLayout struct {
	coff, opt, sections int // file offsets
	numSections         int
}

func layout(img []byte) (peLayout, error) {
	var l peLayout
	if len(img) < 0x40 || img[0] != 'M' || img[1] != 'Z' {
		return l, fmt.Errorf("not a PE file")
	}
	peOff := int(binary.LittleEndian.Uint32(img[0x3c:]))
	if peOff+24 > len(img) || string(img[peOff:peOff+4]) != "PE\x00\x00" {
		return l, fmt.Errorf("no PE header")
	}
	l.coff = peOff + 4
	l.numSections = int(binary.LittleEndian.Uint16(img[l.coff+2:]))
	l.opt = l.coff + 20
	l.sections = l.opt + int(binary.LittleEndian.Uint16(img[l.coff+16:]))
	if l.sections+l.numSections*sectionHeaderSize > len(img) || binary.LittleEndian.Uint16(img[l.opt:]) != 0x20b {
		return l, fmt.Errorf("not a complete PE32+ file")
	}
	return l, nil
}

func alignUp(v, a uint32) uint32 { return (v + a - 1) / a * a }

// buildUKI appends sections to the systemd EFI stub. It returns the image and every section the
// stub measures, including those the stub brought along.
func buildUKI(stub []byte, add []section) ([]byte, map[string][]byte, error) {
	img := slices.Clone(stub)
	l, err := layout(img)
	if err != nil {
		return nil, nil, fmt.Errorf("stub: %w", err)
	}
	le := binary.LittleEndian
	secAlign, fileAlign := le.Uint32(img[l.opt+optSectionAlign:]), le.Uint32(img[l.opt+optFileAlign:])
	headers := le.Uint32(img[l.opt+optSizeOfHeaders:])
	if uint32(l.sections+(l.numSections+len(add))*sectionHeaderSize) > headers {
		return nil, nil, fmt.Errorf("stub has no room for %d more section headers", len(add))
	}
	measured := make(map[string][]byte)
	stubPE, err := pe.NewFile(bytes.NewReader(stub))
	if err != nil {
		return nil, nil, fmt.Errorf("stub: %w", err)
	}
	var nextVA uint32
	for _, s := range stubPE.Sections {
		nextVA = max(nextVA, s.VirtualAddress+s.VirtualSize)
		data, err := s.Data()
		if err != nil {
			return nil, nil, err
		}
		if s.VirtualSize <= uint32(len(data)) {
			measured[s.Name] = data[:s.VirtualSize]
		}
	}
	initData := le.Uint32(img[l.opt+optSizeOfInitData:])
	for i, s := range add {
		if _, dup := measured[s.name]; dup {
			return nil, nil, fmt.Errorf("stub already has section %s", s.name)
		}
		nextVA = alignUp(nextVA, secAlign)
		for uint32(len(img))%fileAlign != 0 {
			img = append(img, 0)
		}
		rawOff, rawSize := uint32(len(img)), alignUp(uint32(len(s.data)), fileAlign)
		h := img[l.sections+(l.numSections+i)*sectionHeaderSize:][:sectionHeaderSize]
		clear(h)
		copy(h[:8], s.name)
		le.PutUint32(h[8:], uint32(len(s.data)))
		le.PutUint32(h[12:], nextVA)
		le.PutUint32(h[16:], rawSize)
		le.PutUint32(h[20:], rawOff)
		le.PutUint32(h[36:], 0x40000040) // initialized data, readable
		img = append(img, s.data...)
		img = append(img, make([]byte, rawSize-uint32(len(s.data)))...)
		nextVA += uint32(len(s.data))
		initData += rawSize
		measured[s.name] = s.data
	}
	le.PutUint16(img[l.coff+2:], uint16(l.numSections+len(add)))
	le.PutUint32(img[l.opt+optSizeOfInitData:], initData)
	le.PutUint32(img[l.opt+optSizeOfImage:], alignUp(nextVA, secAlign))
	le.PutUint32(img[l.opt+optCheckSum:], 0)
	return img, measured, nil
}

// authenticode computes the SHA-256 the firmware records when it starts a PE file.
func authenticode(img []byte) ([]byte, error) {
	l, err := layout(img)
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	checksum := l.opt + optCheckSum
	certDir := l.opt + optDirs + certDirIndex*8
	if le.Uint32(img[l.opt+optNumDirs:]) <= certDirIndex {
		return nil, fmt.Errorf("PE file has no certificate directory entry")
	}
	certSize := int(le.Uint32(img[certDir+4:]))
	headers := int(le.Uint32(img[l.opt+optSizeOfHeaders:]))
	h := sha256.New()
	h.Write(img[:checksum])
	h.Write(img[checksum+4 : certDir])
	h.Write(img[certDir+8 : headers])
	hashed := headers
	type span struct{ off, size int }
	var spans []span
	for i := range l.numSections {
		s := img[l.sections+i*sectionHeaderSize:]
		if size := int(le.Uint32(s[16:])); size > 0 {
			spans = append(spans, span{int(le.Uint32(s[20:])), size})
		}
	}
	slices.SortFunc(spans, func(a, b span) int { return a.off - b.off })
	for _, s := range spans {
		if s.off+s.size > len(img) {
			return nil, fmt.Errorf("PE section exceeds the file")
		}
		h.Write(img[s.off : s.off+s.size])
		hashed += s.size
	}
	if extra := len(img) - certSize - hashed; extra > 0 {
		h.Write(img[hashed : hashed+extra])
	} else if extra < 0 {
		return nil, fmt.Errorf("PE sections overlap")
	}
	return h.Sum(nil), nil
}

type pcr [sha256.Size]byte

func (p *pcr) extend(digest []byte) {
	h := sha256.New()
	h.Write(p[:])
	h.Write(digest)
	copy(p[:], h.Sum(nil))
}

func (p *pcr) measure(data []byte) {
	d := sha256.Sum256(data)
	p.extend(d[:])
}

// sevSNPFirmwarePCR0 is PCR 0 of a Compute Engine SEV-SNP VM. The firmware measures its version
// and the confidential computing type of the VM. The operator chooses neither the firmware nor, on a
// given VM, the type. If Google raises the version, the manifest needs the new value as well.
func sevSNPFirmwarePCR0() string {
	const version, typeSEVSNP = "GCE Virtual Firmware v2", 4
	var utf16 []byte
	for _, c := range []byte(version + "\x00") {
		utf16 = append(utf16, c, 0)
	}
	nonHostInfo := make([]byte, 32)
	copy(nonHostInfo, "GCE NonHostInfo\x00")
	nonHostInfo[16] = typeSEVSNP
	var p pcr
	p.measure(utf16)
	p.measure(nonHostInfo)
	p.measure(make([]byte, 4)) // separator
	return hex.EncodeToString(p[:])
}

// stubMeasuredSections is the order in which systemd-stub 255 measures sections into PCR 11.
var stubMeasuredSections = []string{".linux", ".osrel", ".cmdline", ".initrd", ".splash", ".dtb", ".uname", ".sbat", ".pcrpkey"}

// predictPCRs computes the boot chain PCRs from the image alone:
//
//	2, 3:   only the separator, no drivers or option ROMs from outside the firmware
//	4:      the firmware starts the boot option, then the unified image, which starts the kernel
//	11:     name and content of each section
//	12, 13: untouched, nothing was passed in from outside the image
func predictPCRs(uki, kernel []byte, sections map[string][]byte) (map[string]string, error) {
	ukiHash, err := authenticode(uki)
	if err != nil {
		return nil, fmt.Errorf("hash unified image: %w", err)
	}
	kernelHash, err := authenticode(kernel)
	if err != nil {
		return nil, fmt.Errorf("hash kernel: %w", err)
	}
	separator := make([]byte, 4)
	values := make(map[int]*pcr)
	for _, i := range []int{2, 3, 4, 11, 12, 13} {
		values[i] = new(pcr)
	}
	values[2].measure(separator)
	values[3].measure(separator)
	values[4].measure([]byte("Calling EFI Application from Boot Option"))
	values[4].measure(separator)
	values[4].extend(ukiHash)
	values[4].extend(kernelHash)
	for _, name := range stubMeasuredSections {
		if data, ok := sections[name]; ok {
			values[11].measure(append([]byte(name), 0))
			values[11].measure(data)
		}
	}
	out := make(map[string]string, len(values))
	for i, v := range values {
		out[strconv.Itoa(i)] = hex.EncodeToString(v[:])
	}
	return out, nil
}
