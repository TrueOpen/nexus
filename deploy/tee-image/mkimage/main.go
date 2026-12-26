// Command mkimage assembles the TEE Builder image from files: an initrd, a unified kernel image, a
// bootable disk, and the manifest with the PCR values a VM running it reports. It uses no external
// tools and no clock, so equal inputs give equal outputs.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	var in inputs
	flag.StringVar(&in.name, "name", "", "image name written to the manifest")
	flag.StringVar(&in.kernel, "kernel", "", "vmlinuz")
	flag.StringVar(&in.nic, "nic", "", "compressed gve.ko, the network driver")
	flag.StringVar(&in.stub, "stub", "", "systemd linuxx64.efi.stub")
	flag.StringVar(&in.init, "init", "", "teeinit binary")
	flag.StringVar(&in.nexus, "nexus", "", "nexus binary")
	flag.StringVar(&in.ca, "ca", "", "CA bundle for public HTTPS servers")
	flag.StringVar(&in.network, "network", "", "directory with nexus.yaml.tmpl and network.json")
	flag.StringVar(&in.cmdline, "cmdline", "", "file with the kernel command line")
	flag.StringVar(&in.out, "out", "", "output directory")
	flag.Parse()
	if err := build(in); err != nil {
		fmt.Fprintln(os.Stderr, "mkimage:", err)
		os.Exit(1)
	}
}

type inputs struct {
	name, kernel, nic, stub, init, nexus, ca, network, cmdline, out string
}

func build(in inputs) error {
	read := func(path string) ([]byte, error) {
		raw, err := os.ReadFile(path)
		if err == nil && len(raw) == 0 {
			err = fmt.Errorf("%s is empty", path)
		}
		return raw, err
	}
	var kernel, nic, stub, initBin, nexus, ca, tmpl, network, cmdlineRaw []byte
	for _, f := range []struct {
		dst  *[]byte
		path string
	}{
		{&kernel, in.kernel}, {&nic, in.nic}, {&stub, in.stub}, {&initBin, in.init}, {&nexus, in.nexus}, {&ca, in.ca},
		{&tmpl, filepath.Join(in.network, "nexus.yaml.tmpl")}, {&network, filepath.Join(in.network, "network.json")}, {&cmdlineRaw, in.cmdline},
	} {
		raw, err := read(f.path)
		if err != nil {
			return err
		}
		*f.dst = raw
	}
	if in.name == "" || in.out == "" {
		return fmt.Errorf("-name and -out are required")
	}
	if err := checkSDKEnvelope(tmpl); err != nil {
		return err
	}
	cmdline := strings.Join(strings.Fields(string(cmdlineRaw)), " ")

	var c cpio
	for _, d := range []string{"dev", "etc", "etc/ssl", "etc/ssl/certs", "etc/trueopen", "mnt", "opt", "opt/trueopen", "proc", "run", "sys", "tmp"} {
		c.dir(d)
	}
	c.charDev("dev/console", 0o600, 5, 1)
	c.file("etc/ssl/certs/ca-certificates.crt", 0o444, ca)
	c.file("etc/trueopen/cmdline", 0o444, []byte(cmdline+"\n"))
	c.file("etc/trueopen/network.json", 0o444, network)
	c.file("etc/trueopen/nexus.yaml.tmpl", 0o444, tmpl)
	c.file("gve.ko.zst", 0o444, nic)
	c.file("init", 0o555, initBin)
	c.file("opt/trueopen/nexus", 0o555, nexus)
	initrd := c.finish()

	uki, sections, err := buildUKI(stub, []section{
		{".osrel", []byte("ID=trueopen-tee-builder\nNAME=\"TrueOpen TEE Builder\"\nVERSION_ID=\"" + in.name + "\"\n")},
		{".cmdline", append([]byte(cmdline), 0)},
		{".initrd", initrd},
		{".linux", kernel},
	})
	if err != nil {
		return err
	}
	pcrs, err := predictPCRs(uki, kernel, sections)
	if err != nil {
		return err
	}
	nexusSum, ukiSum := sha256.Sum256(nexus), sha256.Sum256(uki)
	manifest, err := json.MarshalIndent(struct {
		Schema string            `json:"schema_version"`
		Name   string            `json:"name"`
		UKI    string            `json:"uki_sha256"`
		Nexus  string            `json:"nexus_sha256"`
		PCRs   map[string]string `json:"pcrs_sha256"`
		PCR0   []string          `json:"firmware_pcr0_sha256"`
	}{"trueopen.tee.image.v1", in.name, hex.EncodeToString(ukiSum[:]), hex.EncodeToString(nexusSum[:]), pcrs, []string{sevSNPFirmwarePCR0()}}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(in.out, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(in.out, "BOOTX64.EFI"), uki, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(in.out, "image.json"), append(manifest, '\n'), 0o644); err != nil {
		return err
	}
	return writeDisk(filepath.Join(in.out, "disk.raw"), uki)
}
