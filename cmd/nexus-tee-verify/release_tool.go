package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/TrueOpen/nexus/internal/tee"
)

const releaseUsage = `nexus-tee-verify release makes the signed list of gateway images that --release-list reads.

  release keygen --key <file>                                 make a signing key; run it on an offline machine
  release sign   --key <file> --list <file> --out <file>      sign a list, or add a signature to a signed one
  release show   --list <signed file> --release-key <key>     check the signatures and print the list
`

func runRelease(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nexus-tee-verify release", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyFile := fs.String("key", "", "Ed25519 private key, PKCS #8 PEM")
	listFile := fs.String("list", "", "The list, unsigned or signed")
	outFile := fs.String("out", "", "Where the signed list goes")
	var opts verifyOptions
	addReleaseFlags(fs, &opts)
	fs.Usage = func() { fmt.Fprint(stderr, releaseUsage); fs.PrintDefaults() }
	if len(args) == 0 {
		fs.Usage()
		return exitUsage
	}
	if err := fs.Parse(args[1:]); err != nil {
		return exitUsage
	}
	var err error
	switch {
	case args[0] == "keygen" && *keyFile != "":
		err = releaseKeygen(*keyFile, stdout)
	case args[0] == "sign" && *keyFile != "" && *listFile != "" && *outFile != "":
		err = releaseSign(*keyFile, *listFile, *outFile, stdout)
	case args[0] == "show" && *listFile != "" && len(opts.ReleaseKeys) > 0:
		opts.ReleaseList = *listFile
		var payload []byte
		if _, payload, err = loadReleaseList(context.Background(), opts); err == nil {
			_, err = stdout.Write(payload)
		}
	default:
		fs.Usage()
		return exitUsage
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return exitFailed
	}
	return exitPassed
}

func releaseKeygen(path string, stdout io.Writer) error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // never over an existing key
	if err != nil {
		return err
	}
	err = pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "public key: %s\n", hex.EncodeToString(pub))
	return nil
}

func releaseSign(keyFile, listFile, outFile string, stdout io.Writer) error {
	rawKey, err := os.ReadFile(keyFile)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(rawKey)
	if block == nil {
		return fmt.Errorf("%s holds no PEM block", keyFile)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return fmt.Errorf("%s is not an Ed25519 private key", keyFile)
	}
	raw, err := os.ReadFile(listFile)
	if err != nil {
		return err
	}
	signed, err := tee.ParseSignedReleaseList(raw)
	if err != nil {
		signed = &tee.SignedReleaseList{Payload: raw}
	}
	if err := tee.SignReleaseList(signed, key); err != nil {
		return err
	}
	out, err := json.MarshalIndent(signed, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(outFile, append(out, '\n'), 0o644); err != nil {
		return err
	}
	list, err := tee.ParseReleaseList(signed.Payload)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "signed list %d for %s with %d images, valid until %s; %d signatures\n",
		list.Sequence, list.ChainID, len(list.Images), list.ExpiresAt.Format("2006-01-02"), len(signed.Signatures))
	return nil
}
