package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/TrueOpen/nexus/internal/dispatchdraw"
	"github.com/TrueOpen/nexus/internal/signer"
)

type secretReader func(*cobra.Command, string) ([]byte, error)

type keysCommandDeps struct {
	readSecret   secretReader
	writeFile    func(string, []byte) error
	bech32Prefix func(*cobra.Command) string
}

func newKeysCmd() *cobra.Command {
	return newKeysCmdWithDeps(keysCommandDeps{
		readSecret: readSecretFromTerminal,
		writeFile:  writeNewKeystoreFile,
		bech32Prefix: func(cmd *cobra.Command) string {
			return cfgFrom(cmd).Identity.Bech32Prefix
		},
	})
}

func newKeysCmdWithDeps(deps keysCommandDeps) *cobra.Command {
	cmd := &cobra.Command{
		Use:           "keys",
		Short:         "Key management operations",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	cmd.AddCommand(newCreateKeystoreCmd(deps))
	cmd.AddCommand(newCreateVRFKeyCmd(deps))
	return cmd
}

func newCreateKeystoreCmd(deps keysCommandDeps) *cobra.Command {
	var privateKeyFile, passwordFile, output string
	cmd := &cobra.Command{
		Use:           "create-keystore",
		Short:         "Encrypt a raw secp256k1 private key as a Cosmos keystore",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, err := readPrivateKey(cmd, privateKeyFile, deps.readSecret)
			if err != nil {
				return err
			}
			var password []byte
			if strings.TrimSpace(passwordFile) == "" {
				password, err = readConfirmedPassword(cmd, deps.readSecret)
			} else {
				password, err = readKeystorePasswordFile(passwordFile)
			}
			if err != nil {
				return err
			}
			armored, err := signer.EncryptKeystoreArmor(raw, password)
			if err != nil {
				return err
			}
			account, err := signer.NewFromBytes(raw, deps.bech32Prefix(cmd))
			if err != nil {
				return fmt.Errorf("derive keystore address: %w", err)
			}
			if err := deps.writeFile(output, armored); err != nil {
				return fmt.Errorf("write keystore %q: %w", output, err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "keystore: %s\naddress: %s\n", output, account.Address())
			return nil
		},
	}
	cmd.Flags().StringVar(&privateKeyFile, "private-key-file", "", "file containing a 32-byte hex private key; omit for hidden terminal input")
	cmd.Flags().StringVar(&passwordFile, "password-file", "", "keystore password file (mode 0600; usable as identity.keystore_password_file); omit for hidden terminal input")
	cmd.Flags().StringVar(&output, "output", "builder.keystore", "new keystore output path")
	return cmd
}

func newCreateVRFKeyCmd(deps keysCommandDeps) *cobra.Command {
	var passwordFile, output string
	cmd := &cobra.Command{
		Use:           "create-vrf-key",
		Short:         "Generate a new Builder VRF key (Ed25519) as an encrypted key file for identity.vrf_key_files",
		Args:          cobra.NoArgs,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var password []byte
			var err error
			if strings.TrimSpace(passwordFile) == "" {
				password, err = readConfirmedPassword(cmd, deps.readSecret)
			} else {
				// Same rules as identity.vrf_key_password_file, so the file can be reused there.
				password, err = dispatchdraw.ReadVRFKeyPassword(passwordFile)
			}
			if err != nil {
				return err
			}
			_, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return fmt.Errorf("generate VRF key: %w", err)
			}
			armored, err := signer.EncryptEd25519KeystoreArmor(key, password)
			if err != nil {
				return err
			}
			if err := deps.writeFile(output, armored); err != nil {
				return fmt.Errorf("write VRF key file %q: %w", output, err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "vrf_key_file: %s\nvrf_pubkey: %s\n",
				output, hex.EncodeToString(key.Public().(ed25519.PublicKey)))
			return nil
		},
	}
	cmd.Flags().StringVar(&passwordFile, "password-file", "", "VRF key password file (mode 0600, as identity.vrf_key_password_file); omit for hidden terminal input")
	cmd.Flags().StringVar(&output, "output", "vrf.keystore", "new VRF key file output path")
	return cmd
}

func readPrivateKey(cmd *cobra.Command, path string, readSecret secretReader) ([]byte, error) {
	var value []byte
	var err error
	if strings.TrimSpace(path) == "" {
		value, err = readSecret(cmd, "Private key: ")
	} else {
		value, err = os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read private key file %q: %w", path, err)
		}
	}
	if err != nil {
		return nil, err
	}
	return signer.ParsePrivateKeyHex(string(value))
}

// readKeystorePasswordFile reads the keystore password from a file, for use
// without a terminal. The trailing line break is dropped, as the daemon does
// for identity.keystore_password_file, so the same file opens the keystore
// there. The file must be a regular file that group and others cannot read,
// and must not be empty.
func readKeystorePasswordFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("keystore password file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("keystore password file %s is not a regular file", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("keystore password file %s is readable by group or others (mode %04o); use 0600", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("keystore password file: %w", err)
	}
	password := []byte(strings.TrimRight(string(raw), "\r\n"))
	if len(password) == 0 {
		return nil, fmt.Errorf("keystore password file %s is empty", path)
	}
	return password, nil
}

func readConfirmedPassword(cmd *cobra.Command, readSecret secretReader) ([]byte, error) {
	password, err := readSecret(cmd, "Keystore password: ")
	if err != nil {
		return nil, err
	}
	if len(password) == 0 {
		return nil, fmt.Errorf("keystore password must not be empty")
	}
	confirmation, err := readSecret(cmd, "Confirm keystore password: ")
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(password, confirmation) {
		return nil, fmt.Errorf("keystore passwords do not match")
	}
	return password, nil
}

func readSecretFromTerminal(cmd *cobra.Command, prompt string) ([]byte, error) {
	in, ok := cmd.InOrStdin().(*os.File)
	if !ok || !term.IsTerminal(int(in.Fd())) {
		return nil, fmt.Errorf("attached terminal required for hidden input")
	}
	if _, err := fmt.Fprint(cmd.ErrOrStderr(), prompt); err != nil {
		return nil, fmt.Errorf("write secret prompt: %w", err)
	}
	value, err := term.ReadPassword(int(in.Fd()))
	fmt.Fprintln(cmd.ErrOrStderr())
	if err != nil {
		return nil, fmt.Errorf("read hidden terminal input: %w", err)
	}
	return value, nil
}

type syncWriteCloser interface {
	io.Writer
	Sync() error
	Close() error
}

type exclusiveOpener func(string, int, os.FileMode) (syncWriteCloser, error)

func writeNewKeystoreFile(path string, data []byte) error {
	return writeNewKeystoreFileWith(path, data, func(name string, flag int, perm os.FileMode) (syncWriteCloser, error) {
		return os.OpenFile(name, flag, perm)
	}, os.Remove)
}

func writeNewKeystoreFileWith(path string, data []byte, open exclusiveOpener, remove func(string) error) (err error) {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("keystore output path is required")
	}
	f, err := open(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	complete := false
	defer func() {
		if complete {
			return
		}
		if closeErr := f.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close incomplete keystore %q: %w", path, closeErr))
		}
		if removeErr := remove(path); removeErr != nil {
			err = errors.Join(err, fmt.Errorf("remove incomplete keystore %q: %w", path, removeErr))
		}
	}()
	n, err := f.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	complete = true
	return nil
}
