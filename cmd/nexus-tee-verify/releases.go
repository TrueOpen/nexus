package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/TrueOpen/nexus/internal/tee"
)

// Outcomes that are no statement about the gateway's attestation.
var (
	errUnreachable   = errors.New("no answer from the gateway")
	errNoAttestation = errors.New("the gateway offers no attestation")
	errUndecided     = errors.New("the verifier lacks something it needs")
)

type pinMismatchError struct{ got, want string }

func (e *pinMismatchError) Error() string {
	return fmt.Sprintf("TLS SPKI pin mismatch: peer presented %s, on-chain expected %s", e.got, e.want)
}

func addReleaseFlags(fs *flag.FlagSet, opts *verifyOptions) {
	fs.StringVar(&opts.ReleaseList, "release-list", "", "Signed list of accepted images, a file or an https URL; sets the image, the TCB floor and the firmware to refuse")
	fs.Func("release-key", "Trusted Ed25519 public key for --release-list, hex or base64 (repeatable)", func(s string) error {
		_, err := tee.ParseReleaseKey(s)
		opts.ReleaseKeys = append(opts.ReleaseKeys, s)
		return err
	})
	fs.IntVar(&opts.ReleaseThreshold, "release-threshold", 1, "How many of the --release-key keys must have signed the list")
}

// loadReleaseList returns the signed list of --release-list and the payload that was signed.
func loadReleaseList(ctx context.Context, opts verifyOptions) (*tee.ReleaseList, []byte, error) {
	keys := make([]ed25519.PublicKey, 0, len(opts.ReleaseKeys))
	for _, s := range opts.ReleaseKeys {
		k, err := tee.ParseReleaseKey(s)
		if err != nil {
			return nil, nil, err
		}
		keys = append(keys, k)
	}
	var raw []byte
	var err error
	if strings.HasPrefix(opts.ReleaseList, "https://") {
		raw, err = download(ctx, opts.ReleaseList, tee.MaxSignedReleaseListBytes)
	} else {
		raw, err = os.ReadFile(opts.ReleaseList)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read --release-list: %w", err)
	}
	return tee.OpenReleaseList(raw, keys, opts.ReleaseThreshold)
}

// download fetches a document whose signature the caller checks. A failure says nothing about the
// gateway.
func download(ctx context.Context, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUndecided, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 && resp.StatusCode < 500 && resp.StatusCode != http.StatusTooManyRequests {
		// The document does not exist. The gateway chooses which one is asked for, so this counts
		// against it.
		return nil, fmt.Errorf("GET %s returned HTTP %d", url, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: GET %s returned HTTP %d", errUndecided, url, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUndecided, err)
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", errUndecided, url, limit)
	}
	return raw, nil
}
