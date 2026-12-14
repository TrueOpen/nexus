package auditmat

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strconv"
	"testing"
	"time"
)

// TestSeaweedLargeBundleConfirmTime measures ConfirmAuditMaterialUpload for
// incompressible media bundles up to the 256 MiB envelope cap (C4 code audit
// round 2 N4). It runs only with C4_MEASURE_CONFIRM set (a list of MiB sizes
// is accepted, default "1,64,250") and logs one line per size.
func TestSeaweedLargeBundleConfirmTime(t *testing.T) {
	spec := os.Getenv("C4_MEASURE_CONFIRM")
	if spec == "" {
		t.Skip("C4_MEASURE_CONFIRM not set")
	}
	sizes := []int{1, 64, 250}
	if spec != "1" {
		sizes = nil
		for _, f := range splitComma(spec) {
			n, err := strconv.Atoi(f)
			if err != nil {
				t.Fatal(err)
			}
			sizes = append(sizes, n)
		}
	}
	for _, mib := range sizes {
		output := make([]byte, mib<<20)
		if _, err := rand.Read(output); err != nil {
			t.Fatal(err)
		}
		r := newRig(t, output, output)
		th := hex.EncodeToString(r.task)
		r.chain.mu.Lock()
		f := r.chain.facts[th]
		f.MaxPlainBytes = 300 << 20
		f.OutputHash, f.OutputSize = sha256.Sum256(output), uint64(len(output))
		r.chain.facts[th] = f
		r.chain.mu.Unlock()
		ticket, err := r.ticketFor(r.envelope, false)
		if err != nil {
			t.Fatalf("%d MiB ticket: %v", mib, err)
		}
		putStart := time.Now()
		r.put(ticket, r.envelope)
		put := time.Since(putStart)
		start := time.Now()
		out, err := r.confirm(ticket.GetUploadNonce(), r.key)
		took := time.Since(start)
		if err != nil || out.GetReceipt() == nil {
			t.Fatalf("%d MiB confirm: %v item %d", mib, err, out.GetFailedCheckItem())
		}
		t.Logf("C4_CONFIRM_MEASURE envelope_bytes=%d plain_mib=%d put_ms=%d confirm_ms=%d", len(r.envelope), mib, put.Milliseconds(), took.Milliseconds())
	}
}

func splitComma(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}
