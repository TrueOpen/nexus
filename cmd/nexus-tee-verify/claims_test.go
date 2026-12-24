package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/TrueOpen/nexus/internal/tee"
)

func claimNames(claims []claim) []string {
	names := make([]string, 0, len(claims))
	for _, c := range claims {
		names = append(names, c.Name)
	}
	return names
}

// TestVerificationReportPassesOnlyWhenEveryClaimIsProven starts from a complete verification and
// takes one piece of evidence away at a time: each must leave the result incomplete.
func TestVerificationReportPassesOnlyWhenEveryClaimIsProven(t *testing.T) {
	fullOpts := verifyOptions{MeasurementIsFullImage: true, MinTCBSpec: "bl=4,tee=0,snp=31,ucode=225", CRLFile: "amd.crl"}
	fullRes := tee.VerificationResult{IdentityPinned: true, MeasurementMatched: true, ReportedBinarySHA256Matched: true, NonceMatched: true}

	complete := buildVerificationReport(fullOpts, &fullRes)
	if !complete.Verified || len(complete.NotProven) != 0 || complete.exitCode(false) != exitPassed {
		t.Fatalf("complete evidence did not pass: %+v", complete)
	}
	var out bytes.Buffer
	complete.print(&out)
	if !strings.Contains(out.String(), "VERIFICATION PASSED") {
		t.Fatalf("complete evidence printed %q", out.String())
	}

	for _, tc := range []struct {
		name, missing string
		change        func(*verifyOptions, *tee.VerificationResult)
	}{
		{"only the self-reported binary hash", "code", func(o *verifyOptions, r *tee.VerificationResult) {
			o.MeasurementIsFullImage, r.MeasurementMatched = false, false
		}},
		{"measurement without the full-image statement", "code", func(o *verifyOptions, _ *tee.VerificationResult) {
			o.MeasurementIsFullImage = false
		}},
		{"full-image statement without a matching measurement", "code", func(_ *verifyOptions, r *tee.VerificationResult) {
			r.MeasurementMatched = false
		}},
		{"identity", "identity", func(_ *verifyOptions, r *tee.VerificationResult) { r.IdentityPinned = false }},
		{"nonce", "freshness", func(_ *verifyOptions, r *tee.VerificationResult) { r.NonceMatched = false }},
		{"tcb floor", "tcb_floor", func(o *verifyOptions, _ *tee.VerificationResult) { o.MinTCBSpec = "" }},
		{"crl", "revocation", func(o *verifyOptions, _ *tee.VerificationResult) { o.CRLFile = "" }},
		{"custom root", "amd_root", func(o *verifyOptions, _ *tee.VerificationResult) { o.RootCertChainPEM = "roots.pem" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts, res := fullOpts, fullRes
			tc.change(&opts, &res)
			got := buildVerificationReport(opts, &res)
			if got.Verified || !slices.Equal(claimNames(got.NotProven), []string{tc.missing}) {
				t.Fatalf("verified=%v not_proven=%v, want only %s", got.Verified, claimNames(got.NotProven), tc.missing)
			}
			if got.exitCode(false) != exitIncomplete || got.exitCode(true) != exitPassed {
				t.Fatalf("exit codes = %d / %d with --allow-unpinned", got.exitCode(false), got.exitCode(true))
			}
			if !slices.Contains(claimNames(got.SelfReported), "binary_sha256") {
				t.Fatalf("self_reported = %v, want binary_sha256", claimNames(got.SelfReported))
			}
			var out bytes.Buffer
			got.print(&out)
			if strings.Contains(out.String(), "PASSED") || !strings.Contains(out.String(), "VERIFICATION INCOMPLETE") {
				t.Fatalf("incomplete evidence printed %q", out.String())
			}
		})
	}
}

func TestMeasurementIsFullImageNeedsAMeasurement(t *testing.T) {
	var stdout, stderr bytes.Buffer
	rc := runCLI([]string{"--measurement-is-full-image", "--allow-unpinned", "--bundle-file", "unused.json"}, &stdout, &stderr)
	if rc != exitFailed || !strings.Contains(stderr.String(), "--measurement-is-full-image requires --measurement") {
		t.Fatalf("rc=%d stderr=%q", rc, stderr.String())
	}
}
