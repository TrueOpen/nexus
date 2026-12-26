package main

import (
	"bytes"
	"os"
	"path/filepath"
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
	const tcb = "bl=4,tee=0,snp=31,ucode=225"
	type evidence struct {
		opts verifyOptions
		res  tee.VerificationResult
	}
	measured := func() evidence {
		return evidence{
			verifyOptions{MeasurementIsFullImage: true, MinTCBSpec: tcb, CRLFile: "amd.crl"},
			tee.VerificationResult{IdentityPinned: true, MeasurementMatched: true, ReportedBinarySHA256Matched: true, NonceMatched: true},
		}
	}
	google := func() evidence {
		return evidence{
			verifyOptions{MinTCBSpec: tcb, CRLFile: "amd.crl"},
			tee.VerificationResult{IdentityPinned: true, NonceMatched: true, FirmwareEndorsed: true, Platform: tee.PlatformGCE,
				BootChain: &tee.BootChainResult{Kind: tee.BootChainGCEVTPM, ImageMatched: true, ImageName: "img"}},
		}
	}

	for name, tc := range map[string]struct {
		make   func() evidence
		codeBy string
	}{"whole image in the launch measurement": {measured, byAMD}, "Compute Engine": {google, byGoogle}} {
		t.Run(name, func(t *testing.T) {
			ev := tc.make()
			got := buildVerificationReport(ev.opts, &ev.res)
			if !got.Verified || len(got.NotProven) != 0 || got.exitCode(false) != exitPassed {
				t.Fatalf("complete evidence did not pass: %+v", got)
			}
			for _, c := range got.Proven {
				want := byAMD
				if c.Name == "code" {
					want = tc.codeBy
				}
				if c.GuaranteedBy != want {
					t.Fatalf("%s is guaranteed by %q, want %q", c.Name, c.GuaranteedBy, want)
				}
			}
			var out bytes.Buffer
			got.print(&out)
			if !strings.Contains(out.String(), "VERIFICATION PASSED") || !strings.Contains(out.String(), "guaranteed by "+tc.codeBy+": ") {
				t.Fatalf("complete evidence printed %q", out.String())
			}
		})
	}

	for _, tc := range []struct {
		name    string
		make    func() evidence
		missing []string
		change  func(*evidence)
	}{
		{"only the self-reported binary hash", measured, []string{"firmware", "code"}, func(e *evidence) {
			e.opts.MeasurementIsFullImage, e.res.MeasurementMatched = false, false
		}},
		{"measurement without the full-image statement", measured, []string{"code"}, func(e *evidence) { e.opts.MeasurementIsFullImage = false }},
		{"full-image statement on Compute Engine", measured, []string{"code"}, func(e *evidence) { e.res.Platform = tee.PlatformGCE }},
		{"boot chain without a manifest", google, []string{"code"}, func(e *evidence) {
			e.res.BootChain = &tee.BootChainResult{Kind: tee.BootChainGCEVTPM}
		}},
		{"no boot chain", google, []string{"code"}, func(e *evidence) { e.res.BootChain = nil }},
		{"unknown firmware", google, []string{"firmware"}, func(e *evidence) { e.res.FirmwareEndorsed = false }},
		{"identity", google, []string{"identity"}, func(e *evidence) { e.res.IdentityPinned = false }},
		{"nonce", google, []string{"freshness"}, func(e *evidence) { e.res.NonceMatched = false }},
		{"tcb floor", google, []string{"tcb_floor"}, func(e *evidence) { e.opts.MinTCBSpec = "" }},
		{"crl", google, []string{"revocation"}, func(e *evidence) { e.opts.CRLFile = "" }},
		{"custom root", google, []string{"amd_root"}, func(e *evidence) { e.opts.RootCertChainPEM = "roots.pem" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := tc.make()
			tc.change(&ev)
			got := buildVerificationReport(ev.opts, &ev.res)
			if got.Verified || !slices.Equal(claimNames(got.NotProven), tc.missing) {
				t.Fatalf("verified=%v not_proven=%v, want only %v", got.Verified, claimNames(got.NotProven), tc.missing)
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

func TestRejectedMeasurementsFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rejected")
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m := strings.Repeat("AB", 48)
	write("# old firmware\n\n" + m + " # CVE\n")
	if got, err := loadRejectedMeasurements(path); err != nil || len(got) != 1 || got[0] != strings.ToLower(m) {
		t.Fatalf("%v, %v", got, err)
	}
	write(m + "\n" + m[2:] + "\n")
	if _, err := loadRejectedMeasurements(path); err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("unreadable line was skipped: %v", err)
	}
	if _, err := loadRejectedMeasurements(path + ".missing"); err == nil {
		t.Fatal("missing file was ignored")
	}
}
