package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/TrueOpen/nexus/internal/tee"
)

// Exit codes. Only exitPassed without --allow-unpinned means every claim below is proven.
const (
	exitPassed     = 0
	exitFailed     = 1 // a check failed, or a required anchor is missing
	exitUsage      = 2
	exitIncomplete = 3 // every check that ran passed, but some claims are not proven
)

// claim is one statement about the Builder and why it is, or is not, proven.
type claim struct {
	Name   string `json:"name"`
	Detail string `json:"detail"`
}

// verificationReport splits the outcome of a successful tee.VerifyAttestationBundle into what the
// hardware report proves and what it does not. Verified is true only when nothing is left unproven.
type verificationReport struct {
	Verified         bool                    `json:"verified"`
	HardwareVerified bool                    `json:"hardware_verified"`
	Proven           []claim                 `json:"proven"`
	NotProven        []claim                 `json:"not_proven"`
	SelfReported     []claim                 `json:"self_reported"`
	Result           *tee.VerificationResult `json:"result"`
}

// buildVerificationReport classifies the claims of a verified bundle. The nexus binary hash is
// computed by the software inside the VM, so a match is never evidence of which code runs: a
// modified binary can report the hash of the genuine one. The launch measurement is set by the AMD
// firmware, but covers only what is measured at launch; on clouds that load just the guest firmware
// that way (GCP included) it says nothing about the kernel, disk or nexus. It is evidence of the
// code only when the caller states that the pinned value covers the whole image.
func buildVerificationReport(opts verifyOptions, res *tee.VerificationResult) verificationReport {
	r := verificationReport{HardwareVerified: true, Result: res}
	check := func(ok bool, name, proven, notProven string) {
		if ok {
			r.Proven = append(r.Proven, claim{name, proven})
		} else {
			r.NotProven = append(r.NotProven, claim{name, notProven})
		}
	}

	check(strings.TrimSpace(opts.RootCertChainPEM) == "", "amd_root",
		"the report is signed by a chip key that chains to the embedded AMD root",
		"the report chains to the roots of --root-cert-chain, not to the embedded AMD root")
	check(res.IdentityPinned, "identity",
		"chain id, Builder address, TLS key, service key and VRF key match the expected values and are bound into the report",
		"not all five identity values were given to compare with")

	codeMissing := "neither --measurement nor a full-image statement was given; nothing shows which code runs"
	if res.MeasurementMatched {
		codeMissing = "the launch measurement matches, but it may cover only the guest firmware; pass --measurement-is-full-image " +
			"only if that value covers firmware, kernel, initrd, root filesystem and nexus"
	}
	check(res.MeasurementMatched && opts.MeasurementIsFullImage, "code",
		"the launch measurement matches a value the caller states covers the whole image, nexus included", codeMissing)

	check(res.NonceMatched, "freshness",
		"the report answers this run's challenge nonce",
		"no challenge nonce was checked; the report may be old")
	check(strings.TrimSpace(opts.MinTCBSpec) != "", "tcb_floor",
		"the platform firmware and microcode are at or above --min-tcb",
		"no --min-tcb was given; the platform may run firmware with known vulnerabilities")
	check(strings.TrimSpace(opts.CRLFile) != "", "revocation",
		"the certificates are not revoked in --crl-file",
		"no --crl-file was given; revocation was not checked")

	binaryDetail := res.BinarySHA256Hex + " (computed by the software being verified"
	if res.ReportedBinarySHA256Matched {
		binaryDetail += "; equals --binary-sha256, which is not proof"
	}
	r.SelfReported = []claim{
		{"binary_sha256", binaryDetail + ")"},
		{"security_policy", fmt.Sprintf("auto_generate_keys=%v hardware_sealing_enabled=%v (stated by the software being verified)",
			res.AutoGenerateKeys, res.HardwareSealingEnabled)},
	}
	r.Verified = len(r.NotProven) == 0
	return r
}

// exitCode is exitPassed only for a complete verification, unless the caller explicitly accepted an
// incomplete one with --allow-unpinned; the printed result and the JSON "verified" stay incomplete.
func (r verificationReport) exitCode(allowUnpinned bool) int {
	if r.Verified || allowUnpinned {
		return exitPassed
	}
	return exitIncomplete
}

func (r verificationReport) print(w io.Writer) {
	if r.Verified {
		fmt.Fprintln(w, "VERIFICATION PASSED (every claim below is proven)")
	} else {
		names := make([]string, 0, len(r.NotProven))
		for _, c := range r.NotProven {
			names = append(names, c.Name)
		}
		fmt.Fprintf(w, "VERIFICATION INCOMPLETE (the hardware report is valid; NOT proven: %s)\n", strings.Join(names, ", "))
	}
	for _, group := range []struct {
		title  string
		claims []claim
	}{
		{"proven", r.Proven},
		{"NOT proven", r.NotProven},
		{"self-reported by the machine, not evidence", r.SelfReported},
	} {
		if len(group.claims) == 0 {
			continue
		}
		fmt.Fprintf(w, "%s:\n", group.title)
		for _, c := range group.claims {
			fmt.Fprintf(w, "  %-16s %s\n", c.Name, c.Detail)
		}
	}
	fmt.Fprintln(w, "report:")
}
