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

// Who stands behind a proven claim. A verification can pass only as a whole, but its parts do not
// rest on the same party, and the output says so.
const (
	byAMD    = "AMD hardware"
	byGoogle = "Google (vTPM run by its host software)"
)

// claim is one statement about the Builder and why it is, or is not, proven.
type claim struct {
	Name         string `json:"name"`
	GuaranteedBy string `json:"guaranteed_by,omitempty"`
	Detail       string `json:"detail"`
}

// verificationReport splits the outcome of a successful tee.VerifyAttestationBundle into what the
// evidence proves and what it does not. Verified is true only when nothing is left unproven.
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
// firmware, but on Compute Engine it covers only the guest firmware; there the kernel, the command
// line, the root filesystem, nexus and its configuration are proven by the vTPM quote, which rests
// on Google. Elsewhere the measurement is evidence of the code only when the caller states that the
// pinned value covers the whole image.
func buildVerificationReport(opts verifyOptions, res *tee.VerificationResult) verificationReport {
	r := verificationReport{HardwareVerified: true, Result: res}
	check := func(ok bool, name, by, proven, notProven string) {
		if ok {
			r.Proven = append(r.Proven, claim{Name: name, GuaranteedBy: by, Detail: proven})
		} else {
			r.NotProven = append(r.NotProven, claim{Name: name, Detail: notProven})
		}
	}

	check(strings.TrimSpace(opts.RootCertChainPEM) == "", "amd_root", byAMD,
		"the report is signed by a chip key that chains to the embedded AMD root; the VM's memory is encrypted and not debuggable",
		"the report chains to the roots of --root-cert-chain, not to the embedded AMD root")

	firmwareProven := "the launch measurement equals --measurement"
	if res.FirmwareEndorsed {
		firmwareProven = "the launch measurement is a guest firmware that Google signed"
	}
	check(res.FirmwareEndorsed || res.MeasurementMatched, "firmware", byAMD, firmwareProven,
		"neither --firmware-endorsement nor --measurement was given; the guest firmware is unknown")

	fullImage := res.MeasurementMatched && opts.MeasurementIsFullImage && res.Platform != tee.PlatformGCE
	switch {
	case fullImage:
		check(true, "code", byAMD, "the launch measurement matches a value the caller states covers the whole image, nexus included", "")
	case res.BootChain != nil:
		check(res.BootChain.ImageMatched, "code", byGoogle,
			"the VM booted image "+res.BootChain.ImageName+": kernel, command line, root filesystem, nexus and its configuration, and nothing else was started or passed in",
			"the boot chain was quoted, but neither --release-list nor --image-manifest was given to compare it with")
	case res.MeasurementMatched:
		check(false, "code", "", "", "the launch measurement matches, but it may cover only the guest firmware, and there is no boot chain evidence")
	default:
		check(false, "code", "", "", "nothing shows which kernel, root filesystem, nexus or configuration runs")
	}

	check(res.IdentityPinned, "identity", byAMD,
		"chain id, Builder address, TLS key, service key and VRF key match the expected values and are bound into the report",
		"not all five identity values were given to compare with")
	check(res.NonceMatched, "freshness", byAMD,
		"the report answers this run's challenge nonce",
		"no challenge nonce was checked; the report may be old")
	check(strings.TrimSpace(opts.MinTCBSpec) != "" || opts.releases != nil, "tcb_floor", byAMD,
		"the platform firmware and microcode are at or above --min-tcb or the floor of the release list",
		"neither --min-tcb nor --release-list was given; the platform may run firmware with known vulnerabilities")
	check(strings.TrimSpace(opts.CRLFile) != "", "revocation", byAMD,
		"the AMD certificates are not revoked in --crl-file",
		"no --crl-file was given; revocation was not checked")

	binaryDetail := res.BinarySHA256Hex + " (computed by the software being verified"
	if res.ReportedBinarySHA256Matched {
		binaryDetail += "; equals --binary-sha256, which is not proof"
	}
	r.SelfReported = []claim{
		{Name: "binary_sha256", Detail: binaryDetail + ")"},
		{Name: "security_policy", Detail: fmt.Sprintf("auto_generate_keys=%v hardware_sealing_enabled=%v (stated by the software being verified)",
			res.AutoGenerateKeys, res.HardwareSealingEnabled)},
	}
	r.Verified = len(r.NotProven) == 0
	return r
}

// guarantors lists, per guaranteeing party, the names of the proven claims.
func (r verificationReport) guarantors() []string {
	var out []string
	for _, by := range []string{byAMD, byGoogle} {
		var names []string
		for _, c := range r.Proven {
			if c.GuaranteedBy == by {
				names = append(names, c.Name)
			}
		}
		if len(names) > 0 {
			out = append(out, fmt.Sprintf("  guaranteed by %s: %s", by, strings.Join(names, ", ")))
		}
	}
	return out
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
		for _, line := range r.guarantors() {
			fmt.Fprintln(w, line)
		}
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
			detail := c.Detail
			if c.GuaranteedBy != "" {
				detail += " [" + c.GuaranteedBy + "]"
			}
			fmt.Fprintf(w, "  %-16s %s\n", c.Name, detail)
		}
	}
	fmt.Fprintln(w, "report:")
}
