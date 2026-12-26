package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/tee"
	"github.com/TrueOpen/nexus/internal/types"
)

type watchChain struct {
	fakeOnChainRegistry
	height  uint64
	members []string
}

func (c *watchChain) LatestHeight(context.Context) (uint64, error) { return c.height, nil }

func (c *watchChain) QueryBuilderSetAtHeight(context.Context, uint64) (chaincli.BuilderSet, error) {
	var s chaincli.BuilderSet
	for _, m := range c.members {
		s.Members = append(s.Members, types.BuilderRef{Address: m})
	}
	return s, nil
}

type watchRig struct {
	t     *testing.T
	w     *watcher
	chain *watchChain
	key   string
	dir   string
	now   time.Time
	// answer is what verifying a gateway returns; nil is a pass.
	answer map[string]error
}

func newWatchRig(t *testing.T) *watchRig {
	r := &watchRig{t: t, dir: t.TempDir(), now: time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC),
		chain: &watchChain{height: 10, members: []string{"a", "b"}}, answer: map[string]error{}}
	r.key = filepath.Join(r.dir, "key.pem")
	var out bytes.Buffer
	if rc := runCLI([]string{"release", "keygen", "--key", r.key}, &out, &out); rc != exitPassed {
		t.Fatal(out.String())
	}
	r.w = &watcher{now: func() time.Time { return r.now }, chain: r.chain, grace: 15 * time.Minute, stateFile: filepath.Join(r.dir, "state"),
		opts: verifyOptions{ChainID: "chain-1", ReleaseList: filepath.Join(r.dir, "signed.json"), ReleaseThreshold: 1, Timeout: time.Second,
			ReleaseKeys: []string{strings.TrimSpace(strings.TrimPrefix(out.String(), "public key: "))}, CRLFile: "auto"}}
	r.w.verify = func(_ context.Context, opts verifyOptions) (*tee.VerificationResult, error) {
		if opts.releases == nil {
			t.Error("a gateway is judged without the release list")
		}
		if err := r.answer[opts.BuilderAddress]; err != nil {
			return nil, err
		}
		return &tee.VerificationResult{IdentityPinned: true, NonceMatched: true, FirmwareEndorsed: true, Platform: tee.PlatformGCE,
			BootChain: &tee.BootChainResult{Kind: tee.BootChainGCEVTPM, ImageMatched: true, ImageName: "img"}}, nil
	}
	r.release(1, "")
	if err := r.w.loadState(); err != nil {
		t.Fatal(err)
	}
	return r
}

// release signs a list with the command the owner of the key uses.
func (r *watchRig) release(seq uint64, revoked string) {
	r.t.Helper()
	pcrs := map[string]string{}
	for _, i := range tee.ImagePCRs {
		pcrs[fmt.Sprint(i)] = strings.Repeat("ab", 32)
	}
	raw, _ := json.Marshal(tee.ReleaseList{SchemaVersion: tee.ReleaseListSchema, ChainID: "chain-1", Sequence: seq,
		IssuedAt: r.now, ExpiresAt: r.now.Add(48 * time.Hour), MinTCB: map[string]string{},
		Images: []tee.ReleasedImage{{Commit: strings.Repeat("a1", 20), Network: "n", Revoked: revoked,
			Manifest: tee.ImageManifest{SchemaVersion: tee.ImageManifestSchema, Name: "img", PCRs: pcrs, FirmwarePCR0: []string{strings.Repeat("ab", 32)}}}}})
	list := filepath.Join(r.dir, "list.json")
	if err := os.WriteFile(list, raw, 0o600); err != nil {
		r.t.Fatal(err)
	}
	var out bytes.Buffer
	if rc := runCLI([]string{"release", "sign", "--key", r.key, "--list", list, "--out", r.w.opts.ReleaseList}, &out, &out); rc != exitPassed {
		r.t.Fatal(out.String())
	}
}

func (r *watchRig) round(after time.Duration) *watchRound {
	r.now, r.chain.height = r.now.Add(after), r.chain.height+1
	return r.w.round(context.Background())
}

func (r *watchRig) want(round *watchRound, exit int, alert string) {
	r.t.Helper()
	if round.exitCode() != exit || (alert == "") != (len(round.Alerts) == 0) || !strings.Contains(strings.Join(round.Alerts, "\n"), alert) {
		r.t.Fatalf("exit %d, alerts %q, errors %q; want exit %d and %q", round.exitCode(), round.Alerts, round.Errors, exit, alert)
	}
}

func TestWatchReportsGateways(t *testing.T) {
	r := newWatchRig(t)
	r.want(r.round(0), exitPassed, "")

	r.answer["b"] = fmt.Errorf("the machine runs an image that release list 1 does not contain")
	r.want(r.round(time.Minute), exitFailed, "b failed: the machine runs")
	delete(r.answer, "b")
	r.want(r.round(time.Minute), exitPassed, "")

	// It attested before, so having nothing to show is reported at once.
	r.answer["a"] = errNoAttestation
	r.w.allowNone = true
	r.want(r.round(time.Minute), exitFailed, "it passed before")
	delete(r.answer, "a")
	r.want(r.round(time.Minute), exitPassed, "")

	// Unreachable and undecided are reported after the grace time, counted over both.
	r.answer["a"] = errUnreachable
	r.want(r.round(time.Minute), exitPassed, "")
	r.answer["a"] = errUndecided
	r.want(r.round(14*time.Minute), exitPassed, "")
	r.want(r.round(time.Minute), exitFailed, "a undecided")
}

func TestWatchKeepsHistoryAcrossRestartsAndSetChanges(t *testing.T) {
	r := newWatchRig(t)
	r.w.allowNone = true
	r.round(0)
	r.chain.members = []string{"b"}
	r.want(r.round(time.Minute), exitPassed, "")
	if err := r.w.saveState(); err != nil {
		t.Fatal(err)
	}
	r.w.state, r.w.releases = watchState{}, nil
	if err := r.w.loadState(); err != nil {
		t.Fatal(err)
	}
	r.chain.members, r.answer["a"] = []string{"a", "b"}, errNoAttestation
	r.want(r.round(time.Minute), exitFailed, "a no_attestation")
}

func TestWatchDoesNotTakeAnOlderReleaseList(t *testing.T) {
	r := newWatchRig(t)
	r.release(5, "")
	r.want(r.round(0), exitPassed, "")
	r.release(4, "")
	if round := r.round(time.Minute); round.exitCode() != exitIncomplete || round.ReleaseSequence != 5 || !strings.Contains(round.Errors[0], "5 was seen before") {
		t.Fatalf("%+v", round)
	}
	r.release(5, "changed")
	if round := r.round(time.Minute); !strings.Contains(strings.Join(round.Errors, ""), "two different release lists") {
		t.Fatalf("%+v", round)
	}
	// The last good list stays in use until it expires; then nothing is judged.
	if err := os.Remove(r.w.opts.ReleaseList); err != nil {
		t.Fatal(err)
	}
	if round := r.round(time.Minute); len(round.Gateways) != 2 || round.exitCode() != exitIncomplete {
		t.Fatalf("%+v", round)
	}
	if round := r.round(72 * time.Hour); round.exitCode() != exitIncomplete || !strings.Contains(strings.Join(round.Errors, ""), "expired") {
		t.Fatalf("%+v", round)
	}
}

func TestWatchNoticesAChainNodeThatStandsStill(t *testing.T) {
	r := newWatchRig(t)
	r.round(0)
	r.chain.height--
	if round := r.round(time.Minute); round.exitCode() != exitIncomplete {
		t.Fatalf("%+v", round)
	}
}

func TestReleaseKeyIsNotOverwritten(t *testing.T) {
	r := newWatchRig(t)
	var out bytes.Buffer
	if rc := runCLI([]string{"release", "keygen", "--key", r.key}, &out, &out); rc != exitFailed {
		t.Fatalf("rc %d: %s", rc, out.String())
	}
	out.Reset()
	if rc := runCLI([]string{"release", "show", "--list", r.w.opts.ReleaseList, "--release-key", r.w.opts.ReleaseKeys[0]}, &out, &out); rc != exitPassed || !strings.Contains(out.String(), `"chain_id":"chain-1"`) {
		t.Fatalf("rc %d: %s", rc, out.String())
	}
}
