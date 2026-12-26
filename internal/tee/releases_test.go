package tee

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func testReleaseList(v *softVTPM, now time.Time) *ReleaseList {
	return &ReleaseList{
		SchemaVersion: ReleaseListSchema, ChainID: "trueopen-testnet-1", Sequence: 3,
		IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(24 * time.Hour),
		Images: []ReleasedImage{{Commit: strings.Repeat("a1", 20), Network: "testnet", Manifest: *v.manifest()}},
		MinTCB: map[string]string{"Milan": "bl=0,tee=0,snp=0,ucode=0", "Genoa": "bl=0,tee=0,snp=0,ucode=0", "Turin": "bl=0,tee=0,snp=0,ucode=0"},
	}
}

func releaseKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func TestReleaseListDecidesWhichImageIsAccepted(t *testing.T) {
	now := time.Date(2026, 12, 22, 8, 30, 0, 0, time.UTC)
	fix, v := newSyntheticSNPFixture(t, true), newSoftVTPM(t, now)
	bundle, base := newBootChainBundle(t, now, fix, v)
	base.Image = nil

	verify := func(l *ReleaseList, b *AttestationBundle) error {
		e := base
		if err := l.Apply(b, &e); err != nil {
			return err
		}
		res, err := VerifyAttestationBundle(b, e)
		if err == nil && !res.BootChain.ImageMatched {
			t.Fatal("a listed image passed without being compared")
		}
		return err
	}
	if err := verify(testReleaseList(v, now), bundle); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		want   string
		change func(*ReleaseList, *AttestationBundle)
	}{
		"image not listed": {"does not contain", func(l *ReleaseList, _ *AttestationBundle) { l.Images[0].Manifest.PCRs["11"] = strings.Repeat("00", 32) }},
		"image revoked":    {"is revoked: hole", func(l *ReleaseList, _ *AttestationBundle) { l.Images[0].Revoked = "hole" }},
		"no boot chain":    {"no boot chain evidence", func(_ *ReleaseList, b *AttestationBundle) { b.BootChain = nil }},
		"firmware rejected": {"on the list of rejected ones", func(l *ReleaseList, b *AttestationBundle) {
			l.RejectedMeasurements = []RejectedMeasurement{{b.MeasurementHex, "old"}}
		}},
		"no TCB floor": {"has no min_tcb", func(l *ReleaseList, _ *AttestationBundle) { l.MinTCB = nil }},
		"TCB below floor": {"", func(l *ReleaseList, _ *AttestationBundle) {
			for p := range l.MinTCB {
				l.MinTCB[p] = "bl=255,tee=255,snp=255,ucode=255"
			}
		}},
		// Another image that claims the listed one: the quote does not cover the claim.
		"claimed PCRs not quoted": {"not the quoted ones", func(l *ReleaseList, b *AttestationBundle) {
			l.Images[0].Manifest.PCRs["11"] = strings.Repeat("00", 32)
			b.BootChain.PCRs["11"] = strings.Repeat("00", 32)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			l, b := testReleaseList(v, now), cloneJSON(t, bundle)
			tc.change(l, b)
			if err := verify(l, b); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestSignedReleaseList(t *testing.T) {
	now := time.Date(2026, 12, 22, 8, 30, 0, 0, time.UTC)
	list := testReleaseList(newSoftVTPM(t, now), now)
	payload, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	a, b, other := releaseKey(1), releaseKey(2), releaseKey(3)
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	sign := func(payload []byte, keys ...ed25519.PrivateKey) []byte {
		s := &SignedReleaseList{Payload: payload}
		for _, k := range keys {
			if err := SignReleaseList(s, k); err != nil {
				t.Fatal(err)
			}
		}
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	open := func(raw []byte, threshold int, keys ...ed25519.PublicKey) error {
		_, _, err := OpenReleaseList(raw, keys, threshold)
		return err
	}
	if err := open(sign(payload, a), 1, pub(a)); err != nil {
		t.Fatal(err)
	}
	if err := open(sign(payload, a, b), 2, pub(a), pub(b)); err != nil {
		t.Fatal(err)
	}
	changed := &SignedReleaseList{}
	if err := json.Unmarshal(sign(payload, a), changed); err != nil {
		t.Fatal(err)
	}
	changed.Payload = bytes.Replace(changed.Payload, []byte(`"sequence":3`), []byte(`"sequence":4`), 1)
	changedRaw, _ := json.Marshal(changed)
	for name, err := range map[string]error{
		"signed by another key":            open(sign(payload, other), 1, pub(a)),
		"one signature of two":             open(sign(payload, a), 2, pub(a), pub(b)),
		"one signer counted twice":         open(sign(payload, a, a), 2, pub(a), pub(a), pub(b)),
		"payload changed after signing":    open(changedRaw, 1, pub(a)),
		"no trusted key":                   open(sign(payload, a), 1),
		"threshold of zero":                open(sign(payload, a), 0, pub(a)),
		"an unsigned list":                 open(payload, 1, pub(a)),
		"a field this version cannot read": SignReleaseList(&SignedReleaseList{Payload: bytes.Replace(payload, []byte(`{"schema_version"`), []byte(`{"later":1,"schema_version"`), 1)}, a),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A signature over the same bytes for another purpose does not count.
	bare := &SignedReleaseList{Payload: payload, Signatures: []ReleaseListSignature{{hex.EncodeToString(pub(a)), ed25519.Sign(a, payload)}}}
	raw, _ := json.Marshal(bare)
	if open(raw, 1, pub(a)) == nil {
		t.Error("a signature without the domain was accepted")
	}

	if err := list.CheckFor("trueopen-testnet-1", now); err != nil {
		t.Fatal(err)
	}
	if list.CheckFor("other-1", now) == nil || list.CheckFor("trueopen-testnet-1", list.ExpiresAt) == nil ||
		list.CheckFor("trueopen-testnet-1", list.IssuedAt.Add(-time.Hour)) == nil {
		t.Error("another chain, an expired list or one from the future was accepted")
	}
	for name, change := range map[string]func(*ReleaseList){
		"valid too long":       func(l *ReleaseList) { l.ExpiresAt = l.IssuedAt.Add(maxReleaseListValidity + time.Hour) },
		"sequence 0":           func(l *ReleaseList) { l.Sequence = 0 },
		"image twice":          func(l *ReleaseList) { l.Images = append(l.Images, l.Images[0]) },
		"short commit":         func(l *ReleaseList) { l.Images[0].Commit = "abc" },
		"unknown product":      func(l *ReleaseList) { l.MinTCB["Zen"] = "bl=0" },
		"short measurement":    func(l *ReleaseList) { l.RejectedMeasurements = []RejectedMeasurement{{"ab", "x"}} },
		"manifest without PCR": func(l *ReleaseList) { delete(l.Images[0].Manifest.PCRs, "11") },
	} {
		l := cloneJSON(t, list)
		change(l)
		raw, _ := json.Marshal(l)
		if _, err := ParseReleaseList(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
