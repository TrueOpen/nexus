package tee

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

type fakeTPM struct {
	got []byte
	rsp string
}

func (f *fakeTPM) Send(in []byte) ([]byte, error) {
	f.got = in
	return hex.DecodeString(f.rsp)
}

func TestResetTPMLockout(t *testing.T) {
	ok := &fakeTPM{rsp: "800200000013" + "00000000" + "00000000" + "0000010000"}
	if err := resetTPMLockout(ok); err != nil {
		t.Fatal(err)
	}
	if got, want := hex.EncodeToString(ok.got), "80020000001b000001394000000a00000009400000090000000000"; got != want {
		t.Fatalf("command %s, want %s", got, want)
	}
	if err := resetTPMLockout(&fakeTPM{rsp: "80010000000a00000921"}); !errors.Is(err, tpm2.TPMRCLockout) {
		t.Fatalf("refusal gave %v", err)
	}
	if err := resetTPMLockout(&fakeTPM{rsp: "8001"}); err == nil {
		t.Fatal("short response accepted")
	}
}
