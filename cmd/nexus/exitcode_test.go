package main

import (
	"errors"
	"fmt"
	"testing"

	"github.com/TrueOpen/nexus/internal/chainreset"
	"github.com/TrueOpen/nexus/internal/tee"
)

func TestExitCodeTellsWhetherToTryAgain(t *testing.T) {
	for want, err := range map[int]error{
		1:                   errors.New("tee hardware unseal"),
		69:                  fmt.Errorf("vTPM: fetch issuer: %w: %w", tee.ErrTemporary, errors.New("dial")),
		chainreset.ExitCode: fmt.Errorf("x: %w", chainreset.ErrChainReset),
	} {
		if got := exitCode(err); got != want {
			t.Errorf("%v: exit code %d, want %d", err, got, want)
		}
	}
}
