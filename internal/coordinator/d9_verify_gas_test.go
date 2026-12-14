package coordinator

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/signer"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// GPU1 §7 item 6 / D9: three Verifier results of a round are relayed at about the same time and
// each is simulated against the last committed state, where none of the others is in yet: every
// simulation measures the plain path (169,460 gas), but the one the block executes last also
// closes the round (291,124). Signed with the plain path's estimate (or the 200,000 default) the
// last one ran out of gas. Each result and commit is now signed with room for the closing path.
func TestVerifyAnswersAreSignedWithRoomForTheClosingPath(t *testing.T) {
	sg, err := signer.NewFromHex(testKeyHex, "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		sim     uint64
		simErr  error
		submit  func(*defaultSubmitter) error
		want    uint64
		atLeast uint64
	}{
		{"result, plain path simulated", 169_460, nil, func(s *defaultSubmitter) error {
			_, err := s.SubmitVerifyResult(context.Background(), chaincli.VerifyResultTx{Receipt: &taskv1.ResultReceiptV3{}, Submitter: sg.Address()})
			return err
		}, gasWithMargin(169_460 + verifyResultCloseGasReserve), 291_124},
		{"commit, plain path simulated", 141_840, nil, func(s *defaultSubmitter) error {
			_, err := s.SubmitVerifyCommit(context.Background(), chaincli.VerifyCommitTx{Commit: &taskv1.VerifyCommitV1{}, Submitter: sg.Address()})
			return err
		}, gasWithMargin(141_840 + verifyCommitRevealGasReserve), 201_832},
		{"result, no simulation", 0, errors.New("node unreachable"), func(s *defaultSubmitter) error {
			_, err := s.SubmitVerifyResult(context.Background(), chaincli.VerifyResultTx{Receipt: &taskv1.ResultReceiptV3{}, Submitter: sg.Address()})
			return err
		}, 400_000, 291_124},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			chain := &captureChain{acc: chaincli.AccountInfo{AccountNumber: 7, Sequence: 42}}
			if tc.simErr != nil {
				chain.simulateErr = tc.simErr
			} else {
				sim := tc.sim
				chain.judge = func([]string) chaincli.SimResult { return chaincli.SimResult{OK: true, GasEstimate: sim} }
			}
			sub := NewSignedSubmitter(slog.New(slog.NewTextHandler(io.Discard, nil)), chain, chain, sg, sg,
				config.ChainConfig{ChainID: "trueopen-localnet", GasLimit: 200000}).(*defaultSubmitter)
			if err := tc.submit(sub); err != nil {
				t.Fatalf("submit: %v", err)
			}
			_, auth := decodeBuilderTx(t, chain.broadcast[0])
			got := auth.GetFee().GetGasLimit()
			if got != tc.want {
				t.Fatalf("gas_limit = %d, want %d", got, tc.want)
			}
			if got < tc.atLeast {
				t.Fatalf("gas_limit %d is below the measured closing path %d", got, tc.atLeast)
			}
		})
	}
}
