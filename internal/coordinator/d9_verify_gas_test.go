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

// A record transaction is sized by the recorder's formula; when the simulation of exactly that
// transaction needs more (a chain state the formula was not fitted on: V1 records, longer
// histories), it is signed with the simulation's gas instead of running out and going again a
// block later at twice the gas. A formula above the simulation is kept.
func TestFormulaSizedTransactionsAreRaisedToTheirSimulation(t *testing.T) {
	sg, err := signer.NewFromHex(testKeyHex, "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		formula uint64
		sim     uint64
		want    uint64
	}{
		{"simulation above the formula", 1_111_850, 1_111_893, gasWithMargin(1_111_893)},
		{"formula above the simulation", 2_000_000, 1_000_000, 2_000_000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := &captureChain{acc: chaincli.AccountInfo{AccountNumber: 7, Sequence: 42}}
			sim := tc.sim
			chain.judge = func([]string) chaincli.SimResult { return chaincli.SimResult{OK: true, GasEstimate: sim} }
			sub := NewSignedSubmitter(slog.New(slog.NewTextHandler(io.Discard, nil)), chain, chain, sg, sg,
				config.ChainConfig{ChainID: "trueopen-localnet", GasLimit: 200000}).(*defaultSubmitter)
			if _, err := sub.SubmitRecordDispatch(context.Background(), d9RecordMsg(sg.Address()), tc.formula, nil); err != nil {
				t.Fatalf("SubmitRecordDispatch: %v", err)
			}
			_, auth := decodeBuilderTx(t, chain.broadcast[len(chain.broadcast)-1])
			if got := auth.GetFee().GetGasLimit(); got != tc.want {
				t.Fatalf("gas_limit = %d, want %d", got, tc.want)
			}
		})
	}
	// A node that cannot simulate leaves the formula.
	chain := &captureChain{acc: chaincli.AccountInfo{AccountNumber: 7, Sequence: 42}, simulateErr: errors.New("node unreachable")}
	sub := NewSignedSubmitter(slog.New(slog.NewTextHandler(io.Discard, nil)), chain, chain, sg, sg,
		config.ChainConfig{ChainID: "trueopen-localnet", GasLimit: 200000}).(*defaultSubmitter)
	if _, err := sub.SubmitRecordDispatch(context.Background(), d9RecordMsg(sg.Address()), 900_000, nil); err != nil {
		t.Fatal(err)
	}
	_, auth := decodeBuilderTx(t, chain.broadcast[0])
	if got := auth.GetFee().GetGasLimit(); got != 900_000 {
		t.Fatalf("gas_limit without a simulation = %d, want the formula 900000", got)
	}
}

// D9 round-01 #10: the simulation raises a record up to dispatch.record_gas_max and no further;
// the gas the transaction carries is what the Recorder reads back from its bytes.
func TestRecordGasRaisedNoFurtherThanTheRecordCap(t *testing.T) {
	sg, err := signer.NewFromHex(testKeyHex, "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	chain := &captureChain{acc: chaincli.AccountInfo{AccountNumber: 7, Sequence: 42}}
	chain.judge = func([]string) chaincli.SimResult { return chaincli.SimResult{OK: true, GasEstimate: 5_000_000} }
	sub := NewSignedSubmitter(slog.New(slog.NewTextHandler(io.Discard, nil)), chain, chain, sg, sg,
		config.ChainConfig{ChainID: "trueopen-localnet", GasLimit: 200000}).(*defaultSubmitter)
	SetRecordGasCap(sub, 3_000_000)
	var persisted []byte
	if _, err := sub.SubmitRecordDispatch(context.Background(), d9RecordMsg(sg.Address()), 1_000_000, func(raw []byte) error {
		persisted = append([]byte(nil), raw...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_, auth := decodeBuilderTx(t, chain.broadcast[len(chain.broadcast)-1])
	if got := auth.GetFee().GetGasLimit(); got != 3_000_000 {
		t.Fatalf("gas_limit = %d, want the record cap 3000000", got)
	}
	if got, err := chaincli.TxGasLimit(persisted); err != nil || got != 3_000_000 {
		t.Fatalf("TxGasLimit(persisted) = %d, %v; want 3000000", got, err)
	}
}

// d9RecordMsg is a record message with one takeover entry, enough for the transaction to build.
func d9RecordMsg(submitter string) *taskv1.MsgRecordDispatch {
	return &taskv1.MsgRecordDispatch{SubmitterAddress: submitter, Entries: []*taskv1.DispatchRecordEntryV1{{
		Entry: &taskv1.DispatchRecordEntryV1_Takeover{Takeover: &taskv1.TakeoverEntryV1{SignedOrder: &taskv1.SignedOrderV2{}}},
	}}}
}
