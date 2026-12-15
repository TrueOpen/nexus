package coordinator

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/signer"
)

// The receipt is signed with the simulated gas plus margin (the 200000 default ran out on a
// 32-token receipt that used 200356; since I3 also when that is below chain.gas_limit), and with
// chain.gas_limit when the simulation is refused or unavailable.
func TestInferReceiptGasFollowsTheSimulation(t *testing.T) {
	sg, err := signer.NewFromHex(testKeyHex, "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		judge func([]string) chaincli.SimResult
		err   error
		want  uint64
	}{
		{"above the configured limit", func([]string) chaincli.SimResult { return chaincli.SimResult{OK: true, GasEstimate: 200_356} }, nil,
			gasWithMargin(200_356)},
		{"below the configured limit", func([]string) chaincli.SimResult { return chaincli.SimResult{OK: true, GasEstimate: 50_000} }, nil,
			gasWithMargin(50_000)},
		{"refused in simulation", func([]string) chaincli.SimResult {
			return chaincli.SimResult{OK: false, Error: "failed to execute message"}
		}, nil, 200_000},
		{"simulation unavailable", nil, errors.New("node unreachable"), 200_000},
		{"capped", func([]string) chaincli.SimResult { return chaincli.SimResult{OK: true, GasEstimate: 1 << 40} }, nil, estimatedGasCap},
	} {
		t.Run(tc.name, func(t *testing.T) {
			chain := &captureChain{acc: chaincli.AccountInfo{AccountNumber: 7, Sequence: 42}, judge: tc.judge, simulateErr: tc.err}
			sub := NewSignedSubmitter(slog.New(slog.NewTextHandler(io.Discard, nil)), chain, chain, sg, sg, config.ChainConfig{
				ChainID: "trueopen-localnet", GasLimit: 200000, FeeDenom: "utrueopen", FeeAmount: "5000",
			})
			res, err := sub.SubmitOpenVerify(context.Background(), chaincli.OpenVerifyTx{
				InferReceipt: testInferReceiptV1("trueopen1worker"), Submitter: sg.Address(),
			})
			if err != nil || res.Code != 0 || len(chain.broadcast) != 1 {
				t.Fatalf("SubmitOpenVerify: res=%+v err=%v broadcasts=%d", res, err, len(chain.broadcast))
			}
			_, auth := decodeBuilderTx(t, chain.broadcast[0])
			if got := auth.GetFee().GetGasLimit(); got != tc.want {
				t.Fatalf("gas_limit = %d, want %d", got, tc.want)
			}
		})
	}
}

func gasWithMargin(simulated uint64) uint64 {
	return uint64(float64(simulated)*estimatedGasMargin) + estimatedGasHeadroom
}

// A Verifier handraise proposal is signed with the gas its own simulation calls for: three
// handraises used 200090 gas, so the 200000 default ran the proposal out of gas on chain and no
// Verifier set ever formed.
func TestVerifierHandraiseProposalGasFollowsTheSimulation(t *testing.T) {
	sg, err := signer.NewFromHex(testKeyHex, "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	chain := &captureChain{acc: chaincli.AccountInfo{AccountNumber: 7, Sequence: 42},
		judge: func([]string) chaincli.SimResult { return chaincli.SimResult{OK: true, GasEstimate: 200_090} }}
	sub := NewSignedSubmitter(slog.New(slog.NewTextHandler(io.Discard, nil)), chain, chain, sg, sg, config.ChainConfig{ChainID: "trueopen-localnet", GasLimit: 200000})
	taskID := strings.Repeat("1a", 32)
	if _, err := sub.SubmitVerifierHandraises(context.Background(), chaincli.OpenVerifyTx{
		TaskID: taskID, VerifierHandraises: testVerifierHandraises(taskID, t), Submitter: sg.Address(),
	}); err != nil {
		t.Fatalf("SubmitVerifierHandraises: %v", err)
	}
	_, auth := decodeBuilderTx(t, chain.broadcast[0])
	if got, want := auth.GetFee().GetGasLimit(), gasWithMargin(200_090); got != want {
		t.Fatalf("gas_limit = %d, want %d", got, want)
	}
}

// slowSimChain stands for a node whose Simulate hangs until the caller gives up.
type slowSimChain struct{ *captureChain }

func (c slowSimChain) Simulate(ctx context.Context, _ []byte) (chaincli.SimResult, error) {
	<-ctx.Done()
	return chaincli.SimResult{}, ctx.Err()
}

// A simulation that does not answer within simulateGasTimeout does not hold the sequence lock
// (which record transactions need) any longer: the message is signed with chain.gas_limit.
func TestGasSimulationGivesUpAfterItsTimeout(t *testing.T) {
	sg, err := signer.NewFromHex(testKeyHex, "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	inner := &captureChain{acc: chaincli.AccountInfo{AccountNumber: 7, Sequence: 42}}
	chain := slowSimChain{inner}
	sub := NewSignedSubmitter(slog.New(slog.NewTextHandler(io.Discard, nil)), chain, chain, sg, sg, config.ChainConfig{
		ChainID: "trueopen-localnet", GasLimit: 200000, FeeDenom: "utrueopen", FeeAmount: "5000",
	})
	start := time.Now()
	if _, err := sub.SubmitOpenVerify(context.Background(), chaincli.OpenVerifyTx{
		InferReceipt: testInferReceiptV1("trueopen1worker"), Submitter: sg.Address(),
	}); err != nil {
		t.Fatalf("SubmitOpenVerify: %v", err)
	}
	if took := time.Since(start); took > simulateGasTimeout+time.Second {
		t.Fatalf("submit took %v with a hanging simulation, want about %v", took, simulateGasTimeout)
	}
	_, auth := decodeBuilderTx(t, inner.broadcast[0])
	if got := auth.GetFee().GetGasLimit(); got != 200000 {
		t.Fatalf("gas_limit = %d, want chain.gas_limit 200000", got)
	}
}

// Settle signs with the gas its preceding SimulateSettle measured, without simulating again.
func TestSettleReusesItsSimulation(t *testing.T) {
	sg, err := signer.NewFromHex(testKeyHex, "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	chain := &captureChain{acc: chaincli.AccountInfo{AccountNumber: 7, Sequence: 42},
		judge: func([]string) chaincli.SimResult { return chaincli.SimResult{OK: true, GasEstimate: 300_000} }}
	sub := NewSignedSubmitter(slog.New(slog.NewTextHandler(io.Discard, nil)), chain, chain, sg, sg, config.ChainConfig{
		ChainID: "trueopen-localnet", GasLimit: 200000,
	})
	tx := chaincli.SettleTx{Submitter: sg.Address(), SessionID: strings.Repeat("2b", 32), TaskID: strings.Repeat("1a", 32)}
	sim, err := sub.(SettleSimulator).SimulateSettle(context.Background(), tx)
	if err != nil || !sim.OK {
		t.Fatalf("SimulateSettle = %+v, %v", sim, err)
	}
	simulations := len(chain.simulated)
	if _, err := sub.SubmitSettle(context.Background(), tx); err != nil {
		t.Fatalf("SubmitSettle: %v", err)
	}
	if len(chain.simulated) != simulations {
		t.Fatalf("SubmitSettle simulated again (%d -> %d simulations)", simulations, len(chain.simulated))
	}
	_, auth := decodeBuilderTx(t, chain.broadcast[0])
	if got, want := auth.GetFee().GetGasLimit(), gasWithMargin(300_000); got != want {
		t.Fatalf("gas_limit = %d, want %d", got, want)
	}
}
