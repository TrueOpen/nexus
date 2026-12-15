package coordinator

import (
	"context"
	"io"
	"log/slog"
	"math/big"
	"strconv"
	"testing"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/signer"
)

// pricedChain is captureChain whose node reports a minimum gas price (known false: never read).
type pricedChain struct {
	*captureChain
	price *big.Rat
	known bool
}

// noExemptionChain is a node without the V1 protocol fee exemption (I6): it refuses every
// zero-fee transaction while its price is above 0, so the Builder's fallback pays gas × price.
func noExemptionChain(c *pricedChain) *feeChain {
	return &feeChain{pricedChain: c, refuseZero: func(string) bool { return !c.known || c.price == nil || c.price.Sign() > 0 }}
}

func (c *pricedChain) ChainGasPrice(context.Context, string) (*big.Rat, bool) {
	return c.price, c.known
}

func i3BatchMsg(address string) *taskv1.MsgBatchSubmitInferReceipts {
	return &taskv1.MsgBatchSubmitInferReceipts{SubmitterAddress: address, Entries: []*taskv1.BatchReceiptEntryV1{{
		Receipt: testInferReceiptV1("trueopen1worker"), BillingStatus: taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING,
		BillingAnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED, AttestedBillingUnits: 3}}}
}

// I3 item 2: a V1 receipt batch pays its gas × the chain's minimum gas price, signed with the gas
// its caller sized from the simulation (not raised to chain.gas_limit); 0 at a price of 0, and
// the fixed fee_amount only while the chain's price was never read.
func TestI3BatchReceiptFeeIsGasTimesTheChainPrice(t *testing.T) {
	sg, err := signer.NewFromHex(testKeyHex, "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		price      string
		known      bool
		configured string
		wantFee    string // "" = no fee coin
	}{
		{"chain price 0", "0", true, "", ""},
		{"chain price 0.0025", "0.0025", true, "", "213"}, // 85,000 × 0.0025 = 212.5 → 213
		{"configured floor above the chain", "0.001", true, "0.002", "170"},
		{"chain above the configured price", "0.004", true, "0.002", "340"},
		{"chain price unknown", "", false, "", "5000"}, // fee_amount, as before
	} {
		t.Run(tc.name, func(t *testing.T) {
			priced := &pricedChain{captureChain: &captureChain{acc: chaincli.AccountInfo{AccountNumber: 7, Sequence: 42}}, known: tc.known}
			if tc.price != "" {
				priced.price, _ = new(big.Rat).SetString(tc.price)
			}
			chain := noExemptionChain(priced)
			sub := NewSignedSubmitter(slog.New(slog.NewTextHandler(io.Discard, nil)), chain, chain, sg, sg, config.ChainConfig{
				ChainID: "trueopen-localnet", GasLimit: 1_000_000, FeeDenom: "uusdc", FeeAmount: "5000", GasPrice: tc.configured,
			}).(V1ReceiptSubmitter)
			if _, err := sub.SubmitBatchReceipts(context.Background(), i3BatchMsg(sg.Address()), 85_000, nil); err != nil {
				t.Fatal(err)
			}
			_, auth := decodeBuilderTx(t, chain.broadcast[0])
			if got := auth.GetFee().GetGasLimit(); got != 85_000 {
				t.Fatalf("gas %d, want the caller's simulated 85000 (not chain.gas_limit)", got)
			}
			coins := auth.GetFee().GetAmount()
			switch {
			case tc.wantFee == "" && len(coins) != 0:
				t.Fatalf("fee %v, want none", coins)
			case tc.wantFee != "" && (len(coins) != 1 || coins[0].GetAmount() != tc.wantFee || coins[0].GetDenom() != "uusdc"):
				t.Fatalf("fee %v, want %suusdc", coins, tc.wantFee)
			}
		})
	}
}

// Every simulated transaction of the Builder is signed with its simulated gas (here a receipt
// relay, 50,000 simulated → 85,000) and pays that gas × the price.
func TestI3SimulatedGasIsNotRaisedToTheConfiguredLimit(t *testing.T) {
	sg, err := signer.NewFromHex(testKeyHex, "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	chain := noExemptionChain(&pricedChain{captureChain: &captureChain{acc: chaincli.AccountInfo{AccountNumber: 7, Sequence: 42},
		judge: func([]string) chaincli.SimResult { return chaincli.SimResult{OK: true, GasEstimate: 50_000} }},
		price: big.NewRat(1, 100), known: true})
	sub := NewSignedSubmitter(slog.New(slog.NewTextHandler(io.Discard, nil)), chain, chain, sg, sg, config.ChainConfig{
		ChainID: "trueopen-localnet", GasLimit: 1_000_000, FeeDenom: "uusdc", FeeAmount: "5000",
	})
	if _, err := sub.SubmitOpenVerify(context.Background(), chaincli.OpenVerifyTx{
		InferReceipt: testInferReceiptV1("trueopen1worker"), Submitter: sg.Address(),
	}); err != nil {
		t.Fatal(err)
	}
	_, auth := decodeBuilderTx(t, chain.broadcast[0])
	gas := auth.GetFee().GetGasLimit()
	if gas != gasWithMargin(50_000) {
		t.Fatalf("gas %d, want %d", gas, gasWithMargin(50_000))
	}
	if coins := auth.GetFee().GetAmount(); len(coins) != 1 || coins[0].GetAmount() != strconv.FormatUint((gas+99)/100, 10) {
		t.Fatalf("fee %v, want gas × 0.01 = %d", coins, (gas+99)/100)
	}
}

func TestI3TxFeeAt(t *testing.T) {
	cfg := config.ChainConfig{FeeDenom: "uusdc", FeeAmount: "5000"}
	if got := cfg.TxFeeAt(400_000, new(big.Rat), true); got != "0" {
		t.Fatalf("price 0: %s", got)
	}
	if got := cfg.TxFeeAt(400_000, nil, false); got != "5000" {
		t.Fatalf("unknown price: %s", got)
	}
	if got := cfg.TxFeeAt(400_001, big.NewRat(1, 200), true); got != "2001" {
		t.Fatalf("0.005: %s", got)
	}
}

func TestI3ParseMinGasPrices(t *testing.T) {
	for raw, want := range map[string]string{"": "0", "0uusdc": "0", "0.005000000000000000uusdc": "1/200", "0.1stake,0.0025uusdc": "1/400"} {
		prices, err := chaincli.ParseMinGasPrices(raw)
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		got := new(big.Rat)
		if p, ok := prices["uusdc"]; ok {
			got = p
		}
		if got.RatString() != want {
			t.Fatalf("%q: %s, want %s", raw, got.RatString(), want)
		}
	}
	for _, bad := range []string{"uusdc", ".5uusdc", "-1uusdc"} {
		if _, err := chaincli.ParseMinGasPrices(bad); err == nil {
			t.Fatalf("%q parsed", bad)
		}
	}
}
