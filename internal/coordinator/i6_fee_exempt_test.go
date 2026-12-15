package coordinator

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"math/big"
	"strconv"
	"testing"

	txv1beta1 "cosmossdk.io/api/cosmos/tx/v1beta1"
	"google.golang.org/protobuf/proto"

	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/signer"
)

// feeChain is a node at a minimum gas price that refuses a zero-fee transaction for its fee when
// refuseZero says so (the role gate failed, the per-block allowance is used up, or the chain has
// no exemption), as CheckTx does: code 13, codespace sdk, no sequence consumed.
type feeChain struct {
	*pricedChain
	refuseZero func(typeURL string) bool
	refused    int
}

func (c *feeChain) BroadcastTx(ctx context.Context, tx []byte) (chaincli.TxResult, error) {
	var raw txv1beta1.TxRaw
	var body txv1beta1.TxBody
	var auth txv1beta1.AuthInfo
	if proto.Unmarshal(tx, &raw) == nil && proto.Unmarshal(raw.BodyBytes, &body) == nil && proto.Unmarshal(raw.AuthInfoBytes, &auth) == nil &&
		len(auth.GetFee().GetAmount()) == 0 && len(body.GetMessages()) > 0 && c.refuseZero != nil && c.refuseZero(body.GetMessages()[0].GetTypeUrl()) {
		c.refused++
		return chaincli.TxResult{Code: 13, Codespace: "sdk", RawLog: "insufficient fees; got:  required: 425uusdc: insufficient fee"}, nil
	}
	return c.pricedChain.BroadcastTx(ctx, tx)
}

func newFeeChain(price *big.Rat) *feeChain {
	return &feeChain{pricedChain: &pricedChain{captureChain: &captureChain{acc: chaincli.AccountInfo{AccountNumber: 7, Sequence: 42}}, price: price, known: true}}
}

func feeOf(t *testing.T, raw []byte) (gas uint64, fee string) {
	t.Helper()
	_, auth := decodeBuilderTx(t, raw)
	coins := auth.GetFee().GetAmount()
	switch len(coins) {
	case 0:
		return auth.GetFee().GetGasLimit(), ""
	case 1:
		if coins[0].GetDenom() != "uusdc" {
			t.Fatalf("fee denom %s", coins[0].GetDenom())
		}
		return auth.GetFee().GetGasLimit(), coins[0].GetAmount()
	}
	t.Fatalf("fee %v", coins)
	return 0, ""
}

func feeSubmitter(t *testing.T, chain *feeChain) (*defaultSubmitter, string) {
	t.Helper()
	sg, err := signer.NewFromHex(testKeyHex, "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	sub := NewSignedSubmitter(slog.New(slog.NewTextHandler(io.Discard, nil)), chain, chain, sg, sg, config.ChainConfig{
		ChainID: "trueopen-localnet", GasLimit: 1_000_000, FeeDenom: "uusdc", FeeAmount: "5000",
	}).(*defaultSubmitter)
	return sub, sg.Address()
}

// The Builder's V1 protocol types are the Builder entries of the chain's role table.
func TestI6ProtocolFeeExemptTypes(t *testing.T) {
	for _, url := range []string{
		"/task.v1.MsgRecordDispatch", "/task.v1.MsgBatchSubmitInferReceipts", "/task.v1.MsgSubmitInferReceipt",
		"/task.v1.MsgAttestSlowReceipts", "/task.v1.MsgBatchAttestMaterialReceipts", "/task.v1.MsgBuilderHeartbeat",
		"/task.v1.MsgSetInfraOutage", "/task.v1.MsgResolveMaterialDispute", "/task.v1.MsgBatchSubmitVerifyCommit",
		"/task.v1.MsgBatchSubmitVerifyResult", "/task.v1.MsgCommitProbeBatchRoot", "/task.v1.MsgRevealProbeTask",
		"/task.v1.MsgDeclareProbeBatch", "/task.v1.MsgReportProbeRefusal", "/task.v1.MsgRespondDispatchChallenge",
		"/task.v1.MsgRebutDispatchCompensation",
	} {
		if !chaincli.ProtocolFeeExempt(url) {
			t.Fatalf("%s is not exempt", url)
		}
	}
	for _, url := range []string{
		"/hub.v1.MsgRegisterBuilder", "/hub.v1.MsgUpdateServiceDescriptor", "/hub.v1.MsgBatchConfirmModelSupport",
		"/hub.v1.MsgRegisterVrfKey", "/task.v1.MsgSettleTask", "/task.v1.MsgSweepDeadline", "/task.v1.MsgSubmitVerifierHandraises",
		"/task.v1.MsgSubmitVerifyCommit", "/shield.v1.MsgWithdrawShield", "/cosmos.bank.v1beta1.MsgSend",
	} {
		if chaincli.ProtocolFeeExempt(url) {
			t.Fatalf("%s is exempt", url)
		}
	}
	if !chaincli.InsufficientFee(chaincli.TxResult{Code: 13, Codespace: "sdk"}) || chaincli.InsufficientFee(chaincli.TxResult{Code: 13, Codespace: "task"}) ||
		chaincli.InsufficientFee(chaincli.TxResult{Code: 32, Codespace: "sdk"}) {
		t.Fatal("InsufficientFee")
	}
}

// At a price above 0 a protocol transaction carries no fee coin; an ordinary one (here a service
// descriptor update) pays ceil(gas × price).
func TestI6ProtocolTransactionsCarryNoFee(t *testing.T) {
	chain := newFeeChain(big.NewRat(1, 200)) // 0.005
	sub, address := feeSubmitter(t, chain)
	if _, err := sub.SubmitBatchReceipts(context.Background(), i3BatchMsg(address), 85_000, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := sub.SubmitMsg(context.Background(), "MsgBuilderHeartbeat", "/task.v1.MsgBuilderHeartbeat",
		&taskv1.MsgBuilderHeartbeat{BuilderAddress: address, ClientHeight: 3}); err != nil {
		t.Fatal(err)
	}
	if _, err := sub.SubmitMsg(context.Background(), "MsgUpdateServiceDescriptor", chaincli.TypeURLMsgUpdateServiceDescriptor,
		&hubv1.MsgUpdateServiceDescriptor{}); err != nil {
		t.Fatal(err)
	}
	if len(chain.broadcast) != 3 {
		t.Fatalf("%d broadcasts", len(chain.broadcast))
	}
	for i := 0; i < 2; i++ {
		if gas, fee := feeOf(t, chain.broadcast[i]); fee != "" || gas == 0 {
			t.Fatalf("protocol tx %d: gas %d fee %q, want a gas limit and no fee", i, gas, fee)
		}
	}
	if gas, fee := feeOf(t, chain.broadcast[2]); fee != strconv.FormatUint((gas+199)/200, 10) {
		t.Fatalf("ordinary tx: gas %d fee %q, want ceil(gas × 0.005)", gas, fee)
	}
	if exempt, fallbacks := sub.FeeExemptionStats(); exempt != 2 || fallbacks != 0 {
		t.Fatalf("stats %d/%d", exempt, fallbacks)
	}
}

// A zero-fee protocol transaction the chain refuses for its fee goes out again at the same
// sequence paying ceil(gas × price); the sequence advances once.
func TestI6RefusedZeroFeeFallsBackToPaying(t *testing.T) {
	chain := newFeeChain(big.NewRat(1, 200))
	chain.refuseZero = func(string) bool { return true }
	sub, address := feeSubmitter(t, chain)
	var persisted [][]byte
	if _, err := sub.SubmitBatchReceipts(context.Background(), i3BatchMsg(address), 85_000, func(h []byte) error {
		persisted = append(persisted, h)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if chain.refused != 1 || len(chain.broadcast) != 1 {
		t.Fatalf("refused %d, accepted %d", chain.refused, len(chain.broadcast))
	}
	if gas, fee := feeOf(t, chain.broadcast[0]); gas != 85_000 || fee != "425" {
		t.Fatalf("fallback gas %d fee %q, want 85000 and 425", gas, fee)
	}
	if len(persisted) != 2 || bytes.Equal(persisted[0], persisted[1]) {
		t.Fatalf("persisted %d hashes; the paying transaction must replace the refused one", len(persisted))
	}
	_, auth := decodeBuilderTx(t, chain.broadcast[0])
	if seq := auth.GetSignerInfos()[0].GetSequence(); seq != 42 {
		t.Fatalf("fallback signed at sequence %d, want 42", seq)
	}
	if sub.sequence != 43 {
		t.Fatalf("sequence %d after one accepted transaction", sub.sequence)
	}
	if exempt, fallbacks := sub.FeeExemptionStats(); exempt != 0 || fallbacks != 1 {
		t.Fatalf("stats %d/%d", exempt, fallbacks)
	}
	// The next one tries no fee again (a per-block allowance is transient).
	chain.refuseZero = nil
	if _, err := sub.SubmitBatchReceipts(context.Background(), i3BatchMsg(address), 85_000, nil); err != nil {
		t.Fatal(err)
	}
	if _, fee := feeOf(t, chain.broadcast[1]); fee != "" {
		t.Fatalf("second protocol tx fee %q", fee)
	}
}

// At a price of 0 nothing changes: no fee, no zero-fee attempt counted, no fallback.
func TestI6NothingChangesAtPriceZero(t *testing.T) {
	chain := newFeeChain(new(big.Rat))
	chain.refuseZero = func(string) bool { return false }
	sub, address := feeSubmitter(t, chain)
	if _, err := sub.SubmitBatchReceipts(context.Background(), i3BatchMsg(address), 85_000, nil); err != nil {
		t.Fatal(err)
	}
	if _, fee := feeOf(t, chain.broadcast[0]); fee != "" {
		t.Fatalf("fee %q", fee)
	}
	if exempt, fallbacks := sub.FeeExemptionStats(); exempt != 0 || fallbacks != 0 {
		t.Fatalf("stats %d/%d", exempt, fallbacks)
	}
}

// A dispatch record (its own submit path, persisted raw bytes) carries no fee too and falls back
// the same way.
func TestI6RecordDispatchFeeExemption(t *testing.T) {
	chain := newFeeChain(big.NewRat(1, 200))
	sub, address := feeSubmitter(t, chain)
	msg := recordMsg(address)
	if _, err := sub.SubmitRecordDispatch(context.Background(), msg, 900_000, nil); err != nil {
		t.Fatal(err)
	}
	if _, fee := feeOf(t, chain.broadcast[0]); fee != "" {
		t.Fatalf("record fee %q", fee)
	}
	chain.refuseZero = func(url string) bool { return url == chaincli.TypeURLMsgRecordDispatch }
	var raws [][]byte
	if _, err := sub.SubmitRecordDispatch(context.Background(), msg, 900_000, func(raw []byte) error {
		raws = append(raws, raw)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(raws) != 2 {
		t.Fatalf("%d persisted record transactions", len(raws))
	}
	if gas, fee := feeOf(t, raws[1]); fee != strconv.FormatUint((gas+199)/200, 10) {
		t.Fatalf("fallback record gas %d fee %q", gas, fee)
	}
}
