package coordinator

import (
	"context"
	"testing"

	txv1beta1 "cosmossdk.io/api/cosmos/tx/v1beta1"
	"google.golang.org/protobuf/proto"

	shieldv1 "github.com/TrueOpen/nexus/gen/trueopen/shield/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/signer"
)

type shieldSimChain struct {
	seqChain
	simSeqs []uint64
	simResp []chaincli.SimResult
}

func (c *shieldSimChain) Simulate(_ context.Context, tx []byte) (chaincli.SimResult, error) {
	var raw txv1beta1.TxRaw
	if err := proto.Unmarshal(tx, &raw); err != nil {
		return chaincli.SimResult{}, err
	}
	var auth txv1beta1.AuthInfo
	if err := proto.Unmarshal(raw.AuthInfoBytes, &auth); err != nil {
		return chaincli.SimResult{}, err
	}
	c.simSeqs = append(c.simSeqs, auth.SignerInfos[0].Sequence)
	if len(c.simResp) > 0 {
		out := c.simResp[0]
		c.simResp = c.simResp[1:]
		return out, nil
	}
	return chaincli.SimResult{OK: true, GasEstimate: 210_000}, nil
}

func TestSimulateShieldMsgNeverMutatesSharedSequence(t *testing.T) {
	chain := &shieldSimChain{
		seqChain: seqChain{accSeq: 100},
		simResp: []chaincli.SimResult{
			{OK: false, Error: "account sequence mismatch, expected 101, got 100: incorrect account sequence"},
			{OK: true, GasEstimate: 240_000},
		},
	}
	sg, err := signer.NewFromHex(testKeyHex, "trueopen")
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	// Start with a valid cached sequence of 100 (as if mempool already has 100 -> checkState expects 101).
	sub := &defaultSubmitter{
		log:      nil, // also exercises nil-logger safety in signAndBroadcast / SubmitShieldMsg
		chain:    chain,
		hub:      chain,
		signer:   sg,
		chainCfg: config.ChainConfig{ChainID: "trueopen-localnet", GasLimit: 200_000},
		accNum:   7,
		sequence: 100,
		seqValid: true,
		seqAddr:  sg.Address(),
	}

	msg := &shieldv1.MsgWithdrawShield{SignerAddress: sg.Address()}
	sim, err := sub.SimulateShieldMsg(context.Background(), "MsgWithdrawShield", chaincli.TypeURLMsgWithdrawShield, msg, 600_000)
	if err != nil || !sim.OK || sim.GasEstimate != 240_000 {
		t.Fatalf("SimulateShieldMsg = (%+v, %v), want OK with GasEstimate=240000", sim, err)
	}
	if len(chain.simSeqs) != 2 || chain.simSeqs[0] != 100 || chain.simSeqs[1] != 101 {
		t.Fatalf("expected local retry sequences [100 101], got %v", chain.simSeqs)
	}
	if chain.accQueries != 0 {
		t.Fatalf("SimulateShieldMsg must not call AccountInfo when cache is valid, got %d", chain.accQueries)
	}
	if !sub.seqValid || sub.sequence != 100 {
		t.Fatalf("SimulateShieldMsg must NOT mutate shared sequence state: seqValid=%v sequence=%d", sub.seqValid, sub.sequence)
	}

	// Cancelled caller context must exit before broadcast without invalidating seqValid.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := sub.SubmitShieldMsg(cancelled, "MsgWithdrawShield", chaincli.TypeURLMsgWithdrawShield, msg, 600_000); err == nil {
		t.Fatalf("expected cancelled SubmitShieldMsg to return error")
	}
	if !sub.seqValid || sub.sequence != 100 || len(chain.broadcasts) != 0 {
		t.Fatalf("cancelled SubmitShieldMsg must not broadcast or invalidate seqValid: valid=%v seq=%d broadcasts=%d", sub.seqValid, sub.sequence, len(chain.broadcasts))
	}

	// Valid SubmitShieldMsg with nil logger succeeds and increments sequence cleanly.
	if res, err := sub.SubmitShieldMsg(context.Background(), "MsgWithdrawShield", chaincli.TypeURLMsgWithdrawShield, msg, 600_000); err != nil || res.Code != 0 {
		t.Fatalf("SubmitShieldMsg failed: res=%+v err=%v", res, err)
	}
	if !sub.seqValid || sub.sequence != 101 || len(chain.broadcasts) != 1 || chain.broadcasts[0] != 100 {
		t.Fatalf("unexpected post-submit state: valid=%v seq=%d broadcasts=%v", sub.seqValid, sub.sequence, chain.broadcasts)
	}
}
