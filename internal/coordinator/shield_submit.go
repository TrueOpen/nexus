package coordinator

import (
	"context"
	"log/slog"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
)

// ShieldSubmitter submits shielded pool relay transactions using the Builder's
// sequence-locked Cosmos account signer.
type ShieldSubmitter interface {
	SubmitShieldMsg(ctx context.Context, kind, typeURL string, msg proto.Message, gasLimit uint64) (chaincli.TxResult, error)
}

// NewShieldSubmitter reuses shared's sequence lock whenever the Builder account
// and chain client match, preventing sequence races with Assign/Settle txs.
func NewShieldSubmitter(
	log *slog.Logger,
	chain chaincli.Client,
	accountSigner chaincli.TxSigner,
	chainCfg config.ChainConfig,
	shared Submitter,
) ShieldSubmitter {
	if s, ok := shared.(*defaultSubmitter); ok && s.signer != nil && s.chain == chain && s.signer.Address() == accountSigner.Address() {
		return s
	}
	return &defaultSubmitter{log: log, chain: chain, hub: chain, signer: accountSigner, chainCfg: chainCfg}
}

// SubmitShieldMsg signs and broadcasts one shielded pool relay Msg.
func (s *defaultSubmitter) SubmitShieldMsg(ctx context.Context, kind, typeURL string, msg proto.Message, gasLimit uint64) (chaincli.TxResult, error) {
	if s.signer == nil {
		return chaincli.TxResult{}, prepareSubmissionError("%s: account signer is required", kind)
	}
	build := func(p chaincli.TxParams) ([]byte, error) {
		return chaincli.BuildShieldMsgTx(s.signer, s.withGas(p, gasLimit), typeURL, msg)
	}
	s.seqMu.Lock()
	defer s.seqMu.Unlock()
	return s.submitBuiltLocked(ctx, kind, typeURL, build, nil)
}
