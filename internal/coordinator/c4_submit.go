package coordinator

import (
	"context"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/nexus/internal/chaincli"
)

// MsgSubmitter sends one Builder Msg through the shared signed submitter, so
// that its account sequence is not raced (used by the C4 heartbeat and the
// audit material plane).
type MsgSubmitter interface {
	SubmitMsg(ctx context.Context, kind, typeURL string, msg proto.Message) (chaincli.TxResult, error)
	SignerAddress() string
}

// SubmitMsg wraps, signs and broadcasts one Msg.
func (s *defaultSubmitter) SubmitMsg(ctx context.Context, kind, typeURL string, msg proto.Message) (chaincli.TxResult, error) {
	return s.submitMsg(ctx, kind, typeURL, msg)
}

// SignerAddress is the account the submitter signs with.
func (s *defaultSubmitter) SignerAddress() string { return s.submitterAddress() }
