package ingress

import (
	"github.com/TrueOpen/nexus/gen/trueopen/nexus/v1/nexusv1connect"
)

const shieldRelayReadMaxBytes = 256 << 10 // 256 KiB cap for unauthenticated shielded relay RPCs

// WithShieldRelay mounts nexus.v1.ShieldRelayService as native gRPC-only without
// wallet authentication or SDK API key interceptors.
func WithShieldRelay(handler nexusv1connect.ShieldRelayServiceHandler) Option {
	return func(s *Server) {
		s.shieldRelay = handler
	}
}
