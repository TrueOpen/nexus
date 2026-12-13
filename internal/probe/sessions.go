package probe

import (
	"errors"
	"io"
	"sync"
)

// Probe orders leave through two session pools (C5 §1, C5-01 通道 4): the
// shared gateway sessions every gateway user's orders use, and at least 64
// rotated direct-wallet sessions funded through relays, so that "a direct
// wallet session never carries a probe" is not true. The mix follows the
// model's real share of gateway and direct orders.
//
// A Session holds only an identifier and an opaque handle; the signing keys
// stay in the signer that owns them and never reach this package, its logs
// or its errors.

// SessionKind says which pool a session belongs to.
type SessionKind uint8

const (
	SessionGateway SessionKind = iota + 1
	SessionDirect
)

// Session is one probe session.
type Session struct {
	ID     string
	Kind   SessionKind
	Handle any // opaque to this package: the signer's reference
}

// MinDirectSessions is the smallest direct-wallet pool (C5 §1).
const MinDirectSessions = 64

// SessionPool picks the session a probe leaves through.
type SessionPool struct {
	mu      sync.Mutex
	gateway []Session
	direct  []Session
}

// NewSessionPool refuses a direct pool smaller than MinDirectSessions.
func NewSessionPool(gateway, direct []Session) (*SessionPool, error) {
	if len(gateway) == 0 || len(direct) < MinDirectSessions {
		return nil, errors.New("probe sessions: at least one gateway session and 64 direct wallet sessions are required")
	}
	for _, s := range gateway {
		if s.Kind != SessionGateway {
			return nil, errors.New("probe sessions: a direct session in the gateway pool")
		}
	}
	for _, s := range direct {
		if s.Kind != SessionDirect {
			return nil, errors.New("probe sessions: a gateway session in the direct pool")
		}
	}
	return &SessionPool{gateway: append([]Session(nil), gateway...), direct: append([]Session(nil), direct...)}, nil
}

// Pick returns a gateway session when gateway is true (from ChainPlan.Gateway,
// drawn from the real mix), else a direct one, uniformly.
func (p *SessionPool) Pick(gateway bool, random io.Reader) Session {
	p.mu.Lock()
	defer p.mu.Unlock()
	pool := p.direct
	if gateway {
		pool = p.gateway
	}
	return pool[randomBelow(random, uint64(len(pool)))]
}

// Rotate replaces the direct pool (the operator retires and funds wallets on
// its own schedule).
func (p *SessionPool) Rotate(direct []Session) error {
	if len(direct) < MinDirectSessions {
		return errors.New("probe sessions: rotation below 64 direct sessions")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.direct = append([]Session(nil), direct...)
	return nil
}
