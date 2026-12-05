package dispatcher

import (
	"sync"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// slotBook counts, per Worker, the tickets dispatched to it since its current standing handraise
// was signed: its local free slot count drops immediately on dispatch without waiting for the
// Worker to re-sign its handraise.
type slotBook struct {
	mu   sync.Mutex
	used map[string]slotUse
}

// slotUse is the dispatched count against one handraise, named by (issued_height, handraise_nonce).
type slotUse struct {
	issued, nonce uint64
	used          uint32
}

// tryDispatch atomically reports whether operator has a local free slot under current and reserves
// one slot against current's (issued_height, handraise_nonce) immediately on dispatch. Call release
// if the ticket fails to send, is rejected, or times out.
func (b *slotBook) tryDispatch(operator string, current *taskv1.StandingHandraiseV1) (hadFree bool, issued, nonce uint64) {
	if current == nil {
		return false, 0, 0
	}
	issued, nonce = current.GetIssuedHeight(), current.GetHandraiseNonce()
	b.mu.Lock()
	defer b.mu.Unlock()
	u := b.used[operator]
	if u.issued != issued || u.nonce != nonce {
		u = slotUse{issued: issued, nonce: nonce}
	}
	hadFree = u.used < current.GetFreeSlotCount()
	u.used++
	b.used[operator] = u
	return hadFree, issued, nonce
}

// release restores one slot previously reserved by tryDispatch against (issued, nonce), if the
// slotBook still tracks that handraise generation. Accepted tickets are never released so their
// slots remain consumed until the Worker signs a newer handraise.
func (b *slotBook) release(operator string, issued, nonce uint64) {
	if issued == 0 && nonce == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	u, ok := b.used[operator]
	if !ok || u.issued != issued || u.nonce != nonce || u.used == 0 {
		return
	}
	u.used--
	if u.used == 0 {
		delete(b.used, operator)
	} else {
		b.used[operator] = u
	}
}

// free is the local free slot count of operator under its current handraise; 0 without one.
func (b *slotBook) free(operator string, current *taskv1.StandingHandraiseV1) uint32 {
	if current == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	u := b.used[operator]
	if u.issued != current.GetIssuedHeight() || u.nonce != current.GetHandraiseNonce() {
		return current.GetFreeSlotCount()
	}
	if u.used >= current.GetFreeSlotCount() {
		return 0
	}
	return current.GetFreeSlotCount() - u.used
}
