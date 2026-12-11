// Package sublease implements ADR-0047 v4.0 three-party delegation and 2D MST
// incremental accounting on Regional Edge Nexus:
//
//	SessionKey -> SubLeaseCert (120s rolling, 30-block DRAINING freeze, atomic cap deduction)
//	           -> PreDispatchTicket + Co-Signed TokenBoundaryAttestation
//	           -> 256-tok SubStreamSegmentHeader cross-segment hash-chain verification
//	           -> 2D (fee_micro, audit_work_tokens) MST high-water DualSignedCumulativeVoucher
package sublease

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

var (
	ErrSubLeaseInvalid         = errors.New("sublease: invalid certificate or signature")
	ErrSubLeaseNotFound        = errors.New("sublease: certificate not registered")
	ErrSubLeaseEpochOutOfRange = errors.New("sublease: current epoch outside certificate rolling window")
	ErrSubLeaseDraining        = errors.New("sublease: certificate is in DRAINING freeze window (new orders forbidden)")
	ErrSubLeaseReleased        = errors.New("sublease: certificate DRAINING completed and unused cap released")
	ErrSubLeaseSeqStale        = errors.New("sublease: stale or rolled-back sublease_seq for session")
	ErrInsufficientSubLeaseCap = errors.New("sublease: remaining_cap_micro insufficient for order max_fee_micro")
	ErrTicketNotFound          = errors.New("sublease: pre-dispatch ticket not found for task")
	ErrTicketExpired           = errors.New("sublease: pre-dispatch ticket expired")
	ErrTicketCapExceeded       = errors.New("sublease: segment fee or work tokens exceed pre-dispatch ticket cap")
	ErrBrokenSegmentChain      = errors.New("sublease: broken 256-token cross-segment state hash chain")
)

// SegmentSink receives verified 256-token segment leaves for inclusion in the local 2s ShardMicrobatch.
type SegmentSink interface {
	EnqueueSegmentLeaf(leaf dispatch.MSTLeaf2D, seg dispatch.SubStreamSegmentHeader)
}

// Config configures a Regional Edge Nexus SubLease & 2D MST Voucher Manager.
type Config struct {
	ChainID            string
	NexusOperator      string
	NexusPrivKey       *secp256k1.PrivateKey
	NexusPubCompressed []byte
	SignDigestFn       func(digest [32]byte) ([]byte, error)
	SegmentSink        SegmentSink
}

// IssueTicketRequest specifies parameters for issuing a PreDispatchTicket under a SubLeaseCert.
type IssueTicketRequest struct {
	CertDigest         [32]byte
	TaskID             [32]byte
	WorkerOperator     string
	MaxFeeMicro        uint64
	MaxAuditWorkTokens uint64
	CurrentEpoch       uint64
	CurrentHeight      uint64
	ExpiryHeight       uint64
	InputPromptHash    [32]byte
}

// CoSignedTokenBoundary pairs a TokenBoundaryAttestation with both Nexus and Worker signatures.
type CoSignedTokenBoundary struct {
	Attestation dispatch.TokenBoundaryAttestation
	Digest      [32]byte
	NexusSig    []byte
	WorkerSig   []byte
}

// Verify checks both Nexus and Worker signatures on the co-signed token boundary attestation.
func (c CoSignedTokenBoundary) Verify(nexusPubCompressed, workerPubCompressed []byte) error {
	d := c.Attestation.Digest()
	if d != c.Digest {
		return errors.New("token boundary digest mismatch")
	}
	if err := dispatch.VerifyDigestSignature(nexusPubCompressed, d[:], c.NexusSig); err != nil {
		return fmt.Errorf("nexus boundary signature: %w", err)
	}
	if err := dispatch.VerifyDigestSignature(workerPubCompressed, d[:], c.WorkerSig); err != nil {
		return fmt.Errorf("worker boundary signature: %w", err)
	}
	return nil
}

// SubLeaseSnapshot exposes point-in-time accounting for a registered SubLeaseCert.
type SubLeaseSnapshot struct {
	CertDigest          [32]byte
	SessionID           [32]byte
	EpochStart          uint64
	EpochEnd            uint64
	SubLeaseSeq         uint64
	MaxCapMicro         uint64
	RemainingCapMicro   uint64
	ReservedMicro       uint64
	SettledMicro        uint64
	LeaseTotalUsedMicro uint64
	TakeoverHeight      uint64
	Status              dispatch.SubLeaseStatus
}

type subLeaseEntry struct {
	mu                  sync.Mutex
	cert                dispatch.SubLeaseCert
	digest              [32]byte
	sessionPub          []byte
	remainingCapMicro   uint64
	reservedMicro       uint64
	settledMicro        uint64
	leaseTotalUsedMicro uint64
	takeoverHeight      uint64
}

func (e *subLeaseEntry) allocationLocked() dispatch.SubLeaseAllocation {
	return dispatch.SubLeaseAllocation{
		CertDigest:     e.digest,
		NexusOperator:  e.cert.NexusOperator,
		MaxCapMicro:    e.cert.MaxCapMicro,
		SettledMicro:   e.settledMicro,
		TakeoverHeight: e.takeoverHeight,
	}
}

type taskStreamEntry struct {
	mu            sync.Mutex
	taskID        [32]byte
	certDigest    [32]byte
	ticket        dispatch.PreDispatchTicket
	ticketDigest  [32]byte
	remainingRsrv uint64
	cumFeeMicro   uint64
	cumWorkTokens uint64
	segments      []dispatch.SubStreamSegmentHeader
	boundary      *CoSignedTokenBoundary
	completed     bool
}

type workerEpochKey struct {
	certDigest     [32]byte
	workerOperator string
	epoch          uint64
}

type workerEpochStreamKey struct {
	certDigest     [32]byte
	workerOperator string
}

type workerEpochLedger struct {
	voucherSeq     uint64
	leaves         []dispatch.MSTLeaf2D
	mstRoot        dispatch.MSTNode2D
	pendingVoucher *dispatch.DualSignedCumulativeVoucher
	highVoucher    *dispatch.DualSignedCumulativeVoucher
}

type workerCumulativeState struct {
	mu             sync.Mutex
	leaseTotalFee  uint64
	leaseTotalWork uint64
	epochs         map[uint64]*workerEpochLedger
}

// Manager coordinates SubLeaseCert admission, atomic remaining_cap_micro reservations,
// DRAINING freeze enforcement, PreDispatchTicket issuance, real-time 256-tok segment
// hash-chain verification, and 2D MST high-water DualSignedCumulativeVouchers.
type Manager struct {
	chainID       string
	nexusOperator string
	nexusPub      []byte
	signFn        func([32]byte) ([]byte, error)
	sink          SegmentSink

	ticketSeq atomic.Uint64

	leasesMu      sync.RWMutex
	leases        map[[32]byte]*subLeaseEntry
	latestSeqByID map[[32]byte]uint64

	tasksMu  sync.RWMutex
	tasks    map[[32]byte]*taskStreamEntry
	tasksHex map[string]*taskStreamEntry

	vouchersMu sync.Mutex
	vouchers   map[workerEpochStreamKey]*workerCumulativeState
}

// NewManager creates a concurrent-safe SubLease & 2D MST Voucher Manager.
func NewManager(cfg Config) (*Manager, error) {
	chainID := strings.TrimSpace(cfg.ChainID)
	nexusOp := strings.TrimSpace(cfg.NexusOperator)
	if chainID == "" || nexusOp == "" {
		return nil, errors.New("sublease: chain_id and nexus_operator are required")
	}
	if _, err := dispatch.AddressBytes(nexusOp); err != nil {
		return nil, fmt.Errorf("sublease: invalid nexus_operator address: %w", err)
	}

	var pub []byte
	signFn := cfg.SignDigestFn
	if cfg.NexusPrivKey != nil {
		priv := cfg.NexusPrivKey
		pub = priv.PubKey().SerializeCompressed()
		if signFn == nil {
			signFn = func(d [32]byte) ([]byte, error) {
				return dispatch.SignDigest(priv, d), nil
			}
		}
	} else if len(cfg.NexusPubCompressed) == 33 && signFn != nil {
		pub = append([]byte(nil), cfg.NexusPubCompressed...)
	} else {
		return nil, errors.New("sublease: NexusPrivKey or (NexusPubCompressed + SignDigestFn) required")
	}

	return &Manager{
		chainID:       chainID,
		nexusOperator: nexusOp,
		nexusPub:      pub,
		signFn:        signFn,
		sink:          cfg.SegmentSink,
		leases:        make(map[[32]byte]*subLeaseEntry),
		latestSeqByID: make(map[[32]byte]uint64),
		tasks:         make(map[[32]byte]*taskStreamEntry),
		tasksHex:      make(map[string]*taskStreamEntry),
		vouchers:      make(map[workerEpochStreamKey]*workerCumulativeState),
	}, nil
}

// NexusPubKeyCompressed returns the 33-byte compressed secp256k1 public key of this Edge Nexus.
func (m *Manager) NexusPubKeyCompressed() []byte {
	return append([]byte(nil), m.nexusPub...)
}

// NexusOperator returns the bech32 operator address of this Edge Nexus.
func (m *Manager) NexusOperator() string {
	return m.nexusOperator
}

// ChainID returns the L5 chain ID bound by this SubLease Manager.
func (m *Manager) ChainID() string {
	return m.chainID
}

// TicketSeqPtr exposes the atomic PreDispatchTicket sequence counter so BlindShadowCanary
// probes share the exact same sequence space as commercial tickets.
func (m *Manager) TicketSeqPtr() *atomic.Uint64 {
	return &m.ticketSeq
}

// SetSegmentSink attaches or replaces the downstream 2s ShardMicrobatch leaf sink.
func (m *Manager) SetSegmentSink(sink SegmentSink) {
	m.leasesMu.Lock()
	m.sink = sink
	m.leasesMu.Unlock()
}

// AdmitSubLeaseCert cryptographically verifies a client/:3110/x/shield SubLeaseCert, validates
// its 2-Epoch rolling window and optional session escrow cap, and registers its spending budget.
func (m *Manager) AdmitSubLeaseCert(
	cert dispatch.SubLeaseCert,
	sessionPubCompressed []byte,
	currentEpoch uint64,
	currentHeight uint64,
	existingSessionAllocs []dispatch.SubLeaseAllocation,
	sessionEscrowMicro uint64,
) ([32]byte, error) {
	if cert.ChainID != m.chainID || cert.NexusOperator != m.nexusOperator {
		return [32]byte{}, fmt.Errorf("%w: chain_id or nexus_operator mismatch", ErrSubLeaseInvalid)
	}
	if len(sessionPubCompressed) == 0 {
		if d, dErr := cert.Digest(); dErr == nil {
			m.leasesMu.RLock()
			if existing, ok := m.leases[d]; ok {
				sessionPubCompressed = existing.sessionPub
			}
			m.leasesMu.RUnlock()
		}
	}
	if err := cert.Verify(sessionPubCompressed); err != nil {
		return [32]byte{}, fmt.Errorf("%w: %v", ErrSubLeaseInvalid, err)
	}
	if currentEpoch < cert.EpochStart || currentEpoch > cert.EpochEnd {
		return [32]byte{}, fmt.Errorf("%w: current=%d window=[%d,%d]", ErrSubLeaseEpochOutOfRange, currentEpoch, cert.EpochStart, cert.EpochEnd)
	}
	digest, err := cert.Digest()
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: %v", ErrSubLeaseInvalid, err)
	}

	m.leasesMu.Lock()
	defer m.leasesMu.Unlock()

	if existing, ok := m.leases[digest]; ok {
		existing.mu.Lock()
		status := existing.allocationLocked().StatusAtHeight(currentHeight)
		existing.mu.Unlock()
		if status == dispatch.SubLeaseStatusDraining {
			return [32]byte{}, ErrSubLeaseDraining
		}
		if status == dispatch.SubLeaseStatusReleased {
			return [32]byte{}, ErrSubLeaseReleased
		}
		return digest, nil
	}

	if lastSeq, seen := m.latestSeqByID[cert.SessionID]; seen && cert.SubLeaseSeq <= lastSeq {
		return [32]byte{}, fmt.Errorf("%w: got %d <= latest %d", ErrSubLeaseSeqStale, cert.SubLeaseSeq, lastSeq)
	}
	if sessionEscrowMicro > 0 {
		if err := dispatch.ValidateSessionSubLeaseEscrow(existingSessionAllocs, currentHeight, cert.MaxCapMicro, sessionEscrowMicro); err != nil {
			return [32]byte{}, err
		}
	}

	m.leases[digest] = &subLeaseEntry{
		cert:              cert,
		digest:            digest,
		sessionPub:        append([]byte(nil), sessionPubCompressed...),
		remainingCapMicro: cert.MaxCapMicro,
	}
	m.latestSeqByID[cert.SessionID] = cert.SubLeaseSeq
	return digest, nil
}

// MarkSubLeaseDraining initiates the 30-block (~20s) DRAINING freeze on certDigest starting at
// takeoverHeight. All new order / PreDispatchTicket requests are refused immediately, while
// already-issued PreDispatchTickets may complete segment streaming and voucher settlement.
func (m *Manager) MarkSubLeaseDraining(certDigest [32]byte, takeoverHeight uint64) error {
	if takeoverHeight == 0 {
		return errors.New("sublease: takeover_height must be > 0")
	}
	m.leasesMu.RLock()
	entry, ok := m.leases[certDigest]
	m.leasesMu.RUnlock()
	if !ok {
		return ErrSubLeaseNotFound
	}
	entry.mu.Lock()
	if entry.takeoverHeight == 0 || takeoverHeight < entry.takeoverHeight {
		entry.takeoverHeight = takeoverHeight
	}
	entry.mu.Unlock()
	return nil
}

// SnapshotSubLease returns the current accounting and lifecycle state of certDigest at currentHeight.
func (m *Manager) SnapshotSubLease(certDigest [32]byte, currentHeight uint64) (SubLeaseSnapshot, error) {
	m.leasesMu.RLock()
	entry, ok := m.leases[certDigest]
	m.leasesMu.RUnlock()
	if !ok {
		return SubLeaseSnapshot{}, ErrSubLeaseNotFound
	}
	entry.mu.Lock()
	alloc := entry.allocationLocked()
	snap := SubLeaseSnapshot{
		CertDigest:          entry.digest,
		SessionID:           entry.cert.SessionID,
		EpochStart:          entry.cert.EpochStart,
		EpochEnd:            entry.cert.EpochEnd,
		SubLeaseSeq:         entry.cert.SubLeaseSeq,
		MaxCapMicro:         entry.cert.MaxCapMicro,
		RemainingCapMicro:   entry.remainingCapMicro,
		ReservedMicro:       entry.reservedMicro,
		SettledMicro:        entry.settledMicro,
		LeaseTotalUsedMicro: entry.leaseTotalUsedMicro,
		TakeoverHeight:      entry.takeoverHeight,
		Status:              alloc.StatusAtHeight(currentHeight),
	}
	entry.mu.Unlock()
	return snap, nil
}

// IssuePreDispatchTicket validates epoch & DRAINING freeze rules, atomically deducts req.MaxFeeMicro
// from remaining_cap_micro, and signs a PreDispatchTicket authorizing req.WorkerOperator.
func (m *Manager) IssuePreDispatchTicket(req IssueTicketRequest) (dispatch.PreDispatchTicket, [32]byte, error) {
	if req.MaxFeeMicro == 0 {
		return dispatch.PreDispatchTicket{}, [32]byte{}, errors.New("sublease: max_fee_micro must be > 0")
	}
	if req.ExpiryHeight < req.CurrentHeight {
		return dispatch.PreDispatchTicket{}, [32]byte{}, errors.New("sublease: expiry_height < current_height")
	}
	if _, err := dispatch.AddressBytes(req.WorkerOperator); err != nil {
		return dispatch.PreDispatchTicket{}, [32]byte{}, fmt.Errorf("sublease: invalid worker_operator: %w", err)
	}

	m.leasesMu.RLock()
	lease, ok := m.leases[req.CertDigest]
	m.leasesMu.RUnlock()
	if !ok {
		return dispatch.PreDispatchTicket{}, [32]byte{}, ErrSubLeaseNotFound
	}

	lease.mu.Lock()
	if req.CurrentEpoch < lease.cert.EpochStart || req.CurrentEpoch > lease.cert.EpochEnd {
		lease.mu.Unlock()
		return dispatch.PreDispatchTicket{}, [32]byte{}, fmt.Errorf("%w: current=%d window=[%d,%d]",
			ErrSubLeaseEpochOutOfRange, req.CurrentEpoch, lease.cert.EpochStart, lease.cert.EpochEnd)
	}
	switch lease.allocationLocked().StatusAtHeight(req.CurrentHeight) {
	case dispatch.SubLeaseStatusDraining:
		lease.mu.Unlock()
		return dispatch.PreDispatchTicket{}, [32]byte{}, ErrSubLeaseDraining
	case dispatch.SubLeaseStatusReleased:
		lease.mu.Unlock()
		return dispatch.PreDispatchTicket{}, [32]byte{}, ErrSubLeaseReleased
	}
	if lease.remainingCapMicro < req.MaxFeeMicro {
		rem := lease.remainingCapMicro
		lease.mu.Unlock()
		return dispatch.PreDispatchTicket{}, [32]byte{}, fmt.Errorf("%w: need %d have %d", ErrInsufficientSubLeaseCap, req.MaxFeeMicro, rem)
	}

	// Atomic local cap deduction before releasing lease.mu prevents concurrent over-issuance.
	lease.remainingCapMicro -= req.MaxFeeMicro
	lease.reservedMicro += req.MaxFeeMicro
	sessionID := lease.cert.SessionID
	lease.mu.Unlock()

	seq := m.ticketSeq.Add(1)
	ticket := dispatch.PreDispatchTicket{
		ChainID:            m.chainID,
		SessionID:          sessionID,
		SubLeaseDigest:     req.CertDigest,
		NexusOperator:      m.nexusOperator,
		WorkerOperator:     req.WorkerOperator,
		TicketSeq:          seq,
		MaxFeeMicro:        req.MaxFeeMicro,
		MaxAuditWorkTokens: req.MaxAuditWorkTokens,
		IssuedHeight:       req.CurrentHeight,
		ExpiryHeight:       req.ExpiryHeight,
		InputPromptHash:    req.InputPromptHash,
	}
	td, err := ticket.Digest()
	if err != nil {
		m.refundReservation(lease, req.MaxFeeMicro)
		return dispatch.PreDispatchTicket{}, [32]byte{}, err
	}
	sig, err := m.signFn(td)
	if err != nil {
		m.refundReservation(lease, req.MaxFeeMicro)
		return dispatch.PreDispatchTicket{}, [32]byte{}, err
	}
	ticket.NexusSig = sig

	ts := &taskStreamEntry{
		taskID:        req.TaskID,
		certDigest:    req.CertDigest,
		ticket:        ticket,
		ticketDigest:  td,
		remainingRsrv: req.MaxFeeMicro,
	}
	hexID := strings.ToLower(hex.EncodeToString(req.TaskID[:]))

	m.tasksMu.Lock()
	if existing, dup := m.tasks[req.TaskID]; dup {
		m.tasksMu.Unlock()
		m.refundReservation(lease, req.MaxFeeMicro)
		return existing.ticket, existing.ticketDigest, fmt.Errorf("sublease: task %s already holds a pre-dispatch ticket", hexID)
	}
	m.tasks[req.TaskID] = ts
	m.tasksHex[hexID] = ts
	m.tasksMu.Unlock()

	return ticket, td, nil
}

func (m *Manager) refundReservation(lease *subLeaseEntry, amount uint64) {
	lease.mu.Lock()
	if lease.reservedMicro >= amount {
		lease.reservedMicro -= amount
	} else {
		lease.reservedMicro = 0
	}
	lease.remainingCapMicro += amount
	lease.mu.Unlock()
}

// CancelUnusedPreDispatchTicket releases an unused PreDispatchTicket reservation when upstream
// connection setup fails or fails over before any segment is ingested.
func (m *Manager) CancelUnusedPreDispatchTicket(taskID [32]byte) bool {
	m.tasksMu.Lock()
	ts, ok := m.tasks[taskID]
	if !ok {
		m.tasksMu.Unlock()
		return false
	}
	ts.mu.Lock()
	if len(ts.segments) > 0 || ts.completed {
		ts.mu.Unlock()
		m.tasksMu.Unlock()
		return false
	}
	refund := ts.remainingRsrv
	ts.remainingRsrv = 0
	ts.completed = true
	certDigest := ts.certDigest
	hexID := strings.ToLower(hex.EncodeToString(taskID[:]))
	delete(m.tasks, taskID)
	delete(m.tasksHex, hexID)
	ts.mu.Unlock()
	m.tasksMu.Unlock()

	if refund > 0 {
		m.leasesMu.RLock()
		lease, hasLease := m.leases[certDigest]
		m.leasesMu.RUnlock()
		if hasLease {
			lease.mu.Lock()
			if lease.reservedMicro >= refund {
				lease.reservedMicro -= refund
			} else {
				lease.reservedMicro = 0
			}
			if lease.takeoverHeight == 0 {
				lease.remainingCapMicro += refund
			}
			lease.mu.Unlock()
		}
	}
	return true
}

// HasActivePreDispatchTicket reports whether workerOperator holds a valid PreDispatchTicket for
// taskIDHex (64-hex string, optional 0x prefix). Used by Strict Task-Participant LoRA/Voice Auth!
func (m *Manager) HasActivePreDispatchTicket(taskIDHex string, workerOperator string) bool {
	cleanID := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(taskIDHex), "0x"))
	workerOperator = strings.TrimSpace(workerOperator)
	if cleanID == "" || workerOperator == "" {
		return false
	}
	m.tasksMu.RLock()
	ts, ok := m.tasksHex[cleanID]
	m.tasksMu.RUnlock()
	if !ok {
		return false
	}
	return ts.ticket.WorkerOperator == workerOperator
}

// CoSignTokenBoundary verifies the Worker's signature and ticket bounds on a TokenBoundaryAttestation
// and co-signs it with the Edge Nexus key.
func (m *Manager) CoSignTokenBoundary(
	att dispatch.TokenBoundaryAttestation,
	workerPubCompressed []byte,
	workerSig []byte,
) (CoSignedTokenBoundary, error) {
	m.tasksMu.RLock()
	ts, ok := m.tasks[att.TaskID]
	m.tasksMu.RUnlock()
	if !ok {
		return CoSignedTokenBoundary{}, ErrTicketNotFound
	}

	ts.mu.Lock()
	defer ts.mu.Unlock()

	if att.FeeMicro > ts.ticket.MaxFeeMicro {
		return CoSignedTokenBoundary{}, fmt.Errorf("%w: boundary fee %d > max %d", ErrTicketCapExceeded, att.FeeMicro, ts.ticket.MaxFeeMicro)
	}
	if ts.ticket.MaxAuditWorkTokens > 0 && att.AuditWorkTokens() > ts.ticket.MaxAuditWorkTokens {
		return CoSignedTokenBoundary{}, fmt.Errorf("%w: boundary work %d > max %d", ErrTicketCapExceeded, att.AuditWorkTokens(), ts.ticket.MaxAuditWorkTokens)
	}

	digest := att.Digest()
	if err := dispatch.VerifyDigestSignature(workerPubCompressed, digest[:], workerSig); err != nil {
		return CoSignedTokenBoundary{}, fmt.Errorf("verify worker boundary signature: %w", err)
	}
	nexusSig, err := m.signFn(digest)
	if err != nil {
		return CoSignedTokenBoundary{}, err
	}
	co := CoSignedTokenBoundary{
		Attestation: att,
		Digest:      digest,
		NexusSig:    nexusSig,
		WorkerSig:   append([]byte(nil), workerSig...),
	}
	ts.boundary = &co
	return co, nil
}

// IngestSegmentAndCoSignVoucher verifies cross-segment cryptographic continuity of a 256-tok
// SubStreamSegmentHeader (`prev_seg_hash`, `start/end_gdn_ckpt_hash`, `start/end_conv_tail_hash`,
// initial `ZERO_STATE`, and ticket cap bounds), appends the segment into the Worker-Epoch 2D
// `(fee_micro, audit_work_tokens)` Merkle-Sum Tree, asserts exact voucher-MST fee conservation,
// and co-signs the high-water DualSignedCumulativeVoucher with the Worker.
func (m *Manager) IngestSegmentAndCoSignVoucher(
	epoch uint64,
	seg dispatch.SubStreamSegmentHeader,
	workerPubCompressed []byte,
	workerSignVoucher func(voucherDigest [32]byte) ([]byte, error),
) (dispatch.DualSignedCumulativeVoucher, []dispatch.MSTProofStep2D, error) {
	m.tasksMu.RLock()
	ts, ok := m.tasks[seg.TaskID]
	m.tasksMu.RUnlock()
	if !ok {
		return dispatch.DualSignedCumulativeVoucher{}, nil, ErrTicketNotFound
	}

	m.leasesMu.RLock()
	lease, ok := m.leases[ts.certDigest]
	sink := m.sink
	m.leasesMu.RUnlock()
	if !ok {
		return dispatch.DualSignedCumulativeVoucher{}, nil, ErrSubLeaseNotFound
	}

	lease.mu.Lock()
	epochStart, epochEnd, maxCapMicro := lease.cert.EpochStart, lease.cert.EpochEnd, lease.cert.MaxCapMicro
	lease.mu.Unlock()
	if epoch < epochStart || epoch > epochEnd {
		return dispatch.DualSignedCumulativeVoucher{}, nil, fmt.Errorf("%w: current=%d window=[%d,%d]",
			ErrSubLeaseEpochOutOfRange, epoch, epochStart, epochEnd)
	}

	ts.mu.Lock()
	defer ts.mu.Unlock()

	if ts.completed {
		return dispatch.DualSignedCumulativeVoucher{}, nil, fmt.Errorf("%w: stream already terminated with EOS", ErrBrokenSegmentChain)
	}

	nextFee, err := dispatch.CheckedAddUint64(ts.cumFeeMicro, seg.FeeMicro)
	if err != nil || nextFee > ts.ticket.MaxFeeMicro {
		return dispatch.DualSignedCumulativeVoucher{}, nil, fmt.Errorf("%w: cumulative fee %d exceeds ticket max %d",
			ErrTicketCapExceeded, nextFee, ts.ticket.MaxFeeMicro)
	}
	nextWork, err := dispatch.CheckedAddUint64(ts.cumWorkTokens, seg.AuditWorkTokens)
	if err != nil || (ts.ticket.MaxAuditWorkTokens > 0 && nextWork > ts.ticket.MaxAuditWorkTokens) {
		return dispatch.DualSignedCumulativeVoucher{}, nil, fmt.Errorf("%w: cumulative work %d exceeds ticket max %d",
			ErrTicketCapExceeded, nextWork, ts.ticket.MaxAuditWorkTokens)
	}

	candidateChain := make([]dispatch.SubStreamSegmentHeader, len(ts.segments)+1)
	copy(candidateChain, ts.segments)
	candidateChain[len(ts.segments)] = seg
	if err := dispatch.ValidateSegmentChain(candidateChain, false); err != nil {
		return dispatch.DualSignedCumulativeVoucher{}, nil, fmt.Errorf("%w: %v", ErrBrokenSegmentChain, err)
	}

	// Build per-(SubLeaseDigest, Worker, Epoch) 2D MST and high-water DualSignedCumulativeVoucher
	// while tracking total SubLeaseCert spending across [EpochStart, EpochEnd] independently.
	streamKey := workerEpochStreamKey{
		certDigest:     ts.certDigest,
		workerOperator: ts.ticket.WorkerOperator,
	}
	m.vouchersMu.Lock()
	wState, exists := m.vouchers[streamKey]
	if !exists {
		wState = &workerCumulativeState{
			epochs: make(map[uint64]*workerEpochLedger),
		}
		m.vouchers[streamKey] = wState
	}
	m.vouchersMu.Unlock()

	wState.mu.Lock()
	defer wState.mu.Unlock()

	epLedger, exists := wState.epochs[epoch]
	if !exists {
		epLedger = &workerEpochLedger{}
		wState.epochs[epoch] = epLedger
	}

	leaf := seg.ToMSTLeaf()
	candidateLeaves := make([]dispatch.MSTLeaf2D, len(epLedger.leaves)+1)
	copy(candidateLeaves, epLedger.leaves)
	candidateLeaves[len(epLedger.leaves)] = leaf

	newRoot, err := dispatch.BuildMST2D(dispatch.DomainMST2DV1, candidateLeaves)
	if err != nil {
		return dispatch.DualSignedCumulativeVoucher{}, nil, err
	}
	nextLeaseTotalFee, err := dispatch.CheckedAddUint64(wState.leaseTotalFee, leaf.FeeMicro)
	if err != nil || nextLeaseTotalFee > maxCapMicro {
		return dispatch.DualSignedCumulativeVoucher{}, nil, fmt.Errorf("%w: worker lease total %d exceeds max_cap_micro %d",
			ErrInsufficientSubLeaseCap, nextLeaseTotalFee, maxCapMicro)
	}
	nextLeaseTotalWork, err := dispatch.CheckedAddUint64(wState.leaseTotalWork, leaf.AuditWorkTokens)
	if err != nil {
		return dispatch.DualSignedCumulativeVoucher{}, nil, err
	}

	// CumulativeFeeMicro, CumulativeAuditWorkTokens, and VoucherSeq on DualSignedCumulativeVoucher
	// are strictly per-(SubLeaseDigest, Worker, Epoch), guaranteeing:
	//   voucher.CumulativeFeeMicro == epLedger.mstRoot.FeeMicro
	//   voucher.CumulativeAuditWorkTokens == epLedger.mstRoot.AuditWorkTokens
	// both across multiple incremental submissions in the same Epoch and after rolling into Epoch+1!
	prevEpochFee := epLedger.mstRoot.FeeMicro
	expectedNextEpochFee, err := dispatch.CheckedAddUint64(prevEpochFee, leaf.FeeMicro)
	if err != nil {
		return dispatch.DualSignedCumulativeVoucher{}, nil, err
	}
	newEpochCumFee := expectedNextEpochFee
	newEpochCumWork := newRoot.AuditWorkTokens
	if err := dispatch.AssertVoucherMSTConservation(prevEpochFee, newEpochCumFee, leaf.FeeMicro); err != nil {
		return dispatch.DualSignedCumulativeVoucher{}, nil, err
	}
	if err := dispatch.AssertVoucherMSTConservation(0, newEpochCumFee, newRoot.FeeMicro); err != nil {
		return dispatch.DualSignedCumulativeVoucher{}, nil, err
	}

	nextVoucherSeq := epLedger.voucherSeq + 1
	voucher := dispatch.DualSignedCumulativeVoucher{
		ChainID:                   m.chainID,
		SessionID:                 ts.ticket.SessionID,
		SubLeaseDigest:            ts.certDigest,
		NexusOperator:             m.nexusOperator,
		WorkerOperator:            ts.ticket.WorkerOperator,
		Epoch:                     epoch,
		VoucherSeq:                nextVoucherSeq,
		CumulativeFeeMicro:        newEpochCumFee,
		CumulativeAuditWorkTokens: newEpochCumWork,
		EpochMSTRoot:              newRoot,
		LeafCount:                 uint64(len(candidateLeaves)),
	}
	vd, err := voucher.Digest()
	if err != nil {
		return dispatch.DualSignedCumulativeVoucher{}, nil, err
	}
	nexusSig, err := m.signFn(vd)
	if err != nil {
		return dispatch.DualSignedCumulativeVoucher{}, nil, err
	}
	voucher.NexusSig = nexusSig

	hasDualSig := false
	if workerSignVoucher != nil {
		workerSig, err := workerSignVoucher(vd)
		if err != nil {
			return dispatch.DualSignedCumulativeVoucher{}, nil, fmt.Errorf("worker sign voucher: %w", err)
		}
		voucher.WorkerSig = workerSig
		if err := voucher.VerifyDual(m.nexusPub, workerPubCompressed); err != nil {
			return dispatch.DualSignedCumulativeVoucher{}, nil, err
		}
		hasDualSig = true
	} else if len(workerPubCompressed) > 0 {
		return dispatch.DualSignedCumulativeVoucher{}, nil, errors.New("sublease: worker voucher signer callback required when worker_pubkey is provided")
	}

	proof, err := dispatch.ProveMST2D(dispatch.DomainMST2DV1, candidateLeaves, uint64(len(candidateLeaves)-1))
	if err != nil {
		return dispatch.DualSignedCumulativeVoucher{}, nil, err
	}

	// Enforce leaseTotalUsedMicro <= cert.MaxCapMicro under lease.mu before committing state.
	lease.mu.Lock()
	nextLeaseUsed, addErr := dispatch.CheckedAddUint64(lease.leaseTotalUsedMicro, seg.FeeMicro)
	if addErr != nil || nextLeaseUsed > lease.cert.MaxCapMicro {
		lease.mu.Unlock()
		return dispatch.DualSignedCumulativeVoucher{}, nil, fmt.Errorf("%w: leaseTotalUsedMicro %d exceeds max_cap_micro %d",
			ErrInsufficientSubLeaseCap, nextLeaseUsed, lease.cert.MaxCapMicro)
	}

	// Commit segment, 2D MST state, high-water voucher, and SubLease settled/remaining cap atomically.
	ts.segments = candidateChain
	ts.cumFeeMicro = nextFee
	ts.cumWorkTokens = nextWork
	var unusedRefund uint64
	if ts.remainingRsrv >= seg.FeeMicro {
		ts.remainingRsrv -= seg.FeeMicro
	} else {
		ts.remainingRsrv = 0
	}
	if seg.HasEOS {
		ts.completed = true
		unusedRefund = ts.remainingRsrv
		ts.remainingRsrv = 0
	}

	if lease.reservedMicro >= seg.FeeMicro+unusedRefund {
		lease.reservedMicro -= (seg.FeeMicro + unusedRefund)
	} else {
		lease.reservedMicro = 0
	}
	lease.settledMicro = nextLeaseUsed
	lease.leaseTotalUsedMicro = nextLeaseUsed
	if unusedRefund > 0 && lease.takeoverHeight == 0 {
		lease.remainingCapMicro += unusedRefund
	}
	lease.mu.Unlock()

	epLedger.leaves = candidateLeaves
	epLedger.mstRoot = newRoot
	epLedger.voucherSeq = nextVoucherSeq
	vCopy := voucher
	epLedger.pendingVoucher = &vCopy
	if hasDualSig {
		hwCopy := voucher
		epLedger.highVoucher = &hwCopy
	}
	wState.leaseTotalFee = nextLeaseTotalFee
	wState.leaseTotalWork = nextLeaseTotalWork

	if sink != nil {
		sink.EnqueueSegmentLeaf(leaf, seg)
	}

	return voucher, proof, nil
}

// HighWaterVoucher returns the highest verified DualSignedCumulativeVoucher for (certDigest, workerOperator, epoch).
func (m *Manager) HighWaterVoucher(certDigest [32]byte, workerOperator string, epoch uint64) (dispatch.DualSignedCumulativeVoucher, bool) {
	streamKey := workerEpochStreamKey{
		certDigest:     certDigest,
		workerOperator: strings.TrimSpace(workerOperator),
	}
	m.vouchersMu.Lock()
	wState, ok := m.vouchers[streamKey]
	m.vouchersMu.Unlock()
	if !ok {
		return dispatch.DualSignedCumulativeVoucher{}, false
	}
	wState.mu.Lock()
	defer wState.mu.Unlock()
	ep, ok := wState.epochs[epoch]
	if !ok || ep.highVoucher == nil {
		return dispatch.DualSignedCumulativeVoucher{}, false
	}
	return *ep.highVoucher, true
}
