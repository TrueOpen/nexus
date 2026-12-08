package shieldrelay

import (
	"context"
	"crypto/rand"
	"log/slog"
	"math"
	"math/big"
	"math/bits"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
)

const (
	// DefaultBatchWindow is the default micro-batch coalescing window when batching is enabled.
	DefaultBatchWindow = 50 * time.Millisecond
	// DefaultIdleBatchWindow is the default leading-edge delay when an idle submitter worker is available (0 = immediate dispatch).
	DefaultIdleBatchWindow = time.Duration(0)
	// DefaultMaxBatchSize is the default maximum messages packed into a single Cosmos Tx.
	DefaultMaxBatchSize = 32
)

// TxSubmitter is the base single-message simulation, broadcast, and confirmation interface
// satisfied by ChainBackend and additional relayer worker sub-account submitters.
type TxSubmitter interface {
	SimulateShieldMsg(ctx context.Context, kind, typeURL string, msg proto.Message, gasLimit uint64) (chaincli.SimResult, error)
	SubmitShieldMsg(ctx context.Context, kind, typeURL string, msg proto.Message, gasLimit uint64) (chaincli.TxResult, error)
	QueryTx(ctx context.Context, txHash []byte) (chaincli.TxResult, error)
}

// BatchTxSubmitter is an optional extension implemented by submitters capable of packing
// multiple shielded pool messages into 1 Cosmos sdk.Tx consuming 1 account sequence.
// Submitters implementing only TxSubmitter remain fully supported via automatic fallback.
type BatchTxSubmitter interface {
	TxSubmitter
	SubmitShieldBatch(ctx context.Context, msgs []chaincli.ShieldBatchMsg, gasLimit uint64) (chaincli.TxResult, error)
}

// BatchTxSimulator is an optional extension for dry-running a multi-message batch in one RPC.
type BatchTxSimulator interface {
	SimulateShieldBatch(ctx context.Context, msgs []chaincli.ShieldBatchMsg, gasLimit uint64) (chaincli.SimResult, error)
}

// RelayerWorker binds a distinct funded relayer sub-account address to its dedicated TxSubmitter.
type RelayerWorker struct {
	Address   string
	Submitter TxSubmitter
}

// BatchRequest describes one validated shielded spend message submitted to BatchCoalescer.
type BatchRequest struct {
	Kind       string
	TypeURL    string
	Msg        proto.Message
	Nullifiers [][]byte
}

// BatchOutcome reports the per-caller result of a coalesced (or direct) broadcast.
type BatchOutcome struct {
	Status          nexusv1.ShieldRelayStatusV1
	TxHash          []byte
	Code            uint32
	Reason          string
	Result          chaincli.TxResult
	MsgIndex        int
	RetainSubmitted bool
}

// BatchCoalescerConfig configures micro-batch windowing, multi-relayer worker sharding,
// and block confirmation waiting for BatchCoalescer.
type BatchCoalescerConfig struct {
	Log                  *slog.Logger
	BatchWindow          time.Duration
	IdleBatchWindow      time.Duration
	LeadingEdge          bool
	MaxBatchSize         int
	PerMsgGasLimit       uint64
	WaitConfirm          bool
	TxWait               chaincli.TxWait
	PrimarySubmitter     TxSubmitter
	AdditionalSubmitters []TxSubmitter
}

type submitterWorker struct {
	sub      TxSubmitter
	inflight atomic.Int64
}

type batchItem struct {
	ctx     context.Context
	req     BatchRequest
	nfKeys  []string
	respCh  chan BatchOutcome
	settled atomic.Bool
}

// BatchCoalescer coalesces concurrent shielded relay messages into cryptographically
// shuffled multi-message Cosmos transactions with in-batch nullifier collision prevention,
// multi-submitter worker sharding, and anti-griefing binary bisection fault isolation.
type BatchCoalescer struct {
	log             *slog.Logger
	batchWindow     time.Duration
	idleBatchWindow time.Duration
	leadingEdge     bool
	maxBatchSize    int
	perMsgGasLimit  uint64
	waitConfirm     bool
	txWait          chaincli.TxWait
	workers         []*submitterWorker
	rrCursor        atomic.Uint64
	shuffleFn       func([]*batchItem)

	mu               sync.Mutex
	closed           bool
	activeFlushes    int
	pending          []*batchItem
	activeNullifiers map[string]struct{}
	timer            *time.Timer
	timerGen         uint64
}

// NewBatchCoalescer constructs a BatchCoalescer over PrimarySubmitter and optional AdditionalSubmitters.
func NewBatchCoalescer(cfg BatchCoalescerConfig) *BatchCoalescer {
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	maxBatch := cfg.MaxBatchSize
	if maxBatch == 0 && cfg.BatchWindow > 0 {
		maxBatch = DefaultMaxBatchSize
	}
	idleWindow := cfg.IdleBatchWindow
	if idleWindow < 0 {
		idleWindow = 0
	}
	if cfg.BatchWindow > 0 && idleWindow > cfg.BatchWindow {
		idleWindow = cfg.BatchWindow
	}
	workers := make([]*submitterWorker, 0, 1+len(cfg.AdditionalSubmitters))
	if cfg.PrimarySubmitter != nil {
		workers = append(workers, &submitterWorker{sub: cfg.PrimarySubmitter})
	}
	for _, sub := range cfg.AdditionalSubmitters {
		if sub != nil {
			workers = append(workers, &submitterWorker{sub: sub})
		}
	}
	return &BatchCoalescer{
		log:              log,
		batchWindow:      cfg.BatchWindow,
		idleBatchWindow:  idleWindow,
		leadingEdge:      cfg.LeadingEdge,
		maxBatchSize:     maxBatch,
		perMsgGasLimit:   cfg.PerMsgGasLimit,
		waitConfirm:      cfg.WaitConfirm,
		txWait:           cfg.TxWait,
		workers:          workers,
		shuffleFn:        cryptoShuffleBatchItems,
		activeNullifiers: make(map[string]struct{}),
	}
}

// Close stops any pending flush timer and flushes remaining queued items immediately.
func (c *BatchCoalescer) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.stopTimerLocked()
	batch := c.pending
	c.pending = nil
	c.mu.Unlock()

	if len(batch) > 0 {
		go c.flushAllChunks(batch)
	}
}

func (c *BatchCoalescer) flushAllChunks(items []*batchItem) {
	if c.maxBatchSize <= 0 || len(items) <= c.maxBatchSize {
		c.flushBatch(items)
		return
	}
	for len(items) > 0 {
		n := c.maxBatchSize
		if n > len(items) {
			n = len(items)
		}
		chunk := items[:n:n]
		items = items[n:]
		c.flushBatch(chunk)
	}
}

func (c *BatchCoalescer) stopTimerLocked() {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	c.timerGen++
}

func (c *BatchCoalescer) armTimerLocked(d time.Duration) {
	c.stopTimerLocked()
	gen := c.timerGen
	c.timer = time.AfterFunc(d, func() {
		c.onTimerFlush(gen)
	})
}

func (c *BatchCoalescer) popPendingLocked(maxItems int) []*batchItem {
	n := len(c.pending)
	if n == 0 {
		return nil
	}
	if maxItems > 0 && n > maxItems {
		n = maxItems
	}
	batch := c.pending[:n:n]
	if n == len(c.pending) {
		c.pending = nil
		c.stopTimerLocked()
	} else {
		rem := make([]*batchItem, len(c.pending)-n)
		copy(rem, c.pending[n:])
		c.pending = rem
	}
	return batch
}

// InFlightLoad returns the total number of in-flight batch executions across all workers.
func (c *BatchCoalescer) InFlightLoad() int64 {
	var total int64
	for _, w := range c.workers {
		total += w.inflight.Load()
	}
	return total
}

func (c *BatchCoalescer) pickWorker() *submitterWorker {
	n := len(c.workers)
	if n == 0 {
		return nil
	}
	if n == 1 {
		return c.workers[0]
	}
	start := int((c.rrCursor.Add(1) - 1) % uint64(n))
	best := c.workers[start]
	bestLoad := best.inflight.Load()
	if bestLoad == 0 {
		return best
	}
	for offset := 1; offset < n; offset++ {
		cand := c.workers[(start+offset)%n]
		load := cand.inflight.Load()
		if load < bestLoad {
			best = cand
			bestLoad = load
			if bestLoad == 0 {
				break
			}
		}
	}
	return best
}

// Submit enqueues req into the current micro-batch window (or executes immediately when
// batch_window <= 0 or max_batch_size <= 1), rejecting any duplicate in-flight nullifiers
// before batch admission.
func (c *BatchCoalescer) Submit(ctx context.Context, req BatchRequest) BatchOutcome {
	if len(c.workers) == 0 {
		return BatchOutcome{
			Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason: "chain backend is not configured",
		}
	}
	if err := ctx.Err(); err != nil {
		return BatchOutcome{
			Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason: "request context cancelled",
		}
	}

	nfKeys := make([]string, len(req.Nullifiers))
	seenLocal := make(map[string]struct{}, len(req.Nullifiers))
	for i, nf := range req.Nullifiers {
		k := string(nf)
		if _, dup := seenLocal[k]; dup {
			return BatchOutcome{
				Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
				Reason: "duplicate nullifier in flight",
			}
		}
		seenLocal[k] = struct{}{}
		nfKeys[i] = k
	}

	direct := c.batchWindow <= 0 || c.maxBatchSize <= 1

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return BatchOutcome{
			Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason: "shield relay is shutting down",
		}
	}
	for _, k := range nfKeys {
		if _, busy := c.activeNullifiers[k]; busy {
			c.mu.Unlock()
			return BatchOutcome{
				Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
				Reason: "duplicate nullifier in flight",
			}
		}
	}
	for _, k := range nfKeys {
		c.activeNullifiers[k] = struct{}{}
	}

	item := &batchItem{
		ctx:    ctx,
		req:    req,
		nfKeys: nfKeys,
		respCh: make(chan BatchOutcome, 1),
	}

	if direct {
		c.mu.Unlock()
		c.executeSingleItem(item)
		return <-item.respCh
	}

	var immediateBatch []*batchItem
	if c.leadingEdge {
		if c.activeFlushes < len(c.workers) && c.idleBatchWindow <= 0 && len(c.pending) == 0 {
			// Leading-edge zero-delay dispatch: an idle submitter worker is immediately available,
			// so reserve the flush slot atomically under c.mu and dispatch with ~0ms queueing delay.
			// Concurrent requests arriving while this tx is in-flight see activeFlushes >= len(workers),
			// coalesce in c.pending, and drain immediately upon tx completion.
			c.activeFlushes++
			immediateBatch = []*batchItem{item}
		} else {
			c.pending = append(c.pending, item)
			if c.activeFlushes < len(c.workers) {
				if len(c.pending) >= c.maxBatchSize {
					immediateBatch = c.popPendingLocked(c.maxBatchSize)
					c.activeFlushes++
				} else if c.idleBatchWindow > 0 && c.timer == nil {
					c.armTimerLocked(c.idleBatchWindow)
				}
			}
		}
	} else {
		c.pending = append(c.pending, item)
		if len(c.pending) >= c.maxBatchSize {
			immediateBatch = c.popPendingLocked(len(c.pending))
			c.activeFlushes++
		} else if len(c.pending) == 1 {
			c.armTimerLocked(c.batchWindow)
		}
	}
	c.mu.Unlock()

	if len(immediateBatch) > 0 {
		go c.runManagedFlush(immediateBatch)
	}

	select {
	case out := <-item.respCh:
		return out
	case <-ctx.Done():
		if c.tryAbortPending(item) {
			return BatchOutcome{
				Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
				Reason: "request context cancelled",
			}
		}
		return <-item.respCh
	}
}

func (c *BatchCoalescer) tryAbortPending(target *batchItem) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i, it := range c.pending {
		if it == target {
			c.pending = append(c.pending[:i], c.pending[i+1:]...)
			for _, k := range target.nfKeys {
				delete(c.activeNullifiers, k)
			}
			if len(c.pending) == 0 {
				c.stopTimerLocked()
			}
			return true
		}
	}
	return false
}

func (c *BatchCoalescer) onTimerFlush(gen uint64) {
	c.mu.Lock()
	if gen != c.timerGen || len(c.pending) == 0 {
		c.mu.Unlock()
		return
	}
	c.timer = nil
	c.timerGen++
	if c.leadingEdge && c.activeFlushes >= len(c.workers) {
		c.mu.Unlock()
		return
	}
	maxPop := len(c.pending)
	if c.leadingEdge && c.maxBatchSize > 0 && maxPop > c.maxBatchSize {
		maxPop = c.maxBatchSize
	}
	batch := c.popPendingLocked(maxPop)
	c.activeFlushes++
	if c.leadingEdge && len(c.pending) > 0 && c.activeFlushes < len(c.workers) && c.idleBatchWindow > 0 {
		c.armTimerLocked(c.idleBatchWindow)
	}
	c.mu.Unlock()

	c.runManagedFlush(batch)
}

func (c *BatchCoalescer) runManagedFlush(batch []*batchItem) {
	holdingSlot := true
	defer func() {
		if holdingSlot {
			c.mu.Lock()
			c.activeFlushes--
			c.mu.Unlock()
		}
	}()

	for len(batch) > 0 {
		c.flushBatch(batch)

		c.mu.Lock()
		if !c.leadingEdge || len(c.pending) == 0 {
			c.activeFlushes--
			holdingSlot = false
			c.mu.Unlock()
			return
		}
		batch = c.popPendingLocked(c.maxBatchSize)
		if len(c.pending) > 0 && c.activeFlushes < len(c.workers) && c.idleBatchWindow > 0 && c.timer == nil {
			c.armTimerLocked(c.idleBatchWindow)
		}
		c.mu.Unlock()
	}
}

func (c *BatchCoalescer) deliverItem(item *batchItem, out BatchOutcome) {
	if !item.settled.CompareAndSwap(false, true) {
		return
	}
	if len(item.nfKeys) > 0 {
		c.mu.Lock()
		for _, k := range item.nfKeys {
			delete(c.activeNullifiers, k)
		}
		c.mu.Unlock()
	}
	item.respCh <- out
}

func cryptoShuffleBatchItems(items []*batchItem) {
	for i := len(items) - 1; i > 0; i-- {
		nBig, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			continue
		}
		j := int(nBig.Int64())
		items[i], items[j] = items[j], items[i]
	}
}

func (c *BatchCoalescer) flushBatch(items []*batchItem) {
	if len(items) == 0 {
		return
	}
	if len(items) == 1 {
		c.executeSingleItem(items[0])
		return
	}
	// Cryptographic intra-batch Fisher-Yates shuffle breaks arrival-order -> tx_msg_index correlation.
	shuffled := make([]*batchItem, len(items))
	copy(shuffled, items)
	if c.shuffleFn != nil {
		c.shuffleFn(shuffled)
	} else {
		cryptoShuffleBatchItems(shuffled)
	}
	c.executeSlice(shuffled)
}

func (c *BatchCoalescer) executeSingleItem(item *batchItem) {
	if err := item.ctx.Err(); err != nil {
		c.deliverItem(item, BatchOutcome{
			Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
			Reason: "request context cancelled",
		})
		return
	}
	worker := c.pickWorker()
	worker.inflight.Add(1)
	defer worker.inflight.Add(-1)

	var (
		res chaincli.TxResult
		err error
	)
	if batchSub, ok := worker.sub.(BatchTxSubmitter); ok {
		res, err = batchSub.SubmitShieldBatch(item.ctx, []chaincli.ShieldBatchMsg{{
			Kind:    item.req.Kind,
			TypeURL: item.req.TypeURL,
			Msg:     item.req.Msg,
		}}, c.perMsgGasLimit)
	} else {
		res, err = worker.sub.SubmitShieldMsg(item.ctx, item.req.Kind, item.req.TypeURL, item.req.Msg, c.perMsgGasLimit)
	}

	if err != nil {
		reason := "chain broadcast failed"
		if res.RawLog != "" {
			reason = chaincli.TruncateRawLog(res.RawLog)
		}
		c.log.Debug("shield relay broadcast failed", "kind", item.req.Kind, "code", res.Code, "err", err)
		c.deliverItem(item, BatchOutcome{
			Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_CHAIN,
			TxHash: res.TxHash,
			Code:   res.Code,
			Reason: reason,
		})
		return
	}
	if res.Code != 0 {
		c.deliverItem(item, BatchOutcome{
			Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_CHAIN,
			TxHash: res.TxHash,
			Code:   res.Code,
			Reason: chaincli.TruncateRawLog(res.RawLog),
		})
		return
	}
	if !c.waitConfirm {
		c.deliverItem(item, BatchOutcome{
			Status:          nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_SUBMITTED,
			TxHash:          res.TxHash,
			Result:          res,
			MsgIndex:        0,
			RetainSubmitted: true,
		})
		return
	}

	waitCfg := c.txWait
	waitCfg.Kind = item.req.Kind
	waitCfg.TaskID = ""
	// Pass nil logger so WaitTx / LogTxFailure never emits WARN logs containing tx_hash.
	committed, waitErr := chaincli.WaitTx(item.ctx, nil, worker.sub, res.TxHash, waitCfg)
	if waitErr != nil {
		c.deliverItem(item, BatchOutcome{
			Status:          nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_SUBMITTED,
			TxHash:          res.TxHash,
			Reason:          "transaction broadcast; confirmation pending",
			MsgIndex:        0,
			RetainSubmitted: true,
		})
		return
	}
	if committed.Code != 0 {
		c.deliverItem(item, BatchOutcome{
			Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_CHAIN,
			TxHash: committed.TxHash,
			Code:   committed.Code,
			Reason: chaincli.TruncateRawLog(committed.RawLog),
		})
		return
	}
	c.deliverItem(item, BatchOutcome{
		Status:   nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED,
		TxHash:   committed.TxHash,
		Result:   committed,
		MsgIndex: 0,
	})
}

func (c *BatchCoalescer) executeSlice(slice []*batchItem) {
	live := make([]*batchItem, 0, len(slice))
	for _, it := range slice {
		if it.ctx.Err() != nil {
			c.deliverItem(it, BatchOutcome{
				Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_PRECHECK,
				Reason: "request context cancelled",
			})
			continue
		}
		live = append(live, it)
	}
	if len(live) == 0 {
		return
	}
	if len(live) == 1 {
		c.executeSingleItem(live[0])
		return
	}

	worker := c.pickWorker()
	batchSub, canBatch := worker.sub.(BatchTxSubmitter)
	if !canBatch {
		// Automatic fallback for submitters implementing only single-message TxSubmitter.
		var wg sync.WaitGroup
		wg.Add(len(live))
		for _, it := range live {
			go func(item *batchItem) {
				defer wg.Done()
				c.executeSingleItem(item)
			}(it)
		}
		wg.Wait()
		return
	}

	msgs := make([]chaincli.ShieldBatchMsg, len(live))
	for i, it := range live {
		msgs[i] = chaincli.ShieldBatchMsg{
			Kind:    it.req.Kind,
			TypeURL: it.req.TypeURL,
			Msg:     it.req.Msg,
		}
	}
	batchGas := mulGasSaturating(c.perMsgGasLimit, uint64(len(live)))

	out, shouldBisect := c.tryBroadcastAndConfirmBatch(worker, batchSub, live, msgs, batchGas)
	if shouldBisect {
		c.bisectSlice(live)
		return
	}
	for i, it := range live {
		itemOut := out
		itemOut.MsgIndex = i
		c.deliverItem(it, itemOut)
	}
}

func (c *BatchCoalescer) tryBroadcastAndConfirmBatch(
	worker *submitterWorker,
	batchSub BatchTxSubmitter,
	live []*batchItem,
	msgs []chaincli.ShieldBatchMsg,
	batchGas uint64,
) (BatchOutcome, bool) {
	worker.inflight.Add(1)
	defer worker.inflight.Add(-1)

	batchCtx, cancel := mergedBatchContext(live)
	defer cancel()

	// Optional fast batch dry-run: if the submitter supports SimulateShieldBatch and
	// reports a definitive simulation failure, bisect immediately without burning a block or sequence.
	if batchSim, ok := worker.sub.(BatchTxSimulator); ok {
		if sim, simErr := batchSim.SimulateShieldBatch(batchCtx, msgs, batchGas); simErr == nil && !sim.OK {
			return BatchOutcome{}, true
		}
	}

	res, err := batchSub.SubmitShieldBatch(batchCtx, msgs, batchGas)
	if err != nil || res.Code != 0 {
		if batchCtx.Err() != nil {
			return BatchOutcome{
				Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_REJECTED_CHAIN,
				Reason: "chain broadcast cancelled",
			}, false
		}
		return BatchOutcome{}, true
	}

	if !c.waitConfirm {
		return BatchOutcome{
			Status:          nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_SUBMITTED,
			TxHash:          res.TxHash,
			Result:          res,
			RetainSubmitted: true,
		}, false
	}

	waitCfg := c.txWait
	waitCfg.Kind = "ShieldRelayBatch"
	waitCfg.TaskID = ""
	committed, waitErr := chaincli.WaitTx(batchCtx, nil, worker.sub, res.TxHash, waitCfg)
	if waitErr != nil {
		// Broadcast accepted into mempool (Code == 0), confirmation still pending -> do NOT re-broadcast.
		return BatchOutcome{
			Status:          nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_SUBMITTED,
			TxHash:          res.TxHash,
			Reason:          "transaction broadcast; confirmation pending",
			RetainSubmitted: true,
		}, false
	}
	if committed.Code != 0 {
		// Cosmos SDK atomically rolled back the multi-message tx on DeliverTx failure; bisect to isolate fault.
		return BatchOutcome{}, true
	}
	return BatchOutcome{
		Status: nexusv1.ShieldRelayStatusV1_SHIELD_RELAY_STATUS_V1_COMMITTED,
		TxHash: committed.TxHash,
		Result: committed,
	}, false
}

func (c *BatchCoalescer) bisectSlice(live []*batchItem) {
	mid := len(live) / 2
	left := live[:mid:mid]
	right := live[mid:]

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		c.executeSlice(left)
	}()
	go func() {
		defer wg.Done()
		c.executeSlice(right)
	}()
	wg.Wait()
}

func mergedBatchContext(items []*batchItem) (context.Context, context.CancelFunc) {
	if len(items) == 1 {
		return context.WithCancel(items[0].ctx)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for _, it := range items {
			select {
			case <-ctx.Done():
				return
			case <-it.ctx.Done():
			}
		}
		cancel()
	}()
	return ctx, cancel
}

func mulGasSaturating(perMsg, count uint64) uint64 {
	if perMsg == 0 || count == 0 {
		return 0
	}
	hi, lo := bits.Mul64(perMsg, count)
	if hi != 0 {
		return math.MaxUint64
	}
	return lo
}
