// Package v1events is the nexus V1 event bus: it reads every block's
// block_results from a CometBFT RPC endpoint (transaction events and
// finalize_block events), picks out the typed protocol events a handler was
// registered for (task.v1.EventV1PanelAssigned, task.v1.EventTaskAuditConcluded,
// ...), decodes them into the nexus proto mirror types and hands them to the
// handlers in chain order.
//
// Why it exists: the V1 events are ABCI typed events (EmitTypedEvent). The
// node's app/taskevents forwards only the events of the protocol code catalog,
// so chaincli's subscription stream never carries them (dev/V1_OFFCHAIN_WIRING_PLAN.md
// section 0, item 2). This package follows the chain the way cortex
// internal/chainclient/comet_events.go does.
//
// Delivery contract (what a handler may rely on):
//
//   - Events arrive one at a time, in chain order (height, then transaction
//     index, then event index; finalize_block events after the transactions).
//     Handlers of one event type run in registration order.
//   - The cursor is kept in the nexus Pebble store (kv.NSV1EventCursor, one
//     key per chain id). It moves after every handler that returned nil, in
//     the same synced batch as the kv.WriteOp the handler returned. State a
//     handler keeps through those ops therefore changes exactly once per
//     event, across crashes and restarts.
//   - A handler that has effects outside the returned ops (a transaction, a
//     network call, memory) may see an event again: if the process dies after
//     the handler returned and before its batch was synced, the event is
//     delivered again on restart. Such handlers must be idempotent; key them on
//     Event.Position, which is unique and stable.
//   - A handler error stops the bus on that event and retries it with backoff
//     (up to 30 s) until it succeeds or the bus stops: nothing after it is
//     delivered, and the lag grows. Return an error only for a transient
//     failure; drop what can never be handled (and log it) by returning nil.
//   - A handler must not block on the chain or on the dispatch path: it runs on
//     the bus's own goroutine, which owns no lock of the order path. Enqueue
//     the work (for example into a Pebble outbox through the returned ops) and
//     return.
//   - An event whose attributes do not decode is still delivered, with Msg nil
//     and DecodeErr set.
//
// Lag: Stats().LagBlocks is the chain tip minus the last height fully handled.
package v1events

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
)

// BlockEventsTxIndex is the TxIndex of a finalize_block event: after every
// transaction of its block.
const BlockEventsTxIndex = ^uint32(0)

// Position is where an event sits in the chain. It is unique and totally
// ordered, so a handler can use it as an idempotency key.
type Position struct {
	Height     uint64 `json:"height"`
	TxIndex    uint32 `json:"tx_index"`
	EventIndex uint32 `json:"event_index"`
}

// blockEnd is the position after every event of block h.
func blockEnd(h uint64) Position {
	return Position{Height: h, TxIndex: ^uint32(0), EventIndex: ^uint32(0)}
}

// Compare returns -1, 0 or 1 as p is before, at or after q.
func (p Position) Compare(q Position) int {
	switch {
	case p.Height != q.Height:
		return cmp3(p.Height < q.Height)
	case p.TxIndex != q.TxIndex:
		return cmp3(p.TxIndex < q.TxIndex)
	case p.EventIndex != q.EventIndex:
		return cmp3(p.EventIndex < q.EventIndex)
	}
	return 0
}

func cmp3(less bool) int {
	if less {
		return -1
	}
	return 1
}

func (p Position) String() string { return fmt.Sprintf("%d:%d:%d", p.Height, p.TxIndex, p.EventIndex) }

// Key is a fixed-width rendering of the position that sorts like Compare.
func (p Position) Key() string {
	return fmt.Sprintf("%020d/%010d/%010d", p.Height, p.TxIndex, p.EventIndex)
}

// Event is one typed chain event handed to a handler.
type Event struct {
	// Name is the event's full proto name, e.g. "task.v1.EventTaskAuditConcluded".
	Name     string
	Position Position
	// Msg is the event decoded into its nexus mirror type (assert it to the
	// concrete *taskv1.EventXxx). Nil when DecodeErr is set.
	Msg       proto.Message
	DecodeErr error
	// Attributes are the raw attributes by field name, each a ProtoJSON fragment.
	Attributes map[string]string
}

// Handler handles one event. The ops it returns are committed atomically with
// the cursor; see the package comment for the delivery contract.
type Handler func(ctx context.Context, ev Event) ([]kv.WriteOp, error)

// Config configures a Bus.
type Config struct {
	// RPCURL is the CometBFT RPC endpoint (chain.comet_rpc), e.g. http://127.0.0.1:26657.
	RPCURL string
	// ChainID must equal the endpoint's network; the cursor is kept per chain id.
	ChainID string
	// PollInterval is how often the tip is read when the bus has caught up.
	PollInterval time.Duration
	// MaxBlocksPerPage bounds the blocks read (and committed) per step.
	MaxBlocksPerPage uint64
	// FetchConcurrency is how many blocks of a page are read at once.
	FetchConcurrency int
	// InitialLookbackBlocks is how far below the tip a bus without a cursor
	// starts (first start on this chain).
	InitialLookbackBlocks uint64
	// LagWarnBlocks logs a warning while the lag is above it (0: never).
	LagWarnBlocks uint64
	// HTTPClient overrides the HTTP client (tests).
	HTTPClient *http.Client
}

// Defaults of the zero Config fields.
const (
	DefaultPollInterval          = 500 * time.Millisecond
	DefaultMaxBlocksPerPage      = 200
	DefaultFetchConcurrency      = 8
	DefaultInitialLookbackBlocks = 300
	DefaultLagWarnBlocks         = 20
	maxHandlerBackoff            = 30 * time.Second
)

// Stats is a snapshot of the bus's progress.
type Stats struct {
	Running bool
	// CursorHeight is the last height whose events are fully handled.
	CursorHeight uint64
	// ChainHeight is the tip at the last successful status read.
	ChainHeight uint64
	// LagBlocks is ChainHeight - CursorHeight; LagKnown is false until the
	// first status read.
	LagBlocks     uint64
	LagKnown      bool
	Delivered     uint64
	HandlerErrors uint64
	DecodeErrors  uint64
	LastError     string
}

// cursor is the persisted progress: every event before Pos is fully handled;
// the event at Pos has its first Handlers handlers applied, or all of them when
// Done. A block-end cursor (Pos = blockEnd(h), Done) means block h is complete.
type cursor struct {
	Pos      Position `json:"pos"`
	Handlers int      `json:"handlers"`
	Done     bool     `json:"done"`
}

type registration struct {
	name     string
	mt       protoreflect.MessageType
	handlers []Handler
}

// Bus follows the chain and delivers registered typed events.
type Bus struct {
	log     *slog.Logger
	store   kv.Store
	cfg     Config
	reader  *cometReader
	metrics *opsmetrics.Registry

	mu       sync.Mutex
	regs     map[string]*registration
	started  bool
	cancel   context.CancelFunc
	done     chan struct{}
	stats    Stats
	lastWarn time.Time
}

// New builds a Bus. It reads nothing until Start.
func New(log *slog.Logger, store kv.Store, cfg Config) (*Bus, error) {
	if log == nil {
		log = slog.Default()
	}
	if store == nil {
		return nil, errors.New("v1events: nil store")
	}
	cfg.RPCURL = strings.TrimRight(strings.TrimSpace(cfg.RPCURL), "/")
	cfg.ChainID = strings.TrimSpace(cfg.ChainID)
	if cfg.RPCURL == "" {
		return nil, errors.New("v1events: chain.comet_rpc is empty")
	}
	if cfg.ChainID == "" {
		return nil, errors.New("v1events: chain id is empty")
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultPollInterval
	}
	if cfg.MaxBlocksPerPage == 0 {
		cfg.MaxBlocksPerPage = DefaultMaxBlocksPerPage
	}
	if cfg.FetchConcurrency <= 0 {
		cfg.FetchConcurrency = DefaultFetchConcurrency
	}
	if cfg.InitialLookbackBlocks == 0 {
		cfg.InitialLookbackBlocks = DefaultInitialLookbackBlocks
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.MaxIdleConnsPerHost = cfg.FetchConcurrency
		httpClient = &http.Client{Timeout: 10 * time.Second, Transport: transport}
	}
	return &Bus{
		log:    log.With("component", "v1events"),
		store:  store,
		cfg:    cfg,
		reader: &cometReader{rpcURL: cfg.RPCURL, http: httpClient, concurrency: cfg.FetchConcurrency},
		regs:   map[string]*registration{},
	}, nil
}

// SetMetrics counts deliveries, handler errors and decode errors in reg
// (counters v1_events_delivered, v1_events_handler_errors,
// v1_events_decode_errors, label = event name). Call before Start.
func (b *Bus) SetMetrics(reg *opsmetrics.Registry) { b.metrics = reg }

// Register adds a handler for one typed event, named by its full proto name
// ("task.v1.EventTaskAuditConcluded"; a leading "/" is accepted). The name must
// resolve to an event message of the nexus proto mirror, so a misspelt name
// fails at startup instead of never firing. Register only before Start; the
// order of registration is the order handlers of one type run in and must be
// the same on every start.
func (b *Bus) Register(typeURL string, h Handler) error {
	if h == nil {
		return errors.New("v1events: nil handler")
	}
	mt, name, err := lookupEventType(typeURL)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.started {
		return fmt.Errorf("v1events: Register(%s) after Start", name)
	}
	reg := b.regs[name]
	if reg == nil {
		reg = &registration{name: name, mt: mt}
		b.regs[name] = reg
	}
	reg.handlers = append(reg.handlers, h)
	return nil
}

// HasHandlers reports whether any handler is registered.
func (b *Bus) HasHandlers() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.regs) > 0
}

// Stats returns a snapshot of the bus's progress.
func (b *Bus) Stats() Stats {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.stats
}

// Lag returns the blocks between the chain tip and the last height fully
// handled, and whether it is known yet.
func (b *Bus) Lag() (uint64, bool) {
	s := b.Stats()
	return s.LagBlocks, s.LagKnown
}

// Start loads the cursor and starts following the chain on its own goroutine.
// It does not wait for the chain.
func (b *Bus) Start(ctx context.Context) error {
	b.mu.Lock()
	if b.started {
		b.mu.Unlock()
		return errors.New("v1events: already started")
	}
	b.started = true
	b.mu.Unlock()
	cur, found, err := b.loadCursor()
	if err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	b.mu.Lock()
	b.cancel = cancel
	b.done = make(chan struct{})
	b.stats.Running = true
	if found {
		b.stats.CursorHeight = completedHeight(cur)
	}
	b.mu.Unlock()
	go b.run(runCtx, cur, found)
	return nil
}

// Stop stops the bus and waits for the event in hand to finish.
func (b *Bus) Stop(ctx context.Context) error {
	b.mu.Lock()
	cancel, done := b.cancel, b.done
	b.mu.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	b.mu.Lock()
	b.stats.Running = false
	b.mu.Unlock()
	return nil
}

// completedHeight is the last height all of whose events are handled.
func completedHeight(c cursor) uint64 {
	if c.Done && c.Pos == blockEnd(c.Pos.Height) {
		return c.Pos.Height
	}
	if c.Pos.Height == 0 {
		return 0
	}
	return c.Pos.Height - 1
}

func (b *Bus) run(ctx context.Context, cur cursor, found bool) {
	defer close(b.done)
	failures := 0
	for {
		if ctx.Err() != nil {
			return
		}
		next, progressed, err := b.step(ctx, cur, found)
		if next != cur {
			cur, found = next, true
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			failures++
			b.noteError(err)
			if !sleep(ctx, backoff(b.cfg.PollInterval, failures)) {
				return
			}
			continue
		}
		failures = 0
		if !progressed && !sleep(ctx, b.cfg.PollInterval) {
			return
		}
	}
}

// step reads one page of blocks after cur and delivers its events. It returns
// the cursor reached, which it has persisted.
func (b *Bus) step(ctx context.Context, cur cursor, found bool) (cursor, bool, error) {
	tip, network, err := b.reader.status(ctx)
	if err != nil {
		return cur, false, err
	}
	if network != b.cfg.ChainID {
		return cur, false, fmt.Errorf("v1events: CometBFT chain id %q does not match configured %q", network, b.cfg.ChainID)
	}
	if !found {
		start := uint64(1)
		if tip > b.cfg.InitialLookbackBlocks {
			start = tip - b.cfg.InitialLookbackBlocks
		}
		cur = cursor{Pos: blockEnd(start - 1), Done: true}
		b.log.Info("v1 event bus starts without a cursor", "chain_id", b.cfg.ChainID, "from_height", start, "tip", tip)
	}
	if cur.Pos.Height > tip {
		return cur, false, fmt.Errorf("v1events: cursor height %d is above chain %q tip %d: the store describes a chain that no longer exists", cur.Pos.Height, network, tip)
	}
	// Read only up to the latest height minus one: CometBFT reports a block
	// as the latest before its results are stored, and /block_results of
	// that height then answers 500 "could not find results" (package B
	// real-chain run: about two a minute, each a retry with backoff). The
	// lag is counted against the last readable height.
	readable := tip - 1
	startHeight := cur.Pos.Height
	if cur.Done && cur.Pos == blockEnd(cur.Pos.Height) {
		startHeight++
	}
	b.noteTip(readable, cur)
	if startHeight > readable {
		return cur, false, nil
	}
	end := readable
	if end-startHeight+1 > b.cfg.MaxBlocksPerPage {
		end = startHeight + b.cfg.MaxBlocksPerPage - 1
	}
	blocks, readErr := b.reader.readBlocks(ctx, startHeight, end)
	for i, events := range blocks {
		h := startHeight + uint64(i)
		for _, re := range events {
			next, err := b.deliver(ctx, re, cur)
			if err != nil {
				return next, true, err
			}
			cur = next
		}
		cur = cursor{Pos: blockEnd(h), Done: true}
	}
	if len(blocks) > 0 {
		// Block-end cursors are written without waiting for the disk: losing
		// one re-reads blocks whose handled events are already behind a
		// synced cursor (kv.WriteDeferred keeps the write order).
		if err := kv.WriteDeferred(b.store, b.cursorOp(cur)); err != nil {
			return cur, true, fmt.Errorf("v1events: write cursor: %w", err)
		}
		b.noteTip(readable, cur)
	}
	return cur, len(blocks) > 0, readErr
}

// deliver hands one raw event to its handlers, persisting the cursor after
// each, and returns the cursor reached.
func (b *Bus) deliver(ctx context.Context, re rawEvent, cur cursor) (cursor, error) {
	b.mu.Lock()
	reg := b.regs[re.typ]
	b.mu.Unlock()
	if reg == nil {
		return cur, nil
	}
	first := 0
	switch c := re.pos.Compare(cur.Pos); {
	case c < 0:
		return cur, nil
	case c == 0:
		if cur.Done {
			return cur, nil
		}
		first = cur.Handlers
	}
	msg, attrs, decodeErr := decodeTyped(reg.mt, re.attributes)
	if decodeErr != nil {
		b.count("v1_events_decode_errors", reg.name)
		b.mu.Lock()
		b.stats.DecodeErrors++
		b.mu.Unlock()
		b.log.Warn("v1 event does not decode; delivered with DecodeErr", "event", reg.name, "position", re.pos.String(), "err", decodeErr)
	}
	ev := Event{Name: reg.name, Position: re.pos, Msg: msg, DecodeErr: decodeErr, Attributes: attrs}
	for i := first; i < len(reg.handlers); i++ {
		ops, err := b.callWithRetry(ctx, reg, i, ev)
		if err != nil {
			return cur, err
		}
		next := cursor{Pos: re.pos, Handlers: i + 1, Done: i+1 == len(reg.handlers)}
		if err := b.store.WriteBatch(append(ops, b.cursorOp(next))...); err != nil {
			// Nothing of this handler's batch was committed: the event is
			// delivered to it again on the next step.
			return cur, fmt.Errorf("v1events: commit %s at %s: %w", reg.name, re.pos.String(), err)
		}
		cur = next
	}
	b.count("v1_events_delivered", reg.name)
	b.mu.Lock()
	b.stats.Delivered++
	b.mu.Unlock()
	return cur, nil
}

func (b *Bus) callWithRetry(ctx context.Context, reg *registration, i int, ev Event) ([]kv.WriteOp, error) {
	for attempt := 1; ; attempt++ {
		ops, err := b.call(ctx, reg.handlers[i], ev)
		if err == nil {
			return ops, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		b.count("v1_events_handler_errors", reg.name)
		b.mu.Lock()
		b.stats.HandlerErrors++
		b.stats.LastError = err.Error()
		b.mu.Unlock()
		b.log.Warn("v1 event handler failed; retrying the same event", "event", reg.name, "position", ev.Position.String(), "handler", i, "attempt", attempt, "err", err)
		if !sleep(ctx, backoff(b.cfg.PollInterval, attempt)) {
			return nil, ctx.Err()
		}
	}
}

// call runs a handler, turning a panic into an error so one bad handler cannot
// take the Builder down.
func (b *Bus) call(ctx context.Context, h Handler, ev Event) (ops []kv.WriteOp, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("v1events: handler panic: %v\n%s", r, debug.Stack())
		}
	}()
	return h(ctx, ev)
}

func (b *Bus) cursorOp(c cursor) kv.WriteOp {
	raw, _ := json.Marshal(c)
	return kv.WriteOp{NS: kv.NSV1EventCursor, Key: b.cfg.ChainID, Val: raw}
}

func (b *Bus) loadCursor() (cursor, bool, error) {
	raw, ok, err := b.store.GetWithError(kv.NSV1EventCursor, b.cfg.ChainID)
	if err != nil {
		return cursor{}, false, fmt.Errorf("v1events: read cursor: %w", err)
	}
	if !ok {
		return cursor{}, false, nil
	}
	var c cursor
	if err := json.Unmarshal(raw, &c); err != nil {
		return cursor{}, false, fmt.Errorf("v1events: decode cursor %q: %w", raw, err)
	}
	return c, true, nil
}

func (b *Bus) noteTip(tip uint64, cur cursor) {
	done := completedHeight(cur)
	lag := uint64(0)
	if tip > done {
		lag = tip - done
	}
	b.mu.Lock()
	b.stats.ChainHeight = tip
	b.stats.CursorHeight = done
	b.stats.LagBlocks = lag
	b.stats.LagKnown = true
	warn := b.cfg.LagWarnBlocks > 0 && lag > b.cfg.LagWarnBlocks && time.Since(b.lastWarn) > time.Minute
	if warn {
		b.lastWarn = time.Now()
	}
	b.mu.Unlock()
	if warn {
		b.log.Warn("v1 event bus is behind the chain", "lag_blocks", lag, "cursor_height", done, "tip", tip)
	}
}

func (b *Bus) noteError(err error) {
	b.mu.Lock()
	b.stats.LastError = err.Error()
	warn := time.Since(b.lastWarn) > 10*time.Second
	if warn {
		b.lastWarn = time.Now()
	}
	b.mu.Unlock()
	if warn {
		b.log.Warn("v1 event bus step failed", "err", err)
	}
}

func (b *Bus) count(counter, label string) {
	if b.metrics != nil {
		b.metrics.Inc(counter, label)
	}
}

func backoff(base time.Duration, failures int) time.Duration {
	d := base
	for i := 1; i < failures && d < maxHandlerBackoff; i++ {
		d *= 2
	}
	if d > maxHandlerBackoff {
		d = maxHandlerBackoff
	}
	return d
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
