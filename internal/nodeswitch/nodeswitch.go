// Package nodeswitch lets one process read from and submit to several chain
// nodes, one at a time. It is an http.RoundTripper under every client that
// talks to the chain node: the clients keep addressing the first node, and the
// Switch sends their requests to the one in use.
//
// Only one node is in use at any moment, so queries, broadcasts and the account
// sequence behind them come from the same view of the chain. The Switch leaves
// a node that stops answering or falls more than MaxLag blocks behind the best
// configured node, and goes back to the first one after it has kept up for
// ReturnAfter. It moves only to a node that has every block the node in use is
// known to have, so a reader does not see the chain go back. When no node is
// better, it stays: what the process does about a chain node that is behind
// (it stops taking work) is unchanged.
package nodeswitch

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultInterval    = 2 * time.Second
	defaultReturnAfter = 2 * time.Minute
	maxReturnAfter     = 30 * time.Minute
	// quickLeave is how soon after a return a new departure counts as the
	// first node not being well yet: the wait before the next return doubles.
	quickLeave   = 10 * time.Minute
	probeTimeout = 1500 * time.Millisecond
	// badPolls is how many polls in a row must find the node in use bad.
	badPolls = 3
	// failedPause spaces the tries after a change that failed.
	failedPause = 10 * time.Second
	// closeLag is how close to the best node another must be to be moved to.
	closeLag = 3
	// identityEvery spaces the chain id checks of a node that keeps answering.
	identityEvery = 30 * time.Second
	// A move holds new requests while the old node's answers come in
	// (drainWait) and the new node reaches the old one's height (catchUpWait).
	drainWait   = time.Second
	catchUpWait = 2 * time.Second
	// unseenBlocks is added to the last height read from a node that no longer
	// answers: it may have served a few more blocks after that reading.
	unseenBlocks = 5
)

// Node is one chain node: its CometBFT RPC and gRPC base URLs, each with the
// transport that reaches it and trusts its certificate.
type Node struct {
	RPC, GRPC                   string
	RPCTransport, GRPCTransport http.RoundTripper
}

// Config is the nodes, the first being the preferred one, and the limits.
type Config struct {
	ChainID string
	Nodes   []Node
	// MaxLag is how many blocks behind the best node the one in use may be.
	MaxLag uint64
	// Interval spaces the polls and ReturnAfter is how long the first node
	// must keep up before it is used again; zero is 2 s and 2 min.
	Interval, ReturnAfter time.Duration
	Logger                *slog.Logger
	// OnChange, when set, is called after each change with the node numbers.
	// It must not block or use the Switch.
	OnChange func(from, to int)
	// OnFailed, when set, is called after each change that was tried and given
	// up. It must not block or use the Switch.
	OnFailed func(from, to int)
	Now      func() time.Time
}

// ErrNodeChanged ends a read whose node was left while it was out.
var ErrNodeChanged = errors.New("the chain node in use changed while the request was out")

type node struct {
	Node
	// left ends when the node stops being the one in use; leave ends it.
	left       context.Context
	leave      context.CancelFunc
	rpc, grpc  *url.URL
	inflight   atomic.Int64
	height     uint64 // last height read from it
	readAt     time.Time
	answered   bool // the last poll got a height
	identityAt time.Time
	err        error
}

// Switch is the RoundTripper. Run must be running for it to move.
type Switch struct {
	cfg   Config
	nodes []*node

	// gate is held shared to pick the node of a request, exclusively to move.
	// current is written under both gate and mu.
	gate    sync.RWMutex
	current int

	// The rest belongs to Run; mu guards what State reads.
	mu          sync.Mutex
	bad         int
	goodSince   time.Time
	returnedAt  time.Time
	returnAfter time.Duration
	moves       uint64
	failed      uint64
	retryAt     time.Time // no change is tried before it, after one that failed
}

// New returns the Switch of cfg, which must name at least two nodes.
func New(cfg Config) (*Switch, error) {
	if len(cfg.Nodes) < 2 {
		return nil, errors.New("chain node switch: at least two nodes are needed")
	}
	if cfg.ChainID == "" || cfg.MaxLag == 0 {
		return nil, errors.New("chain node switch: chain id and max lag are required")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = defaultInterval
	}
	if cfg.ReturnAfter <= 0 {
		cfg.ReturnAfter = defaultReturnAfter
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &Switch{cfg: cfg, returnAfter: cfg.ReturnAfter}
	for i, n := range cfg.Nodes {
		rpc, err := baseURL(n.RPC)
		if err != nil {
			return nil, fmt.Errorf("chain node %d rpc endpoint: %w", i, err)
		}
		grpc, err := baseURL(n.GRPC)
		if err != nil {
			return nil, fmt.Errorf("chain node %d grpc endpoint: %w", i, err)
		}
		if n.RPCTransport == nil || n.GRPCTransport == nil {
			return nil, fmt.Errorf("chain node %d has no transport", i)
		}
		added := &node{Node: n, rpc: rpc, grpc: grpc}
		added.left, added.leave = context.WithCancel(context.Background())
		s.nodes = append(s.nodes, added)
	}
	return s, nil
}

func baseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil {
		return nil, err
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%q is not an absolute URL", raw)
	}
	return u, nil
}

// under reports the path of u below base.
func under(base, u *url.URL) (string, bool) {
	if !strings.EqualFold(base.Scheme, u.Scheme) || !strings.EqualFold(base.Host, u.Host) {
		return "", false
	}
	rest, ok := strings.CutPrefix(u.EscapedPath(), base.EscapedPath())
	return rest, ok && (rest == "" || strings.HasPrefix(rest, "/"))
}

// broadcastPath is the gRPC method that submits a transaction.
const broadcastPath = "/cosmos.tx.v1beta1.Service/BroadcastTx"

// isStream reports an event subscription, which stays open for as long as its
// reader wants it.
func isStream(path string) bool { return strings.Contains(path, "EventService/") }

// RoundTrip sends a request addressed to the first node to the node in use.
// When its node is left, a read or event stream still open ends with
// ErrNodeChanged, and its reader asks or subscribes again; a submission is
// waited for, since it may have been taken.
func (s *Switch) RoundTrip(req *http.Request) (*http.Response, error) {
	s.gate.RLock()
	n := s.nodes[s.current]
	left := n.left
	counted := !isStream(req.URL.Path)
	if counted {
		n.inflight.Add(1)
	}
	s.gate.RUnlock()

	ctx, cancel := context.WithCancel(req.Context())
	unwatch := func() bool { return true }
	if !strings.HasSuffix(req.URL.Path, broadcastPath) {
		unwatch = context.AfterFunc(left, cancel)
	}
	c := &call{caller: req.Context(), left: left, end: sync.OnceFunc(func() {
		unwatch()
		cancel()
		if counted {
			n.inflight.Add(-1)
		}
	})}
	out, transport, err := s.rewrite(req, n)
	if err != nil {
		c.end()
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	resp, err := transport.RoundTrip(out.WithContext(ctx))
	if err != nil {
		err = c.explain(err)
		c.end()
		return nil, err
	}
	resp.Request = req
	c.ReadCloser = resp.Body
	resp.Body = c
	return resp, nil
}

// call is one request sent on, and the body of its answer.
type call struct {
	io.ReadCloser
	caller, left context.Context
	end          func()
}

// explain names the change of node as the cause of an error it caused: the
// reader must not take it for its own context ending.
func (c *call) explain(err error) error {
	if err != io.EOF && c.left.Err() != nil && c.caller.Err() == nil {
		return ErrNodeChanged
	}
	return err
}

func (c *call) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if err != nil {
		err = c.explain(err)
	}
	return n, err
}

func (c *call) Close() error {
	defer c.end()
	return c.ReadCloser.Close()
}

// rewrite readdresses req to n and returns the transport for it.
func (s *Switch) rewrite(req *http.Request, n *node) (*http.Request, http.RoundTripper, error) {
	first := s.nodes[0]
	for _, r := range []struct {
		from, to  *url.URL
		transport http.RoundTripper
	}{{first.grpc, n.grpc, n.GRPCTransport}, {first.rpc, n.rpc, n.RPCTransport}} {
		path, ok := under(r.from, req.URL)
		if !ok {
			continue
		}
		if n == first {
			return req, r.transport, nil
		}
		target, err := url.Parse(r.to.Scheme + "://" + r.to.Host + r.to.EscapedPath() + path)
		if err != nil {
			return nil, nil, fmt.Errorf("chain node switch: %w", err)
		}
		target.RawQuery = req.URL.RawQuery
		out := req.Clone(req.Context())
		out.URL, out.Host = target, ""
		return out, r.transport, nil
	}
	return nil, nil, fmt.Errorf("chain node switch: %s is not an address of the configured chain node", req.URL.Redacted())
}

// Start reads every node once and picks the first that is not behind, so a
// process does not start on a node that is down. With no answer it keeps the
// first one.
func (s *Switch) Start(ctx context.Context) {
	best := s.readAll(ctx)
	for i, n := range s.nodes {
		if near(n, best) {
			if i != 0 {
				s.gate.Lock()
				s.moved(i, n.height, fmt.Sprintf("at start the first node is not well (answers %v, %d blocks behind)", s.nodes[0].answered, best-min(best, s.nodes[0].height)))
				s.gate.Unlock()
			}
			return
		}
	}
}

// Run polls the nodes and moves between them until ctx ends.
func (s *Switch) Run(ctx context.Context) error {
	t := time.NewTicker(s.cfg.Interval)
	defer t.Stop()
	for {
		s.poll(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// readAll reads every node and returns the greatest height.
func (s *Switch) readAll(ctx context.Context) uint64 {
	var wg sync.WaitGroup
	for _, n := range s.nodes {
		wg.Add(1)
		go func() { defer wg.Done(); s.read(ctx, n) }()
	}
	wg.Wait()
	var best uint64
	for _, n := range s.nodes {
		if n.answered {
			best = max(best, n.height)
		}
	}
	return best
}

func (s *Switch) poll(ctx context.Context) {
	best := s.readAll(ctx)
	if ctx.Err() != nil {
		return
	}
	now := s.cfg.Now()
	cur := s.nodes[s.current]
	why := ""
	switch {
	case !cur.answered:
		why = fmt.Sprintf("it does not answer: %v", cur.err)
	case best-cur.height > s.cfg.MaxLag:
		why = fmt.Sprintf("it is %d blocks behind", best-cur.height)
	}
	s.mu.Lock()
	if why == "" {
		s.bad = 0
	} else {
		s.bad++
	}
	bad := s.bad
	first := s.nodes[0]
	if s.current == 0 || !near(first, best) {
		s.goodSince = time.Time{}
	} else if s.goodSince.IsZero() {
		s.goodSince = now
	}
	wellFor := time.Duration(0)
	if !s.goodSince.IsZero() {
		wellFor = now.Sub(s.goodSince)
	}
	returnAfter := s.returnAfter
	s.mu.Unlock()

	if now.Before(s.retryAt) {
		return
	}
	if bad >= badPolls {
		for i, n := range s.nodes {
			if i != s.current && near(n, best) && s.move(ctx, i, why) {
				return
			}
		}
		if bad == badPolls {
			s.cfg.Logger.Warn("chain node in use is not well and no other configured node is better; staying", "component", "chain_node_switch",
				"node", s.current, "rpc", cur.rpc.Redacted(), "why", why)
		}
		return
	}
	if s.current != 0 && why == "" && wellFor >= returnAfter {
		s.move(ctx, 0, fmt.Sprintf("the first node has kept up for %s", wellFor.Round(time.Second)))
	}
}

func near(n *node, best uint64) bool { return n.answered && best-n.height <= closeLag }

// read updates n's height. A node of another chain, or without a transaction
// index, counts as not answering.
func (s *Switch) read(ctx context.Context, n *node) {
	h, err := s.height(ctx, n)
	now := s.cfg.Now()
	if err == nil && (!n.answered || h < n.height || now.Sub(n.identityAt) >= identityEvery) {
		if err = s.identify(ctx, n); err == nil {
			n.identityAt = now
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil && n.err == nil && ctx.Err() == nil {
		s.cfg.Logger.Warn("chain node cannot be used", "component", "chain_node_switch", "alert", "chain_node_unusable",
			"rpc", n.rpc.Redacted(), "in_use", n == s.nodes[s.current], "err", err)
	}
	n.answered, n.err = err == nil, err
	if err == nil {
		n.height, n.readAt = h, now
	}
}

// move makes node to the one in use, holding new requests meanwhile. It gives
// up, changing nothing, when to does not reach the height of the node in use.
func (s *Switch) move(ctx context.Context, to int, why string) bool {
	s.gate.Lock()
	defer s.gate.Unlock()
	from, target := s.nodes[s.current], s.nodes[to]
	for end := time.Now().Add(drainWait); from.inflight.Load() > 0 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	floor := from.height + unseenBlocks
	if h, err := s.height(ctx, from); err == nil {
		floor = max(from.height, h)
	}
	for end := time.Now().Add(catchUpWait); ; time.Sleep(50 * time.Millisecond) {
		h, err := s.height(ctx, target)
		if err == nil && h >= floor {
			s.moved(to, h, why)
			return true
		}
		if ctx.Err() != nil || !time.Now().Before(end) {
			s.cfg.Logger.Warn("chain node not changed: the other node did not reach the height of the one in use", "component", "chain_node_switch",
				"from", s.current, "to", to, "needed_height", floor, "height", h, "err", err, "alert", "chain_node_change_failed", "failed_changes", s.gaveUp(to))
			return false
		}
	}
}

// gaveUp counts a change that failed and spaces the next try: every try holds
// new requests.
func (s *Switch) gaveUp(to int) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failed++
	s.retryAt = s.cfg.Now().Add(failedPause)
	if s.cfg.OnFailed != nil {
		s.cfg.OnFailed(s.current, to)
	}
	return s.failed
}

func (s *Switch) moved(to int, height uint64, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now, from := s.cfg.Now(), s.current
	if from == 0 {
		if !s.returnedAt.IsZero() && now.Sub(s.returnedAt) < quickLeave {
			s.returnAfter = min(2*s.returnAfter, maxReturnAfter)
		} else {
			s.returnAfter = s.cfg.ReturnAfter
		}
	}
	if to == 0 {
		s.returnedAt = now
	}
	s.nodes[from].leave()
	s.nodes[to].left, s.nodes[to].leave = context.WithCancel(context.Background())
	s.current, s.bad, s.goodSince = to, 0, time.Time{}
	s.moves++
	s.cfg.Logger.Warn("chain node changed", "component", "chain_node_switch", "alert", "chain_node_changed", "from", from, "to", to,
		"rpc", s.nodes[to].rpc.Redacted(), "height", height, "why", why, "changes", s.moves)
	if s.cfg.OnChange != nil {
		s.cfg.OnChange(from, to)
	}
}

// NodeState is one node as last polled.
type NodeState struct {
	InUse, Answered bool
	Height          uint64
}

// State returns the nodes in configuration order and the changes since start.
func (s *Switch) State() ([]NodeState, uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]NodeState, len(s.nodes))
	for i, n := range s.nodes {
		out[i] = NodeState{InUse: i == s.current, Answered: n.answered, Height: n.height}
	}
	return out, s.moves
}

// Failed is how many changes were tried and given up since start.
func (s *Switch) Failed() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failed
}

// height is the height n's application has committed (/abci_info; /status
// loads the validator set and is much dearer).
func (s *Switch) height(ctx context.Context, n *node) (uint64, error) {
	var r struct {
		Result struct {
			Response struct {
				LastBlockHeight string `json:"last_block_height"`
			} `json:"response"`
		} `json:"result"`
	}
	if err := get(ctx, n, "/abci_info", &r); err != nil {
		return 0, err
	}
	h, err := strconv.ParseUint(r.Result.Response.LastBlockHeight, 10, 64)
	if err != nil || h == 0 {
		return 0, fmt.Errorf("no committed height in /abci_info")
	}
	return h, nil
}

func (s *Switch) identify(ctx context.Context, n *node) error {
	var r struct {
		Result struct {
			NodeInfo struct {
				Network string `json:"network"`
				Other   struct {
					TxIndex string `json:"tx_index"`
				} `json:"other"`
			} `json:"node_info"`
		} `json:"result"`
	}
	if err := get(ctx, n, "/status", &r); err != nil {
		return err
	}
	if got := r.Result.NodeInfo.Network; got != s.cfg.ChainID {
		return fmt.Errorf("it serves chain %q, not %q", got, s.cfg.ChainID)
	}
	if got := r.Result.NodeInfo.Other.TxIndex; got != "on" {
		return fmt.Errorf("it does not index transactions (tx_index is %q, not \"on\"), so the result of a submission cannot be read from it", got)
	}
	return nil
}

func get(ctx context.Context, n *node, path string, out any) error {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.rpc.String()+path, nil)
	if err != nil {
		return err
	}
	resp, err := n.RPCTransport.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", path, resp.Status)
	}
	return json.Unmarshal(body, out)
}
