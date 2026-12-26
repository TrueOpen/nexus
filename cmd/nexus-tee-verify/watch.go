package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/tee"
)

const watchUsage = `nexus-tee-verify watch checks every gateway of the active BuilderSet again and again.

It prints one JSON object per round. With --once it runs one round and exits with
  0  nothing to report
  1  a gateway needs attention
  3  the round could not be judged (chain node, release list or download); also set while alerts exist

The other flags are:
`

// What a round found out about one gateway.
const (
	statusPassed        = "passed"
	statusFailed        = "failed"         // the attestation is wrong
	statusNoAttestation = "no_attestation" // it answers, and offers none
	statusUnreachable   = "unreachable"
	statusUndecided     = "undecided" // AMD's or Google's server did not answer
)

// gatewayState is what the watcher knows about one gateway. It is kept across restarts.
type gatewayState struct {
	Status string    `json:"status"`
	Detail string    `json:"detail,omitempty"`
	Since  time.Time `json:"since"` // when Status began
	// NotPassingSince is when the last unbroken run of rounds without a pass began.
	NotPassingSince time.Time `json:"not_passing_since,omitzero"`
	LastPassed      time.Time `json:"last_passed,omitzero"`
	Image           string    `json:"image,omitempty"` // of the last pass
	Alert           bool      `json:"alert"`
}

// watchState is the content of --state.
type watchState struct {
	// ReleaseSequence and ReleasePayload identify the newest list accepted so far.
	ReleaseSequence uint64                   `json:"release_sequence"`
	ReleasePayload  string                   `json:"release_payload_sha256,omitempty"`
	Gateways        map[string]*gatewayState `json:"gateways"`
}

// watchRound is the result of one round.
type watchRound struct {
	Time            time.Time                `json:"time"`
	ChainID         string                   `json:"chain_id"`
	Height          uint64                   `json:"height,omitempty"`
	ReleaseSequence uint64                   `json:"release_sequence,omitempty"`
	ReleaseExpires  time.Time                `json:"release_expires_at,omitzero"`
	Alerts          []string                 `json:"alerts"`
	Errors          []string                 `json:"errors"` // why the round is not a full judgement
	Gateways        map[string]*gatewayState `json:"gateways"`
}

type watcher struct {
	opts      verifyOptions
	stateFile string
	grace     time.Duration
	allowNone bool

	now    func() time.Time
	chain  chainIdentityReader
	verify func(ctx context.Context, opts verifyOptions) (*tee.VerificationResult, error)

	state      watchState
	releases   *tee.ReleaseList
	lastHeight uint64
}

func runWatch(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("nexus-tee-verify watch", flag.ContinueOnError)
	fs.SetOutput(stderr)
	w := &watcher{now: time.Now, opts: verifyOptions{FirmwareEndorsement: "auto", CRLFile: "auto", AllowPendingVRF: true}}
	fs.StringVar(&w.opts.ChainGRPC, "chain-grpc", "", "Chain gRPC address; use a node you run or trust, it names the gateways and their keys")
	fs.StringVar(&w.opts.ChainID, "chain-id", "", "Chain id")
	fs.StringVar(&w.opts.Bech32Prefix, "bech32-prefix", "trueopen", "Bech32 account prefix")
	fs.BoolVar(&w.opts.AllowInsecureChainGRPC, "allow-insecure-chain-grpc", false, "Allow a remote --chain-grpc without TLS (not recommended)")
	addReleaseFlags(fs, &w.opts)
	fs.StringVar(&w.stateFile, "state", "", "File that keeps the newest release list seen and the history of each gateway across restarts")
	fs.DurationVar(&w.grace, "grace", 15*time.Minute, "How long a gateway may be unreachable or undecided before it is reported")
	fs.BoolVar(&w.allowNone, "allow-without-tee", false, "Do not report gateways that never passed and offer no attestation")
	fs.DurationVar(&w.opts.Timeout, "timeout", 30*time.Second, "Limit for each gateway, and for reading the chain and the release list")
	interval := fs.Duration("interval", 5*time.Minute, "Time between rounds")
	once := fs.Bool("once", false, "Run one round and exit")
	listen := fs.String("listen", "", "Address for GET /status (the last round) and GET /metrics (Prometheus)")
	fs.Usage = func() { fmt.Fprint(stderr, watchUsage); fs.PrintDefaults() }
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() > 0 || w.opts.ChainGRPC == "" || w.opts.ChainID == "" || w.opts.ReleaseList == "" || len(w.opts.ReleaseKeys) == 0 || w.stateFile == "" || *interval <= 0 {
		fmt.Fprintln(stderr, "watch needs --chain-grpc, --chain-id, --release-list, --release-key and --state")
		return exitUsage
	}
	if err := validateChainGRPCAddr(w.opts.ChainGRPC, w.opts.AllowInsecureChainGRPC, stderr); err != nil {
		fmt.Fprintln(stderr, err)
		return exitUsage
	}
	if err := w.loadState(); err != nil {
		fmt.Fprintln(stderr, err)
		return exitFailed
	}
	c := chaincli.New(slog.New(slog.NewTextHandler(io.Discard, nil)), config.ChainConfig{GRPCAddr: w.opts.ChainGRPC, ChainID: w.opts.ChainID})
	defer func() { _ = c.Stop(context.Background()) }()
	w.chain = c
	w.opts.ChainGRPC = ""
	w.verify = func(ctx context.Context, opts verifyOptions) (*tee.VerificationResult, error) {
		return executeVerify(ctx, opts, w.chain)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var pub publisher
	if *listen != "" {
		srv := &http.Server{Addr: *listen, Handler: pub.handler(), ReadHeaderTimeout: 5 * time.Second}
		go func() {
			if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintln(stderr, "listen:", err)
				stop() // a watcher nobody can read must not look alive
			}
		}()
		defer srv.Close()
	}
	for {
		round := w.round(ctx)
		if ctx.Err() != nil {
			return exitFailed
		}
		if err := w.saveState(); err != nil {
			round.Errors = append(round.Errors, err.Error())
		}
		line, _ := json.Marshal(round)
		fmt.Fprintln(stdout, string(line))
		pub.set(round)
		if *once {
			return round.exitCode()
		}
		select {
		case <-ctx.Done():
			return exitFailed
		case <-time.After(*interval):
		}
	}
}

func (r *watchRound) exitCode() int {
	switch {
	case len(r.Errors) > 0:
		return exitIncomplete
	case len(r.Alerts) > 0:
		return exitFailed
	}
	return exitPassed
}

// round checks every active gateway once.
func (w *watcher) round(ctx context.Context) *watchRound {
	r := &watchRound{Time: w.now().UTC(), ChainID: w.opts.ChainID, Alerts: []string{}, Errors: []string{}, Gateways: w.state.Gateways}
	if err := w.refreshReleases(ctx); err != nil {
		r.Errors = append(r.Errors, err.Error())
	}
	if w.releases == nil {
		return r
	}
	r.ReleaseSequence, r.ReleaseExpires = w.releases.Sequence, w.releases.ExpiresAt
	if err := w.releases.CheckFor(w.opts.ChainID, w.now()); err != nil {
		r.Errors = append(r.Errors, err.Error())
		return r
	}
	members, height, err := w.activeGateways(ctx)
	r.Height = height
	if err != nil {
		r.Errors = append(r.Errors, err.Error())
		return r
	}

	type outcome struct {
		addr string
		res  *tee.VerificationResult
		opts verifyOptions
		err  error
	}
	results := make(chan outcome, len(members))
	for _, addr := range members {
		opts := w.opts
		opts.BuilderAddress, opts.releases = addr, w.releases
		go func() {
			vctx, cancel := context.WithTimeout(ctx, opts.Timeout)
			defer cancel()
			res, err := w.verify(vctx, opts)
			results <- outcome{addr, res, opts, err}
		}()
	}
	next := make(map[string]*gatewayState, len(members))
	for range members {
		o := <-results
		status, detail, image := judge(o.opts, o.res, o.err)
		next[o.addr] = w.update(w.state.Gateways[o.addr], status, detail, image)
	}
	// A gateway that left the set keeps its history, so that it cannot come back without attestation
	// unnoticed.
	for addr, st := range w.state.Gateways {
		if next[addr] == nil && !st.LastPassed.IsZero() {
			old := *st
			old.Alert = false
			next[addr] = &old
		}
	}
	w.state.Gateways, r.Gateways = next, next
	for addr, st := range next {
		if st.Alert {
			r.Alerts = append(r.Alerts, fmt.Sprintf("%s %s: %s", addr, st.Status, st.Detail))
		}
	}
	slices.Sort(r.Alerts)
	return r
}

func (w *watcher) activeGateways(ctx context.Context) ([]string, uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, w.opts.Timeout)
	defer cancel()
	height, err := w.chain.LatestHeight(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("chain: %w", err)
	}
	if height <= w.lastHeight {
		return nil, height, fmt.Errorf("chain: the node is at height %d and was at %d in the round before", height, w.lastHeight)
	}
	set, err := w.chain.QueryBuilderSetAtHeight(ctx, height)
	if err != nil {
		return nil, height, fmt.Errorf("chain: BuilderSet at height %d: %w", height, err)
	}
	if len(set.Members) == 0 {
		return nil, height, fmt.Errorf("chain: the BuilderSet at height %d is empty", height)
	}
	w.lastHeight = height
	members := make([]string, 0, len(set.Members))
	for _, m := range set.Members {
		if !slices.Contains(members, m.Address) {
			members = append(members, m.Address)
		}
	}
	return members, height, nil
}

func judge(opts verifyOptions, res *tee.VerificationResult, err error) (status, detail, image string) {
	switch {
	case errors.Is(err, errNoAttestation):
		return statusNoAttestation, err.Error(), ""
	case errors.Is(err, errUndecided):
		return statusUndecided, err.Error(), ""
	case errors.Is(err, errUnreachable), errors.Is(err, context.DeadlineExceeded):
		return statusUnreachable, err.Error(), ""
	case err != nil:
		return statusFailed, err.Error(), ""
	}
	report := buildVerificationReport(opts, res)
	if !report.Verified {
		names := make([]string, 0, len(report.NotProven))
		for _, c := range report.NotProven {
			names = append(names, c.Name)
		}
		return statusFailed, "not proven: " + strings.Join(names, ", "), ""
	}
	return statusPassed, "", res.BootChain.ImageName
}

// update turns a round's finding into the gateway's new state and decides whether to report it.
func (w *watcher) update(old *gatewayState, status, detail, image string) *gatewayState {
	now := w.now().UTC()
	st := gatewayState{Since: now}
	if old != nil {
		st = *old
	}
	if st.Status != status {
		st.Status, st.Since = status, now
	}
	st.Detail = detail
	if status == statusPassed {
		st.LastPassed, st.Image, st.NotPassingSince, st.Alert = now, image, time.Time{}, false
		return &st
	}
	if st.NotPassingSince.IsZero() {
		st.NotPassingSince = now
	}
	switch status {
	case statusFailed:
		st.Alert = true
	case statusNoAttestation:
		st.Alert = !w.allowNone || !st.LastPassed.IsZero()
		if !st.LastPassed.IsZero() {
			st.Detail += "; it passed before, last at " + st.LastPassed.Format(time.RFC3339)
		}
	default:
		// Counted from the last pass, so that switching between the two does not restart the clock.
		// An alert already raised stays until the gateway passes.
		st.Alert = st.Alert || now.Sub(st.NotPassingSince) >= w.grace
	}
	return &st
}

// refreshReleases reads the release list again. When that fails the last one stays in use until it
// expires.
func (w *watcher) refreshReleases(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, w.opts.Timeout)
	defer cancel()
	list, payload, err := loadReleaseList(ctx, w.opts)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(payload)
	id := hex.EncodeToString(sum[:])
	switch {
	case list.ChainID != w.opts.ChainID:
		return fmt.Errorf("the release list is for chain %q, not %q", list.ChainID, w.opts.ChainID)
	case list.Sequence < w.state.ReleaseSequence:
		return fmt.Errorf("the release list has sequence %d, but %d was seen before", list.Sequence, w.state.ReleaseSequence)
	case list.Sequence == w.state.ReleaseSequence && id != w.state.ReleasePayload:
		return fmt.Errorf("two different release lists are signed with sequence %d", list.Sequence)
	}
	w.releases, w.state.ReleaseSequence, w.state.ReleasePayload = list, list.Sequence, id
	return nil
}

func (w *watcher) loadState() error {
	w.state = watchState{Gateways: map[string]*gatewayState{}}
	raw, err := os.ReadFile(w.stateFile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read --state: %w", err)
	}
	if err := json.Unmarshal(raw, &w.state); err != nil {
		return fmt.Errorf("read --state %s: %w", w.stateFile, err)
	}
	if w.state.Gateways == nil {
		w.state.Gateways = map[string]*gatewayState{}
	}
	return nil
}

func (w *watcher) saveState() error {
	raw, err := json.MarshalIndent(w.state, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(w.stateFile), ".tee-watch-*")
	if err != nil {
		return fmt.Errorf("write --state: %w", err)
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(raw)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err == nil {
		err = os.Rename(tmp.Name(), w.stateFile)
	}
	if err != nil {
		return fmt.Errorf("write --state: %w", err)
	}
	return nil
}

// publisher serves the last round.
type publisher struct {
	mu     sync.Mutex
	status []byte
	text   []byte
}

func (p *publisher) set(r *watchRound) {
	status, _ := json.MarshalIndent(r, "", "  ")
	var b strings.Builder
	fmt.Fprintf(&b, "tee_watch_last_round_timestamp_seconds %d\n", r.Time.Unix())
	fmt.Fprintf(&b, "tee_watch_round_errors %d\n", len(r.Errors))
	fmt.Fprintf(&b, "tee_watch_alerts %d\n", len(r.Alerts))
	if !r.ReleaseExpires.IsZero() {
		fmt.Fprintf(&b, "tee_watch_release_list_expiry_timestamp_seconds %d\n", r.ReleaseExpires.Unix())
	}
	addrs := make([]string, 0, len(r.Gateways))
	for addr := range r.Gateways {
		addrs = append(addrs, addr)
	}
	slices.Sort(addrs)
	for _, addr := range addrs {
		st, alert := r.Gateways[addr], 0
		if st.Alert {
			alert = 1
		}
		fmt.Fprintf(&b, "tee_watch_gateway_alert{gateway=%q,status=%q} %d\n", addr, st.Status, alert)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.status, p.text = status, []byte(b.String())
}

func (p *publisher) handler() http.Handler {
	serve := func(contentType string, body *[]byte) http.HandlerFunc {
		return func(rw http.ResponseWriter, _ *http.Request) {
			p.mu.Lock()
			raw := *body
			p.mu.Unlock()
			if raw == nil {
				http.Error(rw, "the first round is not finished", http.StatusServiceUnavailable)
				return
			}
			rw.Header().Set("Content-Type", contentType)
			_, _ = rw.Write(raw)
		}
	}
	mux := http.NewServeMux()
	mux.Handle("GET /status", serve("application/json", &p.status))
	mux.Handle("GET /metrics", serve("text/plain; version=0.0.4", &p.text))
	return mux
}
