package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/wire/auditmaterial"
	"github.com/TrueOpen/wire/dispatch"

	cortexv1 "github.com/TrueOpen/nexus/gen/trueopen/cortex/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/cortex/v1/cortexv1connect"
	"github.com/TrueOpen/nexus/gen/trueopen/nexus/v1/nexusv1connect"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/task/v1/taskv1connect"
	"github.com/TrueOpen/nexus/internal/auditmat"
	"github.com/TrueOpen/nexus/internal/c4heartbeat"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/s3lock"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

// c4Deps are what the C4 modules take from the app wiring.
type c4Deps struct {
	log        *slog.Logger
	cfg        *config.Config
	submitter  coordinator.Submitter
	ring       *servicekey.Ring
	keys       servicekey.Resolver
	operator   string
	taskHeight func(context.Context) (uint64, error)
	// ingressTLS is whether the ingress listener terminates TLS; the material
	// service is served only there (C4 code audit S3).
	ingressTLS bool
	// mountsFile is the mount table the ramfs check reads (tests).
	mountsFile string
}

// c4Wiring is what the C4 switches add to the app: modules, and the
// AuditMaterialService route on the ingress listener. material is the
// material plane package B wires its recheck trigger to (app/v1_material.go);
// nil unless audit_material.enabled.
type c4Wiring struct {
	modules []module
	// preflight runs before the ingress listener opens.
	preflight   []module
	ingressOpts []ingress.Option
	material    *c4Material
}

// c4Material is the running material plane: the service, its chain reads,
// its transaction sender and its event-driven panel cache.
type c4Material struct {
	svc   *auditmat.Service
	chain *c4Chain
	tx    *c4Tx
	panel auditmat.ChainPanel
}

// c4MaterialReadMaxBytes bounds one AuditMaterialService request (they are
// small signed messages; the bundle goes to S3, not through Nexus).
const c4MaterialReadMaxBytes = 64 << 10

// newC4Modules returns the C4 wiring. With both switches off it returns the
// zero wiring and touches nothing.
func newC4Modules(d c4Deps) (c4Wiring, error) {
	ac := d.cfg.AuditMaterial
	if !ac.HeartbeatEnabled && !ac.Enabled {
		return c4Wiring{}, nil
	}
	submit, ok := d.submitter.(coordinator.MsgSubmitter)
	if !ok || d.ring == nil {
		return c4Wiring{}, errors.New("audit_material: needs the signed submitter and the Builder service key")
	}
	if ac.Enabled && !d.ingressTLS {
		return c4Wiring{}, errors.New("audit_material.enabled needs ingress TLS: the material requests and replies carry the per-object keys")
	}
	query := chaincli.NewTaskQueryClient(d.cfg.Chain)
	chain := &c4Chain{query: query, height: d.taskHeight, chainID: d.cfg.Chain.ChainID,
		local: chaincli.NewConfiguredNodeSync(d.cfg.Chain, 2*time.Second)}
	for _, addr := range ac.ReferenceGRPCAddrs {
		chain.refs = append(chain.refs, chaincli.NewNodeSync(addr, 2*time.Second))
	}
	tx := &c4Tx{submit: submit}
	var w c4Wiring
	var svc *auditmat.Service
	if ac.Enabled {
		dcs, err := c4DataCenters(ac.DataCenters)
		if err != nil {
			return c4Wiring{}, err
		}
		keyNets, err := ac.KeyServicePrefixes()
		if err != nil {
			return c4Wiring{}, err
		}
		if len(keyNets) > 0 {
			d.log.Info("audit key fetch may dial private networks", "cidrs", ac.KeyServiceAllowedPrivateCIDRs)
		}
		keyDir := ac.KeyDir
		if keyDir == "" {
			keyDir = auditmat.DefaultKeyDir
		}
		mirror, err := auditmat.OpenKeyStore(keyDir, !ac.KeyDirAllowNonRAMFS, d.mountsFile)
		if err != nil {
			return c4Wiring{}, fmt.Errorf("audit_material.key_dir: %w", err)
		}
		storeDir := ac.StoreDir
		if storeDir == "" {
			storeDir = filepath.Join(d.cfg.DataDir, "c4material")
		}
		store, err := auditmat.OpenStore(storeDir)
		if err != nil {
			return c4Wiring{}, err
		}
		fetcher := &c4KeyFetcher{ring: d.ring, chainID: d.cfg.Chain.ChainID, operator: d.operator, allowed: keyNets}
		// Package B (第 6 项): the panel view is an event-driven cache with
		// the query as the fallback; app/v1_material.go feeds it the events.
		panel := auditmat.NewEventPanel(chain, 0, nil)
		svc = auditmat.New(auditmat.Config{ChainID: d.cfg.Chain.ChainID, BuilderOperator: d.operator, AddressPrefix: d.cfg.Identity.Bech32Prefix,
			MaxBundleBytes: ac.MaxBundleBytes, ConfirmMemoryBytes: ac.ConfirmMemoryBytes, KeyMirror: mirror}, chain,
			c4Keys{resolver: d.keys, prefix: d.cfg.Identity.Bech32Prefix}, d.ring, fetcher, panel, store, dcs, nil, d.log)
		w.material = &c4Material{svc: svc, chain: chain, tx: tx, panel: panel}
		path, handler := nexusv1connect.NewAuditMaterialServiceHandler(svc, connect.WithReadMaxBytes(c4MaterialReadMaxBytes))
		w.ingressOpts = append(w.ingressOpts, ingress.WithRoute(path, http.MaxBytesHandler(handler, 2*c4MaterialReadMaxBytes)))
		w.preflight = append(w.preflight, module{name: "c4-storage-keys", start: svc.CheckStorageKeys, stop: func(context.Context) error { return nil }})
		w.modules = append(w.modules, c4ServiceModule(svc, store, tx, chain))
	}
	if ac.HeartbeatEnabled {
		runlog := ac.RunlogPath
		if runlog == "" {
			runlog = filepath.Join(d.cfg.DataDir, "outage_runlog.jsonl")
		}
		dc := ""
		if len(ac.DataCenters) > 0 {
			dc = ac.DataCenters[0].ID
		}
		var health c4heartbeat.Health
		if svc != nil {
			health = svc
		}
		sender := c4heartbeat.New(c4heartbeat.Config{FallbackIntervalBlocks: ac.HeartbeatIntervalFallback, RunlogPath: runlog, DCID: dc,
			Declarer: d.operator},
			chain, tx, health, d.ring, d.log)
		w.modules = append(w.modules, c4LoopModule("c4-heartbeat", func(ctx context.Context) { sender.Run(ctx, time.Second) }))
	}
	return w, nil
}

func c4Credentials(prefix string) (s3lock.Credentials, error) {
	access, secret := os.Getenv(prefix+"_ACCESS_KEY"), os.Getenv(prefix+"_SECRET_KEY")
	if prefix == "" || access == "" || secret == "" {
		return s3lock.Credentials{}, fmt.Errorf("audit_material: %s_ACCESS_KEY / %s_SECRET_KEY are not set", prefix, prefix)
	}
	return s3lock.Credentials{AccessKey: access, SecretKey: secret}, nil
}

// c4PresignEndpoint checks a data center's presign_endpoint: empty, or
// http(s)://host[:port] with no path, query or user.
func c4PresignEndpoint(c config.AuditDataCenterConfig) (string, error) {
	raw := strings.TrimRight(strings.TrimSpace(c.PresignEndpoint), "/")
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil || u.Fragment != "" {
		return "", fmt.Errorf("audit_material: data center %s: presign_endpoint %q must be https://host[:port] with no path", c.ID, c.PresignEndpoint)
	}
	return raw, nil
}

func c4DataCenters(cfgs []config.AuditDataCenterConfig) ([]*auditmat.DC, error) {
	if len(cfgs) == 0 {
		return nil, errors.New("audit_material: no data_centers")
	}
	var out []*auditmat.DC
	for _, c := range cfgs {
		admin, err := c4Credentials(c.AdminEnv)
		if err != nil {
			return nil, err
		}
		up, err := c4Credentials(c.UploaderEnv)
		if err != nil {
			return nil, err
		}
		down, err := c4Credentials(c.DownloaderEnv)
		if err != nil {
			return nil, err
		}
		presign, err := c4PresignEndpoint(c)
		if err != nil {
			return nil, err
		}
		out = append(out, &auditmat.DC{ID: c.ID, S3: &s3lock.Client{Endpoint: strings.TrimRight(c.Endpoint, "/"), PresignEndpoint: presign,
			Region: c.Region, Bucket: c.Bucket, Admin: admin, Uploader: up, Downloader: down}})
	}
	return out, nil
}

// c4LoopModule runs fn until Stop.
func c4LoopModule(name string, fn func(context.Context)) module {
	var cancel context.CancelFunc
	var done chan struct{}
	return module{name: name,
		start: func(context.Context) error {
			ctx, c := context.WithCancel(context.Background())
			cancel, done = c, make(chan struct{})
			go func() { defer close(done); fn(ctx) }()
			return nil
		},
		stop: func(ctx context.Context) error {
			if cancel == nil {
				return nil
			}
			cancel()
			select {
			case <-done:
			case <-ctx.Done():
			}
			return nil
		}}
}

// c4ServiceModule runs the outbox, probes and cleanup; the RPCs are served by
// the ingress listener, which stops first.
func c4ServiceModule(svc *auditmat.Service, store *auditmat.Store, tx *c4Tx, chain *c4Chain) module {
	loop := c4LoopModule("c4-audit-material", func(ctx context.Context) { svc.Run(ctx, tx, chain.lifecycleCap) })
	return module{name: "c4-audit-material",
		start: loop.start,
		stop: func(ctx context.Context) error {
			_ = loop.stop(ctx)
			return store.Close()
		}}
}

// c4SyncSource is one node's height and catching-up flag.
type c4SyncSource interface {
	Height(ctx context.Context) (uint64, error)
	Syncing(ctx context.Context) (bool, error)
}

// c4Chain reads the V1 audit views, task facts and parameters.
type c4Chain struct {
	query   taskv1connect.QueryClient
	height  func(context.Context) (uint64, error)
	chainID string
	// local is this Builder's node; refs are other nodes of the network.
	local c4SyncSource
	refs  []c4SyncSource
}

func (c *c4Chain) LatestHeight(ctx context.Context) (uint64, error) { return c.height(ctx) }

// queryErr marks a NotFound answer so the material service can tell an
// unknown task (business) from a chain outage.
func queryErr(err error) error {
	if connect.CodeOf(err) == connect.CodeNotFound {
		return fmt.Errorf("%w: %v", auditmat.ErrNotFound, err)
	}
	return err
}

func (c *c4Chain) AuditMaterial(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	resp, err := c.query.V1AuditMaterial(ctx, connect.NewRequest(&taskv1.QueryV1AuditMaterialRequest{TaskId: taskID}))
	if err != nil {
		return nil, queryErr(err)
	}
	if resp.Msg.GetView() == nil {
		return nil, errors.New("empty V1 audit material view")
	}
	return resp.Msg.GetView(), nil
}

func (c *c4Chain) TaskBuilders(ctx context.Context, taskID []byte) ([]string, error) {
	resp, err := c.query.TaskBuilders(ctx, connect.NewRequest(&taskv1.QueryTaskBuildersRequest{TaskId: taskID}))
	if err != nil {
		return nil, queryErr(err)
	}
	sel := resp.Msg.GetSelection()
	if sel == nil || !bytes.Equal(sel.GetTaskId(), taskID) {
		return nil, fmt.Errorf("%w: no Task Builder selection", auditmat.ErrNotFound)
	}
	return sel.GetSelectedTaskBuilders(), nil
}

// Facts are the facts the chain states for the five checks (H4): the task
// core's accepted input hash and task type, and the accepted InferReceipt.
func (c *c4Chain) Facts(ctx context.Context, taskID []byte) (auditmat.TaskFacts, error) {
	resp, err := c.query.Task(ctx, connect.NewRequest(&taskv1.QueryTaskRequest{TaskId: taskID}))
	if err != nil {
		return auditmat.TaskFacts{}, queryErr(err)
	}
	core := resp.Msg.GetTask().GetActive().GetCore()
	if core == nil || !bytes.Equal(core.GetTaskId(), taskID) {
		return auditmat.TaskFacts{}, fmt.Errorf("%w: the task is compacted or absent", auditmat.ErrNotFound)
	}
	receipt, err := c.query.InferReceipt(ctx, connect.NewRequest(&taskv1.QueryInferReceiptRequest{TaskId: taskID}))
	if err != nil {
		return auditmat.TaskFacts{}, queryErr(err)
	}
	r := receipt.Msg.GetReceipt()
	if r == nil || !bytes.Equal(r.GetTaskId(), taskID) {
		return auditmat.TaskFacts{}, fmt.Errorf("%w: no accepted receipt", auditmat.ErrNotFound)
	}
	var id [32]byte
	copy(id[:], taskID)
	return auditmat.FactsFromChain(c.chainID, id, auditmat.ChainTask{
		TaskType: core.GetTaskType(), AcceptedTaskHash: core.GetAcceptedTaskHash(),
		AcceptedInputHash: core.GetAcceptedInputHash(), Receipt: r,
	}), nil
}

func (c *c4Chain) params(ctx context.Context) (*taskv1.VerificationParamsV1, error) {
	resp, err := c.query.Params(ctx, connect.NewRequest(&taskv1.QueryTaskParamsRequest{}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.GetParams().GetVerification(), nil
}

func (c *c4Chain) HeartbeatIntervalBlocks(ctx context.Context) (uint64, error) {
	v, err := c.params(ctx)
	if err != nil {
		return 0, err
	}
	return v.GetBuilderHeartbeatIntervalBlocks(), nil
}

// ManualOutage reads the chain's manual outage as declarer (the Task
// Builder's operator address) sees it: the aggregate switch and declarer's
// own declaration row (package B 第 10 项; the rows come with the
// V1OutageClock query's declarations list).
func (c *c4Chain) ManualOutage(ctx context.Context, declarer string) (c4heartbeat.OutageState, error) {
	resp, err := c.query.V1OutageClock(ctx, connect.NewRequest(&taskv1.QueryV1OutageClockRequest{}))
	if err != nil {
		return c4heartbeat.OutageState{}, err
	}
	return outageStateOf(resp.Msg, declarer), nil
}

func outageStateOf(m *taskv1.QueryV1OutageClockResponse, declarer string) c4heartbeat.OutageState {
	st := c4heartbeat.OutageState{InForce: m.GetManualOutageInForce(), Rows: len(m.GetDeclarations())}
	for _, row := range m.GetDeclarations() {
		if row.GetDeclarer() == declarer {
			st.OwnExpires = row.GetExpiresHeight()
		}
	}
	return st
}

// OutageExtensionMaxBlocks is outage_extension_max_blocks: a manual outage
// declaration may not ask for more.
func (c *c4Chain) OutageExtensionMaxBlocks(ctx context.Context) (uint64, error) {
	v, err := c.params(ctx)
	if err != nil {
		return 0, err
	}
	return v.GetOutageExtensionMaxBlocks(), nil
}

func (c *c4Chain) lifecycleCap(ctx context.Context) uint64 {
	v, err := c.params(ctx)
	if err != nil {
		return 0
	}
	return v.GetMaxAuditLifecycleBlocks()
}

// Head returns the local node's height and how far it is behind the network
// (C4 §2.1 第 3 条 gate 1, H3): a node reporting that it is catching up is
// behind; otherwise the lag is the highest reference node's height minus
// the local height. A reference that does not answer is ignored (it says
// nothing about this Builder); with none configured only the catching-up
// flag counts. Slow blocks therefore never trip the gate.
func (c *c4Chain) Head(ctx context.Context) (uint64, uint64, error) {
	h, err := c.height(ctx)
	if err != nil {
		return 0, 0, err
	}
	lag := uint64(0)
	if c.local != nil {
		if syncing, err := c.local.Syncing(ctx); err == nil && syncing {
			lag = c4heartbeat.MaxChainLagBlocks + 1
		}
	}
	for _, ref := range c.refs {
		rh, err := ref.Height(ctx)
		if err != nil || rh <= h {
			continue
		}
		lag = max(lag, rh-h)
	}
	return h, lag, nil
}

// c4Tx sends the Builder's C4 transactions through the shared submitter.
type c4Tx struct{ submit coordinator.MsgSubmitter }

func (t *c4Tx) BuilderAddress() string { return t.submit.SignerAddress() }
func (t *c4Tx) Address() string        { return t.submit.SignerAddress() }

func (t *c4Tx) send(ctx context.Context, kind string, msg proto.Message) error {
	_, err := t.submit.SubmitMsg(ctx, kind, "/"+string(msg.ProtoReflect().Descriptor().FullName()), msg)
	return err
}

func (t *c4Tx) SendHeartbeat(ctx context.Context, m *taskv1.MsgBuilderHeartbeat) error {
	return t.send(ctx, "MsgBuilderHeartbeat", m)
}
func (t *c4Tx) SendInfraOutage(ctx context.Context, m *taskv1.MsgSetInfraOutage) error {
	return t.send(ctx, "MsgSetInfraOutage", m)
}
func (t *c4Tx) SendAttest(ctx context.Context, m *taskv1.MsgBatchAttestMaterialReceipts) error {
	return t.send(ctx, "MsgBatchAttestMaterialReceipts", m)
}
func (t *c4Tx) SendDispute(ctx context.Context, m *taskv1.MsgResolveMaterialDispute) error {
	return t.send(ctx, "MsgResolveMaterialDispute", m)
}

// c4Simulator is the shared submitter's dry run outside the sequence lock.
type c4Simulator interface {
	SimulateShieldMsg(ctx context.Context, kind, typeURL string, msg proto.Message, gasLimit uint64) (chaincli.SimResult, error)
}

// SimulateDispute dry-runs a ruling (package B): a ruling the chain would
// refuse is not sent.
func (t *c4Tx) SimulateDispute(ctx context.Context, m *taskv1.MsgResolveMaterialDispute) (chaincli.SimResult, error) {
	sim, ok := t.submit.(c4Simulator)
	if !ok {
		return chaincli.SimResult{}, errors.New("the submitter cannot simulate")
	}
	return sim.SimulateShieldMsg(ctx, "MsgResolveMaterialDispute", "/"+string(m.ProtoReflect().Descriptor().FullName()), m, 0)
}

// c4Keys verifies request signatures against the current ACTIVE service key.
type c4Keys struct {
	resolver servicekey.Resolver
	prefix   string
}

func (k c4Keys) VerifyRequest(ctx context.Context, participant, operator string, nonce uint64, digest [32]byte, sig []byte) error {
	pub, state, err := servicekey.Current(ctx, k.resolver, k.prefix, participant, operator)
	if err != nil {
		return err
	}
	if state.AuthorizationNonce != nonce {
		return fmt.Errorf("request nonce %d is not the current %d", nonce, state.AuthorizationNonce)
	}
	return dispatch.VerifyDigestSignature(pub, digest[:], sig)
}

// c4KeyFetcher calls a Worker's AuditKeyService at the endpoint its signed
// confirmation named, over TLS pinned to the SHA-256 of the endpoint's leaf
// certificate (DER) that the confirmation also signed (H5). No CA is
// consulted: the pin is the identity.
type c4KeyFetcher struct {
	ring     servicekey.Signer
	chainID  string
	operator string
	// allowed are the non-public networks that may be dialed besides public addresses
	// (audit_material.key_service_allowed_private_cidrs).
	allowed  []netip.Prefix
	lookupIP func(ctx context.Context, host string) ([]netip.Addr, error)
	// client overrides the HTTP client (tests).
	client func(target auditmat.KeyTarget) *http.Client
}

type pinnedTLSOptions struct {
	allowed  []netip.Prefix
	lookupIP func(ctx context.Context, host string) ([]netip.Addr, error)
}

var blockedIPv4Prefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var blockedIPv6Prefixes = []netip.Prefix{
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

var (
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	sixToFourPrefix      = netip.MustParsePrefix("2002::/16")
)

func isPublicIPv4(addr netip.Addr) bool {
	if !addr.Is4() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, p := range blockedIPv4Prefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// isPublicUnicastAddr reports whether addr is a globally routable public unicast IP.
func isPublicUnicastAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.WithZone("").Unmap()
	if addr.Is4() {
		return isPublicIPv4(addr)
	}
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, p := range blockedIPv6Prefixes {
		if p.Contains(addr) {
			return false
		}
	}
	raw := addr.As16()
	if nat64WellKnownPrefix.Contains(addr) {
		return isPublicIPv4(netip.AddrFrom4([4]byte{raw[12], raw[13], raw[14], raw[15]}))
	}
	if sixToFourPrefix.Contains(addr) {
		return isPublicIPv4(netip.AddrFrom4([4]byte{raw[2], raw[3], raw[4], raw[5]}))
	}
	return true
}

func isAllowedKeyServiceAddr(addr netip.Addr, allowed []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	unmapped := addr.WithZone("").Unmap()
	for _, p := range allowed {
		if p.Contains(unmapped) {
			return true
		}
	}
	return isPublicUnicastAddr(unmapped)
}

// pinnedTLSClient accepts exactly the leaf certificate whose DER hashes to
// pin, refuses all HTTP redirects, and dials only public unicast IPs and
// the networks in opts.allowed.
func pinnedTLSClient(pin []byte, opts pinnedTLSOptions) *http.Client {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // replaced by the pin check below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("audit key service presented no certificate")
			}
			if sum := sha256.Sum256(cs.PeerCertificates[0].Raw); !bytes.Equal(sum[:], pin) {
				return errors.New("audit key service certificate does not match the pinned SHA-256")
			}
			return nil
		},
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	lookup := opts.lookupIP
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	transport := &http.Transport{
		TLSClientConfig:   cfg,
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("invalid key service address %q: %w", addr, err)
			}
			var addrs []netip.Addr
			if literal, pErr := netip.ParseAddr(host); pErr == nil {
				addrs = []netip.Addr{literal}
			} else {
				addrs, err = lookup(ctx, host)
				if err != nil {
					return nil, fmt.Errorf("resolve key service host %q: %w", host, err)
				}
			}
			if len(addrs) == 0 {
				return nil, fmt.Errorf("key service host %q resolved to no addresses", host)
			}
			validated := make([]netip.Addr, 0, len(addrs))
			for _, ip := range addrs {
				clean := ip.WithZone("").Unmap()
				if !isAllowedKeyServiceAddr(clean, opts.allowed) {
					return nil, fmt.Errorf("key service address %s is not a permitted public unicast IP (audit_material.key_service_allowed_private_cidrs opens private networks)", ip.String())
				}
				validated = append(validated, clean)
			}
			var lastErr error
			for _, ip := range validated {
				conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dErr == nil {
					return conn, nil
				}
				lastErr = dErr
			}
			return nil, lastErr
		},
	}
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (f *c4KeyFetcher) FetchAuditKey(ctx context.Context, target auditmat.KeyTarget, taskID []byte) (auditmaterial.Key, error) {
	if !strings.HasPrefix(target.Endpoint, "https://") || len(target.CertSHA256) != 32 {
		return auditmaterial.Key{}, fmt.Errorf("no pinned AuditKeyService endpoint recorded for %s", target.Worker)
	}
	key := f.ring.Key()
	if key.Signer == nil || key.Revoked {
		return auditmaterial.Key{}, errors.New("no current service key")
	}
	req := &cortexv1.FetchAuditKeyRequestV1{SchemaVersion: 1, ChainId: f.chainID, TaskId: taskID, BuilderOperatorAddress: f.operator,
		IssuedUnixMs: uint64(time.Now().UnixMilli()), ServiceAuthorizationNonce: key.Nonce}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(req)
	if err != nil {
		return auditmaterial.Key{}, err
	}
	digest, err := dispatch.SigningDigest("cortex.v1.FetchAuditKeyRequestV1", raw)
	if err != nil {
		return auditmaterial.Key{}, err
	}
	if req.ServiceSignature, err = key.Signer.SignDigest(digest); err != nil {
		return auditmaterial.Key{}, err
	}
	httpClient := pinnedTLSClient(target.CertSHA256, pinnedTLSOptions{
		allowed:  f.allowed,
		lookupIP: f.lookupIP,
	})
	if f.client != nil {
		httpClient = f.client(target)
	}
	client := cortexv1connect.NewAuditKeyServiceClient(httpClient, strings.TrimRight(target.Endpoint, "/"))
	resp, err := client.FetchAuditKey(ctx, connect.NewRequest(req))
	if err != nil {
		return auditmaterial.Key{}, err
	}
	return auditmaterial.KeyFromBytes(resp.Msg.GetAuditKey())
}
