package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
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
}

// newC4Modules returns the C4 modules. With both switches off it returns nil
// and touches nothing.
func newC4Modules(d c4Deps) ([]module, error) {
	ac := d.cfg.AuditMaterial
	if !ac.HeartbeatEnabled && !ac.Enabled {
		return nil, nil
	}
	submit, ok := d.submitter.(coordinator.MsgSubmitter)
	if !ok || d.ring == nil {
		return nil, errors.New("audit_material: needs the signed submitter and the Builder service key")
	}
	query := chaincli.NewTaskQueryClient(d.cfg.Chain)
	chain := &c4Chain{query: query, height: d.taskHeight, blockTime: time.Duration(max(ac.BlockTimeMs, 1)) * time.Millisecond}
	if ac.BlockTimeMs == 0 {
		chain.blockTime = 500 * time.Millisecond
	}
	tx := &c4Tx{submit: submit}
	var mods []module
	var svc *auditmat.Service
	if ac.Enabled {
		dcs, err := c4DataCenters(ac.DataCenters)
		if err != nil {
			return nil, err
		}
		storeDir := ac.StoreDir
		if storeDir == "" {
			storeDir = filepath.Join(d.cfg.DataDir, "c4material")
		}
		store, err := auditmat.OpenStore(storeDir)
		if err != nil {
			return nil, err
		}
		fetcher := &c4KeyFetcher{endpoints: ac.WorkerKeyEndpoints, ring: d.ring, chainID: d.cfg.Chain.ChainID, operator: d.operator}
		svc = auditmat.New(auditmat.Config{ChainID: d.cfg.Chain.ChainID, BuilderOperator: d.operator, AddressPrefix: d.cfg.Identity.Bech32Prefix,
			MaxBundleBytes: ac.MaxBundleBytes}, chain,
			c4Keys{resolver: d.keys, prefix: d.cfg.Identity.Bech32Prefix}, d.ring, fetcher, nil, store, dcs, nil, d.log)
		mods = append(mods, c4ServiceModule(d.log, ac.ListenAddr, svc, store, tx, chain))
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
		sender := c4heartbeat.New(c4heartbeat.Config{FallbackIntervalBlocks: ac.HeartbeatIntervalFallback, RunlogPath: runlog, DCID: dc},
			chain, tx, health, d.ring, d.log)
		mods = append(mods, c4LoopModule("c4-heartbeat", func(ctx context.Context) { sender.Run(ctx, time.Second) }))
	}
	return mods, nil
}

func c4Credentials(prefix string) (s3lock.Credentials, error) {
	access, secret := os.Getenv(prefix+"_ACCESS_KEY"), os.Getenv(prefix+"_SECRET_KEY")
	if prefix == "" || access == "" || secret == "" {
		return s3lock.Credentials{}, fmt.Errorf("audit_material: %s_ACCESS_KEY / %s_SECRET_KEY are not set", prefix, prefix)
	}
	return s3lock.Credentials{AccessKey: access, SecretKey: secret}, nil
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
		out = append(out, &auditmat.DC{ID: c.ID, S3: &s3lock.Client{Endpoint: strings.TrimRight(c.Endpoint, "/"), Region: c.Region,
			Bucket: c.Bucket, Admin: admin, Uploader: up, Downloader: down}})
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

func c4ServiceModule(log *slog.Logger, addr string, svc *auditmat.Service, store *auditmat.Store, tx *c4Tx, chain *c4Chain) module {
	loop := c4LoopModule("c4-audit-material", func(ctx context.Context) { svc.Run(ctx, tx, chain.lifecycleCap) })
	var server *http.Server
	return module{name: "c4-audit-material",
		start: func(ctx context.Context) error {
			if addr == "" {
				return errors.New("audit_material.listen_addr is required")
			}
			mux := http.NewServeMux()
			path, handler := nexusv1connect.NewAuditMaterialServiceHandler(svc)
			mux.Handle(path, handler)
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				return err
			}
			server = &http.Server{Handler: h2c.NewHandler(mux, &http2.Server{}), ReadHeaderTimeout: 10 * time.Second}
			go func() {
				if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Error("audit material listener", "error", err)
				}
			}()
			return loop.start(ctx)
		},
		stop: func(ctx context.Context) error {
			_ = loop.stop(ctx)
			if server != nil {
				_ = server.Shutdown(ctx)
			}
			return store.Close()
		}}
}

// c4Chain reads the V1 audit views and parameters.
type c4Chain struct {
	query     taskv1connect.QueryClient
	height    func(context.Context) (uint64, error)
	blockTime time.Duration

	mu       sync.Mutex
	lastHead uint64
	lastSeen time.Time
}

func (c *c4Chain) LatestHeight(ctx context.Context) (uint64, error) { return c.height(ctx) }

func (c *c4Chain) AuditMaterial(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	resp, err := c.query.V1AuditMaterial(ctx, connect.NewRequest(&taskv1.QueryV1AuditMaterialRequest{TaskId: taskID}))
	if err != nil {
		return nil, err
	}
	if resp.Msg.GetView() == nil {
		return nil, errors.New("empty V1 audit material view")
	}
	return resp.Msg.GetView(), nil
}

// Facts: no order or receipt fact is enforced by default (see
// auditmat.TaskFacts): the chain's input_hash and output_hash are not plain
// SHA-256 digests on every payload and output path.
func (c *c4Chain) Facts(ctx context.Context, taskID []byte) (auditmat.TaskFacts, error) {
	view, err := c.AuditMaterial(ctx, taskID)
	if err != nil {
		return auditmat.TaskFacts{}, err
	}
	return auditmat.TaskFacts{Worker: view.GetWorker()}, nil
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

func (c *c4Chain) lifecycleCap(ctx context.Context) uint64 {
	v, err := c.params(ctx)
	if err != nil {
		return 0
	}
	return v.GetMaxAuditLifecycleBlocks()
}

// Head estimates the lag from how long the node's head has not moved.
func (c *c4Chain) Head(ctx context.Context) (uint64, uint64, error) {
	h, err := c.height(ctx)
	if err != nil {
		return 0, 0, err
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if h != c.lastHead {
		c.lastHead, c.lastSeen = h, now
		return h, 0, nil
	}
	return h, uint64(now.Sub(c.lastSeen) / c.blockTime), nil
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

// c4KeyFetcher calls a Worker's AuditKeyService (endpoint from config).
type c4KeyFetcher struct {
	endpoints map[string]string
	ring      *servicekey.Ring
	chainID   string
	operator  string
}

func (f *c4KeyFetcher) FetchAuditKey(ctx context.Context, worker string, taskID []byte) (auditmaterial.Key, error) {
	base, ok := f.endpoints[worker]
	if !ok {
		return auditmaterial.Key{}, fmt.Errorf("no AuditKeyService endpoint configured for %s", worker)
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
	client := cortexv1connect.NewAuditKeyServiceClient(&http.Client{Timeout: 5 * time.Second}, base)
	resp, err := client.FetchAuditKey(ctx, connect.NewRequest(req))
	if err != nil {
		return auditmaterial.Key{}, err
	}
	return auditmaterial.KeyFromBytes(resp.Msg.GetAuditKey())
}
