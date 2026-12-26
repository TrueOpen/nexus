// Package app is the composition root of nexus: it wires the modules in dependency order and provides a single Start/Stop.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	wiredispatch "github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/nexus/internal/aggregator"
	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/billingcheck"
	"github.com/TrueOpen/nexus/internal/builderreg"
	"github.com/TrueOpen/nexus/internal/canary"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/chainreset"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/diffusion"
	"github.com/TrueOpen/nexus/internal/dispatchstream"
	"github.com/TrueOpen/nexus/internal/fasttrack"
	"github.com/TrueOpen/nexus/internal/handraise"
	"github.com/TrueOpen/nexus/internal/hash32text"
	"github.com/TrueOpen/nexus/internal/identity"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/ingresstls"
	"github.com/TrueOpen/nexus/internal/inlinemedia"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/lorastore"
	"github.com/TrueOpen/nexus/internal/microbatch"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/nodeinventory"
	"github.com/TrueOpen/nexus/internal/ops"
	"github.com/TrueOpen/nexus/internal/opsmetrics"
	"github.com/TrueOpen/nexus/internal/outputdelivery"
	"github.com/TrueOpen/nexus/internal/payloadstore"
	"github.com/TrueOpen/nexus/internal/relay"
	"github.com/TrueOpen/nexus/internal/sdkauth"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/sublease"
	"github.com/TrueOpen/nexus/internal/takeover"
	"github.com/TrueOpen/nexus/internal/taskdata"
	"github.com/TrueOpen/nexus/internal/tee"
)

// module is a named startable/stoppable unit.
type module struct {
	name  string
	start func(context.Context) error
	stop  func(context.Context) error
}

type lifecycle interface {
	Start(context.Context) error
	Stop(context.Context) error
}

type outputRecoveryLifecycle struct {
	lifecycle
	complete func() error
}

func (l outputRecoveryLifecycle) Start(ctx context.Context) error {
	if err := l.lifecycle.Start(ctx); err != nil {
		return err
	}
	if err := l.complete(); err != nil {
		_ = l.lifecycle.Stop(ctx)
		return fmt.Errorf("complete output recovery: %w", err)
	}
	return nil
}

func runtimeModules(taskData, rl, coord, outputs, streams, ing lifecycle) []module {
	return []module{
		{"task-data", taskData.Start, taskData.Stop},
		{"relay", rl.Start, rl.Stop},
		{"coordinator", coord.Start, coord.Stop},
		{"output-delivery", outputs.Start, outputs.Stop},
		{"dispatch-stream", streams.Start, streams.Stop},
		{"ingress", ing.Start, ing.Stop},
	}
}

type taskDataTaskAuthority interface {
	LatestHeight(context.Context) (uint64, error)
	QueryTask(context.Context, chaincli.TaskKey) (chaincli.OnChainTask, error)
}

type taskDataKeyAuthority interface {
	QueryCurrentServiceKey(context.Context, string, string) (chaincli.ServiceKeyState, error)
}

// taskDataProfileAuthority is the query path Finalize uses to decide whether a manifest belongs to the locked schema.
type taskDataProfileAuthority interface {
	QueryProfile(ctx context.Context, modelID string, profileVersion uint32) (chaincli.ProfileState, error)
}

type taskDataAuthority struct {
	tasks    taskDataTaskAuthority
	keys     taskDataKeyAuthority
	profiles taskDataProfileAuthority
}

func newTaskDataAuthority(tasks taskDataTaskAuthority, keys taskDataKeyAuthority, profiles taskDataProfileAuthority) taskDataAuthority {
	return taskDataAuthority{tasks: tasks, keys: keys, profiles: profiles}
}

func (a taskDataAuthority) LatestHeight(ctx context.Context) (uint64, error) {
	return a.tasks.LatestHeight(ctx)
}

func (a taskDataAuthority) QueryTask(ctx context.Context, key chaincli.TaskKey) (chaincli.OnChainTask, error) {
	return a.tasks.QueryTask(ctx, key)
}

// QueryInferReceipt forwards to the Task Chain when it can read accepted receipts (taskdata's
// AcceptedReceiptAuthority).
func (a taskDataAuthority) QueryInferReceipt(ctx context.Context, taskID string) (chaincli.AcceptedInferReceipt, error) {
	reader, ok := a.tasks.(taskdata.AcceptedReceiptAuthority)
	if !ok {
		return chaincli.AcceptedInferReceipt{}, chaincli.ErrNotFound
	}
	return reader.QueryInferReceipt(ctx, taskID)
}

func (a taskDataAuthority) QueryCurrentServiceKey(ctx context.Context, participantType, operator string) (chaincli.ServiceKeyState, error) {
	return a.keys.QueryCurrentServiceKey(ctx, participantType, operator)
}

func (a taskDataAuthority) QueryProfile(ctx context.Context, modelID string, profileVersion uint32) (chaincli.ProfileState, error) {
	return a.profiles.QueryProfile(ctx, modelID, profileVersion)
}

// memberCheckPause spaces out the lookups of the start-up check of the task input indexes: at most
// ten chain reads a second, whatever number of orders is in retention.
const memberCheckPause = 100 * time.Millisecond

type taskDataLifecycle struct {
	log       *slog.Logger
	store     *taskdata.Store
	policy    taskdata.RecoveryResolver
	authority taskDataTaskAuthority
	interval  time.Duration
	second    uint32 // of the minute a sweep starts at, see sweepDelay
	metrics   *opsmetrics.Registry

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func (l *taskDataLifecycle) Start(ctx context.Context) error {
	if err := l.store.Recover(ctx, l.policy); err != nil {
		return fmt.Errorf("recover task data: %w", err)
	}
	loopCtx, cancel := context.WithCancel(context.Background())
	l.cancel = cancel
	l.wg.Add(2)
	go func() {
		defer l.wg.Done()
		check := l.store.CheckMemberCopies(loopCtx, l.policy, memberCheckPause)
		l.metrics.Add(opsmetrics.CounterInputIndexCheck, "stale", uint64(check.Stale))
		l.metrics.Add(opsmetrics.CounterInputIndexCheck, "failed", uint64(check.Failed))
		if check.Done {
			l.metrics.Inc(opsmetrics.CounterInputIndexCheck, "done")
		}
	}()
	go func() {
		defer l.wg.Done()
		timer := time.NewTimer(sweepDelay(time.Now(), l.interval, l.second))
		defer timer.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-timer.C:
				timer.Reset(sweepDelay(time.Now(), l.interval, l.second))
				height, err := l.authority.LatestHeight(loopCtx)
				if err != nil || height == 0 {
					if loopCtx.Err() == nil {
						l.log.Warn("taskdata: retention height unavailable; retaining objects")
					}
					continue
				}
				if err := l.store.Sweep(loopCtx, height, l.policy); err != nil && loopCtx.Err() == nil {
					l.log.Warn("taskdata: retention sweep failed", "height", height, "err", err)
				}
			}
		}
	}()
	return nil
}

// sweepDelay is the time from now to the next sweep: an interval of whole minutes starts at the
// given second of the minute (config.TaskDataConfig.SweepSecond), another one runs from now.
func sweepDelay(now time.Time, interval time.Duration, second uint32) time.Duration {
	if interval < time.Minute || interval%time.Minute != 0 {
		return interval
	}
	next := now.Truncate(time.Minute).Add(time.Duration(second) * time.Second)
	for next.Sub(now) < time.Second { // also when the timer fired a little early, before second 0 too
		next = next.Add(time.Minute)
	}
	return next.Sub(now) + interval - time.Minute
}

func (l *taskDataLifecycle) Stop(context.Context) error {
	if l.cancel != nil {
		l.cancel()
		l.wg.Wait()
	}
	return nil
}

func taskDataRoot(dataDir string) string { return filepath.Join(dataDir, "task-data") }

type App struct {
	chainReset       *chainreset.Monitor
	auditFatal       <-chan error // nil when the material service is off
	cfg              config.Config
	log              *slog.Logger
	kv               kv.Store
	replayCache      *sdkauth.PebbleReplayCache // writes to kv in the background; closed before it
	modules          []module
	beginIngressStop func(context.Context) error
	// dispatch is nil when direct dispatch is not configured.
	dispatch      *directDispatch
	ingress       *ingress.Server
	fastTrack     *fasttrack.Handler
	loraStore     *lorastore.Store
	subleaseMgr   *sublease.Manager
	microbatcher  *microbatch.Batcher
	aggregatorSvc *aggregator.Service
	canarySched   *canary.BlindShadowCanary
	billingSvc    *billingcheck.Service
	inlineMedia   *inlinemedia.Relay
	teeSvc        *tee.Service
}

// IngressAddr returns the bound ingress TCP address once Start has completed.
func (a *App) IngressAddr() string {
	if a.ingress == nil {
		return ""
	}
	return a.ingress.Addr()
}

// SubLeaseManager returns the active L2 SubLease & 2D MST Voucher Manager, or nil if unconfigured.
func (a *App) SubLeaseManager() *sublease.Manager { return a.subleaseMgr }

// Microbatcher returns the active L2 2s ShardMicrobatch Batcher, or nil if unconfigured.
func (a *App) Microbatcher() *microbatch.Batcher { return a.microbatcher }

// Aggregator returns the active L4 M=5 Global Microbatch Aggregator service, or nil if unconfigured.
func (a *App) Aggregator() *aggregator.Service { return a.aggregatorSvc }

// Canary returns the active 0.05% BlindShadowCanary scheduler, or nil if unconfigured.
func (a *App) Canary() *canary.BlindShadowCanary { return a.canarySched }

// FastTrack returns the active fast-track direct streaming handler, or nil if disabled.
func (a *App) FastTrack() *fasttrack.Handler { return a.fastTrack }

// LoraStore returns the active private MediaCAS / LoRA store, or nil if disabled.
func (a *App) LoraStore() *lorastore.Store { return a.loraStore }

// BillingCheck returns the active D5 async billing check service, or nil if disabled.
func (a *App) BillingCheck() *billingcheck.Service { return a.billingSvc }

// InlineMediaRelay returns the active D5 inline multimedia streaming relay, or nil if disabled.
func (a *App) InlineMediaRelay() *inlinemedia.Relay { return a.inlineMedia }

// TEEService returns the active AMD SEV-SNP remote attestation service, or nil when tee.enabled is false.
func (a *App) TEEService() *tee.Service { return a.teeSvc }

type chainEventOptions struct {
	task          []chaincli.Option
	hub           []chaincli.Option
	protocolOnHub bool
}

// newChainEventOptions builds the chain client options; heightPoll is the Task node height poll
// interval that drives new-block events.
func newChainEventOptions(store kv.Store, mode config.AuthorityMode, heightPoll time.Duration) chainEventOptions {
	options := chainEventOptions{
		task: []chaincli.Option{
			chaincli.WithEventStore(store),
			chaincli.WithHeightEvents(heightPoll),
		},
	}
	if mode == config.AuthorityHub {
		options.hub = []chaincli.Option{
			chaincli.WithEventStore(store),
			chaincli.WithProtocolEvents(),
		}
		options.protocolOnHub = true
		return options
	}
	options.task = append(options.task, chaincli.WithProtocolEvents())
	return options
}

// New wires up every module (dependency order: chain -> builder-registration -> relay -> coordinator -> ingress).
func New(cfg config.Config, log *slog.Logger) (*App, error) {
	if err := cfg.TaskData.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.Chain.TxConfirm.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.Chain.ValidateHeightPoll(); err != nil {
		return nil, err
	}
	if err := cfg.Chain.ValidateFee(); err != nil {
		return nil, err
	}
	teeRT, err := bootstrapTEERuntime(&cfg, log)
	if err != nil {
		return nil, err
	}
	if err := cfg.ValidateSecurity(); err != nil {
		return nil, err
	}
	if err := cfg.ValidateTEE(); err != nil {
		return nil, err
	}
	if err := cfg.ValidateTransport(); err != nil {
		return nil, err
	}
	if err := cfg.NodeInventory.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.FastTrack.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.ValidateADR0047(); err != nil {
		return nil, err
	}
	if err := cfg.BillingCheck.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.InlineMedia.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.Probe.Validate(); err != nil {
		return nil, err
	}
	if err := cfg.V1.Validate(cfg.Chain); err != nil {
		return nil, err
	}
	if cfg.Probe.Enabled {
		// C5: the probe library (internal/probe) is not yet connected to the
		// order signer, the dispatch path and the chain event and transaction
		// clients; starting with probes on would commit nothing and probe
		// nobody, so it is refused rather than silently ignored.
		return nil, fmt.Errorf("probe: probe orders are not wired into this build; leave probe.enabled off")
	}
	// The ingress terminates TLS itself: the certificate is created by `nexus tls init` (or TEE bootstrap) and the operator puts the
	// fingerprint on chain via `nexus builder register`; start only loads it and checks it against the on-chain fingerprint in the registration module.
	// When TLS is not enabled it stays plaintext h2c.
	tlsMaterial, err := ingresstls.Load(cfg.Ingress.TLS, cfg.DataDir)
	if err != nil {
		return nil, err
	}
	if tlsMaterial.Enabled() {
		log.Info("ingress tls enabled", "tls_pubkey_hash", tlsMaterial.PubKeyHash, "not_after", tlsMaterial.Leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	// metrics are the order path's stage timings, skips and Worker outcomes, for the operator
	// status and the public statistics.
	metrics := opsmetrics.New()
	// Every client of the task chain below takes its transport from cfg.Chain.
	nodeSwitch, err := chaincli.NewNodeSwitch(log, cfg.Chain, func(from, to int) {
		metrics.Inc(opsmetrics.CounterChainNodeChanges, fmt.Sprintf("%d->%d", from, to))
	}, func(from, to int) {
		metrics.Inc(opsmetrics.CounterChainNodeFailedChanges, fmt.Sprintf("%d->%d", from, to))
	})
	if err != nil {
		return nil, err
	}
	if nodeSwitch != nil {
		nodeSwitch.Start(context.Background())
		cfg.Chain.Transport = nodeSwitch
	}
	// Local persistence: open pebble under DataDir (for crash recovery); failing to open it is treated as a config error and fails outright --
	// silently degrading to memory would quietly disable restart recovery in production.
	// Local state belongs to one chain: it is checked against the chain's identity before anything reads it.
	var identitySource chainreset.Source
	if src, ok := chaincli.New(log, cfg.Chain).(chainreset.Source); ok {
		identitySource = src
	}
	store, chainResetMonitor, err := openLocalStateWithPolicy(log, cfg.DataDir, cfg.Chain.ChainID, identitySource, cfg.TEE.Enabled)
	if err != nil {
		return nil, err
	}

	authority, err := cfg.BuilderAuthority()
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("builder authority: %w", err)
	}
	heightPoll := cfg.Chain.HeightPoll()
	log.Info("chain height poll", "interval", heightPoll.String())
	eventOptions := newChainEventOptions(store, authority.Mode, heightPoll)
	// Keys owners register on their sessions: the cache follows the task event streams of the
	// sessions this Builder tracks.
	sessionKeys, err := newRegisteredKeys(cfg.Ingress)
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("registered session keys: %w", err)
	}
	// The order path (in-flight ledger, session cache, dispatcher) follows the same session
	// streams and the task chain's events once it is built.
	orders := &orderEvents{keys: sessionKeys.cache}
	eventOptions.task = append(eventOptions.task, chaincli.WithSessionStreamObserver(orders), chaincli.WithEventObserver(orders.observe))
	eventOptions.hub = append(eventOptions.hub, chaincli.WithEventObserver(orders.observeHub))
	// Current service keys are read on every stream message, handraise and Builder signature; the
	// cache keeps them briefly and the SERVICE_KEY_ROTATED event, on whichever client carries the
	// protocol stream, drops a rotated key at once.
	// The same events stop this Builder's ring from signing when its own key is revoked, and end a
	// Cortex stream whose binding key the Cortex rotated out or had revoked.
	keyEvents := &serviceKeyEvents{}
	eventOptions.task = append(eventOptions.task, chaincli.WithEventObserver(keyEvents.observe))
	eventOptions.hub = append(eventOptions.hub, chaincli.WithEventObserver(keyEvents.observe))
	sg, err := identity.LoadSigner(cfg.Identity)
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("identity: %w", err)
	}
	selfAddr, err := identity.ResolveBuilderAddress(cfg.Identity, sg)
	if err != nil {
		_ = store.Close()
		return nil, err
	}
	hasServiceIdentity := sg != nil || (strings.TrimSpace(selfAddr) != "" && strings.TrimSpace(cfg.Identity.ServiceKeystoreFile) != "")
	if hasServiceIdentity && len(cfg.Identity.VRFKeyFiles) > 0 {
		// A dispatching Builder follows the events addressed to it as Builder: compensation claims
		// on its tickets, dispatch challenges on its records and how they ended. The stream resumes
		// from its stored cursor.
		eventOptions.task = append(eventOptions.task, chaincli.WithBuilderRoleEvents(selfAddr))
	}
	taskChain := chaincli.New(log, cfg.Chain, eventOptions.task...) // Task Chain: source of truth for task queries, txs and events.
	sessionKeys.chain = taskChain
	registrationChain := taskChain
	var hubChain chaincli.Client
	if authority.Mode == config.AuthorityHub {
		hubChain = chaincli.New(log, authority.Chain, eventOptions.hub...)
		registrationChain = hubChain
	} else {
		log.Warn("builder registration using single-chain compatibility mode",
			"authority_chain_id", authority.Chain.ChainID)
	}
	keyCache := servicekey.NewCache(registrationChain, servicekey.DefaultCacheTTL)
	keyEvents.cache.Store(keyCache)
	rl := relay.NewKV(log, store) // the credential store is written through to disk so restart recovery still holds the credentials
	taskStore, err := taskdata.NewStore(log, taskDataRoot(cfg.DataDir), store, taskdata.Config{
		InlineMaxBytes: cfg.TaskData.InlineMaxBytes, ChunkSizeBytes: cfg.TaskData.ChunkSizeBytes,
		MaxRangeBytes: cfg.TaskData.MaxRangeBytes, MaxBlobBytes: cfg.TaskData.MaxBlobBytes,
		SpoolReservationBytes:      cfg.TaskData.SpoolReservationBytes,
		DiskAcceptWatermarkPercent: cfg.TaskData.DiskAcceptWatermarkPercent,
		TombstoneRetentionBlocks:   cfg.TaskData.TombstoneRetentionBlocks,
		MaxOutputStreamBytes:       cfg.TaskData.OutputStream.EffectiveMaxStreamBytes(cfg.TaskData.MaxBlobBytes),
	})
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("task data: %w", err)
	}

	outputs, err := outputdelivery.New(log, store, outputdelivery.Config{
		RequirePlaintext: cfg.OutputDelivery.RequirePlaintextOutput,
		MaxBytes:         cfg.OutputDelivery.MaxBytes,
		PlaintextTTL:     cfg.OutputDelivery.PlaintextTTL,
		TombstoneTTL:     cfg.OutputDelivery.TombstoneTTL,
		SweepInterval:    cfg.OutputDelivery.SweepInterval,
	})
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("output delivery: %w", err)
	}
	payloads, err := payloadstore.New(log, store, payloadstore.Config{
		MaxBytes: inlinePayloadMax(cfg.PayloadStorage.MaxBytes, cfg.TaskData.InlineMaxBytes),
	}, payloadstore.WithTaskData(taskStore))
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("payload storage: %w", err)
	}

	// Signer: with a keystore/private key configured, real signed submission is enabled; otherwise it degrades to the unsigned skeleton mode.
	coordOpts := []coordinator.Option{
		coordinator.WithOutputDelivery(outputs),
		coordinator.WithPayloadStore(payloads),
		coordinator.WithDeadlineSweep(coordinator.DeadlineSweepPolicy{
			Enabled:     cfg.Chain.DeadlineSweep.Enabled,
			GraceBlocks: cfg.Chain.DeadlineSweep.GraceBlocks,
		}),
		coordinator.WithTxConfirmPolicy(txConfirmPolicy(cfg.Chain.TxConfirm)),
	}
	if eventOptions.protocolOnHub {
		coordOpts = append(coordOpts, coordinator.WithProtocolEventSource(hubChain.Events()))
	}
	if chainResetMonitor != nil {
		coordOpts = append(coordOpts, coordinator.WithChainResetWatch(chainResetMonitor))
	}
	var registrationModule *module
	var serviceSG signer.Signer
	var initialServiceKey signer.Signer
	var teeSvcPtr atomic.Pointer[tee.Service]
	// serviceRing is serviceSG: it signs with whichever local service key the chain holds current.
	var serviceRing *servicekey.Ring
	var taskSubmitter coordinator.Submitter
	ingressOpts := []ingress.Option{
		ingress.WithMetrics(metrics),
		ingress.WithPayloadMaxBytes(inlinePayloadMax(cfg.PayloadStorage.MaxBytes, cfg.TaskData.InlineMaxBytes)),
		ingress.WithReadMaxBytes(cfg.TaskData.ChunkSizeBytes),
	}
	if tlsMaterial.Enabled() {
		ingressOpts = append(ingressOpts, ingress.WithTLS(tlsMaterial.Certificate))
	}
	if sg != nil {
		log.Info("tx signing enabled", "address", sg.Address())
		serviceKey, sharedServiceKey, err := identity.LoadServiceSigner(cfg.Identity, sg)
		if err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("identity: %w", err)
		}
		keys := []signer.Signer{serviceKey}
		initialServiceKey = serviceKey
		nextKey, err := identity.LoadNextServiceSigner(cfg.Identity)
		if err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("identity: %w", err)
		}
		if nextKey != nil {
			keys = append(keys, nextKey)
			log.Info("second service key loaded; the chain binding decides which key signs", "address", nextKey.Address())
		}
		// At a cutover the chain makes the registered replacement current; the ring signs new
		// messages with it from its next read. Cortex streams stay up: what was signed before
		// keeps its own nonce. A revoked current key signs nothing until a replacement is current.
		baseOnSwitch := logServiceKeySwitch(log, keyEvents.revoked)
		if serviceRing, err = servicekey.NewRing(keyCache, cfg.Identity.Bech32Prefix, selfAddr, func(old, current servicekey.Key) {
			baseOnSwitch(old, current)
			if !current.Revoked && current.Signer != nil {
				notifyTEEServiceKeySwitch(log, &teeSvcPtr, current.Signer)
			}
		}, keys...); err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("identity: %w", err)
		}
		keyEvents.ring.Store(serviceRing)
		serviceSG = serviceRing
		if sharedServiceKey {
			log.Warn("builder account and service signatures share one key; configure identity.service_keystore_file for key separation")
		}
		// /.well-known/trueopen-builder.json is now only a convenience document for off-chain discovery: the chain
		// replaced the on-chain descriptor with an endpoints list, and there is no descriptor_uri/hash left to anchor it.
		// So leaving public_endpoint empty (with only identity.service_endpoints configured) is no longer an error,
		// it just means this document is not served.
		if strings.TrimSpace(cfg.Identity.PublicEndpoint) != "" {
			descriptor := nodecontract.BuilderDescriptor{
				SchemaVersion: nodecontract.DescriptorSchemaV1, BuilderAddress: sg.Address(),
				ServiceEndpoint: cfg.Identity.PublicEndpoint, Moniker: cfg.Identity.Moniker, P2PHint: cfg.Identity.P2PHint,
			}
			descriptorBody, _, err := descriptor.Marshal()
			if err != nil {
				_ = store.Close()
				return nil, fmt.Errorf("identity descriptor: %w", err)
			}
			ingressOpts = append(ingressOpts, ingress.WithBuilderDescriptor(descriptorBody))
		}
		taskSubmitter = coordinator.NewSignedSubmitter(log, taskChain, registrationChain,
			protocolTxSigner(sg, serviceRing, sharedServiceKey), serviceRing, cfg.Chain)
		if !sharedServiceKey {
			coordinator.SetPaidAccountFallback(taskSubmitter, log, taskChain, sg, cfg.Chain)
		}
		coordOpts = append(coordOpts,
			coordinator.WithSubmitter(taskSubmitter),
			coordinator.WithIdentitySigner(sg),
			coordinator.WithBuilderRegistry(registrationChain),
			coordinator.WithBuilderSelectionQuerier(taskChain)) // settlement ordering reads task TaskBuilders; the grace block count reads Hub params
		// The registration proof is made by the configured service key itself: it is what a new
		// Builder registers, and the ring signs nothing before it read a binding.
		registrationModule = newBuilderRegistrationModule(log, store, registrationChain, sg, serviceKey, cfg.Identity, authority, tlsMaterial.PubKeyHash)
	} else if strings.TrimSpace(selfAddr) != "" && strings.TrimSpace(cfg.Identity.ServiceKeystoreFile) != "" {
		// Cold-operator / hot-service-key mode: the operator cold key stays outside the TEE while
		// the TEE holds only its hot service key(s) and signs all Builder protocol transactions
		// through serviceRing.
		serviceKey, _, err := identity.LoadServiceSigner(cfg.Identity, nil)
		if err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("identity (service-only): %w", err)
		}
		initialServiceKey = serviceKey
		keys := []signer.Signer{serviceKey}
		nextKey, err := identity.LoadNextServiceSigner(cfg.Identity)
		if err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("identity (next service): %w", err)
		}
		if nextKey != nil {
			keys = append(keys, nextKey)
			log.Info("second service key loaded; the chain binding decides which key signs", "address", nextKey.Address())
		}
		baseOnSwitch := logServiceKeySwitch(log, keyEvents.revoked)
		if serviceRing, err = servicekey.NewRing(keyCache, cfg.Identity.Bech32Prefix, selfAddr, func(old, current servicekey.Key) {
			baseOnSwitch(old, current)
			if !current.Revoked && current.Signer != nil {
				notifyTEEServiceKeySwitch(log, &teeSvcPtr, current.Signer)
			}
		}, keys...); err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("identity (service ring): %w", err)
		}
		keyEvents.ring.Store(serviceRing)
		serviceSG = serviceRing
		if strings.TrimSpace(cfg.Identity.PublicEndpoint) != "" {
			descriptor := nodecontract.BuilderDescriptor{
				SchemaVersion:   nodecontract.DescriptorSchemaV1,
				BuilderAddress:  selfAddr,
				ServiceEndpoint: cfg.Identity.PublicEndpoint,
				Moniker:         cfg.Identity.Moniker,
				P2PHint:         cfg.Identity.P2PHint,
			}
			descriptorBody, _, err := descriptor.Marshal()
			if err != nil {
				_ = store.Close()
				return nil, fmt.Errorf("identity descriptor: %w", err)
			}
			ingressOpts = append(ingressOpts, ingress.WithBuilderDescriptor(descriptorBody))
		}
		taskSubmitter = coordinator.NewSignedSubmitter(log, taskChain, registrationChain, serviceRing, serviceRing, cfg.Chain)
		coordOpts = append(coordOpts,
			coordinator.WithSubmitter(taskSubmitter),
			coordinator.WithBuilderRegistry(registrationChain),
			coordinator.WithBuilderSelectionQuerier(taskChain))
		registrationModule = newBuilderRegistrationModule(log, store, registrationChain, nil, serviceKey, cfg.Identity, authority, tlsMaterial.PubKeyHash)
		log.Info("cold-operator / hot-service-key mode enabled", "builder_address", selfAddr, "service_address", serviceKey.Address())
	} else {
		log.Warn("tx signing NOT configured (NEXUS_KEYSTORE_FILE or NEXUS_PRIVATE_KEY_FILE/PRIVATE_KEY/HEX); task transactions are disabled (dev only)")
	}

	// A Profile is model registration data on the Hub side (QueryProfile goes through hubQuery), so this takes
	// registrationChain rather than taskChain.
	taskAuthority := newTaskDataAuthority(taskChain, registrationChain, registrationChain)
	if serviceSG != nil {
		// Builder messages to Cortex (OpenVerify, VerifierAssignmentNotify) are signed under the
		// nonce each task froze when the chain recorded it, with the local key of that generation.
		// Without a service key no Builder message is signed or sent: there is no unsigned fallback.
		coordOpts = append(coordOpts, coordinator.WithServiceKey(serviceRing))
	} else {
		log.Warn("service key NOT configured; Builder messages to Cortex cannot be signed, so none are sent")
	}

	// Cortex nodes connect to the IngressAPI DispatchStream; the hub verifies every stream and
	// message against the Cortex's current service key (kept with the other service keys on the
	// registration chain), carries the coordinator's Verifier messages and the standing
	// handraises, and gives every (re)bound stream the latest handraise root.
	dispatch := &directDispatch{log: log}
	streams, err := dispatchstream.New(log, dispatchStreamConfig(cfg, selfAddr),
		dispatchstream.ServiceKeyLookup{Resolver: keyCache, AddressPrefix: cfg.Identity.Bech32Prefix}, store,
		dispatchstream.WithConnectionObserver(dispatch.onConnection), dispatchstream.WithReplayFilter(keepOnReplayAt(time.Now)))
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("dispatch stream: %w", err)
	}
	keyEvents.streams.Store(streams)
	coordOpts = append(coordOpts, coordinator.WithCortexLink(streams))
	coord := coordinator.New(log, taskChain, rl, store, selfAddr, cfg.Chain.ChainID, coordOpts...)
	sinks := dispatchstream.Sinks{Verifier: coord}
	var dispatchModule *module
	var orderPath *orderDispatch
	// attempts holds the winning attempt of every order this Builder dispatched; the output data
	// plane authorizes and gates by it. It needs the service key that signs the result headers.
	var attempts *attempt.Book
	if serviceSG != nil {
		if attempts, err = attempt.New(store, serviceRing, log); err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("dispatch attempts: %w", err)
		}
		coord.SetAttempts(attempts)
		// A terminal or dropped task's attempt (its signed header) is kept as long as a deleted
		// object's tombstone.
		coord.SetAttemptRetention(cfg.TaskData.TombstoneRetentionBlocks)
	}
	coord.SetAbandonedTaskRetention(cfg.Dispatch.FailedOrderRetention)
	if serviceSG != nil && len(cfg.Identity.VRFKeyFiles) > 0 {
		// Standing handraises and roots are judged on the task chain's height, never below the
		// dispatcher's head; the Hub reads (pool, beacon, VRF keys, epoch length) go to the
		// registration chain.
		if err := newDirectDispatch(dispatch, directDispatchDeps{
			ChainID: cfg.Chain.ChainID, BuilderAddress: selfAddr, AddressPrefix: cfg.Identity.Bech32Prefix,
			Config: cfg.Dispatch, VRFKeyFiles: cfg.Identity.VRFKeyFiles, VRFKeyPassword: cfg.Identity.VRFKeyPasswordFile,
			Store: store, Chain: registrationChain, Keys: keyCache, Height: newCachedHeight(taskChain.LatestHeight),
			Signer: serviceRing, Streams: streams, Groups: coord,
		}); err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("direct dispatch: %w", err)
		}
		sinks.Handraise = dispatch
		dispatchModule = &module{"handraise-roots", dispatch.Start, dispatch.Stop}
		records := coordinator.NewRecordSubmitter(log, taskChain, serviceSG, cfg.Chain, taskSubmitter)
		coordinator.SetRecordGasCap(records, cfg.Dispatch.RecordGasCap())
		paramsCtx, cancelParams := context.WithTimeout(context.Background(), 30*time.Second)
		orderPath, err = newOrderDispatch(paramsCtx, orderDispatchDeps{
			ChainID: cfg.Chain.ChainID, BuilderAddress: selfAddr, Config: cfg.Dispatch, InputChunkBytes: cfg.TaskData.ChunkSizeBytes,
			Signer: serviceRing, Store: store, TaskChain: taskChain, HubChain: registrationChain, Direct: dispatch,
			Records: records,
			Keys:    handraise.ChainServiceKeys{Resolver: keyCache, AddressPrefix: cfg.Identity.Bech32Prefix, Ring: serviceRing},
			Inputs:  taskStore, Observer: coord, Tasks: coord, Held: coord, Attempts: attempts, Metrics: metrics, Log: log,
		})
		cancelParams()
		if err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("order dispatch: %w", err)
		}
		dispatch.SetDispatchHead(orderPath.Sessions.Head)
		coord.SetDispatcher(orderPath.Dispatcher)
		coord.SetOutputTokenObserver(orderPath.ObserveOutputTokens)
		sinks.Dispatch = orderPath.Dispatcher
		orders.order.Store(orderPath)
		keyEvents.takeovers.Store(orderPath.Takeovers)
	} else {
		log.Warn("direct dispatch NOT configured (needs the service key and identity.vrf_key_files); standing handraises are dropped")
	}
	streams.SetSinks(sinks)
	ingressOpts = append(ingressOpts, ingress.WithDispatchStream(streams))
	var taskAuthorizer *taskdata.Authorizer
	var taskService *taskdata.Service
	var loraGC *loraCollector
	// The output limits and fan-out, when streaming output is on; a group member writes its output
	// replicas under the same limits and hands their frames to the same subscribers.
	var outputConfig taskdata.OutputStreamConfig
	var outputFanout *taskdata.OutputDispatcher
	// User request verification reads the current height (session grant windows) and the key each
	// account holds on chain; found keys are cached, since an account's key never changes.
	userChain := sdkauth.NewCachedChain(taskChain.LatestHeight, taskChain.AccountPubKey,
		func(err error) bool { return errors.Is(err, chaincli.ErrNotFound) }, sdkauth.DefaultAccountKeyCacheSize)
	sessionGrantBlocks := cfg.Ingress.SessionGrantBlocks()
	log.Info("session grant window", "max_session_grant_blocks", sessionGrantBlocks)
	maxRequestTTL := cfg.Ingress.RequestTTL()
	log.Info("sdk request expiry bound", "max_request_ttl", maxRequestTTL)
	// feeDenom is the feeDenom of the order signing domain, needed to precheck orders signed by a
	// registered key. It is read once: a business_denom change needs a restart.
	var feeDenom string
	if serviceSG != nil {
		denomCtx, cancelDenom := context.WithTimeout(context.Background(), 30*time.Second)
		var denom string
		denomErr := retryStartupRead(denomCtx, log, "hub business denom", func(ctx context.Context) error {
			var err error
			denom, err = registrationChain.QueryBusinessDenom(ctx)
			return err
		})
		cancelDenom()
		if denomErr != nil {
			_ = store.Close()
			return nil, fmt.Errorf("query hub phase0.business_denom: %w", denomErr)
		}
		feeDenom = denom
		log.Info("registered session keys", "business_denom", feeDenom,
			"session_key_cache_ttl_blocks", cfg.Ingress.SessionKeyCacheTTLBlocks,
			"session_key_lookups_per_second", cfg.Ingress.SessionKeyLookupsPerSecond)
	}
	diffusionLoader := diffusion.NewLoader(nil)
	anchorPanelParams, _ := taskChain.(chaincli.AnchorPanelParamsQuerier)
	anchorPanels, _ := taskChain.(chaincli.AnchorPanelQuerier)
	taskBudgets, _ := taskChain.(chaincli.TaskBudgetQuerier)
	diffusionChecker := ingress.NewDiffusionChecker(registrationChain, anchorPanelParams, registrationChain, diffusionLoader).
		WithTiming(diffusionTiming(cfg))
	loraRoutes, loraStore, loraHandlers, err := newLoraStore(log, cfg.Chain.ChainID, defaultCASAllowedHosts(cfg), cfg.Diffusion.LoraStore)
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("lora store: %w", err)
	}
	if loraStore != nil {
		diffusionChecker.SetLoraStore(loraStore)
	}
	ingressOpts = append(ingressOpts, ingress.WithDiffusionChecker(diffusionChecker))
	ingressOpts = append(ingressOpts, loraRoutes...)
	if serviceSG != nil {
		// A Task data request may expire up to service.max_service_material_expiry_blocks above the
		// current height; the value is read once at startup.
		expiryCtx, cancelExpiry := context.WithTimeout(context.Background(), 30*time.Second)
		var requestExpiryBlocks uint64
		expiryErr := retryStartupRead(expiryCtx, log, "hub service material expiry", func(ctx context.Context) error {
			var err error
			requestExpiryBlocks, err = registrationChain.QueryServiceMaterialExpiryBlocks(ctx)
			return err
		})
		cancelExpiry()
		if expiryErr != nil {
			_ = store.Close()
			return nil, fmt.Errorf("query hub max_service_material_expiry_blocks: %w", expiryErr)
		}
		log.Info("task data request expiry window", "max_service_material_expiry_blocks", requestExpiryBlocks,
			"open_task_request_ttl_blocks", cfg.TaskData.RequestTTLBlocks, "user_requests_per_minute", cfg.TaskData.UserRequestsPerMinute)
		taskAuthorizer, err = taskdata.NewAuthorizer(taskdata.AuthorizerConfig{
			ChainID: cfg.Chain.ChainID, BuilderAddress: selfAddr, AddressPrefix: cfg.Identity.Bech32Prefix,
			RequestTTLBlocks:       cfg.TaskData.RequestTTLBlocks,
			MaxRequestExpiryBlocks: requestExpiryBlocks,
			RefreshMaxRequestExpiryBlocks: func(ctx context.Context) (uint64, error) {
				refreshCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				defer cancel()
				return registrationChain.QueryServiceMaterialExpiryBlocks(refreshCtx)
			},
			UserRequestsPerMinute: cfg.TaskData.UserRequestsPerMinute,
			RetentionLeaseBlocks:  cfg.TaskData.RetentionLeaseBlocks,
			SessionGrants: taskdata.SessionGrantEnv{
				Chain: userChain, MaxBlocks: sessionGrantBlocks,
				SessionKeys: sessionKeys.cache, LocalTask: localTaskRecord(coord.TaskOwner),
				HeldOutput: taskStore.HoldsOutput, ChainTask: chainTaskByID(taskChain),
			},
			Attempts:        attempts,
			AnchorPanels:    anchorPanels,
			TaskBudgets:     taskBudgets,
			DiffusionLoader: diffusionLoader,
			LocalTaskMeta:   coord.LocalTaskMeta,
			Log:             log,
		}, store, taskAuthority, serviceSG)
		if err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("task data authorizer: %w", err)
		}
		if loraHandlers != nil {
			// Private LoRA and biometric cas/voice downloads enforce ADR-0047 Strict Task-Participant
			// Capability Auth: only the task's WinnerWorker or drawn H+2 3-Verifier Panel members are admitted.
			parts := loraParticipantSource{
				tasks:        coord,
				panels:       anchorPanels,
				chainTasks:   taskAuthorizer,
				serviceKeys:  keyCache,
				bech32Prefix: cfg.Identity.Bech32Prefix,
			}
			if attempts != nil {
				parts.attempts = attempts
			}
			loraHandlers.ChainID = strings.TrimSpace(cfg.Chain.ChainID)
			loraHandlers.DownloadAuth = loraDownloadAuth{
				verifier:     taskAuthorizer,
				refs:         loraStore,
				participants: parts,
			}
			loraHandlers.Participant = parts.participant
			loraHandlers.RequireParticipant = true
			loraGC = newLoraCollector(loraStore, taskAuthorizer, cfg.Diffusion.LoraStore, log)
		}
		var serviceErr error
		taskService, serviceErr = taskdata.NewService(taskStore, taskAuthorizer)
		if serviceErr != nil {
			_ = store.Close()
			return nil, fmt.Errorf("task data service: %w", serviceErr)
		}
		ingressOpts = append(ingressOpts, ingress.WithTaskDataService(taskService))
		// OPEN_VERIFY and the Verifier proposal wait for local data-ready, which the task
		// data plane answers and announces when the Worker's Finalize succeeds.
		coord.SetResultReadiness(taskService)
		coord.SetDiffusionOutputStore(taskService)
		taskService.SetResultFinalizedObserver(coord.OnResultFinalized)
		if stream := cfg.TaskData.OutputStream; stream.Enabled {
			// Streaming OUTPUT: the limits are uniform across the network and frames are fanned out to subscribers per Task;
			// enabled by default (cortex only streams); when disabled the three RPCs return Unimplemented.
			// The frame count limit and the minimum frame size are genesis-only task params, read once at startup.
			limitsCtx, cancelLimits := context.WithTimeout(context.Background(), 30*time.Second)
			var limits chaincli.OutputStreamLimits
			limitsErr := retryStartupRead(limitsCtx, log, "task output stream limits", func(ctx context.Context) error {
				var err error
				limits, err = taskChain.QueryOutputStreamLimits(ctx)
				return err
			})
			cancelLimits()
			if limitsErr != nil {
				_ = store.Close()
				return nil, fmt.Errorf("query task params output stream limits: %w", limitsErr)
			}
			if stream, err = stream.WithChainLimits(limits.MaxOutputMMRLeaves, limits.MinFrameBytes, cfg.TaskData.ChunkSizeBytes); err != nil {
				_ = store.Close()
				return nil, err
			}
			if err := stream.CheckStreamBound(cfg.TaskData.MaxBlobBytes, limits.GenerationMaxOutputTokens); err != nil {
				_ = store.Close()
				return nil, err
			}
			outputConfig = taskdata.OutputStreamConfig{
				MaxLeaves: stream.MaxOutputMMRLeaves, MinFrameBytes: stream.MinFrameBytes,
				MaxFrameBytes: cfg.TaskData.ChunkSizeBytes, MaxAttachmentBytes: stream.MaxAttachmentBytes,
			}
			taskService.SetOutputStreamConfig(outputConfig)
			dispatcher := taskdata.NewOutputDispatcher(int(stream.SubscriberBufferFrames))
			outputFanout = dispatcher
			ingressOpts = append(ingressOpts, ingress.WithOutputStream(taskService, dispatcher, store, attempts))
			log.Info("streaming output enabled",
				"max_output_mmr_leaves", stream.MaxOutputMMRLeaves, "min_frame_bytes", stream.MinFrameBytes,
				"max_frame_bytes", cfg.TaskData.ChunkSizeBytes, "subscriber_buffer_frames", stream.SubscriberBufferFrames)
		}
	} else if cfg.TaskData.OutputStream.Enabled {
		log.Warn("task_data.output_stream.enabled ignored: service key is not configured, task data plane is off")
	}
	recoveryPolicy, err := taskdata.NewRecoveryPolicy(taskAuthority, taskChain, taskAuthorizer, coord)
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("task data recovery: %w", err)
	}
	recoveryPolicy.SetCleanupRecheck(cfg.TaskData.CleanupRecheckInterval)
	taskDataModule := &taskDataLifecycle{
		log: log, store: taskStore, policy: recoveryPolicy, authority: taskAuthority,
		interval: cfg.TaskData.SweepInterval, second: cfg.TaskData.SweepSecond, metrics: metrics,
	}
	outputs.SetPreparedResolver(coord.HasAcceptedOutput)
	outputs.SetTaskTerminal(coord.IsTaskTerminal)
	authParams := ingress.AuthParams{
		ChainID:               cfg.Chain.ChainID,
		BuilderAddress:        selfAddr,
		Bech32Prefix:          cfg.Identity.Bech32Prefix,
		RequireEnvelope:       cfg.Ingress.RequireSDKEnvelope,
		ServiceKeys:           registrationChain,
		Chain:                 userChain,
		MaxSessionGrantBlocks: sessionGrantBlocks,
		MaxRequestTTLMS:       maxRequestTTL.Milliseconds(),
		// OpenTask is bounded by task_data.request_ttl_blocks right after; this general bound must
		// not undercut a larger configured value.
		MaxRequestTTLBlocks: max(cfg.TaskData.RequestTTLBlocks, sdkauth.DefaultMaxTTLBlocks),
		SessionKeys:         sessionKeys.cache,
		FeeDenom:            feeDenom,
	}
	if orderPath != nil {
		var publish func(taskdata.ObjectKey, taskdata.OutputFrame)
		if outputFanout != nil {
			publish = outputFanout.Publish
		}
		members, err := orderPath.newMembers(membersDeps{
			ChainID: cfg.Chain.ChainID, BuilderAddress: selfAddr, AddressPrefix: cfg.Identity.Bech32Prefix, Keys: keyCache, Groups: coord,
			Store: store, Data: taskStore, OutputConfig: outputConfig, Publish: publish, Chain: taskChain, MaxInputBytes: cfg.TaskData.MaxBlobBytes,
			FeeDenom: feeDenom, SessionKeys: sessionKeys.cache,
		})
		if err != nil {
			_ = store.Close()
			return nil, fmt.Errorf("builder sync: %w", err)
		}
		orderPath.Members = members
		// Startup recovery tells the input copies stored as a group member from stale versions.
		recoveryPolicy.SetMemberCopies(members)
		ingressOpts = append(ingressOpts,
			ingress.WithDispatchRosters(orderPath.Rosters),
			ingress.WithOutputTokenObserver(orderPath.ObserveOutputTokens),
			ingress.WithBuilderSync(members, cfg.Ingress.BuilderSyncRequestsPerSecond, cfg.Ingress.BuilderSyncBurst),
			ingress.WithMemberReplicas(members, taskChain, cfg.Ingress.ReplicaWait()),
		)
		authParams.Precheck = orderPath.Precheck
		authParams.Takeovers = orderPath.Takeovers
		authParams.Rotation = orderPath.Keys
		authParams.Head = orderPath.Sessions.Head
	}
	// The operator monitor: readiness, diagnostics and the drain requests in <data_dir>/ops, and the
	// public readiness verdict and dispatch statistics on the ingress port.
	var directForOps *directDispatch
	if orderPath != nil {
		directForOps = dispatch
	}
	monitor := newOpsMonitor(opsDeps{
		DataDir: cfg.DataDir, BuilderAddress: selfAddr, AddressPrefix: cfg.Identity.Bech32Prefix, Dispatch: cfg.Dispatch,
		Store: store, Height: taskChain.LatestHeight, Keys: keyCache, Streams: streams, Metrics: metrics,
		Direct: directForOps, Orders: orderPath, Log: log,
	})
	ingressOpts = append(ingressOpts,
		ingress.WithRoute("GET "+ops.ReadinessPath, monitor.ReadinessHandler()),
		ingress.WithRoute("GET "+ops.PublicStatsPath, monitor.PublicStatsHandler()))
	// Cortex model support confirmations are relayed by the Builder account on the Hub chain.
	supportRelay, err := newSupportRelay(log, cfg.SupportRelay, cfg.Chain.TxConfirm, authority, cfg.Identity.Bech32Prefix,
		store, registrationChain, sg, taskSubmitter)
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("support relay: %w", err)
	}
	if supportRelay != nil {
		ingressOpts = append(ingressOpts, ingress.WithSupportRelay(supportRelay))
		log.Info("model support relay enabled", "flush_interval", cfg.SupportRelay.FlushInterval,
			"flush_items", cfg.SupportRelay.FlushItems, "max_queued", cfg.SupportRelay.MaxQueued)
	} else {
		log.Warn("model support relay NOT served (support_relay.enabled is false or no account signer)")
	}
	shieldRelay, closeShieldRelay, err := newShieldRelay(log, cfg.ShieldRelay, cfg.Chain, taskChain, sg, taskSubmitter)
	if err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("shield relay: %w", err)
	}
	if shieldRelay != nil {
		ingressOpts = append(ingressOpts, ingress.WithShieldRelay(shieldRelay))
		log.Info("shield relay enabled", "min_relay_fee", cfg.ShieldRelay.MinRelayFee,
			"max_relay_fee", cfg.ShieldRelay.EffectiveMaxRelayFee(),
			"supported_circuit_versions", cfg.ShieldRelay.SupportedCircuitVersions,
			"max_concurrent", cfg.ShieldRelay.MaxConcurrent)
	}
	fastTrackBuilderAddr := selfAddr
	if fastTrackBuilderAddr == "" {
		fastTrackBuilderAddr = strings.TrimSpace(cfg.SubLease.OperatorAddress)
	}
	fastTrackOpts, fastTrackHandler, err := newFastTrack(log, cfg.FastTrack, fastTrackBuilderAddr)
	if err != nil {
		if closeShieldRelay != nil {
			closeShieldRelay()
		}
		_ = store.Close()
		return nil, fmt.Errorf("fast track: %w", err)
	}
	ingressOpts = append(ingressOpts, fastTrackOpts...)

	adrRuntime, err := newADR0047Runtime(log, cfg, sg)
	if err != nil {
		if fastTrackHandler != nil {
			fastTrackHandler.Close()
		}
		if closeShieldRelay != nil {
			closeShieldRelay()
		}
		_ = store.Close()
		return nil, fmt.Errorf("adr0047 runtime: %w", err)
	}
	ingressOpts = append(ingressOpts, adrRuntime.ingressOpts...)
	if loraHandlers != nil && loraStore != nil && loraHandlers.DownloadAuth == nil {
		parts := loraParticipantSource{
			tasks:        coord,
			panels:       anchorPanels,
			serviceKeys:  keyCache,
			bech32Prefix: cfg.Identity.Bech32Prefix,
		}
		if attempts != nil {
			parts.attempts = attempts
		}
		loraHandlers.ChainID = strings.TrimSpace(cfg.Chain.ChainID)
		loraHandlers.DownloadAuth = loraDownloadAuth{
			refs:         loraStore,
			participants: parts,
		}
		loraHandlers.Participant = parts.participant
		loraHandlers.RequireParticipant = true
	}
	// Node inventory reports are display data Cortex nodes sign with their service key; they are
	// checked against the registration chain's keys and judged at the task chain's height, like
	// standing handraises.
	inventory, err := newNodeInventory(cfg.NodeInventory, nodeInventoryDeps{
		ChainID: cfg.Chain.ChainID, AddressPrefix: cfg.Identity.Bech32Prefix, Height: newCachedHeight(taskChain.LatestHeight),
		Chain: registrationChain, Keys: keyCache, Streams: streams, Handraises: dispatch.Registry, Store: store, Log: log,
	})
	if err != nil {
		if fastTrackHandler != nil {
			fastTrackHandler.Close()
		}
		if closeShieldRelay != nil {
			closeShieldRelay()
		}
		_ = store.Close()
		return nil, fmt.Errorf("node inventory: %w", err)
	}
	if inventory != nil {
		keyEvents.inventory.Store(inventory)
		ingressOpts = append(ingressOpts, ingress.WithNodeInventory(inventory, nodeInventoryLimits(cfg.NodeInventory)))
		log.Info("node inventory reports enabled", "max_validity_blocks", cfg.NodeInventory.MaxValidityBlocks,
			"min_report_interval", cfg.NodeInventory.MinReportInterval, "stored", inventory.Stored())
	} else {
		log.Warn("node inventory reports NOT served (node_inventory.enabled is false)")
	}
	sharedD5ReplayCache, err := sdkauth.NewPebbleReplayCache(store, sdkauth.ReplayCacheConfig{
		MaxEntries: cfg.Ingress.ReplayCacheMaxEntries, OnPersistError: replayPersistErrorReporter(log, metrics),
	})
	if err != nil {
		if fastTrackHandler != nil {
			fastTrackHandler.Close()
		}
		if closeShieldRelay != nil {
			closeShieldRelay()
		}
		_ = store.Close()
		return nil, fmt.Errorf("sdkauth replay cache: %w", err)
	}
	ingressOpts = append(ingressOpts, ingress.WithReplayCache(sharedD5ReplayCache))
	var billingSvc *billingcheck.Service
	if cfg.BillingCheck.Enabled {
		audioFetcher := billingcheck.NewCompositeRangeFetcher(nil, billingcheck.TaskDataObjectCallbacks{
			ObjectSize: func(ctx context.Context, taskHash, sessionID, taskID, contentHash string) (uint64, error) {
				meta, mErr := taskStore.Metadata(ctx, taskdata.ObjectKey{
					TaskHash: taskHash, SessionID: sessionID, TaskID: taskID,
					Kind: taskdata.ObjectKindOutput, ContentHash: contentHash,
				})
				if mErr != nil {
					return 0, mErr
				}
				return meta.SizeBytes, nil
			},
			OpenRange: func(ctx context.Context, taskHash, sessionID, taskID, contentHash string, offset, length uint64) (io.ReadCloser, error) {
				// The scan runs right after the upload commits, before the object is READY.
				return taskStore.OpenStoredRange(ctx, taskdata.ObjectKey{
					TaskHash: taskHash, SessionID: sessionID, TaskID: taskID,
					Kind: taskdata.ObjectKindOutput, ContentHash: contentHash,
				}, offset, length)
			},
			OpenStream: func(ctx context.Context, taskHash, sessionID, taskID, contentHash string) (io.ReadCloser, uint64, error) {
				key := taskdata.ObjectKey{
					TaskHash: taskHash, SessionID: sessionID, TaskID: taskID,
					Kind: taskdata.ObjectKindOutput, ContentHash: contentHash,
				}
				meta, mErr := taskStore.Metadata(ctx, key)
				if mErr != nil {
					return nil, 0, mErr
				}
				rc, oErr := taskStore.OpenStored(ctx, key)
				if oErr != nil {
					return nil, 0, oErr
				}
				return rc, meta.SizeBytes, nil
			},
		})
		billingSvc = billingcheck.New(cfg.BillingCheck, billingcheck.Deps{
			ChainID:       cfg.Chain.ChainID,
			AddressPrefix: cfg.Identity.Bech32Prefix,
			Attempts:      attempts,
			ServiceKeys:   keyCache,
			TaskMeta: func(sessionID, taskID string) (billingcheck.TaskMetaInfo, bool) {
				m, ok := coord.LocalTaskMeta(sessionID, taskID)
				if !ok {
					return billingcheck.TaskMetaInfo{}, false
				}
				owner, _ := coord.TaskOwner(context.Background(), sessionID, taskID)
				return billingcheck.TaskMetaInfo{
					ModelID:         m.ModelID,
					ProfileVersion:  m.ProfileVersion,
					MaxOutputTokens: m.MaxOutputTokens,
					Owner:           owner,
					StopSequences:   m.StopSequences,
					StopTokenIDs:    m.StopTokenIDs,
				}, true
			},
			RequestAuth: billingcheck.RequestAuthConfig{
				Chain:                 userChain,
				SessionKeys:           sessionKeys.cache,
				MaxSessionGrantBlocks: sessionGrantBlocks,
				MaxRequestTTLMS:       maxRequestTTL.Milliseconds(),
				ReplayCache:           sharedD5ReplayCache,
				TaskOwner:             coord.TaskOwner,
			},
			AudioFetcher: audioFetcher,
			APIKeys:      cfg.Ingress.APIKeys,
			Metrics:      metrics,
			Log:          log,
		})
		if strings.TrimSpace(cfg.BillingCheck.SpecDir) != "" {
			loadedSpecs, skippedSpecs, specErr := billingSvc.LoadTemplateSpecsFromDirReport(cfg.BillingCheck.SpecDir)
			if specErr != nil {
				if fastTrackHandler != nil {
					fastTrackHandler.Close()
				}
				if closeShieldRelay != nil {
					closeShieldRelay()
				}
				_ = store.Close()
				return nil, fmt.Errorf("load billing template specs from %q: %w", cfg.BillingCheck.SpecDir, specErr)
			}
			// A spec file that fails to load is skipped (each logged as a warning by the service); the
			// Builder still starts and those profiles are rule uncovered.
			// A profile whose pinned tokenizer (tokenizer_sha256) is missing or hashes differently is
			// skipped the same way.
			log.Info("loaded billing template specs", "spec_dir", cfg.BillingCheck.SpecDir, "hf_hub_cache", cfg.BillingCheck.HFHubCache,
				"count", loadedSpecs, "skipped", len(skippedSpecs))
		}
		if cfg.BillingCheck.AudioDurationToleranceBps == 0 {
			if tolReader, ok := taskChain.(chaincli.AudioToleranceParamsReader); ok {
				tolCtx, cancelTol := context.WithTimeout(context.Background(), 5*time.Second)
				if chainTol, tolErr := tolReader.QueryAudioDurationToleranceBps(tolCtx); tolErr == nil && chainTol > 0 {
					billingSvc.SetAudioDurationToleranceBps(chainTol)
				}
				cancelTol()
			}
		}
		if taskService != nil {
			taskService.SetTokenCommitmentObserver(billingSvc.ObserveVerifiedWorkerTokenBundle)
		}
		if orderPath != nil && orderPath.BillingTracker != nil {
			// C6 §3.3: every D5 outcome enters the Worker x model anomaly window that drives the
			// dispatcher's BillingDemoter.
			feeder := billingcheck.NewOutcomeFeeder(orderPath.BillingTracker, func(sessionID, taskID string) (string, string, uint64, bool) {
				sNorm, okS := hash32text.ToInternal(sessionID)
				tNorm, okT := hash32text.ToInternal(taskID)
				if !okS || !okT {
					return "", "", 0, false
				}
				won, okA := attempts.Current(tNorm)
				meta, okM := coord.LocalTaskMeta(sNorm, tNorm)
				if !okA || !okM || won.Worker == "" {
					return "", "", 0, false
				}
				return won.Worker, meta.ModelID, orderPath.Sessions.Head(), true
			})
			billingSvc.SubscribeOutcomes(feeder.Observe)
		}
		ingressOpts = append(ingressOpts, ingress.WithBillingCheck(billingSvc))
		log.Info("billing check enabled", "audio_duration_tolerance_bps", billingSvc.AudioDurationToleranceBps())
	}
	var inlineRelay *inlinemedia.Relay
	if cfg.InlineMedia.MaxOutputBytes > 0 {
		inlineRelay = inlinemedia.New(cfg.InlineMedia, inlinemedia.Deps{
			ChainID:       cfg.Chain.ChainID,
			AddressPrefix: cfg.Identity.Bech32Prefix,
			Attempts:      attempts,
			ServiceKeys:   keyCache,
			OnVerifiedAudio: func(sessionID, taskID string, proof wiredispatch.InlineMediaDeliveryProofV1, audioBytes []byte) {
				if billingSvc != nil && billingSvc.Enabled() && proof.MeasuredAudioDurationMS > 0 {
					billingSvc.ObserveAudioBilling(billingcheck.AudioVerifyJob{
						SessionID:       sessionID,
						TaskID:          taskID,
						MinerReportedMS: proof.MeasuredAudioDurationMS,
						InlineBytes:     audioBytes,
					})
				}
			},
			RequestAuth: inlinemedia.RequestAuthConfig{
				Chain:                 userChain,
				SessionKeys:           sessionKeys.cache,
				MaxSessionGrantBlocks: sessionGrantBlocks,
				MaxRequestTTLMS:       maxRequestTTL.Milliseconds(),
				ReplayCache:           sharedD5ReplayCache,
				TaskOwner:             coord.TaskOwner,
			},
			Metrics: metrics,
			Log:     log,
		})
		ingressOpts = append(ingressOpts, ingress.WithInlineMediaRelay(inlineRelay))
		log.Info("inline media direct streaming enabled", "max_output_bytes", cfg.InlineMedia.MaxOutputBytes)
	}
	// C4 audit material plane and heartbeat: nothing (no module, no route)
	// unless audit_material.enabled or audit_material.heartbeat_enabled is set.
	// AuditMaterialService is served on this ingress listener, which must
	// terminate TLS.
	c4, err := newC4Modules(c4Deps{log: log, cfg: &cfg, submitter: taskSubmitter, ring: serviceRing,
		keys: keyCache, operator: selfAddr, taskHeight: taskChain.LatestHeight, ingressTLS: tlsMaterial.Enabled(),
		mountsFile: teeAppMountOpts.MountsFile})
	if err != nil {
		if fastTrackHandler != nil {
			fastTrackHandler.Close()
		}
		if closeShieldRelay != nil {
			closeShieldRelay()
		}
		_ = store.Close()
		return nil, fmt.Errorf("audit_material: %w", err)
	}
	ingressOpts = append(ingressOpts, c4.ingressOpts...)
	// V1 off-chain wiring (base P0): the event bus and the slots of the work packages
	// (app/v1.go). With v1.events off and no package enabled it starts nothing.
	v1w := &v1Wiring{log: log, cfg: &cfg, store: store, selfAddr: selfAddr, taskChain: taskChain,
		submitter: taskSubmitter, coord: coord, orderPath: orderPath, attempts: attempts,
		ring: serviceRing, keys: keyCache, metrics: metrics, billing: billingSvc, material: c4.material}
	if err := newV1Wiring(v1w); err != nil {
		if fastTrackHandler != nil {
			fastTrackHandler.Close()
		}
		if closeShieldRelay != nil {
			closeShieldRelay()
		}
		_ = store.Close()
		return nil, fmt.Errorf("v1: %w", err)
	}
	ingressOpts = append(ingressOpts, v1w.ingressOpts...)
	teeSvc, teeIngressOpts, teeSyncMod, err := buildTEEService(cfg, log, teeRT, registrationChain, selfAddr, tlsMaterial, initialServiceKey)
	if err != nil {
		if fastTrackHandler != nil {
			fastTrackHandler.Close()
		}
		if closeShieldRelay != nil {
			closeShieldRelay()
		}
		_ = store.Close()
		return nil, err
	}
	if teeSvc != nil {
		teeSvcPtr.Store(teeSvc)
		ingressOpts = append(ingressOpts, teeIngressOpts...)
	}
	ing, err := ingress.New(log, cfg.Ingress, authParams, coord, ingressOpts...)
	if err != nil {
		if teeSvc != nil {
			teeSvc.Stop()
		}
		if fastTrackHandler != nil {
			fastTrackHandler.Close()
		}
		if closeShieldRelay != nil {
			closeShieldRelay()
		}
		_ = store.Close()
		return nil, fmt.Errorf("ingress: %w", err)
	}

	modules := []module{
		{"task-chaincli", taskChain.Start, taskChain.Stop},
	}
	if nodeSwitch != nil {
		modules = insertBefore(modules, "task-chaincli", nodeSwitchModule(nodeSwitch))
	}
	if hubChain != nil {
		modules = append(modules, module{"hub-chaincli", hubChain.Start, hubChain.Stop})
	}
	if registrationModule != nil {
		modules = append(modules, *registrationModule)
	}
	if serviceRing != nil {
		modules = append(modules, serviceKeyModule(log, serviceRing, &teeSvcPtr))
	}
	outputModule := outputRecoveryLifecycle{
		lifecycle: outputs,
		complete:  coord.CompleteOutputRecovery,
	}
	modules = append(modules, c4.preflight...)
	modules = append(modules, runtimeModules(taskDataModule, rl, coord, outputModule, streams, ing)...)
	if loraGC != nil {
		modules = append(modules, loraGC.module())
	}
	modules = append(modules, diffusionWarmModule(diffusionChecker))
	// C4 audit material plane and heartbeat (built before ingress, see above).
	modules = append(modules, c4.modules...)
	if dispatchModule != nil {
		// Roots are issued once the coordinator follows the chain, and before streams are served.
		modules = insertBefore(modules, "dispatch-stream", *dispatchModule)
	}
	if orderPath != nil {
		// Orders resume before streams are served, so the answers replayed to them find their tickets.
		modules = insertBefore(modules, "dispatch-stream", module{"order-dispatch", orderPath.Start, orderPath.Stop})
	}
	if supportRelay != nil {
		// Held confirmations resume batching before ingress takes new ones.
		modules = insertBefore(modules, "ingress", module{"support-relay", supportRelay.Start, supportRelay.Stop})
	}
	if inventory != nil {
		// Stored reports are loaded at construction; the module only prunes them.
		modules = insertBefore(modules, "ingress", module{"node-inventory", inventory.Start, inventory.Stop})
	}
	if closeShieldRelay != nil {
		modules = insertBefore(modules, "ingress", module{
			name:  "shield-relay-query",
			start: func(context.Context) error { return nil },
			stop:  func(context.Context) error { closeShieldRelay(); return nil },
		})
	}
	for _, m := range adrRuntime.modules {
		modules = insertBefore(modules, "ingress", m)
	}
	if billingSvc != nil {
		modules = insertBefore(modules, "ingress", module{"billing-check", billingSvc.Start, billingSvc.Stop})
	}
	// V1 modules (event bus, package modules) start after the coordinator and before ingress.
	for _, m := range v1w.modules {
		modules = insertBefore(modules, "ingress", m)
	}
	if teeSyncMod != nil {
		modules = insertBefore(modules, "ingress", *teeSyncMod)
	}
	beginIngressStop := ing.BeginStop
	if fastTrackHandler != nil {
		beginIngressStop = func(ctx context.Context) error {
			fastTrackHandler.BeginStop()
			return ing.BeginStop(ctx)
		}
		modules = insertBefore(modules, "ingress", module{
			name:  "fast-track",
			start: func(context.Context) error { return nil },
			stop:  func(context.Context) error { fastTrackHandler.Close(); return nil },
		})
	}
	// A drain request left while the daemon was down is taken before the order path resumes its
	// orders (which would otherwise issue tickets) and before ingress takes new ones.
	opsBefore := "ingress"
	if orderPath != nil {
		opsBefore = "order-dispatch"
	}
	modules = insertBefore(modules, opsBefore, module{"ops", monitor.Start, monitor.Stop})

	app := &App{
		cfg:              cfg,
		log:              log,
		kv:               store,
		replayCache:      sharedD5ReplayCache,
		modules:          modules,
		beginIngressStop: beginIngressStop,
		chainReset:       chainResetMonitor,
		ingress:          ing,
		fastTrack:        fastTrackHandler,
		loraStore:        loraStore,
		subleaseMgr:      adrRuntime.sublease,
		microbatcher:     adrRuntime.batcher,
		aggregatorSvc:    adrRuntime.aggregator,
		canarySched:      adrRuntime.canary,
		billingSvc:       billingSvc,
		inlineMedia:      inlineRelay,
		teeSvc:           teeSvc,
	}
	if c4.material != nil {
		app.auditFatal = c4.material.svc.Fatal()
	}
	if dispatchModule != nil {
		app.dispatch = dispatch
	}
	return app, nil
}

// insertBefore returns modules with m placed just before the module named name, or at the end.
func insertBefore(modules []module, name string, m module) []module {
	for i, current := range modules {
		if current.name == name {
			out := append([]module(nil), modules[:i]...)
			out = append(out, m)
			return append(out, modules[i:]...)
		}
	}
	return append(modules, m)
}

func inlinePayloadMax(legacyMax int, inlineMax uint64) int {
	if legacyMax <= 0 {
		return legacyMax
	}
	if inlineMax < uint64(legacyMax) {
		return int(inlineMax)
	}
	return legacyMax
}

// serviceKeyEvents feeds the chain's service key events to what follows them, each set once it
// exists: the key cache drops the operator's stale keys first, this Builder's ring stops signing
// on its own revocation, the stream hub ends the Cortex streams whose binding key left, and the
// takeovers whose entry has not gone out end once this Builder's own rotation is registered. When
// the ring finds its key revoked, those takeovers end too.
type serviceKeyEvents struct {
	cache     atomic.Pointer[servicekey.Cache]
	ring      atomic.Pointer[servicekey.Ring]
	streams   atomic.Pointer[dispatchstream.Hub]
	takeovers atomic.Pointer[takeover.Manager]
	inventory atomic.Pointer[nodeinventory.Service]
}

// revoked runs when this Builder's ring finds its current key revoked.
func (k *serviceKeyEvents) revoked() {
	if t := k.takeovers.Load(); t != nil {
		t.KeyRevoked()
	}
}

func (k *serviceKeyEvents) observe(ev chaincli.ChainEvent) {
	if c := k.cache.Load(); c != nil {
		c.ObserveEvent(ev)
	}
	if r := k.ring.Load(); r != nil {
		r.ObserveEvent(ev)
	}
	if h := k.streams.Load(); h != nil {
		h.ObserveEvent(ev)
	}
	if t := k.takeovers.Load(); t != nil {
		t.ObserveKeyEvent(ev)
	}
	// After the cache above: the node inventory's own caches read through it.
	if inv := k.inventory.Load(); inv != nil {
		inv.ObserveEvent(ev)
	}
}

// logServiceKeySwitch is the ring's onSwitch: it logs a cutover, a revocation of the current key
// (and runs onRevoked, when set) and the replacement that ends one.
func logServiceKeySwitch(log *slog.Logger, onRevoked func()) func(old, current servicekey.Key) {
	return func(old, current servicekey.Key) {
		switch {
		case current.Revoked:
			log.Error("service key revoked: nothing is signed and no order is dispatched until a replacement key is current",
				"nonce", current.Nonce, "service_address", current.Signer.Address())
			if onRevoked != nil {
				onRevoked()
			}
		case old.Revoked:
			log.Info("service key replacement current: signing and dispatch resume", "old_nonce", old.Nonce, "nonce", current.Nonce,
				"service_address", current.Signer.Address())
		default:
			log.Info("service key cutover: signing with the new current key", "old_nonce", old.Nonce, "nonce", current.Nonce,
				"service_address", current.Signer.Address())
		}
	}
}

// serviceKeyStartupWait bounds the startup read of the service key binding; serviceKeyRetry is
// how often it is read again after that until it succeeds.
var (
	serviceKeyStartupWait = 15 * time.Second
	serviceKeyRetry       = 5 * time.Second
)

// protocolTxSigner is the account that signs protocol transactions. A dedicated service key signs
// them through the ring, since the chain expects the service address. With one key for both roles the
// account signs itself: the address is the same, and it does not wait for the ring's first read of
// the chain binding.
func protocolTxSigner(account signer.Signer, ring *servicekey.Ring, shared bool) chaincli.TxSigner {
	if shared {
		return account
	}
	return ring
}

// serviceKeyModule reads the BUILDER service key binding before anything is served: the ring
// signs nothing before its first read. A chain that does not answer in time does not stop the
// start; the binding is read again in the background until it does, and nothing is signed until
// then. A revoked current key does not stop the start either: nothing is signed until the ring
// finds a replacement current, which the root registry's periodic key check reads.
func serviceKeyModule(log *slog.Logger, ring *servicekey.Ring, teeSvcPtrs ...*atomic.Pointer[tee.Service]) module {
	var cancel context.CancelFunc = func() {}
	done := make(chan struct{})
	close(done)
	syncTEE := func() {
		for _, ptr := range teeSvcPtrs {
			syncTEEServiceKey(log, ptr, ring)
		}
	}
	start := func(ctx context.Context) error {
		waitCtx, stop := context.WithTimeout(ctx, serviceKeyStartupWait)
		err := ring.Await(waitCtx, serviceKeyRetry)
		stop()
		if err == nil {
			syncTEE()
			return nil
		}
		if errors.Is(err, servicekey.ErrRevoked) {
			log.Error("service key revoked: nothing is signed and no order is dispatched until a replacement key is current", "err", err)
			return nil
		}
		log.Warn("service key binding not read; nothing is signed until it is", "err", err)
		var bg context.Context
		bg, cancel = context.WithCancel(context.Background())
		done = make(chan struct{})
		go func(done chan struct{}) {
			defer close(done)
			if err := ring.Await(bg, serviceKeyRetry); err == nil {
				log.Info("service key binding read; signing enabled", "nonce", ring.Key().Nonce)
				syncTEE()
			}
		}(done)
		return nil
	}
	stop := func(context.Context) error {
		cancel()
		<-done
		return nil
	}
	return module{name: "service-key", start: start, stop: stop}
}

func newBuilderRegistrationModule(
	log *slog.Logger,
	store kv.Store,
	chain chaincli.Client,
	accountSigner signer.Signer,
	serviceSigner signer.Signer,
	identityCfg config.IdentityConfig,
	authority config.BuilderAuthority,
	tlsPubKeyHash string,
) *module {
	if accountSigner == nil && (serviceSigner == nil || strings.TrimSpace(identityCfg.BuilderAddress) == "") {
		return nil
	}
	var submit coordinator.BuilderSubmitter
	if accountSigner != nil {
		submit = coordinator.NewBuilderSubmitter(log, chain, accountSigner, authority.Chain)
	}
	reg := builderreg.New(
		log, store, chain,
		submit,
		accountSigner, serviceSigner, identityCfg, authority,
		builderreg.WithTLSPubKeyHash(tlsPubKeyHash),
	)
	return &module{name: "builder-registration", start: reg.Start, stop: reg.Stop}
}

// Fatal delivers an error that requires the process to stop: chainreset.ErrChainReset or
// auditmat.ErrStorageKeysRefused. It never delivers when both checks are off. Call it once.
func (a *App) Fatal() <-chan error {
	out := make(chan error, 1)
	go func() {
		select {
		case err := <-a.chainReset.Fatal():
			out <- err
		case err := <-a.auditFatal:
			out <- err
		}
	}()
	return out
}

// Start brings the modules up in order; if any fails, the already-started ones are rolled back.
func (a *App) Start(ctx context.Context) error {
	for i, m := range a.modules {
		if err := m.start(ctx); err != nil {
			a.log.Error("module start failed, rolling back", "module", m.name, "err", err)
			for j := i - 1; j >= 0; j-- {
				_ = a.modules[j].stop(ctx)
			}
			if a.teeSvc != nil {
				a.teeSvc.Stop()
			}
			a.closeReplayCache()
			_ = a.kv.Close() // release the pebble file lock so the caller can retry the wiring
			return fmt.Errorf("start %s: %w", m.name, err)
		}
	}
	a.log.Info("nexus started", "ingress", a.cfg.Ingress.ListenAddr)
	return nil
}

// Stop shuts down gracefully in reverse order.
func (a *App) Stop(ctx context.Context) error {
	stopRuntimeModules(ctx, a.modules, a.beginIngressStop, func(name string, err error) {
		a.log.Warn("module stop error", "module", name, "err", err)
	})
	if a.teeSvc != nil {
		a.teeSvc.Stop()
	}
	a.closeReplayCache()
	_ = a.kv.Close()
	a.log.Info("nexus stopped")
	return nil
}

// closeReplayCache writes the request nonces still waiting for the disk; the store must be open.
func (a *App) closeReplayCache() {
	if a.replayCache == nil {
		return
	}
	if err := a.replayCache.Close(); err != nil {
		a.log.Warn("replay cache close error", "err", err)
	}
}

// replayPersistErrorReporter counts request nonces that did not reach the disk and logs them, at most
// one line per replayPersistLogEvery: a failing disk reports about once per request.
func replayPersistErrorReporter(log *slog.Logger, metrics *opsmetrics.Registry) func(int, error) {
	var mu sync.Mutex
	var last time.Time
	unlogged := 0
	return func(nonces int, err error) {
		metrics.Add(opsmetrics.CounterReplayCache, "nonces_not_persisted", uint64(nonces))
		mu.Lock()
		defer mu.Unlock()
		unlogged += nonces
		if !last.IsZero() && time.Since(last) < replayPersistLogEvery {
			return
		}
		log.Error("request nonces not written to disk: requests are still served, but a restart before those requests expire would accept them again",
			"nonces", unlogged, "err", err)
		last, unlogged = time.Now(), 0
	}
}

const replayPersistLogEvery = 10 * time.Second

func stopRuntimeModules(
	ctx context.Context,
	modules []module,
	beginIngressStop func(context.Context) error,
	onError func(name string, err error),
) {
	if beginIngressStop != nil {
		if err := beginIngressStop(ctx); err != nil {
			onError("ingress-drain", err)
		}
	}
	stopped := make(map[string]bool, 3)
	stopNamed := func(name string) {
		for index := len(modules) - 1; index >= 0; index-- {
			if modules[index].name != name {
				continue
			}
			if err := modules[index].stop(ctx); err != nil {
				onError(name, err)
			}
			stopped[name] = true
			return
		}
	}
	// Wake long-lived output and Cortex dispatch streams before waiting for graceful HTTP shutdown.
	stopNamed("output-delivery")
	stopNamed("dispatch-stream")
	stopNamed("ingress")
	for index := len(modules) - 1; index >= 0; index-- {
		current := modules[index]
		if stopped[current.name] {
			continue
		}
		if err := current.stop(ctx); err != nil {
			onError(current.name, err)
		}
	}
}

// diffusionTiming is ingress.diffusion_timeout with its defaults: the block time of
// chain.tx_confirm when none is set, DefaultDiffusionTimeoutAllowance, and a work factor of 1.
func diffusionTiming(cfg config.Config) ingress.DiffusionTiming {
	t := cfg.Ingress.DiffusionTimeout
	timing := ingress.DiffusionTiming{BlockInterval: t.BlockInterval, Allowance: t.Allowance, QueueWait: t.QueueWait, WorkFactor: t.WorkFactor}
	if timing.BlockInterval == 0 {
		timing.BlockInterval, _ = cfg.Chain.TxConfirm.Effective()
	}
	if timing.Allowance == 0 {
		timing.Allowance = config.DefaultDiffusionTimeoutAllowance
	}
	if timing.WorkFactor == 0 {
		timing.WorkFactor = 1
	}
	if store := cfg.Diffusion.LoraStore; store.Dir != "" {
		// (lorastore.DefaultMinDownloadRate when unset.)
		// A Worker downloads an order's LoRA files before it generates, at worst at the slowest rate
		// the store serves.
		timing.LoraRate, timing.LoraFileSlack = store.MinDownloadBytesPerSecond, ingress.DefaultLoraFileSlack
		if timing.LoraRate == 0 {
			timing.LoraRate = lorastore.DefaultMinDownloadRate
		}
	}
	return timing
}

// dispatchStreamConfig is the stream hub's configuration: the identity a binding must name and
// the inline offer input backlog bounds of the dispatch section.
func dispatchStreamConfig(cfg config.Config, selfAddr string) dispatchstream.Config {
	return dispatchstream.Config{
		ChainID: cfg.Chain.ChainID, BuilderOperator: selfAddr,
		MaxPendingInlineBytes:      int(cfg.Dispatch.InlineBacklogPerCortex()),
		MaxPendingInlineBytesTotal: int(cfg.Dispatch.InlineBacklogTotal()),
	}
}
