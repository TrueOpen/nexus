package nodeinventory

import (
	"bytes"
	"context"
	"encoding/hex"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"
	"github.com/cosmos/cosmos-sdk/types/bech32"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
)

const (
	testChainID = "trueopen-phase1-vector-1"
	testPrefix  = "trueopen"
	testTip     = 1000
)

// fakeChain is the chain state a test controls; it counts the reads it answers.
type fakeChain struct {
	mu        sync.Mutex
	height    uint64
	heightErr error
	nodes     map[string]chaincli.CortexNodeState
	nodeErr   error
	keys      map[string]chaincli.ServiceKeyState
	keyErr    error
	nodeReads int
	keyReads  int
	// keyGate, when set, holds every key read until it is closed; nodeGate holds every node read
	// until it is closed or the read's context ends.
	keyGate  chan struct{}
	nodeGate chan struct{}
}

func newFakeChain() *fakeChain {
	return &fakeChain{height: testTip, nodes: map[string]chaincli.CortexNodeState{}, keys: map[string]chaincli.ServiceKeyState{}}
}

func (c *fakeChain) LatestHeight(context.Context) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.height, c.heightErr
}

func (c *fakeChain) QueryCortexNode(ctx context.Context, operator string) (chaincli.CortexNodeState, error) {
	c.mu.Lock()
	gate := c.nodeGate
	c.nodeReads++
	c.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return chaincli.CortexNodeState{}, ctx.Err()
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.nodeErr != nil {
		return chaincli.CortexNodeState{}, c.nodeErr
	}
	node, ok := c.nodes[operator]
	if !ok {
		return chaincli.CortexNodeState{}, chaincli.ErrNotFound
	}
	return node, nil
}

func (c *fakeChain) QueryCurrentServiceKey(_ context.Context, participantType, operator string) (chaincli.ServiceKeyState, error) {
	c.mu.Lock()
	gate := c.keyGate
	c.keyReads++
	c.mu.Unlock()
	if gate != nil {
		<-gate
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.keyErr != nil {
		return chaincli.ServiceKeyState{}, c.keyErr
	}
	key, ok := c.keys[operator]
	if !ok || participantType != servicekey.ParticipantCortex {
		return chaincli.ServiceKeyState{}, chaincli.ErrNotFound
	}
	return key, nil
}

func (c *fakeChain) set(edit func(*fakeChain)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	edit(c)
}

func (c *fakeChain) reads() (nodes, keys int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nodeReads, c.keyReads
}

// operator is a registered Cortex operator with its service key.
type operator struct {
	address string
	key     signer.Signer
	nonce   uint64
}

func newOperator(t *testing.T, chain *fakeChain, raw []byte, keyByte byte, nonce uint64) operator {
	t.Helper()
	address, err := bech32.ConvertAndEncode(testPrefix, raw)
	if err != nil {
		t.Fatal(err)
	}
	// keyByte repeated is the wire fixture key of that number.
	key, err := signer.NewFromBytes(bytes.Repeat([]byte{keyByte}, 32), testPrefix)
	if err != nil {
		t.Fatal(err)
	}
	op := operator{address: address, key: key, nonce: nonce}
	op.register(chain, servicekey.StatusActive)
	return op
}

// register makes key the operator's current service key at nonce with status.
func (op operator) register(chain *fakeChain, status string) {
	chain.set(func(c *fakeChain) {
		c.nodes[op.address] = chaincli.CortexNodeState{OperatorAddress: op.address, ServiceAuthorizationNonce: op.nonce, ServiceKeyStatus: status}
		c.keys[op.address] = chaincli.ServiceKeyState{
			ParticipantType: servicekey.ParticipantCortex, OperatorAddress: op.address, ServiceAddress: op.key.Address(),
			ServicePubKey: hex.EncodeToString(op.key.PubKeyCompressed()), AuthorizationNonce: op.nonce, Status: status,
		}
	})
}

// unsigned is a valid report of op with sequence, without its signature.
func (op operator) unsigned(sequence uint64) *nexusv1.NodeInventoryReportV1 {
	return &nexusv1.NodeInventoryReportV1{
		ChainId: testChainID, OperatorAddress: op.address, ServiceAuthorizationNonce: op.nonce, ReportSequence: sequence,
		IssuedHeight: testTip, ExpiryHeight: testTip + 600, Region: "SG", CortexVersion: "v0.7.0",
		DriverVersion: "580.95.05", CudaVersion: "13.0",
		Gpus: []*nexusv1.GpuDeviceV1{{Index: 0, ProductName: "NVIDIA RTX PRO 6000", MemoryTotalMib: 97887, UuidHash: bytes.Repeat([]byte{7}, 32)}},
	}
}

// report is a valid report of op with sequence, signed by op's key.
func (op operator) report(t *testing.T, sequence uint64) *nexusv1.NodeInventoryReportV1 {
	t.Helper()
	return sign(t, op.key, op.unsigned(sequence))
}

// sign signs r with key over its signing digest.
func sign(t *testing.T, key signer.Signer, r *nexusv1.NodeInventoryReportV1) *nexusv1.NodeInventoryReportV1 {
	t.Helper()
	r = proto.Clone(r).(*nexusv1.NodeInventoryReportV1)
	r.ServiceSignature = make([]byte, 64)
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := dispatch.SigningDigest(reportMessage, raw)
	if err != nil {
		t.Fatal(err)
	}
	if r.ServiceSignature, err = key.SignDigest(digest); err != nil {
		t.Fatal(err)
	}
	return r
}

// fakeClock is a settable wall clock.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func testConfig() Config {
	return Config{
		ChainID: testChainID, AddressPrefix: testPrefix, MaxValidityBlocks: MaxValidityBlocksLimit,
		MinReportInterval: time.Minute, NodeCacheTTL: 3 * time.Second, KeyStatusTTL: 30 * time.Second,
		MaxChainQueriesPerRead: 50, Retention: 7 * 24 * time.Hour,
	}
}

type env struct {
	t     *testing.T
	chain *fakeChain
	store kv.Store
	clock *fakeClock
	cfg   Config
	deps  Deps
	svc   *Service
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, chain: newFakeChain(), store: kv.NewMemStore(), clock: &fakeClock{now: time.UnixMilli(1_800_000_000_000)}, cfg: testConfig()}
	e.deps = Deps{Chain: e.chain, Keys: e.chain, Height: e.chain, Store: e.store, Now: e.clock.Now}
	e.svc = e.open()
	return e
}

// open builds a Service on the env's store, as a restart would.
func (e *env) open() *Service {
	e.t.Helper()
	s, err := New(e.cfg, e.deps)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}
