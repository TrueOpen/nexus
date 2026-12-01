package nodeinventory

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/wirefixture"
)

// vectorOperatorRaw is the operator of the wire report vector; it signs with fixture key 1 at
// nonce 1.
var vectorOperatorRaw, _ = hex.DecodeString("1a642f0e3c3af545e7acbd38b07251b3990914f1")

type signedVector struct {
	DigestHex    string `json:"digest_hex"`
	ProtobufHex  string `json:"protobuf_hex"`
	PublicKeyHex string `json:"public_key_hex"`
}

func loadReportVector(t *testing.T) (signedVector, *nexusv1.NodeInventoryReportV1) {
	t.Helper()
	v := wirefixture.Load(t, "task/dispatch_v1.json").Vector(t, "nexus_v1_nodeinventoryreportv1", 0)
	v.CheckPreimage(t)
	var sv signedVector
	if err := json.Unmarshal(v.Raw, &sv); err != nil {
		t.Fatal(err)
	}
	raw, _ := hex.DecodeString(sv.ProtobufHex)
	report := &nexusv1.NodeInventoryReportV1{}
	if err := proto.Unmarshal(raw, report); err != nil {
		t.Fatal(err)
	}
	return sv, report
}

// The wire report vector, signed with fixture key 1, goes through the whole admission path and is
// answered with the vector's digest. What is stored is the canonical re-encoding: the vector
// spells GPU index 0 out, which the deterministic proto3 encoding omits, so the bytes differ while
// the message and its field-wise signing digest do not.
func TestReportAcceptsTheWireVector(t *testing.T) {
	e := newEnv(t)
	op := newOperator(t, e.chain, vectorOperatorRaw, 1, 1)
	sv, report := loadReportVector(t)
	if hex.EncodeToString(op.key.PubKeyCompressed()) != sv.PublicKeyHex {
		t.Fatal("fixture key is not the vector key")
	}
	ack, err := e.svc.Report(context.Background(), report)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(ack.Digest[:]) != sv.DigestHex || ack.Idempotent || ack.StoredSequence != report.GetReportSequence() {
		t.Fatalf("ack = %+v", ack)
	}
	value, ok := e.store.Get(kv.NSNodeInventory, testChainID+"|"+op.address)
	if !ok {
		t.Fatal("report not stored")
	}
	var r record
	if err := json.Unmarshal(value, &r); err != nil {
		t.Fatal(err)
	}
	canonical, err := proto.MarshalOptions{Deterministic: true}.Marshal(report)
	if err != nil || !bytes.Equal(r.Report, canonical) || hex.EncodeToString(r.Digest) != sv.DigestHex {
		t.Fatalf("stored report = %x digest %x, %v", r.Report, r.Digest, err)
	}
	stored := &nexusv1.NodeInventoryReportV1{}
	if err := proto.Unmarshal(r.Report, stored); err != nil || !proto.Equal(stored, report) {
		t.Fatalf("stored report decodes to %v, %v", stored, err)
	}
	again, err := e.svc.Report(context.Background(), report)
	if err != nil || !again.Idempotent || again.Digest != ack.Digest {
		t.Fatalf("retry = %+v, %v", again, err)
	}
}

type validationVectors struct {
	Validation struct {
		AcceptProtobufHex string `json:"accept_protobuf_hex"`
		Rejects           []struct {
			Name          string `json:"name"`
			ErrorContains string `json:"error_contains"`
			ProtobufHex   string `json:"protobuf_hex"`
		} `json:"rejects"`
	} `json:"validation"`
}

// Every stateless reject row of the wire validation vectors is refused on the admission path
// (decoded the way the RPC layer decodes it), and nothing is stored. The GPU UUID hash rows are
// for consumers: a Builder never computes uuid_hash.
func TestReportRefusesTheWireValidationRejects(t *testing.T) {
	var vectors validationVectors
	if err := json.Unmarshal(wirefixture.ReadFile(t, "testdata/v1/task/node_inventory_v1.json"), &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Validation.Rejects) == 0 {
		t.Fatal("no reject rows")
	}
	e := newEnv(t)
	newOperator(t, e.chain, vectorOperatorRaw, 1, 1)
	for _, row := range vectors.Validation.Rejects {
		raw, err := hex.DecodeString(row.ProtobufHex)
		if err != nil {
			t.Fatalf("%s: %v", row.Name, err)
		}
		report := &nexusv1.NodeInventoryReportV1{}
		if err := proto.Unmarshal(raw, report); err != nil {
			// The RPC layer refuses what does not even decode before it reaches Report.
			t.Logf("%s: refused when decoding: %v", row.Name, err)
			continue
		}
		if _, err := e.svc.Report(context.Background(), report); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: Report = %v, want ErrMalformed", row.Name, err)
		}
	}
	accept, _ := hex.DecodeString(vectors.Validation.AcceptProtobufHex)
	report := &nexusv1.NodeInventoryReportV1{}
	if err := proto.Unmarshal(accept, report); err != nil {
		t.Fatal(err)
	}
	if e.svc.Stored() != 0 {
		t.Fatalf("%d reports stored from reject rows", e.svc.Stored())
	}
	if _, err := e.svc.Report(context.Background(), report); err != nil {
		t.Fatalf("accept row = %v", err)
	}
}

// A report carrying a field the contract does not define is refused: the decoded message keeps
// unknown fields, the canonical re-encoding carries them and the strict validation refuses them.
func TestReportRefusesUnknownFields(t *testing.T) {
	e := newEnv(t)
	op := newOperator(t, e.chain, bytes.Repeat([]byte{0x11}, 20), 2, 3)
	report := op.report(t, 1)
	unknown := protowire.AppendTag(nil, 99, protowire.VarintType)
	unknown = protowire.AppendVarint(unknown, 1)
	report.ProtoReflect().SetUnknown(unknown)
	if _, err := e.svc.Report(context.Background(), report); !errors.Is(err, ErrMalformed) {
		t.Fatalf("report with an unknown field = %v, want ErrMalformed", err)
	}
	gpu := op.report(t, 1)
	gpu.Gpus[0].ProtoReflect().SetUnknown(unknown)
	if _, err := e.svc.Report(context.Background(), gpu); !errors.Is(err, ErrMalformed) {
		t.Fatalf("GPU with an unknown field = %v, want ErrMalformed", err)
	}
	if e.svc.Stored() != 0 {
		t.Fatal("a refused report was stored")
	}
}

func TestReportRefusals(t *testing.T) {
	ctx := context.Background()
	opRaw := bytes.Repeat([]byte{0x22}, 20)
	other := func(t *testing.T, e *env) operator {
		return newOperator(t, e.chain, bytes.Repeat([]byte{0x33}, 20), 4, 1)
	}
	for _, tc := range []struct {
		name   string
		setup  func(*env, operator)
		report func(*testing.T, *env, operator) *nexusv1.NodeInventoryReportV1
		want   error
	}{
		{name: "nil report", report: func(*testing.T, *env, operator) *nexusv1.NodeInventoryReportV1 { return nil }, want: ErrMalformed},
		{name: "validity above the configured bound", want: ErrMalformed,
			setup: func(e *env, _ operator) { e.cfg.MaxValidityBlocks = 100; e.svc = e.open() }},
		{name: "wrong chain", want: ErrWrongChain, report: func(t *testing.T, _ *env, op operator) *nexusv1.NodeInventoryReportV1 {
			r := op.unsigned(1)
			r.ChainId = "trueopen-other-1"
			return sign(t, op.key, r)
		}},
		{name: "unregistered operator", want: ErrUnknownOperator,
			setup: func(e *env, op operator) { e.chain.set(func(c *fakeChain) { delete(c.nodes, op.address) }) }},
		{name: "no service key", want: ErrNonceMismatch,
			setup: func(e *env, op operator) { e.chain.set(func(c *fakeChain) { delete(c.keys, op.address) }) }},
		{name: "revoked key", want: ErrNonceMismatch,
			setup: func(e *env, op operator) { op.register(e.chain, servicekey.StatusRevoked) }},
		{name: "rotated key", want: ErrNonceMismatch, setup: func(e *env, op operator) {
			op.nonce++
			op.register(e.chain, servicekey.StatusActive)
		}},
		{name: "signed by another key", want: ErrBadSignature, report: func(t *testing.T, e *env, op operator) *nexusv1.NodeInventoryReportV1 {
			return sign(t, other(t, e).key, op.unsigned(1))
		}},
		{name: "signature over other content", want: ErrBadSignature, report: func(t *testing.T, _ *env, op operator) *nexusv1.NodeInventoryReportV1 {
			r := op.report(t, 1)
			r.Region = "DE"
			return r
		}},
		{name: "issued too far ahead", want: ErrHeightAhead, report: func(t *testing.T, _ *env, op operator) *nexusv1.NodeInventoryReportV1 {
			r := op.unsigned(1)
			r.IssuedHeight, r.ExpiryHeight = testTip+MaxIssuedAheadBlocks+1, testTip+600
			return sign(t, op.key, r)
		}},
		{name: "expired", want: ErrExpired, report: func(t *testing.T, _ *env, op operator) *nexusv1.NodeInventoryReportV1 {
			r := op.unsigned(1)
			r.IssuedHeight, r.ExpiryHeight = testTip-100, testTip
			return sign(t, op.key, r)
		}},
		{name: "node read fails", want: ErrUnavailable,
			setup: func(e *env, _ operator) { e.chain.set(func(c *fakeChain) { c.nodeErr = errors.New("node down") }) }},
		{name: "key read fails", want: ErrUnavailable,
			setup: func(e *env, _ operator) { e.chain.set(func(c *fakeChain) { c.keyErr = errors.New("node down") }) }},
		{name: "height read fails", want: ErrUnavailable,
			setup: func(e *env, _ operator) { e.chain.set(func(c *fakeChain) { c.heightErr = errors.New("node down") }) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			op := newOperator(t, e.chain, opRaw, 2, 5)
			report := op.report(t, 1)
			if tc.report != nil {
				report = tc.report(t, e, op)
			} else if tc.name == "validity above the configured bound" {
				r := op.unsigned(1)
				r.ExpiryHeight = r.IssuedHeight + 101
				report = sign(t, op.key, r)
			}
			if tc.setup != nil {
				tc.setup(e, op)
			}
			if _, err := e.svc.Report(ctx, report); !errors.Is(err, tc.want) {
				t.Fatalf("Report = %v, want %v", err, tc.want)
			}
			if e.svc.Stored() != 0 {
				t.Fatal("a refused report was stored")
			}
			stored := 0
			_ = e.store.Scan(kv.NSNodeInventory, func(string, []byte) bool { stored++; return true })
			if stored != 0 {
				t.Fatal("a refused report was written")
			}
		})
	}
}

// Reports of one operator are ordered by (nonce, report_sequence): the same report is idempotent
// and never rate limited, a newer one replaces it once the minimum interval passed, an equal key
// with other content conflicts, and an older one is stale with the stored sequence.
func TestReportReplayOrder(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t)
	op := newOperator(t, e.chain, bytes.Repeat([]byte{0x44}, 20), 2, 5)
	first := op.report(t, 100)
	if _, err := e.svc.Report(ctx, first); err != nil {
		t.Fatal(err)
	}
	if ack, err := e.svc.Report(ctx, first); err != nil || !ack.Idempotent || ack.StoredSequence != 100 {
		t.Fatalf("idempotent retry = %+v, %v", ack, err)
	}
	newer := op.report(t, 101)
	if _, err := e.svc.Report(ctx, newer); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("newer report within the interval = %v, want ErrRateLimited", err)
	}
	e.clock.advance(time.Minute)
	if ack, err := e.svc.Report(ctx, newer); err != nil || ack.Idempotent || ack.StoredSequence != 101 {
		t.Fatalf("newer report = %+v, %v", ack, err)
	}
	e.clock.advance(time.Minute)
	conflicting := op.unsigned(101)
	conflicting.Region = "DE"
	if _, err := e.svc.Report(ctx, sign(t, op.key, conflicting)); !errors.Is(err, ErrConflict) {
		t.Fatalf("equal key, other content = %v, want ErrConflict", err)
	}
	_, err := e.svc.Report(ctx, first)
	var stale *StaleError
	if !errors.Is(err, ErrStale) || !errors.As(err, &stale) || stale.StoredSequence != 101 {
		t.Fatalf("older report = %v, want ErrStale with stored sequence 101", err)
	}
	// A rotated key makes a lower sequence under the new nonce newer.
	op.nonce++
	op.register(e.chain, servicekey.StatusActive)
	if ack, err := e.svc.Report(ctx, op.report(t, 1)); err != nil || ack.StoredSequence != 1 {
		t.Fatalf("report under the new nonce = %+v, %v", ack, err)
	}
}

// Of two different newer reports arriving together, only one is stored; the other is refused
// (rate limited) and nothing is half written.
func TestReportConcurrentReportsStoreOne(t *testing.T) {
	e := newEnv(t)
	op := newOperator(t, e.chain, bytes.Repeat([]byte{0x55}, 20), 2, 5)
	reports := []*nexusv1.NodeInventoryReportV1{op.report(t, 1), op.report(t, 2)}
	gate := make(chan struct{})
	e.chain.set(func(c *fakeChain) { c.keyGate = gate })
	var wg sync.WaitGroup
	errs := make([]error, len(reports))
	for i, r := range reports {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = e.svc.Report(context.Background(), r)
		}()
	}
	for {
		if _, keys := e.chain.reads(); keys == len(reports) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	close(gate)
	wg.Wait()
	accepted := 0
	for _, err := range errs {
		switch {
		case err == nil:
			accepted++
		case !errors.Is(err, ErrRateLimited) && !errors.Is(err, ErrStale):
			t.Fatalf("concurrent report = %v", err)
		}
	}
	if accepted != 1 || e.svc.Stored() != 1 {
		t.Fatalf("accepted %d, stored %d", accepted, e.svc.Stored())
	}
}

// The Cortex node read of the report path is cached and shared, and the key read goes through the
// shared service key cache: reports naming one registered operator with bad signatures cost one
// chain read of each within the TTL.
func TestReportChainReadsAreCached(t *testing.T) {
	e := newEnv(t)
	e.deps.Keys = servicekey.NewCache(e.chain, 3*time.Second)
	e.svc = e.open()
	op := newOperator(t, e.chain, bytes.Repeat([]byte{0x66}, 20), 2, 5)
	forged := op.report(t, 1)
	forged.Region = "DE"
	for range 10 {
		if _, err := e.svc.Report(context.Background(), forged); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("forged report = %v", err)
		}
	}
	if nodes, keys := e.chain.reads(); nodes != 1 || keys != 1 {
		t.Fatalf("chain reads: nodes %d, keys %d; want 1 each", nodes, keys)
	}
	e.clock.advance(3 * time.Second)
	if _, err := e.svc.Report(context.Background(), forged); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("forged report = %v", err)
	}
	if nodes, _ := e.chain.reads(); nodes != 2 {
		t.Fatalf("node reads after the TTL = %d, want 2", nodes)
	}
}

// Stored reports and each operator's last accept time survive a restart: a newer report right
// after a restart is still rate limited.
func TestReportsSurviveRestart(t *testing.T) {
	e := newEnv(t)
	op := newOperator(t, e.chain, bytes.Repeat([]byte{0x77}, 20), 2, 5)
	first := op.report(t, 1)
	ack, err := e.svc.Report(context.Background(), first)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.store.Set(kv.NSNodeInventory, testChainID+"|trueopen1broken", []byte("{")); err != nil {
		t.Fatal(err)
	}
	if err := e.store.Set(kv.NSNodeInventory, "trueopen-other-1|"+op.address, []byte("{")); err != nil {
		t.Fatal(err)
	}
	e.clock.advance(30 * time.Second)
	e.svc = e.open()
	if e.svc.Stored() != 1 {
		t.Fatalf("stored after restart = %d", e.svc.Stored())
	}
	if _, ok := e.store.Get(kv.NSNodeInventory, testChainID+"|trueopen1broken"); ok {
		t.Fatal("an unreadable record was kept")
	}
	if _, ok := e.store.Get(kv.NSNodeInventory, "trueopen-other-1|"+op.address); ok {
		t.Fatal("another chain's record was kept")
	}
	if _, ok := e.store.Get(kv.NSNodeInventory, testChainID+"|"+op.address); !ok {
		t.Fatal("this chain's record was deleted")
	}
	if again, err := e.svc.Report(context.Background(), first); err != nil || !again.Idempotent || again.Digest != ack.Digest {
		t.Fatalf("retry after restart = %+v, %v", again, err)
	}
	if _, err := e.svc.Report(context.Background(), op.report(t, 2)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("newer report 30s after the last one, across a restart = %v, want ErrRateLimited", err)
	}
	e.clock.advance(30 * time.Second)
	if _, err := e.svc.Report(context.Background(), op.report(t, 2)); err != nil {
		t.Fatal(err)
	}
}
