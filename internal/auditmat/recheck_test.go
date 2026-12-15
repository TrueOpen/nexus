package auditmat

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/s3lock"
)

// recheckRig holds one locked material served by a fake object store.
type recheckRig struct {
	svc   *Service
	chain *fakeChain
	task  []byte
	m     testMaterial
}

func newRecheckRig(t *testing.T, input, factInput []byte) *recheckRig {
	t.Helper()
	m := newTestMaterial(t, input, []byte("output"))
	m.facts.InputHash = sha256.Sum256(factInput)
	m.facts.InputSize = uint64(len(factInput))
	task := m.task[:]
	th := hex.EncodeToString(task)
	bundleHex := hex.EncodeToString(m.lock.BundleHash)
	obj := &fakeObjectStore{key: lockedKeyOf("", th, bundleHex), version: "v1", body: m.envelope}
	srv := httptest.NewServer(obj)
	t.Cleanup(srv.Close)
	view := &taskv1.V1AuditMaterialViewV1{TaskId: task, AuditKnown: true, Sampled: true, MaterialKnown: true,
		Material: &taskv1.MaterialLockState{Phase: taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, BundleHash: m.lock.BundleHash,
			SizeBytes: m.lock.SizeBytes, KeyFingerprint: m.lock.KeyFingerprint, HolderBuilder: builderOp}}
	chain := &fakeChain{height: 100, views: map[string]*taskv1.V1AuditMaterialViewV1{th: view}, facts: map[string]TaskFacts{th: m.facts}}
	st, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc := New(Config{ChainID: testChain, BuilderOperator: builderOp}, chain, nil, nil, nil, allowPanel{}, st,
		[]*DC{{ID: "dc", S3: &s3lock.Client{Endpoint: srv.URL, Region: "r", Bucket: "audit-bucket"}}}, nil, nil)
	if err := st.PutRecord(Record{TaskID: th, Worker: workerOp, DCID: "dc", LockedKey: lockedKeyOf("", th, bundleHex), LockedVersionID: "v1",
		BundleHash: bundleHex, SizeBytes: m.lock.SizeBytes}); err != nil {
		t.Fatal(err)
	}
	svc.holdKey(keyID(th, bundleHex), m.key)
	return &recheckRig{svc: svc, chain: chain, task: task, m: m}
}

// round-01 H1: the chain's facts that cannot be read never make a report
// false. A transient failure rules nothing (retry); facts the chain does not
// state make the ruling infrastructure; an unknown input fact never yields a
// false report. With the facts, the same tampered input.bin is cause B.
func TestRecheckNeverRulesFalseWithoutTheFacts(t *testing.T) {
	ctx := context.Background()
	corrupt := taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_CORRUPT_REUPLOAD
	infraOutcome := taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_INFRA_OUTAGE_EXTEND

	// input.bin was tampered: it differs from the chain's accepted input.
	r := newRecheckRig(t, []byte("tampered input"), []byte("the order input"))
	r.chain.factsErr = errors.New("rpc error: code = Unavailable desc = connection refused")
	if ruling, err := r.svc.Recheck(ctx, r.task); !errors.Is(err, ErrFactsUnavailable) {
		t.Fatalf("facts unreadable: ruling %v err %v", ruling.Outcome, err)
	}
	r.chain.factsErr = fmt.Errorf("%w: compacted", ErrNotFound)
	if ruling, err := r.svc.Recheck(ctx, r.task); err != nil || ruling.Outcome != infraOutcome {
		t.Fatalf("no facts on chain: %v %v", ruling.Outcome, err)
	}
	r.chain.factsErr = nil
	if ruling, err := r.svc.Recheck(ctx, r.task); err != nil || ruling.Outcome != corrupt || ruling.FailedCheckItem != auditmaterial.ItemInput {
		t.Fatalf("with the facts: %v item %d %v", ruling.Outcome, ruling.FailedCheckItem, err)
	}

	// Facts without the input fact: what the checks pass proves nothing.
	r2 := newRecheckRig(t, []byte("the order input"), []byte("the order input"))
	f := r2.m.facts
	f.InputHashKnown, f.InputSizeKnown = false, false
	r2.chain.facts[hex.EncodeToString(r2.task)] = f
	if ruling, err := r2.svc.Recheck(ctx, r2.task); err != nil || ruling.Outcome != infraOutcome {
		t.Fatalf("unknown input fact: %v %v", ruling.Outcome, err)
	}
	// Control: an intact material with the facts is a false report.
	r2.chain.facts[hex.EncodeToString(r2.task)] = r2.m.facts
	if ruling, err := r2.svc.Recheck(ctx, r2.task); err != nil ||
		ruling.Outcome != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT {
		t.Fatalf("intact: %v %v", ruling.Outcome, err)
	}
}

// The recheck reads the object in slices and gives the facts their own
// deadline: a read that took most of the caller's time does not leave the
// facts read with none.
func TestRecheckStepsHaveTheirOwnDeadlines(t *testing.T) {
	r := newRecheckRig(t, []byte("the order input"), []byte("the order input"))
	r.chain.facts[hex.EncodeToString(r.task)] = r.m.facts
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ruling, err := r.svc.Recheck(ctx, r.task)
	if err != nil || !bytes.Equal(ruling.ObservedBundleHash, r.m.lock.BundleHash) {
		t.Fatalf("%v %v", ruling, err)
	}
	// The recheck's memory is returned to the budget.
	if used := r.svc.budget.inUse(); used != 0 {
		t.Fatalf("%d bytes of the budget still held", used)
	}
}
