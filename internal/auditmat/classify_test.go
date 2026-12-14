package auditmat

import (
	"crypto/sha256"
	"testing"

	"github.com/TrueOpen/wire/auditmaterial"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

const testChain = "trueopen-c4-test"

type testMaterial struct {
	task     [32]byte
	key      auditmaterial.Key
	envelope []byte
	facts    TaskFacts
	lock     LockView
}

func newTestMaterial(t *testing.T, input, output []byte) testMaterial {
	t.Helper()
	var task [32]byte
	task[0] = 0x7a
	key, err := auditmaterial.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	packed, err := auditmaterial.Pack(auditmaterial.Bundle{Files: []auditmaterial.File{
		{Name: auditmaterial.InputName, Data: input}, {Name: auditmaterial.OutputName, Data: output},
	}})
	if err != nil {
		t.Fatal(err)
	}
	env, err := auditmaterial.Seal(testChain, task, key, packed)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(env)
	fp := auditmaterial.Fingerprint(testChain, task, key)
	return testMaterial{
		task: task, key: key, envelope: env,
		facts: TaskFacts{
			InputHashKnown: true, InputSizeKnown: true, OutputKnown: true,
			InputSize: uint64(len(input)), InputHash: sha256.Sum256(input),
			OutputSize: uint64(len(output)), OutputHash: sha256.Sum256(output), MaxPlainBytes: 1 << 20,
		},
		lock: LockView{BundleHash: hash[:], SizeBytes: uint64(len(env)), KeyFingerprint: fp[:]},
	}
}

func (m testMaterial) input() RecheckInput {
	k := m.key
	return RecheckInput{ChainID: testChain, TaskID: m.task, Lock: m.lock, Fetched: true,
		Envelope: append([]byte(nil), m.envelope...), OwnKey: &k, WorkerKey: &k, Facts: m.facts}
}

func keyPtr(k auditmaterial.Key) *auditmaterial.Key { return &k }

func TestClassifyEveryPath(t *testing.T) {
	good := newTestMaterial(t, []byte("input"), []byte("output"))
	corruptKey := good.key
	corruptKey.K[0] ^= 1
	// bad: the Worker sealed an envelope whose output differs from the
	// receipt (a check the confirmation missed): cause B, item 3.
	bad := newTestMaterial(t, []byte("input"), []byte("output"))
	bad.facts.OutputHash[0] ^= 1

	const (
		infraO  = taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_INFRA_OUTAGE_EXTEND
		reupO   = taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_CORRUPT_REUPLOAD
		falseO  = taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT
		expireO = taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_SECOND_CORRUPT_EXPIRED
	)
	cases := []struct {
		name     string
		in       func() RecheckInput
		outcome  taskv1.MaterialDisputeOutcomeV1
		item     uint32
		observed bool
		usedFP   bool
	}{
		{"not fetched", func() RecheckInput { in := good.input(); in.Fetched, in.Envelope = false, nil; return in }, infraO, 0, false, false},
		{"bytes differ from the lock (storage)", func() RecheckInput {
			in := good.input()
			in.Envelope[10] ^= 1
			return in
		}, infraO, 0, true, false},
		{"bytes differ even if the content check would fail", func() RecheckInput {
			in := bad.input()
			in.Envelope = in.Envelope[:len(in.Envelope)-1]
			return in
		}, infraO, 0, true, false},
		{"intact object, false report", func() RecheckInput { return good.input() }, falseO, 0, true, false},
		{"Nexus key corrupted, Worker key correct: no blame", func() RecheckInput {
			in := good.input()
			in.OwnKey = keyPtr(corruptKey)
			return in
		}, falseO, 0, true, false},
		{"Nexus restarted (no own key), key fetched back", func() RecheckInput {
			in := good.input()
			in.OwnKey = nil
			return in
		}, falseO, 0, true, false},
		{"Worker offline, own key correct", func() RecheckInput {
			in := good.input()
			in.WorkerKey = nil
			return in
		}, falseO, 0, true, false},
		{"Worker offline and own key mismatched: infra", func() RecheckInput {
			in := bad.input()
			in.WorkerKey, in.OwnKey = nil, keyPtr(corruptKey)
			return in
		}, infraO, 0, true, false},
		{"both keys missing: infra", func() RecheckInput {
			in := bad.input()
			in.WorkerKey, in.OwnKey = nil, nil
			return in
		}, infraO, 0, true, false},
		{"Worker returns a wrong key, own key gone: infra", func() RecheckInput {
			in := bad.input()
			in.WorkerKey, in.OwnKey = keyPtr(corruptKey), nil
			return in
		}, infraO, 0, true, false},
		{"lock names another fingerprint: infra", func() RecheckInput {
			in := bad.input()
			in.Lock.KeyFingerprint = make([]byte, 32)
			return in
		}, infraO, 0, true, false},
		{"cause B first time: re-upload", func() RecheckInput { return bad.input() }, reupO, auditmaterial.ItemOutput, true, true},
		{"cause B after the re-upload (not late): still re-upload ruling", func() RecheckInput {
			in := bad.input()
			in.Lock.ReuploadUsed = true
			return in
		}, reupO, auditmaterial.ItemOutput, true, true},
		{"cause B after the late window: expired", func() RecheckInput {
			in := bad.input()
			in.Lock.ReuploadUsed, in.Lock.LateRecoveryUsed = true, true
			return in
		}, expireO, auditmaterial.ItemOutput, true, true},
		{"cause B after a verified fetch: infra", func() RecheckInput {
			in := bad.input()
			in.Lock.BundleVerifiedFetched = true
			return in
		}, infraO, 0, true, false},
		{"cause B in the reference stage: infra", func() RecheckInput {
			in := bad.input()
			in.InReferenceStage = true
			return in
		}, infraO, 0, true, false},
		{"cause B judged with the Worker's key when the own key is corrupt", func() RecheckInput {
			in := bad.input()
			in.OwnKey = keyPtr(corruptKey)
			return in
		}, reupO, auditmaterial.ItemOutput, true, true},
		{"input differs: item 2", func() RecheckInput {
			in := good.input()
			in.Facts.InputSize++
			return in
		}, reupO, auditmaterial.ItemInput, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := tc.in()
			r := Classify(in)
			if r.Outcome != tc.outcome || r.FailedCheckItem != tc.item {
				t.Fatalf("outcome %v item %d (%s), want %v item %d", r.Outcome, r.FailedCheckItem, r.Reason, tc.outcome, tc.item)
			}
			if (len(r.ObservedBundleHash) == 32) != tc.observed {
				t.Fatalf("observed hash present = %v, want %v", len(r.ObservedBundleHash) == 32, tc.observed)
			}
			if tc.usedFP {
				if string(r.UsedKeyFingerprint) != string(in.Lock.KeyFingerprint) {
					t.Fatal("a ruling against the Worker must carry the receipt's key fingerprint")
				}
			} else if len(r.UsedKeyFingerprint) != 0 {
				t.Fatal("only a ruling against the Worker carries a key fingerprint")
			}
			// Chain-side consistency (C2 §6.1 第 3 条 table): infra and false
			// report carry item 0; 2/4 need the locked hash and item 1..5.
			switch r.Outcome {
			case infraO, falseO:
				if r.FailedCheckItem != 0 {
					t.Fatal("item must be 0")
				}
			case reupO, expireO:
				if string(r.ObservedBundleHash) != string(in.Lock.BundleHash) || r.FailedCheckItem < 1 || r.FailedCheckItem > 5 {
					t.Fatal("cause B ruling inconsistent with the chain's table")
				}
			}
			msg := r.ToMsg(in.TaskID[:], "trueopen1reporter", "trueopen1builder")
			if msg.GetOutcome() != r.Outcome || msg.GetFailedCheckItem() != r.FailedCheckItem {
				t.Fatal("message differs from the ruling")
			}
		})
	}
}

func TestClassifyReturnsTheKeyToCacheAfterARestart(t *testing.T) {
	m := newTestMaterial(t, []byte("in"), []byte("out"))
	in := m.input()
	in.OwnKey = nil
	r := Classify(in)
	if r.UsableKey == nil || *r.UsableKey != m.key {
		t.Fatal("the fetched-back key must be returned for the cache")
	}
}

// An unknown fact is never held against the Worker: the same mismatch that is
// cause B with a known output fact is a false report when the fact is unknown.
func TestUnknownFactsAreNotEnforced(t *testing.T) {
	bad := newTestMaterial(t, []byte("input"), []byte("output"))
	bad.facts.OutputHash[0] ^= 1
	in := bad.input()
	if r := Classify(in); r.Outcome != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_CORRUPT_REUPLOAD {
		t.Fatalf("known fact: %v", r.Outcome)
	}
	in = bad.input()
	in.Facts.OutputKnown = false
	in.Facts.InputHashKnown, in.Facts.InputSizeKnown = false, false
	if r := Classify(in); r.Outcome != taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT {
		t.Fatalf("unknown facts: %v (%s)", r.Outcome, r.Reason)
	}
}
