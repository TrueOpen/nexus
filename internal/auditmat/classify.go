// Package auditmat is the Task Builder side of the V1 audit material plane
// (C4): the upload ticket, the confirmation with the five bundle checks and the
// signed material receipt, the receipt outbox that attests receipts on chain,
// the version-pinned download address for Verifiers, the recheck that rules on
// a Verifier's "material unavailable" report, and the cleanup when the audit
// concludes.
//
// Per-object audit keys live in process memory and in a ramfs mirror
// (KeyStore) so that a restart keeps them; they are never logged and never
// written to Pebble or any file on a persistent disk.
package auditmat

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/TrueOpen/wire/auditmaterial"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// LockView is the part of the chain's MaterialLockState a recheck needs.
type LockView struct {
	BundleHash            []byte
	SizeBytes             uint64
	KeyFingerprint        []byte
	BundleVerifiedFetched bool
	LateRecoveryUsed      bool
	ReuploadUsed          bool
}

// RecheckInput is everything a recheck observed. The caller fetches the locked
// object by its versionId and, whenever the fetched bytes hash to the locked
// hash, asks the winner Worker for the key (FetchAuditKey) before it calls
// Classify: a ruling against the Worker is only allowed with a key whose
// fingerprint equals the one the receipt signed (C4 §3.1, P-1).
type RecheckInput struct {
	ChainID string
	TaskID  [32]byte
	Lock    LockView
	// InReferenceStage is V1PanelAssignmentState.awaiting_reference_arb.
	InReferenceStage bool
	// Fetched is false when the object could not be read (unreachable DC,
	// 5xx, 404, timeout). Envelope holds the bytes when it is true.
	Fetched  bool
	Envelope []byte
	// OwnKey is this Builder's in-memory copy; nil after a restart.
	OwnKey *auditmaterial.Key
	// WorkerKey is the key the Worker returned; nil when it did not answer.
	WorkerKey *auditmaterial.Key
	// Facts are the order and receipt facts of the five checks (only known
	// facts are enforced, see TaskFacts); the envelope size and hash are the
	// fetched object's.
	Facts TaskFacts
}

// Ruling is the content of MsgResolveMaterialDispute.
type Ruling struct {
	Outcome            taskv1.MaterialDisputeOutcomeV1
	ObservedBundleHash []byte
	FailedCheckItem    uint32
	UsedKeyFingerprint []byte
	// UsableKey is the key the ruling relied on (nil when none was usable); the
	// caller caches it in place of a missing or wrong own copy.
	UsableKey *auditmaterial.Key
	// Reason is a log-safe explanation (no key material).
	Reason string
}

func infra(observed []byte, reason string) Ruling {
	return Ruling{
		Outcome:            taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_INFRA_OUTAGE_EXTEND,
		ObservedBundleHash: append([]byte(nil), observed...),
		Reason:             reason,
	}
}

// usableKey reports whether a key may be used to rule on the material: its
// fingerprint equals the one the receipt signed and it authenticates the
// first chunk of the locked envelope.
func usableKey(in RecheckInput, key *auditmaterial.Key) bool {
	if key == nil || key.IsZero() {
		return false
	}
	fp := auditmaterial.Fingerprint(in.ChainID, in.TaskID, *key)
	if len(in.Lock.KeyFingerprint) != 32 || !bytes.Equal(fp[:], in.Lock.KeyFingerprint) {
		return false
	}
	first := in.Envelope[:min(len(in.Envelope), auditmaterial.ChunkCipherSize)]
	return auditmaterial.OpenFirstChunk(in.ChainID, in.TaskID, *key, first) == nil
}

// Classify rules on one BUILDER_UNAVAILABLE report (C4 §3.1, C2 §6.1 第 3 条).
//
//   - not fetched                         -> INFRA (1), no observed hash, item 0
//   - fetched hash != locked hash          -> INFRA (1) with the observed hash (cause A)
//   - hash equal, no usable key            -> INFRA (1) with the observed hash (P-1)
//   - hash equal, usable key, checks pass  -> OBJECT_VALID_FALSE_REPORT (3)
//   - a check fails after a verified fetch or in the reference stage -> INFRA (1):
//     the chain refuses a ruling against the Worker there, and the Builder never
//     asks for one
//   - a check fails otherwise -> OBJECT_CORRUPT_REUPLOAD (2), or
//     SECOND_CORRUPT_EXPIRED (4) after the late window, with the failed item
//     and the fingerprint of the key used (cause B)
//
// WORKER_EVIDENCE_INVALID reports never come here; they go to the reference
// group.
func Classify(in RecheckInput) Ruling {
	if !in.Fetched {
		return infra(nil, "locked object could not be fetched")
	}
	observed := sha256.Sum256(in.Envelope)
	if len(in.Lock.BundleHash) != 32 || !bytes.Equal(observed[:], in.Lock.BundleHash) {
		return infra(observed[:], "fetched bytes differ from the locked bundle hash")
	}
	var key *auditmaterial.Key
	switch {
	case usableKey(in, in.WorkerKey):
		key = in.WorkerKey
	case usableKey(in, in.OwnKey):
		key = in.OwnKey
	default:
		return infra(observed[:], "no key with the receipt's fingerprint authenticates the envelope")
	}
	fp := auditmaterial.Fingerprint(in.ChainID, in.TaskID, *key)
	facts := resolveFacts(in.ChainID, in.TaskID, *key, in.Envelope, in.Facts)
	facts.EnvelopeSize, facts.EnvelopeHash = uint64(len(in.Envelope)), observed
	result := auditmaterial.CheckEnvelope(in.Envelope, *key, facts)
	result.Bundle.Zero()
	if result.Passed() {
		return Ruling{
			Outcome:            taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_VALID_FALSE_REPORT,
			ObservedBundleHash: observed[:], UsableKey: key,
			Reason: "locked material is intact and passes the five checks",
		}
	}
	if in.Lock.BundleVerifiedFetched || in.InReferenceStage {
		r := infra(observed[:], fmt.Sprintf("check %d failed after a verified fetch or in the reference stage; the Worker is not blamed", result.Item))
		r.UsableKey = key
		return r
	}
	outcome := taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_OBJECT_CORRUPT_REUPLOAD
	if in.Lock.LateRecoveryUsed {
		outcome = taskv1.MaterialDisputeOutcomeV1_MATERIAL_DISPUTE_OUTCOME_V1_SECOND_CORRUPT_EXPIRED
	}
	return Ruling{
		Outcome: outcome, ObservedBundleHash: observed[:], FailedCheckItem: result.Item,
		UsedKeyFingerprint: fp[:], UsableKey: key,
		Reason: fmt.Sprintf("check %d failed under the receipt's key", result.Item),
	}
}

// ToMsg turns a ruling into the chain message.
func (r Ruling) ToMsg(taskID []byte, reporter, submitter string) *taskv1.MsgResolveMaterialDispute {
	return &taskv1.MsgResolveMaterialDispute{
		TaskId: append([]byte(nil), taskID...), ReporterVerifier: reporter, Outcome: r.Outcome,
		SubmitterAddress: submitter, ObservedBundleHash: append([]byte(nil), r.ObservedBundleHash...),
		FailedCheckItem: r.FailedCheckItem, UsedKeyFingerprint: append([]byte(nil), r.UsedKeyFingerprint...),
	}
}
