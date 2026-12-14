package v1receipt

import (
	"errors"
	"fmt"

	"github.com/TrueOpen/wire/dispatch"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/billingcheck"
)

// Fields is the Task Builder's billing check of one receipt as the chain carries it
// (BatchReceiptEntryV1 tags 3..6, SlowReceiptAttestationV1 tags 2, 4, 10, 11).
type Fields struct {
	Status taskv1.BillingCheckStatusV1  `json:"status"`
	Units  uint64                       `json:"units"`
	Digest []byte                       `json:"digest,omitempty"`
	Class  taskv1.BillingAnomalyClassV1 `json:"class"`
	// Reason and Source are local: why the fields are what they are, and where they came from.
	Reason string `json:"reason,omitempty"`
	Source string `json:"source"`
}

// Field sources.
const (
	// SourceD5 is the D5 billing check outcome (billingcheck.ReceiptFieldsFromOutcome).
	SourceD5 = "d5"
	// SourceFixedUnits is a version-3 diffusion receipt of an image or video order: its quantity is
	// the order's work units, which the chain itself requires (node msg_server_receipt.go), so the
	// Builder that checked the delivered file attests it as is.
	SourceFixedUnits = "fixed_units"
	// SourceFallback is PENDING + RULE_UNCOVERED with the receipt's own quantity: no conclusion was
	// reached in time, or none fits the chain's rules (plan section 0, item 3).
	SourceFallback = "fallback"
)

// Uncovered is the fallback: PENDING + RULE_UNCOVERED, no digest, the receipt's own quantity. A
// reference-panel timeout settles min(receipt, attested), so attesting less would pay an honest
// Worker less (C6 round 3 new 1); nothing is vouched for and nothing is accused.
func Uncovered(receiptUnits uint64, reason string) Fields {
	return Fields{
		Status: taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING,
		Class:  taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED,
		Units:  receiptUnits, Reason: reason, Source: SourceFallback,
	}
}

// FieldsFromOutcome maps the D5 outcome of a receipt onto its fields. found false (no outcome),
// an outcome ReceiptFieldsFromOutcome cannot map, a VERIFIED outcome whose checked number is not
// the receipt's, and a RULE_UNCOVERED outcome all become Uncovered with the receipt's quantity:
// never the slow channel, never a VERIFIED the Builder did not check, never a smaller figure.
func FieldsFromOutcome(o billingcheck.TaskBillingOutcome, found bool, receiptUnits uint64) Fields {
	if !found {
		return Uncovered(receiptUnits, "no_billing_check_outcome")
	}
	if o.BillingStatus == dispatch.BillingCheckStatusVerified && o.AttestedBillingUnits != receiptUnits {
		// Only the number that was checked is vouched for (C6 round 3 new 2).
		return Uncovered(receiptUnits, "receipt_units_differ_from_checked_units")
	}
	out, ok := billingcheck.ReceiptFieldsFromOutcome(o, receiptUnits)
	if !ok {
		return Uncovered(receiptUnits, "outcome_not_mappable")
	}
	f := Fields{Status: out.Status, Units: out.AttestedBillingUnits, Digest: out.AttestedBillingDigest,
		Class: out.AnomalyClass, Reason: out.Reason, Source: SourceD5}
	if f.Class == taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED {
		reason := f.Reason
		if reason == "" {
			reason = "rule_uncovered"
		}
		f = Uncovered(receiptUnits, reason)
		f.Source = SourceD5
	}
	return f
}

// FixedUnits is VERIFIED with the receipt's own quantity (SourceFixedUnits).
func FixedUnits(receiptUnits uint64) Fields {
	return Fields{Status: taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_VERIFIED, Units: receiptUnits,
		Reason: "diffusion_order_work_units", Source: SourceFixedUnits}
}

// OutcomeDefinitive reports whether an outcome settles the fields: a final (audit round 1 #9:
// derived against the finalized token commitment, or an audio scan) VERIFIED or
// SUSPECTED_MISMATCH. Anything else can still be re-derived, so it is taken only when the wait is
// over, and then only as the fallback (FieldsAtTimeout).
func OutcomeDefinitive(o billingcheck.TaskBillingOutcome) bool {
	return o.Final && (o.BillingStatus == dispatch.BillingCheckStatusVerified ||
		(o.BillingStatus == dispatch.BillingCheckStatusPending && o.BillingAnomalyClass == dispatch.BillingAnomalySuspectedMismatch))
}

// FieldsAtTimeout is the fields once the outcome wait is over: a definitive outcome as it is,
// anything else (none, RULE_UNCOVERED, a VERIFIED or SUSPECTED not final yet) the fallback. A
// VERIFIED the Worker's own metadata produced is never put on chain: a later token commitment can
// overturn it, and on chain it would spare the task the 100% audit of a billing-pending one.
func FieldsAtTimeout(o billingcheck.TaskBillingOutcome, found bool, receiptUnits uint64) Fields {
	if found && OutcomeDefinitive(o) {
		return FieldsFromOutcome(o, true, receiptUnits)
	}
	if found && !o.Final && o.BillingStatus == dispatch.BillingCheckStatusVerified {
		return Uncovered(receiptUnits, "billing_check_not_final")
	}
	if found && !o.Final && o.BillingAnomalyClass == dispatch.BillingAnomalySuspectedMismatch {
		return Uncovered(receiptUnits, "billing_check_not_final")
	}
	return FieldsFromOutcome(o, found, receiptUnits)
}

// IsSpeech reports a speech task (TTS, ASR): its receipt counts milliseconds and only the D5 audio
// check can vouch for it.
func IsSpeech(t sharedv1.TaskType) bool {
	return t == sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION || t == sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION
}

// anchorOpeningKind is shared.v1 EVIDENCE_KIND_WORKER_ANCHOR_OPENING.
const anchorOpeningKind = 5

// IsDiffusionReceipt reports a version-3 diffusion receipt: its only evidence commitment is the
// anchor opening (coordinator diffusionReceiptLocked).
func IsDiffusionReceipt(r *taskv1.InferReceiptV3) bool {
	c := r.GetRequiredEvidenceCommitments()
	return len(c) == 1 && uint32(c[0].GetEvidenceKind()) == anchorOpeningKind
}

// ErrInvalidFields is a field set the chain would refuse (and with it the whole batch).
var ErrInvalidFields = errors.New("billing check fields the chain refuses")

// ValidateFields mirrors node x/task/types ValidateV1BillingAttestationFields: the chain refuses
// the whole MsgBatchSubmitInferReceipts (InvalidArgument "entries[i]") when one entry fails it, so
// every entry is checked here first.
func ValidateFields(f Fields, receiptUnits uint64) error {
	zero := func(d []byte) bool {
		for _, b := range d {
			if b != 0 {
				return false
			}
		}
		return true
	}
	switch f.Status {
	case taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_VERIFIED:
		switch {
		case f.Units != receiptUnits:
			return fmt.Errorf("%w: VERIFIED must attest the receipt's own quantity (%d != %d)", ErrInvalidFields, f.Units, receiptUnits)
		case f.Class != taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED:
			return fmt.Errorf("%w: VERIFIED carries no anomaly class", ErrInvalidFields)
		case len(f.Digest) != 0 && !zero(f.Digest):
			return fmt.Errorf("%w: VERIFIED carries no digest", ErrInvalidFields)
		}
		return nil
	case taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING:
		switch f.Class {
		case taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED:
			if len(f.Digest) != 0 && !zero(f.Digest) {
				return fmt.Errorf("%w: RULE_UNCOVERED carries no digest", ErrInvalidFields)
			}
			return nil
		case taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH:
			if len(f.Digest) != 32 || zero(f.Digest) {
				return fmt.Errorf("%w: SUSPECTED_MISMATCH needs a non-zero 32-byte digest", ErrInvalidFields)
			}
			return nil
		default:
			return fmt.Errorf("%w: PENDING needs SUSPECTED_MISMATCH or RULE_UNCOVERED", ErrInvalidFields)
		}
	default:
		return fmt.Errorf("%w: status must be VERIFIED or PENDING", ErrInvalidFields)
	}
}

// entry builds the batch entry of a receipt.
func entry(receipt *taskv1.InferReceiptV3, f Fields, opsForce bool) *taskv1.BatchReceiptEntryV1 {
	return &taskv1.BatchReceiptEntryV1{
		Receipt: receipt, OpsForceAudit: opsForce, BillingStatus: f.Status, AttestedBillingUnits: f.Units,
		AttestedBillingDigest: append([]byte(nil), f.Digest...), BillingAnomalyClass: f.Class,
	}
}

// attestation builds the slow-receipt attestation of a task.
func attestation(taskID []byte, f Fields, opsForce bool) *taskv1.SlowReceiptAttestationV1 {
	return &taskv1.SlowReceiptAttestationV1{
		TaskId: append([]byte(nil), taskID...), BillingStatus: f.Status, OpsForceAudit: opsForce,
		AttestedBillingUnits: f.Units, AttestedBillingDigest: append([]byte(nil), f.Digest...), BillingAnomalyClass: f.Class,
	}
}
