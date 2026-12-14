package billingcheck

import (
	"github.com/TrueOpen/wire/dispatch"

	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// CheckOutcome is the billing check result in the form the V1 receipt messages carry it:
// BatchReceiptEntryV1 tags 3..6 and SlowReceiptAttestationV1 tags 2, 4, 10, 11 (C6 §2.1). It is
// derived from the D5 TaskBillingOutcome only (ReceiptFieldsFromOutcome); this package keeps no
// second checker.
type CheckOutcome struct {
	Status                taskv1.BillingCheckStatusV1
	AttestedBillingUnits  uint64
	AttestedBillingDigest []byte
	AnomalyClass          taskv1.BillingAnomalyClassV1
	Reason                string
}

// ReceiptFieldsFromOutcome maps a D5 outcome onto the receipt fields under the node's field rules:
// VERIFIED carries the verified units and neither class nor digest; PENDING + SUSPECTED_MISMATCH
// carries the non-zero TRUEOPEN_BILLING_ATTEST_V2 digest; PENDING + RULE_UNCOVERED carries the class
// and no digest. VERIFIED attests the receipt's own generated_token_count (receiptUnits): for
// speech that is the Worker's milliseconds, and the duration the Builder scanned only decided
// whether the receipt is within tolerance (round 2 ruling 4); the chain requires equality. ok is
// false for an outcome that fits none of these, which the caller must leave unattested (slow
// path) rather than invent.
func ReceiptFieldsFromOutcome(o TaskBillingOutcome, receiptUnits uint64) (CheckOutcome, bool) {
	out := CheckOutcome{AttestedBillingUnits: o.AttestedBillingUnits, Reason: o.Reason}
	switch {
	case o.BillingStatus == dispatch.BillingCheckStatusVerified:
		out.Status = taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_VERIFIED
		out.AttestedBillingUnits = receiptUnits
	case o.BillingStatus == dispatch.BillingCheckStatusPending && o.BillingAnomalyClass == dispatch.BillingAnomalySuspectedMismatch:
		if o.AttestedBillingDigest == ([32]byte{}) {
			return CheckOutcome{}, false
		}
		out.Status = taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING
		out.AnomalyClass = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH
		out.AttestedBillingDigest = append([]byte(nil), o.AttestedBillingDigest[:]...)
	case o.BillingStatus == dispatch.BillingCheckStatusPending && o.BillingAnomalyClass == dispatch.BillingAnomalyRuleUncovered:
		out.Status = taskv1.BillingCheckStatusV1_BILLING_CHECK_STATUS_V1_PENDING
		out.AnomalyClass = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED
	default:
		return CheckOutcome{}, false
	}
	return out, true
}

// ApplyToBatchEntry populates C1/C6 billing check fields on a BatchReceiptEntryV1.
func (o CheckOutcome) ApplyToBatchEntry(receipt *taskv1.InferReceiptV3, opsForceAudit bool) *taskv1.BatchReceiptEntryV1 {
	return &taskv1.BatchReceiptEntryV1{
		Receipt:               receipt,
		OpsForceAudit:         opsForceAudit,
		BillingStatus:         o.Status,
		AttestedBillingUnits:  o.AttestedBillingUnits,
		AttestedBillingDigest: append([]byte(nil), o.AttestedBillingDigest...),
		BillingAnomalyClass:   o.AnomalyClass,
	}
}

// ApplyToSlowAttestation populates C1/C6 billing check fields on a SlowReceiptAttestationV1.
func (o CheckOutcome) ApplyToSlowAttestation(taskID []byte, opsForceAudit bool) *taskv1.SlowReceiptAttestationV1 {
	return &taskv1.SlowReceiptAttestationV1{
		TaskId:                append([]byte(nil), taskID...),
		BillingStatus:         o.Status,
		OpsForceAudit:         opsForceAudit,
		AttestedBillingUnits:  o.AttestedBillingUnits,
		AttestedBillingDigest: append([]byte(nil), o.AttestedBillingDigest...),
		BillingAnomalyClass:   o.AnomalyClass,
	}
}

// AnomalySampleFromOutcome is the C6 §3.3 window sample of one D5 outcome: SUSPECTED_MISMATCH
// counts toward the Worker's anomaly numerator, RULE_UNCOVERED and VERIFIED do not.
func AnomalySampleFromOutcome(o TaskBillingOutcome, worker, modelID string, height uint64) OrderBillingSample {
	class := taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_UNSPECIFIED
	if o.BillingStatus == dispatch.BillingCheckStatusPending {
		switch o.BillingAnomalyClass {
		case dispatch.BillingAnomalySuspectedMismatch:
			class = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH
		case dispatch.BillingAnomalyRuleUncovered:
			class = taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_RULE_UNCOVERED
		}
	}
	return OrderBillingSample{TaskID: o.TaskID, Worker: worker, ModelID: modelID, Height: height, AnomalyClass: class}
}
