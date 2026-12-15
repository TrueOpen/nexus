package chaincli

import "strings"

// V1 protocol fee exemption (product decision 2026-12-15). On a chain that charges fees, the
// chain lets a Task Builder's V1 protocol transactions carry no fee (node app/v1_fee_exemption.go):
// every message must be one of these types, the signer a current service of the BuilderSet in
// force, gas_wanted at most 20,000,000, and the Builder within its per-block allowance of exempt
// transactions. Anything else pays gas × the chain's minimum gas price as before, and a zero-fee
// transaction the chain refuses for its fee is signed again with the fee (the submitter's
// fallback).
var protocolFeeExemptTypeURLs = map[string]bool{
	TypeURLMsgRecordDispatch:                  true,
	TypeURLMsgBatchSubmitInferReceipts:        true,
	TypeURLMsgSubmitInferReceipt:              true,
	TypeURLMsgAttestSlowReceipts:              true,
	"/task.v1.MsgBatchAttestMaterialReceipts": true,
	"/task.v1.MsgBuilderHeartbeat":            true,
	"/task.v1.MsgSetInfraOutage":              true,
	"/task.v1.MsgResolveMaterialDispute":      true,
	TypeURLMsgBatchSubmitVerifyCommit:         true,
	TypeURLMsgBatchSubmitVerifyResult:         true,
	"/task.v1.MsgCommitProbeBatchRoot":        true,
	"/task.v1.MsgRevealProbeTask":             true,
	"/task.v1.MsgDeclareProbeBatch":           true,
	"/task.v1.MsgReportProbeRefusal":          true,
	TypeURLMsgRespondDispatchChallenge:        true,
	TypeURLMsgRebutDispatchCompensation:       true,
}

// ProtocolFeeExemptMaxGas is the chain's gas_wanted bound of an exempt Task Builder transaction.
const ProtocolFeeExemptMaxGas = 20_000_000

// ProtocolFeeExempt reports whether a transaction of this single message type is a Task Builder
// V1 protocol transaction the chain lets carry no fee.
func ProtocolFeeExempt(typeURL string) bool {
	return protocolFeeExemptTypeURLs[typeURL]
}

// InsufficientFee reports whether res is the SDK's insufficient-fee refusal (sdk code 13), which
// is how a node refuses a zero-fee transaction it does not exempt.
func InsufficientFee(res TxResult) bool {
	if res.Code != 13 {
		return false
	}
	return res.Codespace == "sdk" || (res.Codespace == "" && strings.Contains(res.RawLog, "insufficient fee"))
}
