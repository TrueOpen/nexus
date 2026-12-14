package v1receipt

import (
	"encoding/json"
	"fmt"
	"strconv"

	"google.golang.org/protobuf/proto"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/kv"
)

// Pebble namespaces of package A (plan: v1receipt/outbox, v1receipt/attest_debt). Keys are the
// task id (64 lowercase hex) unless said otherwise.
const (
	// NSOutbox holds the V1 receipts this Builder holds and the chain has not taken with its billing
	// check yet (receiptRecord).
	NSOutbox kv.Namespace = "v1receipt/outbox"
	// NSAttestDebt holds the V1 tasks whose receipt is on chain without this Builder's billing
	// check (debtRecord): slow-channel receipts and settlements held for a missing check.
	NSAttestDebt kv.Namespace = "v1receipt/attest_debt"
	// NSDone marks the tasks whose receipt or attestation the chain took (value: the height), so a
	// late trigger (a restart, a reconcile, an event) does not send it again. Pruned after
	// doneRetentionBlocks.
	NSDone kv.Namespace = "v1receipt/done"
	// NSPause holds the (model, environment class) dispatch pauses the chain announced; key =
	// model hex|class (PauseSet).
	NSPause kv.Namespace = "v1receipt/pause"
	// NSOpsForce holds the operator forced-audit rules and the period's spending (OpsForce).
	NSOpsForce kv.Namespace = "v1receipt/ops_force"
)

// doneRetentionBlocks is how long a done marker is kept: well past any receipt's lifetime.
const doneRetentionBlocks = 20_000

// receiptRecord is one queued V1 receipt.
type receiptRecord struct {
	TaskID          string            `json:"task_id"`
	SessionID       string            `json:"session_id"`
	Worker          string            `json:"worker"`
	ModelID         string            `json:"model_id,omitempty"`
	TaskType        sharedv1.TaskType `json:"task_type,omitempty"`
	MaxOutputTokens uint64            `json:"max_output_tokens,omitempty"`
	Receipt         []byte            `json:"receipt"`
	Units           uint64            `json:"units"`
	InferDeadline   uint64            `json:"infer_deadline,omitempty"`
	Expiry          uint64            `json:"expiry"`
	Primary         bool              `json:"primary"`
	// NotBefore is the first height the receipt may go out (secondary grace, retry backoff).
	NotBefore uint64 `json:"not_before,omitempty"`
	// OpsForce is decided once, when the fields are.
	OpsForce bool    `json:"ops_force,omitempty"`
	Fields   *Fields `json:"fields,omitempty"`
	// EnqueuedMS is when it was queued (unix ms), the start of the outcome wait and of the
	// Fin-to-chain latency.
	EnqueuedMS int64 `json:"enqueued_ms"`
	// TxHash (hex) is the batch transaction it was last sent in, persisted before the broadcast;
	// TxIndex its entry index there; SentHeight the height then.
	TxHash     string `json:"tx_hash,omitempty"`
	TxIndex    int    `json:"tx_index,omitempty"`
	SentHeight uint64 `json:"sent_height,omitempty"`
	TxFailures int    `json:"tx_failures,omitempty"`
	Rejections int    `json:"rejections,omitempty"`
	// ResultMisses counts batches it was in whose block result could not be found.
	ResultMisses int `json:"result_misses,omitempty"`
	// Isolate sends it alone, after a batch it was in failed as a whole.
	Isolate bool `json:"isolate,omitempty"`
	// Recovered marks a record loaded at startup: the chain is asked before it is sent again, so a
	// crash between broadcast and bookkeeping does not send it twice.
	Recovered bool `json:"-"`
	// Checked records that a recovered or secondary record was compared with the chain.
	Checked bool `json:"-"`

	receipt *taskv1.InferReceiptV3
}

func (r *receiptRecord) proto() (*taskv1.InferReceiptV3, error) {
	if r.receipt != nil {
		return r.receipt, nil
	}
	var p taskv1.InferReceiptV3
	if err := proto.Unmarshal(r.Receipt, &p); err != nil {
		return nil, fmt.Errorf("stored receipt of task %s: %w", r.TaskID, err)
	}
	r.receipt = &p
	return r.receipt, nil
}

// due is the last height the receipt should be on chain by: before the Worker's self-rescue point
// of its infer deadline and before the receipt's own expiry.
func (r *receiptRecord) due(selfRescue uint64) uint64 {
	due := r.Expiry
	if r.InferDeadline != 0 {
		d := uint64(0)
		if r.InferDeadline > selfRescue {
			d = r.InferDeadline - selfRescue
		}
		if due == 0 || d < due {
			due = d
		}
	}
	return due
}

// hardDeadline is the first height at which the chain must refuse the receipt: past its infer
// deadline or past its own expiry (a message executes at the next height).
func (r *receiptRecord) hardDeadline() uint64 {
	d := r.Expiry
	if r.InferDeadline != 0 && (d == 0 || r.InferDeadline < d) {
		d = r.InferDeadline
	}
	if d == 0 {
		return ^uint64(0)
	}
	return d
}

// debtRecord is a V1 task whose receipt is on chain and may lack this Builder's billing check.
type debtRecord struct {
	TaskID    string            `json:"task_id"`
	SessionID string            `json:"session_id,omitempty"`
	Worker    string            `json:"worker,omitempty"`
	ModelID   string            `json:"model_id,omitempty"`
	TaskType  sharedv1.TaskType `json:"task_type,omitempty"`
	Primary   bool              `json:"primary"`
	// Source names the trigger that opened it: "fsm", "event", "outbox".
	Source      string `json:"source"`
	FirstSeen   uint64 `json:"first_seen,omitempty"`
	FirstSeenMS int64  `json:"first_seen_ms"`
	NotBefore   uint64 `json:"not_before,omitempty"`
	// Verified: membership in the task's Task Builder group and its V1 mode were checked (a debt
	// opened from a chain event is checked first).
	Verified bool   `json:"verified,omitempty"`
	Units    uint64 `json:"units,omitempty"`
	OpsForce bool   `json:"ops_force,omitempty"`
	// ForceDecided: OpsForce was decided already (a debt taken over from the outbox), so the
	// operator budget is not spent twice.
	ForceDecided bool    `json:"force_decided,omitempty"`
	Fields       *Fields `json:"fields,omitempty"`
	// FallbackOnly: the chain refused an attestation that carried a check; every later one carries
	// the fallback fields (audit round 2 N1).
	FallbackOnly bool   `json:"fallback_only,omitempty"`
	TxHash       string `json:"tx_hash,omitempty"`
	TxIndex      int    `json:"tx_index,omitempty"`
	SentHeight   uint64 `json:"sent_height,omitempty"`
	TxFailures   int    `json:"tx_failures,omitempty"`
	Rejections   int    `json:"rejections,omitempty"`
	Isolate      bool   `json:"isolate,omitempty"`
	// Alerted* keep each overdue alert to one line.
	AlertedWindow bool `json:"alerted_window,omitempty"`
	AlertedHold   bool `json:"alerted_hold,omitempty"`
	// Misses counts consecutive reads that found no audit record for the task.
	Misses int `json:"misses,omitempty"`
	// ModeMisses counts failed reads of the task's V1 mode.
	ModeMisses int `json:"mode_misses,omitempty"`
	// Status is the chain's billing status at the last read; DueHeight the estimated height by
	// which the check must land (the slow window's end), for ordering the debts by urgency.
	Status    int32  `json:"status,omitempty"`
	DueHeight uint64 `json:"due_height,omitempty"`
}

func putJSON(ns kv.Namespace, key string, v any) (kv.WriteOp, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return kv.WriteOp{}, err
	}
	return kv.WriteOp{NS: ns, Key: key, Val: raw}, nil
}

func del(ns kv.Namespace, key string) kv.WriteOp { return kv.WriteOp{NS: ns, Key: key, Delete: true} }

func doneOp(taskID string, height uint64) kv.WriteOp {
	return kv.WriteOp{NS: NSDone, Key: taskID, Val: []byte(strconv.FormatUint(height, 10))}
}

func loadAll[T any](store kv.Store, ns kv.Namespace) (map[string]*T, error) {
	out := make(map[string]*T)
	var decodeErr error
	err := store.Scan(ns, func(key string, val []byte) bool {
		var v T
		if err := json.Unmarshal(val, &v); err != nil {
			decodeErr = fmt.Errorf("%s/%s: %w", ns, key, err)
			return true
		}
		out[key] = &v
		return true
	})
	if err != nil {
		return nil, err
	}
	return out, decodeErr
}
