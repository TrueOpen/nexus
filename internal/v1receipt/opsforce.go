package v1receipt

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/cosmos/cosmos-sdk/types/bech32"

	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/kv"
)

// OpsForce is the operator's manual forced audit (plan package A item 9; C5 design): "mark the
// next N receipts of Worker X ops_force_audit", or a named task, within a budget per settlement
// period. A forced audit is paid from the audit pool, so the budget bounds what an operator (or a
// mistake) can spend; a request past it is not forced and is logged.
//
// Requests are JSON files dropped in data_dir/ops/v1_force_audit/ (written by
// `nexus force-audit`), read every request_poll_seconds and removed once applied:
//
//	{"worker": "<operator address>", "count": N}  or  {"task_id": "<64 hex>"}
//
// The flag is plaintext on chain (a residual written into the design): probe entries and real
// entries go in the same batches, never in batches of their own (plan section 3, defence 14).
type OpsForce struct {
	cfg config.V1OpsForceConfig
	dir string
	log *slog.Logger

	mu    sync.Mutex
	state opsForceState
}

type opsForceState struct {
	// Workers: operator -> receipts still to force.
	Workers map[string]uint64 `json:"workers,omitempty"`
	// Tasks: task ids to force, with the height the request was applied at (it lapses after
	// opsTaskTTLBlocks).
	Tasks map[string]uint64 `json:"tasks,omitempty"`
	// Period is the settlement period the spending counts belong to.
	Period uint64 `json:"period"`
	Spent  uint64 `json:"spent"`
	Count  uint64 `json:"count"`
	// Refused counts requests the budget refused this period.
	Refused uint64 `json:"refused"`
}

const opsForceKey = "state"

// OpsForceRequest is one operator request.
type OpsForceRequest struct {
	Worker string `json:"worker,omitempty"`
	Count  uint64 `json:"count,omitempty"`
	TaskID string `json:"task_id,omitempty"`
}

// OpsForceRequestDir is where requests are dropped.
func OpsForceRequestDir(dataDir string) string {
	return filepath.Join(dataDir, "ops", "v1_force_audit")
}

// NewOpsForce returns the operator source; nil when disabled.
func NewOpsForce(cfg config.V1OpsForceConfig, dataDir string, log *slog.Logger) *OpsForce {
	if !cfg.Enabled {
		return nil
	}
	return &OpsForce{cfg: cfg, dir: OpsForceRequestDir(dataDir), log: log,
		state: opsForceState{Workers: map[string]uint64{}, Tasks: map[string]uint64{}}}
}

func (o *OpsForce) load(store kv.Store) error {
	if o == nil {
		return nil
	}
	raw, found, err := store.GetWithError(NSOpsForce, opsForceKey)
	if err != nil || !found {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := json.Unmarshal(raw, &o.state); err != nil {
		return fmt.Errorf("ops force state: %w", err)
	}
	if o.state.Workers == nil {
		o.state.Workers = map[string]uint64{}
	}
	if o.state.Tasks == nil {
		o.state.Tasks = map[string]uint64{}
	}
	return nil
}

func (o *OpsForce) opLocked() (kv.WriteOp, error) { return putJSON(NSOpsForce, opsForceKey, o.state) }

// Take decides, once per receipt, whether the operator forces this task's audit, and spends the
// period's budget when it does. It returns the op that persists the spending (committed with the
// receipt's fields), or ok false.
func (o *OpsForce) Take(taskID, worker string, period uint64) (forced bool, op kv.WriteOp, ok bool) {
	if o == nil {
		return false, kv.WriteOp{}, false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	_, byTask := o.state.Tasks[taskID]
	remaining := o.state.Workers[worker]
	if !byTask && remaining == 0 {
		return false, kv.WriteOp{}, false
	}
	if period != o.state.Period {
		o.state.Period, o.state.Spent, o.state.Count, o.state.Refused = period, 0, 0, 0
	}
	// The budget is this node's, per settlement period (the C5 design's global 200 USDC a period
	// is not enforced across Builders). A budget of 0 refuses every operator forced audit.
	cost := o.cfg.CostPerAudit
	var limit string
	switch {
	case o.cfg.BudgetPerPeriod == 0:
		limit = "budget_per_period is 0 (refuses every operator forced audit)"
	case cost > 0 && (o.cfg.BudgetPerPeriod < cost || o.state.Spent > o.cfg.BudgetPerPeriod-cost):
		limit = "budget_per_period is spent"
	case o.cfg.MaxPerPeriod > 0 && o.state.Count >= o.cfg.MaxPerPeriod:
		limit = "max_per_period is reached"
	}
	if limit != "" {
		o.state.Refused++
		if o.log != nil {
			// The limit that refused it is named (INTEG2 read "budget is spent" for a budget of 0).
			o.log.Warn("operator forced audit refused: "+limit, "task_id", taskID, "worker", worker,
				"period", period, "spent", o.state.Spent, "count", o.state.Count, "budget", o.cfg.BudgetPerPeriod,
				"cost_per_audit", cost, "max_per_period", o.cfg.MaxPerPeriod)
		}
		op, err := o.opLocked()
		return false, op, err == nil
	}
	if byTask {
		delete(o.state.Tasks, taskID)
	} else {
		if remaining <= 1 {
			delete(o.state.Workers, worker)
		} else {
			o.state.Workers[worker] = remaining - 1
		}
	}
	o.state.Spent += cost
	o.state.Count++
	op, err := o.opLocked()
	return true, op, err == nil
}

// Request bounds (audit round 1 #12).
const (
	// MaxOpsForceCount caps one request's count, and a Worker's outstanding total.
	MaxOpsForceCount = 1000
	// opsTaskTTLBlocks: a forced task whose receipt never came lapses after this many blocks.
	opsTaskTTLBlocks = 20_000
)

// ValidateOpsForceRequest checks a request: a bech32 Worker address with a count in
// [1, MaxOpsForceCount], or a 32-byte task id.
func ValidateOpsForceRequest(req OpsForceRequest) error {
	switch {
	case req.TaskID != "" && req.Worker == "":
		_, err := taskIDBytes(strings.ToLower(strings.TrimPrefix(req.TaskID, "0x")))
		return err
	case req.Worker != "" && req.TaskID == "":
		if _, _, err := bech32.DecodeAndConvert(req.Worker); err != nil {
			return fmt.Errorf("worker %q is not a bech32 address: %w", req.Worker, err)
		}
		if req.Count == 0 || req.Count > MaxOpsForceCount {
			return fmt.Errorf("count must be in [1, %d]", MaxOpsForceCount)
		}
		return nil
	default:
		return errors.New("a request names a worker with a count, or a task_id")
	}
}

// Add applies one request at height h and returns the op that persists it.
func (o *OpsForce) Add(req OpsForceRequest, h uint64) (kv.WriteOp, error) {
	if o == nil {
		return kv.WriteOp{}, errors.New("v1.ops_force is not enabled")
	}
	if err := ValidateOpsForceRequest(req); err != nil {
		return kv.WriteOp{}, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if req.TaskID != "" {
		o.state.Tasks[strings.ToLower(strings.TrimPrefix(req.TaskID, "0x"))] = h
	} else {
		o.state.Workers[req.Worker] = min(o.state.Workers[req.Worker]+req.Count, MaxOpsForceCount)
	}
	return o.opLocked()
}

// expireLocked drops the task requests older than opsTaskTTLBlocks. Caller holds o.mu.
func (o *OpsForce) expireLocked(h uint64) {
	for id, at := range o.state.Tasks {
		if at+opsTaskTTLBlocks < h {
			delete(o.state.Tasks, id)
		}
	}
}

// readRequests applies the request files in the directory, oldest name first, and removes each
// once its state is stored.
func (o *OpsForce) readRequests(store kv.Store, h uint64) {
	if o == nil {
		return
	}
	o.mu.Lock()
	before := len(o.state.Tasks)
	o.expireLocked(h)
	if len(o.state.Tasks) != before {
		if op, err := o.opLocked(); err == nil {
			_ = store.WriteBatch(op)
		}
	}
	o.mu.Unlock()
	entries, err := os.ReadDir(o.dir)
	if err != nil {
		return
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		path := filepath.Join(o.dir, name)
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var req OpsForceRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			o.log.Warn("operator forced audit request ignored: not JSON", "file", path, "err", err)
			_ = os.Rename(path, path+".bad")
			continue
		}
		op, err := o.Add(req, h)
		if err != nil {
			o.log.Warn("operator forced audit request ignored", "file", path, "err", err)
			_ = os.Rename(path, path+".bad")
			continue
		}
		if err := store.WriteBatch(op); err != nil {
			o.log.Warn("operator forced audit request not stored; retried", "file", path, "err", err)
			return
		}
		_ = os.Remove(path)
		o.log.Info("operator forced audit request applied", "worker", req.Worker, "count", req.Count, "task_id", req.TaskID)
	}
}

// WriteOpsForceRequest drops a request file for the running daemon.
func WriteOpsForceRequest(dataDir string, req OpsForceRequest, name string) (string, error) {
	dir := OpsForceRequestDir(dataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, name+".json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return "", err
	}
	return path, os.Rename(tmp, path)
}
