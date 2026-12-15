package billingcheck

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/nexus/internal/attempt"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/hash32text"
	"github.com/TrueOpen/nexus/internal/servicekey"
)

// envXRepoAddrFile switches TestCrossRepoHarnessServe on: it serves this package's real
// WorkerMetaHandler (and UsageHandler) and writes its base URL to the file, for Cortex's
// TestD5CrossRepoWorkerMetaAgainstRealNexus to call with its real client. Run both with
// scripts/d5_xrepo_billing_check.sh.
const envXRepoAddrFile = "NEXUS_D5_XREPO_ADDR_FILE"

// xrepoSetup is test scaffolding standing in for what a Builder learns from dispatch, the chain and
// the output stream: it is not the format under test. Hash fields may be sent in any hex form.
type xrepoSetup struct {
	SessionID      string `json:"session_id"`
	TaskID         string `json:"task_id"`
	TaskHash       string `json:"task_hash"`
	TicketHash     string `json:"ticket_hash"`
	WorkerOperator string `json:"worker_operator"`
	ServicePubKey  string `json:"service_pubkey"`
	ServiceAddress string `json:"service_address"`
	Nonce          uint64 `json:"service_authorization_nonce"`
	OutputB64      string `json:"output_b64"`
	FirstTokenID   uint32 `json:"first_token_id"`
	TokenCount     uint32 `json:"token_count"`
}

func looseHash(v string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(v), "0x"))
}

type xrepoHarness struct {
	mu       sync.Mutex
	attempts map[string]attempt.Attempt
	keys     map[string]chaincli.ServiceKeyState
}

func (h *xrepoHarness) Current(taskID string) (attempt.Attempt, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	a, ok := h.attempts[taskID]
	return a, ok
}

func (h *xrepoHarness) QueryCurrentServiceKey(_ context.Context, participantType, operator string) (chaincli.ServiceKeyState, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	st, ok := h.keys[participantType+"|"+operator]
	if !ok {
		return chaincli.ServiceKeyState{}, chaincli.ErrNotFound
	}
	return st, nil
}

func TestCrossRepoHarnessServe(t *testing.T) {
	addrFile := strings.TrimSpace(os.Getenv(envXRepoAddrFile))
	if addrFile == "" {
		t.Skipf("set %s (scripts/d5_xrepo_billing_check.sh) to serve the cross-repo harness", envXRepoAddrFile)
	}
	h := &xrepoHarness{attempts: map[string]attempt.Attempt{}, keys: map[string]chaincli.ServiceKeyState{}}
	const modelID = "xrepo"
	svc := New(config.BillingCheckConfig{Enabled: true, Workers: 2}, Deps{
		ChainID:       os.Getenv("NEXUS_D5_XREPO_CHAIN_ID"),
		AddressPrefix: "trueopen",
		Attempts:      h,
		ServiceKeys:   h,
		TaskMeta: func(string, string) (TaskMetaInfo, bool) {
			return TaskMetaInfo{ModelID: modelID, ProfileVersion: 1}, true
		},
	})
	if err := svc.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = svc.Stop(context.Background()) }()

	mux := http.NewServeMux()
	// The handlers under test, mounted on the paths the ingress mounts them on.
	mux.Handle("POST /v1/billing/worker-meta/{session_id}/{task_id}", svc.WorkerMetaHandler())
	mux.Handle("GET /v1/billing/usage/{session_id}/{task_id}", svc.UsageHandler())
	// Scaffolding.
	mux.HandleFunc("POST /xrepo/setup", func(w http.ResponseWriter, r *http.Request) {
		var in xrepoSetup
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		output, err := base64.StdEncoding.DecodeString(in.OutputB64)
		if err != nil || (in.TokenCount == 0) != (len(output) == 0) {
			http.Error(w, "bad output", http.StatusBadRequest)
			return
		}
		ticket, err := hex.DecodeString(looseHash(in.TicketHash))
		if err != nil || len(ticket) != 32 {
			http.Error(w, "bad ticket", http.StatusBadRequest)
			return
		}
		s, tk := looseHash(in.SessionID), looseHash(in.TaskID)
		h.mu.Lock()
		a := attempt.Attempt{SessionID: s, TaskID: tk, TaskHash: looseHash(in.TaskHash), Worker: in.WorkerOperator, Status: attempt.Pending}
		copy(a.TicketHash[:], ticket)
		h.attempts[tk] = a
		h.keys[servicekey.ParticipantCortex+"|"+in.WorkerOperator] = chaincli.ServiceKeyState{
			ParticipantType: servicekey.ParticipantCortex, OperatorAddress: in.WorkerOperator,
			ServiceAddress: in.ServiceAddress, ServicePubKey: looseHash(in.ServicePubKey),
			AuthorizationNonce: in.Nonce, Status: servicekey.StatusActive,
		}
		h.mu.Unlock()
		if len(output) == 0 {
			// A media order: only the attempt and the Worker's key are scaffolding here.
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// A tokenizer for the Worker's fake engine: token FirstTokenID+i emits the i-th of TokenCount
		// equal slices of the committed output.
		vocab := make([][]byte, int(in.FirstTokenID+in.TokenCount))
		per := (len(output) + int(in.TokenCount) - 1) / int(in.TokenCount)
		for i := 0; i < int(in.TokenCount); i++ {
			lo, hi := i*per, (i+1)*per
			if lo > len(output) {
				lo = len(output)
			}
			if hi > len(output) {
				hi = len(output)
			}
			vocab[int(in.FirstTokenID)+i] = output[lo:hi]
		}
		svc.RegisterTemplateSpec(modelID, 1, dispatch.BillingTemplateSpecV1{VocabRawBytes: vocab})
		svc.ObserveOrderInput(s, tk, 256)
		cut := len(output) / 3
		svc.ObserveOutputChunk(s, tk, 0, output[:cut])
		svc.ObserveOutputChunk(s, tk, 1, output[cut:])
		svc.ObserveOutputFin(s, tk)
		w.WriteHeader(http.StatusNoContent)
	})
	// The delivered audio file, as the Builder receives it from the Worker's upload; the duration
	// the Worker reported comes from its real billing metadata, posted before this.
	mux.HandleFunc("POST /xrepo/audio/{session_id}/{task_id}", func(w http.ResponseWriter, r *http.Request) {
		s, okS := hash32text.ToInternal(r.PathValue("session_id"))
		tk, okT := hash32text.ToInternal(r.PathValue("task_id"))
		body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
		if !okS || !okT || err != nil || len(body) == 0 {
			http.Error(w, "bad audio", http.StatusBadRequest)
			return
		}
		svc.ObserveAudioBilling(AudioVerifyJob{SessionID: s, TaskID: tk, InlineBytes: body})
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /xrepo/outcome/{session_id}/{task_id}", func(w http.ResponseWriter, r *http.Request) {
		s, okS := hash32text.ToInternal(r.PathValue("session_id"))
		tk, okT := hash32text.ToInternal(r.PathValue("task_id"))
		if !okS || !okT {
			http.Error(w, "outcome lookup takes 0x+64 lowercase hex", http.StatusBadRequest)
			return
		}
		rec, ok := svc.Attestation(s, tk)
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rec)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	if err := os.WriteFile(addrFile+".tmp", []byte(srv.URL), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(addrFile+".tmp", addrFile); err != nil {
		t.Fatal(err)
	}
	t.Logf("cross-repo harness serving at %s", srv.URL)
	deadline := time.Now().Add(10 * time.Minute)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(addrFile + ".done"); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("cross-repo harness timed out waiting for the Cortex side")
}
