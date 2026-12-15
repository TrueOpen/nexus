package v1events

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TrueOpen/nexus/internal/kv"
)

// The kill test runs the bus in a child process (this test binary, selected by
// V1EVENTS_CHILD) against a fake chain served by the parent, kills it with
// SIGKILL at arbitrary moments, restarts it on the same Pebble directory and
// finally lets it run to the tip. Every event's handler state is a counter kept
// through the ops the handler returns; at the end every counter must be exactly
// one (nothing lost, nothing applied twice). The handler also appends every
// invocation to a side file with fsync, standing for an external effect, so
// the test can report how many invocations a kill repeated.

const (
	envChild     = "V1EVENTS_CHILD"
	envChildURL  = "V1EVENTS_CHILD_URL"
	envChildDir  = "V1EVENTS_CHILD_DIR"
	envChildExit = "V1EVENTS_CHILD_EXIT_AT"
	nsCount      = kv.NSOps // test-only counters under "v1events-test/<position>"
)

func TestBusChildProcess(t *testing.T) {
	if os.Getenv(envChild) != "1" {
		t.Skip("helper process of TestBusKillRestartNoLossNoDuplicate")
	}
	dir := os.Getenv(envChildDir)
	store, err := kv.NewPebble(filepath.Join(dir, "pebble"), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	side, err := os.OpenFile(filepath.Join(dir, "invocations.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	b, err := New(quietLog(), store, Config{RPCURL: os.Getenv(envChildURL), ChainID: testChainID, PollInterval: 2 * time.Millisecond, MaxBlocksPerPage: 7, FetchConcurrency: 3, InitialLookbackBlocks: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	handler := func(_ context.Context, ev Event) ([]kv.WriteOp, error) {
		if _, err := fmt.Fprintf(side, "%s\n", ev.Position.Key()); err != nil {
			return nil, err
		}
		if err := side.Sync(); err != nil {
			return nil, err
		}
		key := "v1events-test/" + ev.Position.Key()
		var n uint64
		if raw, ok, err := store.GetWithError(nsCount, key); err != nil {
			return nil, err
		} else if ok {
			n = binary.BigEndian.Uint64(raw)
		}
		time.Sleep(8 * time.Millisecond) // keep the run long enough for the parent's kills to land in it
		val := make([]byte, 8)
		binary.BigEndian.PutUint64(val, n+1)
		return []kv.WriteOp{{NS: nsCount, Key: key, Val: val}}, nil
	}
	if err := b.Register("task.v1.EventTaskAuditConcluded", handler); err != nil {
		t.Fatal(err)
	}
	if err := b.Register("task.v1.EventModelEnvDispatchPaused", handler); err != nil {
		t.Fatal(err)
	}
	if err := b.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Record where this start resumed, so the parent can tell its kills landed mid-stream.
	if starts, err := os.OpenFile(filepath.Join(dir, "starts.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
		fmt.Fprintf(starts, "%d\n", b.Stats().CursorHeight)
		_ = starts.Sync()
		_ = starts.Close()
	}
	exitAt, _ := strconv.ParseUint(os.Getenv(envChildExit), 10, 64)
	for {
		if exitAt > 0 && b.Stats().CursorHeight >= exitAt {
			_ = b.Stop(context.Background())
			_ = store.Close()
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestBusKillRestartNoLossNoDuplicate(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns child processes")
	}
	const blocks = 120
	chain := newFakeChain()
	var want []string
	for h := uint64(1); h <= blocks; h++ {
		var b fakeBlock
		for tx := 0; tx < int(h%3); tx++ {
			b.txs = append(b.txs, fakeTx{events: []cometEvent{{Type: "message"}, sdkTypedEvent(t, concluded(byte(h), h*10+uint64(tx)))}})
			want = append(want, Position{Height: h, TxIndex: uint32(tx), EventIndex: 1}.Key())
		}
		if h%4 == 0 {
			b.finalize = []cometEvent{sdkTypedEvent(t, paused(uint32(h)))}
			want = append(want, Position{Height: h, TxIndex: BlockEventsTxIndex, EventIndex: 0}.Key())
		}
		chain.blocks[h] = b
	}
	chain.tip = blocks
	srv := httptest.NewServer(chain)
	defer srv.Close()
	dir := t.TempDir()

	run := func(exitAt uint64) *exec.Cmd {
		cmd := exec.Command(os.Args[0], "-test.run=^TestBusChildProcess$", "-test.count=1")
		cmd.Env = append(os.Environ(), envChild+"=1", envChildURL+"="+srv.URL, envChildDir+"="+dir, envChildExit+"="+strconv.FormatUint(exitAt, 10))
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		return cmd
	}
	startsSeen := func() int {
		raw, _ := os.ReadFile(filepath.Join(dir, "starts.log"))
		return len(strings.Fields(string(raw)))
	}
	kills := 0
	for i, after := range []time.Duration{40, 90, 25, 140, 60, 110, 35} {
		cmd := run(0)
		// Kill only a bus that has started delivering: wait until this child logged its start.
		deadline := time.Now().Add(30 * time.Second)
		for startsSeen() <= i && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(after * time.Millisecond)
		_ = cmd.Process.Signal(syscall.SIGKILL)
		_ = cmd.Wait()
		kills++
	}
	final := run(blocks)
	done := make(chan error, 1)
	go func() { done <- final.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("final child: %v", err)
		}
	case <-time.After(60 * time.Second):
		_ = final.Process.Kill()
		t.Fatal("final child did not reach the tip")
	}

	store, err := kv.NewPebble(filepath.Join(dir, "pebble"), quietLog())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	counts := map[string]uint64{}
	_ = store.Scan(nsCount, func(key string, val []byte) bool {
		counts[strings.TrimPrefix(key, "v1events-test/")] = binary.BigEndian.Uint64(val)
		return true
	})
	if len(counts) != len(want) {
		t.Fatalf("applied %d events, want %d", len(counts), len(want))
	}
	for _, k := range want {
		if counts[k] != 1 {
			t.Fatalf("event %s applied %d times, want exactly 1", k, counts[k])
		}
	}
	// At least two restarts must have resumed strictly inside the chain: the kills hit a bus that
	// was delivering, not one that had not started or had already finished.
	startsRaw, err := os.ReadFile(filepath.Join(dir, "starts.log"))
	if err != nil {
		t.Fatal(err)
	}
	midStream := 0
	for _, line := range strings.Fields(string(startsRaw)) {
		if h, _ := strconv.ParseUint(line, 10, 64); h > 0 && h < blocks {
			midStream++
		}
	}
	t.Logf("resume heights: %s", strings.Join(strings.Fields(string(startsRaw)), ","))
	if midStream < 2 {
		t.Fatalf("only %d restarts resumed mid-stream; the kills did not exercise delivery", midStream)
	}
	f, err := os.Open(filepath.Join(dir, "invocations.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	invocations := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		invocations++
	}
	t.Logf("%d events, %d kills, %d handler invocations (%d repeated by a kill between handler and commit; state applied exactly once)",
		len(want), kills, invocations, invocations-len(want))
	if invocations-len(want) > kills {
		t.Fatalf("%d repeated invocations for %d kills: more than one per kill", invocations-len(want), kills)
	}
}
