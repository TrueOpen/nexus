package dispatchdraw

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"log/slog"
	"testing"
	"time"
)

// slowDrawer draws from the vector pool on a clock that advances by the next of steps per reading:
// the start, the end of the epoch, VRF and pool steps, and the end of the draw.
func slowDrawer(t *testing.T, steps ...time.Duration) (*Drawer, *bytes.Buffer) {
	t.Helper()
	key := testKey(5)
	keys, err := NewVRFKeys([]ed25519.PrivateKey{key}, registryFor(map[uint64]ed25519.PrivateKey{1: key}))
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewDrawer(vectorChainID, &fakeEpochs{byHeight: map[uint64]Epoch{105: vectorEpoch}}, keys, NewPoolCache(vectorChainID, vectorPoolSource()))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(0, 0)
	d.now = func() time.Time {
		if len(steps) > 0 {
			at, steps = at.Add(steps[0]), steps[1:]
		}
		return at
	}
	var out bytes.Buffer
	d.LogSlowDraws(slog.New(slog.NewJSONHandler(&out, nil)))
	return d, &out
}

func TestSlowDrawIsLoggedWithItsSteps(t *testing.T) {
	ms := time.Millisecond
	d, out := slowDrawer(t, 0, 30*ms, 20*ms, 900*ms, 5*ms)
	if _, err := d.Draw(context.Background(), fill32(0x5a), 7, 105, vectorProfile, 64); err != nil {
		t.Fatal(err)
	}
	var line map[string]any
	if err := json.Unmarshal(out.Bytes(), &line); err != nil {
		t.Fatalf("want one log line, got %q: %v", out, err)
	}
	for k, want := range map[string]any{
		"total_ms": 955.0, "epoch_ms": 30.0, "vrf_key_ms": 20.0, "pool_ms": 900.0, "pool_cached": false,
		"epoch": 1.0, "snapshot_members": 3.0, "pool_members": 3.0,
	} {
		if line[k] != want {
			t.Errorf("%s = %v, want %v", k, line[k], want)
		}
	}
	if line["model_id"] == "" || line["err"] != nil {
		t.Errorf("line = %v", line)
	}
}

func TestSlowFailedDrawIsLoggedWithItsError(t *testing.T) {
	d, out := slowDrawer(t, 0, 3*time.Second)
	if _, err := d.Draw(context.Background(), fill32(0x5a), 7, 999, vectorProfile, 64); err == nil {
		t.Fatal("unknown epoch must fail")
	}
	var line map[string]any
	if err := json.Unmarshal(out.Bytes(), &line); err != nil || line["epoch_ms"] != 3000.0 || line["err"] == nil {
		t.Fatalf("line = %q (%v)", out, err)
	}
}

func TestDrawWithinTheLimitIsNotLogged(t *testing.T) {
	d, out := slowDrawer(t, 0, 50*time.Millisecond, 50*time.Millisecond, 100*time.Millisecond)
	if _, err := d.Draw(context.Background(), fill32(0x5a), 7, 105, vectorProfile, 64); err != nil {
		t.Fatal(err)
	}
	if out.Len() != 0 {
		t.Fatalf("logged %q", out)
	}
}
