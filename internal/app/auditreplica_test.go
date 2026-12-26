package app

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/TrueOpen/nexus/internal/auditmat"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
)

type oneKeyResolver struct{ state chaincli.ServiceKeyState }

func (r oneKeyResolver) QueryCurrentServiceKey(_ context.Context, participantType, operator string) (chaincli.ServiceKeyState, error) {
	if participantType != r.state.ParticipantType || operator != r.state.OperatorAddress {
		return chaincli.ServiceKeyState{}, chaincli.ErrNotFound
	}
	return r.state, nil
}

// The recipient of an audit key is the registered ACTIVE key under the
// request's nonce, and the attestation check, once set, must pass too.
func TestReplicaAuthorizerAdmitsOnlyRegisteredActiveKeys(t *testing.T) {
	ctx := context.Background()
	sg, err := signer.NewFromHex(strings.Repeat("11", 32), "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	op := sg.Address()
	state := chaincli.ServiceKeyState{ParticipantType: servicekey.ParticipantBuilder, OperatorAddress: op, ServiceAddress: op,
		ServicePubKey: hexOf(sg.PubKeyCompressed()), AuthorizationNonce: 4, Status: servicekey.StatusActive}
	a := replicaAuthorizer{keys: oneKeyResolver{state}, prefix: "trueopen"}
	if pub, err := a.RecipientKey(ctx, op, 4); err != nil || string(pub) != string(sg.PubKeyCompressed()) {
		t.Fatalf("registered: %v", err)
	}
	if _, err := a.RecipientKey(ctx, op, 3); err == nil {
		t.Fatal("a stale nonce was admitted")
	}
	if _, err := a.RecipientKey(ctx, "trueopen1someoneelse", 4); err == nil {
		t.Fatal("an unregistered operator was admitted")
	}
	revoked := state
	revoked.Status = servicekey.StatusRevoked
	if _, err := (replicaAuthorizer{keys: oneKeyResolver{revoked}, prefix: "trueopen"}).RecipientKey(ctx, op, 4); err == nil {
		t.Fatal("a revoked key was admitted")
	}
	a.attested = func(context.Context, string, []byte) error { return errors.New("no record") }
	if _, err := a.RecipientKey(ctx, op, 4); err == nil {
		t.Fatal("an operator without an attestation record was admitted")
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	var sb strings.Builder
	for _, c := range b {
		sb.WriteByte(digits[c>>4])
		sb.WriteByte(digits[c&15])
	}
	return sb.String()
}

func TestReplicaDownloadIsBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/ok", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("12345"))
	}))
	defer srv.Close()
	ctx := context.Background()
	open := replicaPeers{download: replicaDownloadClient(pinnedTLSOptions{allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}})}
	if body, err := open.Download(ctx, srv.URL+"/ok", 5); err != nil || string(body) != "12345" {
		t.Fatalf("%q %v", body, err)
	}
	if _, err := open.Download(ctx, srv.URL+"/ok", 4); err == nil {
		t.Fatal("a longer object was accepted")
	}
	if _, err := open.Download(ctx, srv.URL+"/redirect", 5); err == nil {
		t.Fatal("a redirect was followed")
	}
	if _, err := open.Download(ctx, "file:///etc/passwd", 5); err == nil {
		t.Fatal("a file address was accepted")
	}
	closed := replicaPeers{download: replicaDownloadClient(pinnedTLSOptions{})}
	_, err := closed.Download(ctx, srv.URL+"/ok?X-Amz-Signature=secret", 5)
	if err == nil || strings.Contains(err.Error(), "secret") {
		t.Fatalf("a loopback address: %v", err)
	}
}

func TestReplicasDefaultOffAndNeedTheEventBus(t *testing.T) {
	if (config.AuditMaterialConfig{}).ReplicasEnabled {
		t.Fatal("replicas must default to off")
	}
	cfg := config.Config{AuditMaterial: config.AuditMaterialConfig{ReplicasEnabled: true}}
	w := &v1Wiring{cfg: &cfg, log: slog.New(slog.DiscardHandler), material: &c4Material{svc: &auditmat.Service{}}}
	if err := registerV1Material(w); err == nil || !strings.Contains(err.Error(), "v1.events") {
		t.Fatalf("replicas without the event bus: %v", err)
	}
}

// signOnly is a service signer without the capability to open sealed keys.
type signOnly struct{ signer.Signer }

func TestReplicasNeedASignerThatOpensKeys(t *testing.T) {
	sg, err := signer.NewFromHex(strings.Repeat("11", 32), "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	if err := checkAuditKeyOpener(sg); err != nil {
		t.Fatalf("a software key: %v", err)
	}
	if err := checkAuditKeyOpener(signOnly{sg}); !errors.Is(err, signer.ErrNoAuditKeyOpener) {
		t.Fatalf("a sign-only signer: %v", err)
	}
}
