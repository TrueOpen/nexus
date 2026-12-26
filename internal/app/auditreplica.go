package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"connectrpc.com/connect"

	nexusv1 "github.com/TrueOpen/nexus/gen/trueopen/nexus/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/nexus/v1/nexusv1connect"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/auditmat"
	"github.com/TrueOpen/nexus/internal/buildersync"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/ingress"
	"github.com/TrueOpen/nexus/internal/kv"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/v1events"
	"github.com/TrueOpen/nexus/internal/v1material"
)

// registerAuditReplicas wires the copies of the locked audit material
// (auditmat/replica.go). Off unless audit_material.replicas_enabled.
func registerAuditReplicas(w *v1Wiring) error {
	if !w.cfg.AuditMaterial.ReplicasEnabled {
		return nil
	}
	if w.ring == nil {
		return errors.New("audit_material.replicas_enabled needs the Builder service key")
	}
	allowed, err := w.cfg.AuditMaterial.KeyServicePrefixes()
	if err != nil {
		return err
	}
	authority, err := w.cfg.BuilderAuthority()
	if err != nil {
		return err
	}
	var hub buildersync.DescriptorChain = w.taskChain
	if authority.Mode == config.AuthorityHub {
		hub = chaincli.New(w.log, authority.Chain)
	}
	svc := w.material.svc
	if err := svc.EnableReplicas(auditmat.ReplicaConfig{
		Peers:      replicaPeers{chain: hub, download: replicaDownloadClient(pinnedTLSOptions{allowed: allowed})},
		Authorizer: replicaAuthorizer{keys: w.keys, prefix: w.cfg.Identity.Bech32Prefix},
	}); err != nil {
		return err
	}
	if err := w.events.Register(v1material.EventMaterialLocked, func(_ context.Context, ev v1events.Event) ([]kv.WriteOp, error) {
		if m, ok := ev.Msg.(*taskv1.EventV1MaterialLocked); ok {
			return nil, svc.WantReplica(m.GetTaskId())
		}
		return nil, nil
	}); err != nil {
		return err
	}
	path, handler := nexusv1connect.NewAuditReplicaServiceHandler(svc, connect.WithReadMaxBytes(c4MaterialReadMaxBytes))
	w.ingressOpts = append(w.ingressOpts, ingress.WithRoute(path, http.MaxBytesHandler(handler, 2*c4MaterialReadMaxBytes)))
	loop := c4LoopModule("audit-material-replicas", func(ctx context.Context) { svc.RunReplicas(ctx, w.material.chain.lifecycleCap) })
	w.modules = append(w.modules, module{name: loop.name, stop: loop.stop, start: func(ctx context.Context) error {
		if err := requireAuditKeyOpener(ctx, w.ring); err != nil {
			return err
		}
		return loop.start(ctx)
	}})
	w.log.Info("audit material replicas enabled: this Task Builder copies the locked material of the tasks it is selected for")
	return nil
}

// requireAuditKeyOpener fails the start when the current service key can sign
// but not open sealed audit keys (signer.AuditKeyOpener), instead of leaving
// every copy to fail later. A key that cannot act now (not read yet, revoked)
// is not judged here.
func requireAuditKeyOpener(ctx context.Context, ring *servicekey.Ring) error {
	view, err := ring.Refresh(ctx)
	if err != nil {
		return nil
	}
	return checkAuditKeyOpener(view.Current.Signer)
}

func checkAuditKeyOpener(s signer.Signer) error {
	if _, ok := s.(signer.AuditKeyOpener); !ok {
		return fmt.Errorf("audit_material.replicas_enabled: %w", signer.ErrNoAuditKeyOpener)
	}
	return nil
}

// replicaAuthorizer admits an audit key's recipient: the operator's service
// key the chain holds current and ACTIVE under the request's nonce. An
// operator the chain does not register is refused.
//
// attested is the place of the attestation check: once Task Builders publish a
// TEE attestation record, it must refuse an operator without a valid record
// for exactly this service public key. Nil (no such record exists yet) leaves
// the registration checks alone in force.
type replicaAuthorizer struct {
	keys     servicekey.Resolver
	prefix   string
	attested func(ctx context.Context, operator string, servicePubKey []byte) error
}

func (a replicaAuthorizer) RecipientKey(ctx context.Context, operator string, nonce uint64) ([]byte, error) {
	pub, state, err := servicekey.Current(ctx, a.keys, a.prefix, servicekey.ParticipantBuilder, operator)
	if err != nil {
		return nil, err
	}
	if nonce == 0 || state.AuthorizationNonce != nonce {
		return nil, fmt.Errorf("request nonce %d is not the current %d", nonce, state.AuthorizationNonce)
	}
	if a.attested != nil {
		if err := a.attested(ctx, operator, pub); err != nil {
			return nil, fmt.Errorf("no valid attestation: %w", err)
		}
	}
	return pub, nil
}

// replicaPeers calls the other Task Builders at the ingress their on-chain
// service descriptor names, pinned to its TLS key hash.
type replicaPeers struct {
	chain    buildersync.DescriptorChain
	download *http.Client
}

const replicaRPCTimeout = 15 * time.Second

func (p replicaPeers) FetchAuditReplica(ctx context.Context, source string, req *nexusv1.AuditReplicaRequestV1) (*nexusv1.AuditReplicaResponseV1, error) {
	ctx, cancel := context.WithTimeout(ctx, replicaRPCTimeout)
	defer cancel()
	client, baseURL, err := buildersync.DialBuilder(ctx, p.chain, source)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	resp, err := nexusv1connect.NewAuditReplicaServiceClient(client, baseURL, connect.WithReadMaxBytes(c4MaterialReadMaxBytes)).
		FetchAuditReplica(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return resp.Msg, nil
}

// Download reads a presigned envelope. The address comes from another Task
// Builder: only http(s) to public addresses and the configured private
// networks, no redirects, never more than size bytes.
func (p replicaPeers) Download(ctx context.Context, raw string, size uint64) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return nil, errors.New("the download address is not an http(s) URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return nil, errors.New("the download address is not usable")
	}
	resp, err := p.download.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL carries the presigned signature
		}
		return nil, fmt.Errorf("download from %s: %w", u.Host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download from %s: HTTP %d", u.Host, resp.StatusCode)
	}
	if resp.ContentLength >= 0 && uint64(resp.ContentLength) != size {
		return nil, fmt.Errorf("download from %s: %d bytes, want %d", u.Host, resp.ContentLength, size)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(size)+1))
	if err != nil {
		return nil, fmt.Errorf("download from %s: %w", u.Host, err)
	}
	if uint64(len(body)) != size {
		return nil, fmt.Errorf("download from %s: %d bytes, want %d", u.Host, len(body), size)
	}
	return body, nil
}

// replicaDownloadClient dials like the audit key fetch (public addresses and
// the allowed private networks only, no redirects) with ordinary certificate
// verification. The caller's context bounds a download.
func replicaDownloadClient(opts pinnedTLSOptions) *http.Client {
	client := pinnedTLSClient(nil, opts)
	client.Timeout = 0
	transport := client.Transport.(*http.Transport)
	transport.TLSClientConfig = nil
	transport.ResponseHeaderTimeout = 30 * time.Second
	return client
}
