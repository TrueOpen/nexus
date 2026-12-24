package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	authv1beta1 "cosmossdk.io/api/cosmos/auth/v1beta1"
	abciv1beta1 "cosmossdk.io/api/cosmos/base/abci/v1beta1"
	cmtv1beta1 "cosmossdk.io/api/cosmos/base/tendermint/v1beta1"
	secp256k1pb "cosmossdk.io/api/cosmos/crypto/secp256k1"
	txv1beta1 "cosmossdk.io/api/cosmos/tx/v1beta1"
	tmtypes "cosmossdk.io/api/tendermint/types"
	hubv1 "github.com/TrueOpen/nexus/gen/trueopen/hub/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/hub/v1/hubv1connect"
	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/gen/trueopen/task/v1/taskv1connect"
	"github.com/TrueOpen/nexus/internal/builderreg"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/config"
	"github.com/TrueOpen/nexus/internal/coordinator"
	"github.com/TrueOpen/nexus/internal/ingresstls"
	"github.com/TrueOpen/nexus/internal/servicekey"
	"github.com/TrueOpen/nexus/internal/signer"
	"github.com/TrueOpen/nexus/internal/tee"
)

type appTestSNPProvider struct {
	vcekPriv *ecdsa.PrivateKey
	vcekDER  []byte
	roots    *tee.AMDRootChain
	chipID   [64]byte
	tcb      uint64
}

func newAppTestSNPProvider(t *testing.T) *appTestSNPProvider {
	t.Helper()
	now := time.Now().UTC()
	arkPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	askPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	vcekPriv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)

	arkTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ARK-Milan"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
	}
	arkDER, err := x509.CreateCertificate(rand.Reader, arkTpl, arkTpl, &arkPriv.PublicKey, arkPriv)
	if err != nil {
		t.Fatal(err)
	}
	arkCert, _ := x509.ParseCertificate(arkDER)

	askTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "SEV-Milan"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
	}
	askDER, err := x509.CreateCertificate(rand.Reader, askTpl, arkCert, &askPriv.PublicKey, arkPriv)
	if err != nil {
		t.Fatal(err)
	}
	askCert, _ := x509.ParseCertificate(askDER)

	var chipID [64]byte
	chipID[0] = 0x55
	parts := tee.TCBParts{BlSPL: 4, TeeSPL: 0, SnpSPL: 31, UcodeSPL: 225}
	tcbVal, _ := tee.ComposeTCB(parts)
	mustInt := func(v uint8) []byte { b, _ := asn1.Marshal(int(v)); return b }
	prodASN1, _ := asn1.MarshalWithParams("Milan-B0", "ia5")
	vcekTpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "SEV-VCEK"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, SignatureAlgorithm: x509.SHA384WithRSAPSS,
		ExtraExtensions: []pkix.Extension{
			{Id: tee.OIDStructVersion, Value: mustInt(1)},
			{Id: tee.OIDProductName, Value: prodASN1},
			{Id: tee.OIDBlSPL, Value: mustInt(parts.BlSPL)},
			{Id: tee.OIDTeeSPL, Value: mustInt(parts.TeeSPL)},
			{Id: tee.OIDSnpSPL, Value: mustInt(parts.SnpSPL)},
			{Id: tee.OIDUcodeSPL, Value: mustInt(parts.UcodeSPL)},
			{Id: tee.OIDHWID, Value: chipID[:]},
		},
	}
	vcekDER, err := x509.CreateCertificate(rand.Reader, vcekTpl, askCert, &vcekPriv.PublicKey, askPriv)
	if err != nil {
		t.Fatal(err)
	}
	chainPEM := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: askDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: arkDER})...,
	)
	roots, err := tee.ParseCertChainPEM("Milan", chainPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &appTestSNPProvider{vcekPriv: vcekPriv, vcekDER: vcekDER, roots: roots, chipID: chipID, tcb: tcbVal}
}

func (p *appTestSNPProvider) ProviderName() string { return "test-snp" }

func (p *appTestSNPProvider) GetSNPQuote(_ context.Context, reportData [64]byte) (tee.RawSNPQuote, error) {
	var raw [tee.SNPReportSize]byte
	binary.LittleEndian.PutUint32(raw[0x00:0x04], 3)
	binary.LittleEndian.PutUint64(raw[0x08:0x10], uint64(1)<<tee.PolicyReserved1Bit)
	binary.LittleEndian.PutUint32(raw[0x34:0x38], tee.SignAlgoECDSAP384SHA384)
	binary.LittleEndian.PutUint64(raw[0x38:0x40], p.tcb)
	copy(raw[0x50:0x90], reportData[:])
	binary.LittleEndian.PutUint64(raw[0x180:0x188], p.tcb)
	raw[0x188], raw[0x189] = 0x19, 0x01
	copy(raw[0x1A0:0x1E0], p.chipID[:])
	dig := sha512.Sum384(raw[:tee.SNPSignedBodySize])
	rSig, sSig, err := ecdsa.Sign(rand.Reader, p.vcekPriv, dig[:])
	if err != nil {
		return tee.RawSNPQuote{}, err
	}
	_ = tee.EncodeECDSAP384SignatureToSNP(raw[:], rSig, sSig)
	return tee.RawSNPQuote{Report: raw, Provider: p.ProviderName()}, nil
}

type dynamicVRFQuerier struct {
	mu  sync.Mutex
	row chaincli.VrfKey
}

func (d *dynamicVRFQuerier) QueryVrfKey(context.Context, string, string) (chaincli.VrfKey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.row, nil
}

func TestTEEServiceKeyRestartAlignmentAndMultiEpochVRFSync(t *testing.T) {
	operator := mustSigner(t, 0x10)
	retiredKey0 := mustSigner(t, 0x11)
	activeKey1 := mustSigner(t, 0x12)

	prov := newAppTestSNPProvider(t)
	tmpDir := t.TempDir()
	vcekPath := filepath.Join(tmpDir, "vcek.der")
	_ = os.WriteFile(vcekPath, prov.vcekDER, 0o600)
	fakeBin := filepath.Join(tmpDir, "nexus")
	_ = os.WriteFile(fakeBin, []byte("nexus-elf"), 0o755)
	tlsPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tlsSPKI, _ := x509.MarshalPKIXPublicKey(&tlsPriv.PublicKey)
	vrfEpoch1, _, _ := ed25519.GenerateKey(rand.Reader)
	vrfEpoch2, _, _ := ed25519.GenerateKey(rand.Reader)

	cfg := config.Load()
	cfg.Security.Mode = config.SecurityProduction
	cfg.TEE.Enabled = true
	cfg.TEE.AutoGenerateKeys = true
	cfg.TEE.SealFile = filepath.Join(tmpDir, "sealed.bin")
	cfg.TEE.VCEKCertFile = vcekPath
	cfg.TEE.CacheDir = filepath.Join(tmpDir, "cache")
	cfg.Chain.ChainID = wiringChainID
	cfg.Chain.GRPCAddr = "https://rpc.trueopen.example:9090"
	cfg.Ingress.TLS.Enabled = true

	// Initialize teeSvc with local[0] (retiredKey0) and vrfEpoch2 (simulating mismatch before startup sync).
	teeSvc, err := tee.NewService(context.Background(), tee.ServiceDeps{
		Config:         cfg,
		Provider:       prov,
		Collateral:     tee.NewCollateralResolver(cfg.TEE, nil, prov.roots),
		BuilderAddress: operator.Address(),
		TLSPubKeySPKI:  tlsSPKI,
		ServicePubKey:  retiredKey0.PubKeyCompressed(),
		ServiceAddress: retiredKey0.Address(),
		VRFPubKey:      vrfEpoch2,
		ExecutablePath: fakeBin,
	})
	if err != nil {
		t.Fatal(err)
	}
	var teeSvcPtr atomic.Pointer[tee.Service]
	teeSvcPtr.Store(teeSvc)

	chain := &wiringChain{
		Client: chaincli.NewStub(slog.New(slog.DiscardHandler), config.ChainConfig{}),
		keys:   map[string]chaincli.ServiceKeyState{"BUILDER/" + operator.Address(): serviceKeyState("BUILDER", operator.Address(), activeKey1, 2)},
	}
	ring, err := servicekey.NewRing(chain, wiringPrefix, operator.Address(), func(_, current servicekey.Key) {
		if !current.Revoked && current.Signer != nil {
			notifyTEEServiceKeySwitch(slog.New(slog.DiscardHandler), &teeSvcPtr, current.Signer)
		}
	}, retiredKey0, activeKey1)
	if err != nil {
		t.Fatal(err)
	}

	vrfQ := &dynamicVRFQuerier{
		row: chaincli.VrfKey{
			ActivePubKey:     vrfEpoch1,
			ActiveFromEpoch:  1,
			PendingPubKey:    vrfEpoch2,
			PendingFromEpoch: 2,
		},
	}

	svcKeyMod := serviceKeyModule(slog.New(slog.DiscardHandler), ring, &teeSvcPtr)
	vrfSyncMod := teeKeySyncModule(slog.New(slog.DiscardHandler), teeSvc, vrfQ, operator.Address(), [][]byte{vrfEpoch1, vrfEpoch2}, 25*time.Millisecond)

	if err := svcKeyMod.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := vrfSyncMod.start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = vrfSyncMod.stop(context.Background())
		_ = svcKeyMod.stop(context.Background())
	}()

	// 1. Both service_pubkey (activeKey1) and vrf_pubkey (vrfEpoch1 ActivePubKey) must align at startup.
	bundle, _ := teeSvc.StaticBundle()
	if bundle == nil {
		t.Fatal("nil static bundle after startup sync")
	}
	if !strings.EqualFold(bundle.ServicePubKeyHex, hex.EncodeToString(activeKey1.PubKeyCompressed())) {
		t.Fatalf("ServicePubKeyHex = %q, want %x", bundle.ServicePubKeyHex, activeKey1.PubKeyCompressed())
	}
	if !strings.EqualFold(bundle.VRFPubKeyHex, hex.EncodeToString(vrfEpoch1)) {
		t.Fatalf("VRFPubKeyHex in Epoch 1 = %q, want ActivePubKey %x", bundle.VRFPubKeyHex, vrfEpoch1)
	}

	// 2. Simulate Epoch 2 transition promoting PendingPubKey (vrfEpoch2) to ActivePubKey.
	vrfQ.mu.Lock()
	vrfQ.row = chaincli.VrfKey{
		ActivePubKey:    vrfEpoch2,
		ActiveFromEpoch: 2,
	}
	vrfQ.mu.Unlock()

	deadline := time.Now().Add(3 * time.Second)
	for {
		b, _ := teeSvc.StaticBundle()
		if b != nil && strings.EqualFold(b.VRFPubKeyHex, hex.EncodeToString(vrfEpoch2)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("teeSvc did not auto-rotate VRF attestation to Epoch 2 ActivePubKey (%x)", vrfEpoch2)
		}
		time.Sleep(15 * time.Millisecond)
	}
}

type fakeAppV1Node struct {
	hubv1connect.UnimplementedQueryHandler
	taskv1connect.UnimplementedTaskEventServiceHandler

	chainID       string
	builderAddr   string
	servicePubKey []byte
	vrfPubKey     []byte
	descriptor    *hubv1.ServiceDescriptorV1

	mu               sync.Mutex
	queriedAddrs     []string
	broadcastSigners [][]byte
	broadcastTypes   []string
}

func (n *fakeAppV1Node) GetLatestBlock(context.Context, *connect.Request[cmtv1beta1.GetLatestBlockRequest]) (*connect.Response[cmtv1beta1.GetLatestBlockResponse], error) {
	return connect.NewResponse(&cmtv1beta1.GetLatestBlockResponse{
		Block: &tmtypes.Block{Header: &tmtypes.Header{ChainId: n.chainID, Height: 500}},
	}), nil
}

func (n *fakeAppV1Node) GetSyncing(context.Context, *connect.Request[cmtv1beta1.GetSyncingRequest]) (*connect.Response[cmtv1beta1.GetSyncingResponse], error) {
	return connect.NewResponse(&cmtv1beta1.GetSyncingResponse{Syncing: false}), nil
}

func (n *fakeAppV1Node) HubParams(context.Context, *connect.Request[hubv1.QueryHubParamsRequest]) (*connect.Response[hubv1.QueryHubParamsResponse], error) {
	return connect.NewResponse(&hubv1.QueryHubParamsResponse{
		Params: &hubv1.HubParamsV2{
			Service: &hubv1.ServiceParamsV1{MaxServiceMaterialExpiryBlocks: 604800},
			Phase0:  &hubv1.Phase0ParamsV1{BusinessDenom: "uusdc"},
		},
	}), nil
}

func (n *fakeAppV1Node) Params(ctx context.Context, req *connect.Request[hubv1.QueryHubParamsRequest]) (*connect.Response[hubv1.QueryHubParamsResponse], error) {
	return n.HubParams(ctx, req)
}

func (n *fakeAppV1Node) Builder(_ context.Context, req *connect.Request[hubv1.QueryBuilderRequest]) (*connect.Response[hubv1.QueryBuilderResponse], error) {
	if req.Msg.GetBuilderAddress() != n.builderAddr {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("builder not found"))
	}
	return connect.NewResponse(&hubv1.QueryBuilderResponse{Builder: &hubv1.BuilderState{
		BuilderAddress:           n.builderAddr,
		CurrentServiceKeyStatus:  hubv1.ServiceKeyStatus_SERVICE_KEY_STATUS_ACTIVE,
		CurrentDescriptorVersion: 1,
	}}), nil
}

func (n *fakeAppV1Node) BuilderSet(_ context.Context, _ *connect.Request[hubv1.QueryBuilderSetRequest]) (*connect.Response[hubv1.QueryBuilderSetResponse], error) {
	return connect.NewResponse(&hubv1.QueryBuilderSetResponse{Set: &hubv1.BuilderSetViewV1{
		BuilderSetVersion:  1,
		BuilderSetId:       "1",
		BuilderSetHash:     bytes.Repeat([]byte{0x42}, 32),
		ActiveBuilders:     []string{n.builderAddr},
		ActiveBuilderCount: 1,
		EffectiveHeight:    1,
		BodyStatus:         sharedv1.StoredBodyStatus_STORED_BODY_STATUS_ACTIVE,
	}}), nil
}

func (n *fakeAppV1Node) CurrentServiceKey(_ context.Context, req *connect.Request[hubv1.QueryCurrentServiceKeyRequest]) (*connect.Response[hubv1.QueryCurrentServiceKeyResponse], error) {
	if req.Msg.GetOperatorAddress() != n.builderAddr {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("service key not found"))
	}
	svcAddr, err := signer.AddressFromPubKey("trueopen", n.servicePubKey)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&hubv1.QueryCurrentServiceKeyResponse{Binding: &hubv1.CurrentServiceKeyViewV1{
		ParticipantType:           sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER,
		OperatorAddress:           n.builderAddr,
		ServiceAddress:            svcAddr,
		ServicePubkey:             n.servicePubKey,
		ServiceAuthorizationNonce: 1,
		ParticipantStatus: &hubv1.CurrentServiceKeyViewV1_BuilderServiceKeyStatus{
			BuilderServiceKeyStatus: hubv1.ServiceKeyStatus_SERVICE_KEY_STATUS_ACTIVE,
		},
		CurrentDescriptorVersion: 1,
	}}), nil
}

func (n *fakeAppV1Node) ServiceDescriptor(_ context.Context, req *connect.Request[hubv1.QueryServiceDescriptorRequest]) (*connect.Response[hubv1.QueryServiceDescriptorResponse], error) {
	if req.Msg.GetOperatorAddress() != n.builderAddr || n.descriptor == nil {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("descriptor not found"))
	}
	return connect.NewResponse(&hubv1.QueryServiceDescriptorResponse{Descriptor_: &hubv1.ServiceDescriptorState{
		ParticipantType:   sharedv1.ParticipantType_PARTICIPANT_TYPE_BUILDER,
		OperatorAddress:   n.builderAddr,
		DescriptorVersion: 1,
		EndpointCount:     uint32(len(n.descriptor.GetEndpoints())),
		Endpoints:         n.descriptor.GetEndpoints(),
		UpdatedHeight:     1,
	}}), nil
}

func (n *fakeAppV1Node) VrfKey(_ context.Context, req *connect.Request[hubv1.QueryVrfKeyRequest]) (*connect.Response[hubv1.QueryVrfKeyResponse], error) {
	if req.Msg.GetOperatorAddress() != n.builderAddr || len(n.vrfPubKey) == 0 {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("vrf key not found"))
	}
	return connect.NewResponse(&hubv1.QueryVrfKeyResponse{
		ActiveVrfPubkey:       n.vrfPubKey,
		ActiveFromEpoch:       1,
		VrfAuthorizationNonce: 1,
	}), nil
}

func (n *fakeAppV1Node) Account(_ context.Context, req *connect.Request[authv1beta1.QueryAccountRequest]) (*connect.Response[authv1beta1.QueryAccountResponse], error) {
	n.mu.Lock()
	n.queriedAddrs = append(n.queriedAddrs, req.Msg.GetAddress())
	n.mu.Unlock()
	acc, err := anypb.New(&authv1beta1.BaseAccount{Address: req.Msg.GetAddress(), AccountNumber: 11, Sequence: 5})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&authv1beta1.QueryAccountResponse{Account: acc}), nil
}

func (n *fakeAppV1Node) Simulate(context.Context, *connect.Request[txv1beta1.SimulateRequest]) (*connect.Response[txv1beta1.SimulateResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("simulate not implemented"))
}

func (n *fakeAppV1Node) GetTx(context.Context, *connect.Request[txv1beta1.GetTxRequest]) (*connect.Response[txv1beta1.GetTxResponse], error) {
	return nil, connect.NewError(connect.CodeNotFound, errors.New("tx not found"))
}

func (n *fakeAppV1Node) BroadcastTx(_ context.Context, req *connect.Request[txv1beta1.BroadcastTxRequest]) (*connect.Response[txv1beta1.BroadcastTxResponse], error) {
	var raw txv1beta1.TxRaw
	var body txv1beta1.TxBody
	var auth txv1beta1.AuthInfo
	if err := proto.Unmarshal(req.Msg.GetTxBytes(), &raw); err != nil {
		return nil, err
	}
	if err := proto.Unmarshal(raw.GetBodyBytes(), &body); err != nil {
		return nil, err
	}
	if err := proto.Unmarshal(raw.GetAuthInfoBytes(), &auth); err != nil {
		return nil, err
	}
	var pubKeyBytes []byte
	if len(auth.GetSignerInfos()) > 0 && auth.GetSignerInfos()[0].GetPublicKey() != nil {
		var pk secp256k1pb.PubKey
		if err := proto.Unmarshal(auth.GetSignerInfos()[0].GetPublicKey().GetValue(), &pk); err == nil {
			pubKeyBytes = pk.GetKey()
		}
	}
	var typeURL string
	if len(body.GetMessages()) > 0 {
		typeURL = body.GetMessages()[0].GetTypeUrl()
	}
	n.mu.Lock()
	n.broadcastSigners = append(n.broadcastSigners, pubKeyBytes)
	n.broadcastTypes = append(n.broadcastTypes, typeURL)
	n.mu.Unlock()
	return connect.NewResponse(&txv1beta1.BroadcastTxResponse{
		TxResponse: &abciv1beta1.TxResponse{Txhash: "ABCD1234", Code: 0},
	}), nil
}

func (n *fakeAppV1Node) SubscribeRoleEvents(ctx context.Context, _ *connect.Request[taskv1.SubscribeRoleEventsRequest], _ *connect.ServerStream[taskv1.SubscribeRoleEventsResponse]) error {
	<-ctx.Done()
	return nil
}

type fakeAppTaskQuery struct {
	taskv1connect.UnimplementedQueryHandler
}

func (fakeAppTaskQuery) Params(context.Context, *connect.Request[taskv1.QueryTaskParamsRequest]) (*connect.Response[taskv1.QueryTaskParamsResponse], error) {
	return connect.NewResponse(&taskv1.QueryTaskParamsResponse{Params: &taskv1.TaskParamsV1{
		Evidence: &taskv1.EvidenceLimitParamsV1{MaxOutputMmrLeaves: 65536, MinOutputStreamFrameBytes: 256},
		Dispatch: &taskv1.DispatchParamsV1{
			RecordDeadlineBlocks: 20, MaxDispatchEntriesPerRecord: 16, MaxDispatchRecordBytes: 1 << 20, MaxSkips: 2,
			MaxDispatchRosterBytes: 1 << 20, BuilderMaxInflightPerSession: 8, MaxPendingPerSession: 8,
			DispatchCompensationClaimWindowBlocks: 30, DispatchCompensationRebuttalBlocks: 10,
		},
		Weights: &taskv1.CandidateWeightParamsV1{MaxWeightedDrawAttemptsPerSelection: 64},
	}}), nil
}

func startFakeAppV1Chain(t *testing.T, node *fakeAppV1Node) (grpcAddr, cometURL string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/cosmos.auth.v1beta1.Query/Account", connect.NewUnaryHandler("/cosmos.auth.v1beta1.Query/Account", node.Account))
	mux.Handle("/cosmos.tx.v1beta1.Service/GetTx", connect.NewUnaryHandler("/cosmos.tx.v1beta1.Service/GetTx", node.GetTx))
	mux.Handle("/cosmos.tx.v1beta1.Service/Simulate", connect.NewUnaryHandler("/cosmos.tx.v1beta1.Service/Simulate", node.Simulate))
	mux.Handle("/cosmos.tx.v1beta1.Service/BroadcastTx", connect.NewUnaryHandler("/cosmos.tx.v1beta1.Service/BroadcastTx", node.BroadcastTx))
	mux.Handle("/cosmos.base.tendermint.v1beta1.Service/GetLatestBlock", connect.NewUnaryHandler("/cosmos.base.tendermint.v1beta1.Service/GetLatestBlock", node.GetLatestBlock))
	mux.Handle("/cosmos.base.tendermint.v1beta1.Service/GetSyncing", connect.NewUnaryHandler("/cosmos.base.tendermint.v1beta1.Service/GetSyncing", node.GetSyncing))
	hubPath, hubHandler := hubv1connect.NewQueryHandler(node)
	mux.Handle(hubPath, hubHandler)
	taskPath, taskHandler := taskv1connect.NewQueryHandler(fakeAppTaskQuery{})
	mux.Handle(taskPath, taskHandler)
	eventsPath, eventsHandler := taskv1connect.NewTaskEventServiceHandler(node)
	mux.Handle(eventsPath, eventsHandler)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h2c.NewHandler(mux, &http2.Server{})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})

	cometSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/status":
			_, _ = io.WriteString(w, `{"result":{"node_info":{"network":"`+node.chainID+`","other":{"tx_index":"on"}},"sync_info":{"latest_block_height":"500","catching_up":false}}}`)
		default:
			_, _ = io.WriteString(w, `{"result":{}}`)
		}
	}))
	t.Cleanup(cometSrv.Close)

	return ln.Addr().String(), cometSrv.URL
}

func writeKeystoreForSigner(t *testing.T, dir, name string, rawPrivSeed byte, pass string) (signer.Signer, string, string) {
	t.Helper()
	rawPriv := bytes.Repeat([]byte{rawPrivSeed}, 32)
	sg, err := signer.NewFromHex(hex.EncodeToString(rawPriv), "trueopen")
	if err != nil {
		t.Fatal(err)
	}
	armored, err := signer.EncryptKeystoreArmor(rawPriv, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	ksPath := filepath.Join(dir, name+".keystore")
	pwPath := filepath.Join(dir, name+".pass")
	if err := os.WriteFile(ksPath, armored, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pwPath, []byte(pass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return sg, ksPath, pwPath
}

// TestTEEDisabledSharedKeySignsBeforeServiceKeyBindingIsRead: a Builder with one key for both roles
// signs transactions as soon as it starts, as before TEE support; a dedicated service key waits until
// the ring read the chain binding.
func TestTEEDisabledSharedKeySignsBeforeServiceKeyBindingIsRead(t *testing.T) {
	account := mustSigner(t, 0x31)
	chain := &wiringChain{Client: chaincli.NewStub(slog.New(slog.DiscardHandler), config.ChainConfig{})}
	shared, err := servicekey.NewRing(chain, wiringPrefix, account.Address(), nil, account)
	if err != nil {
		t.Fatal(err)
	}
	txSigner := protocolTxSigner(account, shared, true)
	if txSigner.Address() != account.Address() {
		t.Fatalf("shared key signs as %s, want the operator %s", txSigner.Address(), account.Address())
	}
	if _, err := txSigner.SignDigest([32]byte{1}); err != nil {
		t.Fatalf("shared key refused to sign before the ring read the binding: %v", err)
	}

	service := mustSigner(t, 0x32)
	dedicated, err := servicekey.NewRing(chain, wiringPrefix, account.Address(), nil, service)
	if err != nil {
		t.Fatal(err)
	}
	txSigner = protocolTxSigner(account, dedicated, false)
	if txSigner.Address() != service.Address() {
		t.Fatalf("dedicated key signs as %s, want the service address %s", txSigner.Address(), service.Address())
	}
	if _, err := txSigner.SignDigest([32]byte{1}); !errors.Is(err, servicekey.ErrNotRefreshed) {
		t.Fatalf("dedicated key before the ring read the binding: err = %v, want ErrNotRefreshed", err)
	}
}

// TestColdOperatorDualKeyAndSharedKeyV1Wiring runs all three key layouts with tee.enabled=false. The
// shared-key case is the deployment from before TEE support: the operator key signs, and nothing of
// TEE is reachable.
func TestColdOperatorDualKeyAndSharedKeyV1Wiring(t *testing.T) {
	withV1Chain(t, true, nil, true)
	for _, p := range []string{"APP_C4_ADMIN", "APP_C4_UP", "APP_C4_DOWN"} {
		t.Setenv(p+"_ACCESS_KEY", "test-access")
		t.Setenv(p+"_SECRET_KEY", "test-secret")
	}

	for _, name := range []string{"cold-operator", "dual-key", "shared-key"} {
		coldOperatorMode, sharedKeyMode := name == "cold-operator", name == "shared-key"
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			operatorSG, opKS, opPW := writeKeystoreForSigner(t, root, "operator", 0x21, "op-pass-123456")
			serviceSG, svcKS, svcPW := writeKeystoreForSigner(t, root, "service", 0x22, "svc-pass-123456")
			if operatorSG.Address() == serviceSG.Address() {
				t.Fatal("operator and service addresses must be distinct")
			}
			if sharedKeyMode {
				serviceSG, svcKS, svcPW = operatorSG, "", ""
			}

			vrfSeed := bytes.Repeat([]byte{0x33}, ed25519.SeedSize)
			vrfPriv := ed25519.NewKeyFromSeed(vrfSeed)
			vrfPub := vrfPriv.Public().(ed25519.PublicKey)
			vrfArmor, err := signer.EncryptEd25519KeystoreArmor(vrfPriv, []byte("vrf-pass-123456"))
			if err != nil {
				t.Fatal(err)
			}
			vrfKS := filepath.Join(root, "vrf.keystore")
			vrfPW := filepath.Join(root, "vrf.pass")
			_ = os.WriteFile(vrfKS, vrfArmor, 0o600)
			_ = os.WriteFile(vrfPW, []byte("vrf-pass-123456\n"), 0o600)

			dataDir := filepath.Join(root, "data")
			tlsMat, err := ingresstls.LoadOrCreate(config.IngressTLSConfig{
				Enabled: true,
			}, dataDir, []string{"builder.example", "127.0.0.1"})
			if err != nil {
				t.Fatal(err)
			}

			idCfg := config.IdentityConfig{
				Bech32Prefix:                "trueopen",
				PublicEndpoint:              "https://builder.example:8080",
				ServiceKeystoreFile:         svcKS,
				ServiceKeystorePasswordFile: svcPW,
				VRFKeyFiles:                 []string{vrfKS},
				VRFKeyPasswordFile:          vrfPW,
			}
			if coldOperatorMode {
				idCfg.BuilderAddress = operatorSG.Address()
			} else {
				idCfg.KeystoreFile = opKS
				idCfg.KeystorePasswordFile = opPW
			}
			eps, err := builderreg.ServiceEndpoints(idCfg, tlsMat.PubKeyHash)
			if err != nil {
				t.Fatal(err)
			}
			wireEps := make([]*hubv1.ServiceEndpointV1, 0, len(eps))
			for _, ep := range eps {
				wep := &hubv1.ServiceEndpointV1{
					EndpointKind:    ep.Kind,
					Uri:             ep.URI,
					ProtocolVersion: ep.ProtocolVersion,
				}
				if ep.TLSPubKeyHash != "" {
					rawHash, hErr := hex.DecodeString(ep.TLSPubKeyHash)
					if hErr != nil {
						t.Fatal(hErr)
					}
					wep.TlsPubkeyHash = rawHash
				}
				wireEps = append(wireEps, wep)
			}

			node := &fakeAppV1Node{
				chainID:       "trueopen-v1-test",
				builderAddr:   operatorSG.Address(),
				servicePubKey: serviceSG.PubKeyCompressed(),
				vrfPubKey:     vrfPub,
				descriptor:    &hubv1.ServiceDescriptorV1{Endpoints: wireEps},
			}
			grpcAddr, cometURL := startFakeAppV1Chain(t, node)

			cfg := config.Load()
			cfg.DataDir = dataDir
			cfg.Identity = idCfg
			cfg.Chain.ChainID = node.chainID
			cfg.Chain.GRPCAddr = grpcAddr
			cfg.Chain.CometRPC = cometURL
			cfg.Ingress.ListenAddr = "127.0.0.1:0"
			cfg.Ingress.TLS = config.IngressTLSConfig{
				Enabled: true,
			}
			cfg.V1.Events.Enabled = true
			cfg.V1.Receipts.Enabled = true
			cfg.AuditMaterial.Enabled = true
			cfg.AuditMaterial.HeartbeatEnabled = true
			cfg.AuditMaterial.KeyDir = filepath.Join(root, "c4-keys")
			cfg.AuditMaterial.KeyDirAllowNonRAMFS = true
			cfg.AuditMaterial.StoreDir = filepath.Join(root, "c4-store")
			cfg.AuditMaterial.DataCenters = []config.AuditDataCenterConfig{{
				ID:            "dc1",
				Endpoint:      "https://s3.example:9000",
				AdminEnv:      "APP_C4_ADMIN",
				UploaderEnv:   "APP_C4_UP",
				DownloaderEnv: "APP_C4_DOWN",
			}}

			if cfg.TEE.Enabled {
				t.Fatal("tee.enabled must default to false")
			}
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			application, err := New(cfg, log)
			if err != nil {
				t.Fatalf("app.New (%s) failed: %v", name, err)
			}
			if err := application.Start(context.Background()); err != nil {
				t.Fatalf("app.Start (%s) failed: %v", name, err)
			}
			t.Cleanup(func() { _ = application.Stop(context.Background()) })

			// Wait briefly for C4 heartbeat or submit a protocol message directly through a signed submitter
			// wired identically to app.New to verify on-chain transactions carry serviceSG's public key.
			deadline := time.Now().Add(2 * time.Second)
			for {
				node.mu.Lock()
				count := len(node.broadcastSigners)
				node.mu.Unlock()
				if count > 0 || time.Now().After(deadline) {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}

			// Verify every transaction broadcast during startup (e.g. MsgBuilderHeartbeatV1) was signed by
			// serviceSG (hot service key) and never by operatorSG.
			node.mu.Lock()
			signers := append([][]byte(nil), node.broadcastSigners...)
			types := append([]string(nil), node.broadcastTypes...)
			node.mu.Unlock()
			if len(signers) == 0 {
				t.Fatalf("expected at least 1 heartbeat/protocol tx broadcast in %s mode", name)
			}
			for i, pk := range signers {
				if !bytes.Equal(pk, serviceSG.PubKeyCompressed()) {
					t.Fatalf("%s tx[%d] (%s) signed by %x, want hot service pubkey %x", name, i, types[i], pk, serviceSG.PubKeyCompressed())
				}
			}

			if application.TEEService() != nil {
				t.Fatal("a TEE service exists with tee.enabled=false")
			}
			httpClient := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{InsecureSkipVerify: true}, // loopback test server
			}}
			resp, err := httpClient.Get("https://" + application.IngressAddr() + tee.AttestationPath)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("%s returned %d with tee.enabled=false, want 404", tee.AttestationPath, resp.StatusCode)
			}
			if sharedKeyMode {
				return // the account signer is the service key: there is no separate paid account
			}

			// Also verify SweepDeadline behavior on NewSignedSubmitter + SetPaidAccountFallback.
			client := chaincli.New(log, cfg.Chain)
			defer func() { _ = client.Stop(context.Background()) }()
			ring, err := servicekey.NewRing(client, "trueopen", operatorSG.Address(), nil, serviceSG)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ring.Refresh(context.Background()); err != nil {
				t.Fatal(err)
			}
			sub := coordinator.NewSignedSubmitter(log, client, client, ring, ring, cfg.Chain)
			if !coldOperatorMode {
				coordinator.SetPaidAccountFallback(sub, log, client, operatorSG, cfg.Chain)
			}
			_, sweepErr := sub.SubmitSweepDeadline(context.Background(), chaincli.SweepDeadlineTx{
				Submitter:    operatorSG.Address(),
				TaskID:       strings.Repeat("ab", 32),
				DeadlineKind: taskv1.DeadlineKindV1_DEADLINE_KIND_V1_VERIFY_COMMIT,
			})
			if coldOperatorMode {
				if sweepErr == nil || !strings.Contains(sweepErr.Error(), "submitter_address") {
					t.Fatalf("expected cold-operator refusal on paid operator MsgSweepDeadline, got %v", sweepErr)
				}
			} else {
				if sweepErr != nil {
					t.Fatalf("dual-key paid fallback SubmitSweepDeadline failed: %v", sweepErr)
				}
				node.mu.Lock()
				lastSigner := node.broadcastSigners[len(node.broadcastSigners)-1]
				node.mu.Unlock()
				if !bytes.Equal(lastSigner, operatorSG.PubKeyCompressed()) {
					t.Fatalf("dual-key MsgSweepDeadline signed by %x, want paid operator pubkey %x", lastSigner, operatorSG.PubKeyCompressed())
				}
			}
		})
	}
}

type flakyQuoteProvider struct {
	base      *appTestSNPProvider
	failAfter atomic.Int32
	calls     atomic.Int32
}

func (f *flakyQuoteProvider) ProviderName() string { return f.base.ProviderName() }

func (f *flakyQuoteProvider) GetSNPQuote(ctx context.Context, rd [64]byte) (tee.RawSNPQuote, error) {
	n := f.calls.Add(1)
	if limit := f.failAfter.Load(); limit > 0 && n > limit {
		return tee.RawSNPQuote{}, errors.New("simulated transient PSP error")
	}
	return f.base.GetSNPQuote(ctx, rd)
}

func TestAppStartFailureRollbackAndIngressFailureStopTEEService(t *testing.T) {
	baseProv := newAppTestSNPProvider(t)
	flaky := &flakyQuoteProvider{base: baseProv}
	// Initial static quote in NewService (call #1) succeeds; subsequent refreshes fail and trigger
	// tee.Service's background retry goroutine.
	flaky.failAfter.Store(1)

	tmpDir := t.TempDir()
	vcekPath := filepath.Join(tmpDir, "vcek.der")
	_ = os.WriteFile(vcekPath, baseProv.vcekDER, 0o600)
	fakeBin := filepath.Join(tmpDir, "nexus")
	_ = os.WriteFile(fakeBin, []byte("nexus-elf"), 0o755)
	tlsPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tlsSPKI, _ := x509.MarshalPKIXPublicKey(&tlsPriv.PublicKey)
	vrfPub, _, _ := ed25519.GenerateKey(rand.Reader)
	key0 := mustSigner(t, 0x41)
	key1 := mustSigner(t, 0x42)

	cfg := config.Load()
	cfg.Security.Mode = config.SecurityProduction
	cfg.TEE.Enabled = true
	cfg.TEE.AutoGenerateKeys = true
	cfg.TEE.SealFile = filepath.Join(tmpDir, "sealed.bin")
	cfg.TEE.VCEKCertFile = vcekPath
	cfg.TEE.CacheDir = filepath.Join(tmpDir, "cache")
	cfg.Chain.ChainID = wiringChainID
	cfg.Chain.GRPCAddr = "https://rpc.trueopen.example:9090"
	cfg.Ingress.TLS.Enabled = true

	teeSvc, err := tee.NewService(context.Background(), tee.ServiceDeps{
		Config:         cfg,
		Provider:       flaky,
		Collateral:     tee.NewCollateralResolver(cfg.TEE, nil, baseProv.roots),
		BuilderAddress: key0.Address(),
		TLSPubKeySPKI:  tlsSPKI,
		ServicePubKey:  key0.PubKeyCompressed(),
		ServiceAddress: key0.Address(),
		VRFPubKey:      vrfPub,
		ExecutablePath: fakeBin,
	})
	if err != nil {
		t.Fatal(err)
	}

	var teeSvcPtr atomic.Pointer[tee.Service]
	teeSvcPtr.Store(teeSvc)
	chain := &wiringChain{
		Client: chaincli.NewStub(slog.New(slog.DiscardHandler), config.ChainConfig{}),
		keys:   map[string]chaincli.ServiceKeyState{"BUILDER/" + key0.Address(): serviceKeyState("BUILDER", key0.Address(), key1, 2)},
	}
	ring, err := servicekey.NewRing(chain, wiringPrefix, key0.Address(), nil, key0, key1)
	if err != nil {
		t.Fatal(err)
	}

	// Module 0 ("service-key") triggers syncTEEServiceKey -> teeSvc.UpdateServiceKey, which fails on call #2
	// and spawns teeSvc's background retry goroutine. Module 1 ("failing-before-tee-sync") fails Start,
	// before "tee-key-sync" ever starts. App.Start rollback MUST stop teeSvc cleanly.
	a := &App{
		cfg: cfg,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		kv:  newWiringFixture(t).store,
		modules: []module{
			serviceKeyModule(slog.New(slog.DiscardHandler), ring, &teeSvcPtr),
			{
				name:  "failing-before-tee-sync",
				start: func(context.Context) error { return errors.New("boom before tee-key-sync") },
				stop:  func(context.Context) error { return nil },
			},
			teeKeySyncModule(slog.New(slog.DiscardHandler), teeSvc, nil, key0.Address(), [][]byte{vrfPub}, time.Second),
		},
		teeSvc: teeSvc,
	}

	startErr := a.Start(context.Background())
	if startErr == nil || !strings.Contains(startErr.Error(), "failing-before-tee-sync") {
		t.Fatalf("expected failing-before-tee-sync error, got %v", startErr)
	}

	// Once App.Start returns, teeSvc.Stop() has already waited on retryWG: RefreshStaticQuote must report stopped
	// and call count must never advance again.
	if err := teeSvc.RefreshStaticQuote(context.Background()); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("expected teeSvc to be stopped after App.Start rollback, got %v", err)
	}
	afterStopCalls := flaky.calls.Load()
	time.Sleep(50 * time.Millisecond)
	if later := flaky.calls.Load(); later != afterStopCalls {
		t.Fatalf("background retry goroutine leaked after App.Start rollback: calls grew %d -> %d", afterStopCalls, later)
	}
}
