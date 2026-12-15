package sublease

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/TrueOpen/wire/dispatch"
)

const (
	// HeaderSubLeaseCert carries a base64url-encoded JSON SubLeaseCert from :3110 or SDK clients.
	HeaderSubLeaseCert = "X-TrueOpen-SubLease-Cert"
	// HeaderSessionPubKey optionally carries the 33-byte compressed secp256k1 session public key (hex or base64url).
	HeaderSessionPubKey = "X-TrueOpen-Session-Pubkey"
	// HeaderPreDispatchTicket carries the Nexus-signed PreDispatchTicket injected on upstream Worker requests.
	HeaderPreDispatchTicket = "X-TrueOpen-PreDispatch-Ticket"

	// RouteSubLeaseSegment ingests verified 256-token Worker segments into the 2D MST and 2s microbatcher.
	RouteSubLeaseSegment = "/v1/sublease/segment"
	// RouteSubLeaseVoucher co-signs or queries high-water DualSignedCumulativeVouchers.
	RouteSubLeaseVoucher = "/v1/sublease/voucher"
	// RouteSubLeaseVerify is the SubLease verification path (hard-disabled under ADR-0047 Option (a)).
	RouteSubLeaseVerify = "/v1/sublease/verify"
	// DisabledErrorCode is returned with HTTP 503 on all unfinalized ADR-0047 SubLease/Aggregator endpoints.
	DisabledErrorCode = "adr0047_sublease_disabled"

	maxSubLeaseHTTPBodyBytes = 1 << 20 // 1 MiB
)

// Route pairs an http.ServeMux pattern with its handler.
type Route struct {
	Pattern string
	Handler http.Handler
}

// SubLeaseCertWireEnvelope supports both direct Go json.Marshal(dispatch.SubLeaseCert) and
// snake_case / hex-encoded gateway envelopes, optionally embedding session_pubkey.
type SubLeaseCertWireEnvelope struct {
	Cert          dispatch.SubLeaseCert `json:"cert"`
	SessionPubKey string                `json:"session_pubkey,omitempty"`
}

// EncodeSubLeaseCertHeader encodes a SubLeaseCert (and optional 33-byte session pubkey) as base64url JSON
// for X-TrueOpen-SubLease-Cert.
func EncodeSubLeaseCertHeader(cert dispatch.SubLeaseCert, sessionPubCompressed []byte) (string, error) {
	if len(sessionPubCompressed) == 0 {
		raw, err := json.Marshal(cert)
		if err != nil {
			return "", err
		}
		return base64.RawURLEncoding.EncodeToString(raw), nil
	}
	type wireWithPub struct {
		dispatch.SubLeaseCert
		SessionPubKey string `json:"session_pubkey"`
	}
	raw, err := json.Marshal(wireWithPub{
		SubLeaseCert:  cert,
		SessionPubKey: hex.EncodeToString(sessionPubCompressed),
	})
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// EncodePreDispatchTicketHeader encodes a signed PreDispatchTicket as base64url JSON for X-TrueOpen-PreDispatch-Ticket.
func EncodePreDispatchTicketHeader(ticket dispatch.PreDispatchTicket) (string, error) {
	raw, err := json.Marshal(ticket)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DecodePreDispatchTicketHeader decodes a base64url JSON X-TrueOpen-PreDispatch-Ticket header.
func DecodePreDispatchTicketHeader(encoded string) (dispatch.PreDispatchTicket, error) {
	raw, err := decodeFlexibleBase64(encoded)
	if err != nil {
		return dispatch.PreDispatchTicket{}, fmt.Errorf("decode %s: %w", HeaderPreDispatchTicket, err)
	}
	var ticket dispatch.PreDispatchTicket
	if err := json.Unmarshal(raw, &ticket); err != nil {
		return dispatch.PreDispatchTicket{}, fmt.Errorf("unmarshal %s: %w", HeaderPreDispatchTicket, err)
	}
	return ticket, nil
}

// DecodeSubLeaseCertHeader decodes X-TrueOpen-SubLease-Cert (base64url JSON) and extracts the
// SubLeaseCert alongside any embedded or header-supplied 33-byte compressed session public key.
func DecodeSubLeaseCertHeader(certHeader, sessionPubHeader string) (dispatch.SubLeaseCert, []byte, error) {
	raw, err := decodeFlexibleBase64(certHeader)
	if err != nil {
		return dispatch.SubLeaseCert{}, nil, fmt.Errorf("%w: base64url decode: %v", ErrSubLeaseInvalid, err)
	}

	var cert dispatch.SubLeaseCert
	_ = json.Unmarshal(raw, &cert)

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return dispatch.SubLeaseCert{}, nil, fmt.Errorf("%w: json decode: %v", ErrSubLeaseInvalid, err)
	}

	// Support nested {"cert": {...}, "session_pubkey": "..."} envelope as well.
	if nestedRaw, ok := fields["cert"]; ok && cert.ChainID == "" {
		_ = json.Unmarshal(nestedRaw, &cert)
		var nestedMap map[string]json.RawMessage
		if json.Unmarshal(nestedRaw, &nestedMap) == nil {
			for k, v := range nestedMap {
				if _, exists := fields[k]; !exists {
					fields[k] = v
				}
			}
		}
	}

	// Fill snake_case fields when caller serialized snake_case JSON instead of Go struct names.
	if cert.ChainID == "" {
		cert.ChainID = readJSONString(fields, "chain_id")
	}
	if cert.NexusOperator == "" {
		cert.NexusOperator = readJSONString(fields, "nexus_operator", "nexus_operator_address")
	}
	if cert.EpochStart == 0 {
		cert.EpochStart = readJSONUint64(fields, "epoch_start")
	}
	if cert.EpochEnd == 0 {
		cert.EpochEnd = readJSONUint64(fields, "epoch_end")
	}
	if cert.SubLeaseSeq == 0 {
		cert.SubLeaseSeq = readJSONUint64(fields, "sublease_seq", "sub_lease_seq")
	}
	if cert.MaxCapMicro == 0 {
		cert.MaxCapMicro = readJSONUint64(fields, "max_cap_micro")
	}
	var zero32 [32]byte
	if cert.SessionID == zero32 {
		if b, ok := readJSONBytes(fields, "session_id"); ok && len(b) == 32 {
			copy(cert.SessionID[:], b)
		}
	}
	if len(cert.SessionSig) == 0 {
		if b, ok := readJSONBytes(fields, "session_sig", "session_signature"); ok {
			cert.SessionSig = b
		}
	}

	var sessionPub []byte
	if strings.TrimSpace(sessionPubHeader) != "" {
		pub, pErr := decodeHexOrBase64Bytes(sessionPubHeader)
		if pErr != nil {
			return dispatch.SubLeaseCert{}, nil, fmt.Errorf("%w: invalid %s: %v", ErrSubLeaseInvalid, HeaderSessionPubKey, pErr)
		}
		sessionPub = pub
	} else if b, ok := readJSONBytes(fields, "session_pubkey", "SessionPubKey", "session_pub_key"); ok {
		sessionPub = b
	}

	return cert, sessionPub, nil
}

// FinalizeWorkerVoucherSignature attaches a Worker's 64-byte signature to the latest pending
// per-Epoch DualSignedCumulativeVoucher, verifies both Nexus and Worker signatures, and promotes
// it to the Epoch high-water voucher.
func (m *Manager) FinalizeWorkerVoucherSignature(
	certDigest [32]byte,
	workerOperator string,
	epoch uint64,
	voucherSeq uint64,
	workerPubCompressed []byte,
	workerSig []byte,
) (dispatch.DualSignedCumulativeVoucher, error) {
	streamKey := workerEpochStreamKey{
		certDigest:     certDigest,
		workerOperator: strings.TrimSpace(workerOperator),
	}
	m.vouchersMu.Lock()
	wState, ok := m.vouchers[streamKey]
	m.vouchersMu.Unlock()
	if !ok {
		return dispatch.DualSignedCumulativeVoucher{}, ErrTicketNotFound
	}

	wState.mu.Lock()
	defer wState.mu.Unlock()

	ep, ok := wState.epochs[epoch]
	if !ok || ep.pendingVoucher == nil {
		return dispatch.DualSignedCumulativeVoucher{}, ErrTicketNotFound
	}
	candidate := *ep.pendingVoucher
	if voucherSeq != 0 && candidate.VoucherSeq != voucherSeq {
		return dispatch.DualSignedCumulativeVoucher{}, fmt.Errorf("sublease: voucher_seq %d does not match latest epoch seq %d", voucherSeq, candidate.VoucherSeq)
	}
	candidate.WorkerSig = append([]byte(nil), workerSig...)
	if err := candidate.VerifyDual(m.nexusPub, workerPubCompressed); err != nil {
		return dispatch.DualSignedCumulativeVoucher{}, err
	}
	ep.pendingVoucher = &candidate
	hwCopy := candidate
	ep.highVoucher = &hwCopy
	return candidate, nil
}

// ResolveTaskSubLease returns (certDigest, workerOperator, ok) for a known taskID.
func (m *Manager) ResolveTaskSubLease(taskID [32]byte) ([32]byte, string, bool) {
	m.tasksMu.RLock()
	ts, ok := m.tasks[taskID]
	m.tasksMu.RUnlock()
	if !ok {
		return [32]byte{}, "", false
	}
	return ts.certDigest, ts.ticket.WorkerOperator, true
}

// SegmentHTTPRequest is the JSON payload accepted by POST /v1/sublease/segment and POST /v1/sublease/voucher.
type SegmentHTTPRequest struct {
	Epoch         uint64                          `json:"epoch"`
	Segment       dispatch.SubStreamSegmentHeader `json:"segment"`
	WorkerPubKey  []byte                          `json:"worker_pubkey,omitempty"`
	WorkerPubHex  string                          `json:"worker_pubkey_hex,omitempty"`
	SegmentSig    []byte                          `json:"segment_sig,omitempty"`
	SegmentSigHex string                          `json:"segment_sig_hex,omitempty"`
	VoucherSig    []byte                          `json:"voucher_sig,omitempty"`
	VoucherSigHex string                          `json:"voucher_sig_hex,omitempty"`
}

// SegmentHTTPResponse is returned by POST /v1/sublease/segment and POST /v1/sublease/voucher.
type SegmentHTTPResponse struct {
	Voucher          dispatch.DualSignedCumulativeVoucher `json:"voucher"`
	VoucherDigestHex string                               `json:"voucher_digest_hex"`
	MSTProof         []dispatch.MSTProofStep2D            `json:"mst_proof,omitempty"`
	DualSigned       bool                                 `json:"dual_signed"`
}

// VoucherFinalizeHTTPRequest co-signs an already-ingested per-Epoch voucher on POST /v1/sublease/voucher.
type VoucherFinalizeHTTPRequest struct {
	Epoch          uint64                           `json:"epoch"`
	VoucherSeq     uint64                           `json:"voucher_seq,omitempty"`
	CertDigestHex  string                           `json:"cert_digest_hex,omitempty"`
	TaskIDHex      string                           `json:"task_id_hex,omitempty"`
	WorkerOperator string                           `json:"worker_operator,omitempty"`
	WorkerPubKey   []byte                           `json:"worker_pubkey,omitempty"`
	WorkerPubHex   string                           `json:"worker_pubkey_hex,omitempty"`
	WorkerSig      []byte                           `json:"worker_sig,omitempty"`
	WorkerSigHex   string                           `json:"worker_sig_hex,omitempty"`
	Segment        *dispatch.SubStreamSegmentHeader `json:"segment,omitempty"`
	VoucherSig     []byte                           `json:"voucher_sig,omitempty"`
	VoucherSigHex  string                           `json:"voucher_sig_hex,omitempty"`
}

// DisabledHandler unconditionally returns HTTP 503 {"error":"adr0047_sublease_disabled"}
// BEFORE reading or parsing any caller request body or headers.
func DisabledHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"` + DisabledErrorCode + `"}` + "\n"))
	})
}

// DisabledRoutes returns ServeMux patterns hard-disabling all /v1/sublease/* endpoints.
func DisabledRoutes() []Route {
	h := DisabledHandler()
	return []Route{
		{Pattern: "/v1/sublease", Handler: h},
		{Pattern: RouteSubLeaseSegment, Handler: h},
		{Pattern: RouteSubLeaseVoucher, Handler: h},
		{Pattern: RouteSubLeaseVerify, Handler: h},
		{Pattern: "/v1/sublease/{rest...}", Handler: h},
	}
}

// Routes returns the hard-disabled HTTP ServeMux patterns for /v1/sublease/* (ADR-0047 Option (a)).
func (m *Manager) Routes(_ func() uint64) []Route {
	return DisabledRoutes()
}

// Handler returns a standalone *http.ServeMux rejecting all /v1/sublease/* requests with HTTP 503.
func (m *Manager) Handler(defaultEpochFn func() uint64) http.Handler {
	mux := http.NewServeMux()
	for _, rt := range m.Routes(defaultEpochFn) {
		mux.Handle(rt.Pattern, rt.Handler)
	}
	return mux
}

func (m *Manager) handlePostSegment(w http.ResponseWriter, r *http.Request, defaultEpochFn func() uint64) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxSubLeaseHTTPBodyBytes+1))
	_ = r.Body.Close()
	if err != nil || len(body) > maxSubLeaseHTTPBodyBytes {
		writeSubLeaseHTTPError(w, http.StatusBadRequest, "invalid or oversized segment payload")
		return
	}
	var req SegmentHTTPRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeSubLeaseHTTPError(w, http.StatusBadRequest, "invalid segment JSON: "+err.Error())
		return
	}
	epoch := req.Epoch
	if epoch == 0 {
		epoch = defaultEpochFn()
	}
	workerPub, err := coalesceBytes(req.WorkerPubKey, req.WorkerPubHex)
	if err != nil {
		writeSubLeaseHTTPError(w, http.StatusBadRequest, "invalid worker_pubkey: "+err.Error())
		return
	}
	segSig, err := coalesceBytes(req.SegmentSig, req.SegmentSigHex)
	if err != nil {
		writeSubLeaseHTTPError(w, http.StatusBadRequest, "invalid segment_sig: "+err.Error())
		return
	}
	voucherSig, err := coalesceBytes(req.VoucherSig, req.VoucherSigHex)
	if err != nil {
		writeSubLeaseHTTPError(w, http.StatusBadRequest, "invalid voucher_sig: "+err.Error())
		return
	}

	if len(segSig) > 0 {
		if len(workerPub) != 33 {
			writeSubLeaseHTTPError(w, http.StatusBadRequest, "worker_pubkey (33B compressed) required when segment_sig is set")
			return
		}
		sd := req.Segment.Digest()
		if err := dispatch.VerifyDigestSignature(workerPub, sd[:], segSig); err != nil {
			writeSubLeaseHTTPError(w, http.StatusForbidden, "invalid segment signature: "+err.Error())
			return
		}
	}

	var (
		voucher    dispatch.DualSignedCumulativeVoucher
		proof      []dispatch.MSTProofStep2D
		dualSigned bool
	)
	if len(voucherSig) > 0 {
		if len(workerPub) != 33 {
			writeSubLeaseHTTPError(w, http.StatusBadRequest, "worker_pubkey (33B compressed) required when voucher_sig is set")
			return
		}
		voucher, proof, err = m.IngestSegmentAndCoSignVoucher(epoch, req.Segment, workerPub, func([32]byte) ([]byte, error) {
			return voucherSig, nil
		})
		dualSigned = true
	} else {
		voucher, proof, err = m.IngestSegmentAndCoSignVoucher(epoch, req.Segment, nil, nil)
	}
	if err != nil {
		writeSubLeaseHTTPError(w, statusForSubLeaseErr(err), err.Error())
		return
	}
	vd, _ := voucher.Digest()
	writeSubLeaseJSON(w, http.StatusOK, SegmentHTTPResponse{
		Voucher:          voucher,
		VoucherDigestHex: hex.EncodeToString(vd[:]),
		MSTProof:         proof,
		DualSigned:       dualSigned,
	})
}

func (m *Manager) handlePostVoucher(w http.ResponseWriter, r *http.Request, defaultEpochFn func() uint64) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxSubLeaseHTTPBodyBytes+1))
	_ = r.Body.Close()
	if err != nil || len(body) > maxSubLeaseHTTPBodyBytes {
		writeSubLeaseHTTPError(w, http.StatusBadRequest, "invalid or oversized voucher payload")
		return
	}
	var req VoucherFinalizeHTTPRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeSubLeaseHTTPError(w, http.StatusBadRequest, "invalid voucher JSON: "+err.Error())
		return
	}
	epoch := req.Epoch
	if epoch == 0 {
		epoch = defaultEpochFn()
	}
	workerPub, err := coalesceBytes(req.WorkerPubKey, req.WorkerPubHex)
	if err != nil {
		writeSubLeaseHTTPError(w, http.StatusBadRequest, "invalid worker_pubkey: "+err.Error())
		return
	}
	workerSig, err := coalesceBytes(req.WorkerSig, req.WorkerSigHex)
	if err != nil {
		writeSubLeaseHTTPError(w, http.StatusBadRequest, "invalid worker_sig: "+err.Error())
		return
	}
	if len(workerSig) == 0 {
		workerSig, err = coalesceBytes(req.VoucherSig, req.VoucherSigHex)
		if err != nil {
			writeSubLeaseHTTPError(w, http.StatusBadRequest, "invalid voucher_sig: "+err.Error())
			return
		}
	}

	// 1-step segment + voucher co-sign if segment is supplied.
	if req.Segment != nil {
		if len(workerPub) != 33 || len(workerSig) != 64 {
			writeSubLeaseHTTPError(w, http.StatusBadRequest, "worker_pubkey (33B) and worker_sig/voucher_sig (64B) required")
			return
		}
		voucher, proof, err := m.IngestSegmentAndCoSignVoucher(epoch, *req.Segment, workerPub, func([32]byte) ([]byte, error) {
			return workerSig, nil
		})
		if err != nil {
			writeSubLeaseHTTPError(w, statusForSubLeaseErr(err), err.Error())
			return
		}
		vd, _ := voucher.Digest()
		writeSubLeaseJSON(w, http.StatusOK, SegmentHTTPResponse{
			Voucher:          voucher,
			VoucherDigestHex: hex.EncodeToString(vd[:]),
			MSTProof:         proof,
			DualSigned:       true,
		})
		return
	}

	// 2-step finalize Worker signature on pending per-Epoch voucher.
	if len(workerPub) != 33 || len(workerSig) != 64 {
		writeSubLeaseHTTPError(w, http.StatusBadRequest, "worker_pubkey (33B) and worker_sig (64B) required")
		return
	}
	var certDigest [32]byte
	workerOp := strings.TrimSpace(req.WorkerOperator)
	if strings.TrimSpace(req.CertDigestHex) != "" {
		d, decErr := parseHex32(req.CertDigestHex)
		if decErr != nil {
			writeSubLeaseHTTPError(w, http.StatusBadRequest, "invalid cert_digest_hex: "+decErr.Error())
			return
		}
		certDigest = d
	} else if strings.TrimSpace(req.TaskIDHex) != "" {
		tid, decErr := parseHex32(req.TaskIDHex)
		if decErr != nil {
			writeSubLeaseHTTPError(w, http.StatusBadRequest, "invalid task_id_hex: "+decErr.Error())
			return
		}
		cd, wop, ok := m.ResolveTaskSubLease(tid)
		if !ok {
			writeSubLeaseHTTPError(w, http.StatusNotFound, ErrTicketNotFound.Error())
			return
		}
		certDigest = cd
		if workerOp == "" {
			workerOp = wop
		}
	} else {
		writeSubLeaseHTTPError(w, http.StatusBadRequest, "cert_digest_hex or task_id_hex required")
		return
	}

	voucher, err := m.FinalizeWorkerVoucherSignature(certDigest, workerOp, epoch, req.VoucherSeq, workerPub, workerSig)
	if err != nil {
		writeSubLeaseHTTPError(w, statusForSubLeaseErr(err), err.Error())
		return
	}
	vd, _ := voucher.Digest()
	writeSubLeaseJSON(w, http.StatusOK, SegmentHTTPResponse{
		Voucher:          voucher,
		VoucherDigestHex: hex.EncodeToString(vd[:]),
		DualSigned:       true,
	})
}

func (m *Manager) handleGetVoucher(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	epoch, err := strconv.ParseUint(strings.TrimSpace(q.Get("epoch")), 10, 64)
	if err != nil {
		writeSubLeaseHTTPError(w, http.StatusBadRequest, "epoch query param required")
		return
	}
	var certDigest [32]byte
	workerOp := strings.TrimSpace(q.Get("worker"))
	if cdHex := strings.TrimSpace(q.Get("cert_digest")); cdHex != "" {
		d, decErr := parseHex32(cdHex)
		if decErr != nil {
			writeSubLeaseHTTPError(w, http.StatusBadRequest, "invalid cert_digest: "+decErr.Error())
			return
		}
		certDigest = d
	} else if tidHex := strings.TrimSpace(q.Get("task_id")); tidHex != "" {
		tid, decErr := parseHex32(tidHex)
		if decErr != nil {
			writeSubLeaseHTTPError(w, http.StatusBadRequest, "invalid task_id: "+decErr.Error())
			return
		}
		cd, wop, ok := m.ResolveTaskSubLease(tid)
		if !ok {
			writeSubLeaseHTTPError(w, http.StatusNotFound, ErrTicketNotFound.Error())
			return
		}
		certDigest = cd
		if workerOp == "" {
			workerOp = wop
		}
	} else {
		writeSubLeaseHTTPError(w, http.StatusBadRequest, "cert_digest or task_id query param required")
		return
	}

	voucher, ok := m.HighWaterVoucher(certDigest, workerOp, epoch)
	if !ok {
		writeSubLeaseHTTPError(w, http.StatusNotFound, "no high-water voucher for epoch")
		return
	}
	vd, _ := voucher.Digest()
	writeSubLeaseJSON(w, http.StatusOK, SegmentHTTPResponse{
		Voucher:          voucher,
		VoucherDigestHex: hex.EncodeToString(vd[:]),
		DualSigned:       len(voucher.WorkerSig) == 64,
	})
}

func statusForSubLeaseErr(err error) int {
	switch {
	case errors.Is(err, ErrTicketNotFound), errors.Is(err, ErrSubLeaseNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrSubLeaseInvalid),
		errors.Is(err, ErrSubLeaseDraining),
		errors.Is(err, ErrSubLeaseReleased),
		errors.Is(err, ErrSubLeaseEpochOutOfRange),
		errors.Is(err, ErrInsufficientSubLeaseCap),
		errors.Is(err, ErrTicketCapExceeded):
		return http.StatusForbidden
	default:
		return http.StatusBadRequest
	}
}

func writeSubLeaseJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeSubLeaseHTTPError(w http.ResponseWriter, status int, msg string) {
	writeSubLeaseJSON(w, status, map[string]string{"error": msg})
}

func decodeFlexibleBase64(s string) ([]byte, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil, errors.New("empty value")
	}
	for _, enc := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if b, err := enc.DecodeString(trimmed); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not valid base64url/base64")
}

func decodeHexOrBase64Bytes(s string) ([]byte, error) {
	trimmed := strings.TrimSpace(s)
	cleanHex := strings.TrimPrefix(strings.TrimPrefix(trimmed, "0x"), "0X")
	if len(cleanHex)%2 == 0 {
		if b, err := hex.DecodeString(cleanHex); err == nil {
			return b, nil
		}
	}
	return decodeFlexibleBase64(trimmed)
}

func coalesceBytes(raw []byte, hexOrB64 string) ([]byte, error) {
	if len(raw) > 0 {
		return raw, nil
	}
	if strings.TrimSpace(hexOrB64) == "" {
		return nil, nil
	}
	return decodeHexOrBase64Bytes(hexOrB64)
}

func parseHex32(s string) ([32]byte, error) {
	var out [32]byte
	clean := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 32 {
		return out, errors.New("must be 64 hex digits")
	}
	copy(out[:], b)
	return out, nil
}

func readJSONString(m map[string]json.RawMessage, keys ...string) string {
	for _, k := range keys {
		if raw, ok := m[k]; ok {
			var s string
			if json.Unmarshal(raw, &s) == nil && s != "" {
				return s
			}
		}
	}
	return ""
}

func readJSONUint64(m map[string]json.RawMessage, keys ...string) uint64 {
	for _, k := range keys {
		if raw, ok := m[k]; ok {
			var v uint64
			if json.Unmarshal(raw, &v) == nil && v != 0 {
				return v
			}
		}
	}
	return 0
}

func readJSONBytes(m map[string]json.RawMessage, keys ...string) ([]byte, bool) {
	for _, k := range keys {
		raw, ok := m[k]
		if !ok {
			continue
		}
		var str string
		if json.Unmarshal(raw, &str) == nil && strings.TrimSpace(str) != "" {
			if b, err := decodeHexOrBase64Bytes(str); err == nil {
				return b, true
			}
		}
		var slice []byte
		if json.Unmarshal(raw, &slice) == nil && len(slice) > 0 {
			return slice, true
		}
	}
	return nil, false
}
