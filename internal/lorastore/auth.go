package lorastore

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/TrueOpen/wire/dispatch"
)

// A GET of a stored file is authorized by a request signed with the caller's Cortex service key:
// the task-data request authentication of a CORTEX_SERVICE caller (the same signing digest), with
// rpc_method RPCMethodGetLoraFile and a body digest that binds the file, the profile the caller
// serves and this Builder. The authorizer checks the signature and the service key against the
// chain, and that the caller declared support (as Worker or Auditor) for that profile's model and
// that the file was checked against the profile's registration.
const (
	// RequestAuthHeader carries the signed request as base64url (no padding) of RequestAuthJSON.
	RequestAuthHeader = "X-Trueopen-Request-Auth"
	// ModelIDHeader and ProfileVersionHeader name the profile the caller fetches the file for.
	ModelIDHeader        = "X-Lora-Model-Id"
	ProfileVersionHeader = "X-Lora-Profile-Version"
	// TaskIDHeader and SessionIDHeader optionally pin a download request to a specific active task.
	TaskIDHeader    = "X-Trueopen-Task-Id"
	SessionIDHeader = "X-Trueopen-Session-Id"
	// RPCMethodGetLoraFile is the rpc_method a LoRA download request signs.
	RPCMethodGetLoraFile = "/nexus.v1.LoraStore/GetLoraFile"
	// RPCMethodGetLoraMeta is the rpc_method a LoRA meta request signs.
	RPCMethodGetLoraMeta = "/nexus.v1.LoraStore/GetLoraMeta"
	// RPCMethodGetVoiceFile is the rpc_method a private biometric cas/voice download signs.
	RPCMethodGetVoiceFile = "/nexus.v1.LoraStore/GetVoiceFile"
	// RPCMethodGetVoiceMeta is the rpc_method a private biometric cas/voice meta read signs.
	RPCMethodGetVoiceMeta = "/nexus.v1.LoraStore/GetVoiceMeta"
	// RPCMethodGetAudioInFile is the rpc_method a private cas/audio-in download signs.
	RPCMethodGetAudioInFile = "/nexus.v1.LoraStore/GetAudioInFile"
	// RPCMethodGetAudioInMeta is the rpc_method a private cas/audio-in meta read signs.
	RPCMethodGetAudioInMeta = "/nexus.v1.LoraStore/GetAudioInMeta"

	// HeaderCASChainID carries the chain_id bound by TRUEOPEN_CAS_AUTH_V2 download requests.
	HeaderCASChainID = "X-TrueOpen-Cas-Chain-Id"

	// MaxCASAuthClockSkew bounds timestamp replay for TRUEOPEN_CAS_AUTH_V1 and V2 headers (5m = 300s, NX-S5).
	MaxCASAuthClockSkew = time.Duration(dispatch.DefaultCASAuthMaxSkewSec) * time.Second
)

// RequestAuthJSON is the signed request a download carries.
type RequestAuthJSON struct {
	SchemaVersion             uint32 `json:"schema_version"`
	ChainID                   string `json:"chain_id"`
	BuilderOperatorAddress    string `json:"builder_operator_address"`
	RPCMethod                 string `json:"rpc_method"`
	BodyDigest                string `json:"body_digest"`
	RequesterAddress          string `json:"requester_address"`
	ServiceAuthorizationNonce uint64 `json:"service_authorization_nonce"`
	RequestNonce              string `json:"request_nonce"`
	ExpiryHeight              uint64 `json:"expiry_height"`
	Signature                 string `json:"signature"`
}

// DecodeRequestAuth reads the header value.
func DecodeRequestAuth(value string) (RequestAuthJSON, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(value))
	if err != nil {
		return RequestAuthJSON{}, fmt.Errorf("%s is not base64url: %w", RequestAuthHeader, err)
	}
	var auth RequestAuthJSON
	if err := json.Unmarshal(raw, &auth); err != nil {
		return RequestAuthJSON{}, fmt.Errorf("%s: %w", RequestAuthHeader, err)
	}
	return auth, nil
}

// EncodeRequestAuth writes the header value.
func EncodeRequestAuth(auth RequestAuthJSON) (string, error) {
	raw, err := json.Marshal(auth)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// DownloadBodyDigest is the body digest a download of sha for the profile (modelID, version)
// signs: SHA-256 of "TRUEOPEN_LORA_FETCH_V1\n" rpc_method "\n" sha "\n" model id "\n" version,
// the hashes as 64 lowercase hex digits and the version in decimal.
func DownloadBodyDigest(rpcMethod, sha, modelID string, profileVersion uint32) ([32]byte, error) {
	modelID = strings.ToLower(strings.TrimPrefix(modelID, "0x"))
	if !ValidName(sha) || !ValidName(modelID) || profileVersion == 0 {
		return [32]byte{}, errors.New("a LoRA download names a 64-hex file, a 64-hex model id and a positive profile version")
	}
	return sha256.Sum256([]byte("TRUEOPEN_LORA_FETCH_V1\n" + rpcMethod + "\n" + sha + "\n" + modelID + "\n" +
		strconv.FormatUint(uint64(profileVersion), 10))), nil
}

// CASParticipantAuth holds cryptographically verified TRUEOPEN_CAS_AUTH_V1 / V2 header material.
type CASParticipantAuth struct {
	Version   string
	ChainID   string
	PubKey    []byte
	TaskID    [32]byte
	TaskIDHex string
	Role      string
	Timestamp uint64
	Signature []byte
}

// CASRequestContext supplies HTTP target binding parameters for TRUEOPEN_CAS_AUTH_V2 verification.
type CASRequestContext struct {
	ExpectedChainID  string
	AllowedHosts     []string
	DisableCASAuthV1 bool
	TargetHost       string
	Method           string
	Path             string
	Now              time.Time
}

// NormalizeCASAllowedHost normalizes a configured host/URI entry (e.g. "builder.example:8080" or
// "https://builder.example:8080") to lowercase "host" or "host:port" for CASAuthV2 targetHost matching.
func NormalizeCASAllowedHost(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("allowed host must not be empty")
	}
	if strings.Contains(trimmed, "://") {
		parsed, err := url.Parse(trimmed)
		if err != nil || parsed.Host == "" {
			return "", fmt.Errorf("invalid allowed host URL %q", raw)
		}
		return strings.ToLower(strings.TrimSpace(parsed.Host)), nil
	}
	if strings.ContainsAny(trimmed, "/?# \t\r\n") {
		return "", fmt.Errorf("allowed host %q must be host or host:port without path/query", raw)
	}
	return strings.ToLower(trimmed), nil
}

func matchCASAllowedHost(targetHost string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	normTarget := strings.ToLower(strings.TrimSpace(targetHost))
	if normTarget == "" {
		return false
	}
	for _, entry := range allowed {
		if normEntry, err := NormalizeCASAllowedHost(entry); err == nil && normEntry == normTarget {
			return true
		}
	}
	return false
}

// DownloadRequest is what a download names and signs.
type DownloadRequest struct {
	SHA256         string
	Kind           string // "lora", "voice", or "audio-in"
	TaskID         string
	SessionID      string
	ModelID        string
	ProfileVersion uint32
	RPCMethod      string
	Auth           RequestAuthJSON
	CASAuth        *CASParticipantAuth
}

// RPCMethodsForKind returns the canonical file and meta RPC method names for a MediaCAS kind.
func RPCMethodsForKind(kind string) (fileRPC, metaRPC string) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case AssetKindVoice:
		return RPCMethodGetVoiceFile, RPCMethodGetVoiceMeta
	case AssetKindAudioIn:
		return RPCMethodGetAudioInFile, RPCMethodGetAudioInMeta
	default:
		return RPCMethodGetLoraFile, RPCMethodGetLoraMeta
	}
}

// HasCASParticipantAuthHeaders reports whether standard TRUEOPEN_CAS_AUTH_V1 headers are present.
func HasCASParticipantAuthHeaders(header func(string) string) bool {
	return strings.TrimSpace(header(dispatch.HeaderCASSignature)) != "" ||
		strings.TrimSpace(header(dispatch.HeaderCASPubKey)) != ""
}

// ParseCASOrLegacyDownloadRequest parses and verifies TRUEOPEN_CAS_AUTH_V1/V2 headers when present,
// falling back to legacy X-Trueopen-Request-Auth.
func ParseCASOrLegacyDownloadRequest(sha, kind, rpcMethod string, header func(string) string) (DownloadRequest, error) {
	return ParseCASOrLegacyDownloadRequestWithContext(sha, kind, rpcMethod, header, CASRequestContext{Now: time.Now()})
}

// ParseCASOrLegacyDownloadRequestWithContext parses and verifies TRUEOPEN_CAS_AUTH_V2 (binding
// chain_id, targetHost, HTTP method, and HTTP path) or V1 headers with a strict 5-minute clock-skew
// window (NX-S5), falling back to legacy X-Trueopen-Request-Auth.
func ParseCASOrLegacyDownloadRequestWithContext(
	sha, kind, rpcMethod string,
	header func(string) string,
	reqCtx CASRequestContext,
) (DownloadRequest, error) {
	if HasCASParticipantAuthHeaders(header) {
		return parseStandardCASAuthRequest(sha, kind, rpcMethod, header, reqCtx)
	}
	req, err := ParseDownloadRequest(sha, rpcMethod, header)
	if err != nil {
		return DownloadRequest{}, err
	}
	if kind != "" {
		req.Kind = kind
	}
	return req, nil
}

func parseStandardCASAuthRequest(sha, kind, rpcMethod string, header func(string) string, reqCtx CASRequestContext) (DownloadRequest, error) {
	if !ValidName(sha) {
		return DownloadRequest{}, errors.New("cas download path must be 64 lowercase hex sha256")
	}
	normKind := strings.ToLower(strings.TrimSpace(kind))
	if normKind == "" {
		normKind = AssetKindLoRA
	}
	if !IsSupportedCASKind(normKind) {
		return DownloadRequest{}, fmt.Errorf("unsupported cas kind %q", kind)
	}
	var plainSHA [32]byte
	rawSHA, _ := hex.DecodeString(sha)
	copy(plainSHA[:], rawSHA)

	pubBytes, err := decodeCASBytes(header(dispatch.HeaderCASPubKey))
	if err != nil || len(pubBytes) != 33 {
		return DownloadRequest{}, fmt.Errorf("invalid %s: expected 33-byte compressed secp256k1 pubkey", dispatch.HeaderCASPubKey)
	}
	cleanTaskHex := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(header(dispatch.HeaderCASTaskID)), "0x"), "0X"))
	rawTask, err := hex.DecodeString(cleanTaskHex)
	if err != nil || len(rawTask) != 32 {
		return DownloadRequest{}, fmt.Errorf("invalid %s: expected 32-byte hex task_id", dispatch.HeaderCASTaskID)
	}
	var taskID [32]byte
	copy(taskID[:], rawTask)

	role := strings.TrimSpace(header(dispatch.HeaderCASRole))
	tsStr := strings.TrimSpace(header(dispatch.HeaderCASTimestamp))
	unixSec, err := strconv.ParseUint(tsStr, 10, 64)
	if err != nil || unixSec == 0 {
		return DownloadRequest{}, fmt.Errorf("invalid %s: expected unix seconds", dispatch.HeaderCASTimestamp)
	}
	now := reqCtx.Now
	if now.IsZero() {
		now = time.Now()
	}
	if now.Unix() <= 0 {
		return DownloadRequest{}, errors.New("invalid local reference clock")
	}
	nowUnix := uint64(now.Unix())

	sigBytes, err := decodeCASBytes(header(dispatch.HeaderCASSignature))
	if err != nil || len(sigBytes) != 64 {
		return DownloadRequest{}, fmt.Errorf("invalid %s: expected 64-byte compact secp256k1 signature", dispatch.HeaderCASSignature)
	}

	authVer := strings.TrimSpace(header(dispatch.HeaderCASAuthVersion))
	var resolvedVersion, resolvedChainID string
	switch authVer {
	case dispatch.CASAuthVersionV2:
		resolvedVersion = dispatch.CASAuthVersionV2
		hdrChainID := strings.TrimSpace(header(HeaderCASChainID))
		expectedChainID := strings.TrimSpace(reqCtx.ExpectedChainID)
		if expectedChainID != "" && hdrChainID != "" && hdrChainID != expectedChainID {
			return DownloadRequest{}, fmt.Errorf("cas auth v2 chain_id %q does not match Builder chain_id %q", hdrChainID, expectedChainID)
		}
		resolvedChainID = expectedChainID
		if resolvedChainID == "" {
			resolvedChainID = hdrChainID
		}
		if !matchCASAllowedHost(reqCtx.TargetHost, reqCtx.AllowedHosts) {
			return DownloadRequest{}, fmt.Errorf("cas auth v2 target_host %q is not in Builder allowed_hosts", reqCtx.TargetHost)
		}
		if err := dispatch.VerifyCASParticipantAuthV2At(
			pubBytes,
			resolvedChainID,
			reqCtx.TargetHost,
			reqCtx.Method,
			reqCtx.Path,
			normKind,
			plainSHA,
			taskID,
			role,
			pubBytes,
			unixSec,
			nowUnix,
			dispatch.DefaultCASAuthMaxSkewSec,
			sigBytes,
		); err != nil {
			return DownloadRequest{}, fmt.Errorf("TRUEOPEN_CAS_AUTH_V2 signature verification failed: %w", err)
		}
	case "", dispatch.CASAuthVersionV1:
		if reqCtx.DisableCASAuthV1 {
			return DownloadRequest{}, errors.New("TRUEOPEN_CAS_AUTH_V1 is disabled; sign requests with TRUEOPEN_CAS_AUTH_V2")
		}
		resolvedVersion = dispatch.CASAuthVersionV1
		if err := dispatch.VerifyCASParticipantAuthAt(
			pubBytes,
			normKind,
			plainSHA,
			taskID,
			role,
			unixSec,
			nowUnix,
			dispatch.DefaultCASAuthMaxSkewSec,
			sigBytes,
		); err != nil {
			return DownloadRequest{}, fmt.Errorf("TRUEOPEN_CAS_AUTH_V1 signature verification failed: %w", err)
		}
	default:
		return DownloadRequest{}, fmt.Errorf("unsupported %s %q", dispatch.HeaderCASAuthVersion, authVer)
	}

	return DownloadRequest{
		SHA256:    sha,
		Kind:      normKind,
		TaskID:    cleanTaskHex,
		SessionID: strings.TrimSpace(header(SessionIDHeader)),
		RPCMethod: rpcMethod,
		CASAuth: &CASParticipantAuth{
			Version:   resolvedVersion,
			ChainID:   resolvedChainID,
			PubKey:    pubBytes,
			TaskID:    taskID,
			TaskIDHex: cleanTaskHex,
			Role:      role,
			Timestamp: unixSec,
			Signature: sigBytes,
		},
	}, nil
}

func decodeCASBytes(raw string) ([]byte, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty header")
	}
	cleanHex := strings.TrimPrefix(strings.TrimPrefix(trimmed, "0x"), "0X")
	if len(cleanHex)%2 == 0 {
		if b, err := hex.DecodeString(cleanHex); err == nil {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.DecodeString(trimmed); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("neither hex nor base64")
}

// ParseDownloadRequest reads the signed request and the profile headers of a GET.
func ParseDownloadRequest(sha, rpcMethod string, header func(string) string) (DownloadRequest, error) {
	value := header(RequestAuthHeader)
	if value == "" {
		return DownloadRequest{}, errors.New("a private asset download needs a request signed by a Cortex service key")
	}
	auth, err := DecodeRequestAuth(value)
	if err != nil {
		return DownloadRequest{}, err
	}
	version, err := strconv.ParseUint(header(ProfileVersionHeader), 10, 32)
	if err != nil || version == 0 {
		return DownloadRequest{}, fmt.Errorf("%s must be a positive integer", ProfileVersionHeader)
	}
	modelID := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(header(ModelIDHeader)), "0x"))
	digest, err := DownloadBodyDigest(rpcMethod, sha, modelID, uint32(version))
	if err != nil {
		return DownloadRequest{}, err
	}
	if auth.RPCMethod != rpcMethod || !strings.EqualFold(auth.BodyDigest, hex.EncodeToString(digest[:])) {
		return DownloadRequest{}, errors.New("the signed request is not for this file and profile")
	}
	kind := AssetKindLoRA
	switch rpcMethod {
	case RPCMethodGetVoiceFile, RPCMethodGetVoiceMeta:
		kind = AssetKindVoice
	case RPCMethodGetAudioInFile, RPCMethodGetAudioInMeta:
		kind = AssetKindAudioIn
	}
	return DownloadRequest{
		SHA256:         sha,
		Kind:           kind,
		TaskID:         strings.TrimSpace(header(TaskIDHeader)),
		SessionID:      strings.TrimSpace(header(SessionIDHeader)),
		ModelID:        modelID,
		ProfileVersion: uint32(version),
		RPCMethod:      rpcMethod,
		Auth:           auth,
	}, nil
}
