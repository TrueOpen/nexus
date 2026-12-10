package lorastore

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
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

// DownloadRequest is what a download names and signs.
type DownloadRequest struct {
	SHA256         string
	Kind           string // "" / "lora" or "voice"
	TaskID         string
	SessionID      string
	ModelID        string
	ProfileVersion uint32
	RPCMethod      string
	Auth           RequestAuthJSON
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
	if rpcMethod == RPCMethodGetVoiceFile || rpcMethod == RPCMethodGetVoiceMeta {
		kind = AssetKindVoice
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
