package affinity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"strings"
)

const (
	// TargetReplicaUtilization is the 0.65 target utilization threshold in
	// R(f) = clamp(ceil(N_pool * f / 0.65), 1, 256).
	TargetReplicaUtilization = 0.65
	// MinReplicaFanout is the minimum replica candidate set size (1 = pure prefix affinity).
	MinReplicaFanout = 1
	// MaxReplicaFanout caps dynamic fan-out for viral prefixes at 256 nodes.
	MaxReplicaFanout = 256

	domainTextPrimaryV1 = "TRUEOPEN_NEXUS_AFFINITY_K1_V1"
	domainTextSessionV1 = "TRUEOPEN_NEXUS_AFFINITY_K2_V1"
	domainLoRAComboV1   = "TRUEOPEN_NEXUS_AFFINITY_LORA_V1"
	domainVNodeRingV1   = "TRUEOPEN_NEXUS_RING_VNODE_V1"
)

// LoRAItem represents one ordered (sha256, scale_milli) element in a diffusion + LoRA request.
type LoRAItem struct {
	SHA256     string
	ScaleMilli int64
}

// NewRandomSalt generates a cryptographically random 32-byte private Nexus routing salt K_nexus.
func NewRandomSalt() ([32]byte, error) {
	var salt [32]byte
	_, err := rand.Read(salt[:])
	return salt, err
}

// HashSystemPrompt computes H(system_prompt) = SHA-256(system_prompt).
func HashSystemPrompt(systemPrompt []byte) [32]byte {
	return sha256.Sum256(systemPrompt)
}

func writeFramedString(mac interface{ Write([]byte) (int, error) }, s string) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(s)))
	_, _ = mac.Write(lenBuf[:])
	if len(s) > 0 {
		_, _ = mac.Write([]byte(s))
	}
}

// TextPrimaryKey derives the Level-1 prefix/character-card affinity key:
//
//	k1 = HMAC_SHA256(K_nexus, tenant_id || model || H(system_prompt) || root_response_id)
//
// with unambiguous length framing so distinct tuples never collide.
func TextPrimaryKey(salt [32]byte, tenantID, model string, systemPromptHash [32]byte, rootResponseID string) [32]byte {
	mac := hmac.New(sha256.New, salt[:])
	writeFramedString(mac, domainTextPrimaryV1)
	writeFramedString(mac, tenantID)
	writeFramedString(mac, model)
	_, _ = mac.Write(systemPromptHash[:])
	writeFramedString(mac, rootResponseID)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// TextSessionKey derives the Level-2 multi-turn session affinity key:
//
//	k2 = HMAC_SHA256(K_nexus, tenant_id || conversation_id || root_response_id)
//
// Including tenant_id prevents cross-tenant conversation_id collisions or anchor hijacking.
// Returns (zero, false) when both conversationID and rootResponseID are empty.
func TextSessionKey(salt [32]byte, tenantID, conversationID, rootResponseID string) ([32]byte, bool) {
	tenantID = strings.TrimSpace(tenantID)
	conversationID = strings.TrimSpace(conversationID)
	rootResponseID = strings.TrimSpace(rootResponseID)
	if conversationID == "" && rootResponseID == "" {
		return [32]byte{}, false
	}
	mac := hmac.New(sha256.New, salt[:])
	writeFramedString(mac, domainTextSessionV1)
	writeFramedString(mac, tenantID)
	writeFramedString(mac, conversationID)
	writeFramedString(mac, rootResponseID)
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out, true
}

// LoRAAffinityKey derives the diffusion base-model + ordered LoRA combination affinity key:
//
//	k_lora = HMAC_SHA256(K_nexus, model_id || lora_1.sha256 || scale_1 || ...)
func LoRAAffinityKey(salt [32]byte, modelID string, loras []LoRAItem) [32]byte {
	mac := hmac.New(sha256.New, salt[:])
	writeFramedString(mac, domainLoRAComboV1)
	writeFramedString(mac, strings.TrimSpace(modelID))
	var countBuf [4]byte
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(loras)))
	_, _ = mac.Write(countBuf[:])
	var scaleBuf [8]byte
	for _, l := range loras {
		normSHA := strings.ToLower(strings.TrimSpace(l.SHA256))
		writeFramedString(mac, normSHA)
		binary.BigEndian.PutUint64(scaleBuf[:], uint64(l.ScaleMilli))
		_, _ = mac.Write(scaleBuf[:])
	}
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// ComputeReplicaFanout computes the dynamic prefix replica set size:
//
//	R(f) = clamp(ceil(N_pool * f / 0.65), 1, 256)
func ComputeReplicaFanout(poolSize int, f float64) int {
	if poolSize <= 1 || f <= 0 || math.IsNaN(f) {
		return MinReplicaFanout
	}
	if f > 1 {
		f = 1
	}
	raw := math.Ceil(float64(poolSize) * f / TargetReplicaUtilization)
	if raw <= float64(MinReplicaFanout) {
		return MinReplicaFanout
	}
	if raw >= float64(MaxReplicaFanout) {
		return MaxReplicaFanout
	}
	return int(raw)
}

func saltedVNodePoint(salt [32]byte, nodeID string, vnode uint32) uint64 {
	mac := hmac.New(sha256.New, salt[:])
	writeFramedString(mac, domainVNodeRingV1)
	writeFramedString(mac, nodeID)
	var idxBuf [4]byte
	binary.BigEndian.PutUint32(idxBuf[:], vnode)
	_, _ = mac.Write(idxBuf[:])
	sum := mac.Sum(nil)
	return binary.BigEndian.Uint64(sum[:8])
}
