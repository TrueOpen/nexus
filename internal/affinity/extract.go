package affinity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
)

// MaxInspectBytes bounds how many leading bytes of an order's INPUT payload are inspected to
// extract prefix-cache or LoRA routing attributes on the dispatch hot path.
const MaxInspectBytes = 64 << 10

// PrefixRequest is a parsed prefix-affinity routing request extracted from an order's INPUT.
type PrefixRequest struct {
	IsDiffusion bool
	Text        TextRouteRequest
	Diffusion   DiffusionRouteRequest
}

type inputProbeJSON struct {
	Instructions       json.RawMessage   `json:"instructions"`
	PreviousResponseID string            `json:"previous_response_id"`
	RootResponseID     string            `json:"root_response_id"`
	ConversationID     string            `json:"conversation_id"`
	EnvClassID         string            `json:"env_class_id"`
	Prompt             json.RawMessage   `json:"prompt"`
	Messages           []probeMessage    `json:"messages"`
	LoRAs              []probeLoRA       `json:"loras"`
}

type probeMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"`
}

type probeLoRA struct {
	SHA256     string   `json:"sha256"`
	Hash       string   `json:"hash"`
	ScaleMilli *int64   `json:"scale_milli"`
	Scale      *float64 `json:"scale"`
}

func extractJSONTextBytes(raw json.RawMessage) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var s string
	if json.Unmarshal(trimmed, &s) == nil {
		return []byte(s)
	}
	// OpenAI multi-part content array: [{"type":"text","text":"..."}]
	if trimmed[0] == '[' {
		var parts []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if json.Unmarshal(trimmed, &parts) == nil && len(parts) > 0 {
			var buf bytes.Buffer
			for _, p := range parts {
				if p.Text != "" {
					buf.WriteString(p.Text)
				}
			}
			if buf.Len() > 0 {
				return buf.Bytes()
			}
		}
	}
	return trimmed
}

func deriveConversationID(sysBytes, firstTurnBytes []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte("TRUEOPEN_DERIVED_CONV_V1\x00"))
	_, _ = h.Write(sysBytes)
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(firstTurnBytes)
	sum := h.Sum(nil)
	return "chat:" + hex.EncodeToString(sum[:16])
}

// ExtractPrefixFromInput inspects up to MaxInspectBytes of an order's raw INPUT payload and extracts
// either a diffusion+LoRA routing request or a two-level text prefix/conversation routing request.
// It returns (_, false) for non-JSON or unstructured inputs so orders without prefix hints keep
// pure VRF dispatch order.
func ExtractPrefixFromInput(raw []byte, tenantID, modelKey string) (PrefixRequest, bool) {
	if len(raw) > MaxInspectBytes {
		raw = raw[:MaxInspectBytes]
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return PrefixRequest{}, false
	}
	var probe inputProbeJSON
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		return PrefixRequest{}, false
	}

	envClass := strings.TrimSpace(probe.EnvClassID)
	modelKey = strings.TrimSpace(modelKey)
	tenantID = strings.TrimSpace(tenantID)
	if tenantID == "" {
		tenantID = "public"
	}

	if len(probe.LoRAs) > 0 {
		items := make([]LoRAItem, 0, len(probe.LoRAs))
		for _, l := range probe.LoRAs {
			sha := strings.TrimSpace(l.SHA256)
			if sha == "" {
				sha = strings.TrimSpace(l.Hash)
			}
			if sha == "" {
				continue
			}
			scaleMilli := int64(1000)
			switch {
			case l.ScaleMilli != nil:
				scaleMilli = *l.ScaleMilli
			case l.Scale != nil && !math.IsNaN(*l.Scale) && !math.IsInf(*l.Scale, 0):
				scaleMilli = int64(math.Round(*l.Scale * 1000))
			}
			items = append(items, LoRAItem{SHA256: sha, ScaleMilli: scaleMilli})
		}
		if len(items) > 0 {
			return PrefixRequest{
				IsDiffusion: true,
				Diffusion: DiffusionRouteRequest{
					ModelID:            modelKey,
					RequiredEnvClassID: envClass,
					LoRAs:              items,
				},
			}, true
		}
	}

	convID := strings.TrimSpace(probe.ConversationID)
	rootRespID := strings.TrimSpace(probe.RootResponseID)
	if rootRespID == "" && probe.PreviousResponseID != "" {
		rootRespID = strings.TrimSpace(probe.PreviousResponseID)
	}

	var sysBytes []byte
	if inst := extractJSONTextBytes(probe.Instructions); len(inst) > 0 {
		sysBytes = inst
	}

	var firstNonSystem []byte
	for _, m := range probe.Messages {
		role := strings.ToLower(strings.TrimSpace(m.Role))
		content := extractJSONTextBytes(m.Content)
		if (role == "system" || role == "developer") && len(firstNonSystem) == 0 {
			if len(probe.Instructions) == 0 {
				sysBytes = append(sysBytes, content...)
			}
			continue
		}
		if len(firstNonSystem) == 0 && len(content) > 0 {
			firstNonSystem = content
		}
	}

	if convID == "" && rootRespID == "" && len(firstNonSystem) > 0 {
		convID = deriveConversationID(sysBytes, firstNonSystem)
	}
	if len(sysBytes) == 0 {
		if len(firstNonSystem) > 0 {
			sysBytes = firstNonSystem
		} else if promptBytes := extractJSONTextBytes(probe.Prompt); len(promptBytes) > 0 {
			if len(promptBytes) > 4096 {
				promptBytes = promptBytes[:4096]
			}
			sysBytes = promptBytes
		}
	}

	if len(sysBytes) == 0 && convID == "" && rootRespID == "" {
		return PrefixRequest{}, false
	}

	return PrefixRequest{
		Text: TextRouteRequest{
			TenantID:           tenantID,
			Model:              modelKey,
			SystemPrompt:       sysBytes,
			ConversationID:     convID,
			RootResponseID:     rootRespID,
			RequiredEnvClassID: envClass,
		},
	}, true
}
