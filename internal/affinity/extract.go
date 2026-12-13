package affinity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strings"
	"unicode/utf8"
)

// MaxInspectBytes bounds how many leading bytes of an order's INPUT payload are inspected to
// extract prefix-cache or LoRA routing attributes on the dispatch hot path.
const MaxInspectBytes = 64 << 10

// fallbackTruncatedPrefixBytes is the canonical prefix window hashed when a >64 KiB valid JSON
// object has large leading fields (such as tool schemas) that push messages past MaxInspectBytes.
const fallbackTruncatedPrefixBytes = 16 << 10

// PrefixRequest is a parsed prefix-affinity routing request extracted from an order's INPUT.
type PrefixRequest struct {
	IsDiffusion bool
	Text        TextRouteRequest
	Diffusion   DiffusionRouteRequest
}

type inputProbeJSON struct {
	Instructions       json.RawMessage `json:"instructions"`
	PreviousResponseID string          `json:"previous_response_id"`
	RootResponseID     string          `json:"root_response_id"`
	ConversationID     string          `json:"conversation_id"`
	EnvClassID         string          `json:"env_class_id"`
	Prompt             json.RawMessage `json:"prompt"`
	Messages           []probeMessage  `json:"messages"`
	LoRAs              []probeLoRA     `json:"loras"`
}

type probeMessage struct {
	Role        string          `json:"role"`
	Content     json.RawMessage `json:"content"`
	contentText string
	hasText     bool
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
// When an order's JSON payload exceeds MaxInspectBytes (64 KiB), it streams prefix fields out of the
// truncated 64 KiB window so long-context requests still hit prefix cache affinity. It returns
// (_, false) for non-JSON or unstructured inputs so orders without prefix hints keep pure VRF order.
func ExtractPrefixFromInput(raw []byte, tenantID, modelKey string) (req PrefixRequest, ok bool) {
	defer func() {
		if recover() != nil {
			req, ok = PrefixRequest{}, false
		}
	}()
	mayBeTruncated := len(raw) >= MaxInspectBytes
	if len(raw) > MaxInspectBytes {
		raw = raw[:MaxInspectBytes]
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return PrefixRequest{}, false
	}

	var (
		probe          inputProbeJSON
		partialInst    []byte
		partialPrompt  []byte
		allowRawWindow bool
	)
	if err := json.Unmarshal(trimmed, &probe); err != nil {
		if !mayBeTruncated {
			return PrefixRequest{}, false
		}
		var ok bool
		probe, partialInst, partialPrompt, ok = parseTruncatedInputJSON(trimmed)
		if !ok {
			return PrefixRequest{}, false
		}
		allowRawWindow = true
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
	hasInstructions := false
	if len(partialInst) > 0 {
		sysBytes = partialInst
		hasInstructions = true
	} else if inst := extractJSONTextBytes(probe.Instructions); len(inst) > 0 {
		sysBytes = inst
		hasInstructions = true
	}

	var firstNonSystem []byte
	for _, m := range probe.Messages {
		role := strings.ToLower(strings.TrimSpace(m.Role))
		var content []byte
		if m.hasText {
			content = []byte(m.contentText)
		} else {
			content = extractJSONTextBytes(m.Content)
		}
		if (role == "system" || role == "developer") && len(firstNonSystem) == 0 {
			if !hasInstructions {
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
		switch {
		case len(firstNonSystem) > 0:
			sysBytes = firstNonSystem
		case len(partialPrompt) > 0:
			if len(partialPrompt) > 4096 {
				partialPrompt = partialPrompt[:4096]
			}
			sysBytes = partialPrompt
		default:
			if promptBytes := extractJSONTextBytes(probe.Prompt); len(promptBytes) > 0 {
				if len(promptBytes) > 4096 {
					promptBytes = promptBytes[:4096]
				}
				sysBytes = promptBytes
			}
		}
	}

	if len(sysBytes) == 0 && convID == "" && rootRespID == "" && allowRawWindow {
		window := len(trimmed)
		if window > fallbackTruncatedPrefixBytes {
			window = fallbackTruncatedPrefixBytes
		}
		sysBytes = append([]byte(nil), trimmed[:window]...)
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

type jsonPrefixScanner struct {
	b   []byte
	pos int
	err bool
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func (s *jsonPrefixScanner) skipWS() {
	for s.pos < len(s.b) {
		switch s.b[s.pos] {
		case ' ', '\t', '\n', '\r':
			s.pos++
		default:
			return
		}
	}
}

func (s *jsonPrefixScanner) eof() bool { return s.pos >= len(s.b) }

// readString scans a JSON string starting at s.pos. When allowTruncated is true and EOF occurs
// before the closing quote (without any invalid JSON syntax prior to EOF), it decodes the largest
// complete prefix up to EOF.
func (s *jsonPrefixScanner) readString(allowTruncated bool) (val string, complete bool, ok bool) {
	s.skipWS()
	if s.eof() {
		return "", false, false
	}
	if s.b[s.pos] != '"' {
		s.err = true
		return "", false, false
	}
	openQuote := s.pos
	i := openQuote + 1
	lastSafe := i
	for i < len(s.b) {
		c := s.b[i]
		if c == '"' {
			s.pos = i + 1
			var out string
			if json.Unmarshal(s.b[openQuote:s.pos], &out) != nil {
				s.err = true
				return "", false, false
			}
			return out, true, true
		}
		if c < 0x20 {
			s.err = true
			return "", false, false
		}
		if c == '\\' {
			if i+1 >= len(s.b) {
				s.pos = len(s.b)
				break
			}
			switch s.b[i+1] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				i += 2
				lastSafe = i
			case 'u':
				if i+6 > len(s.b) {
					for k := i + 2; k < len(s.b); k++ {
						if !isHexDigit(s.b[k]) {
							s.err = true
							return "", false, false
						}
					}
					s.pos = len(s.b)
					break
				}
				for k := i + 2; k < i+6; k++ {
					if !isHexDigit(s.b[k]) {
						s.err = true
						return "", false, false
					}
				}
				i += 6
				lastSafe = i
				continue
			default:
				s.err = true
				return "", false, false
			}
			if s.pos == len(s.b) {
				break
			}
			continue
		}
		if c < 0x80 {
			i++
			lastSafe = i
			continue
		}
		if !utf8.FullRune(s.b[i:]) {
			if len(s.b)-i >= utf8.UTFMax {
				s.err = true
				return "", false, false
			}
			s.pos = len(s.b)
			break
		}
		_, width := utf8.DecodeRune(s.b[i:])
		i += width
		lastSafe = i
	}
	s.pos = len(s.b)
	if !allowTruncated {
		return "", false, false
	}
	patched := make([]byte, (lastSafe-openQuote)+1)
	copy(patched, s.b[openQuote:lastSafe])
	patched[len(patched)-1] = '"'
	var out string
	if json.Unmarshal(patched, &out) != nil {
		return "", false, false
	}
	return out, false, true
}

func (s *jsonPrefixScanner) consumeLiteral(lit string) (complete bool, ok bool) {
	rem := len(s.b) - s.pos
	if rem < len(lit) {
		if string(s.b[s.pos:]) == lit[:rem] {
			s.pos = len(s.b)
			return false, true
		}
		s.err = true
		return false, false
	}
	if string(s.b[s.pos:s.pos+len(lit)]) != lit {
		s.err = true
		return false, false
	}
	s.pos += len(lit)
	return true, true
}

func (s *jsonPrefixScanner) consumeNumber() (complete bool, ok bool) {
	start := s.pos
	if s.pos < len(s.b) && s.b[s.pos] == '-' {
		s.pos++
	}
	digits := 0
	for s.pos < len(s.b) {
		c := s.b[s.pos]
		if c >= '0' && c <= '9' {
			digits++
			s.pos++
			continue
		}
		if c == '.' || c == 'e' || c == 'E' || c == '+' || c == '-' {
			s.pos++
			continue
		}
		break
	}
	if s.pos == len(s.b) {
		if digits == 0 && s.pos-start <= 1 {
			return false, true
		}
		return false, digits > 0
	}
	if digits == 0 {
		s.err = true
		return false, false
	}
	var num json.Number
	if json.Unmarshal(s.b[start:s.pos], &num) != nil {
		s.err = true
		return false, false
	}
	return true, true
}

// readRawValue advances past one arbitrary JSON value, validating token syntax up to EOF.
func (s *jsonPrefixScanner) readRawValue() (raw []byte, complete bool, ok bool) {
	s.skipWS()
	if s.eof() {
		return nil, false, true
	}
	start := s.pos
	switch c := s.b[s.pos]; {
	case c == '"':
		_, comp, ok := s.readString(true)
		if !ok {
			return nil, false, false
		}
		return s.b[start:s.pos], comp, true
	case c == 't':
		comp, ok := s.consumeLiteral("true")
		return s.b[start:s.pos], comp, ok
	case c == 'f':
		comp, ok := s.consumeLiteral("false")
		return s.b[start:s.pos], comp, ok
	case c == 'n':
		comp, ok := s.consumeLiteral("null")
		return s.b[start:s.pos], comp, ok
	case c == '-' || (c >= '0' && c <= '9'):
		comp, ok := s.consumeNumber()
		return s.b[start:s.pos], comp, ok
	case c == '{' || c == '[':
		var stack []byte
		stack = append(stack, c)
		s.pos++
		expectValue := true
		for len(stack) > 0 {
			s.skipWS()
			if s.eof() {
				return s.b[start:s.pos], false, true
			}
			top := stack[len(stack)-1]
			cur := s.b[s.pos]
			if top == '{' {
				if cur == '}' && (expectValue || len(s.b) > 0) {
					s.pos++
					stack = stack[:len(stack)-1]
					expectValue = false
					goto nextSeparator
				}
				// Object expects "key": value
				if _, keyComp, keyOK := s.readString(false); !keyOK {
					if s.err {
						return nil, false, false
					}
					return s.b[start:s.pos], false, true
				} else if !keyComp {
					return s.b[start:s.pos], false, true
				}
				s.skipWS()
				if s.eof() {
					return s.b[start:s.pos], false, true
				}
				if s.b[s.pos] != ':' {
					s.err = true
					return nil, false, false
				}
				s.pos++
				s.skipWS()
				if s.eof() {
					return s.b[start:s.pos], false, true
				}
				cur = s.b[s.pos]
			} else {
				if cur == ']' {
					s.pos++
					stack = stack[:len(stack)-1]
					expectValue = false
					goto nextSeparator
				}
			}
			// Now scan the value inside top ('{' after ':', or '[' element).
			switch {
			case cur == '{' || cur == '[':
				stack = append(stack, cur)
				s.pos++
				expectValue = true
				continue
			case cur == '"':
				if _, comp, strOK := s.readString(true); !strOK {
					return nil, false, false
				} else if !comp {
					return s.b[start:s.pos], false, true
				}
			case cur == 't':
				if comp, litOK := s.consumeLiteral("true"); !litOK {
					return nil, false, false
				} else if !comp {
					return s.b[start:s.pos], false, true
				}
			case cur == 'f':
				if comp, litOK := s.consumeLiteral("false"); !litOK {
					return nil, false, false
				} else if !comp {
					return s.b[start:s.pos], false, true
				}
			case cur == 'n':
				if comp, litOK := s.consumeLiteral("null"); !litOK {
					return nil, false, false
				} else if !comp {
					return s.b[start:s.pos], false, true
				}
			case cur == '-' || (cur >= '0' && cur <= '9'):
				if comp, numOK := s.consumeNumber(); !numOK {
					return nil, false, false
				} else if !comp {
					return s.b[start:s.pos], false, true
				}
			default:
				s.err = true
				return nil, false, false
			}
		nextSeparator:
			if len(stack) == 0 {
				break
			}
			s.skipWS()
			if s.eof() {
				return s.b[start:s.pos], false, true
			}
			top = stack[len(stack)-1]
			sep := s.b[s.pos]
			if sep == ',' {
				s.pos++
				expectValue = false
				continue
			}
			if (top == '{' && sep == '}') || (top == '[' && sep == ']') {
				s.pos++
				stack = stack[:len(stack)-1]
				goto nextSeparator
			}
			s.err = true
			return nil, false, false
		}
		return s.b[start:s.pos], true, true
	default:
		s.err = true
		return nil, false, false
	}
}

// readTextOrParts extracts text from either a JSON string (allowing EOF truncation) or an OpenAI
// content-parts array [{"type":"text","text":"..."}] (allowing EOF truncation on the last part).
func (s *jsonPrefixScanner) readTextOrParts() (text string, hasText bool) {
	s.skipWS()
	if s.eof() {
		return "", false
	}
	switch s.b[s.pos] {
	case '"':
		str, _, ok := s.readString(true)
		return str, ok
	case '[':
		s.pos++
		var buf strings.Builder
		for {
			s.skipWS()
			if s.eof() {
				return buf.String(), buf.Len() > 0
			}
			if s.b[s.pos] == ']' {
				s.pos++
				return buf.String(), buf.Len() > 0
			}
			if s.b[s.pos] == '{' {
				s.pos++
				for {
					s.skipWS()
					if s.eof() {
						return buf.String(), buf.Len() > 0
					}
					if s.b[s.pos] == '}' {
						s.pos++
						break
					}
					k, kComp, kOK := s.readString(false)
					if !kOK || !kComp {
						return buf.String(), buf.Len() > 0
					}
					s.skipWS()
					if s.eof() {
						return buf.String(), buf.Len() > 0
					}
					if s.b[s.pos] != ':' {
						s.err = true
						return "", false
					}
					s.pos++
					if k == "text" {
						s.skipWS()
						if !s.eof() && s.b[s.pos] == '"' {
							part, comp, pOK := s.readString(true)
							if pOK && part != "" {
								buf.WriteString(part)
							}
							if !pOK || !comp {
								return buf.String(), buf.Len() > 0
							}
						} else {
							_, comp, vOK := s.readRawValue()
							if !vOK || !comp {
								return buf.String(), buf.Len() > 0
							}
						}
					} else {
						_, comp, vOK := s.readRawValue()
						if !vOK || !comp {
							return buf.String(), buf.Len() > 0
						}
					}
					s.skipWS()
					if s.eof() {
						return buf.String(), buf.Len() > 0
					}
					if s.b[s.pos] == ',' {
						s.pos++
						continue
					}
					if s.b[s.pos] == '}' {
						s.pos++
						break
					}
					s.err = true
					return "", false
				}
			} else if s.b[s.pos] == '"' {
				part, comp, pOK := s.readString(true)
				if pOK && part != "" {
					buf.WriteString(part)
				}
				if !pOK || !comp {
					return buf.String(), buf.Len() > 0
				}
			} else {
				_, comp, vOK := s.readRawValue()
				if !vOK || !comp {
					return buf.String(), buf.Len() > 0
				}
			}
			s.skipWS()
			if s.eof() {
				return buf.String(), buf.Len() > 0
			}
			if s.b[s.pos] == ',' {
				s.pos++
				continue
			}
			if s.b[s.pos] == ']' {
				s.pos++
				return buf.String(), buf.Len() > 0
			}
			s.err = true
			return "", false
		}
	default:
		raw, comp, ok := s.readRawValue()
		if !ok || !comp || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return "", false
		}
		return string(bytes.TrimSpace(raw)), len(raw) > 0
	}
}

func (s *jsonPrefixScanner) readMessagesArray() []probeMessage {
	s.skipWS()
	if s.eof() {
		return nil
	}
	if s.b[s.pos] != '[' {
		_, _, _ = s.readRawValue()
		return nil
	}
	s.pos++
	var msgs []probeMessage
	for {
		s.skipWS()
		if s.eof() {
			return msgs
		}
		if s.b[s.pos] == ']' {
			s.pos++
			return msgs
		}
		if s.b[s.pos] != '{' {
			s.err = true
			return nil
		}
		s.pos++
		var msg probeMessage
		msgClosed := false
		for {
			s.skipWS()
			if s.eof() {
				break
			}
			if s.b[s.pos] == '}' {
				s.pos++
				msgClosed = true
				break
			}
			k, kComp, kOK := s.readString(false)
			if !kOK || !kComp {
				break
			}
			s.skipWS()
			if s.eof() {
				break
			}
			if s.b[s.pos] != ':' {
				s.err = true
				return nil
			}
			s.pos++
			switch k {
			case "role":
				s.skipWS()
				if !s.eof() && s.b[s.pos] == '"' {
					r, comp, rOK := s.readString(false)
					if rOK && comp {
						msg.Role = r
					} else {
						break
					}
				} else {
					_, comp, vOK := s.readRawValue()
					if !vOK || !comp {
						break
					}
				}
			case "content":
				txt, hasTxt := s.readTextOrParts()
				if s.err {
					return nil
				}
				if hasTxt {
					msg.contentText = txt
					msg.hasText = true
				}
			default:
				_, comp, vOK := s.readRawValue()
				if !vOK || !comp {
					break
				}
			}
			s.skipWS()
			if s.eof() {
				break
			}
			if s.b[s.pos] == ',' {
				s.pos++
				continue
			}
			if s.b[s.pos] == '}' {
				s.pos++
				msgClosed = true
				break
			}
			s.err = true
			return nil
		}
		if msg.Role != "" || msg.hasText {
			msgs = append(msgs, msg)
		}
		if !msgClosed {
			return msgs
		}
		s.skipWS()
		if s.eof() {
			return msgs
		}
		if s.b[s.pos] == ',' {
			s.pos++
			continue
		}
		if s.b[s.pos] == ']' {
			s.pos++
			return msgs
		}
		s.err = true
		return nil
	}
}

func (s *jsonPrefixScanner) readLoRAsArray() []probeLoRA {
	s.skipWS()
	if s.eof() {
		return nil
	}
	if s.b[s.pos] != '[' {
		_, _, _ = s.readRawValue()
		return nil
	}
	s.pos++
	var out []probeLoRA
	for {
		s.skipWS()
		if s.eof() {
			return out
		}
		if s.b[s.pos] == ']' {
			s.pos++
			return out
		}
		raw, comp, ok := s.readRawValue()
		if !ok {
			return nil
		}
		if !comp {
			return out
		}
		var item probeLoRA
		if json.Unmarshal(raw, &item) == nil {
			out = append(out, item)
		}
		s.skipWS()
		if s.eof() {
			return out
		}
		if s.b[s.pos] == ',' {
			s.pos++
			continue
		}
		if s.b[s.pos] == ']' {
			s.pos++
			return out
		}
		s.err = true
		return nil
	}
}

func parseTruncatedInputJSON(trimmed []byte) (probe inputProbeJSON, partialInst, partialPrompt []byte, ok bool) {
	if len(trimmed) < 2 || trimmed[0] != '{' {
		return inputProbeJSON{}, nil, nil, false
	}
	s := &jsonPrefixScanner{b: trimmed, pos: 1}
	sawField := false
	for {
		s.skipWS()
		if s.eof() {
			break
		}
		if s.b[s.pos] == '}' {
			s.pos++
			break
		}
		key, keyComp, keyOK := s.readString(false)
		if !keyOK {
			if s.err {
				return inputProbeJSON{}, nil, nil, false
			}
			break
		}
		if !keyComp {
			break
		}
		s.skipWS()
		if s.eof() {
			break
		}
		if s.b[s.pos] != ':' {
			return inputProbeJSON{}, nil, nil, false
		}
		s.pos++
		sawField = true

		switch key {
		case "conversation_id", "root_response_id", "previous_response_id", "env_class_id":
			s.skipWS()
			if s.eof() {
				break
			}
			if s.b[s.pos] == '"' {
				val, comp, vOK := s.readString(false)
				if s.err {
					return inputProbeJSON{}, nil, nil, false
				}
				if vOK && comp {
					switch key {
					case "conversation_id":
						probe.ConversationID = val
					case "root_response_id":
						probe.RootResponseID = val
					case "previous_response_id":
						probe.PreviousResponseID = val
					case "env_class_id":
						probe.EnvClassID = val
					}
				}
			} else {
				_, comp, vOK := s.readRawValue()
				if !vOK || s.err {
					return inputProbeJSON{}, nil, nil, false
				}
				if !comp {
					break
				}
			}
		case "instructions":
			txt, hasTxt := s.readTextOrParts()
			if s.err {
				return inputProbeJSON{}, nil, nil, false
			}
			if hasTxt && txt != "" {
				partialInst = []byte(txt)
			}
		case "prompt":
			txt, hasTxt := s.readTextOrParts()
			if s.err {
				return inputProbeJSON{}, nil, nil, false
			}
			if hasTxt && txt != "" {
				partialPrompt = []byte(txt)
			}
		case "messages":
			msgs := s.readMessagesArray()
			if s.err {
				return inputProbeJSON{}, nil, nil, false
			}
			probe.Messages = msgs
		case "loras":
			loras := s.readLoRAsArray()
			if s.err {
				return inputProbeJSON{}, nil, nil, false
			}
			probe.LoRAs = loras
		default:
			_, comp, vOK := s.readRawValue()
			if !vOK || s.err {
				return inputProbeJSON{}, nil, nil, false
			}
			if !comp {
				break
			}
		}

		s.skipWS()
		if s.eof() {
			break
		}
		if s.b[s.pos] == ',' {
			s.pos++
			continue
		}
		if s.b[s.pos] == '}' {
			s.pos++
			break
		}
		return inputProbeJSON{}, nil, nil, false
	}

	if s.err || !sawField {
		return inputProbeJSON{}, nil, nil, false
	}
	return probe, partialInst, partialPrompt, true
}
