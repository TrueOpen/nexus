package diffusion

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

// OrderInput is the validated 4-member diffusion order input.
type OrderInput struct {
	Prompt         string
	NegativePrompt string
	Seed           int64
	GuidanceMilli  int64
}

// InputError reports a diffusion order input validation failure with the contract's rejection code.
type InputError struct {
	Code   string
	Detail string
}

func (e *InputError) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("diffusion order input %s", e.Code)
	}
	return fmt.Sprintf("diffusion order input %s: %s", e.Code, e.Detail)
}

// Unwrap allows callers to match InputError against ErrInvalidOrder.
func (e *InputError) Unwrap() error { return ErrInvalidOrder }

// ParseOrderInput strictly validates a diffusion order input JSON payload in the contract's
// rejection order:
//  1. invalid_utf8 (raw bytes)
//  2. not_json (BOM, syntax error, trailing data)
//  3. not_object
//  4. duplicate_key (compared after escape decoding)
//  5. unknown_key, then missing_key
//  6. wrong_type (guidance_milli must be an integer without fraction or exponent)
//  7. invalid_utf8 (unpaired surrogate escape in any string)
//  8. prompt_empty, then seed_format, then seed_range, then guidance_range
func ParseOrderInput(raw []byte) (OrderInput, error) {
	return parseOrderInputWithGuidanceBounds(raw, 1001, 20000, "(1000, 20000]")
}

// ParseOrderInputForEntry validates the 4-member diffusion order input using entry-specific
// guidance_milli bounds: entries with profile "ivc4", cfg_rule "none", or explicit
// guidance_milli_min / guidance_milli_max use those inclusive bounds (defaulting to [1000, 20000]
// for ivc4 / cfg_rule="none"), while standard ivc1/2/3 entries retain (1000, 20000].
func ParseOrderInputForEntry(raw []byte, entry Entry) (OrderInput, error) {
	minG := int64(1001)
	maxG := int64(20000)
	rangeDesc := "(1000, 20000]"
	if entry.IsIVC4() || entry.CFGRule == "none" {
		minG = 1000
		rangeDesc = "[1000, 20000]"
	}
	if entry.GuidanceMilliMin > 0 {
		minG = int64(entry.GuidanceMilliMin)
		rangeDesc = fmt.Sprintf("[%d, %d]", minG, maxG)
	}
	if entry.GuidanceMilliMax > 0 {
		maxG = int64(entry.GuidanceMilliMax)
		rangeDesc = fmt.Sprintf("[%d, %d]", minG, maxG)
	}
	return parseOrderInputWithGuidanceBounds(raw, minG, maxG, rangeDesc)
}

func parseOrderInputWithGuidanceBounds(raw []byte, minGuidance, maxGuidance int64, rangeDesc string) (OrderInput, error) {
	if !utf8.Valid(raw) {
		return OrderInput{}, &InputError{Code: "invalid_utf8", Detail: "input bytes are not valid UTF-8"}
	}
	p := jsonParser{src: raw}
	val, err := p.parseValue()
	if err != nil {
		return OrderInput{}, &InputError{Code: "not_json", Detail: err.Error()}
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return OrderInput{}, &InputError{Code: "not_json", Detail: "trailing data after JSON value"}
	}
	obj, ok := val.(*jsonObject)
	if !ok {
		return OrderInput{}, &InputError{Code: "not_object", Detail: "input must be a JSON object"}
	}

	members := make(map[string]jsonMember, len(obj.members))
	for _, m := range obj.members {
		if _, exists := members[m.key]; exists {
			return OrderInput{}, &InputError{Code: "duplicate_key", Detail: fmt.Sprintf("duplicate member %q", m.key)}
		}
		members[m.key] = m
	}

	for _, m := range obj.members {
		switch m.key {
		case "prompt", "negative_prompt", "seed", "guidance_milli":
		default:
			return OrderInput{}, &InputError{Code: "unknown_key", Detail: fmt.Sprintf("unknown member %q", m.key)}
		}
	}
	for _, required := range []string{"prompt", "negative_prompt", "seed", "guidance_milli"} {
		if _, exists := members[required]; !exists {
			return OrderInput{}, &InputError{Code: "missing_key", Detail: fmt.Sprintf("missing member %q", required)}
		}
	}

	promptStr, ok := members["prompt"].val.(jsonString)
	if !ok {
		return OrderInput{}, &InputError{Code: "wrong_type", Detail: "prompt must be a string"}
	}
	negStr, ok := members["negative_prompt"].val.(jsonString)
	if !ok {
		return OrderInput{}, &InputError{Code: "wrong_type", Detail: "negative_prompt must be a string"}
	}
	seedStr, ok := members["seed"].val.(jsonString)
	if !ok {
		return OrderInput{}, &InputError{Code: "wrong_type", Detail: "seed must be a string"}
	}
	guidanceNum, ok := members["guidance_milli"].val.(jsonNumber)
	if !ok || !guidanceNum.isInteger() {
		return OrderInput{}, &InputError{Code: "wrong_type", Detail: "guidance_milli must be a JSON integer"}
	}

	// Step 7: unpaired surrogates in any key or string value.
	for _, m := range obj.members {
		if m.keyBadSurrogate {
			return OrderInput{}, &InputError{Code: "invalid_utf8", Detail: "unpaired surrogate in object key"}
		}
	}
	if promptStr.badSurrogate || negStr.badSurrogate || seedStr.badSurrogate {
		return OrderInput{}, &InputError{Code: "invalid_utf8", Detail: "unpaired surrogate in string value"}
	}

	// Step 8: prompt_empty -> seed_format -> seed_range -> guidance_range.
	if promptStr.value == "" {
		return OrderInput{}, &InputError{Code: "prompt_empty", Detail: "prompt must not be empty"}
	}
	if !isCanonicalUnsignedDecimal(seedStr.value) {
		return OrderInput{}, &InputError{Code: "seed_format", Detail: "seed must be a canonical unsigned decimal string"}
	}
	seedVal, err := strconv.ParseUint(seedStr.value, 10, 64)
	if err != nil || seedVal > math.MaxInt64 {
		return OrderInput{}, &InputError{Code: "seed_range", Detail: "seed must be in [0, 2^63)"}
	}
	guidanceVal, err := strconv.ParseInt(guidanceNum.raw, 10, 64)
	if err != nil || guidanceVal < minGuidance || guidanceVal > maxGuidance {
		return OrderInput{}, &InputError{Code: "guidance_range", Detail: "guidance_milli must be in " + rangeDesc}
	}

	return OrderInput{
		Prompt:         promptStr.value,
		NegativePrompt: negStr.value,
		Seed:           int64(seedVal),
		GuidanceMilli:  guidanceVal,
	}, nil
}

func isCanonicalUnsignedDecimal(s string) bool {
	if len(s) == 0 {
		return false
	}
	if len(s) > 1 && s[0] == '0' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Strict RFC 8259 JSON parser preserving duplicate object keys, raw number tokens,
// and unpaired UTF-16 surrogate escapes so rejection order matches the contract exactly.

type jsonObject struct {
	members []jsonMember
}

type jsonMember struct {
	key             string
	keyBadSurrogate bool
	val             any
}

type jsonString struct {
	value        string
	badSurrogate bool
}

type jsonNumber struct {
	raw string
}

func (n jsonNumber) isInteger() bool {
	for i := 0; i < len(n.raw); i++ {
		if n.raw[i] == '.' || n.raw[i] == 'e' || n.raw[i] == 'E' {
			return false
		}
	}
	return true
}

type jsonParser struct {
	src   []byte
	pos   int
	depth int
}

const maxJSONDepth = 64

func (p *jsonParser) skipWS() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\r', '\n':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) parseValue() (any, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return nil, errors.New("unexpected end of JSON")
	}
	switch p.src[p.pos] {
	case '{':
		return p.parseObject()
	case '[':
		return p.parseArray()
	case '"':
		return p.parseString()
	case 't':
		return p.parseLiteral("true", true)
	case 'f':
		return p.parseLiteral("false", false)
	case 'n':
		return p.parseLiteral("null", nil)
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return p.parseNumber()
	default:
		return nil, fmt.Errorf("unexpected byte 0x%02x at offset %d", p.src[p.pos], p.pos)
	}
}

func (p *jsonParser) parseLiteral(lit string, val any) (any, error) {
	if p.pos+len(lit) > len(p.src) || string(p.src[p.pos:p.pos+len(lit)]) != lit {
		return nil, fmt.Errorf("invalid literal at offset %d", p.pos)
	}
	p.pos += len(lit)
	return val, nil
}

func (p *jsonParser) parseObject() (*jsonObject, error) {
	if p.depth >= maxJSONDepth {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	p.depth++
	defer func() { p.depth-- }()

	p.pos++ // '{'
	p.skipWS()
	obj := &jsonObject{}
	if p.pos < len(p.src) && p.src[p.pos] == '}' {
		p.pos++
		return obj, nil
	}
	for {
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '"' {
			return nil, fmt.Errorf("expected object key string at offset %d", p.pos)
		}
		k, err := p.parseString()
		if err != nil {
			return nil, err
		}
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return nil, fmt.Errorf("expected ':' at offset %d", p.pos)
		}
		p.pos++
		v, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		obj.members = append(obj.members, jsonMember{
			key:             k.value,
			keyBadSurrogate: k.badSurrogate,
			val:             v,
		})
		p.skipWS()
		if p.pos >= len(p.src) {
			return nil, errors.New("unterminated object")
		}
		switch p.src[p.pos] {
		case ',':
			p.pos++
		case '}':
			p.pos++
			return obj, nil
		default:
			return nil, fmt.Errorf("expected ',' or '}' at offset %d", p.pos)
		}
	}
}

func (p *jsonParser) parseArray() ([]any, error) {
	if p.depth >= maxJSONDepth {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	p.depth++
	defer func() { p.depth-- }()

	p.pos++ // '['
	p.skipWS()
	var arr []any
	if p.pos < len(p.src) && p.src[p.pos] == ']' {
		p.pos++
		return arr, nil
	}
	for {
		v, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		arr = append(arr, v)
		p.skipWS()
		if p.pos >= len(p.src) {
			return nil, errors.New("unterminated array")
		}
		switch p.src[p.pos] {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return arr, nil
		default:
			return nil, fmt.Errorf("expected ',' or ']' at offset %d", p.pos)
		}
	}
}

func (p *jsonParser) parseString() (jsonString, error) {
	p.pos++ // '"'
	var out []byte
	badSurrogate := false
	for p.pos < len(p.src) {
		b := p.src[p.pos]
		if b == '"' {
			p.pos++
			return jsonString{value: string(out), badSurrogate: badSurrogate}, nil
		}
		if b < 0x20 {
			return jsonString{}, fmt.Errorf("unescaped control character 0x%02x in string", b)
		}
		if b != '\\' {
			out = append(out, b)
			p.pos++
			continue
		}
		p.pos++
		if p.pos >= len(p.src) {
			return jsonString{}, errors.New("unterminated escape sequence")
		}
		esc := p.src[p.pos]
		p.pos++
		switch esc {
		case '"', '\\', '/':
			out = append(out, esc)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			u1, err := p.parseHex4()
			if err != nil {
				return jsonString{}, err
			}
			if utf16.IsSurrogate(rune(u1)) {
				if u1 >= 0xD800 && u1 <= 0xDBFF &&
					p.pos+6 <= len(p.src) && p.src[p.pos] == '\\' && p.src[p.pos+1] == 'u' {
					saved := p.pos
					p.pos += 2
					u2, err := p.parseHex4()
					if err != nil {
						return jsonString{}, err
					}
					if u2 >= 0xDC00 && u2 <= 0xDFFF {
						r := utf16.DecodeRune(rune(u1), rune(u2))
						out = utf8.AppendRune(out, r)
						continue
					}
					// Not a low surrogate: rewind so the next \u is parsed normally and flag unpaired high surrogate.
					p.pos = saved
				}
				badSurrogate = true
				out = utf8.AppendRune(out, utf8.RuneError)
				continue
			}
			out = utf8.AppendRune(out, rune(u1))
		default:
			return jsonString{}, fmt.Errorf("invalid escape \\%c", esc)
		}
	}
	return jsonString{}, errors.New("unterminated string")
}

func (p *jsonParser) parseHex4() (uint16, error) {
	if p.pos+4 > len(p.src) {
		return 0, errors.New("truncated \\u escape")
	}
	var v uint16
	for i := 0; i < 4; i++ {
		c := p.src[p.pos+i]
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			v |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= uint16(c-'A') + 10
		default:
			return 0, fmt.Errorf("invalid hex digit %q in \\u escape", c)
		}
	}
	p.pos += 4
	return v, nil
}

func (p *jsonParser) parseNumber() (jsonNumber, error) {
	start := p.pos
	if p.src[p.pos] == '-' {
		p.pos++
		if p.pos >= len(p.src) {
			return jsonNumber{}, errors.New("expected digit after '-'")
		}
	}
	if p.src[p.pos] == '0' {
		p.pos++
	} else if p.src[p.pos] >= '1' && p.src[p.pos] <= '9' {
		p.pos++
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return jsonNumber{}, fmt.Errorf("invalid number at offset %d", p.pos)
	}
	if p.pos < len(p.src) && p.src[p.pos] == '.' {
		p.pos++
		if p.pos >= len(p.src) || p.src[p.pos] < '0' || p.src[p.pos] > '9' {
			return jsonNumber{}, errors.New("expected digit after decimal point")
		}
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	}
	if p.pos < len(p.src) && (p.src[p.pos] == 'e' || p.src[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.src) && (p.src[p.pos] == '+' || p.src[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= len(p.src) || p.src[p.pos] < '0' || p.src[p.pos] > '9' {
			return jsonNumber{}, errors.New("expected exponent digits")
		}
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	}
	return jsonNumber{raw: string(p.src[start:p.pos])}, nil
}
