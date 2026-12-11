package diffusion

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The text input forms of a speech entry (wire docs/ANCHOR_SPEECH_GENERATION_V1.md sections 2 to
// 4): Qwen3-TTS CustomVoice (a registered voice and an optional instruction), VoiceDesign (a
// required voice description) and Base (cloning from a voice profile computed before signing and
// carried in the signed input).
const (
	SpeechInputQwenCustom   = "qwen-custom"
	SpeechInputQwenDesign   = "qwen-design"
	SpeechInputQwenClone    = "qwen-clone"
	SpeechInputQwenCloneCAS = "qwen-clone-cas"

	VoicePromptPolicyADR0047 = "adr0047"
	VoicePromptPolicyLegacy  = "legacy"

	VoicePromptICL  = "icl"
	VoicePromptXVec = "xvec"

	InputInlineVoicePromptForbidden = "inline_voice_prompt_forbidden"
	InputVoicePromptSHA256Invalid   = "voice_prompt_sha256_invalid"
)

// The refusal codes of a text-form request that need the registry, in the order they are checked
// after W and the task type.
const (
	RequestLanguageNotRegistered = "language_not_registered"
	RequestInstructTooLong       = "instruct_too_long"
	RequestSpkEmbDim             = "spk_emb_dim"
	RequestSpkEmbOutOfRange      = "spk_emb_out_of_range"
	RequestRefTextTooLong        = "ref_text_too_long"
	RequestRefFramesOutOfRange   = "ref_frames_out_of_range"
	RequestRefCodesOutOfRange    = "ref_codes_out_of_range"
	RequestVoiceUnavailable      = "voice_unavailable"
	RequestCASOwnerMismatch      = "cas_owner_mismatch"
)

// RequestVoicePromptMalformed is the input code of a voice_prompt that is not one of the two shapes.
const RequestVoicePromptMalformed = "voice_prompt_malformed"

// QwenCodebooks is the number of codes of one reference frame.
const QwenCodebooks = 16

// SpeechUnitsWeighted is the only length unit of the text forms.
const SpeechUnitsWeighted = "weighted-v1"

// IsQwenSpeechForm reports whether a speech input form is one of the text forms.
func IsQwenSpeechForm(form string) bool {
	return form == SpeechInputQwenCustom || form == SpeechInputQwenDesign ||
		form == SpeechInputQwenClone || form == SpeechInputQwenCloneCAS
}

func isQwenCloneForm(form string) bool {
	return form == SpeechInputQwenClone || form == SpeechInputQwenCloneCAS
}

// VoicePrompt is the voice profile of a qwen-clone input with its decoded bytes.
type VoicePrompt struct {
	Mode     string
	SpkEmb   []byte // little-endian bf16
	RefCodes []byte // little-endian u16, frame-major; nil in xvec mode
	RefText  string
}

func qwenMembers(form string, useVoicePromptSHA256 bool) (required, optional []string) {
	switch form {
	case SpeechInputQwenCustom:
		return []string{"text", "language", "voice", "seed"}, []string{"instruct"}
	case SpeechInputQwenDesign:
		return []string{"text", "language", "instruct", "seed"}, nil
	case SpeechInputQwenClone, SpeechInputQwenCloneCAS:
		if useVoicePromptSHA256 {
			return []string{"text", "language", "seed", "voice_prompt_sha256"}, nil
		}
		return []string{"text", "language", "voice_prompt", "seed"}, nil
	}
	return nil, nil
}

// ParseSpeechOrderInputForm validates a speech order input by its entry's input form. The
// phonemes form is ParseSpeechOrderInput. A text form is refused for the first rule broken:
// invalid_utf8, not_json, not_object, duplicate_key (at any depth), unknown_key, missing_key,
// wrong_type, voice_prompt_malformed (a voice prompt member that is not a string), invalid_utf8 (a
// lone surrogate in any string), text_empty, voice_empty, instruct_empty, seed_format, seed_range,
// control_character, reserved_sequence, voice_prompt_malformed, ref_text_empty, spk_emb_encoding,
// spk_emb_not_finite, ref_codes_encoding.
func ParseSpeechOrderInputForm(raw []byte, form string) (SpeechInput, error) {
	return ParseSpeechOrderInputFormWithPolicy(raw, form, "")
}

// ParseSpeechOrderInputFormWithPolicy validates a speech order input by its entry's input form and
// voice_prompt_policy ("", "adr0047", or "legacy").
//   - policy == "adr0047" (or form == "qwen-clone-cas"): forbids inline "voice_prompt"
//     (inline_voice_prompt_forbidden) and requires {"text", "language", "seed", "voice_prompt_sha256"}
//     with 64 lowercase hex characters (voice_prompt_sha256_invalid).
//   - policy == "legacy": enforces v0.4 {"text", "language", "voice_prompt", "seed"}.
//   - policy == "": if the object carries "voice_prompt_sha256" and no "voice_prompt", validates
//     the ADR-0047 4-key form; otherwise enforces v0.4 rules unchanged.
func ParseSpeechOrderInputFormWithPolicy(raw []byte, form, policy string) (SpeechInput, error) {
	if !IsQwenSpeechForm(form) {
		return ParseSpeechOrderInput(raw)
	}
	fail := func(code, detail string) (SpeechInput, error) {
		return SpeechInput{}, &InputError{Code: code, Detail: detail}
	}
	if form == SpeechInputQwenCloneCAS {
		if policy == VoicePromptPolicyLegacy {
			return fail("invalid_policy", "qwen-clone-cas forbids legacy voice_prompt_policy")
		}
		policy = VoicePromptPolicyADR0047
	}
	if policy != "" && policy != VoicePromptPolicyADR0047 && policy != VoicePromptPolicyLegacy {
		return fail("invalid_policy", fmt.Sprintf("unknown voice_prompt_policy %q", policy))
	}
	if !utf8.Valid(raw) {
		return fail("invalid_utf8", "input bytes are not valid UTF-8")
	}
	p := jsonParser{src: raw}
	val, err := p.parseValue()
	if err != nil {
		return fail("not_json", err.Error())
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return fail("not_json", "trailing data after JSON value")
	}
	obj, ok := val.(*jsonObject)
	if !ok {
		return fail("not_object", "input must be a JSON object")
	}
	if duplicateAtAnyDepth(obj) {
		return fail("duplicate_key", "a member name appears twice in one object")
	}
	members := make(map[string]jsonMember, len(obj.members))
	hasVoicePrompt := false
	hasVoicePromptSHA256 := false
	for _, m := range obj.members {
		members[m.key] = m
		if !m.keyBadSurrogate {
			if m.key == "voice_prompt" {
				hasVoicePrompt = true
			} else if m.key == "voice_prompt_sha256" {
				hasVoicePromptSHA256 = true
			}
		}
	}
	useVoicePromptSHA256 := false
	if isQwenCloneForm(form) {
		switch policy {
		case VoicePromptPolicyADR0047:
			if hasVoicePrompt {
				return fail(InputInlineVoicePromptForbidden, "inline voice_prompt is forbidden under ADR-0047; use voice_prompt_sha256")
			}
			useVoicePromptSHA256 = true
		case VoicePromptPolicyLegacy:
			useVoicePromptSHA256 = false
		default:
			useVoicePromptSHA256 = hasVoicePromptSHA256 && !hasVoicePrompt
		}
	}
	required, optional := qwenMembers(form, useVoicePromptSHA256)
	for _, m := range obj.members {
		if m.keyBadSurrogate || (!containsString(required, m.key) && !containsString(optional, m.key)) {
			return fail("unknown_key", fmt.Sprintf("unknown member %q", m.key))
		}
	}
	for _, key := range required {
		if _, exists := members[key]; !exists {
			return fail("missing_key", fmt.Sprintf("missing member %q", key))
		}
	}
	order := append(append([]string{}, required...), optional...)
	texts := map[string]jsonString{}
	var vp *jsonObject
	for _, key := range order {
		m, present := members[key]
		if !present {
			continue
		}
		if key == "voice_prompt" {
			if vp, ok = m.val.(*jsonObject); !ok {
				return fail("wrong_type", "voice_prompt must be an object")
			}
			continue
		}
		text, ok := m.val.(jsonString)
		if !ok {
			return fail("wrong_type", key+" must be a string")
		}
		texts[key] = text
	}
	prompt := map[string]string{}
	if vp != nil {
		for _, m := range vp.members {
			if _, ok := m.val.(jsonString); !ok {
				return fail(RequestVoicePromptMalformed, "every voice_prompt member is a string")
			}
		}
	}
	for _, key := range order {
		if text, ok := texts[key]; ok && text.badSurrogate {
			return fail("invalid_utf8", "unpaired surrogate in string value")
		}
	}
	if vp != nil {
		for _, m := range vp.members {
			if m.keyBadSurrogate || m.val.(jsonString).badSurrogate {
				return fail("invalid_utf8", "unpaired surrogate in voice_prompt")
			}
			prompt[m.key] = m.val.(jsonString).value
		}
	}
	for _, key := range []string{"text", "voice", "instruct"} {
		if text, ok := texts[key]; ok && text.value == "" {
			return fail(key+"_empty", key+" must not be empty")
		}
	}
	seed := texts["seed"].value
	if !isCanonicalUnsignedDecimal(seed) {
		return fail("seed_format", "seed must be a canonical unsigned decimal string")
	}
	seedVal, err := strconv.ParseUint(seed, 10, 64)
	if err != nil || seedVal > math.MaxInt64 {
		return fail("seed_range", "seed must be in [0, 2^63)")
	}
	prose := []string{texts["text"].value}
	if instruct, ok := texts["instruct"]; ok {
		prose = append(prose, instruct.value)
	}
	if refText, ok := prompt["ref_text"]; ok {
		prose = append(prose, refText)
	}
	for _, text := range prose {
		if hasControlCharacter(text) {
			return fail("control_character", "text, instruct and ref_text hold no control character")
		}
	}
	for _, text := range prose {
		if strings.Contains(text, "<|") || strings.Contains(text, "|>") {
			return fail("reserved_sequence", "text, instruct and ref_text hold neither <| nor |>")
		}
	}
	input := SpeechInput{Form: form, Text: texts["text"].value, Language: texts["language"].value, Seed: int64(seedVal)}
	if voice, ok := texts["voice"]; ok {
		input.Voice = voice.value
	}
	if instruct, ok := texts["instruct"]; ok {
		value := instruct.value
		input.Instruct = &value
	}
	if isQwenCloneForm(form) {
		if useVoicePromptSHA256 {
			sha := texts["voice_prompt_sha256"].value
			if !isLowerHex64(sha) {
				return fail(InputVoicePromptSHA256Invalid, "voice_prompt_sha256 must be 64 lowercase hex characters")
			}
			input.VoicePromptSHA256 = sha
		} else {
			parsed, err := parseVoicePrompt(prompt)
			if err != nil {
				return SpeechInput{}, err
			}
			input.VoicePrompt = &parsed
		}
	}
	return input, nil
}

// duplicateAtAnyDepth reports whether any object of the document names a member twice.
func duplicateAtAnyDepth(v any) bool {
	switch t := v.(type) {
	case *jsonObject:
		seen := map[string]bool{}
		for _, m := range t.members {
			key := m.key
			if m.keyBadSurrogate {
				key = "\x00bad:" + key
			}
			if seen[key] || duplicateAtAnyDepth(m.val) {
				return true
			}
			seen[key] = true
		}
	case []any:
		for _, item := range t {
			if duplicateAtAnyDepth(item) {
				return true
			}
		}
	}
	return false
}

func hasControlCharacter(text string) bool {
	for _, r := range text {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7F {
			return true
		}
	}
	return false
}

func parseVoicePrompt(m map[string]string) (VoicePrompt, error) {
	fail := func(code, detail string) (VoicePrompt, error) {
		return VoicePrompt{}, &InputError{Code: code, Detail: detail}
	}
	want := map[string][]string{VoicePromptICL: {"mode", "spk_emb", "ref_codes", "ref_text"}, VoicePromptXVec: {"mode", "spk_emb"}}
	mode := m["mode"]
	keys, ok := want[mode]
	if !ok || len(m) != len(keys) {
		return fail(RequestVoicePromptMalformed, "voice_prompt is {mode: icl, spk_emb, ref_codes, ref_text} or {mode: xvec, spk_emb}")
	}
	for _, key := range keys {
		if _, ok := m[key]; !ok {
			return fail(RequestVoicePromptMalformed, "voice_prompt lacks "+key)
		}
	}
	prompt := VoicePrompt{Mode: mode, RefText: m["ref_text"]}
	if mode == VoicePromptICL && prompt.RefText == "" {
		return fail("ref_text_empty", "an icl prompt carries a non-empty ref_text")
	}
	spk, ok := canonicalBase64(m["spk_emb"])
	if !ok || len(spk) == 0 || len(spk)%2 != 0 {
		return fail("spk_emb_encoding", "spk_emb is canonical padded base64 of bf16 values")
	}
	for i := 0; i < len(spk); i += 2 {
		if binary.LittleEndian.Uint16(spk[i:])&0x7F80 == 0x7F80 {
			return fail("spk_emb_not_finite", fmt.Sprintf("spk_emb value %d is not finite", i/2))
		}
	}
	prompt.SpkEmb = spk
	if mode == VoicePromptICL {
		codes, ok := canonicalBase64(m["ref_codes"])
		if !ok || len(codes) == 0 || len(codes)%(2*QwenCodebooks) != 0 {
			return fail("ref_codes_encoding", "ref_codes is canonical padded base64 of whole frames of 16 u16 codes")
		}
		prompt.RefCodes = codes
	}
	return prompt, nil
}

// canonicalBase64 accepts only the one standard padded encoding of the bytes (RFC 4648 section
// 4): no whitespace, no URL-safe symbols, the last symbol's unused bits zero.
func canonicalBase64(text string) ([]byte, bool) {
	if strings.ContainsAny(text, "\r\n \t") {
		return nil, false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil || base64.StdEncoding.EncodeToString(decoded) != text {
		return nil, false
	}
	return decoded, true
}

// SpeechTextUnits is the weighted length of a text input: a Han ideograph or a decimal digit
// counts 3, a kana or a Hangul letter 2, every other code point 1.
func SpeechTextUnits(text string) uint64 {
	var units uint64
	for _, r := range text {
		units += speechUnitWeight(r)
	}
	return units
}

var (
	speechWeight3 = [][2]rune{
		{0x30, 0x39}, {0xFF10, 0xFF19},
		{0x3400, 0x4DBF}, {0x4E00, 0x9FFF}, {0xF900, 0xFAFF}, {0x20000, 0x3FFFF},
	}
	speechWeight2 = [][2]rune{
		{0x3040, 0x30FF}, {0x31F0, 0x31FF}, {0xFF66, 0xFF9F},
		{0xAC00, 0xD7AF}, {0x1100, 0x11FF}, {0x3130, 0x318F},
	}
)

func speechUnitWeight(r rune) uint64 {
	for _, rr := range speechWeight3 {
		if r >= rr[0] && r <= rr[1] {
			return 3
		}
	}
	for _, rr := range speechWeight2 {
		if r >= rr[0] && r <= rr[1] {
			return 2
		}
	}
	return 1
}

// checkQwenRequest applies the text-form rules that need the registry and returns the input's
// weighted length.
func (e Entry) checkQwenRequest(input SpeechInput) (uint64, error) {
	s := e.Speech
	if input.Form != s.Input {
		return 0, fmt.Errorf("%w: a %q input does not match entry %q's input form %q", ErrInvalidOrder, input.Form, e.Name, s.Input)
	}
	if !containsString(s.Languages, input.Language) {
		return 0, &RequestError{Code: RequestLanguageNotRegistered, Detail: fmt.Sprintf("language %q is not registered by entry %q", input.Language, e.Name)}
	}
	if s.Input == SpeechInputQwenCustom && !containsString(s.Voices, input.Voice) {
		return 0, &RequestError{Code: RequestVoiceNotRegistered, Detail: fmt.Sprintf("voice %q is not registered by entry %q", input.Voice, e.Name)}
	}
	if input.Instruct != nil && SpeechTextUnits(*input.Instruct) > s.InstructMax {
		return 0, &RequestError{Code: RequestInstructTooLong, Detail: fmt.Sprintf("instruct exceeds %d units", s.InstructMax)}
	}
	if isQwenCloneForm(s.Input) {
		effPolicy := s.VoicePromptPolicy
		if s.Input == SpeechInputQwenCloneCAS {
			effPolicy = VoicePromptPolicyADR0047
		}
		if effPolicy == VoicePromptPolicyADR0047 && input.VoicePrompt != nil {
			return 0, &InputError{Code: InputInlineVoicePromptForbidden, Detail: "inline voice_prompt is forbidden under ADR-0047"}
		}
		if effPolicy == VoicePromptPolicyLegacy && input.VoicePromptSHA256 != "" {
			return 0, &InputError{Code: "unknown_key", Detail: "unknown member \"voice_prompt_sha256\""}
		}
		if input.VoicePromptSHA256 != "" {
			if !isLowerHex64(input.VoicePromptSHA256) {
				return 0, &InputError{Code: InputVoicePromptSHA256Invalid, Detail: "voice_prompt_sha256 must be 64 lowercase hex characters"}
			}
		} else {
			if input.VoicePrompt == nil {
				return 0, &InputError{Code: RequestVoicePromptMalformed, Detail: "missing voice_prompt"}
			}
			if err := CheckVoicePrompt(*s, *input.VoicePrompt); err != nil {
				return 0, err
			}
		}
	}
	return SpeechTextUnits(input.Text), nil
}

// ParseVoicePromptJSON parses and validates a standalone canonical voice_prompt JSON object
// ({mode: "icl", spk_emb, ref_codes, ref_text} or {mode: "xvec", spk_emb}) stored in MediaCAS
// so CheckVoicePrompt can enforce CPU structural invariants before order dispatch (NX-S2).
func ParseVoicePromptJSON(raw []byte) (VoicePrompt, error) {
	fail := func(code, detail string) (VoicePrompt, error) {
		return VoicePrompt{}, &RequestError{Code: code, Detail: detail}
	}
	if !utf8.Valid(raw) {
		return fail(RequestVoicePromptMalformed, "voice prompt bytes are not valid UTF-8")
	}
	p := jsonParser{src: raw}
	val, err := p.parseValue()
	if err != nil {
		return fail(RequestVoicePromptMalformed, err.Error())
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return fail(RequestVoicePromptMalformed, "trailing data after voice prompt JSON")
	}
	vp, ok := val.(*jsonObject)
	if !ok || duplicateAtAnyDepth(vp) {
		return fail(RequestVoicePromptMalformed, "voice prompt must be a JSON object without duplicate keys")
	}
	prompt := make(map[string]string, len(vp.members))
	for _, m := range vp.members {
		str, isStr := m.val.(jsonString)
		if !isStr || m.keyBadSurrogate || str.badSurrogate {
			return fail(RequestVoicePromptMalformed, "every voice_prompt member must be a valid UTF-8 string")
		}
		prompt[m.key] = str.value
	}
	if refText, hasRef := prompt["ref_text"]; hasRef {
		if hasControlCharacter(refText) || strings.Contains(refText, "<|") || strings.Contains(refText, "|>") {
			return fail(RequestVoicePromptMalformed, "ref_text contains control character or reserved sequence")
		}
	}
	parsed, err := parseVoicePrompt(prompt)
	if err != nil {
		return VoicePrompt{}, err
	}
	return parsed, nil
}

// CheckVoicePrompt is the CPU structural check of a parsed voice profile against its entry, before
// any order is dispatched: the embedding's size, its magnitude, the transcript's length, the
// reference frames, the codes.
func CheckVoicePrompt(s SpeechParams, p VoicePrompt) error {
	refuse := func(code, detail string) error { return &RequestError{Code: code, Detail: detail} }
	if uint64(len(p.SpkEmb)) != 2*s.SpkEmbDim {
		return refuse(RequestSpkEmbDim, fmt.Sprintf("spk_emb is %d bytes, want %d", len(p.SpkEmb), 2*s.SpkEmbDim))
	}
	for i := 0; i+1 < len(p.SpkEmb); i += 2 {
		v := float64(math.Float32frombits(uint32(binary.LittleEndian.Uint16(p.SpkEmb[i:])) << 16))
		if math.Abs(v) > float64(s.SpkEmbAbsMax) {
			return refuse(RequestSpkEmbOutOfRange, fmt.Sprintf("spk_emb value %d exceeds %d", i/2, s.SpkEmbAbsMax))
		}
	}
	if p.Mode != VoicePromptICL {
		return nil
	}
	if SpeechTextUnits(p.RefText) > s.RefTextMaxUnits {
		return refuse(RequestRefTextTooLong, fmt.Sprintf("ref_text exceeds %d units", s.RefTextMaxUnits))
	}
	frames := uint64(len(p.RefCodes)) / (2 * QwenCodebooks)
	if frames < s.RefFramesMin || frames > s.RefFramesMax {
		return refuse(RequestRefFramesOutOfRange, fmt.Sprintf("%d reference frames, want [%d, %d]", frames, s.RefFramesMin, s.RefFramesMax))
	}
	for i := 0; i+1 < len(p.RefCodes); i += 2 {
		if uint64(binary.LittleEndian.Uint16(p.RefCodes[i:])) >= s.CodebookSize {
			return refuse(RequestRefCodesOutOfRange, fmt.Sprintf("ref code %d is outside the codebook", i/2))
		}
	}
	return nil
}

// parseQwenSpeechParams reads the members of a text-form speech block.
func parseQwenSpeechParams(name string, m map[string]any, params *SpeechParams) error {
	strs := func(key string, required bool) ([]string, error) {
		raw, present := m[key]
		if !present || raw == nil {
			if required {
				return nil, fmt.Errorf("registry entry %q speech.%s must be a non-empty array", name, key)
			}
			return nil, nil
		}
		list, ok := raw.([]any)
		if !ok || (required && len(list) == 0) {
			return nil, fmt.Errorf("registry entry %q speech.%s must be a non-empty array", name, key)
		}
		out := make([]string, 0, len(list))
		for i, item := range list {
			text, ok := item.(string)
			if !ok || text == "" || containsString(out, text) {
				return nil, fmt.Errorf("registry entry %q speech.%s[%d] must be a distinct non-empty string", name, key, i)
			}
			out = append(out, text)
		}
		return out, nil
	}
	positive := func(key string) (uint64, error) {
		n, err := parsePositiveUint64(m[key])
		if err != nil {
			return 0, fmt.Errorf("registry entry %q speech.%s: %w", name, key, err)
		}
		return n, nil
	}
	var err error
	if units, _ := m["units"].(string); units != SpeechUnitsWeighted {
		return fmt.Errorf("registry entry %q speech.units must be %q", name, SpeechUnitsWeighted)
	}
	if alphabet, _ := m["alphabet"].(string); alphabet != "" {
		return fmt.Errorf("registry entry %q speech input %q registers no alphabet", name, params.Input)
	}
	if params.Languages, err = strs("languages", true); err != nil {
		return err
	}
	if params.Voices, err = strs("voices", params.Input == SpeechInputQwenCustom); err != nil {
		return err
	}
	if params.Input != SpeechInputQwenCustom && len(params.Voices) != 0 {
		return fmt.Errorf("registry entry %q speech input %q registers no voices", name, params.Input)
	}
	if rawPolicy, present := m["voice_prompt_policy"]; present && rawPolicy != nil {
		policy, ok := rawPolicy.(string)
		if !ok || (policy != "" && policy != VoicePromptPolicyADR0047 && policy != VoicePromptPolicyLegacy) {
			return fmt.Errorf("registry entry %q speech.voice_prompt_policy must be %q or %q", name, VoicePromptPolicyADR0047, VoicePromptPolicyLegacy)
		}
		if !isQwenCloneForm(params.Input) && policy != "" {
			return fmt.Errorf("registry entry %q speech input %q registers no voice_prompt_policy", name, params.Input)
		}
		if params.Input == SpeechInputQwenCloneCAS && policy == VoicePromptPolicyLegacy {
			return fmt.Errorf("registry entry %q speech input %q forbids legacy voice_prompt_policy", name, params.Input)
		}
		params.VoicePromptPolicy = policy
	}
	if params.Input == SpeechInputQwenCloneCAS && params.VoicePromptPolicy == "" {
		params.VoicePromptPolicy = VoicePromptPolicyADR0047
	}
	if !isQwenCloneForm(params.Input) {
		params.InstructMax, err = positive("instruct_max_units")
		return err
	}
	isADR0047 := params.VoicePromptPolicy == VoicePromptPolicyADR0047
	optOrReqPositive := func(key string) (uint64, error) {
		if isADR0047 {
			if raw, present := m[key]; !present || raw == nil {
				return 0, nil
			}
		}
		return positive(key)
	}
	if params.SpkEmbDim, err = optOrReqPositive("spk_emb_dim"); err != nil {
		return err
	}
	if params.SpkEmbAbsMax, err = optOrReqPositive("spk_emb_abs_max"); err != nil {
		return err
	}
	if params.CodebookSize, err = optOrReqPositive("codebook_size"); err != nil {
		return err
	}
	if params.RefTextMaxUnits, err = optOrReqPositive("ref_text_max_units"); err != nil {
		return err
	}
	if rawFrames, present := m["ref_frames"]; !isADR0047 || (present && rawFrames != nil) {
		frames, ok := rawFrames.([]any)
		if !ok || len(frames) != 2 {
			return fmt.Errorf("registry entry %q speech.ref_frames must be [min, max]", name)
		}
		if params.RefFramesMin, err = parsePositiveUint64(frames[0]); err != nil {
			return fmt.Errorf("registry entry %q speech.ref_frames: %w", name, err)
		}
		if params.RefFramesMax, err = parsePositiveUint64(frames[1]); err != nil || params.RefFramesMax < params.RefFramesMin {
			return fmt.Errorf("registry entry %q speech.ref_frames must be [min, max] with 0 < min <= max", name)
		}
	}
	if params.SpkEmbDim > 1<<16 || params.CodebookSize > 1<<16 {
		return fmt.Errorf("registry entry %q speech voice profile shape out of range", name)
	}
	return nil
}
