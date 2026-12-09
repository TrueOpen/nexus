package diffusion

import (
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
)

// Reference images in image orders (wire docs/ANCHOR_DIFFUSION_REFERENCE_IMAGES_V1.md): a registry
// entry with an order_input block of form imgvid-ref-v1 takes a five-member input, the base input
// plus reference_images, a list of base64 PNGs of one registered size.

// RefInputForm is the only order input form besides the base four-member input.
const RefInputForm = "imgvid-ref-v1"

// OrderInputSpec is a registry entry's order_input block.
type OrderInputSpec struct {
	Form             string
	GuidanceMilliMin int64
	GuidanceMilliMax int64
	// NegativePromptEmpty is true when the entry registers negative_prompt "empty".
	NegativePromptEmpty bool
	RefWidth            uint32
	RefHeight           uint32
	RefMaxBytes         int
	// Lora is the order_input.lora block; nil when the entry takes no LoRA (the five-member input).
	Lora *LoraSpec
}

// RefOrderInput is a validated imgvid-ref-v1 input.
type RefOrderInput struct {
	OrderInput
	// References are the decoded PNG files, in input order.
	References [][]byte
	// Loras are the input's LoRA files in application order (entries with an order_input.lora block).
	Loras []LoRA
}

// The refusal codes the reference form adds to the base input's.
const (
	InputNegativePromptNotEmpty = "negative_prompt_not_empty"
	InputReferenceEncoding      = "reference_encoding"
	InputReferencePNG           = "reference_png"
	RequestReferenceCount       = "reference_count"
)

func parseOrderInputSpec(v any) (*OrderInputSpec, error) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("order_input must be an object")
	}
	form, _ := m["form"].(string)
	if form != RefInputForm {
		return nil, fmt.Errorf("order_input.form %q is not supported", form)
	}
	gmin, err := parsePositiveInt64(m["guidance_milli_min"])
	if err != nil {
		return nil, fmt.Errorf("order_input.guidance_milli_min: %w", err)
	}
	gmax, err := parsePositiveInt64(m["guidance_milli_max"])
	if err != nil || gmax < gmin {
		return nil, errors.New("order_input.guidance_milli_max must be an integer >= guidance_milli_min")
	}
	neg, _ := m["negative_prompt"].(string)
	if neg != "empty" && neg != "any" {
		return nil, fmt.Errorf("order_input.negative_prompt %q is not supported", neg)
	}
	ref, ok := m["reference"].(map[string]any)
	if !ok {
		return nil, errors.New("order_input.reference must be an object")
	}
	if format, _ := ref["format"].(string); format != "png-rgb8" {
		return nil, fmt.Errorf("order_input.reference.format %q is not supported", format)
	}
	w, err1 := parsePositiveInt64(ref["width"])
	h, err2 := parsePositiveInt64(ref["height"])
	maxBytes, err3 := parsePositiveInt64(ref["max_bytes"])
	if err1 != nil || err2 != nil || err3 != nil || w > math.MaxUint16 || h > math.MaxUint16 || maxBytes > MaxDiffusionInputBytes {
		return nil, errors.New("order_input.reference width, height and max_bytes must be positive integers in range")
	}
	lora, err := parseLoraSpec(m["lora"])
	if err != nil {
		return nil, err
	}
	return &OrderInputSpec{Form: form, GuidanceMilliMin: gmin, GuidanceMilliMax: gmax, NegativePromptEmpty: neg == "empty",
		RefWidth: uint32(w), RefHeight: uint32(h), RefMaxBytes: int(maxBytes), Lora: lora}, nil
}

func parseSpecReferences(v any) (uint64, error) {
	if v == nil {
		return 0, nil
	}
	num, ok := v.(json.Number)
	if !ok || strings.ContainsAny(string(num), ".eE") {
		return 0, errors.New("must be an integer")
	}
	n, err := strconv.ParseUint(string(num), 10, 32)
	if err != nil {
		return 0, errors.New("must be a non-negative integer")
	}
	return n, nil
}

// ParseRefOrderInput strictly validates an imgvid-ref-v1 input, refusing it for the first rule
// broken in the contract's order (section 2). When spec has a lora block the input has a sixth
// member, loras (wire docs/ANCHOR_DIFFUSION_LORA_V1.md section 2): it counts for unknown_key and
// missing_key, its type is checked with the other members' types, and its rules follow the
// reference images.
func ParseRefOrderInput(raw []byte, spec *OrderInputSpec) (RefOrderInput, error) {
	if !utf8.Valid(raw) {
		return RefOrderInput{}, &InputError{Code: "invalid_utf8", Detail: "input bytes are not valid UTF-8"}
	}
	p := jsonParser{src: raw}
	val, err := p.parseValue()
	if err != nil {
		return RefOrderInput{}, &InputError{Code: "not_json", Detail: err.Error()}
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return RefOrderInput{}, &InputError{Code: "not_json", Detail: "trailing data after JSON value"}
	}
	obj, ok := val.(*jsonObject)
	if !ok {
		return RefOrderInput{}, &InputError{Code: "not_object", Detail: "input must be a JSON object"}
	}
	keys := []string{"prompt", "negative_prompt", "seed", "guidance_milli", "reference_images"}
	if spec.Lora != nil {
		keys = append(keys, "loras")
	}
	members := make(map[string]jsonMember, len(obj.members))
	for _, m := range obj.members {
		if _, exists := members[m.key]; exists {
			return RefOrderInput{}, &InputError{Code: "duplicate_key", Detail: fmt.Sprintf("duplicate member %q", m.key)}
		}
		members[m.key] = m
	}
	for _, m := range obj.members {
		if !containsString(keys, m.key) {
			return RefOrderInput{}, &InputError{Code: "unknown_key", Detail: fmt.Sprintf("unknown member %q", m.key)}
		}
	}
	for _, k := range keys {
		if _, exists := members[k]; !exists {
			return RefOrderInput{}, &InputError{Code: "missing_key", Detail: fmt.Sprintf("missing member %q", k)}
		}
	}
	promptStr, ok1 := members["prompt"].val.(jsonString)
	negStr, ok2 := members["negative_prompt"].val.(jsonString)
	seedStr, ok3 := members["seed"].val.(jsonString)
	guidanceNum, ok4 := members["guidance_milli"].val.(jsonNumber)
	refArr, ok5 := members["reference_images"].val.([]any)
	if !ok1 || !ok2 || !ok3 || !ok4 || !guidanceNum.isInteger() || !ok5 {
		return RefOrderInput{}, &InputError{Code: "wrong_type", Detail: "member of the wrong type"}
	}
	var loraEls []loraElement
	if spec.Lora != nil {
		var ok bool
		if loraEls, ok = lorasElements(members["loras"].val); !ok {
			return RefOrderInput{}, &InputError{Code: "wrong_type", Detail: "loras must be an array of {sha256, scale_milli}"}
		}
	}
	refStrs := make([]jsonString, 0, len(refArr))
	for _, item := range refArr {
		s, ok := item.(jsonString)
		if !ok {
			return RefOrderInput{}, &InputError{Code: "wrong_type", Detail: "reference_images must be an array of strings"}
		}
		refStrs = append(refStrs, s)
	}
	for _, m := range obj.members {
		if m.keyBadSurrogate {
			return RefOrderInput{}, &InputError{Code: "invalid_utf8", Detail: "unpaired surrogate in object key"}
		}
	}
	if promptStr.badSurrogate || negStr.badSurrogate || seedStr.badSurrogate {
		return RefOrderInput{}, &InputError{Code: "invalid_utf8", Detail: "unpaired surrogate in string value"}
	}
	if promptStr.value == "" {
		return RefOrderInput{}, &InputError{Code: "prompt_empty", Detail: "prompt must not be empty"}
	}
	if !isCanonicalUnsignedDecimal(seedStr.value) {
		return RefOrderInput{}, &InputError{Code: "seed_format", Detail: "seed must be a canonical unsigned decimal string"}
	}
	seedVal, err := strconv.ParseUint(seedStr.value, 10, 64)
	if err != nil || seedVal > math.MaxInt64 {
		return RefOrderInput{}, &InputError{Code: "seed_range", Detail: "seed must be in [0, 2^63)"}
	}
	guidanceVal, err := strconv.ParseInt(guidanceNum.raw, 10, 64)
	if err != nil || guidanceVal < spec.GuidanceMilliMin || guidanceVal > spec.GuidanceMilliMax {
		return RefOrderInput{}, &InputError{Code: "guidance_range",
			Detail: fmt.Sprintf("guidance_milli must be in [%d, %d]", spec.GuidanceMilliMin, spec.GuidanceMilliMax)}
	}
	if spec.NegativePromptEmpty && negStr.value != "" {
		return RefOrderInput{}, &InputError{Code: InputNegativePromptNotEmpty, Detail: "this model takes no negative prompt"}
	}
	refs := make([][]byte, 0, len(refStrs))
	for i, s := range refStrs {
		png, err := decodeReference(s.value, spec)
		if err != nil {
			var ie *InputError
			if errors.As(err, &ie) {
				ie.Detail = fmt.Sprintf("reference_images[%d]: %s", i, ie.Detail)
			}
			return RefOrderInput{}, err
		}
		refs = append(refs, png)
	}
	var loras []LoRA
	if spec.Lora != nil {
		if loras, err = checkLoras(loraEls, spec.Lora); err != nil {
			return RefOrderInput{}, err
		}
	}
	return RefOrderInput{OrderInput: OrderInput{Prompt: promptStr.value, NegativePrompt: negStr.value, Seed: int64(seedVal),
		GuidanceMilli: guidanceVal}, References: refs, Loras: loras}, nil
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// decodeReference applies section 3: canonical standard base64, then the PNG rules.
func decodeReference(s string, spec *OrderInputSpec) ([]byte, error) {
	encErr := &InputError{Code: InputReferenceEncoding, Detail: "not canonical standard base64"}
	if s == "" || len(s)%4 != 0 {
		return nil, encErr
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		alpha := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/'
		if !alpha && !(c == '=' && i >= len(s)-2) {
			return nil, encErr
		}
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || base64.StdEncoding.EncodeToString(b) != s {
		return nil, encErr
	}
	if err := CheckReferencePNG(b, spec.RefWidth, spec.RefHeight, spec.RefMaxBytes); err != nil {
		return nil, &InputError{Code: InputReferencePNG, Detail: err.Error()}
	}
	return b, nil
}

var pngSignature = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}

// CheckReferencePNG applies the PNG rules of section 3.2 to a reference image file.
func CheckReferencePNG(b []byte, width, height uint32, maxBytes int) error {
	if len(b) > maxBytes {
		return fmt.Errorf("larger than %d bytes", maxBytes)
	}
	if !bytes.HasPrefix(b, pngSignature) {
		return errors.New("not a PNG")
	}
	type chunk struct {
		typ  string
		data []byte
	}
	var chunks []chunk
	pos := len(pngSignature)
	for {
		if pos+12 > len(b) {
			return errors.New("truncated chunk")
		}
		n := binary.BigEndian.Uint32(b[pos : pos+4])
		if n > math.MaxInt32 || uint64(pos)+12+uint64(n) > uint64(len(b)) {
			return errors.New("chunk length")
		}
		typ := b[pos+4 : pos+8]
		data := b[pos+8 : pos+8+int(n)]
		crc := crc32.NewIEEE()
		crc.Write(typ)
		crc.Write(data)
		if crc.Sum32() != binary.BigEndian.Uint32(b[pos+8+int(n):pos+12+int(n)]) {
			return errors.New("chunk CRC")
		}
		for _, c := range typ {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
				return errors.New("chunk type")
			}
		}
		chunks = append(chunks, chunk{string(typ), data})
		pos += 12 + int(n)
		if string(typ) == "IEND" {
			break
		}
	}
	if pos != len(b) {
		return errors.New("data after IEND")
	}
	nIHDR, nIEND := 0, 0
	for _, c := range chunks {
		switch c.typ {
		case "IHDR":
			nIHDR++
		case "IEND":
			nIEND++
		}
	}
	if chunks[0].typ != "IHDR" || nIHDR != 1 || nIEND != 1 || len(chunks[len(chunks)-1].data) != 0 {
		return errors.New("IHDR/IEND placement")
	}
	// The canonical reference PNG holds IHDR, IDAT and IEND only: any other chunk, critical or
	// ancillary, well-formed or not, is refused. The step checker's decoder reads ancillary chunks
	// and refuses some malformed ones, and an order it refuses would time out an honest Worker.
	for _, c := range chunks {
		if c.typ != "IHDR" && c.typ != "IDAT" && c.typ != "IEND" {
			return fmt.Errorf("chunk %s not allowed (a reference PNG holds IHDR, IDAT and IEND only)", c.typ)
		}
	}
	ihdr := chunks[0].data
	if len(ihdr) != 13 {
		return errors.New("IHDR length")
	}
	w, h := binary.BigEndian.Uint32(ihdr[0:4]), binary.BigEndian.Uint32(ihdr[4:8])
	if w != width || h != height {
		return fmt.Errorf("size %dx%d, the registered reference size is %dx%d", w, h, width, height)
	}
	if !bytes.Equal(ihdr[8:13], []byte{8, 2, 0, 0, 0}) {
		return errors.New("must be 8-bit RGB, not interlaced")
	}
	first, last := -1, -1
	var idat bytes.Buffer
	for i, c := range chunks {
		if c.typ == "IDAT" {
			if first < 0 {
				first = i
			} else if last != i-1 {
				return errors.New("IDAT chunks missing or not consecutive")
			}
			last = i
			idat.Write(c.data)
		}
	}
	if first < 0 {
		return errors.New("IDAT chunks missing or not consecutive")
	}
	rowLen := 1 + 3*int64(w)
	want := int64(h) * rowLen
	br := bytes.NewReader(idat.Bytes())
	zr, err := zlib.NewReader(br)
	if err != nil {
		return errors.New("image data does not inflate to the image size")
	}
	raw, err := io.ReadAll(io.LimitReader(zr, want+1))
	if err != nil || int64(len(raw)) != want {
		return errors.New("image data does not inflate to the image size")
	}
	// the stream must end exactly here (checksum read, nothing after it)
	rest, err := io.ReadAll(zr)
	if err != nil || len(rest) != 0 || br.Len() != 0 {
		return errors.New("image data does not inflate to the image size")
	}
	if zr.Close() != nil {
		return errors.New("image data does not inflate to the image size")
	}
	for y := int64(0); y < int64(h); y++ {
		if raw[y*rowLen] > 4 {
			return errors.New("row filter type")
		}
	}
	return nil
}

// CheckRefRequest is section 4: the spec W names must take as many references as the input has,
// and (LoRA entries, wire docs/ANCHOR_DIFFUSION_LORA_V1.md section 4) as many LoRAs.
func (e Entry) CheckRefRequest(w uint64, taskType sharedv1.TaskType, input RefOrderInput) (Spec, error) {
	spec, err := e.SpecByWorkUnits(w, taskType)
	if err != nil {
		return Spec{}, err
	}
	if uint64(len(input.References)) != spec.References {
		return Spec{}, &RequestError{Code: RequestReferenceCount,
			Detail: fmt.Sprintf("the spec of W=%d takes %d reference images, the input has %d", w, spec.References, len(input.References))}
	}
	if e.OrderInput != nil && e.OrderInput.Lora != nil && uint64(len(input.Loras)) != spec.Loras {
		return Spec{}, &RequestError{Code: RequestLoraCount,
			Detail: fmt.Sprintf("the spec of W=%d takes %d LoRAs, the input has %d", w, spec.Loras, len(input.Loras))}
	}
	return spec, nil
}
