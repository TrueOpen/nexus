package diffusion

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// LoRA files in image orders (wire docs/ANCHOR_DIFFUSION_LORA_V1.md): an entry whose order_input
// block carries a lora block of form imgvid-lora-v1 takes a six-member input, the five members of
// imgvid-ref-v1 plus loras, a list of {sha256, scale_milli} in application order. The files are not
// in the input; the order names them by the SHA-256 of their canonical bytes.

// LoraForm is the only lora block form.
const LoraForm = "imgvid-lora-v1"

// LoraSpec is the order_input.lora block of a registry entry: the parts a Builder checks orders
// against. The apply rule and the file rules are the checker's.
type LoraSpec struct {
	Form          string
	MaxLoras      int
	ScaleMilliMin int64
	ScaleMilliMax int64
}

// LoRA is one element of an order's loras list.
type LoRA struct {
	SHA256     string
	ScaleMilli int64
}

// The refusal codes LoRA orders add (sections 2, 4 and 5.2).
const (
	InputLoraHashFormat = "lora_hash_format"
	InputLoraScaleRange = "lora_scale_range"
	InputLoraDuplicate  = "lora_duplicate"
	InputLoraCount      = "lora_count"
	RequestLoraCount    = "lora_count"
	// RequestLoraUnavailable: the dispatch Builder's LoRA store does not hold a file the order names.
	RequestLoraUnavailable = "lora_unavailable"
	// RequestLoraFile: the stored file was not checked against the profile's registration.
	RequestLoraFile = "lora_file"
)

func parseLoraSpec(v any) (*LoraSpec, error) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("order_input.lora must be an object")
	}
	form, _ := m["form"].(string)
	if form != LoraForm {
		return nil, fmt.Errorf("order_input.lora.form %q is not supported", form)
	}
	maxLoras, err := parsePositiveInt64(m["max_loras"])
	if err != nil || maxLoras > 1024 {
		return nil, errors.New("order_input.lora.max_loras must be a positive integer")
	}
	smin, err1 := parseInt64(m["scale_milli_min"])
	smax, err2 := parseInt64(m["scale_milli_max"])
	if err1 != nil || err2 != nil || smax < smin {
		return nil, errors.New("order_input.lora.scale_milli_min and scale_milli_max must be integers, min <= max")
	}
	return &LoraSpec{Form: form, MaxLoras: int(maxLoras), ScaleMilliMin: smin, ScaleMilliMax: smax}, nil
}

func parseInt64(v any) (int64, error) {
	num, ok := v.(json.Number)
	if !ok || strings.ContainsAny(string(num), ".eE") {
		return 0, errors.New("must be an integer")
	}
	return strconv.ParseInt(string(num), 10, 64)
}

// lorasElements reads the loras member's elements: nil, false when the member is not an array of
// objects with exactly the members sha256 (a string) and scale_milli (an integer, no fraction or
// exponent), each once. The scale stays a raw token here; its range is checked later.
func lorasElements(v any) ([]loraElement, bool) {
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]loraElement, 0, len(arr))
	for _, item := range arr {
		obj, ok := item.(*jsonObject)
		if !ok || len(obj.members) != 2 {
			return nil, false
		}
		var el loraElement
		var haveHash, haveScale bool
		for _, m := range obj.members {
			switch m.key {
			case "sha256":
				s, ok := m.val.(jsonString)
				if !ok || haveHash {
					return nil, false
				}
				el.sha256, haveHash = s.value, true
			case "scale_milli":
				n, ok := m.val.(jsonNumber)
				if !ok || !n.isInteger() || haveScale {
					return nil, false
				}
				el.scale, haveScale = n.raw, true
			default:
				return nil, false
			}
		}
		if !haveHash || !haveScale {
			return nil, false
		}
		out = append(out, el)
	}
	return out, true
}

type loraElement struct {
	sha256 string
	scale  string
}

// checkLoras applies the LoRA rules of section 2 after the reference images, each over the whole
// array: lora_hash_format, lora_scale_range, lora_duplicate, lora_count.
func checkLoras(els []loraElement, spec *LoraSpec) ([]LoRA, error) {
	for i, el := range els {
		if !isLowerHex64(el.sha256) {
			return nil, &InputError{Code: InputLoraHashFormat, Detail: fmt.Sprintf("loras[%d].sha256 must be 64 lowercase hex digits", i)}
		}
	}
	out := make([]LoRA, 0, len(els))
	for i, el := range els {
		// An integer beyond 64 bits is outside every range.
		v, err := strconv.ParseInt(el.scale, 10, 64)
		if err != nil || v < spec.ScaleMilliMin || v > spec.ScaleMilliMax {
			return nil, &InputError{Code: InputLoraScaleRange,
				Detail: fmt.Sprintf("loras[%d].scale_milli must be in [%d, %d]", i, spec.ScaleMilliMin, spec.ScaleMilliMax)}
		}
		out = append(out, LoRA{SHA256: el.sha256, ScaleMilli: v})
	}
	seen := make(map[string]struct{}, len(out))
	for _, l := range out {
		if _, dup := seen[l.SHA256]; dup {
			return nil, &InputError{Code: InputLoraDuplicate, Detail: "the same LoRA file twice"}
		}
		seen[l.SHA256] = struct{}{}
	}
	if len(out) > spec.MaxLoras {
		return nil, &InputError{Code: InputLoraCount, Detail: fmt.Sprintf("at most %d LoRAs", spec.MaxLoras)}
	}
	return out, nil
}
