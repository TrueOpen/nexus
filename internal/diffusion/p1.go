package diffusion

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/jpeg" // reference image header decoding (image-10mb)
	_ "image/png"  // reference image header decoding (image-10mb)
	"math"
	"strconv"
	"strings"
)

// P1 image entries (Illustrious-XL 2.0 and later SDXL-class image profiles, Cortex imgvid
// effective_steps.go / reference.go / order.go): an order_input block may register
// negative_prompt "nullable" (a JSON null negative prompt means "use the registered
// default_negative_prompt", which is not the same as ""), img2img strength, flexible reference
// images ("image-10mb") and a lora block whose LoRAs are picked by SHA-256 from the entry's own
// lora_whitelist. Every rule here is gated on those registered members: an entry without them is
// read exactly as before.

const (
	// RefFormatPNGRGB8 is the canonical reference PNG of wire ANCHOR_DIFFUSION_REFERENCE_IMAGES_V1 section 3.2.
	RefFormatPNGRGB8 = "png-rgb8"
	// RefFormatImage10M is the P1 flexible reference image: PNG, JPEG or WebP, at most 10 MiB and 2048x2048 by default.
	RefFormatImage10M = "image-10mb"

	// DefaultP1MaxSteps is the registered scheduler step ceiling when an entry registers no max_steps.
	DefaultP1MaxSteps uint64 = 50
	// DefaultP1StrengthMilli is the img2img strength (0.75) when neither the order nor the entry names one.
	DefaultP1StrengthMilli uint64 = 750
	// DefaultP1RefMaxDim is the image-10mb width and height ceiling when the entry registers 0.
	DefaultP1RefMaxDim uint32 = 2048
	// DefaultP1RefMaxBytes is the image-10mb byte ceiling when the entry registers 0.
	DefaultP1RefMaxBytes = 10 << 20
)

// The refusal codes P1 entries add (Cortex imgvid effective_steps.go and order.go).
const (
	InputMaskNotSupported       = "mask_not_supported"
	InputStrengthForbidden      = "strength_milli_requires_reference_image"
	InputStrengthRange          = "strength_range"
	RequestEffectiveStepsTooFew = "effective_steps_too_few"
	RequestLoraNotWhitelisted   = "lora_not_whitelisted"
	RequestLoraModelIncompat    = "lora_model_incompatible"
	RequestLoraDefaultScale     = "lora_default_scale_missing"
	RequestLoraWeightExceeds    = "lora_weight_exceeds_max"
	RequestLoraScaleRange       = "lora_scale_range"
)

// LoraWhitelistItem is one registered LoRA of an entry's lora_whitelist: the file's SHA-256 and
// the strengths an order may give it.
type LoraWhitelistItem struct {
	LoraID            string
	SHA256            string
	DefaultScaleMilli int64
	MaxScaleMilli     int64
	CompatibleModels  []string
}

// parseLoraWhitelist reads lora_whitelist (or registered_lora_whitelist) as Cortex's
// EntryLoraWhitelist.UnmarshalJSON does: a JSON array of items, or an object mapping a SHA-256 or
// a lora_id to an item. present is false for an absent or null member.
func parseLoraWhitelist(v any, where string) (items []LoraWhitelistItem, present bool, err error) {
	switch w := v.(type) {
	case nil:
		return nil, false, nil
	case []any:
		items = make([]LoraWhitelistItem, 0, len(w))
		for i, raw := range w {
			item, err := parseLoraWhitelistItem(raw)
			if err != nil {
				return nil, false, fmt.Errorf("%s[%d]: %w", where, i, err)
			}
			items = append(items, item)
		}
		return items, true, nil
	case map[string]any:
		items = make([]LoraWhitelistItem, 0, len(w))
		for k, raw := range w {
			item, err := parseLoraWhitelistItem(raw)
			if err != nil {
				return nil, false, fmt.Errorf("%s[%q]: %w", where, k, err)
			}
			key := strings.TrimSpace(k)
			if strings.TrimSpace(item.SHA256) == "" && isLowerHex64(strings.ToLower(key)) {
				item.SHA256 = strings.ToLower(key)
			} else if strings.TrimSpace(item.LoraID) == "" {
				item.LoraID = key
			}
			items = append(items, item)
		}
		return items, true, nil
	default:
		return nil, false, fmt.Errorf("%s must be a JSON array or object", where)
	}
}

func parseLoraWhitelistItem(v any) (LoraWhitelistItem, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return LoraWhitelistItem{}, errors.New("item must be an object")
	}
	var item LoraWhitelistItem
	var err error
	if item.LoraID, err = optionalString(m, "lora_id"); err != nil {
		return LoraWhitelistItem{}, err
	}
	if item.SHA256, err = optionalString(m, "sha256"); err != nil {
		return LoraWhitelistItem{}, err
	}
	if item.DefaultScaleMilli, err = optionalInt64(m, "default_scale_milli"); err != nil {
		return LoraWhitelistItem{}, err
	}
	if item.MaxScaleMilli, err = optionalInt64(m, "max_scale_milli"); err != nil {
		return LoraWhitelistItem{}, err
	}
	if raw, present := m["compatible_models"]; present && raw != nil {
		list, ok := raw.([]any)
		if !ok {
			return LoraWhitelistItem{}, errors.New("compatible_models must be an array of strings")
		}
		for _, x := range list {
			s, ok := x.(string)
			if !ok {
				return LoraWhitelistItem{}, errors.New("compatible_models must be an array of strings")
			}
			item.CompatibleModels = append(item.CompatibleModels, s)
		}
	}
	return item, nil
}

func optionalString(m map[string]any, key string) (string, error) {
	raw, present := m[key]
	if !present || raw == nil {
		return "", nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", key)
	}
	return s, nil
}

func optionalInt64(m map[string]any, key string) (int64, error) {
	raw, present := m[key]
	if !present || raw == nil {
		return 0, nil
	}
	n, err := parseInt64(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", key)
	}
	return n, nil
}

func optionalUint64(m map[string]any, key string) (uint64, error) {
	n, err := optionalInt64(m, key)
	if err != nil {
		return 0, err
	}
	if n < 0 {
		return 0, fmt.Errorf("%s must be a non-negative integer", key)
	}
	return uint64(n), nil
}

func optionalBool(m map[string]any, key string) (bool, error) {
	raw, present := m[key]
	if !present || raw == nil {
		return false, nil
	}
	b, ok := raw.(bool)
	if !ok {
		return false, fmt.Errorf("%s must be a boolean", key)
	}
	return b, nil
}

// ResolveOrderLora is Cortex's Entry.ResolveAndValidateOrderLora: it checks one order LoRA against
// the entry's lora_whitelist and lora block, and resolves an omitted strength (scaleMilli 0) from
// the whitelist's default_scale_milli only. It returns the strength the request carries, or the
// refusal code.
func (e Entry) ResolveOrderLora(sha256Hex string, scaleMilli int64) (int64, string) {
	norm := strings.ToLower(strings.TrimSpace(sha256Hex))
	if !isLowerHex64(norm) {
		return 0, InputLoraHashFormat
	}
	if e.HasLoraWhitelist {
		var matched *LoraWhitelistItem
		for i := range e.LoraWhitelist {
			if strings.ToLower(strings.TrimSpace(e.LoraWhitelist[i].SHA256)) == norm {
				matched = &e.LoraWhitelist[i]
				break
			}
		}
		if matched == nil {
			return 0, RequestLoraNotWhitelisted
		}
		if len(matched.CompatibleModels) > 0 {
			var cands []string
			if t := strings.TrimSpace(e.Name); t != "" {
				cands = append(cands, t)
			}
			if wm := strings.TrimSpace(e.WorkerModel); wm != "" {
				cands = append(cands, wm)
			}
			if len(cands) > 0 {
				compatible := false
				for _, allowed := range matched.CompatibleModels {
					for _, c := range cands {
						if strings.TrimSpace(allowed) == c {
							compatible = true
						}
					}
				}
				if !compatible {
					return 0, RequestLoraModelIncompat
				}
			}
		}
		if scaleMilli == 0 {
			if matched.DefaultScaleMilli <= 0 {
				return 0, RequestLoraDefaultScale
			}
			scaleMilli = matched.DefaultScaleMilli
		}
		if scaleMilli <= 0 {
			return 0, RequestLoraScaleRange
		}
		if matched.MaxScaleMilli > 0 && scaleMilli > matched.MaxScaleMilli {
			return 0, RequestLoraWeightExceeds
		}
	} else if scaleMilli <= 0 {
		return 0, RequestLoraDefaultScale
	}
	if e.OrderInput != nil && e.OrderInput.Lora != nil {
		if e.OrderInput.Lora.ScaleMilliMin > 0 && scaleMilli < e.OrderInput.Lora.ScaleMilliMin {
			return 0, RequestLoraScaleRange
		}
		if e.OrderInput.Lora.ScaleMilliMax > 0 && scaleMilli > e.OrderInput.Lora.ScaleMilliMax {
			return 0, RequestLoraScaleRange
		}
	}
	return scaleMilli, ""
}

// EnsureMinDenoiseSteps is Cortex's exact IEEE-754 binary64 port of the Worker's
// pipelines.base.ensure_min_denoise_steps(steps, strength, max_steps).
func EnsureMinDenoiseSteps(steps uint64, strength float64, maxSteps uint64) (uint64, float64, error) {
	if steps < 1 {
		return 0, 0, errors.New("steps must be >= 1")
	}
	if maxSteps < 1 {
		return 0, 0, errors.New("max_steps must be >= 1")
	}
	if math.IsNaN(strength) || math.IsInf(strength, 0) || !(strength > 0.0 && strength <= 1.0) {
		return 0, 0, errors.New("strength must be finite and in (0.0, 1.0]")
	}
	effectiveSteps := steps
	effectiveStrength := strength
	if uint64(float64(effectiveSteps)*effectiveStrength) >= 1 {
		return effectiveSteps, effectiveStrength, nil
	}
	stepCap := effectiveSteps
	if maxSteps > stepCap {
		stepCap = maxSteps
	}
	if uint64(float64(stepCap)*effectiveStrength) >= 1 {
		minSteps := uint64(math.Ceil(1.0 / effectiveStrength))
		clamped := minSteps
		if clamped > stepCap {
			clamped = stepCap
		}
		if clamped > effectiveSteps {
			effectiveSteps = clamped
		}
		if uint64(float64(effectiveSteps)*effectiveStrength) < 1 && effectiveSteps < stepCap {
			effectiveSteps++
		}
	} else {
		effectiveSteps = stepCap
	}
	for uint64(float64(effectiveSteps)*effectiveStrength) < 1 && effectiveStrength < 1.0 {
		candidate := math.Nextafter(1.0/float64(effectiveSteps), math.Inf(1))
		if candidate <= effectiveStrength {
			candidate = math.Nextafter(effectiveStrength, math.Inf(1))
		}
		if candidate > 1.0 {
			candidate = 1.0
		}
		effectiveStrength = candidate
	}
	return effectiveSteps, effectiveStrength, nil
}

// EffectiveDenoiseSteps is Cortex's EffectiveDenoiseSteps for an image or video request of spec
// with references reference images and the order's strengthMilli (0 when it names none): the
// spec's steps for a video, a text-to-image order or an entry without img2img strength, else the
// denoising steps left after ensure_min_denoise_steps and Diffusers' get_timesteps.
func (e Entry) EffectiveDenoiseSteps(spec Spec, references int, strengthMilli uint64) (uint64, error) {
	if spec.Steps == 0 {
		return 0, errors.New("request steps must be >= 1")
	}
	if spec.Frames != nil || references == 0 {
		return spec.Steps, nil
	}
	strength, uses, err := e.img2ImgStrength(strengthMilli)
	if err != nil {
		return 0, err
	}
	if !uses {
		return spec.Steps, nil
	}
	maxSteps := e.MaxSteps
	if maxSteps == 0 {
		maxSteps = DefaultP1MaxSteps
	}
	effSteps, effStrength, err := EnsureMinDenoiseSteps(spec.Steps, strength, maxSteps)
	if err != nil {
		return 0, err
	}
	initTimestep := uint64(float64(effSteps) * effStrength)
	if initTimestep > effSteps {
		initTimestep = effSteps
	}
	return effSteps - (effSteps - initTimestep), nil
}

func (e Entry) img2ImgStrength(strengthMilli uint64) (float64, bool, error) {
	if strengthMilli > 0 {
		if strengthMilli > 1000 {
			return 0, false, fmt.Errorf("strength_milli %d out of (0, 1000]", strengthMilli)
		}
		return float64(strengthMilli) / 1000.0, true, nil
	}
	if e.StrengthMilli > 0 {
		if e.StrengthMilli > 1000 {
			return 0, false, fmt.Errorf("entry strength_milli %d out of (0, 1000]", e.StrengthMilli)
		}
		return float64(e.StrengthMilli) / 1000.0, true, nil
	}
	if e.Strength > 0 {
		return e.Strength, true, nil
	}
	if e.OrderInput != nil {
		if e.OrderInput.DefaultStrengthMilli > 0 {
			if e.OrderInput.DefaultStrengthMilli > 1000 {
				return 0, false, fmt.Errorf("order_input default_strength_milli %d out of (0, 1000]", e.OrderInput.DefaultStrengthMilli)
			}
			return float64(e.OrderInput.DefaultStrengthMilli) / 1000.0, true, nil
		}
		if e.OrderInput.AllowStrengthMilli {
			return float64(DefaultP1StrengthMilli) / 1000.0, true, nil
		}
	}
	return 0, false, nil
}

// CheckReferenceImage10MB is Cortex's check of an image-10mb reference image: not empty, at most
// maxBytes (10 MiB when 0), a PNG, JPEG or WebP whose header gives a size in [1, maxWidth] x
// [1, maxHeight] (2048 when 0).
func CheckReferenceImage10MB(b []byte, maxWidth, maxHeight uint32, maxBytes int) error {
	if maxBytes <= 0 {
		maxBytes = DefaultP1RefMaxBytes
	}
	if maxWidth == 0 {
		maxWidth = DefaultP1RefMaxDim
	}
	if maxHeight == 0 {
		maxHeight = DefaultP1RefMaxDim
	}
	if len(b) == 0 || len(b) > maxBytes {
		return fmt.Errorf("reference image size %d out of bounds (1..%d)", len(b), maxBytes)
	}
	w, h, err := decodeRefImageDimensions(b)
	if err != nil {
		return err
	}
	if w == 0 || h == 0 || w > maxWidth || h > maxHeight {
		return fmt.Errorf("reference image dimensions %dx%d out of bounds (1..%d x 1..%d)", w, h, maxWidth, maxHeight)
	}
	return nil
}

func decodeRefImageDimensions(b []byte) (uint32, uint32, error) {
	if len(b) >= 30 && bytes.Equal(b[0:4], []byte("RIFF")) && bytes.Equal(b[8:12], []byte("WEBP")) {
		switch string(b[12:16]) {
		case "VP8 ":
			if b[23] != 0x9d || b[24] != 0x01 || b[25] != 0x2a {
				return 0, 0, errors.New("malformed WebP VP8 frame tag")
			}
			w := uint32(binary.LittleEndian.Uint16(b[26:28]) & 0x3fff)
			h := uint32(binary.LittleEndian.Uint16(b[28:30]) & 0x3fff)
			return w, h, nil
		case "VP8L":
			if b[20] != 0x2f {
				return 0, 0, errors.New("malformed WebP VP8L signature")
			}
			bits := binary.LittleEndian.Uint32(b[21:25])
			return (bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1, nil
		case "VP8X":
			w := (uint32(b[24]) | uint32(b[25])<<8 | uint32(b[26])<<16) + 1
			h := (uint32(b[27]) | uint32(b[28])<<8 | uint32(b[29])<<16) + 1
			return w, h, nil
		default:
			return 0, 0, errors.New("unsupported WebP chunk")
		}
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(b))
	if err != nil {
		return 0, 0, fmt.Errorf("decode reference image: %w", err)
	}
	if format != "png" && format != "jpeg" {
		return 0, 0, fmt.Errorf("unsupported reference image format %q", format)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 {
		return 0, 0, errors.New("invalid reference image dimensions")
	}
	return uint32(cfg.Width), uint32(cfg.Height), nil
}

// parseNonNegativeFloat reads a registry number (integer or not) as a float64, for entry.strength.
func parseNonNegativeFloat(v any) (float64, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("must be a number")
	}
	f, err := strconv.ParseFloat(string(num), 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
		return 0, errors.New("must be a finite non-negative number")
	}
	return f, nil
}
