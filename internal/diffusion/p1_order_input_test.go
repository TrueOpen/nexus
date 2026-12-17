package diffusion

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"strings"
	"testing"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
)

// testdata/p1_registry_eb3ffdf7.json is the public testnet P1 registration (TrueOpen/public-model-registry
// models/testnet/image-p1-pro6000s/registry.json, SHA-256 eb3ffdf7...), Illustrious-XL 2.0 with
// negative_prompt "nullable", reference.format "image-10mb" and a lora block with an entry lora_whitelist.
const (
	p1RegistrySHA256   = "eb3ffdf79d229f738002aa52d96ff3ef21421ef41217b11e511a4f904cb58062"
	p1EnvClassID       = "5bba45aef0bb4959511e3ccd69dbe27aa3ec85e4a9e4b055ed995c660600cd84"
	p1RegistrationHash = "dd414c618f62c210499898aa92837237653e74c92a0fe7138f3b852148d26319"
	p1Watercolor       = "d375ae7e68e1377305c168b0550a0fda33925421f570f87870fb19278786e9ac"
	p1PixelArt         = "4234637cb80c998f41e348e6a6cb6bc20d8d038b2b0f256b6129b3b5e353eef7"
	p1ToyFace          = "ae0aa87c559a6deb32057a25806fd266b5e6bfd0b6816d02c70c9b86cb8a62a3"
	p1Ikea             = "d0e5fcbe1e6e2a364011bf27a66e8a40c05d02195d3e422cc393436388b8da17"

	// testdata/video_pro6000s_testnet_registry.json is the public testnet video registration (Wan 2.2 I2V A14B).
	videoRegistrySHA256   = "124c76c4e7fc3010f9335e871c3df7ca62731a297e183b29073032e22348e970"
	videoEnvClassID       = "df8b488f7b0a1a05bfbdd5770f8bdcb175e10f9671adffa4bdaf728044386095"
	videoRegistrationHash = "2afc28f4af264b9731d7c965b265c4e22a9c615e4fdc11b40526b088024d3c52"
)

func loadRegistryEntry(t *testing.T, file, sha, entry, env, reg string) Entry {
	t.Helper()
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	e, err := ParseRegistry(raw, sha, entry, env, reg)
	if err != nil {
		t.Fatalf("ParseRegistry(%s): %v", file, err)
	}
	return e
}

func p1Entry(t *testing.T) Entry {
	return loadRegistryEntry(t, "testdata/p1_registry_eb3ffdf7.json", p1RegistrySHA256, "illustrious-xl", p1EnvClassID, p1RegistrationHash)
}

func videoEntry(t *testing.T) Entry {
	return loadRegistryEntry(t, "testdata/video_pro6000s_testnet_registry.json", videoRegistrySHA256, "wan22-i2v-a14b", videoEnvClassID, videoRegistrationHash)
}

func testJPEG(t *testing.T, w, h int) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.RGBA{R: 120, G: 80, B: 200, A: 255})
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 90}); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func testPNG(t *testing.T, w, h int) string {
	t.Helper()
	var buf bytes.Buffer
	if err := png.Encode(&buf, image.NewRGBA(image.Rect(0, 0, w, h))); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func wantInput(t *testing.T, name string, err error, code string) {
	t.Helper()
	var ie *InputError
	if !errors.As(err, &ie) || ie.Code != code {
		t.Fatalf("%s: got %v, want InputError %s", name, err, code)
	}
}

func wantRequest(t *testing.T, name string, err error, code string) {
	t.Helper()
	var re *RequestError
	if !errors.As(err, &re) || re.Code != code {
		t.Fatalf("%s: got %v, want RequestError %s", name, err, code)
	}
}

// The P1 registration parses with its P1 members, as Cortex 4109bf9 reads them.
func TestP1RegistryEntry(t *testing.T) {
	e := p1Entry(t)
	oi := e.OrderInput
	if oi == nil || !oi.IsP1Mode() || !oi.AllowsNullNegativePrompt() || oi.NegativePrompt != "nullable" || oi.NegativePromptEmpty ||
		oi.RefFormat != RefFormatImage10M || oi.RefWidth != 0 || oi.RefMaxBytes != 0 || oi.AllowStrengthMilli || oi.DefaultStrengthMilli != 750 ||
		oi.GuidanceMilliMin != 7000 || oi.GuidanceMilliMax != 7000 || len(oi.ReferenceRoles) != 0 {
		t.Fatalf("order_input %+v", oi)
	}
	if oi.Lora == nil || !oi.Lora.AllowDefaultScale || oi.Lora.MaxLoras != 4 || oi.Lora.ScaleMilliMin != 50 || oi.Lora.ScaleMilliMax != 1500 {
		t.Fatalf("lora %+v", oi.Lora)
	}
	if !e.HasLoraWhitelist || len(e.LoraWhitelist) != 4 || e.WorkerModel != "illustrious-xl" || e.StrengthMilli != 750 || e.MaxSteps != 24 {
		t.Fatalf("entry P1 members: whitelist %v %d worker %q strength %d max_steps %d", e.HasLoraWhitelist, len(e.LoraWhitelist), e.WorkerModel, e.StrengthMilli, e.MaxSteps)
	}
	for i, want := range []string{p1Watercolor, p1PixelArt, p1ToyFace, p1Ikea} {
		if e.LoraWhitelist[i].SHA256 != want || e.LoraWhitelist[i].DefaultScaleMilli != 850 || e.LoraWhitelist[i].MaxScaleMilli != 1500 {
			t.Fatalf("whitelist[%d] %+v", i, e.LoraWhitelist[i])
		}
	}
}

// The order input rules of Cortex 4109bf9 (imgvid ParseRefInput + AssembleRefRequest, the cases of
// r4_p1_v21_test.go TestP1OrderParamsNegativePromptNullVsEmptyStrengthGuidanceMaskAndLoraCatalog),
// on the public P1 registration.
func TestP1OrderInputRules(t *testing.T) {
	e := p1Entry(t)
	img := sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION
	jpg := testJPEG(t, 96, 64)
	check := func(w uint64, body string) (RefOrderInput, []LoRA, error) {
		in, err := ParseRefOrderInput([]byte(body), e.OrderInput)
		if err != nil {
			return in, nil, err
		}
		_, loras, err := e.ResolveRefRequest(w, img, in)
		return in, loras, err
	}

	// null and "" are both accepted and stay apart.
	in, _, err := check(750, `{"prompt":"1girl","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"loras":[]}`)
	if err != nil || !in.NegativePromptNull || in.NegativePrompt != "" {
		t.Fatalf("null negative prompt: %+v %v", in, err)
	}
	in, _, err = check(750, `{"prompt":"1girl","negative_prompt":"","seed":"1","guidance_milli":7000,"reference_images":[],"loras":[]}`)
	if err != nil || in.NegativePromptNull || in.NegativePrompt != "" {
		t.Fatalf("empty negative prompt: %+v %v", in, err)
	}
	in, _, err = check(750, `{"prompt":"1girl","negative_prompt":"blurry","seed":"9223372036854775807","guidance_milli":7000,"reference_images":[],"loras":[]}`)
	if err != nil || in.NegativePrompt != "blurry" || in.Seed != 9223372036854775807 {
		t.Fatalf("negative prompt text: %+v %v", in, err)
	}

	// Refusals, in the rule order.
	for _, c := range []struct {
		name, body, code string
	}{
		{"guidance_not_7000", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":6500,"reference_images":[],"loras":[]}`, "guidance_range"},
		{"strength_not_registered", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"strength_milli":750,"loras":[]}`, "unknown_key"},
		{"mask_key_refused", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":["` + jpg + `"],"mask":"` + jpg + `","loras":[]}`, InputMaskNotSupported},
		{"mask_before_unknown", `{"zzz":1,"mask":"x","prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"loras":[]}`, InputMaskNotSupported},
		{"multi_ref_refused", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":["` + jpg + `","` + jpg + `"],"loras":[]}`, InputMaskNotSupported},
		{"oversized_ref_2049", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":["` + testPNG(t, 2049, 8) + `"],"loras":[]}`, InputReferencePNG},
		{"ref_not_an_image", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":["iVBORw=="],"loras":[]}`, InputReferencePNG},
		{"negative_prompt_number", `{"prompt":"a","negative_prompt":0,"seed":"1","guidance_milli":7000,"reference_images":[],"loras":[]}`, "wrong_type"},
		{"loras_missing", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[]}`, "missing_key"},
		{"lora_hash_upper", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":"` + strings.ToUpper(p1Watercolor) + `"}]}`, InputLoraHashFormat},
		{"lora_scale_over_1500", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":"` + p1Watercolor + `","scale_milli":1501}]}`, InputLoraScaleRange},
		{"lora_scale_under_50", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":"` + p1Watercolor + `","scale_milli":49}]}`, InputLoraScaleRange},
		{"lora_twice", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":"` + p1Watercolor + `"},{"sha256":"` + p1Watercolor + `"}]}`, InputLoraDuplicate},
		{"lora_extra_member", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":"` + p1Watercolor + `","weight":1}]}`, "wrong_type"},
	} {
		_, err := ParseRefOrderInput([]byte(c.body), e.OrderInput)
		wantInput(t, c.name, err, c.code)
	}

	// A single JPEG reference parses (image-10mb), but no open P1 spec takes a reference yet.
	_, _, err = check(750, `{"prompt":"a","negative_prompt":"","seed":"1","guidance_milli":7000,"reference_images":["`+jpg+`"],"loras":[]}`)
	wantRequest(t, "reference on a text-to-image spec", err, RequestReferenceCount)

	// LoRAs from the whitelist: an omitted (or null) strength resolves to default_scale_milli 850.
	_, loras, err := check(850, `{"prompt":"1girl","negative_prompt":"","seed":"1","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":"`+p1Watercolor+`"}]}`)
	if err != nil || len(loras) != 1 || loras[0].SHA256 != p1Watercolor || loras[0].ScaleMilli != 850 {
		t.Fatalf("omitted scale: %+v %v", loras, err)
	}
	_, loras, err = check(850, `{"prompt":"1girl","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":"`+p1Ikea+`","scale_milli":null}]}`)
	if err != nil || len(loras) != 1 || loras[0].ScaleMilli != 850 {
		t.Fatalf("null scale: %+v %v", loras, err)
	}
	_, loras, err = check(1500, `{"prompt":"1girl","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"loras":[{"scale_milli":1200,"sha256":"`+p1PixelArt+`"},{"sha256":"`+p1ToyFace+`","scale_milli":50}]}`)
	if err != nil || len(loras) != 2 || loras[0].SHA256 != p1PixelArt || loras[0].ScaleMilli != 1200 || loras[1].ScaleMilli != 50 {
		t.Fatalf("two LoRAs in application order: %+v %v", loras, err)
	}
	four := `{"prompt":"1girl","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":"` + p1Watercolor + `"},{"sha256":"` + p1PixelArt + `"},{"sha256":"` + p1ToyFace + `"},{"sha256":"` + p1Ikea + `"}]}`
	if _, loras, err = check(3000, four); err != nil || len(loras) != 4 {
		t.Fatalf("four LoRAs at W=3000: %+v %v", loras, err)
	}
	// The LoRA count must be the spec's: W picks the spec.
	_, _, err = check(750, four)
	wantRequest(t, "four LoRAs at W=750", err, RequestLoraCount)
	_, _, err = check(1500, `{"prompt":"1girl","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":"`+p1Watercolor+`"}]}`)
	wantRequest(t, "one LoRA at W=1500", err, RequestLoraCount)
	_, _, err = check(850, `{"prompt":"1girl","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"loras":[]}`)
	wantRequest(t, "no LoRA at W=850", err, RequestLoraCount)
	// A file outside the whitelist has no request.
	_, _, err = check(850, `{"prompt":"1girl","negative_prompt":"","seed":"1","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":"`+strings.Repeat("ab", 32)+`","scale_milli":800}]}`)
	wantRequest(t, "lora not whitelisted", err, RequestLoraNotWhitelisted)
	_, _, err = check(9999, `{"prompt":"1girl","negative_prompt":"","seed":"1","guidance_milli":7000,"reference_images":[],"loras":[]}`)
	wantRequest(t, "unregistered W", err, RequestWorkUnitsNotRegistered)
}

// Whitelist resolution rules (Cortex Entry.ResolveAndValidateOrderLora).
func TestP1ResolveOrderLora(t *testing.T) {
	e := p1Entry(t)
	if s, r := e.ResolveOrderLora(p1Watercolor, 0); s != 850 || r != "" {
		t.Fatalf("default: %d %q", s, r)
	}
	if _, r := e.ResolveOrderLora(strings.Repeat("ef", 32), 800); r != RequestLoraNotWhitelisted {
		t.Fatalf("unlisted: %q", r)
	}
	noDefault := e
	noDefault.LoraWhitelist = []LoraWhitelistItem{{SHA256: p1Watercolor, MaxScaleMilli: 1500, CompatibleModels: []string{"illustrious-xl"}}}
	if _, r := noDefault.ResolveOrderLora(p1Watercolor, 0); r != RequestLoraDefaultScale {
		t.Fatalf("no default: %q", r)
	}
	lowMax := e
	lowMax.LoraWhitelist = []LoraWhitelistItem{{SHA256: p1Watercolor, DefaultScaleMilli: 850, MaxScaleMilli: 900, CompatibleModels: []string{"illustrious-xl"}}}
	if _, r := lowMax.ResolveOrderLora(p1Watercolor, 1000); r != RequestLoraWeightExceeds {
		t.Fatalf("over item max: %q", r)
	}
	other := e
	other.LoraWhitelist = []LoraWhitelistItem{{SHA256: p1Watercolor, DefaultScaleMilli: 850, CompatibleModels: []string{"flux-dev-fp8"}}}
	if _, r := other.ResolveOrderLora(p1Watercolor, 850); r != RequestLoraModelIncompat {
		t.Fatalf("incompatible model: %q", r)
	}
}

// The P1 golden vectors of wire a147c84 (testdata/v1/task/p1_mm7_anchor_tree_v21.json): the text to
// image order inputs are accepted under the P1 registration, read without re-encoding, and their
// input_sha256 is the SHA-256 of these exact bytes (the 0x06 leaf the Worker commits to).
func TestP1WireGoldenOrderInputs(t *testing.T) {
	raw, err := os.ReadFile("testdata/p1_mm7_anchor_tree_v21.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Cases []struct {
			Name        string `json:"name"`
			Input       string `json:"order_input_utf8"`
			InputSHA256 string `json:"input_sha256"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	e := p1Entry(t)
	accepted := 0
	for _, c := range doc.Cases {
		sum := sha256.Sum256([]byte(c.Input))
		if hex.EncodeToString(sum[:]) != c.InputSHA256 {
			t.Fatalf("%s: input_sha256 of the vector bytes", c.Name)
		}
		if strings.Contains(c.Input, `"strength_milli"`) {
			// img2img with a placeholder reference: the public registration registers no strength_milli
			// and no reference spec, so a Builder refuses it before dispatch.
			if _, err := ParseRefOrderInput([]byte(c.Input), e.OrderInput); err == nil {
				t.Fatalf("%s: accepted an img2img vector the registration does not open", c.Name)
			}
			continue
		}
		in, err := ParseRefOrderInput([]byte(c.Input), e.OrderInput)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if _, _, err := e.ResolveRefRequest(750, sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, in); err != nil {
			t.Fatalf("%s: request: %v", c.Name, err)
		}
		accepted++
	}
	if accepted != 2 {
		t.Fatalf("accepted %d text-to-image vectors, want 2", accepted)
	}
}

// Video and every entry without the P1 members are read as before: the testnet video registration
// still refuses a null negative prompt, strength_milli, a mask member and a LoRA list.
func TestVideoOrderInputUnchanged(t *testing.T) {
	e := videoEntry(t)
	oi := e.OrderInput
	if oi == nil || oi.IsP1Mode() || oi.AllowsNullNegativePrompt() || !oi.NegativePromptEmpty || oi.RefFormat != RefFormatPNGRGB8 ||
		oi.RefWidth != 832 || oi.RefHeight != 480 || oi.RefMaxBytes != 2900000 || oi.Lora != nil || e.HasLoraWhitelist {
		t.Fatalf("video entry %+v / %+v", e, oi)
	}
	vid := sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION
	ref := testPNGRGB8(t, 832, 480)
	base := `"prompt":"a cat","seed":"7","guidance_milli":1000,"reference_images":["` + ref + `"]`
	in, err := ParseRefOrderInput([]byte(`{`+base+`,"negative_prompt":""}`), oi)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.CheckRefRequest(2493, vid, in); err != nil {
		t.Fatalf("video request: %v", err)
	}
	if _, err := e.CheckRefRequest(3428, vid, in); err != nil {
		t.Fatalf("video request W=3428: %v", err)
	}
	for _, c := range []struct{ name, body, code string }{
		{"null negative prompt", `{` + base + `,"negative_prompt":null}`, "wrong_type"},
		{"non-empty negative prompt", `{` + base + `,"negative_prompt":"blurry"}`, InputNegativePromptNotEmpty},
		{"strength_milli", `{` + base + `,"negative_prompt":"","strength_milli":500}`, "unknown_key"},
		{"mask", `{` + base + `,"negative_prompt":"","mask":"x"}`, "unknown_key"},
		{"loras", `{` + base + `,"negative_prompt":"","loras":[]}`, "unknown_key"},
		{"jpeg reference", `{"prompt":"a cat","seed":"7","guidance_milli":1000,"reference_images":["` + testJPEG(t, 832, 480) + `"],"negative_prompt":""}`, InputReferencePNG},
	} {
		_, err := ParseRefOrderInput([]byte(c.body), oi)
		wantInput(t, c.name, err, c.code)
	}
	if eff, err := e.EffectiveDenoiseSteps(e.Specs[0], 1, 0); err != nil || eff != e.Specs[0].Steps {
		t.Fatalf("video effective steps %d %v", eff, err)
	}
}

// An entry with allow_strength_milli takes strength_milli on an img2img order only, in (0, 1000],
// and the effective step count follows Cortex's ensure_min_denoise_steps.
func TestP1StrengthAndEffectiveSteps(t *testing.T) {
	e := p1Entry(t)
	oi := *e.OrderInput
	oi.AllowStrengthMilli = true
	e.OrderInput = &oi
	w := uint64(1234)
	e.Specs = append(e.Specs, Spec{Width: 1024, Height: 1024, Steps: 24, BatchCap: 1, WorkUnits: &w, References: 1})
	jpg := testJPEG(t, 96, 64)
	img := sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION
	for _, c := range []struct{ name, body, code string }{
		{"strength_on_txt2img", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"strength_milli":750,"loras":[]}`, InputStrengthForbidden},
		{"strength_zero", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":["` + jpg + `"],"strength_milli":0,"loras":[]}`, InputStrengthRange},
		{"strength_over_1000", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":["` + jpg + `"],"strength_milli":1001,"loras":[]}`, InputStrengthRange},
		{"strength_fraction", `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":["` + jpg + `"],"strength_milli":0.5,"loras":[]}`, "wrong_type"},
	} {
		_, err := ParseRefOrderInput([]byte(c.body), e.OrderInput)
		wantInput(t, c.name, err, c.code)
	}
	in, err := ParseRefOrderInput([]byte(`{"prompt":"a","negative_prompt":"","seed":"1","guidance_milli":7000,"reference_images":["`+jpg+`"],"strength_milli":500,"loras":[]}`), e.OrderInput)
	if err != nil || in.StrengthMilli != 500 || len(in.References) != 1 {
		t.Fatalf("img2img input: %+v %v", in, err)
	}
	if _, _, err := e.ResolveRefRequest(w, img, in); err != nil {
		t.Fatalf("img2img request: %v", err)
	}
	spec := e.Specs[len(e.Specs)-1]
	for _, c := range []struct {
		strength uint64
		want     uint64
	}{{500, 12}, {750, 18}, {900, 21}, {0, 18}, {1000, 24}} {
		got, err := e.EffectiveDenoiseSteps(spec, 1, c.strength)
		if err != nil || got != c.want {
			t.Fatalf("strength %d: %d %v, want %d", c.strength, got, err, c.want)
		}
	}
	// A tiny strength is lifted by ensure_min_denoise_steps to one step, fewer than the 2 the checker needs.
	two := uint64(2)
	tiny := Spec{Width: 1024, Height: 1024, Steps: 2, BatchCap: 1, WorkUnits: &two, References: 1}
	if got, err := e.EffectiveDenoiseSteps(tiny, 1, 1); err != nil || got >= 2 {
		t.Fatalf("tiny strength: %d %v", got, err)
	}
}

func testPNGRGB8(t *testing.T, w, h int) string {
	t.Helper()
	// An 8-bit RGB PNG with only IHDR, IDAT and IEND (Go's encoder writes RGB for an opaque image).
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for i := range img.Pix {
		if i%4 == 3 {
			img.Pix[i] = 255
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	if err := CheckReferencePNG(buf.Bytes(), uint32(w), uint32(h), 2900000); err != nil {
		t.Fatalf("test PNG is not canonical: %v", err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}
