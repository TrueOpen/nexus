package diffusion

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/hash32text"
)

// IVCRegistryRef is the ivc_registry block of DiffusionModelProfileManifestV1.
type IVCRegistryRef struct {
	RegistryURI    string `json:"registry_uri"`
	RegistrySHA256 string `json:"registry_sha256"`
	Entry          string `json:"entry"`
	ModelID        string `json:"model_id"`
	EnvClassID     string `json:"env_class_id"`
}

// Spec is one generation spec inside a step-checker registry model entry.
type Spec struct {
	Width     int64
	Height    int64
	Frames    *int64
	Steps     uint64
	BatchCap  uint64
	WorkUnits *uint64
	// MaxUnits is the input length tier of a speech spec; zero on image and video specs.
	MaxUnits uint64
	// References is how many reference images an order for this spec takes (imgvid-ref-v1 entries).
	References uint64
	// MaxFrames is the frame cap of a text-form speech spec (zero when not registered).
	MaxFrames uint64
	// MaxChunks is the 30-second audio chunk cap of a speech-transcribe-v1 spec (zero on other entries).
	MaxChunks uint64
	// Loras is how many LoRA files an order for this spec takes (entries with an order_input.lora block).
	Loras uint64
}

// Entry is the verified subset of a step-checker registry model entry that Nexus needs
// for pre-dispatch validation and delivered-file Merkle proof verification.
type Entry struct {
	Name         string
	EnvClassID   string
	ModelID      string // lowercase 64-hex (matches registration_hash)
	Kind         string // "image", "video" or "speech"
	CallsPerStep uint64 // zero on a speech entry
	Specs        []Spec
	// Speech is the entry's speech block; nil unless Kind is "speech".
	Speech *SpeechParams
	// Transcribe is the entry's transcribe block; nil unless speech.input is "speech-transcribe-v1".
	Transcribe *TranscribeParams
	// OrderInput is the entry's order_input block; nil for the base four-member input.
	OrderInput *OrderInputSpec
	// Profile is the optional model profile identifier (e.g. "ivc4" for distilled chunked-3D-VAE video).
	Profile string
	// CFGRule is the optional classifier-free guidance rule (e.g. "none", "batch_uc", "separate").
	CFGRule string
	// BLat is the ivc4 target latent block size (default 2 when Profile == "ivc4").
	BLat uint64
	// WWarmup is the ivc4 causal warmup latent frame count (default 2 when Profile == "ivc4").
	WWarmup uint64
	// GuidanceMilliMin is the optional entry-level minimum guidance_milli (e.g. 1000 for ivc4).
	GuidanceMilliMin uint64
	// GuidanceMilliMax is the optional entry-level maximum guidance_milli (e.g. 20000 for ivc4).
	GuidanceMilliMax uint64
	// WorkerModel is the optional worker_model name (P1 entries, e.g. "illustrious-xl"); LoRA
	// whitelist items' compatible_models are matched against it and the entry name.
	WorkerModel string
	// HasLoraWhitelist is true when the entry registers lora_whitelist (or registered_lora_whitelist),
	// even an empty one: its orders' LoRAs are then picked from LoraWhitelist by SHA-256 and the
	// Worker reads them from its registered local catalog, not from the Builders' LoRA store.
	HasLoraWhitelist bool
	LoraWhitelist    []LoraWhitelistItem
	// StrengthMilli, Strength and MaxSteps are the optional img2img members strength_milli,
	// strength and max_steps (P1), read for the effective denoising step count.
	StrengthMilli uint64
	Strength      float64
	MaxSteps      uint64
}

// IsIVC4 reports whether the entry uses the ivc4 distilled chunked-3D-VAE video protocol.
func (e Entry) IsIVC4() bool { return e.Profile == RuntimeClassIVC4 }

// SpecByWorkUnits finds the open spec whose work_units equals w and matches taskType.
func (e Entry) SpecByWorkUnits(w uint64, taskType sharedv1.TaskType) (Spec, error) {
	if w == 0 {
		return Spec{}, &RequestError{Code: RequestWorkUnitsNotRegistered, Detail: "work units W must be positive"}
	}
	if !IsDiffusionTaskType(taskType) {
		return Spec{}, fmt.Errorf("%w: task_type %s is not a diffusion task type", ErrInvalidOrder, taskType)
	}
	for _, spec := range e.Specs {
		if spec.WorkUnits == nil || *spec.WorkUnits != w {
			continue
		}
		if e.IsTranscribe() != (taskType == sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION) {
			return Spec{}, &RequestError{Code: RequestSpecTaskTypeMismatch,
				Detail: fmt.Sprintf("spec W=%d of entry %q does not match task_type %s", w, e.Name, taskType)}
		}
		if e.IsTranscribe() {
			if spec.MaxChunks == 0 || spec.BatchCap == 0 {
				return Spec{}, fmt.Errorf("%w: registered transcribe spec for W=%d is malformed", ErrInvalidOrder, w)
			}
			return spec, nil
		}
		if e.IsSpeech() != (taskType == sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION) {
			return Spec{}, &RequestError{Code: RequestSpecTaskTypeMismatch,
				Detail: fmt.Sprintf("spec W=%d of a %q entry does not match task_type %s", w, e.Kind, taskType)}
		}
		if e.IsSpeech() {
			if spec.MaxUnits == 0 || spec.BatchCap == 0 {
				return Spec{}, fmt.Errorf("%w: registered spec for W=%d is malformed", ErrInvalidOrder, w)
			}
			return spec, nil
		}
		if spec.Steps < 2 || spec.Width <= 0 || spec.Height <= 0 || spec.BatchCap == 0 {
			return Spec{}, fmt.Errorf("%w: registered spec for W=%d is malformed", ErrInvalidOrder, w)
		}
		switch taskType {
		case sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION:
			if spec.Frames != nil || (e.Kind != "" && e.Kind != "image") {
				return Spec{}, fmt.Errorf("%w: spec W=%d does not match task_type IMAGE_GENERATION", ErrInvalidOrder, w)
			}
		case sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION:
			if spec.Frames == nil || *spec.Frames <= 0 || (e.Kind != "" && e.Kind != "video") {
				return Spec{}, fmt.Errorf("%w: spec W=%d does not match task_type VIDEO_GENERATION", ErrInvalidOrder, w)
			}
		}
		return spec, nil
	}
	return Spec{}, &RequestError{Code: RequestWorkUnitsNotRegistered, Detail: fmt.Sprintf("work units W=%d names no open spec in entry %q", w, e.Name)}
}

// ParseManifest verifies raw DiffusionModelProfileManifestV1 bytes against expectedManifestHash
// and expectedRegistrationHash (both lowercase 64-hex without "0x") and extracts ivc_registry.
func ParseManifest(raw []byte, expectedManifestHash, expectedRegistrationHash string) (IVCRegistryRef, error) {
	if len(raw) == 0 || len(raw) > MaxManifestBytes {
		return IVCRegistryRef{}, fmt.Errorf("diffusion manifest size %d out of range", len(raw))
	}
	if !isLowerHex64(expectedManifestHash) || !isLowerHex64(expectedRegistrationHash) {
		return IVCRegistryRef{}, errors.New("expected manifest_hash and registration_hash must be lowercase 64-hex")
	}
	gotHash := ManifestDigest(raw)
	if hex.EncodeToString(gotHash[:]) != expectedManifestHash {
		return IVCRegistryRef{}, fmt.Errorf("diffusion manifest hash mismatch: got %x, want %s", gotHash, expectedManifestHash)
	}

	var doc struct {
		ManifestVersion int             `json:"manifest_version"`
		IVCRegistry     *IVCRegistryRef `json:"ivc_registry"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(&doc); err != nil {
		return IVCRegistryRef{}, fmt.Errorf("decode diffusion manifest: %w", err)
	}
	if doc.ManifestVersion != 1 {
		return IVCRegistryRef{}, fmt.Errorf("diffusion manifest_version = %d, want 1", doc.ManifestVersion)
	}
	if doc.IVCRegistry == nil {
		return IVCRegistryRef{}, errors.New("diffusion manifest missing ivc_registry")
	}
	ref := *doc.IVCRegistry
	if err := validateRetrievalURI(ref.RegistryURI); err != nil {
		return IVCRegistryRef{}, fmt.Errorf("ivc_registry.registry_uri: %w", err)
	}
	if ref.Entry == "" {
		return IVCRegistryRef{}, errors.New("ivc_registry.entry is required")
	}
	regSHA, ok := hash32text.ToInternal(ref.RegistrySHA256)
	if !ok {
		return IVCRegistryRef{}, errors.New("ivc_registry.registry_sha256 must be 0x + 64 lowercase hex")
	}
	modelID, ok := hash32text.ToInternal(ref.ModelID)
	if !ok {
		return IVCRegistryRef{}, errors.New("ivc_registry.model_id must be 0x + 64 lowercase hex")
	}
	if modelID != expectedRegistrationHash {
		return IVCRegistryRef{}, fmt.Errorf("ivc_registry.model_id %s does not match registration_hash %s", modelID, expectedRegistrationHash)
	}
	if !isLowerHex64(ref.EnvClassID) {
		return IVCRegistryRef{}, errors.New("ivc_registry.env_class_id must be 64 lowercase hex characters")
	}
	ref.RegistrySHA256 = regSHA
	ref.ModelID = modelID
	return ref, nil
}

// ParseRegistry verifies raw step-checker registry bytes against expectedSHA256, recomputes
// env_class_id (if env_class is present) and model_id of entryName, checks equality with
// expectedRegistrationHash, and returns the parsed Entry.
func ParseRegistry(raw []byte, expectedSHA256, entryName, expectedEnvClassID, expectedRegistrationHash string) (Entry, error) {
	if len(raw) == 0 || len(raw) > MaxRegistryBytes {
		return Entry{}, fmt.Errorf("registry size %d out of range", len(raw))
	}
	if !isLowerHex64(expectedSHA256) || !isLowerHex64(expectedRegistrationHash) {
		return Entry{}, errors.New("expected registry_sha256 and registration_hash must be lowercase 64-hex")
	}
	fileSum := sha256.Sum256(raw)
	if hex.EncodeToString(fileSum[:]) != expectedSHA256 {
		return Entry{}, fmt.Errorf("registry sha256 mismatch: got %x, want %s", fileSum, expectedSHA256)
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil {
		return Entry{}, fmt.Errorf("decode registry: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Entry{}, errors.New("registry contains trailing data")
	}
	if format, _ := root["format"].(string); format != RegistryFormatV1 {
		return Entry{}, fmt.Errorf("registry format = %q, want %q", format, RegistryFormatV1)
	}
	envClassID, _ := root["env_class_id"].(string)
	if !isLowerHex64(envClassID) {
		return Entry{}, errors.New("registry env_class_id must be 64 lowercase hex characters")
	}
	if expectedEnvClassID != "" && envClassID != expectedEnvClassID {
		return Entry{}, fmt.Errorf("registry env_class_id %s does not match manifest %s", envClassID, expectedEnvClassID)
	}
	if envClass, present := root["env_class"]; present && envClass != nil {
		computedEnv, err := EnvClassID(envClass)
		if err != nil {
			return Entry{}, fmt.Errorf("registry env_class canonicalization: %w", err)
		}
		if hex.EncodeToString(computedEnv[:]) != envClassID {
			return Entry{}, fmt.Errorf("registry env_class hash %x does not match env_class_id %s", computedEnv, envClassID)
		}
	}
	models, ok := root["models"].(map[string]any)
	if !ok {
		return Entry{}, errors.New("registry missing models object")
	}
	rawEntry, exists := models[entryName]
	if !exists {
		return Entry{}, fmt.Errorf("registry missing model entry %q", entryName)
	}
	computedModelID, err := ModelID(envClassID, rawEntry)
	if err != nil {
		return Entry{}, fmt.Errorf("registry model_id(%q): %w", entryName, err)
	}
	if hex.EncodeToString(computedModelID[:]) != expectedRegistrationHash {
		return Entry{}, fmt.Errorf("registry model_id(%q) = %x, want registration_hash %s", entryName, computedModelID, expectedRegistrationHash)
	}
	entryMap, ok := rawEntry.(map[string]any)
	if !ok {
		return Entry{}, fmt.Errorf("registry entry %q must be an object", entryName)
	}
	return extractEntry(entryName, envClassID, expectedRegistrationHash, entryMap)
}

func extractEntry(name, envClassID, modelID string, entryMap map[string]any) (Entry, error) {
	if kind, _ := entryMap["kind"].(string); kind == KindSpeech {
		return extractSpeechEntry(name, envClassID, modelID, entryMap)
	}
	cps, err := parsePositiveUint64(entryMap["calls_per_step"])
	if err != nil {
		return Entry{}, fmt.Errorf("registry entry %q calls_per_step: %w", name, err)
	}
	kind, _ := entryMap["kind"].(string)
	if kind != "" && kind != "image" && kind != "video" {
		return Entry{}, fmt.Errorf("registry entry %q unknown kind %q", name, kind)
	}
	var profile string
	if rawProfile, present := entryMap["profile"]; present && rawProfile != nil {
		var ok bool
		profile, ok = rawProfile.(string)
		if !ok || (profile != "" && profile != RuntimeClassIVC4) {
			return Entry{}, fmt.Errorf("registry entry %q unknown profile %q", name, rawProfile)
		}
	}
	var cfgRule string
	if rawCFG, present := entryMap["cfg_rule"]; present && rawCFG != nil {
		var ok bool
		cfgRule, ok = rawCFG.(string)
		if !ok {
			return Entry{}, fmt.Errorf("registry entry %q cfg_rule must be a string", name)
		}
	}
	var bLat, wWarmup uint64
	if profile == RuntimeClassIVC4 {
		bLat = DefaultIVC4BLat
		wWarmup = DefaultIVC4WWarmup
	}
	if rawBLat, present := entryMap["b_lat"]; present && rawBLat != nil {
		if bLat, err = parsePositiveUint64(rawBLat); err != nil {
			return Entry{}, fmt.Errorf("registry entry %q b_lat: %w", name, err)
		}
	}
	if rawWWarmup, present := entryMap["w_warmup"]; present && rawWWarmup != nil {
		if wWarmup, err = parsePositiveUint64(rawWWarmup); err != nil {
			return Entry{}, fmt.Errorf("registry entry %q w_warmup: %w", name, err)
		}
	}
	var gmin, gmax uint64
	if rawGMin, present := entryMap["guidance_milli_min"]; present && rawGMin != nil {
		if gmin, err = parsePositiveUint64(rawGMin); err != nil {
			return Entry{}, fmt.Errorf("registry entry %q guidance_milli_min: %w", name, err)
		}
	}
	if rawGMax, present := entryMap["guidance_milli_max"]; present && rawGMax != nil {
		if gmax, err = parsePositiveUint64(rawGMax); err != nil {
			return Entry{}, fmt.Errorf("registry entry %q guidance_milli_max: %w", name, err)
		}
	}
	if gmin > 0 && gmax > 0 && gmax < gmin {
		return Entry{}, fmt.Errorf("registry entry %q guidance_milli_max %d < guidance_milli_min %d", name, gmax, gmin)
	}
	orderInput, err := parseOrderInputSpec(entryMap["order_input"])
	if err != nil {
		return Entry{}, fmt.Errorf("registry entry %q: %w", name, err)
	}
	p1, err := extractP1Members(entryMap)
	if err != nil {
		return Entry{}, fmt.Errorf("registry entry %q: %w", name, err)
	}
	rawSpecs, ok := entryMap["specs"].([]any)
	if !ok || len(rawSpecs) == 0 {
		return Entry{}, fmt.Errorf("registry entry %q specs must be a non-empty array", name)
	}
	specs := make([]Spec, 0, len(rawSpecs))
	seenW := make(map[uint64]struct{}, len(rawSpecs))
	for i, item := range rawSpecs {
		m, ok := item.(map[string]any)
		if !ok {
			return Entry{}, fmt.Errorf("registry entry %q specs[%d] must be an object", name, i)
		}
		references, err := parseSpecReferences(m["references"])
		if err != nil || (references > 0 && orderInput == nil) {
			return Entry{}, fmt.Errorf("registry entry %q specs[%d].references must be a non-negative integer, and needs an order_input block", name, i)
		}
		if orderInput != nil && len(orderInput.ReferenceRoles) > 0 && references > uint64(len(orderInput.ReferenceRoles)) {
			return Entry{}, fmt.Errorf("registry entry %q specs[%d] registers %d references, exceeding reference_roles %v", name, i, references, orderInput.ReferenceRoles)
		}
		loras, err := parseSpecReferences(m["loras"])
		if err != nil || (loras > 0 && (orderInput == nil || orderInput.Lora == nil)) {
			return Entry{}, fmt.Errorf("registry entry %q specs[%d].loras must be a non-negative integer, and needs an order_input.lora block", name, i)
		}
		width, err := parsePositiveInt64(m["width"])
		if err != nil {
			return Entry{}, fmt.Errorf("registry entry %q specs[%d].width: %w", name, i, err)
		}
		height, err := parsePositiveInt64(m["height"])
		if err != nil {
			return Entry{}, fmt.Errorf("registry entry %q specs[%d].height: %w", name, i, err)
		}
		steps, err := parsePositiveUint64(m["steps"])
		if err != nil || steps < 2 {
			return Entry{}, fmt.Errorf("registry entry %q specs[%d].steps must be >= 2", name, i)
		}
		batchCap, err := parsePositiveUint64(m["batch_cap"])
		if err != nil {
			return Entry{}, fmt.Errorf("registry entry %q specs[%d].batch_cap: %w", name, i, err)
		}
		var framesPtr *int64
		if rawFrames, present := m["frames"]; present && rawFrames != nil {
			f, err := parsePositiveInt64(rawFrames)
			if err != nil {
				return Entry{}, fmt.Errorf("registry entry %q specs[%d].frames: %w", name, i, err)
			}
			framesPtr = &f
		}
		if profile == RuntimeClassIVC4 {
			if framesPtr == nil || *framesPtr < 1 || (*framesPtr-1)%4 != 0 {
				return Entry{}, fmt.Errorf("registry entry %q specs[%d].frames must equal 1 + 4*(T_lat-1) for ivc4", name, i)
			}
		}
		var wPtr *uint64
		if rawW, present := m["work_units"]; present && rawW != nil {
			w, err := parsePositiveUint64(rawW)
			if err != nil {
				return Entry{}, fmt.Errorf("registry entry %q specs[%d].work_units: %w", name, i, err)
			}
			if _, dup := seenW[w]; dup {
				return Entry{}, fmt.Errorf("registry entry %q duplicate work_units %d", name, w)
			}
			seenW[w] = struct{}{}
			wPtr = &w
		}
		specs = append(specs, Spec{
			Width:      width,
			Height:     height,
			Frames:     framesPtr,
			Steps:      steps,
			BatchCap:   batchCap,
			WorkUnits:  wPtr,
			References: references,
			Loras:      loras,
		})
	}
	return Entry{
		Name:             name,
		EnvClassID:       envClassID,
		ModelID:          modelID,
		Kind:             kind,
		CallsPerStep:     cps,
		Specs:            specs,
		OrderInput:       orderInput,
		Profile:          profile,
		CFGRule:          cfgRule,
		BLat:             bLat,
		WWarmup:          wWarmup,
		GuidanceMilliMin: gmin,
		GuidanceMilliMax: gmax,
		WorkerModel:      p1.WorkerModel,
		HasLoraWhitelist: p1.HasLoraWhitelist,
		LoraWhitelist:    p1.LoraWhitelist,
		StrengthMilli:    p1.StrengthMilli,
		Strength:         p1.Strength,
		MaxSteps:         p1.MaxSteps,
	}, nil
}

// extractP1Members reads the optional members of an image entry that P1 orders are checked
// against (Cortex imgvid Entry): worker_model, lora_whitelist (or registered_lora_whitelist),
// strength_milli, strength and max_steps. Each is read only when present and refused only when it
// has the wrong type.
func extractP1Members(m map[string]any) (Entry, error) {
	var out Entry
	var err error
	if out.WorkerModel, err = optionalString(m, "worker_model"); err != nil {
		return Entry{}, err
	}
	wl, present, err := parseLoraWhitelist(m["lora_whitelist"], "lora_whitelist")
	if err != nil {
		return Entry{}, err
	}
	if !present {
		if wl, present, err = parseLoraWhitelist(m["registered_lora_whitelist"], "registered_lora_whitelist"); err != nil {
			return Entry{}, err
		}
	}
	out.HasLoraWhitelist, out.LoraWhitelist = present, wl
	if out.StrengthMilli, err = optionalUint64(m, "strength_milli"); err != nil {
		return Entry{}, err
	}
	if raw, ok := m["strength"]; ok && raw != nil {
		if out.Strength, err = parseNonNegativeFloat(raw); err != nil {
			return Entry{}, fmt.Errorf("strength %w", err)
		}
	}
	if out.MaxSteps, err = optionalUint64(m, "max_steps"); err != nil {
		return Entry{}, err
	}
	return out, nil
}

func parsePositiveInt64(v any) (int64, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("must be an integer")
	}
	if strings.ContainsAny(string(num), ".eE") {
		return 0, errors.New("must be an integer")
	}
	n, err := num.Int64()
	if err != nil || n <= 0 {
		return 0, errors.New("must be a positive integer")
	}
	return n, nil
}

func parsePositiveUint64(v any) (uint64, error) {
	n, err := parsePositiveInt64(v)
	if err != nil {
		return 0, err
	}
	return uint64(n), nil
}

func validateRetrievalURI(raw string) error {
	if raw == "" {
		return errors.New("URI is empty")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] == 0x7f {
			return errors.New("URI contains whitespace or control character")
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	switch u.Scheme {
	case "https":
		if u.Host == "" {
			return errors.New("https URI requires host")
		}
		return nil
	case "ipfs":
		if u.Host == "" && strings.TrimPrefix(u.Path, "/") == "" {
			return errors.New("ipfs URI requires CID")
		}
		return nil
	default:
		return fmt.Errorf("unsupported URI scheme %q (want https or ipfs)", u.Scheme)
	}
}

// Fetcher retrieves raw manifest or registry bytes from a validated https:// or ipfs:// URI.
type Fetcher interface {
	Fetch(ctx context.Context, uri string, maxBytes int64) ([]byte, error)
}

// HTTPFetcher fetches https:// URIs directly and ipfs:// URIs through an optional IPFS gateway URL.
type HTTPFetcher struct {
	Client      *http.Client
	IPFSGateway string // e.g. "https://ipfs.example/ipfs/"
}

// NewHTTPFetcher returns a default bounded HTTPFetcher following MANIFEST_RETRIEVAL_V1 limits.
func NewHTTPFetcher(ipfsGateway string) *HTTPFetcher {
	return &HTTPFetcher{
		Client: &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				if req.URL.Scheme != "https" {
					return fmt.Errorf("redirect to non-https scheme %q refused", req.URL.Scheme)
				}
				return nil
			},
		},
		IPFSGateway: strings.TrimRight(strings.TrimSpace(ipfsGateway), "/"),
	}
}

func (f *HTTPFetcher) Fetch(ctx context.Context, rawURI string, maxBytes int64) ([]byte, error) {
	if err := validateRetrievalURI(rawURI); err != nil {
		return nil, err
	}
	target := rawURI
	if strings.HasPrefix(rawURI, "ipfs://") {
		if f.IPFSGateway == "" {
			return nil, fmt.Errorf("%w: ipfs:// URI %q requires configured IPFS gateway", ErrUnavailable, rawURI)
		}
		target = f.IPFSGateway + "/" + strings.TrimPrefix(rawURI, "ipfs://")
	}
	client := f.Client
	if client == nil {
		client = NewHTTPFetcher("").Client
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: fetch %s: %v", ErrUnavailable, rawURI, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: fetch %s: HTTP %d", ErrUnavailable, rawURI, resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, maxBytes+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrUnavailable, rawURI, err)
	}
	if int64(len(body)) > maxBytes {
		return nil, fmt.Errorf("fetch %s: body exceeds %d bytes", rawURI, maxBytes)
	}
	return body, nil
}

// ProfileRef identifies one immutable diffusion profile version's manifest and registration pins.
type ProfileRef struct {
	ModelID          string
	ProfileVersion   uint32
	ManifestURI      string
	ManifestHash     string
	RegistrationHash string
}

type cacheKey struct {
	modelID          string
	profileVersion   uint32
	manifestHash     string
	registrationHash string
}

type loadFlight struct {
	done  chan struct{}
	entry Entry
	err   error
}

// Loader fetches, verifies, and caches verified diffusion registry entries by profile version.
// Because a profile version's manifest_hash and registration_hash are immutable once registered,
// verified entries are cached indefinitely in memory (bounded by maxEntries).
type Loader struct {
	fetcher    Fetcher
	maxEntries int

	mu      sync.Mutex
	cache   map[cacheKey]Entry
	order   []cacheKey
	flights map[cacheKey]*loadFlight
}

// NewLoader creates a caching diffusion registry loader using fetcher (defaults to NewHTTPFetcher("")).
func NewLoader(fetcher Fetcher) *Loader {
	if fetcher == nil {
		fetcher = NewHTTPFetcher("")
	}
	return &Loader{
		fetcher:    fetcher,
		maxEntries: 512,
		cache:      make(map[cacheKey]Entry),
		flights:    make(map[cacheKey]*loadFlight),
	}
}

// LoadEntry returns the verified registry Entry for ref, fetching and validating the manifest
// and registry on cache miss. Concurrent misses for the same key coalesce into one fetch.
func (l *Loader) LoadEntry(ctx context.Context, ref ProfileRef) (Entry, error) {
	if !isLowerHex64(ref.ManifestHash) || !isLowerHex64(ref.RegistrationHash) || ref.ManifestURI == "" {
		return Entry{}, fmt.Errorf("%w: diffusion profile missing manifest_uri, manifest_hash, or registration_hash", ErrInvalidOrder)
	}
	key := cacheKey{
		modelID:          ref.ModelID,
		profileVersion:   ref.ProfileVersion,
		manifestHash:     ref.ManifestHash,
		registrationHash: ref.RegistrationHash,
	}

	l.mu.Lock()
	if entry, ok := l.cache[key]; ok {
		l.mu.Unlock()
		return entry, nil
	}
	if fl, inFlight := l.flights[key]; inFlight {
		l.mu.Unlock()
		select {
		case <-fl.done:
			return fl.entry, fl.err
		case <-ctx.Done():
			return Entry{}, ctx.Err()
		}
	}
	fl := &loadFlight{done: make(chan struct{})}
	l.flights[key] = fl
	l.mu.Unlock()

	entry, err := l.fetchAndVerify(ctx, ref)

	l.mu.Lock()
	delete(l.flights, key)
	if err == nil {
		if _, exists := l.cache[key]; !exists {
			if len(l.order) >= l.maxEntries {
				evict := l.order[0]
				l.order = l.order[1:]
				delete(l.cache, evict)
			}
			l.order = append(l.order, key)
		}
		l.cache[key] = entry
	}
	fl.entry = entry
	fl.err = err
	close(fl.done)
	l.mu.Unlock()

	return entry, err
}

func (l *Loader) fetchAndVerify(ctx context.Context, ref ProfileRef) (Entry, error) {
	manifestBytes, err := l.fetcher.Fetch(ctx, ref.ManifestURI, MaxManifestBytes)
	if err != nil {
		return Entry{}, fmt.Errorf("load diffusion manifest: %w", err)
	}
	regRef, err := ParseManifest(manifestBytes, ref.ManifestHash, ref.RegistrationHash)
	if err != nil {
		return Entry{}, fmt.Errorf("%w: %v", ErrInvalidOrder, err)
	}
	regBytes, err := l.fetcher.Fetch(ctx, regRef.RegistryURI, MaxRegistryBytes)
	if err != nil {
		return Entry{}, fmt.Errorf("load diffusion registry: %w", err)
	}
	entry, err := ParseRegistry(regBytes, regRef.RegistrySHA256, regRef.Entry, regRef.EnvClassID, ref.RegistrationHash)
	if err != nil {
		return Entry{}, fmt.Errorf("%w: %v", ErrInvalidOrder, err)
	}
	return entry, nil
}
