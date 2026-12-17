package ingress

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"testing"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	"github.com/TrueOpen/nexus/internal/chaincli"
	"github.com/TrueOpen/nexus/internal/diffusion"
	"github.com/TrueOpen/nexus/internal/lorastore"
)

// p1EntryDoc is the illustrious-xl entry of the public testnet P1 registration
// (internal/diffusion/testdata/p1_registry_eb3ffdf7.json), numbers kept as written.
func p1EntryDoc(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../diffusion/testdata/p1_registry_eb3ffdf7.json")
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc struct {
		Models map[string]map[string]any `json:"models"`
	}
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	return doc.Models["illustrious-xl"]
}

// A P1 order picks its LoRAs from the entry's lora_whitelist: the dispatch Builder checks them
// against the whitelist, does not require them in its LoRA store (the Worker reads them from its
// registered catalog) and records no store reference; null and "" negative prompts both pass.
func TestDiffusionCheckerP1WhitelistedLoras(t *testing.T) {
	checker, modelID, _ := newTestDiffusionCheckerEntry(t, p1EntryDoc(t),
		[]sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION}, chaincli.AnchorPanelParams{},
		[]chaincli.TimeoutBucketEntry{{MaxWorkUnits: 10000, TimeoutBlocks: 100000}})
	ctx := context.Background()
	img := sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION
	const watercolor = "d375ae7e68e1377305c168b0550a0fda33925421f570f87870fb19278786e9ac"
	const pixelArt = "4234637cb80c998f41e348e6a6cb6bc20d8d038b2b0f256b6129b3b5e353eef7"
	check := func(w uint64, input string) error {
		return checker.CheckOrderInput(ctx, makeDiffusionOrder(modelID, img, w), []byte(input))
	}

	for name, in := range map[string]string{
		"null negative prompt":  `{"prompt":"1girl","negative_prompt":null,"seed":"42","guidance_milli":7000,"reference_images":[],"loras":[]}`,
		"empty negative prompt": `{"prompt":"1girl","negative_prompt":"","seed":"42","guidance_milli":7000,"reference_images":[],"loras":[]}`,
	} {
		if err := check(750, in); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// No LoRA store configured at all: whitelisted LoRAs still pass.
	oneLora := `{"prompt":"1girl","negative_prompt":null,"seed":"42","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":"` + watercolor + `"}]}`
	if err := check(850, oneLora); err != nil {
		t.Fatalf("whitelisted LoRA without a store: %v", err)
	}
	store, err := lorastore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	checker.SetLoraStore(store)
	two := `{"prompt":"1girl","negative_prompt":"","seed":"42","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":"` + pixelArt + `","scale_milli":1200},{"sha256":"` + watercolor + `"}]}`
	if err := checker.CheckOrderInputFor(ctx, makeDiffusionOrder(modelID, img, 1500), []byte(two), "sess", "task-1"); err != nil {
		t.Fatalf("two whitelisted LoRAs: %v", err)
	}
	for _, sha := range []string{watercolor, pixelArt} {
		if refs, _ := store.Refs(sha); len(refs) != 0 {
			t.Fatalf("a whitelisted LoRA was recorded in the store: %s %+v", sha, refs)
		}
	}
	notListed := `{"prompt":"1girl","negative_prompt":"","seed":"42","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":"` +
		"abababababababababababababababababababababababababababababababab" + `","scale_milli":800}]}`
	wantRequestCode(t, "not whitelisted", check(850, notListed), diffusion.RequestLoraNotWhitelisted)
	wantRequestCode(t, "LoRA count", check(750, oneLora), diffusion.RequestLoraCount)
	if err := check(750, `{"prompt":"1girl","negative_prompt":null,"seed":"42","guidance_milli":6500,"reference_images":[],"loras":[]}`); err == nil {
		t.Fatal("guidance 6500 accepted")
	}
}
