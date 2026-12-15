package auditmat

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/TrueOpen/wire/auditmaterial"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/taskdata"
)

func TestHashV1MatchesTheTaskDataConstruction(t *testing.T) {
	payload := []byte(`{"a":1}`)
	if hashV1(taskdata.DomainEvidenceBundleManifest, payload) != taskdata.EvidenceBundleHash(payload) {
		t.Fatal("hashV1 differs from H_V1 of internal/taskdata")
	}
}

type evidenceFixture struct {
	task     [32]byte
	taskHash []byte
	input    []byte
	output   []byte
	receipt  *taskv1.InferReceiptState
	files    []auditmaterial.File
}

func tokenIDs(ids ...uint32) []byte {
	out := binary.BigEndian.AppendUint32(nil, uint32(len(ids)))
	for _, id := range ids {
		out = binary.BigEndian.AppendUint32(out, id)
	}
	return out
}

// workerManifestJSON is a canonical EvidenceBundleManifestV1 of a Worker
// bundle (keys in byte order, no whitespace).
func workerManifestJSON(t *testing.T, kind string, task [32]byte, taskHash, schema []byte, artifacts map[string][]byte, order []string) []byte {
	t.Helper()
	var parts []string
	for _, id := range order {
		sum := sha256.Sum256(artifacts[id])
		parts = append(parts, fmt.Sprintf(`{"artifact_id":"%s","content_hash":"%x","size_bytes":"%d"}`, id, sum, len(artifacts[id])))
	}
	raw := fmt.Sprintf(`{"artifacts":[%s],"chain_id":"c4-chain","evidence_kind":"%s","evidence_schema_hash":"%x","manifest_version":1,"producer_kind":"WORKER","producer_operator":"%s","task_hash":"%x","task_id":"%x","verify_round":1}`,
		strings.Join(parts, ","), kind, schema, workerOp, taskHash, task)
	if _, err := taskdata.ParseEvidenceBundleManifest([]byte(raw)); err != nil {
		t.Fatalf("fixture manifest: %v", err)
	}
	return []byte(raw)
}

func newEvidenceFixture(t *testing.T, finish uint32) evidenceFixture {
	t.Helper()
	f := evidenceFixture{taskHash: bytes.Repeat([]byte{0x22}, 32), input: []byte("prompt"), output: []byte("answer")}
	f.task[0] = 0x31
	schema := bytes.Repeat([]byte{0x66}, 32)
	params := []byte(`{"max_output_tokens":2}`)
	paramsDigest := hashV1(domainGenerationParams, params)
	outputHash := bytes.Repeat([]byte{0x44}, 32) // a stream root, not a file hash
	token := map[string][]byte{"generated_token_ids": tokenIDs(), "generation_params": params, "input_token_ids": tokenIDs(5, 6, 7)}
	values := map[string][]byte{"worker_values": tokenIDs()}
	inHash, _ := nodecontract.TokenIDsHash(nodecontract.DomainInputTokenIDsV1, token["input_token_ids"])
	genHash, _ := nodecontract.TokenIDsHash(nodecontract.DomainGeneratedTokenIDsV1, token["generated_token_ids"])
	tokenDigest, err := nodecontract.WorkerTokenCommitmentV1{
		ChainID: "c4-chain", TaskID: f.task[:], AcceptedTaskHash: f.taskHash, WorkerOperatorAddress: workerOp,
		GenerationParamsDigest: paramsDigest[:], EvidenceSchemaHash: schema, OutputHash: outputHash,
		OutputSizeBytes: uint64(len(f.output)), OutputLeafCount: 1, FinishReason: finish, GeneratedTokenCount: 0,
		InputTokenIDsHash: inHash[:], GeneratedTokenIDsHash: genHash[:],
		InputTokenIDsSizeBytes: uint64(len(token["input_token_ids"])), GeneratedTokenIDsSizeBytes: uint64(len(token["generated_token_ids"])),
	}.Digest()
	if err != nil {
		t.Fatal(err)
	}
	root, err := nodecontract.WorkerValuesRootReader(bytes.NewReader(values["worker_values"]), 4, nodecontract.WorkerValueScope{
		ChainID: "c4-chain", TaskID: f.task[:], AcceptedTaskHash: f.taskHash, WorkerOperatorAddress: workerOp}, 0)
	if err != nil {
		t.Fatal(err)
	}
	valueDigest, err := nodecontract.WorkerValueCommitmentV3{ChainID: "c4-chain", TaskID: f.task[:], AcceptedTaskHash: f.taskHash,
		WorkerOperatorAddress: workerOp, EvidenceSchemaHash: schema, WorkerValueRoot: root[:], WorkerValuesEncodedSizeBytes: 4}.Digest()
	if err != nil {
		t.Fatal(err)
	}
	f.receipt = &taskv1.InferReceiptState{TaskId: f.task[:], WinnerWorker: workerOp, GenerationParamsDigest: paramsDigest[:],
		OutputHash: outputHash, OutputSizeBytes: uint64(len(f.output)), OutputLeafCount: 1, GeneratedTokenCount: 0,
		RequiredEvidenceCommitments: []*taskv1.EvidenceCommitmentV1{
			{EvidenceKind: sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_VALUE_OPENING, EvidenceHashOrRoot: valueDigest[:], EncodedSizeBytes: 4},
			{EvidenceKind: sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_TOKEN_OPENING, EvidenceHashOrRoot: tokenDigest[:], EncodedSizeBytes: 16},
		}}
	f.files = []auditmaterial.File{{Name: auditmaterial.InputName, Data: f.input}, {Name: auditmaterial.OutputName, Data: f.output}}
	f.files = append(f.files, auditmaterial.File{Name: evidenceManifestName(evidenceToken),
		Data: workerManifestJSON(t, "WORKER_TOKEN_OPENING", f.task, f.taskHash, schema, token, []string{"generated_token_ids", "generation_params", "input_token_ids"})})
	for _, id := range []string{"generated_token_ids", "generation_params", "input_token_ids"} {
		f.files = append(f.files, auditmaterial.File{Name: evidenceArtifactName(evidenceToken, id), Data: token[id]})
	}
	f.files = append(f.files, auditmaterial.File{Name: evidenceManifestName(evidenceValue),
		Data: workerManifestJSON(t, "WORKER_VALUE_OPENING", f.task, f.taskHash, schema, values, []string{"worker_values"})},
		auditmaterial.File{Name: evidenceArtifactName(evidenceValue, "worker_values"), Data: values["worker_values"]})
	return f
}

func (f evidenceFixture) chainTask(tt sharedv1.TaskType) ChainTask {
	in := sha256.Sum256(f.input)
	return ChainTask{TaskType: tt, AcceptedTaskHash: f.taskHash, AcceptedInputHash: in[:], Receipt: f.receipt}
}

// checkFiles seals files and runs the five checks under facts.
func checkFiles(t *testing.T, task [32]byte, facts TaskFacts, files []auditmaterial.File) uint32 {
	t.Helper()
	key, _ := auditmaterial.NewKey()
	packed, err := auditmaterial.Pack(auditmaterial.Bundle{Files: files})
	if err != nil {
		t.Fatal(err)
	}
	env, err := auditmaterial.Seal("c4-chain", task, key, packed)
	if err != nil {
		t.Fatal(err)
	}
	cf := resolveFacts("c4-chain", task, key, env, facts)
	cf.EnvelopeSize, cf.EnvelopeHash = uint64(len(env)), sha256.Sum256(env)
	r := auditmaterial.CheckEnvelope(env, key, cf)
	r.Bundle.Zero()
	return r.Item
}

func replaceFile(files []auditmaterial.File, name string, data []byte) []auditmaterial.File {
	out := make([]auditmaterial.File, 0, len(files))
	for _, f := range files {
		if f.Name == name {
			if data == nil {
				continue
			}
			f.Data = data
		}
		out = append(out, f)
	}
	return out
}

// H4 check 4: a text bundle's evidence recomputes to the receipt's Worker
// commitments, whatever finish_reason the Worker committed.
func TestTextEvidenceRecomputesToTheReceiptCommitments(t *testing.T) {
	for finish := uint32(1); finish <= nodecontract.MaxFinishReasonV1; finish++ {
		f := newEvidenceFixture(t, finish)
		facts := FactsFromChain("c4-chain", f.task, f.chainTask(sharedv1.TaskType_TASK_TYPE_CHAT))
		if facts.Evidence == nil || facts.OutputKnown || !facts.InputHashKnown {
			t.Fatalf("text facts %+v", facts)
		}
		if item := checkFiles(t, f.task, facts, f.files); item != auditmaterial.ItemPassed {
			t.Fatalf("finish %d: honest text bundle failed item %d", finish, item)
		}
	}
	f := newEvidenceFixture(t, 1)
	facts := FactsFromChain("c4-chain", f.task, f.chainTask(sharedv1.TaskType_TASK_TYPE_TEXT_GENERATION))
	tampered := map[string][]auditmaterial.File{
		"other input token ids":   replaceFile(f.files, evidenceArtifactName(evidenceToken, "input_token_ids"), tokenIDs(5, 6, 8)),
		"other generation params": replaceFile(f.files, evidenceArtifactName(evidenceToken, "generation_params"), []byte(`{"max_output_tokens":3}`)),
		"no value manifest":       replaceFile(f.files, evidenceManifestName(evidenceValue), nil),
		"no token artifact":       replaceFile(f.files, evidenceArtifactName(evidenceToken, "generated_token_ids"), nil),
	}
	for name, files := range tampered {
		if item := checkFiles(t, f.task, facts, files); item != auditmaterial.ItemTextRoot {
			t.Fatalf("%s: item %d, want 4", name, item)
		}
	}
	// The receipt commits to a token count the bundle does not hold.
	f.receipt.GeneratedTokenCount = 1
	facts = FactsFromChain("c4-chain", f.task, f.chainTask(sharedv1.TaskType_TASK_TYPE_CHAT))
	if item := checkFiles(t, f.task, facts, f.files); item != auditmaterial.ItemTextRoot {
		t.Fatalf("count mismatch: item %d", item)
	}
}

// H4 check 2: input.bin must hash to the chain's accepted input hash.
func TestInputMustHashToTheAcceptedInputHash(t *testing.T) {
	f := newEvidenceFixture(t, 1)
	facts := FactsFromChain("c4-chain", f.task, f.chainTask(sharedv1.TaskType_TASK_TYPE_CHAT))
	if item := checkFiles(t, f.task, facts, replaceFile(f.files, auditmaterial.InputName, []byte("another prompt"))); item != auditmaterial.ItemInput {
		t.Fatalf("other input: item %d", item)
	}
}

// H4 check 3: an image / video / speech output.bin must be the delivered file.
func TestMediaOutputMustBeTheDeliveredFile(t *testing.T) {
	for _, tt := range []sharedv1.TaskType{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION,
		sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION} {
		file := []byte("PNG bytes of " + tt.String())
		sum := sha256.Sum256(file)
		input := []byte("a prompt")
		in := sha256.Sum256(input)
		var task [32]byte
		task[0] = byte(tt)
		receipt := &taskv1.InferReceiptState{TaskId: task[:], WinnerWorker: workerOp, OutputHash: sum[:], OutputSizeBytes: uint64(len(file)),
			RequiredEvidenceCommitments: []*taskv1.EvidenceCommitmentV1{{EvidenceKind: sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING}}}
		facts := FactsFromChain("c4-chain", task, ChainTask{TaskType: tt, AcceptedInputHash: in[:], Receipt: receipt})
		if !facts.OutputKnown || facts.Evidence != nil {
			t.Fatalf("%v facts %+v", tt, facts)
		}
		if !strings.Contains(strings.Join(facts.Unchecked, ";"), "check 5") {
			t.Fatalf("%v: the anchor step samples must be listed as unchecked", tt)
		}
		base := []auditmaterial.File{{Name: auditmaterial.InputName, Data: input}, {Name: auditmaterial.OutputName, Data: file}}
		if item := checkFiles(t, task, facts, base); item != auditmaterial.ItemPassed {
			t.Fatalf("%v honest: item %d", tt, item)
		}
		if item := checkFiles(t, task, facts, replaceFile(base, auditmaterial.OutputName, []byte("a better file"))); item != auditmaterial.ItemOutput {
			t.Fatalf("%v other file: item %d", tt, item)
		}
		ref := []auditmaterial.File{{Name: auditmaterial.InputName, Data: input}, {Name: auditmaterial.OutputRefName, Data: []byte("x")}}
		if item := checkFiles(t, task, facts, ref); item != auditmaterial.ItemOutput {
			t.Fatalf("%v output.ref: item %d", tt, item)
		}
	}
}

// Without an accepted receipt nothing about the output or evidence is
// claimed, and that is said.
func TestFactsWithoutAReceipt(t *testing.T) {
	var task [32]byte
	in := sha256.Sum256([]byte("x"))
	facts := FactsFromChain("c4-chain", task, ChainTask{TaskType: sharedv1.TaskType_TASK_TYPE_CHAT, AcceptedInputHash: in[:]})
	if !facts.InputHashKnown || facts.OutputKnown || facts.Evidence != nil || len(facts.Unchecked) == 0 {
		t.Fatalf("%+v", facts)
	}
}
