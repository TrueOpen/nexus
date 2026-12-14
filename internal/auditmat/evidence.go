package auditmat

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"github.com/TrueOpen/wire/auditmaterial"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
	"github.com/TrueOpen/nexus/internal/nodecontract"
	"github.com/TrueOpen/nexus/internal/taskdata"
)

// Evidence files of a bundle (the Worker's layout, cortex internal/daemon
// auditmat.go): per Worker bundle kind ("token", "value") the exact manifest
// bytes as "evidence-<kind>.manifest" and each artifact as
// "evidence-<kind>-<artifact_id>".
const (
	evidenceToken = "token"
	evidenceValue = "value"
	// domainGenerationParams is the H_V1 domain of generation_params_digest.
	domainGenerationParams = "TRUEOPEN_TASK_GENERATION_PARAMS_V1"
	maxGenerationParams    = taskdata.MaxGenerationParamsBytes
)

func evidenceManifestName(kind string) string { return "evidence-" + kind + ".manifest" }

func evidenceArtifactName(kind, id string) string { return "evidence-" + kind + "-" + id }

// hashV1 is H_V1(domain, payload) (wire registry framing.json).
func hashV1(domain string, payload []byte) [32]byte {
	pre := make([]byte, 0, 17+4+len(domain)+8+len(payload))
	pre = append(pre, "TRUEOPEN_FRAME_V1"...)
	pre = binary.BigEndian.AppendUint32(pre, uint32(len(domain)))
	pre = append(pre, domain...)
	pre = binary.BigEndian.AppendUint64(pre, uint64(len(payload)))
	pre = append(pre, payload...)
	return sha256.Sum256(pre)
}

// workerEvidence returns check 4 for the receipt's Worker evidence
// commitments (C4 §1.4 第 4 条): WORKER_TOKEN_OPENING and WORKER_VALUE_OPENING
// are recomputed from the bundle's evidence files exactly as a Task Builder
// recomputes them at Finalize (internal/taskdata workercommitment.go) and must
// equal the receipt's evidence_hash_or_root. A WORKER_ANCHOR_OPENING (check 5)
// is listed as unchecked.
//
// Two preimage fields are not on chain: the token commitment's finish_reason
// (a Builder takes it from the sealed output stream it served) is tried over
// its whole range 1..MaxFinishReasonV1, and evidence_schema_hash is read from
// the bundle's manifest. Neither weakens the check: the commitment is a hash
// of the whole preimage, so a match fixes every field, the token ids
// included.
func workerEvidence(chainID string, taskID [32]byte, taskHash []byte, r *taskv1.InferReceiptState) (func(auditmaterial.Bundle) (uint32, error), []string) {
	var required []*taskv1.EvidenceCommitmentV1
	var unchecked []string
	for _, c := range r.GetRequiredEvidenceCommitments() {
		switch c.GetEvidenceKind() {
		case sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_TOKEN_OPENING, sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_VALUE_OPENING:
			required = append(required, c)
		case sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING:
			unchecked = append(unchecked, "check 5: WORKER_ANCHOR_OPENING step samples are not recomputed by the Task Builder")
		}
	}
	if len(required) == 0 {
		return nil, unchecked
	}
	check := func(b auditmaterial.Bundle) (uint32, error) {
		for _, c := range required {
			var err error
			if c.GetEvidenceKind() == sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_TOKEN_OPENING {
				err = checkTokenCommitment(b, chainID, taskID, taskHash, r, c.GetEvidenceHashOrRoot())
			} else {
				err = checkValueCommitment(b, chainID, taskID, taskHash, r, c.GetEvidenceHashOrRoot())
			}
			if err != nil {
				return auditmaterial.ItemTextRoot, err
			}
		}
		return auditmaterial.ItemPassed, nil
	}
	return check, unchecked
}

// workerManifest parses a bundle's manifest of one kind strictly and returns
// its evidence_schema_hash after checking the artifact list is exactly want
// and each artifact file has the manifest's size.
func workerManifest(b auditmaterial.Bundle, kind string, evidenceKind taskdata.EvidenceKind, want []string) ([]byte, map[string][]byte, error) {
	raw, ok := b.Get(evidenceManifestName(kind))
	if !ok {
		return nil, nil, fmt.Errorf("bundle has no %s", evidenceManifestName(kind))
	}
	m, err := taskdata.ParseEvidenceBundleManifest(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %v", evidenceManifestName(kind), err)
	}
	if m.EvidenceKind != evidenceKind.String() || m.ProducerKind != taskdata.EvidenceProducerWorker {
		return nil, nil, fmt.Errorf("%s is a %s manifest", evidenceManifestName(kind), m.EvidenceKind)
	}
	if len(m.Artifacts) != len(want) {
		return nil, nil, fmt.Errorf("%s lists %d artifacts, want %d", evidenceManifestName(kind), len(m.Artifacts), len(want))
	}
	files := make(map[string][]byte, len(want))
	for i, id := range want {
		a := m.Artifacts[i]
		if a.ArtifactID != id {
			return nil, nil, fmt.Errorf("%s artifact %d is %q, want %q", evidenceManifestName(kind), i, a.ArtifactID, id)
		}
		data, ok := b.Get(evidenceArtifactName(kind, id))
		if !ok {
			return nil, nil, fmt.Errorf("bundle has no %s", evidenceArtifactName(kind, id))
		}
		if uint64(len(data)) != a.SizeBytes {
			return nil, nil, fmt.Errorf("%s is %d bytes, its manifest says %d", evidenceArtifactName(kind, id), len(data), a.SizeBytes)
		}
		files[id] = data
	}
	schema, err := hex.DecodeString(m.EvidenceSchemaHash)
	if err != nil || len(schema) != 32 {
		return nil, nil, fmt.Errorf("%s evidence_schema_hash", evidenceManifestName(kind))
	}
	return schema, files, nil
}

func checkTokenCommitment(b auditmaterial.Bundle, chainID string, taskID [32]byte, taskHash []byte, r *taskv1.InferReceiptState, want []byte) error {
	schema, files, err := workerManifest(b, evidenceToken, taskdata.EvidenceKindWorkerTokenOpening,
		[]string{"generated_token_ids", "generation_params", "input_token_ids"})
	if err != nil {
		return err
	}
	params := files["generation_params"]
	if len(params) > maxGenerationParams {
		return fmt.Errorf("generation_params is %d bytes, limit %d", len(params), maxGenerationParams)
	}
	if got := hashV1(domainGenerationParams, params); !bytes.Equal(got[:], r.GetGenerationParamsDigest()) {
		return fmt.Errorf("generation_params does not hash to the receipt's generation_params_digest")
	}
	inputIDs, generatedIDs := files["input_token_ids"], files["generated_token_ids"]
	inputHash, err := nodecontract.TokenIDsHash(nodecontract.DomainInputTokenIDsV1, inputIDs)
	if err != nil {
		return fmt.Errorf("input_token_ids: %v", err)
	}
	generatedHash, err := nodecontract.TokenIDsHash(nodecontract.DomainGeneratedTokenIDsV1, generatedIDs)
	if err != nil {
		return fmt.Errorf("generated_token_ids: %v", err)
	}
	if count := uint64(len(generatedIDs)-4) / 4; count != r.GetGeneratedTokenCount() {
		return fmt.Errorf("generated_token_ids holds %d ids, the receipt's generated_token_count is %d", count, r.GetGeneratedTokenCount())
	}
	commitment := nodecontract.WorkerTokenCommitmentV1{
		ChainID: chainID, TaskID: taskID[:], AcceptedTaskHash: taskHash, WorkerOperatorAddress: r.GetWinnerWorker(),
		GenerationParamsDigest: r.GetGenerationParamsDigest(), EvidenceSchemaHash: schema, OutputHash: r.GetOutputHash(),
		OutputSizeBytes: r.GetOutputSizeBytes(), OutputLeafCount: r.GetOutputLeafCount(),
		GeneratedTokenCount: r.GetGeneratedTokenCount(), InputTokenIDsHash: inputHash[:], GeneratedTokenIDsHash: generatedHash[:],
		InputTokenIDsSizeBytes: uint64(len(inputIDs)), GeneratedTokenIDsSizeBytes: uint64(len(generatedIDs)),
	}
	for reason := uint32(1); reason <= nodecontract.MaxFinishReasonV1; reason++ {
		commitment.FinishReason = reason
		digest, err := commitment.Digest()
		if err != nil {
			return fmt.Errorf("token commitment: %v", err)
		}
		if bytes.Equal(digest[:], want) {
			return nil
		}
	}
	return fmt.Errorf("the token evidence does not recompute to the receipt's WORKER_TOKEN_OPENING commitment")
}

func checkValueCommitment(b auditmaterial.Bundle, chainID string, taskID [32]byte, taskHash []byte, r *taskv1.InferReceiptState, want []byte) error {
	schema, files, err := workerManifest(b, evidenceValue, taskdata.EvidenceKindWorkerValueOpening, []string{"worker_values"})
	if err != nil {
		return err
	}
	values := files["worker_values"]
	root, err := nodecontract.WorkerValuesRootReader(bytes.NewReader(values), uint64(len(values)), nodecontract.WorkerValueScope{
		ChainID: chainID, TaskID: taskID[:], AcceptedTaskHash: taskHash, WorkerOperatorAddress: r.GetWinnerWorker(),
	}, r.GetGeneratedTokenCount())
	if err != nil {
		return fmt.Errorf("worker_values: %v", err)
	}
	digest, err := nodecontract.WorkerValueCommitmentV3{
		ChainID: chainID, TaskID: taskID[:], AcceptedTaskHash: taskHash, WorkerOperatorAddress: r.GetWinnerWorker(),
		EvidenceSchemaHash: schema, WorkerValueRoot: root[:], WorkerValuesEncodedSizeBytes: uint64(len(values)),
	}.Digest()
	if err != nil {
		return fmt.Errorf("value commitment: %v", err)
	}
	if !bytes.Equal(digest[:], want) {
		return fmt.Errorf("the value evidence does not recompute to the receipt's WORKER_VALUE_OPENING commitment")
	}
	return nil
}
