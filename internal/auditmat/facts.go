package auditmat

import (
	"crypto/sha256"

	"github.com/TrueOpen/wire/auditmaterial"

	sharedv1 "github.com/TrueOpen/nexus/gen/trueopen/shared/v1"
	taskv1 "github.com/TrueOpen/nexus/gen/trueopen/task/v1"
)

// TaskFacts are the order and receipt facts of one task the five checks
// compare a bundle with. A fact is enforced only when it is Known; see
// FactsFromChain for which ones the chain states exactly on which path.
type TaskFacts struct {
	Worker string

	InputHashKnown bool
	InputHash      [32]byte
	InputSizeKnown bool
	InputSize      uint64

	OutputKnown bool
	OutputHash  [32]byte
	OutputSize  uint64

	// Evidence runs check 4 or 5; nil when no evidence check applies.
	Evidence func(auditmaterial.Bundle) (uint32, error)
	// MaxPlainBytes bounds the decompressed bundle.
	MaxPlainBytes uint64
	// Unchecked lists, for the operator log, what the chain does not state
	// exactly for this task and is therefore not compared here.
	Unchecked []string
}

// ChainTask is what the chain states about one task for the five checks.
type ChainTask struct {
	TaskType          sharedv1.TaskType
	AcceptedTaskHash  []byte
	AcceptedInputHash []byte
	// Receipt is the accepted InferReceipt; nil when the chain has none.
	Receipt *taskv1.InferReceiptState
}

// mediaOutput reports whether the task's output_hash is the SHA-256 of the
// delivered file (PNG, MP4 or WAV: wire ANCHOR_DIFFUSION_STEP_SAMPLING_V1.md
// and ANCHOR_SPEECH_GENERATION_V1.md).
func mediaOutput(t sharedv1.TaskType) bool {
	switch t {
	case sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION,
		sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION:
		return true
	}
	return false
}

// FactsFromChain states the facts the chain fixes exactly (C4 code audit H4):
//
//   - check 2, every task: SHA-256(input.bin) == TaskCoreState.accepted_input_hash.
//     The chain keeps no input size (only TaskOrderV3 carries input_size_bytes
//     and it is not stored); the hash equality fixes the size.
//   - check 3, image / video / speech generation: output.bin is the delivered
//     file, SHA-256 == InferReceipt output_hash and length == output_size_bytes;
//     output.ref is refused (no output bucket exists in V1).
//   - check 4, every task whose receipt requires WORKER_TOKEN_OPENING or
//     WORKER_VALUE_OPENING: the commitments recompute from the bundle's evidence
//     files (see workerEvidence).
//
// Not stated, so not compared here: the bytes of a text / ASR output.bin (its
// output_hash is a stream root over chunk boundaries the bundle does not
// carry; check 4 binds output_hash and output_size_bytes inside the token
// commitment instead), and WORKER_ANCHOR_OPENING step samples (check 5).
func FactsFromChain(chainID string, taskID [32]byte, t ChainTask) TaskFacts {
	f := TaskFacts{}
	if len(t.AcceptedInputHash) == 32 {
		f.InputHashKnown = true
		copy(f.InputHash[:], t.AcceptedInputHash)
	} else {
		f.Unchecked = append(f.Unchecked, "input: chain has no accepted_input_hash")
	}
	r := t.Receipt
	if r == nil {
		f.Unchecked = append(f.Unchecked, "output and evidence: chain has no accepted receipt")
		return f
	}
	f.Worker = r.GetWinnerWorker()
	if mediaOutput(t.TaskType) && len(r.GetOutputHash()) == 32 {
		f.OutputKnown = true
		copy(f.OutputHash[:], r.GetOutputHash())
		f.OutputSize = r.GetOutputSizeBytes()
	} else {
		f.Unchecked = append(f.Unchecked, "output.bin bytes: output_hash is not a file SHA-256 for task type "+t.TaskType.String())
	}
	evidence, unchecked := workerEvidence(chainID, taskID, t.AcceptedTaskHash, r)
	f.Evidence = evidence
	f.Unchecked = append(f.Unchecked, unchecked...)
	return f
}

// resolveFacts turns TaskFacts into the facts of auditmaterial.CheckEnvelope.
// Unknown facts are taken from the bundle itself (so that the comparison is
// vacuous); this needs the plaintext, which is opened with key. When the
// envelope cannot be opened or unpacked the returned facts still carry what is
// known and CheckEnvelope reports items 1 or 2 itself. A known output means
// the bundle must carry output.bin (CheckOutputRef stays nil).
func resolveFacts(chainID string, taskID [32]byte, key auditmaterial.Key, envelope []byte, tf TaskFacts) auditmaterial.Facts {
	facts := auditmaterial.Facts{
		ChainID: chainID, TaskID: taskID,
		InputHash: tf.InputHash, InputSize: tf.InputSize,
		OutputHash: tf.OutputHash, OutputSize: tf.OutputSize,
		Evidence: tf.Evidence, MaxPlainBytes: tf.MaxPlainBytes,
	}
	if !tf.OutputKnown {
		facts.CheckOutputRef = func([]byte) error { return nil }
	}
	if tf.InputHashKnown && tf.InputSizeKnown && tf.OutputKnown {
		return facts
	}
	plain, err := auditmaterial.Open(chainID, taskID, key, envelope)
	if err != nil {
		return facts
	}
	maxPlain := tf.MaxPlainBytes
	if maxPlain == 0 {
		maxPlain = auditmaterial.MaxEnvelopeBytes
	}
	bundle, err := auditmaterial.Unpack(plain, maxPlain)
	auditmaterial.ZeroBytes(plain)
	if err != nil {
		return facts
	}
	defer bundle.Zero()
	if input, ok := bundle.Get(auditmaterial.InputName); ok {
		if !tf.InputHashKnown {
			facts.InputHash = sha256.Sum256(input)
		}
		if !tf.InputSizeKnown {
			// The hash, when known, fixes the size.
			facts.InputSize = uint64(len(input))
		}
	}
	if !tf.OutputKnown {
		if output, ok := bundle.Get(auditmaterial.OutputName); ok {
			facts.OutputHash, facts.OutputSize = sha256.Sum256(output), uint64(len(output))
		}
	}
	return facts
}
