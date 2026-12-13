package auditmat

import (
	"crypto/sha256"

	"github.com/TrueOpen/wire/auditmaterial"
)

// TaskFacts are the order and receipt facts of one task. A fact is enforced
// by the five checks only when it is Known: the chain's input_hash and
// output_hash are not the plain SHA-256 of the bytes on every path (a streamed
// output's output_hash is an MMR root, an input may be committed under a
// payload mode), and refusing an honest Worker's receipt because of a fact
// Nexus cannot state exactly would push it into the late window. An unknown
// fact is therefore not checked here; the Verifiers still check the material.
type TaskFacts struct {
	Worker string

	InputHashKnown bool
	InputHash      [32]byte
	InputSizeKnown bool
	InputSize      uint64

	OutputKnown bool
	OutputHash  [32]byte
	OutputSize  uint64

	// Evidence runs check 4 or 5; nil when no evidence check is implemented
	// for the profile.
	Evidence func(auditmaterial.Bundle) (uint32, error)
	// MaxPlainBytes bounds the decompressed bundle.
	MaxPlainBytes uint64
}

// resolveFacts turns TaskFacts into the facts of auditmaterial.CheckEnvelope.
// Unknown facts are taken from the bundle itself (so that the comparison is
// vacuous); this needs the plaintext, which is opened with key. When the
// envelope cannot be opened or unpacked the returned facts still carry what is
// known and CheckEnvelope reports items 1 or 2 itself.
func resolveFacts(chainID string, taskID [32]byte, key auditmaterial.Key, envelope []byte, tf TaskFacts) auditmaterial.Facts {
	facts := auditmaterial.Facts{
		ChainID: chainID, TaskID: taskID,
		InputHash: tf.InputHash, InputSize: tf.InputSize,
		OutputHash: tf.OutputHash, OutputSize: tf.OutputSize,
		Evidence: tf.Evidence, MaxPlainBytes: tf.MaxPlainBytes,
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
			facts.InputSize = uint64(len(input))
		}
	}
	if !tf.OutputKnown {
		if output, ok := bundle.Get(auditmaterial.OutputName); ok {
			facts.OutputHash, facts.OutputSize = sha256.Sum256(output), uint64(len(output))
		}
		facts.CheckOutputRef = func([]byte) error { return nil }
	}
	return facts
}
