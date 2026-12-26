package signer

import (
	"errors"

	"github.com/TrueOpen/wire/auditmaterial"
)

// AuditKeyOpener is the service signer's capability to open an audit material
// key another Task Builder sealed to this Builder's registered service key
// (auditmaterial.SealKeyForBuilder). It returns the opened material key only:
// neither the service private key nor the ECDH result ever leaves the signer.
//
// Contract of an implementation:
//   - sealed is opened with the private key of PubKeyCompressed(), with
//     auditmaterial.OpenSealedKey or byte-identical to it; b is authenticated,
//     so any other binding fails.
//   - It is safe for concurrent use and keeps no copy of the opened key.
//   - It never logs, exports or writes to disk the private key, the ECDH
//     result or the opened key. The caller holds the opened key in memory and
//     in its key directory (ramfs), like every other audit key, and zeroes it.
//
// Software keys (secpSigner) implement it. A confidential-VM Builder whose
// service key is a sealed keystore loaded inside the VM runs the same
// secpSigner, so it opens inside the VM.
//
// TODO(TEE): a signer that keeps the service key outside this process (a
// separate enclave or signing service) must implement AuditKeyOpener there.
// Until it does, enabling audit_material.replicas_enabled with it fails the
// start (requireAuditKeyOpener in internal/app).
type AuditKeyOpener interface {
	OpenAuditKey(b auditmaterial.SealedKeyBinding, sealed []byte) (auditmaterial.Key, error)
}

// ErrNoAuditKeyOpener: the signer cannot open sealed audit keys (it lacks the
// capability, or it refuses to act: not refreshed yet, or revoked).
var ErrNoAuditKeyOpener = errors.New("signer: this service key cannot open sealed audit keys")

// OpenAuditKey opens sealed with s when s has the capability.
func OpenAuditKey(s Signer, b auditmaterial.SealedKeyBinding, sealed []byte) (auditmaterial.Key, error) {
	opener, ok := s.(AuditKeyOpener)
	if !ok {
		return auditmaterial.Key{}, ErrNoAuditKeyOpener
	}
	return opener.OpenAuditKey(b, sealed)
}

var _ AuditKeyOpener = (*secpSigner)(nil)

// OpenAuditKey implements AuditKeyOpener.
func (s *secpSigner) OpenAuditKey(b auditmaterial.SealedKeyBinding, sealed []byte) (auditmaterial.Key, error) {
	return auditmaterial.OpenSealedKey(s.priv, b, sealed)
}
