package tee

import (
	"encoding/binary"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// resetTPMLockout sends TPM2_DictionaryAttackLockReset with the lockout hierarchy's empty password.
// go-tpm has no type for this command.
func resetTPMLockout(t transport.TPM) error {
	cmd := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTSessions))
	cmd = binary.BigEndian.AppendUint32(cmd, 27) // length of the whole command
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMCCDictionaryAttackLockReset))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMRHLockout))
	cmd = binary.BigEndian.AppendUint32(cmd, 9) // length of the password session that follows
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMRSPW))
	cmd = append(cmd, 0, 0, 0, 0, 0) // empty nonce, no attributes, empty password
	rsp, err := t.Send(cmd)
	if err != nil {
		return fmt.Errorf("reset TPM lockout: %w", err)
	}
	if len(rsp) < 10 {
		return fmt.Errorf("reset TPM lockout: response has %d bytes", len(rsp))
	}
	if rc := tpm2.TPMRC(binary.BigEndian.Uint32(rsp[6:])); rc != tpm2.TPMRCSuccess {
		return fmt.Errorf("reset TPM lockout: %w", rc)
	}
	return nil
}
