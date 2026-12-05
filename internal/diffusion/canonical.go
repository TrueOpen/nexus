package diffusion

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

const frameV1Prefix = "TRUEOPEN_FRAME_V1"

var maxSafeInt = new(big.Int).Lsh(big.NewInt(1), 53)

// CheckerCanonicalJSON encodes a JSON value in the step checker's canonical form:
// sorted ASCII object keys, no whitespace, null/true/false, integers in shortest decimal form
// (no floating-point numbers), and string escaping only for `"`, `\` and U+0000..U+001F
// (\b, \t, \n, \f, \r short forms, others lowercase \u00xx); non-ASCII and U+2028/U+2029 stay raw UTF-8.
func CheckerCanonicalJSON(value any) ([]byte, error) {
	var out bytes.Buffer
	if err := writeCheckerCanonical(&out, value); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func writeCheckerCanonical(out *bytes.Buffer, value any) error {
	switch v := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		out.WriteString(strconv.FormatBool(v))
	case json.Number:
		s := string(v)
		if strings.ContainsAny(s, ".eE") {
			return fmt.Errorf("checker canonical JSON forbids floating-point number %q", s)
		}
		n, ok := new(big.Int).SetString(s, 10)
		if !ok {
			return fmt.Errorf("checker canonical JSON invalid integer %q", s)
		}
		if new(big.Int).Abs(n).Cmp(maxSafeInt) > 0 {
			return fmt.Errorf("checker canonical JSON integer %q exceeds +-2^53", s)
		}
		out.WriteString(n.String())
	case int:
		out.WriteString(strconv.Itoa(v))
	case int64:
		if v > (1<<53) || v < -(1<<53) {
			return fmt.Errorf("checker canonical JSON integer %d exceeds +-2^53", v)
		}
		out.WriteString(strconv.FormatInt(v, 10))
	case uint64:
		if v > (1 << 53) {
			return fmt.Errorf("checker canonical JSON integer %d exceeds +-2^53", v)
		}
		out.WriteString(strconv.FormatUint(v, 10))
	case string:
		writeCheckerString(out, v)
	case []any:
		out.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := writeCheckerCanonical(out, item); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			for i := 0; i < len(k); i++ {
				if k[i] >= 0x80 {
					return fmt.Errorf("checker canonical JSON object key %q is not ASCII", k)
				}
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			writeCheckerString(out, k)
			out.WriteByte(':')
			if err := writeCheckerCanonical(out, v[k]); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return fmt.Errorf("checker canonical JSON unsupported value type %T", value)
	}
	return nil
}

func writeCheckerString(out *bytes.Buffer, s string) {
	out.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			out.WriteString(`\"`)
		case r == '\\':
			out.WriteString(`\\`)
		case r == '\b':
			out.WriteString(`\b`)
		case r == '\t':
			out.WriteString(`\t`)
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\f':
			out.WriteString(`\f`)
		case r == '\r':
			out.WriteString(`\r`)
		case r < 0x20:
			out.WriteString(`\u00` + hex.EncodeToString([]byte{byte(r)}))
		default:
			out.WriteRune(r)
		}
	}
	out.WriteByte('"')
}

// ModelID computes SHA-256(checker_canonical_json([env_class_id, entry])).
func ModelID(envClassID string, entry any) ([32]byte, error) {
	if !isLowerHex64(envClassID) {
		return [32]byte{}, errors.New("env_class_id must be 64 lowercase hex characters")
	}
	canon, err := CheckerCanonicalJSON([]any{envClassID, entry})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(canon), nil
}

// EnvClassID computes SHA-256(checker_canonical_json(envClass)).
func EnvClassID(envClass any) ([32]byte, error) {
	canon, err := CheckerCanonicalJSON(envClass)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(canon), nil
}

// ManifestDigest computes H_V1("TRUEOPEN_DIFFUSION_MODEL_MANIFEST_V1", rawBytes).
func ManifestDigest(raw []byte) [32]byte {
	domain := []byte(ManifestDomainV1)
	preimage := make([]byte, 0, len(frameV1Prefix)+4+len(domain)+8+len(raw))
	preimage = append(preimage, frameV1Prefix...)
	preimage = binary.BigEndian.AppendUint32(preimage, uint32(len(domain)))
	preimage = append(preimage, domain...)
	preimage = binary.BigEndian.AppendUint64(preimage, uint64(len(raw)))
	preimage = append(preimage, raw...)
	return sha256.Sum256(preimage)
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
